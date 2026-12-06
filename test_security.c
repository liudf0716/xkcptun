#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>
#include <stdint.h>
#include <limits.h>
#include <unistd.h>
#include <time.h>
#include <arpa/inet.h>

#include "fec.h"
#include "ikcp.h"
#include "jwHash.h"
#include "xkcp_auth.h"
#include "xkcp_proto.h"
#include "xkcp_udp.h"
#include "xkcp_config.h"
#include "xkcp_util.h"

#if defined(__linux__) && defined(__has_include)
#if __has_include("../xdns-bpf/src/xdns_bpf.h")
#include "../xdns-bpf/src/xdns_bpf.h"
_Static_assert(sizeof(struct xdns_tcp_session_key) == 8, "cross-repo xdns_tcp_session_key size");
_Static_assert(__builtin_offsetof(struct xdns_tcp_session_key, client_ip) == 0, "cross-repo tcp_key.client_ip");
_Static_assert(__builtin_offsetof(struct xdns_tcp_session_key, client_port) == 4, "cross-repo tcp_key.client_port");
_Static_assert(__builtin_offsetof(struct xdns_tcp_session_key, pad) == 6, "cross-repo tcp_key.pad");

_Static_assert(sizeof(struct xdns_tcp_session_val) == 48, "cross-repo xdns_tcp_session_val size");
_Static_assert(__builtin_offsetof(struct xdns_tcp_session_val, orig_dst_ip) == 0, "cross-repo tcp_val.orig_dst_ip");
_Static_assert(__builtin_offsetof(struct xdns_tcp_session_val, orig_dst_port) == 4, "cross-repo tcp_val.orig_dst_port");
_Static_assert(__builtin_offsetof(struct xdns_tcp_session_val, pad) == 6, "cross-repo tcp_val.pad");
_Static_assert(__builtin_offsetof(struct xdns_tcp_session_val, timestamp) == 8, "cross-repo tcp_val.timestamp");
_Static_assert(__builtin_offsetof(struct xdns_tcp_session_val, packets) == 16, "cross-repo tcp_val.packets");
_Static_assert(__builtin_offsetof(struct xdns_tcp_session_val, bytes) == 24, "cross-repo tcp_val.bytes");
_Static_assert(__builtin_offsetof(struct xdns_tcp_session_val, cur_s_bytes) == 32, "cross-repo tcp_val.cur_s_bytes");
_Static_assert(__builtin_offsetof(struct xdns_tcp_session_val, prev_s_bytes) == 36, "cross-repo tcp_val.prev_s_bytes");
_Static_assert(__builtin_offsetof(struct xdns_tcp_session_val, est_slot) == 40, "cross-repo tcp_val.est_slot");
_Static_assert(__builtin_offsetof(struct xdns_tcp_session_val, reserved) == 44, "cross-repo tcp_val.reserved");

_Static_assert(sizeof(struct xdns_udp_nat_val) == 24, "cross-repo xdns_udp_nat_val size");
_Static_assert(__builtin_offsetof(struct xdns_udp_nat_val, client_ip) == 0, "cross-repo udp_val.client_ip");
_Static_assert(__builtin_offsetof(struct xdns_udp_nat_val, orig_dst_ip) == 4, "cross-repo udp_val.orig_dst_ip");
_Static_assert(__builtin_offsetof(struct xdns_udp_nat_val, client_port) == 8, "cross-repo udp_val.client_port");
_Static_assert(__builtin_offsetof(struct xdns_udp_nat_val, orig_dst_port) == 10, "cross-repo udp_val.orig_dst_port");
_Static_assert(__builtin_offsetof(struct xdns_udp_nat_val, mapped_sport) == 12, "cross-repo udp_val.mapped_sport");
_Static_assert(__builtin_offsetof(struct xdns_udp_nat_val, pad) == 14, "cross-repo udp_val.pad");
_Static_assert(__builtin_offsetof(struct xdns_udp_nat_val, timestamp) == 16, "cross-repo udp_val.timestamp");
#endif
#endif

static int g_fec_out_cnt = 0;
static void fec_cnt_cb(void *user, const char *pkt, int len)
{
	(void)user;
	(void)pkt;
	(void)len;
	g_fec_out_cnt++;
}

static void pack_raw_fec(uint8_t *h, int parity, uint8_t idx,
			 uint16_t gid, uint16_t size, uint16_t olen)
{
	h[0] = (uint8_t)((FEC_VERSION << 4) | (parity ? 1 : 0));
	h[1] = idx;
	h[2] = (uint8_t)(gid >> 8);
	h[3] = (uint8_t)(gid & 0xff);
	h[4] = (uint8_t)(size >> 8);
	h[5] = (uint8_t)(size & 0xff);
	h[6] = (uint8_t)(olen >> 8);
	h[7] = (uint8_t)(olen & 0xff);
}

static void test_fec_hardening(void)
{
	struct fec_conn *c = fec_conn_new(4, 2, 256);
	assert(c != NULL);

	/* 1. Zero parity codec must succeed */
	struct fec_conn *c0 = fec_conn_new(4, 0, 256);
	assert(c0 != NULL);
	fec_conn_free(c0);

	/* 2. Short shards (size 0, 1 < FEC_LEN_PREFIX) rejected */
	uint8_t pkt[512];
	pack_raw_fec(pkt, 0, 0, 1, 0, 0);
	assert(fec_validate_hdr((const char *)pkt, 8, 4, 2, 256) < 0);
	fec_conn_decode(c, (const char *)pkt, 8, fec_cnt_cb, NULL);

	pack_raw_fec(pkt, 0, 0, 1, 1, 1);
	pkt[8] = 0x41;
	assert(fec_validate_hdr((const char *)pkt, 9, 4, 2, 256) < 0);
	fec_conn_decode(c, (const char *)pkt, 9, fec_cnt_cb, NULL);

	/* 3. Oversized shard (> FEC_LEN_PREFIX + cap) rejected */
	pack_raw_fec(pkt, 0, 0, 2, 300, 300);
	assert(fec_validate_hdr((const char *)pkt, 8 + 300, 4, 2, 256) < 0);
	fec_conn_decode(c, (const char *)pkt, 8 + 300, fec_cnt_cb, NULL);

	/* 4. Wrong parity/data idx rejected */
	pack_raw_fec(pkt, 0, 4, 3, 10, 10); /* data shard with parity idx */
	assert(fec_validate_hdr((const char *)pkt, 18, 4, 2, 256) < 0);
	fec_conn_decode(c, (const char *)pkt, 18, fec_cnt_cb, NULL);

	pack_raw_fec(pkt, 1, 1, 3, 10, 10); /* parity shard with data idx */
	assert(fec_validate_hdr((const char *)pkt, 18, 4, 2, 256) < 0);
	fec_conn_decode(c, (const char *)pkt, 18, fec_cnt_cb, NULL);

	/* 5. Parity shard with olen != size rejected (no 64KB OOB read) */
	memset(pkt, 0xAA, sizeof(pkt));
	pack_raw_fec(pkt, 1, 4, 4, 10, 60000);
	assert(fec_validate_hdr((const char *)pkt, 18, 4, 2, 256) < 0);
	fec_conn_decode(c, (const char *)pkt, 18, fec_cnt_cb, NULL);

	/* 6. grp_finish width check: data shard slen (200) > parity olen/slen (10) */
	g_fec_out_cnt = 0;
	memset(pkt, 0, sizeof(pkt));
	pack_raw_fec(pkt, 0, 0, 5, 200, 200);
	pkt[8] = 0; pkt[9] = 10;
	fec_conn_decode(c, (const char *)pkt, 8 + 200, fec_cnt_cb, NULL);
	pack_raw_fec(pkt, 0, 1, 5, 10, 10);
	pkt[8] = 0; pkt[9] = 8;
	fec_conn_decode(c, (const char *)pkt, 8 + 10, fec_cnt_cb, NULL);
	pack_raw_fec(pkt, 0, 2, 5, 10, 10);
	pkt[8] = 0; pkt[9] = 8;
	fec_conn_decode(c, (const char *)pkt, 8 + 10, fec_cnt_cb, NULL);
	pack_raw_fec(pkt, 1, 4, 5, 10, 10);
	fec_conn_decode(c, (const char *)pkt, 8 + 10, fec_cnt_cb, NULL);
	assert(g_fec_out_cnt == 3); /* data shards delivered, parity mismatch dropped safely */

	/* 7. Two parity shards with different widths (10 vs 100) rejected */
	pack_raw_fec(pkt, 0, 0, 6, 10, 10);
	pkt[8] = 0; pkt[9] = 8;
	fec_conn_decode(c, (const char *)pkt, 8 + 10, fec_cnt_cb, NULL);
	pack_raw_fec(pkt, 0, 1, 6, 10, 10);
	pkt[8] = 0; pkt[9] = 8;
	fec_conn_decode(c, (const char *)pkt, 8 + 10, fec_cnt_cb, NULL);
	pack_raw_fec(pkt, 1, 4, 6, 10, 10);
	fec_conn_decode(c, (const char *)pkt, 8 + 10, fec_cnt_cb, NULL);
	pack_raw_fec(pkt, 1, 5, 6, 100, 100);
	fec_conn_decode(c, (const char *)pkt, 8 + 100, fec_cnt_cb, NULL);

	fec_conn_free(c);

	/* 8. done==1 slot reclamation on TTL (check via 64+ groups or fec_conn_tick after TTL) */
	{
		struct fec_conn *enc = fec_conn_new(2, 1, 128);
		struct fec_conn *dec = fec_conn_new(2, 1, 128);
		assert(enc && dec);
		uint8_t d0[64], d1[64];
		memset(d0, 'A', sizeof(d0));
		memset(d1, 'B', sizeof(d1));
		/* Feed complete group directly via decode and check done==1 doesn't crash on dupes or tick */
		uint8_t s0[8 + 2 + 64], s1[8 + 2 + 64];
		pack_raw_fec(s0, 0, 0, 777, 66, 66);
		s0[8] = 0; s0[9] = 64; memcpy(s0 + 10, d0, 64);
		pack_raw_fec(s1, 0, 1, 777, 66, 66);
		s1[8] = 0; s1[9] = 64; memcpy(s1 + 10, d1, 64);
		g_fec_out_cnt = 0;
		fec_conn_decode(dec, (const char *)s0, sizeof(s0), fec_cnt_cb, NULL);
		fec_conn_decode(dec, (const char *)s1, sizeof(s1), fec_cnt_cb, NULL);
		assert(g_fec_out_cnt == 2);
		/* Duplicate within TTL must be ignored */
		fec_conn_decode(dec, (const char *)s0, sizeof(s0), fec_cnt_cb, NULL);
		assert(g_fec_out_cnt == 2);
		fec_conn_tick(dec, fec_cnt_cb, NULL);
		fec_conn_free(enc);
		fec_conn_free(dec);
	}

	printf("test_fec_hardening PASSED!\n");
}

static int g_oom_fail_after = -1;
static int g_oom_allocs = 0;

static void *test_oom_malloc(size_t sz)
{
	if (g_oom_fail_after >= 0 && g_oom_allocs >= g_oom_fail_after)
		return NULL;
	g_oom_allocs++;
	return malloc(sz);
}

static void test_oom_free(void *p)
{
	free(p);
}

static int dummy_kcp_output(const char *buf, int len, ikcpcb *kcp, void *user)
{
	(void)buf; (void)kcp; (void)user;
	return len;
}

static void test_ikcp_and_jwhash_safety(void)
{
	/* 1. ikcp_input oversized/negative len checks */
	ikcpcb *kcp = ikcp_create(0x12345678U, NULL);
	assert(kcp != NULL);
	kcp->output = dummy_kcp_output;

	uint8_t raw[64];
	memset(raw, 0, sizeof(raw));
	/* conv = 0x12345678 LE */
	raw[0] = 0x78; raw[1] = 0x56; raw[2] = 0x34; raw[3] = 0x12;
	raw[4] = IKCP_CMD_PUSH;
	raw[5] = 0;
	raw[6] = 32; raw[7] = 0;
	/* len = 0xffffffe0U */
	raw[20] = 0xe0; raw[21] = 0xff; raw[22] = 0xff; raw[23] = 0xff;
	assert(ikcp_input(kcp, (const char *)raw, 24) == -2);

	/* len = 0x80000000U */
	raw[20] = 0x00; raw[21] = 0x00; raw[22] = 0x00; raw[23] = 0x80;
	assert(ikcp_input(kcp, (const char *)raw, 24) == -2);

	/* len = 100 > remaining size 8 */
	raw[20] = 100; raw[21] = 0; raw[22] = 0; raw[23] = 0;
	assert(ikcp_input(kcp, (const char *)raw, 32) == -2);

	ikcp_release(kcp);

	/* 2. OOM safety in ikcp_send and ikcp_input (no abort/assert) */
	ikcp_allocator(test_oom_malloc, test_oom_free);
	g_oom_fail_after = -1;
	g_oom_allocs = 0;
	kcp = ikcp_create(42, NULL);
	assert(kcp != NULL);
	kcp->output = dummy_kcp_output;

	g_oom_fail_after = g_oom_allocs; /* fail next allocation */
	char big[4096];
	memset(big, 'Z', sizeof(big));
	assert(ikcp_send(kcp, big, sizeof(big)) == -2);
	assert(ikcp_waitsnd(kcp) == 0); /* rolled back cleanly */

	/* Fail segment alloc in ikcp_input */
	raw[0] = 42; raw[1] = 0; raw[2] = 0; raw[3] = 0;
	raw[4] = IKCP_CMD_PUSH;
	raw[20] = 4; raw[21] = 0; raw[22] = 0; raw[23] = 0;
	assert(ikcp_input(kcp, (const char *)raw, 28) == -4);
	assert(kcp->ackcount == 0); /* no ACK pushed for dropped packet */

	g_oom_fail_after = -1;
	ikcp_release(kcp);
	ikcp_allocator(NULL, NULL);

	/* 3. jwHash negative ints and NULL/0 checks */
	assert(create_hash(0) == NULL);
	jwHashTable *ht = create_hash(16);
	assert(ht != NULL);
	assert(add_int_by_int(ht, -1, 100) == HASHOK);
	assert(add_int_by_int(ht, LONG_MIN, 200) == HASHOK);
	assert(del_by_int(ht, -1) == HASHDELETED);
	assert(add_str_by_str(ht, NULL, "x") == HASHNOTFOUND);
	delete_hash(ht, NULL, HASHNUMERIC, HASHNUMERIC);

	printf("test_ikcp_and_jwhash_safety PASSED!\n");
}

static void test_tcp_auth_and_proto(uint32_t now)
{
	char buf[XKCP_MAX_HDR_LEN];
	char host_out[128];
	uint16_t port_out = 0;
	uint8_t ver = 0;
	const uint8_t *ts_ptr = NULL;
	const uint8_t *token = NULL;

	/* 1. Empty key and port == 0 rejected */
	assert(xkcp_auth_encode_header(buf, sizeof(buf), "127.0.0.1", 80, "", 1, now) < 0);
	assert(xkcp_auth_encode_header(buf, sizeof(buf), "127.0.0.1", 0, "k", 1, now) < 0);
	assert(xkcp_proto_encode_header(buf, sizeof(buf), "127.0.0.1", 0) < 0);

	/* 2. Valid header + INT32_MIN UB test + boundary window tests */
	int hlen = xkcp_auth_encode_header(buf, sizeof(buf), "127.0.0.1", 443, "secret-key", 99, now);
	assert(hlen > 0);
	assert(xkcp_proto_decode_header_ex(buf, (size_t)hlen, host_out, sizeof(host_out),
					   &port_out, &ver, &ts_ptr, &token) == hlen);
	assert(xkcp_auth_verify("secret-key", 99, host_out, port_out, ts_ptr, token, now) == 0);
	assert(xkcp_auth_verify("secret-key", 99, host_out, port_out, ts_ptr, token, now + XKCP_AUTH_WINDOW_SEC) == 0);
	assert(xkcp_auth_verify("secret-key", 99, host_out, port_out, ts_ptr, token, now + XKCP_AUTH_WINDOW_SEC + 1) < 0);
	assert(xkcp_auth_verify("secret-key", 99, host_out, port_out, ts_ptr, token, now - XKCP_AUTH_WINDOW_SEC) == 0);
	assert(xkcp_auth_verify("secret-key", 99, host_out, port_out, ts_ptr, token, now - XKCP_AUTH_WINDOW_SEC - 1) < 0);

	/* INT32_MIN delta: ts ^ 0x80000000 */
	uint32_t t_ub = now ^ 0x80000000U;
	int hlen_ub = xkcp_auth_encode_header(buf, sizeof(buf), "127.0.0.1", 443, "secret-key", 100, t_ub);
	assert(hlen_ub > 0);
	assert(xkcp_proto_decode_header_ex(buf, (size_t)hlen_ub, host_out, sizeof(host_out),
					   &port_out, &ver, &ts_ptr, &token) == hlen_ub);
	assert(xkcp_auth_verify("secret-key", 100, host_out, port_out, ts_ptr, token, now) < 0);

	/* 3. Truncated 'X'/'XK' < 5B prefix & invalid XK headers rejected */
	assert(xkcp_proto_decode_header_ex("X", 1, host_out, sizeof(host_out), &port_out, &ver, NULL, NULL) == -1);
	assert(xkcp_proto_decode_header_ex("XK", 2, host_out, sizeof(host_out), &port_out, &ver, NULL, NULL) == -1);
	assert(xkcp_proto_decode_header_ex("XK\x02", 3, host_out, sizeof(host_out), &port_out, &ver, NULL, NULL) == -1);
	assert(xkcp_proto_decode_header_ex("XK\x02\x01", 4, host_out, sizeof(host_out), &port_out, &ver, NULL, NULL) == -1);
	assert(xkcp_proto_decode_header_ex("GET / HTTP/1.1", 14, host_out, sizeof(host_out), &port_out, &ver, NULL, NULL) == 0);
}

static void test_replay_cache_eviction(struct xkcp_replay_cache *rc, uint32_t now)
{
	char buf[XKCP_MAX_HDR_LEN];
	char host_out[128];
	uint16_t port_out = 0;
	uint8_t ver = 0;
	const uint8_t *ts_ptr = NULL;
	const uint8_t *token = NULL;

	/* Re-encode fresh for conv=99 at now */
	int hlen = xkcp_auth_encode_header(buf, sizeof(buf), "127.0.0.1", 443, "secret-key", 99, now);
	assert(xkcp_proto_decode_header_ex(buf, (size_t)hlen, host_out, sizeof(host_out),
					   &port_out, &ver, &ts_ptr, &token) == hlen);
	assert(xkcp_auth_verify_replay(rc, "secret-key", 99, host_out, port_out, ts_ptr, token, now) == 0);
	assert(xkcp_auth_verify_replay(rc, "secret-key", 99, host_out, port_out, ts_ptr, token, now) < 0);

	/* Hold up to 2000 entries within a single 64s bucket without premature eviction */
	for (uint32_t i = 0; i < 2000; i++) {
		uint8_t tok[16];
		memset(tok, (int)(i & 0xff), sizeof(tok));
		tok[0] = (uint8_t)(i >> 8);
		assert(xkcp_replay_cache_check(rc, XKCP_REPLAY_TCP_CONNECT, i + 1000, now, tok, now) == 0);
	}
	/* Both earliest and latest entries in the bucket are still blocked */
	{
		uint8_t tok0[16];
		memset(tok0, 0, sizeof(tok0));
		assert(xkcp_replay_cache_check(rc, XKCP_REPLAY_TCP_CONNECT, 1000, now, tok0, now) < 0);

		uint8_t tok_last[16];
		memset(tok_last, (int)(1999 & 0xff), sizeof(tok_last));
		tok_last[0] = (uint8_t)(1999 >> 8);
		assert(xkcp_replay_cache_check(rc, XKCP_REPLAY_TCP_CONNECT, 1999 + 1000, now, tok_last, now) < 0);
	}

	/* Overflow bucket (>2048 entries) cleanly */
	for (uint32_t i = 2000; i < 2300; i++) {
		uint8_t tok[16];
		memset(tok, (int)(i & 0xff), sizeof(tok));
		tok[0] = (uint8_t)(i >> 8);
		assert(xkcp_replay_cache_check(rc, XKCP_REPLAY_TCP_CONNECT, i + 1000, now, tok, now) == 0);
	}
	{
		uint8_t tok[16];
		memset(tok, (int)(2299 & 0xff), sizeof(tok));
		tok[0] = (uint8_t)(2299 >> 8);
		assert(xkcp_replay_cache_check(rc, XKCP_REPLAY_TCP_CONNECT, 2299 + 1000, now, tok, now) < 0);
	}
}

static void test_udp_v2_auth_and_replay(struct xkcp_replay_cache *rc)
{
	char ubuf[512];
	char ubuf2[512];
	char host_out[128];
	const char *ukey = "udp-secret-key";
	const char *pld = "HELLO_UDP_V2";
	uint32_t sid = 0;
	uint16_t port_out = 0;
	const char *dpld = NULL;
	size_t dlen = 0;

	/* Empty key and port == 0 rejected */
	assert(xkcp_udp_encode_req(ubuf, sizeof(ubuf), 55, "8.8.8.8", 53, "", pld, strlen(pld)) < 0);
	assert(xkcp_udp_encode_req(ubuf, sizeof(ubuf), 55, "8.8.8.8", 0, ukey, pld, strlen(pld)) < 0);
	assert(xkcp_udp_encode_resp_v2(ubuf, sizeof(ubuf), 55, "", pld, strlen(pld)) < 0);

	/* v2 request encode & decode */
	int elen = xkcp_udp_encode_req(ubuf, sizeof(ubuf), 55, "2001:db8::1", 53, ukey, pld, strlen(pld));
	assert(elen > 0);
	assert((uint8_t)ubuf[2] == XKCP_UDP_VER_V2);
	assert(xkcp_udp_is_req_pkt(ubuf, elen));

	/* Legacy v1 packet version (0x01) must always be rejected */
	ubuf[2] = 0x01;
	assert(!xkcp_udp_is_req_pkt(ubuf, elen));
	assert(xkcp_udp_decode_req_ex(ubuf, (size_t)elen, &sid, host_out, sizeof(host_out),
				      &port_out, ukey, rc, &dpld, &dlen) < 0);
	ubuf[2] = XKCP_UDP_VER_V2;

	/* Payload tamper must fail */
	ubuf[elen - 1] ^= 0x01;
	assert(xkcp_udp_decode_req_ex(ubuf, (size_t)elen, &sid, host_out, sizeof(host_out),
				      &port_out, ukey, rc, &dpld, &dlen) < 0);
	ubuf[elen - 1] ^= 0x01;

	/* First decode succeeds, replay fails */
	assert(xkcp_udp_decode_req_ex(ubuf, (size_t)elen, &sid, host_out, sizeof(host_out),
				      &port_out, ukey, rc, &dpld, &dlen) == 0);
	assert(sid == 55);
	assert(port_out == 53);
	assert(strcmp(host_out, "2001:db8::1") == 0);
	assert(dlen == strlen(pld));
	assert(memcmp(dpld, pld, dlen) == 0);
	assert(xkcp_udp_decode_req_ex(ubuf, (size_t)elen, &sid, host_out, sizeof(host_out),
				      &port_out, ukey, rc, &dpld, &dlen) < 0);

	/* Two identical payloads in same second must both succeed (distinct nonces) */
	int elen2 = xkcp_udp_encode_req(ubuf2, sizeof(ubuf2), 55, "8.8.8.8", 53, ukey, pld, strlen(pld));
	int elen3 = xkcp_udp_encode_req(ubuf, sizeof(ubuf), 55, "8.8.8.8", 53, ukey, pld, strlen(pld));
	assert(elen2 > 0);
	assert(elen3 > 0);
	assert(xkcp_udp_decode_req_ex(ubuf2, (size_t)elen2, &sid, host_out, sizeof(host_out),
				      &port_out, ukey, rc, &dpld, &dlen) == 0);
	assert(xkcp_udp_decode_req_ex(ubuf, (size_t)elen3, &sid, host_out, sizeof(host_out),
				      &port_out, ukey, rc, &dpld, &dlen) == 0);

	/* v2 response encode, v1 rejection, tamper, wrong key, replay */
	elen = xkcp_udp_encode_resp_v2(ubuf, sizeof(ubuf), 55, ukey, pld, strlen(pld));
	assert(elen > 0);
	assert((uint8_t)ubuf[2] == XKCP_UDP_VER_V2);
	assert(xkcp_udp_is_resp_pkt(ubuf, elen));
	ubuf[2] = 0x01;
	assert(!xkcp_udp_is_resp_pkt(ubuf, elen));
	assert(xkcp_udp_decode_resp_ex(ubuf, (size_t)elen, &sid, ukey, rc, &dpld, &dlen) < 0);
	ubuf[2] = XKCP_UDP_VER_V2;
	ubuf[elen - 1] ^= 0x02;
	assert(xkcp_udp_decode_resp_ex(ubuf, (size_t)elen, &sid, ukey, rc, &dpld, &dlen) < 0);
	ubuf[elen - 1] ^= 0x02;
	assert(xkcp_udp_decode_resp_ex(ubuf, (size_t)elen, &sid, "bad-key", rc, &dpld, &dlen) < 0);
	assert(xkcp_udp_decode_resp_ex(ubuf, (size_t)elen, &sid, ukey, rc, &dpld, &dlen) == 0);
	assert(sid == 55);
	assert(dlen == strlen(pld));
	assert(memcmp(dpld, pld, dlen) == 0);
	assert(xkcp_udp_decode_resp_ex(ubuf, (size_t)elen, &sid, ukey, rc, &dpld, &dlen) < 0);
}

static void test_auth_replay_and_proto(void)
{
	uint32_t now = 1700000000U;

	test_tcp_auth_and_proto(now);

	struct xkcp_replay_cache *rc = xkcp_replay_cache_new();
	assert(rc != NULL);
	test_replay_cache_eviction(rc, now);
	test_udp_v2_auth_and_replay(rc);
	xkcp_replay_cache_free(rc);

	printf("test_auth_replay_and_proto PASSED!\n");
}

static void test_config_and_get_iface_ip(void)
{
	/* 1. [global] must NOT infer proxy_type="redir" into child [[tunnel]] */
	char toml_path[] = "/tmp/test_xkcp_sec_XXXXXX";
	int tfd = mkstemp(toml_path);
	assert(tfd >= 0);
	FILE *fp = fdopen(tfd, "w");
	assert(fp != NULL);
	fprintf(fp,
		"[global]\n"
		"remote_addr = \"127.0.0.1\"\n"
		"remote_port = 9089\n"
		"key = \"k\"\n"
		"\n"
		"[[tunnel]]\n"
		"name = \"web_forward\"\n"
		"local_port = 9088\n"
		"target_addr = \"127.0.0.1\"\n"
		"target_port = 80\n"
		"\n"
		"[[tunnel]]\n"
		"name = \"dns_udp\"\n"
		"proto = \"udp\"\n"
		"local_port = 5353\n"
		"target_addr = \"8.8.8.8\"\n"
		"target_port = 53\n"
		"\n"
		"[[tunnel]]\n"
		"name = \"udp_redir\"\n"
		"proto = \"udp\"\n"
		"proxy_type = \"redir\"\n"
		"local_port = 5354\n"
		"\n"
		"[[tunnel]]\n"
		"name = \"redir_tcp\"\n"
		"local_port = 12345\n"
		"\n"
		"[[tunnel]]\n"
		"name = \"legacy_tun\"\n"
		"local_port = 12346\n"
		"allow_legacy_unauth = true\n"
	);
	fclose(fp);

	config_init();
	assert(xkcp_parse_param(toml_path) == 0);
	struct xkcp_config *cfg = xkcp_get_config();
	assert(cfg->param.proxy_type == NULL);
	assert(cfg->param.allow_legacy_unauth == 0);
	assert(cfg->num_tunnels == 5);

	assert(strcmp(cfg->tunnels[0].proxy_type, "forward") == 0 && cfg->tunnels[0].dynamic_target == 1);
	assert(strcmp(cfg->tunnels[1].proxy_type, "forward") == 0 && cfg->tunnels[1].dynamic_target == 1);
	assert(strcmp(cfg->tunnels[2].proxy_type, "redir") == 0 && cfg->tunnels[2].dynamic_target == 1);
	assert(strcmp(cfg->tunnels[3].proxy_type, "redir") == 0 && cfg->tunnels[3].dynamic_target == 1);
	assert(cfg->tunnels[4].allow_legacy_unauth == 1);

	xkcp_free_config();
	remove(toml_path);

	/* Verify unified 'redir' mode: deprecated UDP proxy_type="transparent" corrects to "forward" */
	{
		char tr_path[] = "/tmp/test_xkcp_tr_XXXXXX";
		int trfd = mkstemp(tr_path);
		assert(trfd >= 0);
		FILE *trfp = fdopen(trfd, "w");
		assert(trfp != NULL);
		fprintf(trfp,
			"[[tunnel]]\n"
			"name = \"udp_bad_mode\"\n"
			"proto = \"udp\"\n"
			"proxy_type = \"transparent\"\n"
			"local_port = 5355\n"
		);
		fclose(trfp);
		config_init();
		assert(xkcp_parse_param(tr_path) == 0);
		cfg = xkcp_get_config();
		assert(cfg->num_tunnels == 1);
		assert(strcmp(cfg->tunnels[0].proxy_type, "forward") == 0);
		assert(cfg->tunnels[0].dynamic_target == 0);
		xkcp_free_config();
		remove(tr_path);
	}

	/* Verify explicit [global] dynamic_target inheritance & child alias overrides (target_host / socks5_proxy) */
	{
		char inh_path[] = "/tmp/test_xkcp_inh_XXXXXX";
		int ihfd = mkstemp(inh_path);
		assert(ihfd >= 0);
		FILE *ihfp = fdopen(ihfd, "w");
		assert(ihfp != NULL);
		fprintf(ihfp,
			"[global]\n"
			"dynamic_target = false\n"
			"target_addr = \"10.0.0.1\"\n"
			"egress_proxy = \"127.0.0.1:1080\"\n"
			"\n"
			"[[tunnel]]\n"
			"name = \"inherit_dt_off\"\n"
			"local_port = 9100\n"
			"target_host = \"10.0.0.2\"\n"
			"target_port = 8080\n"
			"socks5_proxy = \"127.0.0.1:1081\"\n"
			"\n"
			"[[tunnel]]\n"
			"name = \"override_dt_on\"\n"
			"local_port = 9101\n"
			"target_port = 8081\n"
			"dynamic_target = true\n"
		);
		fclose(ihfp);
		config_init();
		assert(xkcp_parse_param(inh_path) == 0);
		cfg = xkcp_get_config();
		assert(cfg->num_tunnels == 2);
		assert(cfg->tunnels[0].dynamic_target == 0);
		assert(strcmp(cfg->tunnels[0].target_addr, "10.0.0.2") == 0);
		assert(strcmp(cfg->tunnels[0].egress_proxy, "127.0.0.1:1081") == 0);
		assert(cfg->tunnels[1].dynamic_target == 1);
		assert(strcmp(cfg->tunnels[1].target_addr, "10.0.0.1") == 0);
		assert(strcmp(cfg->tunnels[1].egress_proxy, "127.0.0.1:1080") == 0);
		xkcp_free_config();
		remove(inh_path);
	}

	/* Verify single-tunnel [global] (without [[tunnel]]) preserves explicit dynamic_target = false */
	{
		char sg_path[] = "/tmp/test_xkcp_sg_XXXXXX";
		int sgfd = mkstemp(sg_path);
		assert(sgfd >= 0);
		FILE *sgfp = fdopen(sgfd, "w");
		assert(sgfp != NULL);
		fprintf(sgfp,
			"[global]\n"
			"local_port = 9102\n"
			"remote_addr = \"127.0.0.1\"\n"
			"remote_port = 9089\n"
			"target_port = 8080\n"
			"dynamic_target = false\n"
		);
		fclose(sgfp);
		config_init();
		assert(xkcp_parse_param(sg_path) == 0);
		cfg = xkcp_get_config();
		assert(cfg->num_tunnels == 1 && cfg->tunnels == NULL);
		assert(cfg->param.dynamic_target == 0);
		assert(strcmp(cfg->param.proxy_type, "forward") == 0);
		xkcp_free_config();
		remove(sg_path);
	}

	/* 2. get_iface_ip returns NULL for nonexistent named iface / IPv6 literal, 0.0.0.0 only for empty/any/0.0.0.0 */
	char *ip;
	ip = get_iface_ip(NULL); assert(ip && strcmp(ip, "0.0.0.0") == 0); free(ip);
	ip = get_iface_ip(""); assert(ip && strcmp(ip, "0.0.0.0") == 0); free(ip);
	ip = get_iface_ip("any"); assert(ip && strcmp(ip, "0.0.0.0") == 0); free(ip);
	ip = get_iface_ip("0.0.0.0"); assert(ip && strcmp(ip, "0.0.0.0") == 0); free(ip);
	ip = get_iface_ip("127.0.0.1"); assert(ip && strcmp(ip, "127.0.0.1") == 0); free(ip);
	assert(get_iface_ip("nonexistent_if_999") == NULL);
	assert(get_iface_ip("::1") == NULL);

	printf("test_config_and_get_iface_ip PASSED!\n");
}

static int g_connect_called = 0;
static int dummy_connect_target(struct xkcp_task *task, const char *host, uint16_t port)
{
	(void)host; (void)port;
	g_connect_called++;
	task->egress_state = XKCP_EGRESS_S5_CONNECTING;
	return 0;
}

static struct xkcp_task *make_test_server_task(struct xkcp_tunnel *tunnel, uint32_t conv)
{
	struct xkcp_proxy_param *p = calloc(1, sizeof(*p));
	assert(p != NULL);
	p->xkcpfd = -1;
	p->tunnel = tunnel;
	p->sockaddr.sin_family = AF_INET;
	p->sockaddr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	p->sockaddr.sin_port = htons(12345);

	ikcpcb *kcp = ikcp_create(conv, p);
	assert(kcp != NULL);
	kcp->output = dummy_kcp_output;

	struct xkcp_task *task = calloc(1, sizeof(*task));
	assert(task != NULL);
	task->kcp = kcp;
	task->sockaddr = &p->sockaddr;
	task->user_owned = 1;
	task->conv = conv;
	task->tunnel = tunnel;
	task->handshake_done = 0;
	task->last_active = iclock();
	task->last_recv = task->last_active;
	task->last_keepalive = task->last_active;
	add_task_tail(task, &tunnel->client_task_list);
	return task;
}

static void feed_kcp_msg(struct xkcp_task *task, const char *data, int len)
{
	/* Create peer kcp with same conv and send data into task->kcp */
	ikcpcb *peer = ikcp_create(task->conv, NULL);
	assert(peer != NULL);
	/* Capture peer output via small helper */
	assert(ikcp_send(peer, data, len) == 0);
	/* Encode single segment manually for immediate deterministic feed */
	ikcp_release(peer);

	char pkt[65536];
	assert(len >= 0 && len <= 60000);
	/* Build 24-byte KCP header (LE) + data */
	uint32_t conv = task->conv;
	uint32_t sn = task->kcp->rcv_nxt;
	memset(pkt, 0, 24);
	pkt[0] = (char)(conv & 0xff);
	pkt[1] = (char)((conv >> 8) & 0xff);
	pkt[2] = (char)((conv >> 16) & 0xff);
	pkt[3] = (char)((conv >> 24) & 0xff);
	pkt[4] = IKCP_CMD_PUSH;
	pkt[5] = 0;
	pkt[6] = 32; pkt[7] = 0;
	pkt[12] = (char)(sn & 0xff);
	pkt[13] = (char)((sn >> 8) & 0xff);
	pkt[14] = (char)((sn >> 16) & 0xff);
	pkt[15] = (char)((sn >> 24) & 0xff);
	pkt[20] = (char)((uint32_t)len & 0xff);
	pkt[21] = (char)(((uint32_t)len >> 8) & 0xff);
	pkt[22] = (char)(((uint32_t)len >> 16) & 0xff);
	pkt[23] = (char)(((uint32_t)len >> 24) & 0xff);
	if (len > 0)
		memcpy(pkt + 24, data, (size_t)len);
	assert(ikcp_input(task->kcp, pkt, 24 + len) == 0);
}

static void test_server_forward_data_hardening(void)
{
	struct xkcp_tunnel tunnel;
	memset(&tunnel, 0, sizeof(tunnel));
	snprintf(tunnel.name, sizeof(tunnel.name), "test_srv");
	xkcp_param_init(&tunnel.param);
	free(tunnel.param.key);
	tunnel.param.key = strdup("secret-key");
	free(tunnel.param.remote_addr);
	tunnel.param.remote_addr = strdup("127.0.0.1");
	tunnel.param.remote_port = 8080;
	tunnel.param.allow_legacy_unauth = 0;
	tunnel.connect_target = dummy_connect_target;
	tunnel.replay_cache = xkcp_replay_cache_new();
	iqueue_init(&tunnel.client_task_list);

	/* 1. Pre-handshake XKCP_NOP_SIGNAL must be ignored and not refresh last_active */
	struct xkcp_task *t = make_test_server_task(&tunnel, 101);
	t->last_active = 1000;
	feed_kcp_msg(t, XKCP_NOP_SIGNAL, XKCP_NOP_SIGNAL_LEN);
	assert(xkcp_forward_data(t) == 1);
	assert(t->handshake_done == 0);
	assert(t->last_active == 1000);
	assert(g_connect_called == 0);
	assert(xkcp_forward_close_session(t) == 0);

	/* 2. Non-dynamic raw payload with static backend configured MUST be rejected when allow_legacy_unauth == 0 */
	t = make_test_server_task(&tunnel, 102);
	feed_kcp_msg(t, "GET / HTTP/1.1\r\n", 16);
	assert(xkcp_forward_data(t) == 0); /* closed */
	assert(g_connect_called == 0);

	/* 3. Truncated 'XK\x02\x01' (<5B) MUST be rejected even when allow_legacy_unauth == 1 */
	tunnel.param.allow_legacy_unauth = 1;
	t = make_test_server_task(&tunnel, 103);
	feed_kcp_msg(t, "XK\x02\x01", 4);
	assert(xkcp_forward_data(t) == 0); /* closed */
	assert(g_connect_called == 0);

	/* 4. Valid v2 handshake + pending_buf backpressure cap > 4MB */
	tunnel.param.allow_legacy_unauth = 0;
	t = make_test_server_task(&tunnel, 104);
	char hdr[XKCP_MAX_HDR_LEN];
	int hlen = xkcp_auth_encode_header(hdr, sizeof(hdr), "127.0.0.1", 8080,
					   "secret-key", 104, (uint32_t)time(NULL));
	assert(hlen > 0);
	feed_kcp_msg(t, hdr, hlen);
	assert(xkcp_forward_data(t) == 1);
	assert(t->handshake_done == 1);
	assert(g_connect_called == 1);

	/* Replay of exact same conv=104 token on a new task MUST fail */
	struct xkcp_task *t_rep = make_test_server_task(&tunnel, 104);
	feed_kcp_msg(t_rep, hdr, hlen);
	assert(xkcp_forward_data(t_rep) == 0);
	assert(g_connect_called == 1);

	/* Pending buffer backpressure > 4MB stops consuming from KCP */
	t->pending_buf = evbuffer_new();
	assert(t->pending_buf != NULL);
	char chunk[4096];
	memset(chunk, 'X', sizeof(chunk));
	for (int i = 0; i < 1025; i++)
		evbuffer_add(t->pending_buf, chunk, sizeof(chunk)); /* > 4MB */
	feed_kcp_msg(t, "MORE_DATA", 9);
	assert(xkcp_forward_data(t) == 1);
	assert(ikcp_peeksize(t->kcp) == 9); /* still in KCP queue due to backpressure */

	assert(xkcp_forward_close_session(t) == 0);
	assert(tunnel.server_session_count == 0);
	assert(tunnel.server_unauth_count == 0);

	/* 5. Static TCP port-forwarding v2 HMAC header (port==0) falls back to server remote_addr:remote_port */
	{
		struct xkcp_task *ts = make_test_server_task(&tunnel, 205);
		int shlen = xkcp_auth_encode_static_header(hdr, sizeof(hdr),
							   "secret-key", 205, (uint32_t)time(NULL));
		assert(shlen > 0);
		feed_kcp_msg(ts, hdr, shlen);
		int prev_conn = g_connect_called;
		assert(xkcp_forward_data(ts) == 1);
		assert(ts->handshake_done == 1);
		assert(g_connect_called == prev_conn + 1);
		assert(strcmp(ts->target_host, "127.0.0.1") == 0 && ts->target_port == 8080);
		assert(xkcp_forward_close_session(ts) == 0);

		/* Replay of static header MUST fail */
		struct xkcp_task *ts_rep = make_test_server_task(&tunnel, 205);
		feed_kcp_msg(ts_rep, hdr, shlen);
		assert(xkcp_forward_data(ts_rep) == 0);
		assert(g_connect_called == prev_conn + 1);

		/* Wrong key static header MUST fail */
		struct xkcp_task *ts_bad = make_test_server_task(&tunnel, 206);
		int badlen = xkcp_auth_encode_static_header(hdr, sizeof(hdr),
							    "wrong-key", 206, (uint32_t)time(NULL));
		assert(badlen > 0);
		feed_kcp_msg(ts_bad, hdr, badlen);
		assert(xkcp_forward_data(ts_bad) == 0);
		assert(g_connect_called == prev_conn + 1);

		/* Static header when server has remote_port==0 MUST fail cleanly */
		tunnel.param.remote_port = 0;
		struct xkcp_task *ts_noback = make_test_server_task(&tunnel, 207);
		int nblen = xkcp_auth_encode_static_header(hdr, sizeof(hdr),
							   "secret-key", 207, (uint32_t)time(NULL));
		assert(nblen > 0);
		feed_kcp_msg(ts_noback, hdr, nblen);
		assert(xkcp_forward_data(ts_noback) == 0);
		tunnel.param.remote_port = 8080;
	}

	xkcp_replay_cache_free(tunnel.replay_cache);
	xkcp_param_free(&tunnel.param);
	xkcp_cleanup_udp_queue();
	printf("test_server_forward_data_hardening PASSED!\n");
}

static void test_deadlink_bpf_cache_and_demux(void)
{
	/* 1. Default dead_link == 50 & immediate kcp->state == (IUINT32)-1 teardown */
	struct xkcp_param p;
	xkcp_param_init(&p);
	assert(p.dead_link == 50);

	/* 2. Deep clone independence for proto = "both" */
	free(p.proto);
	p.proto = strdup("both");
	p.name = strdup("dual_tun");
	struct xkcp_param c1, c2;
	xkcp_param_clone(&c1, &p);
	xkcp_param_clone(&c2, &p);
	free(c1.proto); c1.proto = strdup("tcp");
	free(c2.proto); c2.proto = strdup("udp");
	xkcp_param_free(&p);
	assert(strcmp(c1.proto, "tcp") == 0 && strcmp(c1.name, "dual_tun") == 0);
	assert(strcmp(c2.proto, "udp") == 0 && strcmp(c2.name, "dual_tun") == 0);
	xkcp_param_free(&c1);
	xkcp_param_free(&c2);

	/* 3. Dead-link xmit_limit & 30s silent-peer teardown in xkcp_update_task_list */
	struct xkcp_tunnel tunnel;
	memset(&tunnel, 0, sizeof(tunnel));
	snprintf(tunnel.name, sizeof(tunnel.name), "deadlink_tun");
	xkcp_param_init(&tunnel.param);
	iqueue_init(&tunnel.client_task_list);

	struct xkcp_task *td = make_test_server_task(&tunnel, 301);
	td->user_owned = 0; /* client-style ownership so puser freed manually after check */
	void *saved_user = td->kcp->user;
	td->kcp->state = (IUINT32)-1;
	xkcp_update_task_list(&tunnel.client_task_list, &tunnel.param);
	assert(iqueue_is_empty(&tunnel.client_task_list));
	free(saved_user);

	struct xkcp_task *tsilent = make_test_server_task(&tunnel, 302);
	tsilent->user_owned = 0;
	saved_user = tsilent->kcp->user;
	assert(ikcp_send(tsilent->kcp, "PING", 4) == 0);
	tsilent->last_recv = iclock() - 35000U; /* > 30000ms XKCP_DEAD_LINK_TIMEOUT_MS */
	xkcp_update_task_list(&tunnel.client_task_list, &tunnel.param);
	assert(iqueue_is_empty(&tunnel.client_task_list));
	free(saved_user);

	/* 4. 5s XKCP_UNAUTH_TIMEOUT_SEC reaping vs authenticated 60s retention */
	struct xkcp_task *tunauth = make_test_server_task(&tunnel, 303);
	struct xkcp_task *tauth = make_test_server_task(&tunnel, 304);
	tauth->handshake_done = 1;
	IUINT32 back6s = iclock() - 6000U;
	tunauth->last_active = back6s;
	tauth->last_active = back6s;
	xkcp_task_check_timeout_val(&tunnel.client_task_list, 60);
	assert(get_task_list_size(&tunnel.client_task_list) == 1);
	assert(xkcp_forward_close_session(tauth) == 0);
	xkcp_param_free(&tunnel.param);

	/* 5. 'XU' (0x5558) KCP conv demux safety */
	unsigned char kcp_pkt[32];
	memset(kcp_pkt, 0, sizeof(kcp_pkt));
	kcp_pkt[0] = 'X';
	kcp_pkt[1] = 'U';
	kcp_pkt[2] = 0x02; /* collides with XKCP_UDP_VER_2 byte offset! */
	uint8_t kcp_cmds[] = { IKCP_CMD_PUSH, IKCP_CMD_ACK, IKCP_CMD_WASK, IKCP_CMD_WINS };
	for (size_t i = 0; i < sizeof(kcp_cmds); i++) {
		kcp_pkt[3] = kcp_cmds[i];
		kcp_pkt[4] = kcp_cmds[i];
		assert(xkcp_udp_is_req_pkt((const char *)kcp_pkt, sizeof(kcp_pkt)) == 0);
		assert(xkcp_udp_is_resp_pkt((const char *)kcp_pkt, sizeof(kcp_pkt)) == 0);
	}

	/* 6. xkcp_bpf_map_lookup parameter & undersized buffer validation */
#ifdef __linux__
	struct xkcp_bpf_map_cache cache = {
		.fd = -1,
		.map_name = "nonexistent_xdns_test_map_99999",
		.key_size = 8,
		.min_val_size = 16,
		.max_val_size = 48,
	};
	uint64_t dummy_key = 1;
	unsigned char small_val[16];
	unsigned char full_val[48];
	assert(xkcp_bpf_map_lookup(NULL, &dummy_key, full_val, sizeof(full_val)) == -1);
	assert(xkcp_bpf_map_lookup(&cache, &dummy_key, small_val, sizeof(small_val)) == -1);
	assert(xkcp_bpf_map_lookup(&cache, &dummy_key, full_val, sizeof(full_val)) == -1);
	assert(cache.fd == -1);
#endif

	xkcp_cleanup_udp_queue();
	printf("test_deadlink_bpf_cache_and_demux PASSED!\n");
}

int main(void)
{
	test_fec_hardening();
	test_ikcp_and_jwhash_safety();
	test_auth_replay_and_proto();
	test_config_and_get_iface_ip();
	test_server_forward_data_hardening();
	test_deadlink_bpf_cache_and_demux();
	printf("All test_security suites PASSED!\n");
	return 0;
}
