/********************************************************************\
 * This program is free software; you can redistribute it and/or    *
 * modify it under the terms of the GNU General Public License as   *
 * published by the Free Software Foundation; either version 2 of   *
 * the License, or (at your option) any later version.              *
 *                                                                  *
 * This program is distributed in the hope that it will be useful,  *
 * but WITHOUT ANY WARRANTY; without even the implied warranty of   *
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the    *
 * GNU General Public License for more details.                     *
 *                                                                  *
\********************************************************************/

/** @file xkcp_auth.c
 *  @brief HMAC-SHA256 tunnel authentication for the dynamic gateway
 */

#include <string.h>
#include <stdlib.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/time.h>

#include "xkcp_auth.h"
#include "xkcp_proto.h"

/* "xkcp-auth-v2" || conv(4) || ts(4) || atype(1) || addr(<=256) || port(2) */
#define AUTH_MSG_MAX	300
/* "xkcp-udp-req-v2"(15) || sid(4) || ts(4) || nonce(4) || atype(1) || addr(<=256) || port(2) || sha256(32) */
#define UDP_AUTH_MSG_MAX 360

/* ---- SHA-256 (FIPS 180-4) -------------------------------------------- */

struct sha256_ctx {
	uint32_t h[8];
	uint64_t nbytes;
	uint8_t buf[64];
	size_t buflen;
};

static const uint32_t sha256_k[64] = {
	0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5,
	0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
	0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
	0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
	0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc,
	0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
	0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
	0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
	0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
	0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
	0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3,
	0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
	0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5,
	0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
	0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
	0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
};

static uint32_t ror32(uint32_t x, int n)
{
	return (x >> n) | (x << (32 - n));
}

static void sha256_init(struct sha256_ctx *c)
{
	c->h[0] = 0x6a09e667; c->h[1] = 0xbb67ae85;
	c->h[2] = 0x3c6ef372; c->h[3] = 0xa54ff53a;
	c->h[4] = 0x510e527f; c->h[5] = 0x9b05688c;
	c->h[6] = 0x1f83d9ab; c->h[7] = 0x5be0cd19;
	c->nbytes = 0;
	c->buflen = 0;
}

static void sha256_block(struct sha256_ctx *c, const uint8_t *p)
{
	uint32_t w[64];
	uint32_t a, b, cc, d, e, f, g, h;
	int i;

	for (i = 0; i < 16; i++)
		w[i] = ((uint32_t)p[i * 4] << 24) | ((uint32_t)p[i * 4 + 1] << 16) |
		       ((uint32_t)p[i * 4 + 2] << 8) | (uint32_t)p[i * 4 + 3];
	for (i = 16; i < 64; i++) {
		uint32_t s0 = ror32(w[i - 15], 7) ^ ror32(w[i - 15], 18) ^ (w[i - 15] >> 3);
		uint32_t s1 = ror32(w[i - 2], 17) ^ ror32(w[i - 2], 19) ^ (w[i - 2] >> 10);
		w[i] = w[i - 16] + s0 + w[i - 7] + s1;
	}

	a = c->h[0]; b = c->h[1]; cc = c->h[2]; d = c->h[3];
	e = c->h[4]; f = c->h[5]; g = c->h[6]; h = c->h[7];

	for (i = 0; i < 64; i++) {
		uint32_t S1 = ror32(e, 6) ^ ror32(e, 11) ^ ror32(e, 25);
		uint32_t ch = (e & f) ^ (~e & g);
		uint32_t t1 = h + S1 + ch + sha256_k[i] + w[i];
		uint32_t S0 = ror32(a, 2) ^ ror32(a, 13) ^ ror32(a, 22);
		uint32_t maj = (a & b) ^ (a & cc) ^ (b & cc);
		uint32_t t2 = S0 + maj;

		h = g; g = f; f = e; e = d + t1;
		d = cc; cc = b; b = a; a = t1 + t2;
	}

	c->h[0] += a; c->h[1] += b; c->h[2] += cc; c->h[3] += d;
	c->h[4] += e; c->h[5] += f; c->h[6] += g; c->h[7] += h;
}

static void sha256_update(struct sha256_ctx *c, const void *data, size_t len)
{
	const uint8_t *p = data;

	c->nbytes += len;
	if (c->buflen) {
		size_t take = 64 - c->buflen;
		if (take > len) take = len;
		memcpy(c->buf + c->buflen, p, take);
		c->buflen += take;
		p += take;
		len -= take;
		if (c->buflen == 64) {
			sha256_block(c, c->buf);
			c->buflen = 0;
		}
	}
	while (len >= 64) {
		sha256_block(c, p);
		p += 64;
		len -= 64;
	}
	if (len) {
		memcpy(c->buf, p, len);
		c->buflen = len;
	}
}

static void sha256_final(struct sha256_ctx *c, uint8_t out[32])
{
	uint64_t bits = c->nbytes * 8;
	uint8_t pad = 0x80;
	size_t i;

	sha256_update(c, &pad, 1);
	pad = 0;
	while (c->buflen != 56)
		sha256_update(c, &pad, 1);

	for (i = 0; i < 8; i++)
		c->buf[56 + i] = (uint8_t)(bits >> (56 - i * 8));
	sha256_block(c, c->buf);
	c->buflen = 0;

	for (i = 0; i < 8; i++) {
		out[i * 4] = (uint8_t)(c->h[i] >> 24);
		out[i * 4 + 1] = (uint8_t)(c->h[i] >> 16);
		out[i * 4 + 2] = (uint8_t)(c->h[i] >> 8);
		out[i * 4 + 3] = (uint8_t)c->h[i];
	}
}

static void hmac_sha256(const uint8_t *key, size_t key_len,
			const uint8_t *data, size_t data_len, uint8_t out[32])
{
	uint8_t k[64], ipad[64], opad[64], inner[32];
	struct sha256_ctx c;
	size_t i;

	memset(k, 0, sizeof(k));
	if (key_len > 64) {
		sha256_init(&c);
		sha256_update(&c, key, key_len);
		sha256_final(&c, k);
	} else if (key_len > 0) {
		memcpy(k, key, key_len);
	}

	for (i = 0; i < 64; i++) {
		ipad[i] = k[i] ^ 0x36;
		opad[i] = k[i] ^ 0x5c;
	}

	sha256_init(&c);
	sha256_update(&c, ipad, 64);
	sha256_update(&c, data, data_len);
	sha256_final(&c, inner);

	sha256_init(&c);
	sha256_update(&c, opad, 64);
	sha256_update(&c, inner, 32);
	sha256_final(&c, out);
}

/* ---- token construction / verification -------------------------------- */

static void put_le32(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8);
	p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
}

static uint32_t get_le32(const uint8_t *p)
{
	return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
	       ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

void xkcp_auth_sha256(const void *data, size_t len, uint8_t out[32])
{
	struct sha256_ctx c;

	sha256_init(&c);
	if (data && len > 0)
		sha256_update(&c, data, len);
	sha256_final(&c, out);
}

uint32_t xkcp_auth_nonce32(void)
{
	uint32_t v = 0;
	int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
	if (fd >= 0) {
		ssize_t n = read(fd, &v, sizeof(v));
		close(fd);
		if (n == (ssize_t)sizeof(v) && v != 0)
			return v;
	}
	{
		static uint32_t seq = 1;
		struct timeval tv;
		gettimeofday(&tv, NULL);
		v = (uint32_t)tv.tv_sec ^ ((uint32_t)tv.tv_usec << 11) ^
		    ((uint32_t)getpid() << 16) ^ (seq++ * 2654435761U);
		return v ? v : 1U;
	}
}

int xkcp_auth_ts_valid(uint32_t t, uint32_t now_sec)
{
	uint32_t fwd = now_sec - t;
	uint32_t bwd = t - now_sec;
	if (fwd > XKCP_AUTH_WINDOW_SEC && bwd > XKCP_AUTH_WINDOW_SEC)
		return -1;
	return 0;
}

int xkcp_auth_ct_cmp16(const uint8_t *a, const uint8_t *b)
{
	uint8_t d = 0;
	int i;

	if (!a || !b)
		return -1;
	for (i = 0; i < XKCP_AUTH_TOKEN_LEN; i++)
		d |= a[i] ^ b[i];
	return d != 0;
}

static int xkcp_auth_digest_internal(const char *key, uint32_t conv, uint32_t ts,
				     const char *host, uint16_t port,
				     int allow_static, uint8_t out[32])
{
	uint8_t msg[AUTH_MSG_MAX];
	uint8_t addr[XKCP_AUTH_ADDR_MAX];
	uint8_t atype = 0;
	int addr_len;
	size_t klen;
	size_t off;

	if (!key || key[0] == '\0' || !host || (!allow_static && port == 0) || !out)
		return -1;

	klen = strlen(key);
	memcpy(msg, "xkcp-auth-v2", 12);
	off = 12;
	put_le32(msg + off, conv); off += 4;
	put_le32(msg + off, ts); off += 4;

	addr_len = xkcp_proto_serialize_addr(host, addr, sizeof(addr), &atype);
	if (addr_len <= 0)
		return -1;
	msg[off++] = atype;
	memcpy(msg + off, addr, (size_t)addr_len);
	off += (size_t)addr_len;
	msg[off++] = (uint8_t)(port & 0xff);
	msg[off++] = (uint8_t)(port >> 8);

	hmac_sha256((const uint8_t *)key, klen, msg, off, out);
	return 0;
}

int xkcp_auth_digest(const char *key, uint32_t conv, uint32_t ts,
		     const char *host, uint16_t port, uint8_t out[32])
{
	return xkcp_auth_digest_internal(key, conv, ts, host, port, 0, out);
}

int xkcp_auth_udp_req_digest(const char *key, uint32_t session_id, uint32_t ts,
			     uint32_t nonce, const char *host, uint16_t port,
			     const void *payload, size_t payload_len,
			     uint8_t out[32])
{
	uint8_t msg[UDP_AUTH_MSG_MAX];
	uint8_t addr[XKCP_AUTH_ADDR_MAX];
	uint8_t pld_hash[32];
	uint8_t atype = 0;
	int addr_len;
	size_t klen;
	size_t off;

	if (!key || key[0] == '\0' || !host || port == 0 || !out)
		return -1;

	klen = strlen(key);
	xkcp_auth_sha256(payload, payload_len, pld_hash);

	memcpy(msg, "xkcp-udp-req-v2", 15);
	off = 15;
	put_le32(msg + off, session_id); off += 4;
	put_le32(msg + off, ts); off += 4;
	put_le32(msg + off, nonce); off += 4;

	addr_len = xkcp_proto_serialize_addr(host, addr, sizeof(addr), &atype);
	if (addr_len <= 0)
		return -1;
	if (off + 1 + (size_t)addr_len + 2 + 32 > sizeof(msg))
		return -1;
	msg[off++] = atype;
	memcpy(msg + off, addr, (size_t)addr_len);
	off += (size_t)addr_len;
	msg[off++] = (uint8_t)(port & 0xff);
	msg[off++] = (uint8_t)(port >> 8);
	memcpy(msg + off, pld_hash, 32);
	off += 32;

	hmac_sha256((const uint8_t *)key, klen, msg, off, out);
	return 0;
}

int xkcp_auth_udp_resp_digest(const char *key, uint32_t session_id, uint32_t ts,
			      uint32_t nonce, const void *payload,
			      size_t payload_len, uint8_t out[32])
{
	uint8_t msg[64];
	uint8_t pld_hash[32];
	size_t klen;
	size_t off;

	if (!key || key[0] == '\0' || !out)
		return -1;

	klen = strlen(key);
	xkcp_auth_sha256(payload, payload_len, pld_hash);

	memcpy(msg, "xkcp-udp-resp-v2", 16);
	off = 16;
	put_le32(msg + off, session_id); off += 4;
	put_le32(msg + off, ts); off += 4;
	put_le32(msg + off, nonce); off += 4;
	memcpy(msg + off, pld_hash, 32);
	off += 32;

	hmac_sha256((const uint8_t *)key, klen, msg, off, out);
	return 0;
}

int xkcp_auth_encode_header(char *buf, size_t buflen, const char *host,
			    uint16_t port, const char *key, uint32_t conv,
			    uint32_t now_sec)
{
	uint8_t digest[32];
	int n;
	size_t off;

	if (!buf || !key || key[0] == '\0' || !host || port == 0)
		return -1;

	n = xkcp_proto_encode_header(buf, buflen, host, port);
	if (n < 0)
		return -1;
	if ((size_t)n + XKCP_AUTH_TS_LEN + XKCP_AUTH_TOKEN_LEN > buflen)
		return -1;

	buf[2] = XKCP_PROTO_VER_2; /* CONNECT + auth */

	if (xkcp_auth_digest(key, conv, now_sec, host, port, digest) < 0)
		return -1;

	off = (size_t)n;
	put_le32((uint8_t *)buf + off, now_sec);
	off += XKCP_AUTH_TS_LEN;
	memcpy(buf + off, digest, XKCP_AUTH_TOKEN_LEN);
	off += XKCP_AUTH_TOKEN_LEN;

	return (int)off;
}

int xkcp_auth_encode_static_header(char *buf, size_t buflen, const char *key,
				   uint32_t conv, uint32_t now_sec)
{
	uint8_t digest[32];
	size_t hdr_len = sizeof(struct xkcp_hdr_prefix) + 4 + 2 +
			 XKCP_AUTH_TS_LEN + XKCP_AUTH_TOKEN_LEN;
	size_t off;

	if (!buf || !key || key[0] == '\0' || buflen < hdr_len)
		return -1;

	struct xkcp_hdr_prefix *hdr = (struct xkcp_hdr_prefix *)buf;
	hdr->magic[0] = XKCP_PROTO_MAGIC_0;
	hdr->magic[1] = XKCP_PROTO_MAGIC_1;
	hdr->ver = XKCP_PROTO_VER_2;
	hdr->cmd = XKCP_CMD_CONNECT;
	hdr->atype = XKCP_ATYPE_IPV4;

	off = sizeof(struct xkcp_hdr_prefix);
	memset(buf + off, 0, 6); /* 0.0.0.0 : 0 */
	off += 6;

	if (xkcp_auth_digest_internal(key, conv, now_sec, "0.0.0.0", 0, 1, digest) < 0)
		return -1;

	put_le32((uint8_t *)buf + off, now_sec);
	off += XKCP_AUTH_TS_LEN;
	memcpy(buf + off, digest, XKCP_AUTH_TOKEN_LEN);
	off += XKCP_AUTH_TOKEN_LEN;

	return (int)off;
}

static int xkcp_auth_verify_internal(const char *key, uint32_t conv,
				     const char *host, uint16_t port,
				     const uint8_t *ts, const uint8_t *token,
				     uint32_t now_sec, int allow_static)
{
	uint8_t digest[32];
	uint32_t t;

	if (!key || key[0] == '\0' || !host || (!allow_static && port == 0) || !ts || !token)
		return -1;

	t = get_le32(ts);
	if (xkcp_auth_ts_valid(t, now_sec) < 0)
		return -1;

	if (xkcp_auth_digest_internal(key, conv, t, host, port, allow_static, digest) < 0)
		return -1;

	return xkcp_auth_ct_cmp16(digest, token) ? -1 : 0;
}

int xkcp_auth_verify(const char *key, uint32_t conv, const char *host,
		     uint16_t port, const uint8_t *ts, const uint8_t *token,
		     uint32_t now_sec)
{
	return xkcp_auth_verify_internal(key, conv, host, port, ts, token, now_sec, 0);
}

/* ---- bounded time-bucket replay cache ---------------------------------- */

#define XKCP_REPLAY_BUCKET_SEC	64
#define XKCP_REPLAY_BUCKETS	32	/* 32 * 64 = 2048s > 1201s window */
#define XKCP_REPLAY_HASH_SLOTS	4096
#define XKCP_REPLAY_HASH_MASK	(XKCP_REPLAY_HASH_SLOTS - 1)
#define XKCP_REPLAY_BUCKET_CAP	2048

struct xkcp_replay_slot {
	uint32_t id;
	uint32_t ts;
	uint8_t  token[XKCP_AUTH_TOKEN_LEN];
	uint8_t  kind;
	uint8_t  used;
	uint16_t ring_pos;
};

struct xkcp_replay_bucket {
	uint32_t epoch;
	uint16_t count;
	uint16_t ring_head;
	uint8_t  initialized;
	uint16_t ring[XKCP_REPLAY_BUCKET_CAP];
	struct xkcp_replay_slot slots[XKCP_REPLAY_HASH_SLOTS];
};

struct xkcp_replay_cache {
	struct xkcp_replay_bucket buckets[XKCP_REPLAY_BUCKETS];
};

static uint16_t replay_slot_hash(uint8_t kind, uint32_t id, uint32_t ts,
				 const uint8_t token[XKCP_AUTH_TOKEN_LEN])
{
	uint32_t h = 2166136261U;
	int i;

	h = (h ^ kind) * 16777619U;
	h = (h ^ id) * 16777619U;
	h = (h ^ ts) * 16777619U;
	for (i = 0; i < XKCP_AUTH_TOKEN_LEN; i++)
		h = (h ^ token[i]) * 16777619U;
	return (uint16_t)(h & XKCP_REPLAY_HASH_MASK);
}

struct xkcp_replay_cache *xkcp_replay_cache_new(void)
{
	return calloc(1, sizeof(struct xkcp_replay_cache));
}

void xkcp_replay_cache_free(struct xkcp_replay_cache *rc)
{
	free(rc);
}

void xkcp_replay_cache_reset(struct xkcp_replay_cache *rc)
{
	if (rc)
		memset(rc, 0, sizeof(*rc));
}

static int replay_bucket_find_slot(const struct xkcp_replay_bucket *b,
				   uint8_t kind, uint32_t id, uint32_t ts,
				   const uint8_t token[XKCP_AUTH_TOKEN_LEN],
				   uint16_t *slot_out)
{
	uint16_t idx = replay_slot_hash(kind, id, ts, token);
	size_t probes;

	for (probes = 0; probes < XKCP_REPLAY_HASH_SLOTS; probes++) {
		const struct xkcp_replay_slot *s = &b->slots[idx];
		if (!s->used) {
			*slot_out = idx;
			return 0;
		}
		if (s->kind == kind && s->id == id && s->ts == ts &&
		    memcmp(s->token, token, XKCP_AUTH_TOKEN_LEN) == 0)
			return -1; /* Replay */
		idx = (uint16_t)((idx + 1) & XKCP_REPLAY_HASH_MASK);
	}
	*slot_out = idx;
	return 0;
}

static void replay_bucket_evict_oldest(struct xkcp_replay_bucket *b)
{
	/* Evict FIFO-oldest entry using backward-shift deletion */
	uint16_t hole = b->ring[b->ring_head];
	uint16_t cur = (uint16_t)((hole + 1) & XKCP_REPLAY_HASH_MASK);

	b->ring_head = (uint16_t)((b->ring_head + 1) % XKCP_REPLAY_BUCKET_CAP);
	while (b->slots[cur].used) {
		uint16_t home = replay_slot_hash(b->slots[cur].kind,
						 b->slots[cur].id,
						 b->slots[cur].ts,
						 b->slots[cur].token);
		if (((uint16_t)(cur - home) & XKCP_REPLAY_HASH_MASK) >=
		    ((uint16_t)(cur - hole) & XKCP_REPLAY_HASH_MASK)) {
			b->slots[hole] = b->slots[cur];
			b->ring[b->slots[hole].ring_pos] = hole;
			hole = cur;
		}
		cur = (uint16_t)((cur + 1) & XKCP_REPLAY_HASH_MASK);
	}
	b->slots[hole].used = 0;
	b->count--;
}

int xkcp_replay_cache_check(struct xkcp_replay_cache *rc,
			    uint8_t kind, uint32_t id, uint32_t ts,
			    const uint8_t token[XKCP_AUTH_TOKEN_LEN],
			    uint32_t now_sec)
{
	uint32_t epoch, bidx;
	struct xkcp_replay_bucket *b;
	uint16_t idx = 0, rpos;

	if (!rc || !token)
		return -1;
	if (xkcp_auth_ts_valid(ts, now_sec) < 0)
		return -1;

	epoch = ts / XKCP_REPLAY_BUCKET_SEC;
	bidx = epoch % XKCP_REPLAY_BUCKETS;
	b = &rc->buckets[bidx];

	if (!b->initialized || b->epoch != epoch) {
		memset(b, 0, sizeof(*b));
		b->initialized = 1;
		b->epoch = epoch;
	}

	if (replay_bucket_find_slot(b, kind, id, ts, token, &idx) < 0)
		return -1;

	if (b->count >= XKCP_REPLAY_BUCKET_CAP) {
		replay_bucket_evict_oldest(b);
		/* Recompute insert slot in case backward shift freed an earlier slot */
		idx = replay_slot_hash(kind, id, ts, token);
		while (b->slots[idx].used)
			idx = (uint16_t)((idx + 1) & XKCP_REPLAY_HASH_MASK);
	}

	rpos = (uint16_t)((b->ring_head + b->count) % XKCP_REPLAY_BUCKET_CAP);
	b->slots[idx].kind = kind;
	b->slots[idx].id = id;
	b->slots[idx].ts = ts;
	memcpy(b->slots[idx].token, token, XKCP_AUTH_TOKEN_LEN);
	b->slots[idx].used = 1;
	b->slots[idx].ring_pos = rpos;
	b->ring[rpos] = idx;
	b->count++;

	return 0;
}

int xkcp_auth_verify_replay_ex(struct xkcp_replay_cache *rc,
			       const char *key, uint32_t conv, const char *host,
			       uint16_t port, const uint8_t *ts,
			       const uint8_t *token, uint32_t now_sec,
			       int allow_static)
{
	if (xkcp_auth_verify_internal(key, conv, host, port, ts, token,
				      now_sec, allow_static) < 0)
		return -1;
	if (rc && xkcp_replay_cache_check(rc, XKCP_REPLAY_TCP_CONNECT, conv,
					  get_le32(ts), token, now_sec) < 0)
		return -1;
	return 0;
}

int xkcp_auth_verify_replay(struct xkcp_replay_cache *rc,
			    const char *key, uint32_t conv, const char *host,
			    uint16_t port, const uint8_t *ts,
			    const uint8_t *token, uint32_t now_sec)
{
	return xkcp_auth_verify_replay_ex(rc, key, conv, host, port, ts, token,
					  now_sec, 0);
}
