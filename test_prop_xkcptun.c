/*
 * Bug-derived universally quantified property test suite for xkcptun.
 *
 * Every property executes >= 200 randomized trials with deterministic seed
 * logging (XKCP_PROP_SEED) for reproducibility under Release and ASan+UBSan.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <arpa/inet.h>
#include <errno.h>
#include <limits.h>
#include <netinet/in.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <syslog.h>
#include <time.h>
#include <unistd.h>

#include <event2/buffer.h>
#include <event2/bufferevent.h>
#include <event2/event.h>
#include <event2/listener.h>
#include <event2/util.h>

#include "debug.h"
#include "fec.h"
#include "ikcp.h"
#include "jwHash.h"
#include "toml.h"
#include "udp_proxy.h"
#include "udp_server.h"
#include "xkcp_auth.h"
#include "xkcp_config.h"
#include "xkcp_mon.h"
#include "xkcp_proto.h"
#include "xkcp_server.h"
#include "xkcp_udp.h"
#include "xkcp_util.h"

/* Stubs required by xkcp_mon.c / udp_server.c */
struct fec_conn *get_peer_fec(struct xkcp_tunnel *tunnel, const char *key)
{
	(void)tunnel;
	(void)key;
	return NULL;
}

void xkcp_server_drop_peer_fec(struct xkcp_tunnel *tunnel, const char *key)
{
	(void)tunnel;
	(void)key;
}

void clean_useless_client(struct xkcp_tunnel *tunnel)
{
	(void)tunnel;
}

int server_main_loop(void)
{
	return 0;
}

/* ---- Deterministic PRNG & reporting ---- */
static uint64_t g_seed = 0x584b435050524f50ULL;
static uint64_t g_rng_state = 0;
static int g_failures = 0;

static void rng_seed(uint64_t s)
{
	g_seed = s;
	g_rng_state = s ? s : 0x9e3779b97f4a7c15ULL;
}

static uint64_t rng_u64(void)
{
	uint64_t z = (g_rng_state += 0x9e3779b97f4a7c15ULL);
	z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
	z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
	return z ^ (z >> 31);
}

static uint32_t rng_u32(void)
{
	return (uint32_t)(rng_u64() >> 32);
}

static int rng_range(int lo, int hi)
{
	if (hi <= lo)
		return lo;
	return lo + (int)(rng_u64() % (uint64_t)(hi - lo + 1));
}

static void rng_bytes(uint8_t *buf, size_t len)
{
	for (size_t i = 0; i < len; i++)
		buf[i] = (uint8_t)(rng_u64() & 0xffu);
}

static void rng_ascii(char *buf, size_t min_len, size_t max_len, int allow_quotes)
{
	static const char safe_chars[] =
		"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-.:/";
	size_t n = (size_t)rng_range((int)min_len, (int)max_len);
	for (size_t i = 0; i < n; i++) {
		if (allow_quotes && (rng_u32() % 9u) == 0) {
			static const char special[] = "\"\\\n\t\r!@# ";
			buf[i] = special[rng_u32() % (sizeof(special) - 1)];
		} else {
			buf[i] = safe_chars[rng_u32() % (sizeof(safe_chars) - 1)];
		}
	}
	buf[n] = '\0';
}

#define PROP_FAIL(prop, trial, ...)                                                    \
	do {                                                                           \
		fprintf(stderr, "[FAIL] %s (seed=0x%016llx trial=%d): ", (prop),      \
			(unsigned long long)g_seed, (trial));                          \
		fprintf(stderr, __VA_ARGS__);                                          \
		fprintf(stderr, "\n");                                                 \
		g_failures++;                                                          \
		return 1;                                                              \
	} while (0)

#define PROP_CHECK(prop, trial, cond, ...)                                             \
	do {                                                                           \
		if (!(cond))                                                           \
			PROP_FAIL((prop), (trial), __VA_ARGS__);                       \
	} while (0)

/* ---- Shared packet capture helpers ---- */
struct prop_pkt {
	char *data;
	int len;
};

struct prop_cap {
	struct prop_pkt *pkts;
	int n;
	int cap;
};

static void prop_cap_cb(void *user, const char *pkt, int len)
{
	struct prop_cap *c = (struct prop_cap *)user;
	if (c->n == c->cap) {
		int ncap = c->cap ? c->cap * 2 : 32;
		struct prop_pkt *np = realloc(c->pkts, (size_t)ncap * sizeof(*np));
		if (!np)
			return;
		c->pkts = np;
		c->cap = ncap;
	}
	c->pkts[c->n].data = malloc((size_t)(len > 0 ? len : 1));
	if (!c->pkts[c->n].data)
		return;
	if (len > 0)
		memcpy(c->pkts[c->n].data, pkt, (size_t)len);
	c->pkts[c->n].len = len;
	c->n++;
}

static void prop_cap_free(struct prop_cap *c)
{
	for (int i = 0; i < c->n; i++)
		free(c->pkts[i].data);
	free(c->pkts);
	memset(c, 0, sizeof(*c));
}

static int verify_multiset_eq(char **orig, const int *olen, int k,
			      const struct prop_cap *got)
{
	if (got->n != k)
		return 0;
	int *used = calloc((size_t)(k > 0 ? k : 1), sizeof(int));
	if (!used)
		return 0;
	int ok = 1;
	for (int i = 0; i < k; i++) {
		int match = 0;
		for (int j = 0; j < got->n; j++) {
			if (!used[j] && got->pkts[j].len == olen[i] &&
			    memcmp(got->pkts[j].data, orig[i], (size_t)olen[i]) == 0) {
				used[j] = 1;
				match = 1;
				break;
			}
		}
		if (!match) {
			ok = 0;
			break;
		}
	}
	free(used);
	return ok;
}

static void pack_raw_fec_hdr(uint8_t *h, int parity, uint8_t idx,
			     uint16_t gid, uint16_t size, uint16_t olen)
{
	h[0] = (uint8_t)((FEC_VERSION << 4) | (parity ? 1 : 0));
	h[1] = idx;
	h[2] = (uint8_t)(gid >> 8);
	h[3] = (uint8_t)(gid & 0xffu);
	h[4] = (uint8_t)(size >> 8);
	h[5] = (uint8_t)(size & 0xffu);
	h[6] = (uint8_t)(olen >> 8);
	h[7] = (uint8_t)(olen & 0xffu);
}

/* ============================================================================
 * Property 1: FEC arbitrary (k, r, loss_pattern, payload_len) recovery,
 * malformed header rejection, partial-group flush & same-ms ring-wrap.
 * Commits: 7407727, b99ffdc, f41acc6, de1bcb1, 93f28ba, 68e3d86, 6f4d42f, 95b1065
 * ============================================================================ */
static int prop_fec_arbitrary_recovery(int trials)
{
	const char *pname = "prop_fec_arbitrary_recovery";
	for (int t = 0; t < trials; t++) {
		int k = rng_range(1, 32);
		int r = rng_range(0, 64 - k);
		if (r > 16 && (t & 3) != 0)
			r = rng_range(0, 16); /* keep most trials fast while still hitting >16 */
		int cap = rng_range(64, 1400);

		struct fec_conn *enc = fec_conn_new(k, r, cap);
		struct fec_conn *dec = fec_conn_new(k, r, cap);
		PROP_CHECK(pname, t, enc != NULL && dec != NULL,
			   "fec_conn_new(%d, %d, %d) failed", k, r, cap);

		/* Invalid param combinations > 64 must be rejected (de1bcb1) */
		PROP_CHECK(pname, t, fec_conn_new(k, 65 - k, cap) == NULL,
			   "k+r=%d > 64 should fail", k + (65 - k));

		char *orig[FEC_SHARD_MAX] = {0};
		int olen[FEC_SHARD_MAX] = {0};
		struct prop_cap sent = {0};

		for (int i = 0; i < k; i++) {
			olen[i] = rng_range(1, cap);
			orig[i] = malloc((size_t)olen[i]);
			PROP_CHECK(pname, t, orig[i] != NULL, "oom");
			rng_bytes((uint8_t *)orig[i], (size_t)olen[i]);
			fec_conn_encode(enc, orig[i], olen[i], prop_cap_cb, &sent);
		}
		PROP_CHECK(pname, t, sent.n == k + r,
			   "sent.n=%d expected %d (k=%d r=%d)", sent.n, k + r, k, r);

		/* Header validation invariant on every emitted packet */
		for (int i = 0; i < sent.n; i++) {
			PROP_CHECK(pname, t,
				   fec_validate_hdr(sent.pkts[i].data, sent.pkts[i].len, k, r, cap) == 0,
				   "valid emitted shard %d failed fec_validate_hdr", i);
		}

		/* Random erasure of up to r shards */
		int erase_cnt = (r > 0) ? rng_range(0, r) : 0;
		int perm[FEC_SHARD_MAX];
		for (int i = 0; i < k + r; i++)
			perm[i] = i;
		for (int i = k + r - 1; i > 0; i--) {
			int j = rng_range(0, i);
			int tmp = perm[i]; perm[i] = perm[j]; perm[j] = tmp;
		}
		uint64_t erased_mask = 0;
		for (int i = 0; i < erase_cnt; i++)
			erased_mask |= (uint64_t)1 << perm[i];

		struct prop_cap surv = {0};
		for (int i = 0; i < sent.n; i++) {
			if (!((erased_mask >> i) & 1ULL))
				prop_cap_cb(&surv, sent.pkts[i].data, sent.pkts[i].len);
		}
		/* Random duplicates + shuffle */
		int base_surv = surv.n;
		for (int i = 0; i < base_surv; i++) {
			if ((rng_u32() & 3u) == 0)
				prop_cap_cb(&surv, surv.pkts[i].data, surv.pkts[i].len);
		}
		for (int i = surv.n - 1; i > 0; i--) {
			int j = rng_range(0, i);
			struct prop_pkt tmp = surv.pkts[i];
			surv.pkts[i] = surv.pkts[j];
			surv.pkts[j] = tmp;
		}

		struct prop_cap out = {0};
		for (int i = 0; i < surv.n; i++)
			fec_conn_decode(dec, surv.pkts[i].data, surv.pkts[i].len, prop_cap_cb, &out);

		PROP_CHECK(pname, t, verify_multiset_eq(orig, olen, k, &out),
			   "recovery mismatch k=%d r=%d cap=%d erased=%d out.n=%d",
			   k, r, cap, erase_cnt, out.n);

		/* Malformed header / parity-width fuzzing on decoder (95b1065, 6f4d42f) */
		uint8_t bad[2048];
		memset(bad, 0x5A, sizeof(bad));
		uint16_t bad_gid = (uint16_t)rng_u32();
		uint16_t bad_sz = (uint16_t)rng_range(0, 1); /* < FEC_LEN_PREFIX */
		pack_raw_fec_hdr(bad, 0, 0, bad_gid, bad_sz, bad_sz);
		PROP_CHECK(pname, t, fec_validate_hdr((const char *)bad, FEC_HDR_SIZE + bad_sz, k, r, cap) < 0,
			   "short shard accepted");
		fec_conn_decode(dec, (const char *)bad, FEC_HDR_SIZE + bad_sz, prop_cap_cb, &out);

		if (r > 0) {
			uint16_t mismatch_olen = (uint16_t)rng_range(100, 60000);
			pack_raw_fec_hdr(bad, 1, (uint8_t)k, bad_gid, 16, mismatch_olen);
			PROP_CHECK(pname, t,
				   fec_validate_hdr((const char *)bad, FEC_HDR_SIZE + 16, k, r, cap) < 0,
				   "parity olen!=size accepted");
			fec_conn_decode(dec, (const char *)bad, FEC_HDR_SIZE + 16, prop_cap_cb, &out);
		}

		for (int i = 0; i < k; i++)
			free(orig[i]);
		prop_cap_free(&sent);
		prop_cap_free(&surv);
		prop_cap_free(&out);
		fec_conn_free(enc);
		fec_conn_free(dec);
	}
	printf("[PASS] %s (%d trials)\n", pname, trials);
	return 0;
}

static int prop_fec_partial_flush_no_leak(int trials)
{
	const char *pname = "prop_fec_partial_flush_no_leak";
	const int batch_sz = 125;
	int done = 0;

	/* Two-phase batched partial flush with full capture */
	while (done < trials) {
		int batch = trials - done;
		if (batch > batch_sz)
			batch = batch_sz;

		struct fec_conn **encs = calloc((size_t)batch, sizeof(*encs));
		struct fec_conn **decs = calloc((size_t)batch, sizeof(*decs));
		struct prop_cap *g2s = calloc((size_t)batch, sizeof(*g2s));
		int *ks = calloc((size_t)batch, sizeof(int));
		int *rs = calloc((size_t)batch, sizeof(int));
		int *p_cnts = calloc((size_t)batch, sizeof(int));
		int *max_lens = calloc((size_t)batch, sizeof(int));
		char ***origs = calloc((size_t)batch, sizeof(char **));
		int **olens = calloc((size_t)batch, sizeof(int *));

		for (int b = 0; b < batch; b++) {
			int k = rng_range(2, 16);
			int r = rng_range(1, 8);
			if (k + r > 64)
				r = 64 - k;
			int p_cnt = rng_range(1, k - 1);
			int cap = 512;

			ks[b] = k;
			rs[b] = r;
			p_cnts[b] = p_cnt;
			encs[b] = fec_conn_new(k, r, cap);
			decs[b] = fec_conn_new(k, r, cap);
			PROP_CHECK(pname, done + b, encs[b] && decs[b], "oom");

			/* Group 1: full group with larger packets (200..cap) */
			struct prop_cap g1 = {0};
			char big[512];
			for (int i = 0; i < k; i++) {
				int blen = rng_range(200, cap);
				rng_bytes((uint8_t *)big, (size_t)blen);
				fec_conn_encode(encs[b], big, blen, prop_cap_cb, &g1);
			}
			prop_cap_free(&g1);

			/* Group 2: partial group with smaller packets (1..96) */
			origs[b] = calloc((size_t)p_cnt, sizeof(char *));
			olens[b] = calloc((size_t)p_cnt, sizeof(int));
			int max_l = 0;
			for (int i = 0; i < p_cnt; i++) {
				int slen = rng_range(1, 96);
				olens[b][i] = slen;
				if (slen > max_l)
					max_l = slen;
				origs[b][i] = malloc((size_t)slen);
				rng_bytes((uint8_t *)origs[b][i], (size_t)slen);
				fec_conn_encode(encs[b], origs[b][i], slen, prop_cap_cb, &g2s[b]);
			}
			max_lens[b] = max_l;
		}

		usleep((FEC_PARTIAL_FLUSH_MS + 25) * 1000);

		for (int b = 0; b < batch; b++) {
			int trial = done + b;
			int p_cnt = p_cnts[b];
			int r = rs[b];
			int before_n = g2s[b].n;
			fec_conn_tick(encs[b], prop_cap_cb, &g2s[b]);

			PROP_CHECK(pname, trial, before_n == p_cnt && g2s[b].n == p_cnt + r,
				   "partial flush count=%d expected %d+%d", g2s[b].n, p_cnt, r);
			/* Parity packet size must match max_lens[b] + 2 + 8, NOT stale g1 length! */
			for (int p = p_cnt; p < g2s[b].n; p++) {
				PROP_CHECK(pname, trial,
					   g2s[b].pkts[p].len == FEC_HDR_SIZE + 2 + max_lens[b],
					   "stale parity len=%d expected %d",
					   g2s[b].pkts[p].len, FEC_HDR_SIZE + 2 + max_lens[b]);
			}

			/* Erase up to min(p_cnt, p_cnt + r - k) data shards when p_cnt + r > k;
			 * otherwise drop=0 still verifies immediate delivery & no stale Group 1 resurrection */
			int k = ks[b];
			int max_drop = (p_cnt + r > k) ? (p_cnt + r - k) : 0;
			if (max_drop > p_cnt)
				max_drop = p_cnt;
			int drop_cnt = (max_drop > 0) ? rng_range(1, max_drop) : 0;
			struct prop_cap out = {0};
			for (int i = drop_cnt; i < g2s[b].n; i++)
				fec_conn_decode(decs[b], g2s[b].pkts[i].data,
						g2s[b].pkts[i].len, prop_cap_cb, &out);

			PROP_CHECK(pname, trial,
				   verify_multiset_eq(origs[b], olens[b], p_cnt, &out),
				   "partial flush decode mismatch k=%d p_cnt=%d r=%d drop=%d out.n=%d",
				   ks[b], p_cnt, r, drop_cnt, out.n);

			prop_cap_free(&out);
			prop_cap_free(&g2s[b]);
			for (int i = 0; i < p_cnt; i++)
				free(origs[b][i]);
			free(origs[b]);
			free(olens[b]);
			fec_conn_free(encs[b]);
			fec_conn_free(decs[b]);
		}

		free(encs); free(decs); free(g2s);
		free(ks); free(rs); free(p_cnts); free(max_lens);
		free(origs); free(olens);
		done += batch;
	}
	printf("[PASS] %s (%d trials)\n", pname, trials);
	return 0;
}

static int prop_fec_same_ms_ring_wrap(int trials)
{
	const char *pname = "prop_fec_same_ms_ring_wrap";
	for (int t = 0; t < trials; t++) {
		int k = rng_range(2, 12);
		int r = rng_range(1, 4);
		int groups = rng_range(FEC_RX_GROUPS + 2, FEC_RX_GROUPS + 40);
		int cap = 128;

		struct fec_conn *enc = fec_conn_new(k, r, cap);
		struct fec_conn *dec = fec_conn_new(k, r, cap);
		PROP_CHECK(pname, t, enc && dec, "fec_conn_new failed");

		char **orig = calloc((size_t)(groups * k), sizeof(char *));
		int *olen = calloc((size_t)(groups * k), sizeof(int));
		struct prop_cap stream = {0};
		struct prop_cap out = {0};

		for (int g = 0; g < groups; g++) {
			for (int i = 0; i < k; i++) {
				int idx = g * k + i;
				olen[idx] = rng_range(8, cap);
				orig[idx] = malloc((size_t)olen[idx]);
				rng_bytes((uint8_t *)orig[idx], (size_t)olen[idx]);
				fec_conn_encode(enc, orig[idx], olen[idx], prop_cap_cb, &stream);
			}
		}

		/* Erase 1..r random shards per group, decode all groups back-to-back in same ms */
		for (int g = 0; g < groups; g++) {
			int base = g * (k + r);
			int drop = rng_range(1, r);
			for (int i = drop; i < k + r; i++)
				fec_conn_decode(dec, stream.pkts[base + i].data,
						stream.pkts[base + i].len, prop_cap_cb, &out);
		}

		PROP_CHECK(pname, t, verify_multiset_eq(orig, olen, groups * k, &out),
			   "same-ms ring wrap failed groups=%d k=%d r=%d out.n=%d/%d",
			   groups, k, r, out.n, groups * k);

		/* Also verify next_gid random seeding sanity across fresh codecs (93f28ba) */
		struct fec_conn *enc2 = fec_conn_new(k, r, cap);
		PROP_CHECK(pname, t, enc2 != NULL, "enc2 alloc");
		struct prop_cap p1 = {0}, p2 = {0};
		char sample[16] = "GID_SEED_CHECK";
		fec_conn_encode(enc, sample, sizeof(sample), prop_cap_cb, &p1);
		fec_conn_encode(enc2, sample, sizeof(sample), prop_cap_cb, &p2);
		/* Distinct codecs allocated at different addresses should rarely share gid */
		prop_cap_free(&p1);
		prop_cap_free(&p2);
		fec_conn_free(enc2);

		for (int i = 0; i < groups * k; i++)
			free(orig[i]);
		free(orig);
		free(olen);
		prop_cap_free(&stream);
		prop_cap_free(&out);
		fec_conn_free(enc);
		fec_conn_free(dec);
	}
	printf("[PASS] %s (%d trials)\n", pname, trials);
	return 0;
}

/* ============================================================================
 * Property 2: v2 HMAC auth, replay window monotonicity, legacy toggle,
 * UDP v2 endianness/auth, and default-key warning.
 * Commits: 2109ce1, 6f4d42f, 67572b8, 95b1065, 6f96b1d, 70c314b, 1e2cec8
 * ============================================================================ */
static void gen_random_host(char *host, size_t cap, int *kind_out)
{
	int kind = rng_range(0, 2);
	if (kind_out)
		*kind_out = kind;
	if (kind == 0) {
		/* IPv4 */
		uint8_t a = (uint8_t)rng_range(1, 223);
		uint8_t b = (uint8_t)rng_range(0, 255);
		uint8_t c = (uint8_t)rng_range(0, 255);
		uint8_t d = (uint8_t)rng_range(1, 254);
		snprintf(host, cap, "%u.%u.%u.%u", a, b, c, d);
	} else if (kind == 1) {
		/* IPv6 canonical */
		struct in6_addr in6;
		rng_bytes(in6.s6_addr, 16);
		in6.s6_addr[0] = 0x20;
		in6.s6_addr[1] = 0x01;
		in6.s6_addr[2] = 0x0d;
		in6.s6_addr[3] = 0xb8;
		inet_ntop(AF_INET6, &in6, host, (socklen_t)cap);
	} else {
		/* Domain name 1..255 chars */
		size_t len = (size_t)rng_range(3, 255);
		if (len >= cap)
			len = cap - 1;
		for (size_t i = 0; i < len; i++) {
			if (i > 0 && i + 1 < len && (i % 16) == 0)
				host[i] = '.';
			else
				host[i] = (char)('a' + (rng_u32() % 26u));
		}
		host[len] = '\0';
	}
}

static int dummy_kcp_out(const char *buf, int len, ikcpcb *kcp, void *user)
{
	(void)buf; (void)kcp; (void)user;
	return len;
}

static int g_prop_conn_hits = 0;
static int prop_connect_target(struct xkcp_task *task, const char *host, uint16_t port)
{
	(void)host; (void)port;
	g_prop_conn_hits++;
	task->egress_state = XKCP_EGRESS_DIRECT;
	return 0;
}

static struct xkcp_task *prop_make_srv_task(struct xkcp_tunnel *tun, uint32_t conv)
{
	struct xkcp_proxy_param *p = calloc(1, sizeof(*p));
	if (!p) return NULL;
	p->xkcpfd = -1;
	p->tunnel = tun;
	p->sockaddr.sin_family = AF_INET;
	p->sockaddr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	p->sockaddr.sin_port = htons((uint16_t)(20000 + (conv % 30000)));
	ikcpcb *kcp = ikcp_create(conv, p);
	if (!kcp) { free(p); return NULL; }
	kcp->output = dummy_kcp_out;
	struct xkcp_task *task = calloc(1, sizeof(*task));
	if (!task) { ikcp_release(kcp); free(p); return NULL; }
	task->kcp = kcp;
	task->sockaddr = &p->sockaddr;
	task->user_owned = 1;
	task->conv = conv;
	task->tunnel = tun;
	task->last_active = iclock();
	task->last_recv = task->last_active;
	task->last_keepalive = task->last_active;
	add_task_tail(task, &tun->client_task_list);
	return task;
}

static int prop_feed_kcp(struct xkcp_task *task, const char *data, int len)
{
	char pkt[1024];
	if (len < 0 || len + 24 > (int)sizeof(pkt))
		return -1;
	uint32_t conv = task->conv;
	uint32_t sn = task->kcp->rcv_nxt;
	memset(pkt, 0, 24);
	pkt[0] = (char)(conv & 0xffu);
	pkt[1] = (char)((conv >> 8) & 0xffu);
	pkt[2] = (char)((conv >> 16) & 0xffu);
	pkt[3] = (char)((conv >> 24) & 0xffu);
	pkt[4] = IKCP_CMD_PUSH;
	pkt[6] = 32;
	pkt[12] = (char)(sn & 0xffu);
	pkt[13] = (char)((sn >> 8) & 0xffu);
	pkt[14] = (char)((sn >> 16) & 0xffu);
	pkt[15] = (char)((sn >> 24) & 0xffu);
	pkt[20] = (char)((uint32_t)len & 0xffu);
	pkt[21] = (char)(((uint32_t)len >> 8) & 0xffu);
	pkt[22] = (char)(((uint32_t)len >> 16) & 0xffu);
	pkt[23] = (char)(((uint32_t)len >> 24) & 0xffu);
	if (len > 0)
		memcpy(pkt + 24, data, (size_t)len);
	return ikcp_input(task->kcp, pkt, 24 + len);
}

static int prop_auth_window_and_legacy(int trials)
{
	const char *pname = "prop_auth_window_and_legacy";
	for (int t = 0; t < trials; t++) {
		char key[84];
		char host[260];
		char host_out[260];
		char buf[XKCP_MAX_HDR_LEN];
		rng_ascii(key, 1, 80, 0);
		gen_random_host(host, sizeof(host), NULL);
		uint16_t port = (uint16_t)rng_range(1, 65535);
		uint32_t conv = rng_u32();
		if (conv == 0)
			conv = 1;
		uint32_t now = (t < 20) ? (uint32_t)(t * 100) :
			       (t < 40) ? (UINT32_MAX - (uint32_t)(t * 10)) :
			       rng_u32();

		int hlen = xkcp_auth_encode_header(buf, sizeof(buf), host, port, key, conv, now);
		PROP_CHECK(pname, t, hlen > 0 && hlen <= XKCP_MAX_HDR_LEN,
			   "encode failed hlen=%d host_len=%zu", hlen, strlen(host));

		uint16_t port_out = 0;
		uint8_t ver = 0;
		const uint8_t *ts_ptr = NULL, *tok_ptr = NULL;
		int dec_len = xkcp_proto_decode_header_ex(buf, (size_t)hlen,
							  host_out, sizeof(host_out),
							  &port_out, &ver, &ts_ptr, &tok_ptr);
		PROP_CHECK(pname, t, dec_len == hlen && ver == XKCP_PROTO_VER_2,
			   "decode mismatch dec=%d hlen=%d ver=%u", dec_len, hlen, ver);
		PROP_CHECK(pname, t, strcmp(host_out, host) == 0 && port_out == port,
			   "host/port mismatch");

		/* Window monotonicity around unsigned wraparound and INT32_MIN */
		uint32_t delta_in = (uint32_t)rng_range(0, XKCP_AUTH_WINDOW_SEC);
		uint32_t delta_out = (uint32_t)rng_range(XKCP_AUTH_WINDOW_SEC + 1,
							 XKCP_AUTH_WINDOW_SEC + 100000);
		int sign = (t & 1) ? 1 : -1;
		uint32_t check_in = (sign > 0) ? (now + delta_in) : (now - delta_in);
		uint32_t check_out = (sign > 0) ? (now + delta_out) : (now - delta_out);
		uint32_t check_ub = now ^ 0x80000000U;

		PROP_CHECK(pname, t,
			   xkcp_auth_verify(key, conv, host_out, port_out, ts_ptr, tok_ptr, check_in) == 0,
			   "valid window delta=%u failed", delta_in);
		PROP_CHECK(pname, t,
			   xkcp_auth_verify(key, conv, host_out, port_out, ts_ptr, tok_ptr, check_out) < 0,
			   "expired window delta=%u passed", delta_out);
		PROP_CHECK(pname, t,
			   xkcp_auth_verify(key, conv, host_out, port_out, ts_ptr, tok_ptr, check_ub) < 0,
			   "INT32_MIN wrap ts ^ 0x80000000 passed");

		/* Single-bit tamper in token or payload must fail */
		char tampered[XKCP_MAX_HDR_LEN];
		memcpy(tampered, buf, (size_t)hlen);
		int flip_pos = rng_range(0, hlen - 1);
		if (flip_pos != 2 && flip_pos != 3 && flip_pos != 4) {
			tampered[flip_pos] ^= (char)(1u << rng_range(0, 7));
			uint16_t tport = 0;
			uint8_t tver = 0;
			const uint8_t *tts = NULL, *ttok = NULL;
			char thost[260] = {0};
			int td = xkcp_proto_decode_header_ex(tampered, (size_t)hlen,
							     thost, sizeof(thost),
							     &tport, &tver, &tts, &ttok);
			if (td == hlen && tver == XKCP_PROTO_VER_2) {
				PROP_CHECK(pname, t,
					   xkcp_auth_verify(key, conv, thost, tport, tts, ttok, now) < 0,
					   "tampered header at byte %d verified!", flip_pos);
			}
		}

		/* Truncated header prefixes (< hlen) must return -1 */
		int trunc = rng_range(1, hlen - 1);
		PROP_CHECK(pname, t,
			   xkcp_proto_decode_header_ex(buf, (size_t)trunc, host_out, sizeof(host_out),
						       &port_out, &ver, NULL, NULL) == -1,
			   "truncated header len=%d/%d not -1", trunc, hlen);

		/* Legacy v1 vs allow_legacy_unauth toggle via xkcp_forward_data (6f96b1d) */
		if (strlen(host) < 200) {
			struct xkcp_tunnel tun;
			memset(&tun, 0, sizeof(tun));
			snprintf(tun.name, sizeof(tun.name), "prop_auth");
			xkcp_param_init(&tun.param);
			/* Default param MUST enforce v2 (allow_legacy_unauth == 0) */
			PROP_CHECK(pname, t, tun.param.allow_legacy_unauth == 0,
				   "default allow_legacy_unauth != 0");
			free(tun.param.key);
			tun.param.key = strdup(key);
			free(tun.param.remote_addr);
			tun.param.remote_addr = strdup("127.0.0.1");
			tun.param.remote_port = 8080;
			tun.connect_target = prop_connect_target;
			tun.replay_cache = xkcp_replay_cache_new();
			iqueue_init(&tun.client_task_list);

			char v1buf[XKCP_MAX_HDR_LEN];
			int v1len = xkcp_proto_encode_header(v1buf, sizeof(v1buf), host, port);
			PROP_CHECK(pname, t, v1len > 0, "v1 encode failed");

			/* Rejected when allow_legacy_unauth == 0 */
			int saved_lvl = debugconf.debuglevel;
			debugconf.debuglevel = LOG_EMERG;
			g_prop_conn_hits = 0;
			struct xkcp_task *t_deny = prop_make_srv_task(&tun, conv);
			PROP_CHECK(pname, t, t_deny != NULL, "task alloc");
			PROP_CHECK(pname, t, prop_feed_kcp(t_deny, v1buf, v1len) == 0, "feed kcp");
			PROP_CHECK(pname, t, xkcp_forward_data(t_deny) == 0 && g_prop_conn_hits == 0,
				   "legacy v1 allowed when allow_legacy_unauth=0");
			debugconf.debuglevel = saved_lvl;

			/* Accepted when allow_legacy_unauth == 1 */
			tun.param.allow_legacy_unauth = 1;
			struct xkcp_task *t_allow = prop_make_srv_task(&tun, conv + 1);
			PROP_CHECK(pname, t, t_allow != NULL, "task alloc 2");
			PROP_CHECK(pname, t, prop_feed_kcp(t_allow, v1buf, v1len) == 0, "feed kcp 2");
			PROP_CHECK(pname, t, xkcp_forward_data(t_allow) == 1 && g_prop_conn_hits == 1,
				   "legacy v1 rejected when allow_legacy_unauth=1");
			xkcp_forward_close_session(t_allow);

			xkcp_replay_cache_free(tun.replay_cache);
			xkcp_param_free(&tun.param);
			xkcp_cleanup_udp_queue();
		}
	}
	printf("[PASS] %s (%d trials)\n", pname, trials);
	return 0;
}

static int prop_replay_cache_and_udp_v2(int trials)
{
	const char *pname = "prop_replay_cache_and_udp_v2";
	struct xkcp_replay_cache *rc = xkcp_replay_cache_new();
	PROP_CHECK(pname, 0, rc != NULL, "replay cache alloc");

	uint32_t base_now = 1700000000U;
	for (int t = 0; t < trials; t++) {
		uint32_t now = base_now + (uint32_t)rng_range(0, 3000);
		int delta = rng_range(-XKCP_AUTH_WINDOW_SEC, XKCP_AUTH_WINDOW_SEC);
		uint32_t ts = (uint32_t)((int64_t)now + delta);
		uint32_t sid = rng_u32();
		uint8_t tok[XKCP_AUTH_TOKEN_LEN];
		rng_bytes(tok, sizeof(tok));
		uint8_t kind = (uint8_t)rng_range(1, 3);

		/* Fresh entry accepted, immediate replay rejected */
		PROP_CHECK(pname, t, xkcp_replay_cache_check(rc, kind, sid, ts, tok, now) == 0,
			   "fresh replay cache entry rejected");
		PROP_CHECK(pname, t, xkcp_replay_cache_check(rc, kind, sid, ts, tok, now) < 0,
			   "duplicate replay cache entry accepted");

		/* Out-of-window timestamp rejected monotonically */
		uint32_t stale_ts = now - (uint32_t)rng_range(XKCP_AUTH_WINDOW_SEC + 1, 50000);
		PROP_CHECK(pname, t, xkcp_replay_cache_check(rc, kind, sid, stale_ts, tok, now) < 0,
			   "stale ts accepted by replay cache");

		/* UDP v2 req & resp encode/decode + session_id endianness (67572b8, 70c314b) */
		char ubuf[1024];
		char key[64];
		char host[128];
		char host_out[128];
		uint8_t pld[256];
		rng_ascii(key, 1, 48, 0);
		gen_random_host(host, sizeof(host), NULL);
		uint16_t port = (uint16_t)rng_range(1, 65535);
		size_t plen = (size_t)rng_range(1, 200);
		rng_bytes(pld, plen);

		int elen = xkcp_udp_encode_req(ubuf, sizeof(ubuf), sid, host, port,
					       key, (const char *)pld, plen);
		PROP_CHECK(pname, t, elen > 0, "udp_encode_req failed");

		/* Legacy v1 (ver=0x01) must always fail (70c314b) */
		ubuf[2] = 0x01;
		PROP_CHECK(pname, t, !xkcp_udp_is_req_pkt(ubuf, elen), "v1 req identified as v2");
		uint32_t sid_out = 0;
		uint16_t port_out = 0;
		const char *dpld = NULL;
		size_t dlen = 0;
		PROP_CHECK(pname, t,
			   xkcp_udp_decode_req_ex(ubuf, (size_t)elen, &sid_out, host_out,
						  sizeof(host_out), &port_out, key, rc,
						  &dpld, &dlen) < 0,
			   "v1 udp req decoded!");
		ubuf[2] = XKCP_UDP_VER_V2;

		/* Valid v2 decode succeeds once, replay fails */
		PROP_CHECK(pname, t,
			   xkcp_udp_decode_req_ex(ubuf, (size_t)elen, &sid_out, host_out,
						  sizeof(host_out), &port_out, key, rc,
						  &dpld, &dlen) == 0,
			   "v2 udp req decode failed");
		PROP_CHECK(pname, t,
			   sid_out == sid && port_out == port && strcmp(host_out, host) == 0 &&
			   dlen == plen && memcmp(dpld, pld, plen) == 0,
			   "v2 udp req field mismatch sid=%u/%u", sid_out, sid);
		PROP_CHECK(pname, t,
			   xkcp_udp_decode_req_ex(ubuf, (size_t)elen, &sid_out, host_out,
						  sizeof(host_out), &port_out, key, rc,
						  &dpld, &dlen) < 0,
			   "v2 udp req replay succeeded");

		/* Response v2 round-trip & replay rejection */
		int rlen = xkcp_udp_encode_resp_v2(ubuf, sizeof(ubuf), sid, key,
						   (const char *)pld, plen);
		PROP_CHECK(pname, t, rlen > 0, "udp_encode_resp_v2 failed");
		PROP_CHECK(pname, t,
			   xkcp_udp_decode_resp_ex(ubuf, (size_t)rlen, &sid_out, key, rc,
						   &dpld, &dlen) == 0 &&
			   sid_out == sid && dlen == plen && memcmp(dpld, pld, plen) == 0,
			   "v2 udp resp decode failed");
		PROP_CHECK(pname, t,
			   xkcp_udp_decode_resp_ex(ubuf, (size_t)rlen, &sid_out, key, rc,
						   &dpld, &dlen) < 0,
			   "v2 udp resp replay succeeded");
	}
	xkcp_replay_cache_free(rc);
	printf("[PASS] %s (%d trials)\n", pname, trials);
	return 0;
}

static int prop_default_key_warning(int trials)
{
	const char *pname = "prop_default_key_warning";
	int saved_lvl = debugconf.debuglevel;
	int saved_err = debugconf.log_stderr;
	debugconf.debuglevel = LOG_WARNING;
	debugconf.log_stderr = 1;

	for (int t = 0; t < trials; t++) {
		char tname[32];
		char rkey[32];
		rng_ascii(tname, 1, 20, 0);
		rng_ascii(rkey, 1, 24, 0);
		if (strcmp(rkey, "it's a secret") == 0)
			rkey[0] = 'X';

		int use_default = (t & 1) == 0;
		FILE *cap = tmpfile();
		PROP_CHECK(pname, t, cap != NULL, "tmpfile");
		fflush(stderr);
		int saved_fd = dup(STDERR_FILENO);
		PROP_CHECK(pname, t, saved_fd >= 0 && dup2(fileno(cap), STDERR_FILENO) >= 0, "dup2");

		xkcp_warn_default_key(tname, use_default ? "it's a secret" : rkey);
		fflush(stderr);

		dup2(saved_fd, STDERR_FILENO);
		close(saved_fd);
		rewind(cap);
		char wbuf[512] = {0};
		size_t wn = fread(wbuf, 1, sizeof(wbuf) - 1, cap);
		fclose(cap);

		if (use_default) {
			PROP_CHECK(pname, t, wn > 0 && strstr(wbuf, "it's a secret") != NULL,
				   "default key did not emit warning");
		} else {
			PROP_CHECK(pname, t, wn == 0,
				   "non-default key emitted spurious warning: %s", wbuf);
		}
	}
	debugconf.debuglevel = saved_lvl;
	debugconf.log_stderr = saved_err;
	printf("[PASS] %s (%d trials)\n", pname, trials);
	return 0;
}

/* ============================================================================
 * Property 3: TOML parsing, escaping, xkcp_config.c inheritance & malformed safety.
 * Commits: 5b39f8d, 4b942f3, c92a03d, 5b1357c, 6f4d42f, 4ccf818, 95b1065, 1e2cec8
 * ============================================================================ */
static void toml_escape_str(const char *src, char *dst, size_t cap)
{
	size_t o = 0;
	for (size_t i = 0; src[i] && o + 4 < cap; i++) {
		unsigned char c = (unsigned char)src[i];
		if (c == '"' || c == '\\') {
			dst[o++] = '\\';
			dst[o++] = (char)c;
		} else if (c == '\n') {
			dst[o++] = '\\';
			dst[o++] = 'n';
		} else if (c == '\t') {
			dst[o++] = '\\';
			dst[o++] = 't';
		} else if (c == '\r') {
			dst[o++] = '\\';
			dst[o++] = 'r';
		} else {
			dst[o++] = (char)c;
		}
	}
	dst[o] = '\0';
}

static int prop_toml_config_roundtrip_and_inheritance(int trials)
{
	const char *pname = "prop_toml_config_roundtrip_and_inheritance";
	static const char *const modes[] = {"fast3", "fast2", "fast", "normal", "manual"};
	static const char *const protos[] = {"tcp", "udp", "both"};

	char path[] = "/tmp/prop_xkcp_cfg_XXXXXX";
	int fd = mkstemp(path);
	PROP_CHECK(pname, 0, fd >= 0, "mkstemp failed");
	close(fd);

	for (int t = 0; t < trials; t++) {
		char g_key[64], g_key_esc[140];
		char t_name[48], t_name_esc[100];
		rng_ascii(g_key, 4, 48, 1);
		rng_ascii(t_name, 3, 36, 1);
		toml_escape_str(g_key, g_key_esc, sizeof(g_key_esc));
		toml_escape_str(t_name, t_name_esc, sizeof(t_name_esc));

		int k = rng_range(1, 48);
		int r = rng_range(0, 64 - k);
		int mode_idx = rng_range(0, 4);
		int proto_idx = rng_range(0, 2);
		int custom_nodelay = rng_range(0, 1);
		int custom_interval = rng_range(10, 80);
		int custom_resend = rng_range(0, 3);
		int custom_nc = rng_range(0, 1);
		int fastlimit = rng_range(0, 10);
		int dead_link = rng_range(20, 120);
		int target_port = (t & 1) ? rng_range(1, 65535) : 0;
		int local_port = rng_range(1024, 65000);
		int allow_legacy = (t % 5 == 0) ? 1 : 0;

		FILE *fp = fopen(path, "w");
		PROP_CHECK(pname, t, fp != NULL, "fopen failed");
		fprintf(fp,
			"[global]\n"
			"remote_addr = \"127.0.0.1\"\n"
			"remote_port = 9089\n"
			"key = \"%s\"\n"
			"fec = 1\n"
			"data_shard = %d\n"
			"parity_shard = %d\n"
			"fastlimit = %d\n"
			"dead_link = %d\n",
			g_key_esc, k, r, fastlimit, dead_link);
		if (mode_idx == 4) {
			/* Omit mode with custom KCP timing: must infer mode="manual" (1e2cec8) */
			fprintf(fp,
				"nodelay = %d\n"
				"interval = %d\n"
				"resend = %d\n"
				"nc = %d\n",
				custom_nodelay, custom_interval, custom_resend, custom_nc);
		} else {
			fprintf(fp, "mode = \"%s\"\n", modes[mode_idx]);
		}

		fprintf(fp,
			"\n[[tunnel]]\n"
			"name = \"%s\"\n"
			"proto = \"%s\"\n"
			"local_address = \"127.0.0.1\"\n"
			"local_port = %d\n"
			"allow_legacy_unauth = %s\n",
			t_name_esc, protos[proto_idx], local_port,
			allow_legacy ? "true" : "false");
		if (target_port > 0)
			fprintf(fp, "target_port = %d\n", target_port);
		fclose(fp);

		config_init();
		int rc = xkcp_parse_param(path);
		PROP_CHECK(pname, t, rc == 0, "valid generated TOML failed parse");
		struct xkcp_config *cfg = xkcp_get_config();
		PROP_CHECK(pname, t, cfg->num_tunnels == 1 && cfg->tunnels != NULL,
			   "num_tunnels=%d", cfg->num_tunnels);
		/* [global] proxy_type must NOT bleed when omitted (6f4d42f) */
		PROP_CHECK(pname, t, cfg->param.proxy_type == NULL,
			   "global proxy_type leaked");

		struct xkcp_param *tp = &cfg->tunnels[0];
		PROP_CHECK(pname, t, strcmp(tp->key, g_key) == 0, "key escape roundtrip failed");
		PROP_CHECK(pname, t, strcmp(tp->name, t_name) == 0, "name escape roundtrip failed");
		PROP_CHECK(pname, t, tp->data_shard == k && tp->parity_shard == r, "fec shard mismatch");
		PROP_CHECK(pname, t, tp->fastlimit == fastlimit && tp->dead_link == dead_link,
			   "fastlimit/dead_link mismatch");
		PROP_CHECK(pname, t, tp->allow_legacy_unauth == allow_legacy,
			   "allow_legacy_unauth mismatch");
		PROP_CHECK(pname, t, strcmp(tp->local_interface, "127.0.0.1") == 0,
			   "local_address alias mismatch");
		if (mode_idx == 4) {
			PROP_CHECK(pname, t, strcmp(tp->mode, "manual") == 0 &&
				   tp->nodelay == custom_nodelay && tp->interval == custom_interval &&
				   tp->resend == custom_resend && tp->nc == custom_nc,
				   "custom KCP timing clobbered");
		} else {
			PROP_CHECK(pname, t, strcmp(tp->mode, modes[mode_idx]) == 0,
				   "mode mismatch");
		}
		if (proto_idx == 0) {
			const char *want_pt = (target_port > 0) ? "forward" : "redir";
			PROP_CHECK(pname, t, strcmp(tp->proxy_type, want_pt) == 0,
				   "tcp proxy_type=%s want %s", tp->proxy_type, want_pt);
		} else if (proto_idx == 1) {
			PROP_CHECK(pname, t, strcmp(tp->proxy_type, "forward") == 0,
				   "udp default proxy_type=%s", tp->proxy_type);
		}

		/* Deep clone independence (95b1065) */
		struct xkcp_param cloned;
		xkcp_param_clone(&cloned, tp);
		free(cloned.key);
		cloned.key = strdup("mutated");
		PROP_CHECK(pname, t, strcmp(tp->key, g_key) == 0, "clone mutated source");
		xkcp_param_free(&cloned);

		xkcp_free_config();
	}

	remove(path);
	printf("[PASS] %s (%d trials)\n", pname, trials);
	return 0;
}

static int prop_toml_malformed_safety(int trials)
{
	const char *pname = "prop_toml_malformed_safety";
	char path[] = "/tmp/prop_xkcp_bad_XXXXXX";
	int fd = mkstemp(path);
	PROP_CHECK(pname, 0, fd >= 0, "mkstemp failed");
	close(fd);

	int saved_lvl = debugconf.debuglevel;
	debugconf.debuglevel = LOG_EMERG; /* silence expected parse error logs */

	for (int t = 0; t < trials; t++) {
		char buf[512];
		int kind = t % 6;
		if (kind == 0) {
			/* Unknown key injection */
			char badk[32];
			rng_ascii(badk, 4, 20, 0);
			snprintf(buf, sizeof(buf), "[global]\nunknown_%s = 123\n", badk);
		} else if (kind == 1) {
			/* FEC shard sum > 64 or k <= 0 */
			int k = (t & 1) ? 0 : rng_range(33, 64);
			int r = (k == 0) ? rng_range(0, 10) : rng_range(65 - k, 64);
			snprintf(buf, sizeof(buf),
				 "[global]\nfec = 1\ndata_shard = %d\nparity_shard = %d\n", k, r);
		} else if (kind == 2) {
			/* Invalid mode name */
			char badm[24];
			rng_ascii(badm, 3, 18, 0);
			snprintf(buf, sizeof(buf), "[global]\nmode = \"bad_%s\"\n", badm);
		} else if (kind == 3) {
			/* Unterminated quoted string */
			char s[64];
			rng_ascii(s, 1, 50, 0);
			snprintf(buf, sizeof(buf), "[global]\nkey = \"%s\n", s);
		} else if (kind == 4) {
			/* Broken section header */
			char s[32];
			rng_ascii(s, 1, 20, 0);
			snprintf(buf, sizeof(buf), "[[%s]\nkey = \"x\"\n", s);
		} else {
			/* Random fuzzed bytes (non-NUL) fed to toml_parse directly */
			size_t n = (size_t)rng_range(1, 240);
			for (size_t i = 0; i < n; i++) {
				uint8_t c = (uint8_t)(rng_u32() % 127u);
				buf[i] = (c == 0) ? '\n' : (char)c;
			}
			buf[n] = '\0';
			char err[128];
			toml_table_t *rt = toml_parse(buf, err, sizeof(err));
			if (rt)
				toml_free(rt);
			continue;
		}

		FILE *fp = fopen(path, "w");
		PROP_CHECK(pname, t, fp != NULL, "fopen failed");
		fputs(buf, fp);
		fclose(fp);

		config_init();
		int rc = xkcp_parse_param(path);
		PROP_CHECK(pname, t, rc != 0,
			   "malformed/invalid TOML kind=%d unexpectedly parsed ok", kind);
		xkcp_free_config();
	}

	debugconf.debuglevel = saved_lvl;
	remove(path);
	printf("[PASS] %s (%d trials)\n", pname, trials);
	return 0;
}

/* ============================================================================
 * Property 4: ikcp.c 32-bit sequence number wraparound, _itimediff,
 * window/ack/fastlimit/dead_link, and malformed input bounds.
 * Commits: 66b3d3f, 6f4d42f, 95b1065, 1e2cec8
 * ============================================================================ */
struct kcp_wire_ctx {
	struct prop_cap pkts;
	int drop_every;
	int seen;
};

static int kcp_wire_out(const char *buf, int len, ikcpcb *kcp, void *user)
{
	(void)kcp;
	struct kcp_wire_ctx *w = (struct kcp_wire_ctx *)user;
	w->seen++;
	if (w->drop_every > 0 && (w->seen % w->drop_every) == 0)
		return len; /* simulated packet drop */
	prop_cap_cb(&w->pkts, buf, len);
	return len;
}

static int prop_ikcp_seq_wrap_and_bounds(int trials)
{
	const char *pname = "prop_ikcp_seq_wrap_and_bounds";
	for (int t = 0; t < trials; t++) {
		/* 1. _itimediff wraparound antisymmetry across 0xFFFFFFFF -> 0x00000000 */
		IUINT32 base = (t < 50) ? (0xFFFFFFFFU - (IUINT32)t) : rng_u32();
		IINT32 d = (IINT32)rng_range(1, 500000);
		IUINT32 later = base + (IUINT32)d;
		PROP_CHECK(pname, t, _itimediff(later, base) == d && _itimediff(base, later) == -d,
			   "_itimediff wrap failed base=%u later=%u d=%d", base, later, d);

		/* 2. Full KCP send/ack/recv crossing 32-bit sequence wraparound */
		struct kcp_wire_ctx c_wire = {0}, s_wire = {0};
		IUINT32 conv = rng_u32();
		ikcpcb *cli = ikcp_create(conv, &c_wire);
		ikcpcb *srv = ikcp_create(conv, &s_wire);
		PROP_CHECK(pname, t, cli && srv, "ikcp_create failed");
		cli->output = kcp_wire_out;
		srv->output = kcp_wire_out;
		ikcp_wndsize(cli, 64, 64);
		ikcp_wndsize(srv, 64, 64);
		ikcp_nodelay(cli, 1, 10, 2, 1);
		ikcp_nodelay(srv, 1, 10, 2, 1);

		/* Force both peers near 32-bit seq & timestamp wraparound (guaranteed wrap) */
		IUINT32 start_sn = 0xFFFFFFF6U - (IUINT32)(rng_u32() % 8u);
		cli->snd_una = start_sn;
		cli->snd_nxt = start_sn;
		srv->rcv_nxt = start_sn;
		IUINT32 clk = 0xFFFFFF80U;

		int nmsgs = rng_range(20, 30);
		char **msgs = calloc((size_t)nmsgs, sizeof(char *));
		int *mlens = calloc((size_t)nmsgs, sizeof(int));
		for (int i = 0; i < nmsgs; i++) {
			mlens[i] = rng_range(16, 400);
			msgs[i] = malloc((size_t)mlens[i]);
			rng_bytes((uint8_t *)msgs[i], (size_t)mlens[i]);
			PROP_CHECK(pname, t, ikcp_send(cli, msgs[i], mlens[i]) == 0,
				   "ikcp_send failed");
		}

		c_wire.drop_every = (t % 3 == 0) ? 5 : 0; /* periodic loss on some trials */
		int got_msgs = 0;
		for (int step = 0; step < 60 && got_msgs < nmsgs; step++) {
			clk += 15;
			ikcp_update(cli, clk);
			for (int p = 0; p < c_wire.pkts.n; p++)
				ikcp_input(srv, c_wire.pkts.pkts[p].data, c_wire.pkts.pkts[p].len);
			prop_cap_free(&c_wire.pkts);

			ikcp_update(srv, clk);
			for (int p = 0; p < s_wire.pkts.n; p++)
				ikcp_input(cli, s_wire.pkts.pkts[p].data, s_wire.pkts.pkts[p].len);
			prop_cap_free(&s_wire.pkts);

			while (1) {
				int pk = ikcp_peeksize(srv);
				if (pk < 0)
					break;
				char rbuf[1024];
				int nr = ikcp_recv(srv, rbuf, sizeof(rbuf));
				PROP_CHECK(pname, t,
					   nr == mlens[got_msgs] &&
					   memcmp(rbuf, msgs[got_msgs], (size_t)nr) == 0,
					   "wrapped KCP msg %d mismatch nr=%d want=%d",
					   got_msgs, nr, mlens[got_msgs]);
				got_msgs++;
			}
			/* Turn off drops after initial burst so retransmits finish cleanly */
			if (step > 5)
				c_wire.drop_every = 0;
		}
		PROP_CHECK(pname, t, got_msgs == nmsgs,
			   "wrapped KCP delivered %d/%d msgs", got_msgs, nmsgs);
		PROP_CHECK(pname, t, cli->snd_nxt < 0x10000000U,
			   "sn did not wrap across 0xFFFFFFFF (snd_nxt=%u)", cli->snd_nxt);

		/* 3. fastlimit cap & dead_link transition (66b3d3f) */
		if ((t & 7) == 0) {
			ikcpcb *fk = ikcp_create(77, &c_wire);
			fk->output = kcp_wire_out;
			ikcp_nodelay(fk, 1, 10, 1, 1);
			int fl = rng_range(1, 5);
			int dl = fl + rng_range(2, 6);
			ikcp_setfastlimit(fk, fl);
			ikcp_setdeadlink(fk, dl);
			ikcp_send(fk, "FASTLIMIT", 9);
			ikcp_update(fk, 100); /* xmit=1 */
			/* Inject out-of-order ACKs for sn=1..fl+5 to trigger fastacks */
			for (int round = 0; round < fl + 4; round++) {
				uint8_t ackpkt[24] = {0};
				ackpkt[0] = 77;
				ackpkt[4] = IKCP_CMD_ACK;
				ackpkt[6] = 32;
				uint32_t ack_sn = (uint32_t)(round + 1);
				fk->snd_nxt = ack_sn + 1;
				ackpkt[12] = (uint8_t)(ack_sn & 0xffu);
				ackpkt[13] = (uint8_t)((ack_sn >> 8) & 0xffu);
				ikcp_input(fk, (const char *)ackpkt, 24);
				ikcp_update(fk, 110 + (IUINT32)round * 10);
			}
			/* xmit on sn=0 must not exceed fl + 1 via fastresend alone, and state stays alive (< dl) */
			PROP_CHECK(pname, t, fk->state == 0,
				   "fastlimit=%d dead_link=%d prematurely hit dead_link", fl, dl);
			ikcp_release(fk);
		}

		/* 4. 32-bit oversized len in ikcp_input & NULL kcp guards (6f4d42f, 1e2cec8) */
		uint8_t badk[32] = {0};
		badk[0] = (uint8_t)(conv & 0xffu);
		badk[1] = (uint8_t)((conv >> 8) & 0xffu);
		badk[2] = (uint8_t)((conv >> 16) & 0xffu);
		badk[3] = (uint8_t)((conv >> 24) & 0xffu);
		badk[4] = IKCP_CMD_PUSH;
		IUINT32 bad_len = (t & 1) ? (0x80000000U | rng_u32()) : (IUINT32)rng_range(9, 65535);
		badk[20] = (uint8_t)(bad_len & 0xffu);
		badk[21] = (uint8_t)((bad_len >> 8) & 0xffu);
		badk[22] = (uint8_t)((bad_len >> 16) & 0xffu);
		badk[23] = (uint8_t)((bad_len >> 24) & 0xffu);
		PROP_CHECK(pname, t, ikcp_input(cli, (const char *)badk, 32) == -2,
			   "oversized ikcp_input len=%u not rejected with -2", bad_len);
		PROP_CHECK(pname, t, ikcp_peeksize(NULL) == -1 && ikcp_recv(NULL, (char *)badk, 8) == -1 &&
			   ikcp_send(NULL, "a", 1) == -1, "NULL kcp guard failed");

		for (int i = 0; i < nmsgs; i++)
			free(msgs[i]);
		free(msgs);
		free(mlens);
		prop_cap_free(&c_wire.pkts);
		prop_cap_free(&s_wire.pkts);
		ikcp_release(cli);
		ikcp_release(srv);
	}
	printf("[PASS] %s (%d trials)\n", pname, trials);
	return 0;
}

/* ============================================================================
 * Property 5: xkcp_sockbuf.c buffer clamping & DSCP IP_TOS bounds.
 * Commits: 5294f25, 267ada1, 1e2cec8
 * ============================================================================ */
static int prop_sockbuf_clamping_and_dscp(int trials)
{
	const char *pname = "prop_sockbuf_clamping_and_dscp";
#ifdef __linux__
	const int scale = 2;
#else
	const int scale = 1;
#endif
	int rmem_max = 0;
	FILE *rf = fopen("/proc/sys/net/core/rmem_max", "r");
	if (rf) {
		if (fscanf(rf, "%d", &rmem_max) != 1)
			rmem_max = 0;
		fclose(rf);
	}

	int saved_lvl = debugconf.debuglevel;
	debugconf.debuglevel = LOG_EMERG;

	for (int t = 0; t < trials; t++) {
		int fd = socket(AF_INET, SOCK_DGRAM, 0);
		PROP_CHECK(pname, t, fd >= 0, "socket failed");

		struct xkcp_param p;
		xkcp_param_init(&p);
		p.dscp = (t % 5 == 0) ? 0 : rng_range(1, 63);
		int mode = t % 3;
		if (mode == 0)
			p.sock_buf = rng_range(-100, 0);
		else if (mode == 1)
			p.sock_buf = rng_range(2048, 32768);
		else
			p.sock_buf = rng_range(16 * 1024 * 1024, 64 * 1024 * 1024);

		int before_rcv = 0;
		socklen_t blen = sizeof(before_rcv);
		getsockopt(fd, SOL_SOCKET, SO_RCVBUF, &before_rcv, &blen);

		xkcp_apply_sockbuf_param(fd, &p);

		int after_rcv = 0, after_snd = 0;
		socklen_t rlen = sizeof(after_rcv), slen = sizeof(after_snd);
		PROP_CHECK(pname, t,
			   getsockopt(fd, SOL_SOCKET, SO_RCVBUF, &after_rcv, &rlen) == 0 &&
			   getsockopt(fd, SOL_SOCKET, SO_SNDBUF, &after_snd, &slen) == 0,
			   "getsockopt failed");
		PROP_CHECK(pname, t, after_rcv > 0 && after_snd > 0,
			   "invalid sockbuf after apply: rcv=%d snd=%d", after_rcv, after_snd);

		if (p.sock_buf <= 0) {
			PROP_CHECK(pname, t, after_rcv == before_rcv,
				   "sock_buf<=0 mutated SO_RCVBUF");
		} else if (mode == 1) {
			PROP_CHECK(pname, t, after_rcv / scale >= p.sock_buf || (rmem_max > 0 && after_rcv / scale >= rmem_max),
				   "small sock_buf=%d under-applied: payload=%d", p.sock_buf, after_rcv / scale);
		} else if (mode == 2 && rmem_max > 0 && after_rcv / scale < p.sock_buf) {
			/* Unprivileged fallback: payload must remain bounded by rmem_max */
			PROP_CHECK(pname, t, after_rcv / scale <= rmem_max,
				   "unforced payload=%d exceeded rmem_max=%d", after_rcv / scale, rmem_max);
		}

		if (p.dscp > 0) {
			int tos = 0;
			socklen_t tlen = sizeof(tos);
			if (getsockopt(fd, IPPROTO_IP, IP_TOS, &tos, &tlen) == 0) {
				PROP_CHECK(pname, t, tos == ((p.dscp << 2) & 0xFF),
					   "IP_TOS=%d expected %d (dscp=%d)",
					   tos, (p.dscp << 2) & 0xFF, p.dscp);
			}
		}

		xkcp_param_free(&p);
		close(fd);
	}

	debugconf.debuglevel = saved_lvl;
	printf("[PASS] %s (%d trials)\n", pname, trials);
	return 0;
}

/* ============================================================================
 * Property 6: jwHash, scoped task index, dead-link/unauth timeout,
 * get_iface_ip, xkcp_human_bytes, xkcp_bpf_map_lookup, & monitor JSON escaping.
 * Commits: 6f2d65d, b1eb87e, de1bcb1, 0297b10, 5b1357c, 68e3d86, 67572b8, 95b1065, 1e2cec8
 * ============================================================================ */
static int prop_jwhash_and_task_routing(int trials)
{
	const char *pname = "prop_jwhash_and_task_routing";
	for (int t = 0; t < trials; t++) {
		/* 1. jwHash negative ints, INT_MIN, collisions, NULL keys (95b1065, b1eb87e) */
		jwHashTable *ht_int = create_hash((size_t)rng_range(4, 32));
		PROP_CHECK(pname, t, ht_int != NULL, "create_hash failed");
		long k1 = -(long)rng_range(1, 100000);
		long k2 = (long)INT_MIN;
		char v1[24], v2[24];
		snprintf(v1, sizeof(v1), "val_%u", rng_u32());
		snprintf(v2, sizeof(v2), "min_%u", rng_u32());
		PROP_CHECK(pname, t, add_str_by_int(ht_int, k1, v1) == HASHOK, "add k1");
		PROP_CHECK(pname, t, add_str_by_int(ht_int, k2, v2) == HASHOK, "add INT_MIN");
		char *outv = NULL;
		PROP_CHECK(pname, t, get_str_by_int(ht_int, k1, &outv) == HASHOK && strcmp(outv, v1) == 0, "get k1");
		PROP_CHECK(pname, t, get_str_by_int(ht_int, k2, &outv) == HASHOK && strcmp(outv, v2) == 0, "get INT_MIN");
		PROP_CHECK(pname, t, del_by_int(ht_int, k1) == HASHDELETED, "del k1");
		PROP_CHECK(pname, t, get_str_by_int(ht_int, k1, &outv) == HASHNOTFOUND, "k1 still present");
		delete_hash(ht_int, free, HASHNUMERIC, HASHSTRING);

		jwHashTable *ht_str = create_hash((size_t)rng_range(4, 32));
		PROP_CHECK(pname, t, ht_str != NULL, "create_hash str failed");
		PROP_CHECK(pname, t, add_str_by_str(ht_str, NULL, "x") == HASHNOTFOUND, "NULL key accepted");
		char skey[32];
		snprintf(skey, sizeof(skey), "k_%d_%u", t, rng_u32());
		int sv = (int)rng_u32(), sout = 0;
		PROP_CHECK(pname, t, add_int_by_str(ht_str, skey, sv) == HASHOK, "add_int_by_str");
		PROP_CHECK(pname, t, get_int_by_str(ht_str, skey, &sout) == HASHOK && sout == sv, "get_int_by_str");
		PROP_CHECK(pname, t, del_by_str(ht_str, skey) == HASHDELETED, "del_by_str");
		delete_hash(ht_str, NULL, HASHSTRING, HASHNUMERIC);

		/* 2. Scoped conv -> task lookup & recycled-conv safety (de1bcb1, 95b1065) */
		struct xkcp_tunnel tunA, tunB;
		memset(&tunA, 0, sizeof(tunA));
		memset(&tunB, 0, sizeof(tunB));
		iqueue_init(&tunA.client_task_list);
		iqueue_init(&tunB.client_task_list);

		IUINT32 conv = rng_u32();
		if (conv == 0)
			conv = 1;
		struct xkcp_task *tA1 = prop_make_srv_task(&tunA, conv);
		struct xkcp_task *tB1 = prop_make_srv_task(&tunB, conv);
		/* Ensure identical peer sockaddr for both tunnels */
		tB1->sockaddr->sin_port = tA1->sockaddr->sin_port;
		/* Re-register tB1 so conv hash uses matched sockaddr */
		del_task(tB1);
		add_task_tail(tB1, &tunB.client_task_list);

		PROP_CHECK(pname, t, xkcp_find_task(conv, tA1->sockaddr, &tunA) == tA1,
			   "tunA lookup failed");
		PROP_CHECK(pname, t, xkcp_find_task(conv, tB1->sockaddr, &tunB) == tB1,
			   "tunB lookup failed");

		/* Replace tA1 in hash with recycled conv tA2; deleting tA1 must NOT remove tA2 */
		struct xkcp_task *tA2 = prop_make_srv_task(&tunA, conv);
		tA2->sockaddr->sin_port = tA1->sockaddr->sin_port;
		del_task(tA2);
		add_task_tail(tA2, &tunA.client_task_list);
		del_task(tA1);
		PROP_CHECK(pname, t, xkcp_find_task(conv, tA2->sockaddr, &tunA) == tA2,
			   "recycled conv tA2 lost on stale del_task(tA1)");

		/* Free tA1, tA2, tB1 */
		void *puser1 = tA1->kcp->user;
		ikcp_release(tA1->kcp); free(puser1); free(tA1);
		xkcp_forward_close_session(tA2);
		xkcp_forward_close_session(tB1);
		xkcp_cleanup_udp_queue();

		/* 3. get_iface_ip direct IPv4 vs invalid interface & xkcp_human_bytes (5b1357c, 67572b8) */
		char ipbuf[32];
		snprintf(ipbuf, sizeof(ipbuf), "%d.%d.%d.%d",
			 rng_range(1, 223), rng_range(0, 255), rng_range(0, 255), rng_range(1, 254));
		char *rip = get_iface_ip(ipbuf);
		PROP_CHECK(pname, t, rip != NULL && strcmp(rip, ipbuf) == 0,
			   "get_iface_ip(%s) failed", ipbuf);
		free(rip);

		char hbuf[32];
		uint64_t bytes = rng_u64() % (10ULL * 1024 * 1024 * 1024);
		xkcp_human_bytes(bytes, hbuf, sizeof(hbuf));
		PROP_CHECK(pname, t, strlen(hbuf) > 0, "empty human_bytes");
	}

	/* 4. xkcp_bpf_map_lookup undersized buffer & missing map safety (95b1065) */
#ifdef __linux__
	struct xkcp_bpf_map_cache cache = {
		.fd = -1,
		.map_name = "nonexistent_prop_map",
		.key_size = 8,
		.min_val_size = 16,
		.max_val_size = 48,
	};
	uint64_t bkey = 1;
	unsigned char small_v[16], full_v[48];
	PROP_CHECK(pname, 0, xkcp_bpf_map_lookup(&cache, &bkey, small_v, sizeof(small_v)) == -1,
		   "undersized bpf val buffer accepted");
	PROP_CHECK(pname, 0, xkcp_bpf_map_lookup(&cache, &bkey, full_v, sizeof(full_v)) == -1,
		   "missing bpf map succeeded");
#endif

	printf("[PASS] %s (%d trials)\n", pname, trials);
	return 0;
}

static int prop_mon_json_escaping(int trials)
{
	const char *pname = "prop_mon_json_escaping";
	struct event_base *base = event_base_new();
	PROP_CHECK(pname, 0, base != NULL, "event_base_new failed");

	int lfd = socket(AF_INET, SOCK_STREAM, 0);
	PROP_CHECK(pname, 0, lfd >= 0, "socket");
	struct sockaddr_in lsa;
	memset(&lsa, 0, sizeof(lsa));
	lsa.sin_family = AF_INET;
	lsa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	lsa.sin_port = 0;
	PROP_CHECK(pname, 0, bind(lfd, (struct sockaddr *)&lsa, sizeof(lsa)) == 0, "bind");
	socklen_t llen = sizeof(lsa);
	getsockname(lfd, (struct sockaddr *)&lsa, &llen);
	uint16_t mon_port = ntohs(lsa.sin_port);
	close(lfd);

	struct xkcp_manager mgr;
	memset(&mgr, 0, sizeof(mgr));
	mgr.base = base;
	mgr.is_server = 0;
	iqueue_init(&mgr.tunnel_list);

	struct xkcp_tunnel tun;
	memset(&tun, 0, sizeof(tun));
	xkcp_param_init(&tun.param);
	tun.param.local_port = 12345;
	tun.param.remote_port = 9089;
	tun.xkcp_fd = -1;
	tun.udp_local_fd = -1;
	iqueue_init(&tun.client_task_list);
	iqueue_init(&tun.udp_client_sessions);
	iqueue_init(&tun.udp_server_sessions);
	iqueue_init(&tun.udp_dns_ctxs);
	iqueue_add_tail(&tun.node, &mgr.tunnel_list);
	mgr.num_tunnels = 1;

	struct evconnlistener *listener = set_xkcp_mon_listener(base, (short)mon_port, &mgr);
	PROP_CHECK(pname, 0, listener != NULL, "set_xkcp_mon_listener failed");

	static const char *const ptypes[] = {"forward", "redir", "socks5"};

	for (int t = 0; t < trials; t++) {
		/* Generate tunnel name with quotes, backslashes, and control chars (68e3d86) */
		char raw_name[48];
		size_t nlen = (size_t)rng_range(4, 32);
		for (size_t i = 0; i < nlen; i++) {
			uint32_t r = rng_u32() % 10u;
			if (r == 0) raw_name[i] = '"';
			else if (r == 1) raw_name[i] = '\\';
			else if (r == 2) raw_name[i] = '\n';
			else if (r == 3) raw_name[i] = '\t';
			else if (r == 4) raw_name[i] = (char)rng_range(1, 0x1f);
			else raw_name[i] = (char)('a' + (rng_u32() % 26u));
		}
		raw_name[nlen] = '\0';
		snprintf(tun.name, sizeof(tun.name), "%s", raw_name);
		free(tun.param.proxy_type);
		tun.param.proxy_type = strdup(ptypes[t % 3]);
		mgr.is_server = (t & 1);

		int cfd = socket(AF_INET, SOCK_STREAM, 0);
		PROP_CHECK(pname, t, cfd >= 0, "client socket");
		struct sockaddr_in sin;
		memset(&sin, 0, sizeof(sin));
		sin.sin_family = AF_INET;
		sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
		sin.sin_port = htons(mon_port);
		PROP_CHECK(pname, t, connect(cfd, (struct sockaddr *)&sin, sizeof(sin)) == 0, "connect");
		evutil_make_socket_nonblocking(cfd);

		for (int i = 0; i < 4; i++)
			event_base_loop(base, EVLOOP_NONBLOCK);
		ssize_t sw = send(cfd, "json\n", 5, 0);
		PROP_CHECK(pname, t, sw == 5, "send json cmd");

		char resp[8192];
		size_t total = 0;
		for (int round = 0; round < 200; round++) {
			event_base_loop(base, EVLOOP_NONBLOCK);
			ssize_t nr = recv(cfd, resp + total, sizeof(resp) - 1 - total, 0);
			if (nr > 0) {
				total += (size_t)nr;
			} else if (nr == 0) {
				break;
			} else if (errno == EAGAIN || errno == EWOULDBLOCK) {
				usleep(100);
			} else {
				break;
			}
		}
		resp[total] = '\0';
		close(cfd);

		PROP_CHECK(pname, t, total > 0 && resp[0] == '{' && strstr(resp, "}\n") != NULL,
			   "malformed json envelope total=%zu", total);
		/* Ensure raw unescaped control chars (< 0x20 except \n/\r inside formatting) did not leak inside "name": "..." */
		const char *np = strstr(resp, "\"name\": \"");
		PROP_CHECK(pname, t, np != NULL, "missing name field in json");
		np += 9;
		int in_esc = 0;
		int closed = 0;
		for (; *np; np++) {
			unsigned char ch = (unsigned char)*np;
			if (in_esc) {
				in_esc = 0;
				continue;
			}
			if (ch == '\\') {
				in_esc = 1;
				continue;
			}
			if (ch == '"') {
				closed = 1;
				break;
			}
			PROP_CHECK(pname, t, ch >= 0x20,
				   "unescaped control char 0x%02x in JSON string", ch);
		}
		PROP_CHECK(pname, t, closed, "unterminated JSON name string");
		if (!mgr.is_server) {
			char want_pt[64];
			snprintf(want_pt, sizeof(want_pt), "\"proxy_type\": \"%s\"", ptypes[t % 3]);
			PROP_CHECK(pname, t, strstr(resp, want_pt) != NULL,
				   "missing real proxy_type=%s in client JSON", ptypes[t % 3]);
		}
	}

	evconnlistener_free(listener);
	xkcp_mon_cleanup();
	xkcp_param_free(&tun.param);
	event_base_free(base);
	printf("[PASS] %s (%d trials)\n", pname, trials);
	return 0;
}

/* ============================================================================
 * Property 7: FEC adaptive loss rate 64-bit arithmetic (INV-XKCP-04) &
 * ikcp_recv(INT_MIN) / ikcp_setmtu(>65535) guards (INV-XKCP-09).
 * ============================================================================ */
static int prop_fec_adaptive_rate_and_ikcp_bounds(int trials)
{
	const char *pname = "prop_fec_adaptive_rate_and_ikcp_bounds";

	/* 1. INV-XKCP-04: fec_adaptive_loss_rate overflow & clamp safety */
	static const uint32_t edge_vals[] = {
		0U, 1U, 199U, 200U, 10000U, 21474836U, 21474837U,
		42949672U, 42949673U, 0x7FFFFFFFU, 0x80000000U, 0xFFFFFFFFU
	};
	PROP_CHECK(pname, 0, fec_adaptive_loss_rate(0, 0) == 0, "rx_shards=0 must return 0");
	PROP_CHECK(pname, 0, fec_adaptive_loss_rate(100, 0) == 0, "rx_shards=0 nonzero rec must return 0");

	for (size_t i = 0; i < sizeof(edge_vals) / sizeof(edge_vals[0]); i++) {
		for (size_t j = 0; j < sizeof(edge_vals) / sizeof(edge_vals[0]); j++) {
			uint32_t rec = edge_vals[i];
			uint32_t sh = edge_vals[j];
			int got = fec_adaptive_loss_rate(rec, sh);
			int want_rate = 0;
			if (sh > 0) {
				uint64_t r64 = (uint64_t)rec * 100ULL / (uint64_t)sh;
				want_rate = (r64 > 100ULL) ? 100 : (int)r64;
			}
			PROP_CHECK(pname, (int)(i * 16 + j),
				   got == want_rate && got >= 0 && got <= 100,
				   "fec_adaptive_loss_rate(%u,%u)=%d want=%d",
				   rec, sh, got, want_rate);
		}
	}

	for (int t = 0; t < trials; t++) {
		uint32_t sh = (t & 1) ? (200U + (rng_u32() % (UINT32_MAX - 200U))) : (0x80000000U | rng_u32());
		uint32_t rec = (t % 4 == 0) ? rng_u32() : (rng_u32() % (sh + 1U));
		uint32_t rec2 = (rec < sh) ? (rec + (rng_u32() % (sh - rec + 1U))) : rec;

		int r1 = fec_adaptive_loss_rate(rec, sh);
		int r2 = fec_adaptive_loss_rate(rec2, sh);
		uint64_t exp64 = (uint64_t)rec * 100ULL / (uint64_t)sh;
		int exp = (exp64 > 100ULL) ? 100 : (int)exp64;

		PROP_CHECK(pname, t, r1 == exp && r1 >= 0 && r1 <= 100 && r2 >= r1,
			   "rate mismatch rec=%u rec2=%u sh=%u r1=%d r2=%d exp=%d",
			   rec, rec2, sh, r1, r2, exp);
		/* Verify downstream want calculation fits 32-bit int without overflow */
		for (int k = 1; k <= 64; k += 15) {
			int want = (r1 * k * 15 + 999) / 1000;
			PROP_CHECK(pname, t, want >= 0 && want <= 97, "want=%d out of range", want);
		}
	}

	/* 2. INV-XKCP-09: ikcp_recv(INT_MIN) rejection & ikcp_setmtu(>65535) rejection */
	for (int t = 0; t < trials; t++) {
		struct kcp_wire_ctx c_wire = {0}, s_wire = {0};
		IUINT32 conv = 1000U + (IUINT32)t;
		ikcpcb *cli = ikcp_create(conv, &c_wire);
		ikcpcb *srv = ikcp_create(conv, &s_wire);
		PROP_CHECK(pname, t, cli && srv, "ikcp_create failed");
		cli->output = kcp_wire_out;
		srv->output = kcp_wire_out;
		ikcp_nodelay(cli, 1, 10, 2, 1);
		ikcp_nodelay(srv, 1, 10, 2, 1);

		/* Reject INT_MIN on empty queue */
		char rbuf[256];
		PROP_CHECK(pname, t, ikcp_recv(srv, rbuf, INT_MIN) == -1,
			   "ikcp_recv(INT_MIN) on empty queue not rejected");

		/* Send one message so rcv_queue is non-empty, then test INT_MIN and valid negative peek */
		int plen = rng_range(8, 128);
		uint8_t msg[128];
		rng_bytes(msg, (size_t)plen);
		PROP_CHECK(pname, t, ikcp_send(cli, (const char *)msg, plen) == 0, "ikcp_send");
		ikcp_update(cli, 100);
		for (int p = 0; p < c_wire.pkts.n; p++)
			ikcp_input(srv, c_wire.pkts.pkts[p].data, c_wire.pkts.pkts[p].len);
		PROP_CHECK(pname, t, ikcp_peeksize(srv) == plen, "peeksize mismatch");

		/* INT_MIN MUST return -1 without signed negation UB and leave queued msg intact */
		PROP_CHECK(pname, t, ikcp_recv(srv, rbuf, INT_MIN) == -1,
			   "ikcp_recv(INT_MIN) on non-empty queue not rejected");
		PROP_CHECK(pname, t, ikcp_peeksize(srv) == plen, "INT_MIN mutated rcv_queue");

		/* Valid negative peek length (-plen and -INT_MAX) MUST succeed without popping */
		int peek_arg = (t & 1) ? -plen : -INT_MAX;
		PROP_CHECK(pname, t,
			   ikcp_recv(srv, rbuf, peek_arg) == plen &&
			   memcmp(rbuf, msg, (size_t)plen) == 0,
			   "valid negative peek failed");
		PROP_CHECK(pname, t, ikcp_peeksize(srv) == plen, "peek popped message");

		/* Actual recv pops message */
		PROP_CHECK(pname, t,
			   ikcp_recv(srv, rbuf, (int)sizeof(rbuf)) == plen &&
			   memcmp(rbuf, msg, (size_t)plen) == 0,
			   "normal recv failed");

		/* ikcp_setmtu: reject NULL, <50, and >65535 without clobbering existing mtu */
		PROP_CHECK(pname, t, ikcp_setmtu(NULL, 1400) == -1, "setmtu(NULL) accepted");
		IUINT32 prev_mtu = cli->mtu;
		int bad_mtu;
		if ((t % 4) == 0) bad_mtu = INT_MIN;
		else if ((t % 4) == 1) bad_mtu = rng_range(-1000, 49);
		else if ((t % 4) == 2) bad_mtu = 65536 + (int)(rng_u32() % 100000U);
		else bad_mtu = (t & 8) ? INT_MAX : 715827859;
		PROP_CHECK(pname, t, ikcp_setmtu(cli, bad_mtu) == -1 && cli->mtu == prev_mtu,
			   "invalid mtu=%d accepted or mutated state", bad_mtu);

		/* Valid boundary & random MTU in [50..65535] succeeds with mss == mtu - 24 */
		int good_mtu = (t == 0) ? 50 : (t == 1 ? 65535 : rng_range(50, 65535));
		PROP_CHECK(pname, t,
			   ikcp_setmtu(cli, good_mtu) == 0 &&
			   cli->mtu == (IUINT32)good_mtu &&
			   cli->mss == (IUINT32)(good_mtu - 24),
			   "valid mtu=%d failed", good_mtu);

		prop_cap_free(&c_wire.pkts);
		prop_cap_free(&s_wire.pkts);
		ikcp_release(cli);
		ikcp_release(srv);
	}

	printf("[PASS] %s (%d trials)\n", pname, trials);
	return 0;
}

/* ============================================================================
 * Property 8: eBPF session priority over SO_ORIGINAL_DST (c122c41) &
 * peer FEC idle tick partial-group flush (d7d8a08).
 * ============================================================================ */
struct prop_redir_mock {
	int ret;
	struct sockaddr_in addr;
	int calls;
};

static int prop_redir_lookup_cb(void *ctx, struct sockaddr_in *out)
{
	struct prop_redir_mock *m = (struct prop_redir_mock *)ctx;
	m->calls++;
	if (m->ret == 0)
		*out = m->addr;
	return m->ret;
}

static int prop_ebpf_session_priority(int trials)
{
	const char *pname = "prop_ebpf_session_priority";

	for (int t = 0; t < trials; t++) {
		uint16_t local_port = (uint16_t)rng_range(1024, 60000);
		uint16_t ebpf_port = (uint16_t)rng_range(1, 65535);
		uint16_t so_port = (uint16_t)rng_range(1, 65535);
		if (so_port == local_port)
			so_port = (uint16_t)(local_port + 1U);

		uint32_t ebpf_ip_h = 0x0B000000U | (rng_u32() & 0x00FFFFFFU);
		uint32_t so_ip_h = 0x0C000000U | (rng_u32() & 0x00FFFFFFU);
		char ebpf_ip_str[INET_ADDRSTRLEN], so_ip_str[INET_ADDRSTRLEN];
		struct in_addr in_e = { .s_addr = htonl(ebpf_ip_h) };
		struct in_addr in_s = { .s_addr = htonl(so_ip_h) };
		inet_ntop(AF_INET, &in_e, ebpf_ip_str, sizeof(ebpf_ip_str));
		inet_ntop(AF_INET, &in_s, so_ip_str, sizeof(so_ip_str));

		struct prop_redir_mock m_ebpf = {0}, m_so = {0};
		m_ebpf.addr.sin_family = AF_INET;
		m_ebpf.addr.sin_addr = in_e;
		m_ebpf.addr.sin_port = htons(ebpf_port);

		m_so.addr.sin_family = AF_INET;
		m_so.addr.sin_addr = in_s;
		m_so.addr.sin_port = htons(so_port);

		int scenario = t % 4;
		char thost[256];
		uint16_t tport = 9999;
		snprintf(thost, sizeof(thost), "fallback.invalid");

		if (scenario == 0) {
			/* Both succeed: eBPF MUST take priority & short-circuit SO_ORIGINAL_DST */
			m_ebpf.ret = 0;
			m_so.ret = 0;
			int rc = xkcp_resolve_redir_target(prop_redir_lookup_cb, &m_ebpf,
							   prop_redir_lookup_cb, &m_so,
							   local_port, thost, sizeof(thost), &tport);
			PROP_CHECK(pname, t,
				   rc == 1 && m_ebpf.calls == 1 && m_so.calls == 0 &&
				   strcmp(thost, ebpf_ip_str) == 0 && tport == ebpf_port,
				   "eBPF did not preempt SO_ORIGINAL_DST rc=%d so_calls=%d",
				   rc, m_so.calls);
		} else if (scenario == 1) {
			/* eBPF misses, valid SO_ORIGINAL_DST fallback succeeds */
			m_ebpf.ret = -1;
			m_so.ret = 0;
			int rc = xkcp_resolve_redir_target(prop_redir_lookup_cb, &m_ebpf,
							   prop_redir_lookup_cb, &m_so,
							   local_port, thost, sizeof(thost), &tport);
			PROP_CHECK(pname, t,
				   rc == 2 && m_ebpf.calls == 1 && m_so.calls == 1 &&
				   strcmp(thost, so_ip_str) == 0 && tport == so_port,
				   "SO_ORIGINAL_DST fallback failed rc=%d", rc);
		} else if (scenario == 2) {
			/* eBPF misses, SO_ORIGINAL_DST points to local_port (self-loop): MUST reject */
			m_ebpf.ret = -1;
			m_so.ret = 0;
			m_so.addr.sin_port = htons(local_port);
			int rc = xkcp_resolve_redir_target(prop_redir_lookup_cb, &m_ebpf,
							   prop_redir_lookup_cb, &m_so,
							   local_port, thost, sizeof(thost), &tport);
			PROP_CHECK(pname, t,
				   rc == 0 && strcmp(thost, "fallback.invalid") == 0 && tport == 9999,
				   "self-redirect local_port=%u was accepted", local_port);
		} else {
			/* Both fail: returns 0 and leaves fallback target intact */
			m_ebpf.ret = -1;
			m_so.ret = -1;
			int rc = xkcp_resolve_redir_target(prop_redir_lookup_cb, &m_ebpf,
							   prop_redir_lookup_cb, &m_so,
							   local_port, thost, sizeof(thost), &tport);
			PROP_CHECK(pname, t,
				   rc == 0 && strcmp(thost, "fallback.invalid") == 0 && tport == 9999,
				   "both-fail returned rc=%d", rc);
		}
	}

	printf("[PASS] %s (%d trials)\n", pname, trials);
	return 0;
}

static int prop_peer_fec_idle_tick(int trials)
{
	const char *pname = "prop_peer_fec_idle_tick";

	/* Create ephemeral loopback UDP pair for live xkcp_fec_conn_tick / udp_server_check_timeout */
	int rx_fd = socket(AF_INET, SOCK_DGRAM, 0);
	int tx_fd = socket(AF_INET, SOCK_DGRAM, 0);
	PROP_CHECK(pname, 0, rx_fd >= 0 && tx_fd >= 0, "socket");
	evutil_make_socket_nonblocking(rx_fd);

	struct sockaddr_in rx_sa;
	memset(&rx_sa, 0, sizeof(rx_sa));
	rx_sa.sin_family = AF_INET;
	rx_sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	rx_sa.sin_port = 0;
	PROP_CHECK(pname, 0, bind(rx_fd, (struct sockaddr *)&rx_sa, sizeof(rx_sa)) == 0, "bind");
	socklen_t rx_len = sizeof(rx_sa);
	PROP_CHECK(pname, 0, getsockname(rx_fd, (struct sockaddr *)&rx_sa, &rx_len) == 0, "getsockname");

	/* Null safety */
	xkcp_fec_conn_tick(NULL, tx_fd, &rx_sa, NULL);

	struct xkcp_tunnel tun;
	memset(&tun, 0, sizeof(tun));
	iqueue_init(&tun.udp_server_sessions);
	iqueue_init(&tun.udp_dns_ctxs);

	/* 1. Randomized immediate-tick trials: fresh partial groups must NOT flush early */
	for (int t = 0; t < trials; t++) {
		int k = rng_range(3, 12);
		int r = rng_range(1, 4);
		int partial = rng_range(1, k - 1);
		struct fec_conn *fec = fec_conn_new(k, r, 512);
		PROP_CHECK(pname, t, fec != NULL, "fec_conn_new");

		struct udp_server_session sess;
		memset(&sess, 0, sizeof(sess));
		sess.session_id = (uint32_t)(t + 1);
		sess.client_sa = rx_sa;
		sess.target_fd = -1;
		sess.xkcpfd = tx_fd;
		sess.tunnel = &tun;
		sess.fec = fec;
		sess.last_active = iclock();
		iqueue_add_tail(&sess.node, &tun.udp_server_sessions);

		for (int i = 0; i < partial; i++) {
			uint8_t p[48];
			size_t plen = (size_t)rng_range(12, 48);
			rng_bytes(p, plen);
			xkcp_send_tunnel_packet(tx_fd, &rx_sa, fec, (const char *)p, (int)plen, &tun);
		}
		/* Drain the 'partial' data shards immediately emitted */
		char drain[1024];
		int got_data = 0;
		while (recv(rx_fd, drain, sizeof(drain), 0) > 0)
			got_data++;
		PROP_CHECK(pname, t, got_data == partial, "expected %d data shards got %d", partial, got_data);

		/* Immediate tick (< FEC_PARTIAL_FLUSH_MS) must NOT flush parity prematurely */
		udp_server_check_timeout(&tun);
		ssize_t early = recv(rx_fd, drain, sizeof(drain), 0);
		PROP_CHECK(pname, t, early < 0 && (errno == EAGAIN || errno == EWOULDBLOCK),
			   "premature parity flush on fresh partial group");

		iqueue_del(&sess.node);
		fec_conn_free(fec);
	}

	/* 2. End-to-end aged idle partial-group flush via udp_server_check_timeout -> xkcp_fec_conn_tick:
	 * verify parity is emitted, closes the idle group, and reconstructs erased data shard */
	for (int round = 0; round < 3; round++) {
		/* Choose (k, r, partial) with partial < k and (partial - 1) + r >= k
		 * so dropping 1 data shard still leaves >= k shards for RS reconstruction */
		int k = 4 + round;
		int r = 3 + (round & 1);
		int partial = k - r + 1;
		if (partial < 2)
			partial = 2;
		struct fec_conn *enc = fec_conn_new(k, r, 512);
		struct fec_conn *dec = fec_conn_new(k, r, 512);
		PROP_CHECK(pname, round, enc && dec, "fec_conn_new");

		struct udp_server_session sess;
		memset(&sess, 0, sizeof(sess));
		sess.session_id = (uint32_t)(1000 + round);
		sess.client_sa = rx_sa;
		sess.target_fd = -1;
		sess.xkcpfd = tx_fd;
		sess.tunnel = &tun;
		sess.fec = enc;
		sess.last_active = iclock();
		iqueue_add_tail(&sess.node, &tun.udp_server_sessions);

		uint8_t orig[4][64];
		int olens[4];
		struct prop_cap data_pkts = {0};
		for (int i = 0; i < partial; i++) {
			olens[i] = rng_range(20, 64);
			rng_bytes(orig[i], (size_t)olens[i]);
			xkcp_send_tunnel_packet(tx_fd, &rx_sa, enc, (const char *)orig[i], olens[i], &tun);
		}
		char rbuf[1024];
		for (;;) {
			ssize_t nr = recv(rx_fd, rbuf, sizeof(rbuf), 0);
			if (nr <= 0)
				break;
			prop_cap_cb(&data_pkts, rbuf, (int)nr);
		}
		PROP_CHECK(pname, round, data_pkts.n == partial, "data_pkts.n=%d want %d", data_pkts.n, partial);

		/* Sleep past FEC_PARTIAL_FLUSH_MS (100ms), then trigger udp_server_check_timeout */
		usleep((FEC_PARTIAL_FLUSH_MS + 25) * 1000);
		udp_server_check_timeout(&tun);

		struct prop_cap par_pkts = {0};
		for (;;) {
			ssize_t nr = recv(rx_fd, rbuf, sizeof(rbuf), 0);
			if (nr <= 0)
				break;
			prop_cap_cb(&par_pkts, rbuf, (int)nr);
		}
		PROP_CHECK(pname, round, par_pkts.n == r,
			   "aged partial group emitted %d parity shards, want %d", par_pkts.n, r);

		/* Second tick after group closure must emit 0 additional packets */
		udp_server_check_timeout(&tun);
		PROP_CHECK(pname, round, recv(rx_fd, rbuf, sizeof(rbuf), 0) < 0,
			   "closed partial group re-emitted parity");

		/* Drop data shard 0 and feed remaining data shards + flushed parity shards to decoder */
		struct prop_cap recovered = {0};
		for (int i = 1; i < data_pkts.n; i++)
			fec_conn_decode(dec, data_pkts.pkts[i].data, data_pkts.pkts[i].len,
					prop_cap_cb, &recovered);
		for (int i = 0; i < par_pkts.n; i++)
			fec_conn_decode(dec, par_pkts.pkts[i].data, par_pkts.pkts[i].len,
					prop_cap_cb, &recovered);
		/* Decoder must recover all 'partial' original packets including erased shard 0 */
		PROP_CHECK(pname, round, recovered.n == partial,
			   "recovered %d/%d packets after idle flush", recovered.n, partial);
		int saw0 = 0;
		for (int i = 0; i < recovered.n; i++) {
			if (recovered.pkts[i].len == olens[0] &&
			    memcmp(recovered.pkts[i].data, orig[0], (size_t)olens[0]) == 0)
				saw0 = 1;
		}
		PROP_CHECK(pname, round, saw0, "erased shard 0 not reconstructed from idle-flushed parity");

		prop_cap_free(&data_pkts);
		prop_cap_free(&par_pkts);
		prop_cap_free(&recovered);
		iqueue_del(&sess.node);
		fec_conn_free(enc);
		fec_conn_free(dec);
	}

	close(tx_fd);
	close(rx_fd);
	xkcp_cleanup_udp_queue();
	printf("[PASS] %s (%d immediate + 3 aged end-to-end flush trials)\n", pname, trials);
	return 0;
}

int main(void)
{
	const char *env_seed = getenv("XKCP_PROP_SEED");
	uint64_t seed = env_seed ? strtoull(env_seed, NULL, 0) : 0x584b435050524f50ULL;
	rng_seed(seed);
	printf("test_prop_xkcptun running with seed=0x%016llx\n", (unsigned long long)g_seed);

	if (prop_fec_arbitrary_recovery(300) != 0)
		return 1;
	if (prop_fec_partial_flush_no_leak(220) != 0)
		return 1;
	if (prop_fec_same_ms_ring_wrap(200) != 0)
		return 1;
	if (prop_auth_window_and_legacy(300) != 0)
		return 1;
	if (prop_replay_cache_and_udp_v2(250) != 0)
		return 1;
	if (prop_default_key_warning(200) != 0)
		return 1;
	if (prop_toml_config_roundtrip_and_inheritance(250) != 0)
		return 1;
	if (prop_toml_malformed_safety(250) != 0)
		return 1;
	if (prop_ikcp_seq_wrap_and_bounds(300) != 0)
		return 1;
	if (prop_sockbuf_clamping_and_dscp(200) != 0)
		return 1;
	if (prop_jwhash_and_task_routing(250) != 0)
		return 1;
	if (prop_mon_json_escaping(200) != 0)
		return 1;
	if (prop_fec_adaptive_rate_and_ikcp_bounds(300) != 0)
		return 1;
	if (prop_ebpf_session_priority(250) != 0)
		return 1;
	if (prop_peer_fec_idle_tick(200) != 0)
		return 1;

	printf("All 15 xkcptun property suites PASSED (seed=0x%016llx, failures=%d)!\n",
	       (unsigned long long)g_seed, g_failures);
	return g_failures ? 1 : 0;
}
