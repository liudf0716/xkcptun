/*
 * Unit tests for the FEC module: encode groups, erase shards in every
 * possible pattern (exhaustive for small sizes, random for large ones),
 * optionally shuffle and duplicate the survivors, then verify that the
 * decoder reconstructs the original packets.
 *
 * Build: see CMakeLists.txt target test_fec
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "fec.h"

struct pktbuf {
	char *data;
	int len;
};

struct caplist {
	struct pktbuf *pkts;
	int n, cap;
};

static void cap_add(void *arg, const char *pkt, int len)
{
	struct caplist *c = arg;
	if (c->n == c->cap) {
		c->cap = c->cap ? c->cap * 2 : 64;
		c->pkts = realloc(c->pkts, (size_t)c->cap * sizeof(struct pktbuf));
	}
	c->pkts[c->n].data = malloc(len);
	memcpy(c->pkts[c->n].data, pkt, len);
	c->pkts[c->n].len = len;
	c->n++;
}

static void cap_free(struct caplist *c)
{
	int i;
	for (i = 0; i < c->n; i++)
		free(c->pkts[i].data);
	free(c->pkts);
	memset(c, 0, sizeof(*c));
}

struct outlist {
	char **data;
	int *lens;
	int n;
	int expect;
};

static void out_collect(void *arg, const char *pkt, int len)
{
	struct outlist *o = arg;
	if (o->n < o->expect) {
		o->data[o->n] = malloc(len);
		memcpy(o->data[o->n], pkt, len);
		o->lens[o->n] = len;
	}
	o->n++;
}

static unsigned int rnd_state = 12345;

static unsigned int rnd(void)
{
	rnd_state = rnd_state * 1103515245 + 12345;
	return rnd_state >> 16;
}

/* Reference byte-by-byte GF(2^8) (poly 0x11d) for bit-exact parity checks */
static uint8_t ref_gf_exp[512];
static uint8_t ref_gf_log[256];
static int ref_gf_ready = 0;

static void ref_gf_init(void)
{
	int i, x = 1;
	if (ref_gf_ready)
		return;
	for (i = 0; i < 255; i++) {
		ref_gf_exp[i] = (uint8_t)x;
		ref_gf_log[x] = (uint8_t)i;
		x <<= 1;
		if (x & 0x100)
			x ^= 0x11d;
	}
	for (; i < 512; i++)
		ref_gf_exp[i] = ref_gf_exp[i - 255];
	ref_gf_ready = 1;
}

static uint8_t ref_gmul(uint8_t a, uint8_t b)
{
	if (!a || !b)
		return 0;
	return ref_gf_exp[ref_gf_log[a] + ref_gf_log[b]];
}

static uint8_t ref_ginv(uint8_t a)
{
	return ref_gf_exp[255 - ref_gf_log[a]];
}

/* Verify that fec_conn_encode produces bit-identical parity bytes to naive
 * reference gmul across SIMD/scalar tail lengths and (k, r) combinations,
 * and that fec_conn_decode reconstructs erasures bit-identically. */
static int test_ref_bit_exact(void)
{
	static const int configs[][2] = {
		{1, 1}, {3, 2}, {4, 3}, {10, 3}, {20, 5}, {32, 8}, {50, 14}
	};
	static const int lengths[] = {
		1, 2, 7, 8, 9, 15, 16, 17, 31, 32, 33, 63, 64, 65, 127, 128, 129, 511, 1350, 1400
	};
	int ci, li, fails = 0;

	ref_gf_init();

	for (ci = 0; ci < (int)(sizeof(configs) / sizeof(configs[0])); ci++) {
		int k = configs[ci][0];
		int r = configs[ci][1];
		struct fec_conn *enc = fec_conn_new(k, r, 1400);
		struct fec_conn *dec = fec_conn_new(k, r, 1400);

		if (!enc || !dec) {
			fec_conn_free(enc);
			fec_conn_free(dec);
			return 1;
		}

		for (li = 0; li < (int)(sizeof(lengths) / sizeof(lengths[0])); li++) {
			int base_len = lengths[li];
			struct caplist sent = {0};
			struct outlist out = {0};
			char *orig[FEC_SHARD_MAX];
			int olen[FEC_SHARD_MAX];
			int width = 0;
			int i, j, w;

			for (i = 0; i < k; i++) {
				/* mix exact boundary length and shorter shards */
				int plen = (i == 0) ? base_len : ((base_len > 1 && (i & 1)) ? (base_len - (i % base_len)) : base_len);
				if (plen < 1)
					plen = 1;
				olen[i] = plen;
				orig[i] = malloc((size_t)plen);
				for (j = 0; j < plen; j++)
					orig[i][j] = (char)(rnd() & 0xff);
				if (plen + 2 > width)
					width = plen + 2;
				fec_conn_encode(enc, orig[i], plen, cap_add, &sent);
			}

			if (sent.n != k + r) {
				fprintf(stderr, "FAIL ref bit-exact k=%d r=%d len=%d: sent.n=%d\n",
					k, r, base_len, sent.n);
				fails++;
			} else {
				uint8_t *ref_par = calloc((size_t)width, 1);
				for (i = 0; i < r; i++) {
					const char *got_pkt = sent.pkts[k + i].data;
					int got_len = sent.pkts[k + i].len;
					memset(ref_par, 0, (size_t)width);
					for (j = 0; j < k; j++) {
						uint8_t cf = ref_ginv((uint8_t)(i ^ (r + j)));
						uint8_t plen_hi = (uint8_t)(olen[j] >> 8);
						uint8_t plen_lo = (uint8_t)(olen[j] & 0xff);
						ref_par[0] ^= ref_gmul(cf, plen_hi);
						ref_par[1] ^= ref_gmul(cf, plen_lo);
						for (w = 0; w < olen[j]; w++)
							ref_par[2 + w] ^= ref_gmul(cf, (uint8_t)orig[j][w]);
					}
					if (got_len != FEC_HDR_SIZE + width ||
					    memcmp(got_pkt + FEC_HDR_SIZE, ref_par, (size_t)width) != 0) {
						fprintf(stderr, "FAIL ref bit-exact parity mismatch k=%d r=%d len=%d row=%d\n",
							k, r, base_len, i);
						fails++;
						break;
					}
				}
				free(ref_par);

				/* Erase first r data shards and decode */
				out.expect = k;
				out.data = calloc((size_t)k, sizeof(char *));
				out.lens = calloc((size_t)k, sizeof(int));
				for (i = r; i < k + r; i++)
					fec_conn_decode(dec, sent.pkts[i].data, sent.pkts[i].len,
							out_collect, &out);
				if (out.n != k) {
					fprintf(stderr, "FAIL ref bit-exact decode k=%d r=%d len=%d: out.n=%d\n",
						k, r, base_len, out.n);
					fails++;
				} else {
					int *used = calloc((size_t)k, sizeof(int));
					for (i = 0; i < k; i++) {
						int match = 0;
						for (j = 0; j < k; j++) {
							if (!used[j] && out.lens[j] == olen[i] &&
							    memcmp(out.data[j], orig[i], (size_t)olen[i]) == 0) {
								used[j] = 1;
								match = 1;
								break;
							}
						}
						if (!match) {
							fprintf(stderr, "FAIL ref bit-exact recover mismatch k=%d r=%d len=%d shard=%d\n",
								k, r, base_len, i);
							fails++;
							break;
						}
					}
					free(used);
				}
				for (i = 0; i < k; i++)
					free(out.data[i]);
				free(out.data);
				free(out.lens);
			}

			for (i = 0; i < k; i++)
				free(orig[i]);
			cap_free(&sent);
		}
		fec_conn_free(enc);
		fec_conn_free(dec);
	}

	/* High-rate (>64 groups within 1 ms) FIFO ring wrap stress test */
	{
		const int k = 10, r = 3, ring_groups = 128, total_groups = 1024;
		struct fec_conn *enc = fec_conn_new(k, r, 256);
		struct fec_conn *dec = fec_conn_new(k, r, 256);
		struct caplist stream = {0};
		struct outlist out = {0};
		char pkt[128];
		int g, i;

		for (g = 0; g < ring_groups; g++) {
			for (i = 0; i < k; i++) {
				memset(pkt, (g + i) & 0xff, sizeof(pkt));
				fec_conn_encode(enc, pkt, sizeof(pkt), cap_add, &stream);
			}
		}

		out.expect = total_groups * k;
		out.data = calloc((size_t)out.expect, sizeof(char *));
		out.lens = calloc((size_t)out.expect, sizeof(int));
		for (g = 0; g < total_groups; g++) {
			int base = (g % ring_groups) * (k + r);
			for (i = r; i < k + r; i++)
				fec_conn_decode(dec, stream.pkts[base + i].data,
						stream.pkts[base + i].len,
						out_collect, &out);
		}
		if (out.n != out.expect) {
			fprintf(stderr, "FAIL high-rate FIFO ring test: decoded %d pkts, want %d\n",
				out.n, out.expect);
			fails++;
		}
		for (i = 0; i < out.expect; i++)
			free(out.data[i]);
		free(out.data);
		free(out.lens);
		cap_free(&stream);
		fec_conn_free(enc);
		fec_conn_free(dec);
	}

	return fails;
}

/* test one group: k originals -> sent packets -> erase subset -> decode */
static int run_case(int k, int r, uint64_t erase_mask, int shuffle, int dup,
		    int payload_max)
{
	struct fec_conn *enc, *dec;
	struct caplist sent = {0}, surv = {0};
	struct outlist out;
	char **orig;
	int *olen;
	int i, j, fail = 0;

	orig = calloc(k, sizeof(char *));
	olen = calloc(k, sizeof(int));
	for (i = 0; i < k; i++) {
		olen[i] = (int)(rnd() % (unsigned int)payload_max) + 1;
		orig[i] = malloc(olen[i]);
		for (j = 0; j < olen[i]; j++)
			orig[i][j] = (char)(rnd() & 0xff);
	}

	enc = fec_conn_new(k, r, payload_max);
	dec = fec_conn_new(k, r, payload_max);
	if (!enc || !dec) {
		fprintf(stderr, "fec_conn_new failed k=%d r=%d\n", k, r);
		return 1;
	}

	for (i = 0; i < k; i++)
		fec_conn_encode(enc, orig[i], olen[i], cap_add, &sent);

	/* survivors = sent minus erased */
	for (i = 0; i < sent.n; i++)
		if (!((erase_mask >> i) & 1u))
			cap_add(&surv, sent.pkts[i].data, sent.pkts[i].len);

	/* optional duplication of even-indexed survivors */
	if (dup)
		for (i = 0; i < surv.n; i += 2)
			cap_add(&surv, surv.pkts[i].data, surv.pkts[i].len);

	/* optional shuffle */
	if (shuffle)
		for (i = surv.n - 1; i > 0; i--) {
			j = (int)(rnd() % (unsigned int)(i + 1));
			struct pktbuf t = surv.pkts[i];
			surv.pkts[i] = surv.pkts[j];
			surv.pkts[j] = t;
		}

	memset(&out, 0, sizeof(out));
	out.expect = k;
	out.data = calloc(k, sizeof(char *));
	out.lens = calloc(k, sizeof(int));

	for (i = 0; i < surv.n; i++)
		fec_conn_decode(dec, surv.pkts[i].data, surv.pkts[i].len,
				out_collect, &out);

	if (out.n != k) {
		fail = 1;
		fprintf(stderr, "FAIL k=%d r=%d mask=%llx: delivered %d pkts, want %d\n",
			k, r, (unsigned long long)erase_mask, out.n, k);
	} else {
		/* delivery may be reordered: verify as a multiset */
		int *used = calloc(k, sizeof(int));
		for (i = 0; i < k && !fail; i++) {
			int match = 0;
			for (j = 0; j < k; j++) {
				if (used[j] || out.lens[j] != olen[i])
					continue;
				if (memcmp(out.data[j], orig[i], olen[i]) == 0) {
					used[j] = 1;
					match = 1;
					break;
				}
			}
			if (!match) {
				fail = 1;
				fprintf(stderr, "FAIL k=%d r=%d mask=%llx: shard %d missing or corrupted\n",
					k, r, (unsigned long long)erase_mask, i);
			}
		}
		free(used);
	}

	for (i = 0; i < k; i++) {
		free(orig[i]);
		free(out.data[i]);
	}
	free(orig);
	free(olen);
	free(out.data);
	free(out.lens);
	cap_free(&sent);
	cap_free(&surv);
	fec_conn_free(enc);
	fec_conn_free(dec);
	return fail;
}

int main(void)
{
	int k, r, fails = 0;
	uint64_t mask;
	long cases = 0;

	/* exhaustive erasure patterns for small groups:
	 * every subset of the k+r sent packets is a candidate erasure set;
	 * only subsets with popcount <= r must be recoverable. */
	for (k = 1; k <= 10; k++) {
		for (r = 0; r <= 4; r++) {
			int n = k + r;
			uint32_t limit = 1u << n;
			for (mask = 0; mask < limit; mask++) {
				int erased = __builtin_popcount(mask);
				if (erased > r)
					continue;
		fails += run_case(k, r, (uint64_t)mask,
				  (mask & 0x100) != 0,
				  (mask & 0x200) != 0,
						  200 + (k * 37 + r * 11) % 100);
				cases++;
			}
		}
	}

	/* random larger configurations */
	{
		int trial;
		for (trial = 0; trial < 300; trial++) {
			k = 20 + (int)(rnd() % 40);	/* up to ~59 */
			r = 1 + (int)(rnd() % 5);
			mask = 0;
		{
			int pos[128], i, erased = 0, t = (int)(rnd() % (unsigned int)r) + 1;
			for (i = 0; i < k + r; i++)
				pos[i] = i;
			for (i = 0; i < t; i++) {
				int pick = (int)(rnd() % (unsigned int)(k + r - i)) + i;
				int tmp = pos[i]; pos[i] = pos[pick]; pos[pick] = tmp;
				mask |= (uint64_t)1 << pos[i];
				erased++;
			}
				if (erased > r)
					continue;
			}
			fails += run_case(k, r, mask, 1, 1, 1400);
			cases++;
		}
	}

	printf("fec tests: %ld cases, %d failures\n", cases, fails);

	fails += test_ref_bit_exact();

	/* Regression test: partial group tick flush after a larger full group
	 * must not leak stale shard lengths or payload bytes into parity */
	{
		struct fec_conn *enc = fec_conn_new(4, 3, 512);
		struct fec_conn *dec = fec_conn_new(4, 3, 512);
		struct caplist g1 = {0}, g2 = {0};
		struct outlist out = {0};
		char big[200], small0[32], small1[32];

		memset(big, 'A', sizeof(big));
		memset(small0, 'B', sizeof(small0));
		memset(small1, 'C', sizeof(small1));

		for (int i = 0; i < 4; i++)
			fec_conn_encode(enc, big, sizeof(big), cap_add, &g1);

		fec_conn_encode(enc, small0, sizeof(small0), cap_add, &g2);
		fec_conn_encode(enc, small1, sizeof(small1), cap_add, &g2);
		usleep((FEC_PARTIAL_FLUSH_MS + 20) * 1000);
		fec_conn_tick(enc, cap_add, &g2);

		/* g2 should have 2 data shards + 3 parity shards; parity size must
		 * reflect small shards (32+2+8 = 42), NOT stale 200-byte group 1 */
		if (g2.n != 5 || g2.pkts[2].len != FEC_HDR_SIZE + 2 + (int)sizeof(small0)) {
			fprintf(stderr, "FAIL partial flush parity size: n=%d par_len=%d\n",
				g2.n, g2.n > 2 ? g2.pkts[2].len : -1);
			fails++;
		} else {
			/* Drop shard 0 of g2 and feed shard 1 + 3 parity shards:
			 * must recover small0 and NOT resurrect stale 'A' shards */
			out.expect = 4;
			out.data = calloc(4, sizeof(char *));
			out.lens = calloc(4, sizeof(int));
			for (int i = 1; i < g2.n; i++)
				fec_conn_decode(dec, g2.pkts[i].data, g2.pkts[i].len, out_collect, &out);
			if (out.n != 2 ||
			    out.lens[0] != sizeof(small1) || memcmp(out.data[0], small1, sizeof(small1)) != 0 ||
			    out.lens[1] != sizeof(small0) || memcmp(out.data[1], small0, sizeof(small0)) != 0) {
				fprintf(stderr, "FAIL partial flush recovery: out.n=%d\n", out.n);
				fails++;
			}
			for (int i = 0; i < 4; i++) free(out.data[i]);
			free(out.data);
			free(out.lens);
		}
		cap_free(&g1);
		cap_free(&g2);
		fec_conn_free(enc);
		fec_conn_free(dec);
	}

	return fails ? 1 : 0;
}
