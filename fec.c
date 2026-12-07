/*
 * FEC - forward error correction for xkcptun
 *
 * Systematic Reed-Solomon erasure code over GF(2^8) using a Cauchy
 * matrix (any square submatrix is invertible, so decoding is always
 * possible whenever at least datashard shards of a group arrive).
 *
 * Copyright: GPLV3, same as the rest of xkcptun.
 */
#include <stdlib.h>
#include <string.h>
#include <stdio.h>

#include <sys/time.h>
#include <unistd.h>

#if defined(__x86_64__) || defined(__i386__)
#include <immintrin.h>
#elif defined(__aarch64__)
#include <arm_neon.h>
#endif

#include "fec.h"

/* every data shard payload carries a 2-byte real-packet-length prefix so
 * shards reconstructed from parity can be trimmed back to original size */
#define FEC_LEN_PREFIX	2

/* ------------------------------------------------------------------ */
/* GF(2^8) arithmetic, primitive polynomial 0x11d                      */
/* ------------------------------------------------------------------ */

static uint8_t gf_exp[512];
static uint8_t gf_log[256];
static uint8_t gf_nibble_lo[256][16] __attribute__((aligned(32)));
static uint8_t gf_nibble_hi[256][16] __attribute__((aligned(32)));
static int gf_ready = 0;

enum gf_isa {
	GF_ISA_SCALAR = 0,
	GF_ISA_SSSE3  = 1,
	GF_ISA_AVX2   = 2,
	GF_ISA_NEON   = 3
};
static int gf_isa_level = GF_ISA_SCALAR;

static uint8_t gmul(uint8_t a, uint8_t b)
{
	if (!a || !b)
		return 0;
	return gf_exp[gf_log[a] + gf_log[b]];
}

static uint8_t ginv(uint8_t a)
{
	return gf_exp[255 - gf_log[a]];
}

static void gf_init(void)
{
	int i, x = 1;

	if (gf_ready)
		return;
	for (i = 0; i < 255; i++) {
		gf_exp[i] = (uint8_t)x;
		gf_log[x] = (uint8_t)i;
		x <<= 1;
		if (x & 0x100)
			x ^= 0x11d;
	}
	for (; i < 512; i++)
		gf_exp[i] = gf_exp[i - 255];

	for (i = 0; i < 256; i++) {
		int n;
		for (n = 0; n < 16; n++) {
			gf_nibble_lo[i][n] = gmul((uint8_t)i, (uint8_t)n);
			gf_nibble_hi[i][n] = gmul((uint8_t)i, (uint8_t)(n << 4));
		}
	}

#if defined(__x86_64__) || defined(__i386__)
	__builtin_cpu_init();
	if (__builtin_cpu_supports("avx2"))
		gf_isa_level = GF_ISA_AVX2;
	else if (__builtin_cpu_supports("ssse3"))
		gf_isa_level = GF_ISA_SSSE3;
	else
		gf_isa_level = GF_ISA_SCALAR;
#elif defined(__aarch64__)
	gf_isa_level = GF_ISA_NEON;
#else
	gf_isa_level = GF_ISA_SCALAR;
#endif
	gf_ready = 1;
}

static void gf_xor_scalar(uint8_t *dst, const uint8_t *src, size_t len)
{
	size_t w = 0;

	while (w + 8 <= len) {
		uint64_t a, b;
		memcpy(&a, dst + w, 8);
		memcpy(&b, src + w, 8);
		a ^= b;
		memcpy(dst + w, &a, 8);
		w += 8;
	}
	for (; w < len; w++)
		dst[w] ^= src[w];
}

static void gf_mul_add_scalar(uint8_t *dst, const uint8_t *src,
			      const uint8_t *lo, const uint8_t *hi, size_t len)
{
	size_t w = 0;

	while (w + 8 <= len) {
		uint64_t sv, dv, out;
		memcpy(&sv, src + w, 8);
		memcpy(&dv, dst + w, 8);
		out = ((uint64_t)(lo[(sv >>  0) & 0x0f] ^ hi[(sv >>  4) & 0x0f]) <<  0) |
		      ((uint64_t)(lo[(sv >>  8) & 0x0f] ^ hi[(sv >> 12) & 0x0f]) <<  8) |
		      ((uint64_t)(lo[(sv >> 16) & 0x0f] ^ hi[(sv >> 20) & 0x0f]) << 16) |
		      ((uint64_t)(lo[(sv >> 24) & 0x0f] ^ hi[(sv >> 28) & 0x0f]) << 24) |
		      ((uint64_t)(lo[(sv >> 32) & 0x0f] ^ hi[(sv >> 36) & 0x0f]) << 32) |
		      ((uint64_t)(lo[(sv >> 40) & 0x0f] ^ hi[(sv >> 44) & 0x0f]) << 40) |
		      ((uint64_t)(lo[(sv >> 48) & 0x0f] ^ hi[(sv >> 52) & 0x0f]) << 48) |
		      ((uint64_t)(lo[(sv >> 56) & 0x0f] ^ hi[(sv >> 60) & 0x0f]) << 56);
		dv ^= out;
		memcpy(dst + w, &dv, 8);
		w += 8;
	}
	for (; w < len; w++) {
		uint8_t x = src[w];
		dst[w] ^= lo[x & 0x0f] ^ hi[x >> 4];
	}
}

static void gf_mul_scale_scalar(uint8_t *dst,
				const uint8_t *lo, const uint8_t *hi, size_t len)
{
	size_t w = 0;

	while (w + 8 <= len) {
		uint64_t dv, out;
		memcpy(&dv, dst + w, 8);
		out = ((uint64_t)(lo[(dv >>  0) & 0x0f] ^ hi[(dv >>  4) & 0x0f]) <<  0) |
		      ((uint64_t)(lo[(dv >>  8) & 0x0f] ^ hi[(dv >> 12) & 0x0f]) <<  8) |
		      ((uint64_t)(lo[(dv >> 16) & 0x0f] ^ hi[(dv >> 20) & 0x0f]) << 16) |
		      ((uint64_t)(lo[(dv >> 24) & 0x0f] ^ hi[(dv >> 28) & 0x0f]) << 24) |
		      ((uint64_t)(lo[(dv >> 32) & 0x0f] ^ hi[(dv >> 36) & 0x0f]) << 32) |
		      ((uint64_t)(lo[(dv >> 40) & 0x0f] ^ hi[(dv >> 44) & 0x0f]) << 40) |
		      ((uint64_t)(lo[(dv >> 48) & 0x0f] ^ hi[(dv >> 52) & 0x0f]) << 48) |
		      ((uint64_t)(lo[(dv >> 56) & 0x0f] ^ hi[(dv >> 60) & 0x0f]) << 56);
		memcpy(dst + w, &out, 8);
		w += 8;
	}
	for (; w < len; w++) {
		uint8_t x = dst[w];
		dst[w] = lo[x & 0x0f] ^ hi[x >> 4];
	}
}

#if defined(__x86_64__) || defined(__i386__)
__attribute__((target("ssse3")))
static void gf_mul_add_ssse3(uint8_t *dst, const uint8_t *src,
			     const uint8_t *lo, const uint8_t *hi, size_t len)
{
	const __m128i mask = _mm_set1_epi8(0x0f);
	const __m128i t_lo = _mm_load_si128((const __m128i *)lo);
	const __m128i t_hi = _mm_load_si128((const __m128i *)hi);
	size_t w = 0;

	for (; w + 16 <= len; w += 16) {
		__m128i s = _mm_loadu_si128((const __m128i *)(src + w));
		__m128i d = _mm_loadu_si128((const __m128i *)(dst + w));
		__m128i s_lo = _mm_and_si128(s, mask);
		__m128i s_hi = _mm_and_si128(_mm_srli_epi16(s, 4), mask);
		__m128i r = _mm_xor_si128(_mm_shuffle_epi8(t_lo, s_lo),
					  _mm_shuffle_epi8(t_hi, s_hi));
		_mm_storeu_si128((__m128i *)(dst + w), _mm_xor_si128(d, r));
	}
	if (w < len)
		gf_mul_add_scalar(dst + w, src + w, lo, hi, len - w);
}

__attribute__((target("avx2")))
static void gf_mul_add_avx2(uint8_t *dst, const uint8_t *src,
			    const uint8_t *lo, const uint8_t *hi, size_t len)
{
	const __m256i mask = _mm256_set1_epi8(0x0f);
	const __m256i t_lo = _mm256_broadcastsi128_si256(
		_mm_load_si128((const __m128i *)lo));
	const __m256i t_hi = _mm256_broadcastsi128_si256(
		_mm_load_si128((const __m128i *)hi));
	size_t w = 0;

	for (; w + 32 <= len; w += 32) {
		__m256i s = _mm256_loadu_si256((const __m256i *)(src + w));
		__m256i d = _mm256_loadu_si256((const __m256i *)(dst + w));
		__m256i s_lo = _mm256_and_si256(s, mask);
		__m256i s_hi = _mm256_and_si256(_mm256_srli_epi16(s, 4), mask);
		__m256i r = _mm256_xor_si256(_mm256_shuffle_epi8(t_lo, s_lo),
					     _mm256_shuffle_epi8(t_hi, s_hi));
		_mm256_storeu_si256((__m256i *)(dst + w), _mm256_xor_si256(d, r));
	}
	if (w + 16 <= len) {
		__m128i m128 = _mm256_castsi256_si128(mask);
		__m128i l128 = _mm256_castsi256_si128(t_lo);
		__m128i h128 = _mm256_castsi256_si128(t_hi);
		__m128i s = _mm_loadu_si128((const __m128i *)(src + w));
		__m128i d = _mm_loadu_si128((const __m128i *)(dst + w));
		__m128i s_lo = _mm_and_si128(s, m128);
		__m128i s_hi = _mm_and_si128(_mm_srli_epi16(s, 4), m128);
		__m128i r = _mm_xor_si128(_mm_shuffle_epi8(l128, s_lo),
					  _mm_shuffle_epi8(h128, s_hi));
		_mm_storeu_si128((__m128i *)(dst + w), _mm_xor_si128(d, r));
		w += 16;
	}
	if (w < len)
		gf_mul_add_scalar(dst + w, src + w, lo, hi, len - w);
}

__attribute__((target("ssse3")))
static void gf_mul_scale_ssse3(uint8_t *dst,
			       const uint8_t *lo, const uint8_t *hi, size_t len)
{
	const __m128i mask = _mm_set1_epi8(0x0f);
	const __m128i t_lo = _mm_load_si128((const __m128i *)lo);
	const __m128i t_hi = _mm_load_si128((const __m128i *)hi);
	size_t w = 0;

	for (; w + 16 <= len; w += 16) {
		__m128i d = _mm_loadu_si128((const __m128i *)(dst + w));
		__m128i d_lo = _mm_and_si128(d, mask);
		__m128i d_hi = _mm_and_si128(_mm_srli_epi16(d, 4), mask);
		__m128i r = _mm_xor_si128(_mm_shuffle_epi8(t_lo, d_lo),
					  _mm_shuffle_epi8(t_hi, d_hi));
		_mm_storeu_si128((__m128i *)(dst + w), r);
	}
	if (w < len)
		gf_mul_scale_scalar(dst + w, lo, hi, len - w);
}

__attribute__((target("avx2")))
static void gf_mul_scale_avx2(uint8_t *dst,
			      const uint8_t *lo, const uint8_t *hi, size_t len)
{
	const __m256i mask = _mm256_set1_epi8(0x0f);
	const __m256i t_lo = _mm256_broadcastsi128_si256(
		_mm_load_si128((const __m128i *)lo));
	const __m256i t_hi = _mm256_broadcastsi128_si256(
		_mm_load_si128((const __m128i *)hi));
	size_t w = 0;

	for (; w + 32 <= len; w += 32) {
		__m256i d = _mm256_loadu_si256((const __m256i *)(dst + w));
		__m256i d_lo = _mm256_and_si256(d, mask);
		__m256i d_hi = _mm256_and_si256(_mm256_srli_epi16(d, 4), mask);
		__m256i r = _mm256_xor_si256(_mm256_shuffle_epi8(t_lo, d_lo),
					     _mm256_shuffle_epi8(t_hi, d_hi));
		_mm256_storeu_si256((__m256i *)(dst + w), r);
	}
	if (w + 16 <= len) {
		__m128i m128 = _mm256_castsi256_si128(mask);
		__m128i l128 = _mm256_castsi256_si128(t_lo);
		__m128i h128 = _mm256_castsi256_si128(t_hi);
		__m128i d = _mm_loadu_si128((const __m128i *)(dst + w));
		__m128i d_lo = _mm_and_si128(d, m128);
		__m128i d_hi = _mm_and_si128(_mm_srli_epi16(d, 4), m128);
		__m128i r = _mm_xor_si128(_mm_shuffle_epi8(l128, d_lo),
					  _mm_shuffle_epi8(h128, d_hi));
		_mm_storeu_si128((__m128i *)(dst + w), r);
		w += 16;
	}
	if (w < len)
		gf_mul_scale_scalar(dst + w, lo, hi, len - w);
}

__attribute__((target("avx2")))
static void gf_xor_avx2(uint8_t *dst, const uint8_t *src, size_t len)
{
	size_t w = 0;

	for (; w + 32 <= len; w += 32) {
		__m256i a = _mm256_loadu_si256((const __m256i *)(dst + w));
		__m256i b = _mm256_loadu_si256((const __m256i *)(src + w));
		_mm256_storeu_si256((__m256i *)(dst + w), _mm256_xor_si256(a, b));
	}
	if (w < len)
		gf_xor_scalar(dst + w, src + w, len - w);
}
#elif defined(__aarch64__)
static void gf_xor_neon(uint8_t *dst, const uint8_t *src, size_t len)
{
	size_t w = 0;

	for (; w + 16 <= len; w += 16) {
		uint8x16_t a = vld1q_u8(dst + w);
		uint8x16_t b = vld1q_u8(src + w);
		vst1q_u8(dst + w, veorq_u8(a, b));
	}
	if (w < len)
		gf_xor_scalar(dst + w, src + w, len - w);
}

static void gf_mul_add_neon(uint8_t *dst, const uint8_t *src,
			    const uint8_t *lo, const uint8_t *hi, size_t len)
{
	const uint8x16_t mask = vdupq_n_u8(0x0f);
	const uint8x16_t t_lo = vld1q_u8(lo);
	const uint8x16_t t_hi = vld1q_u8(hi);
	size_t w = 0;

	for (; w + 16 <= len; w += 16) {
		uint8x16_t s = vld1q_u8(src + w);
		uint8x16_t d = vld1q_u8(dst + w);
		uint8x16_t s_lo = vandq_u8(s, mask);
		uint8x16_t s_hi = vshrq_n_u8(s, 4);
		uint8x16_t r = veorq_u8(vqtbl1q_u8(t_lo, s_lo),
					vqtbl1q_u8(t_hi, s_hi));
		vst1q_u8(dst + w, veorq_u8(d, r));
	}
	if (w < len)
		gf_mul_add_scalar(dst + w, src + w, lo, hi, len - w);
}

static void gf_mul_scale_neon(uint8_t *dst,
			      const uint8_t *lo, const uint8_t *hi, size_t len)
{
	const uint8x16_t mask = vdupq_n_u8(0x0f);
	const uint8x16_t t_lo = vld1q_u8(lo);
	const uint8x16_t t_hi = vld1q_u8(hi);
	size_t w = 0;

	for (; w + 16 <= len; w += 16) {
		uint8x16_t d = vld1q_u8(dst + w);
		uint8x16_t d_lo = vandq_u8(d, mask);
		uint8x16_t d_hi = vshrq_n_u8(d, 4);
		uint8x16_t r = veorq_u8(vqtbl1q_u8(t_lo, d_lo),
					vqtbl1q_u8(t_hi, d_hi));
		vst1q_u8(dst + w, r);
	}
	if (w < len)
		gf_mul_scale_scalar(dst + w, lo, hi, len - w);
}
#endif

static void gf_xor(uint8_t *dst, const uint8_t *src, size_t len)
{
#if defined(__x86_64__) || defined(__i386__)
	if (len >= 32 && gf_isa_level == GF_ISA_AVX2) {
		gf_xor_avx2(dst, src, len);
		return;
	}
#elif defined(__aarch64__)
	if (len >= 16 && gf_isa_level == GF_ISA_NEON) {
		gf_xor_neon(dst, src, len);
		return;
	}
#endif
	gf_xor_scalar(dst, src, len);
}

static void gf_mul_add(uint8_t *dst, const uint8_t *src, uint8_t cf, size_t len)
{
	const uint8_t *lo, *hi;

	if (!cf || len == 0)
		return;
	if (cf == 1) {
		gf_xor(dst, src, len);
		return;
	}

	lo = gf_nibble_lo[cf];
	hi = gf_nibble_hi[cf];

#if defined(__x86_64__) || defined(__i386__)
	if (len >= 32 && gf_isa_level == GF_ISA_AVX2) {
		gf_mul_add_avx2(dst, src, lo, hi, len);
		return;
	}
	if (len >= 16 && gf_isa_level >= GF_ISA_SSSE3) {
		gf_mul_add_ssse3(dst, src, lo, hi, len);
		return;
	}
#elif defined(__aarch64__)
	if (len >= 16 && gf_isa_level == GF_ISA_NEON) {
		gf_mul_add_neon(dst, src, lo, hi, len);
		return;
	}
#endif
	gf_mul_add_scalar(dst, src, lo, hi, len);
}

static void gf_mul_scale(uint8_t *dst, uint8_t cf, size_t len)
{
	const uint8_t *lo, *hi;

	if (cf == 1 || len == 0)
		return;
	if (!cf) {
		memset(dst, 0, len);
		return;
	}

	lo = gf_nibble_lo[cf];
	hi = gf_nibble_hi[cf];

#if defined(__x86_64__) || defined(__i386__)
	if (len >= 32 && gf_isa_level == GF_ISA_AVX2) {
		gf_mul_scale_avx2(dst, lo, hi, len);
		return;
	}
	if (len >= 16 && gf_isa_level >= GF_ISA_SSSE3) {
		gf_mul_scale_ssse3(dst, lo, hi, len);
		return;
	}
#elif defined(__aarch64__)
	if (len >= 16 && gf_isa_level == GF_ISA_NEON) {
		gf_mul_scale_neon(dst, lo, hi, len);
		return;
	}
#endif
	gf_mul_scale_scalar(dst, lo, hi, len);
}

/* ------------------------------------------------------------------ */
/* header pack/unpack                                                  */
/* ------------------------------------------------------------------ */

static uint32_t now_ms(void)
{
	struct timeval tv;
	gettimeofday(&tv, NULL);
	return (uint32_t)(tv.tv_sec * 1000 + tv.tv_usec / 1000);
}

static void fec_pack_hdr(uint8_t *h, int parity, uint8_t idx,
			 uint16_t gid, uint16_t size, uint16_t olen)
{
	h[0] = (FEC_VERSION << 4) | (parity ? 1 : 0);
	h[1] = idx;
	h[2] = (uint8_t)(gid >> 8);
	h[3] = (uint8_t)(gid & 0xff);
	h[4] = (uint8_t)(size >> 8);
	h[5] = (uint8_t)(size & 0xff);
	h[6] = (uint8_t)(olen >> 8);
	h[7] = (uint8_t)(olen & 0xff);
}


static int fec_parse_hdr(const char *pkt, int len, int *parity, uint8_t *idx,
			 uint16_t *gid, uint16_t *size, uint16_t *olen)
{
	const uint8_t *h = (const uint8_t *)pkt;

	if (len < FEC_HDR_SIZE || len > 65535)
		return -1;
	if ((h[0] >> 4) != FEC_VERSION)
		return -1;

	*parity = h[0] & 1;
	*idx    = h[1];
	*gid    = (uint16_t)((h[2] << 8) | h[3]);
	*size   = (uint16_t)((h[4] << 8) | h[5]);
	*olen   = (uint16_t)((h[6] << 8) | h[7]);

	if (*size != len - FEC_HDR_SIZE)
		return -1;
	return 0;
}

static int fec_params_valid(int datashard, int parityshard, int shard_cap)
{
	if (datashard < 1 || datashard > FEC_SHARD_MAX)
		return 0;
	if (parityshard < 0 || parityshard > FEC_SHARD_MAX)
		return 0;
	if (datashard + parityshard > 64)
		return 0;
	if (shard_cap <= 0 || shard_cap > 60000)
		return 0;
	return 1;
}

static int fec_shard_idx_valid(int parity, uint8_t idx,
			       uint16_t size, uint16_t olen,
			       int datashard, int parityshard)
{
	if (!parity)
		return idx < datashard;
	return idx >= datashard && idx < datashard + parityshard && olen == size;
}

int fec_validate_hdr(const char *pkt, int len,
		     int datashard, int parityshard, int shard_cap)
{
	int parity;
	uint8_t idx;
	uint16_t gid, size, olen;

	if (!pkt || !fec_params_valid(datashard, parityshard, shard_cap))
		return -1;

	if (fec_parse_hdr(pkt, len, &parity, &idx, &gid, &size, &olen) < 0)
		return -1;

	if (size < FEC_LEN_PREFIX || size > FEC_LEN_PREFIX + shard_cap)
		return -1;

	if (!fec_shard_idx_valid(parity, idx, size, olen, datashard, parityshard))
		return -1;

	return 0;
}

/* ------------------------------------------------------------------ */
/* decoder group                                                       */
/* ------------------------------------------------------------------ */

struct fec_grp {
	uint16_t gid;
	uint64_t bitmap;	/* bit i set: shard[i] stored */
	int cnt;
	int done;
	int active;
	uint32_t tick;
	uint64_t seq;		/* creation sequence for same-ms FIFO eviction */
	uint8_t **shard;	/* payload buffers (no header), n entries */
	uint16_t *slen;		/* stored payload length */
	uint16_t *olen;		/* original length before padding */
};

/* ------------------------------------------------------------------ */
/* fec_conn                                                            */
/* ------------------------------------------------------------------ */

struct fec_conn {
	int k, r, n;
	int r_eff;		/* parity actually emitted now, <= r */
	int cap;		/* max shard payload bytes */
	uint16_t next_gid;
	uint32_t tick;		/* last encode/decode time, for idle detection */
	uint32_t grp_ts;	/* first shard time of the current tx group */
	uint32_t adapt_ts;	/* last parity-ratio re-adaptation */
	uint32_t rx_shards;	/* shards received since last adaptation */
	uint32_t rx_recovered;	/* shards reconstructed from parity */

	uint8_t *coef;		/* r*k cauchy coefficients */

	/* tx staging: each buffer holds [hdr][payload] of a data shard */
	int tx_cnt;
	uint8_t *tx_shard[FEC_SHARD_MAX];
	uint16_t tx_len[FEC_SHARD_MAX];
	uint8_t *tx_par;	/* preallocated parity packet scratch buffer */

	/* preallocated decoder scratch & group backing storage */
	uint8_t *rx_mat;	/* r*r gauss matrix scratch */
	uint8_t *rx_rhs;	/* r*(FEC_LEN_PREFIX+cap) gauss rhs scratch */
	uint8_t **grp_shards;
	uint16_t *grp_slen;
	uint16_t *grp_olen;

	/* shard payload buffer pool to avoid per-packet malloc/free */
	uint8_t **shard_pool;
	int pool_cnt;
	int pool_cap;

	/* 1-entry cache for consecutive packets of the same rx group */
	struct fec_grp *last_rx_grp;
	uint64_t rx_seq;
	uint32_t last_reclaim_ts;

	/* rx pending groups ring */
	struct fec_grp grp[FEC_RX_GROUPS];
};

static uint8_t *pool_get(struct fec_conn *c)
{
	if (c->pool_cnt > 0)
		return c->shard_pool[--c->pool_cnt];
	return malloc((size_t)(FEC_LEN_PREFIX + c->cap));
}

static void pool_put(struct fec_conn *c, uint8_t *buf)
{
	if (!buf)
		return;
	if (c->shard_pool && c->pool_cnt < c->pool_cap)
		c->shard_pool[c->pool_cnt++] = buf;
	else
		free(buf);
}

struct fec_conn *fec_conn_new(int datashard, int parityshard, int shard_cap)
{
	struct fec_conn *c;
	int i, j;

	gf_init();

	if (datashard < 1 || datashard > FEC_SHARD_MAX ||
	    parityshard < 0 || parityshard > FEC_SHARD_MAX ||
	    /* the decoder tracks stored shards in a 64-bit bitmap */
	    datashard + parityshard > 64 ||
	    shard_cap <= 0 || shard_cap > 60000)
		return NULL;

	c = calloc(1, sizeof(*c));
	if (!c)
		return NULL;

	c->k = datashard;
	c->r = parityshard;
	c->n = c->k + c->r;
	c->r_eff = c->r;
	c->cap = shard_cap;

	if (c->r > 0) {
		c->coef = malloc((size_t)c->r * c->k);
		c->tx_par = malloc((size_t)(FEC_HDR_SIZE + FEC_LEN_PREFIX + c->cap));
		c->rx_mat = malloc((size_t)c->r * c->r);
		c->rx_rhs = malloc((size_t)c->r * (FEC_LEN_PREFIX + c->cap));
		if (!c->coef || !c->tx_par || !c->rx_mat || !c->rx_rhs)
			goto err;
	}

	c->grp_shards = calloc((size_t)FEC_RX_GROUPS * c->n, sizeof(uint8_t *));
	c->grp_slen = calloc((size_t)FEC_RX_GROUPS * c->n, sizeof(uint16_t));
	c->grp_olen = calloc((size_t)FEC_RX_GROUPS * c->n, sizeof(uint16_t));
	c->pool_cap = c->n * 4;
	c->shard_pool = malloc((size_t)c->pool_cap * sizeof(uint8_t *));
	if (!c->grp_shards || !c->grp_slen || !c->grp_olen || !c->shard_pool)
		goto err;

	for (i = 0; i < FEC_RX_GROUPS; i++) {
		c->grp[i].shard = c->grp_shards + (size_t)i * c->n;
		c->grp[i].slen = c->grp_slen + (size_t)i * c->n;
		c->grp[i].olen = c->grp_olen + (size_t)i * c->n;
	}

	/* Seed the tx group id from a random offset instead of 0.  The rx
	 * dedup is a (gid,idx) bitmap over pending/done groups that are only
	 * recycled when the ring refills; if the peer restarts (its gid
	 * counter resets to 0) while our stale ring still holds those gids,
	 * the whole fresh stream would be dropped as duplicates forever.
	 * A random start makes a collision with the peer's stale ring
	 * entries a ~64/65536 event instead of a certainty. */
	{
		struct timeval tv;
		gettimeofday(&tv, NULL);
		c->next_gid = (uint16_t)(tv.tv_sec ^ (tv.tv_usec << 5) ^
					 (uintptr_t)c ^ (getpid() << 8));
	}
	/* Cauchy matrix: x_i = i (parity rows), y_j = k+j... use r+j so
	 * x and y ranges are disjoint: coeff = 1 / (x_i ^ y_j) */
	for (i = 0; i < c->r; i++)
		for (j = 0; j < c->k; j++) {
			uint8_t d = (uint8_t)(i ^ (c->r + j));
			c->coef[i * c->k + j] = ginv(d);
		}

	for (i = 0; i < c->k; i++) {
		c->tx_shard[i] = malloc(FEC_HDR_SIZE + FEC_LEN_PREFIX + c->cap);
		if (!c->tx_shard[i])
			goto err;
	}

	return c;
err:
	fec_conn_free(c);
	return NULL;
}

void fec_conn_free(struct fec_conn *c)
{
	int i, j;

	if (!c)
		return;
	for (i = 0; i < FEC_SHARD_MAX; i++)
		free(c->tx_shard[i]);
	if (c->grp_shards) {
		for (i = 0; i < FEC_RX_GROUPS; i++)
			for (j = 0; j < c->n; j++)
				free(c->grp_shards[(size_t)i * c->n + j]);
	}
	for (i = 0; i < c->pool_cnt; i++)
		free(c->shard_pool[i]);
	free(c->shard_pool);
	free(c->grp_shards);
	free(c->grp_slen);
	free(c->grp_olen);
	free(c->tx_par);
	free(c->rx_mat);
	free(c->rx_rhs);
	free(c->coef);
	free(c);
}

/* milliseconds since the codec last encoded or decoded a packet */
uint32_t fec_conn_idle_ms(const struct fec_conn *c)
{
	return now_ms() - c->tick;
}

/* ------------------------------------------------------------------ */
/* encoding                                                            */
/* ------------------------------------------------------------------ */

static void fec_emit_parity(struct fec_conn *c, fec_pkt_cb out, void *user);

void fec_conn_encode(struct fec_conn *c, const char *data, int len,
		     fec_pkt_cb out, void *user)
{
	uint16_t gid;
	uint32_t now;
	int i;

	if (!c || !out)
		return;

	now = now_ms();
	c->tick = now;

	if (len > c->cap || len <= 0) {
		/* cannot happen with correct mtu config; drop instead of
		 * corrupting the group */
		static unsigned long dropped = 0;
		fprintf(stderr, "fec: segment %d exceeds shard capacity %d, "
			"dropped (%lu total)\n", len, c->cap, ++dropped);
		return;
	}

	if (c->tx_cnt == 0) {
		gid = c->next_gid++;
		c->grp_ts = now;
	} else
		gid = (uint16_t)(c->next_gid - 1);

	/* stage the shard and emit it immediately: no added latency.
	 * payload layout: [2-byte real length][packet bytes]; the length
	 * prefix survives erasure-reconstruction so recovered shards can
	 * be trimmed back to their original size. */
	i = c->tx_cnt;
	c->tx_shard[i][FEC_HDR_SIZE]     = (uint8_t)(len >> 8);
	c->tx_shard[i][FEC_HDR_SIZE + 1] = (uint8_t)(len & 0xff);
	memcpy(c->tx_shard[i] + FEC_HDR_SIZE + FEC_LEN_PREFIX, data, len);
	c->tx_len[i] = (uint16_t)(len + FEC_LEN_PREFIX);
	fec_pack_hdr(c->tx_shard[i], 0, (uint8_t)i, gid,
		     c->tx_len[i], c->tx_len[i]);
	out(user, (const char *)c->tx_shard[i], FEC_HDR_SIZE + c->tx_len[i]);
	c->tx_cnt++;

	if (c->tx_cnt >= c->k)
		fec_emit_parity(c, out, user);
}

/* Generate parity for the staged tx group (partial groups included),
 * emit it, and close the group. Uses the first r_eff cauchy rows; the
 * decoder derives each parity row purely from its shard index, so a
 * group carrying fewer parity rows than the original ratio stays
 * decodable. */
static void fec_emit_parity(struct fec_conn *c, fec_pkt_cb out, void *user)
{
	int i, j, width = 0;

	if (c->tx_cnt <= 0)
		return;

	for (i = 0; i < c->tx_cnt; i++)
		if (c->tx_len[i] > width)
			width = c->tx_len[i];

	if (c->r_eff > 0 && width > 0 && c->tx_par) {
		uint8_t *p = c->tx_par;
		uint8_t *dst = p + FEC_HDR_SIZE;
		uint16_t gid = (uint16_t)(c->next_gid - 1);

		for (i = 0; i < c->r_eff; i++) {
			const uint8_t *row_coef = c->coef + (size_t)i * c->k;
			memset(dst, 0, (size_t)width);
			for (j = 0; j < c->tx_cnt; j++) {
				gf_mul_add(dst, c->tx_shard[j] + FEC_HDR_SIZE,
					   row_coef[j], (size_t)c->tx_len[j]);
			}
			fec_pack_hdr(p, 1, (uint8_t)(c->k + i), gid,
				     (uint16_t)width, (uint16_t)width);
			out(user, (const char *)p, FEC_HDR_SIZE + width);
		}
	}

	memset(c->tx_len, 0, (size_t)c->k * sizeof(c->tx_len[0]));
	c->tx_cnt = 0;
}

static void fec_reclaim_expired(struct fec_conn *c, uint32_t now);

int fec_adaptive_loss_rate(uint32_t rx_recovered, uint32_t rx_shards)
{
	uint64_t rate64;

	if (rx_shards == 0)
		return 0;
	rate64 = (uint64_t)rx_recovered * 100ULL / rx_shards;
	return (rate64 > 100ULL) ? 100 : (int)rate64;
}

void fec_conn_tick(struct fec_conn *c, fec_pkt_cb out, void *user)
{
	uint32_t now;

	if (!c || !out)
		return;

	now = now_ms();
	fec_reclaim_expired(c, now);

	/* re-adapt the parity ratio every 5s from the observed share of
	 * shards that had to be reconstructed (i.e. were lost in transit) */
	if (now - c->adapt_ts >= 5000) {
		c->adapt_ts = now;
		if (c->rx_shards >= 200) {
			int rate = fec_adaptive_loss_rate(c->rx_recovered, c->rx_shards);
			int want = (rate * c->k * 15 + 999) / 1000;	/* ~1.5x loss */

			if (want > c->r)
				want = c->r;
			/* move one shard at a time for stability */
			if (want > c->r_eff && c->r_eff < c->r)
				c->r_eff++;
			else if (want < c->r_eff && c->r_eff > 0)
				c->r_eff--;
			c->rx_shards = 0;
			c->rx_recovered = 0;
		}
	}

	/* a stale partial group gets its parity now instead of never:
	 * this is what protects small interactive flows */
	if (c->tx_cnt > 0 && now - c->grp_ts >= FEC_PARTIAL_FLUSH_MS)
		fec_emit_parity(c, out, user);
}

/* ------------------------------------------------------------------ */
/* decoding                                                            */
/* ------------------------------------------------------------------ */

static void grp_reset(struct fec_conn *c, struct fec_grp *g)
{
	int j;
	if (c->last_rx_grp == g)
		c->last_rx_grp = NULL;
	for (j = 0; j < c->n; j++) {
		if (g->shard[j]) {
			pool_put(c, g->shard[j]);
			g->shard[j] = NULL;
		}
	}
	memset(g->slen, 0, (size_t)c->n * sizeof(uint16_t));
	memset(g->olen, 0, (size_t)c->n * sizeof(uint16_t));
	g->gid = 0;
	g->bitmap = 0;
	g->cnt = 0;
	g->done = 0;
	g->active = 0;
	g->tick = 0;
}

static void grp_drop_payloads(struct fec_conn *c, struct fec_grp *g)
{
	int j;
	for (j = 0; j < c->n; j++) {
		if (g->shard[j]) {
			pool_put(c, g->shard[j]);
			g->shard[j] = NULL;
		}
	}
	g->bitmap = 0;
	g->cnt = 0;
	g->done = 1;
}

static void fec_reclaim_expired(struct fec_conn *c, uint32_t now)
{
	int i;
	for (i = 0; i < FEC_RX_GROUPS; i++) {
		struct fec_grp *e = &c->grp[i];
		if (e->active && (uint32_t)(now - e->tick) > FEC_GRP_TTL_MS)
			grp_reset(c, e);
	}
}

/* Find a group by id, including already-completed ones, so that late or
 * duplicate packets for a finished group are recognized and dropped
 * instead of spawning a bogus new group. */
static struct fec_grp *grp_find(struct fec_conn *c, uint16_t gid)
{
	int i;
	if (c->last_rx_grp && c->last_rx_grp->active &&
	    c->last_rx_grp->gid == gid)
		return c->last_rx_grp;
	for (i = 0; i < FEC_RX_GROUPS; i++)
		if (c->grp[i].active && c->grp[i].gid == gid) {
			c->last_rx_grp = &c->grp[i];
			return c->last_rx_grp;
		}
	return NULL;
}

static struct fec_grp *grp_create(struct fec_conn *c, uint16_t gid, uint32_t now)
{
	struct fec_grp *g = NULL, *oldest_done = NULL, *oldest = NULL;
	uint32_t max_done_age = 0, max_age = 0;
	uint64_t min_done_seq = 0, min_seq = 0;
	int i;

	/* prefer a genuinely free slot */
	for (i = 0; i < FEC_RX_GROUPS; i++)
		if (!c->grp[i].active) {
			g = &c->grp[i];
			break;
		}

	/* ring full: prefer recycling an already-completed group first,
	 * otherwise recycle the oldest pending group */
	if (!g) {
		for (i = 0; i < FEC_RX_GROUPS; i++) {
			struct fec_grp *e = &c->grp[i];
			uint32_t age = (uint32_t)(now - e->tick);
			if (e->done && (!oldest_done || age > max_done_age ||
					(age == max_done_age && e->seq < min_done_seq))) {
				oldest_done = e;
				max_done_age = age;
				min_done_seq = e->seq;
			}
			if (!oldest || age > max_age ||
			    (age == max_age && e->seq < min_seq)) {
				oldest = e;
				max_age = age;
				min_seq = e->seq;
			}
		}
		if (oldest_done)
			oldest = oldest_done;
		if (!oldest)
			return NULL;
		grp_reset(c, oldest);
		g = oldest;
	}

	g->gid = gid;
	g->tick = now;
	g->seq = ++c->rx_seq;
	g->active = 1;
	c->last_rx_grp = g;
	return g;
}

/* Solve M x = rhs in GF(256), m x m matrix against an m x width rhs.
 * Full Gauss-Jordan: on return M is identity and rhs holds the solution. */
static int gauss_solve(uint8_t *M, uint8_t *rhs, int m, int width)
{
	int col, row, r2, cc, w;

	for (col = 0; col < m; col++) {
		int piv = -1;
		uint8_t inv;

		for (row = col; row < m; row++)
			if (M[row * m + col]) {
				piv = row;
				break;
			}
		if (piv < 0)
			return -1;

		if (piv != col) {
			for (cc = col; cc < m; cc++) {
				uint8_t t = M[col * m + cc];
				M[col * m + cc] = M[piv * m + cc];
				M[piv * m + cc] = t;
			}
			for (w = 0; w < width; w++) {
				uint8_t t = rhs[(size_t)col * width + w];
				rhs[(size_t)col * width + w] = rhs[(size_t)piv * width + w];
				rhs[(size_t)piv * width + w] = t;
			}
		}

		inv = ginv(M[col * m + col]);
		if (inv != 1) {
			gf_mul_scale(M + col * m + col, inv, (size_t)(m - col));
			gf_mul_scale(rhs + (size_t)col * width, inv, (size_t)width);
		}

		for (r2 = 0; r2 < m; r2++) {
			uint8_t f;
			if (r2 == col || !M[r2 * m + col])
				continue;
			f = M[r2 * m + col];
			gf_mul_add(M + r2 * m + col, M + col * m + col, f, (size_t)(m - col));
			gf_mul_add(rhs + (size_t)r2 * width, rhs + (size_t)col * width, f, (size_t)width);
		}
	}
	return 0;
}

/* deliver a stored data shard payload, trimming the embedded length prefix */
static void grp_deliver_shard(struct fec_conn *c, struct fec_grp *g, int j,
			      fec_pkt_cb out, void *user)
{
	uint16_t plen;

	(void)c;
	if (!g->shard[j] || g->slen[j] < FEC_LEN_PREFIX)
		return;
	plen = (uint16_t)((g->shard[j][0] << 8) | g->shard[j][1]);
	if (plen > 0 && plen + FEC_LEN_PREFIX <= g->slen[j])
		out(user, (const char *)g->shard[j] + FEC_LEN_PREFIX, plen);
}

/* reconstruct missing data shards and deliver them. On transient
 * failure (not enough parity yet, or allocation failure) the group is
 * left pending so reconstruction is retried when more shards arrive. */
static void grp_finish(struct fec_conn *c, struct fec_grp *g,
		       fec_pkt_cb out, void *user)
{
	int missing[FEC_SHARD_MAX], m = 0;
	int par_rows[FEC_SHARD_MAX], np = 0;
	int j, a, b, width = 0;
	uint8_t *M, *rhs;

	for (j = 0; j < c->k; j++) {
		if (g->bitmap & ((uint64_t)1 << j)) {
			if (g->slen[j] > width)
				width = g->slen[j];
			continue;
		}
		missing[m++] = j;
	}
	for (j = c->k; j < c->n; j++)
		if (g->bitmap & ((uint64_t)1 << j)) {
			par_rows[np++] = j - c->k;
			if (g->slen[j] > width)
				width = g->slen[j];
			if (g->olen[j] > width)
				width = g->olen[j];	/* parity carries group width */
		}

	if (m == 0)
		return;	/* every data shard arrived on its own */
	if (width < FEC_LEN_PREFIX || width > FEC_LEN_PREFIX + c->cap) {
		grp_drop_payloads(c, g);
		return;
	}
	for (a = 0; a < np; a++) {
		int pr_idx = c->k + par_rows[a];
		if (g->slen[pr_idx] != width || g->olen[pr_idx] != width) {
			grp_drop_payloads(c, g);
			return;
		}
	}
	if (m > np || !c->rx_mat || !c->rx_rhs)
		return;	/* not decodable yet; more parity may still arrive */

	M = c->rx_mat;
	rhs = c->rx_rhs;

	for (a = 0; a < m; a++) {
		int pr = par_rows[a];
		int pslen = g->slen[c->k + pr];
		uint8_t *dst_row = rhs + (size_t)a * width;
		const uint8_t *row_coef = c->coef + (size_t)pr * c->k;

		if (pslen > width)
			pslen = width;
		/* start with the parity payload itself */
		memcpy(dst_row, g->shard[c->k + pr], (size_t)pslen);
		if (pslen < width)
			memset(dst_row + pslen, 0, (size_t)(width - pslen));

		for (b = 0; b < m; b++)
			M[a * m + b] = row_coef[missing[b]];
		/* subtract received data contribution from parity */
		for (j = 0; j < c->k; j++) {
			uint8_t cf;
			int dslen;
			if (!(g->bitmap & ((uint64_t)1 << j)))
				continue;
			cf = row_coef[j];
			if (!cf)
				continue;
			dslen = g->slen[j];
			if (dslen > width)
				dslen = width;
			gf_mul_add(dst_row, g->shard[j], cf, (size_t)dslen);
		}
	}

	if (gauss_solve(M, rhs, m, width) == 0) {
		c->rx_recovered += (uint32_t)m;
		for (a = 0; a < m; a++) {
			const uint8_t *rec = rhs + (size_t)a * width;
			uint16_t plen = (uint16_t)((rec[0] << 8) | rec[1]);
			j = missing[a];
			g->bitmap |= (uint64_t)1 << j;
			if (plen > 0 && plen + FEC_LEN_PREFIX <= width)
				out(user, (const char *)rec + FEC_LEN_PREFIX, plen);
		}
	}
}

void fec_conn_decode(struct fec_conn *c, const char *pkt, int len,
		     fec_pkt_cb out, void *user)
{
	int parity;
	uint8_t idx;
	uint16_t gid, size, olen;
	struct fec_grp *g;
	uint32_t now;

	if (!c || !out || !pkt)
		return;

	if (fec_parse_hdr(pkt, len, &parity, &idx, &gid, &size, &olen) < 0) {
		static int warned = 0;
		if (!warned) {
			fprintf(stderr, "fec: non-FEC packet received, "
				"check that both sides enable fec\n");
			warned = 1;
		}
		return;
	}

	if (size < FEC_LEN_PREFIX || size > FEC_LEN_PREFIX + c->cap)
		return;
	if (!parity) {
		if (idx >= c->k)
			return;
	} else {
		if (idx < c->k || idx >= c->n || olen != size)
			return;
	}

	now = now_ms();
	c->tick = now;
	c->rx_shards++;

	/* drop expired pending and completed groups on TTL (at most once per ms) */
	if (now != c->last_reclaim_ts) {
		c->last_reclaim_ts = now;
		fec_reclaim_expired(c, now);
	}

	g = grp_find(c, gid);
	if (!g) {
		g = grp_create(c, gid, now);
		if (!g)
			return;
	}

	if (g->done || (g->bitmap & ((uint64_t)1 << idx)))
		return;	/* duplicate or already delivered */

	g->tick = now;

	if (!parity)
		olen = size;	/* data: padding equals stored size */

	g->shard[idx] = pool_get(c);
	if (!g->shard[idx])
		return;
	memcpy(g->shard[idx], pkt + FEC_HDR_SIZE, size);
	g->slen[idx] = size;
	g->olen[idx] = olen;
	g->bitmap |= (uint64_t)1 << idx;
	g->cnt++;

	/* Data shards are handed upstream immediately on arrival, possibly
	 * reordered: ikcp_input reorders by sn and drops duplicates, so this
	 * avoids head-of-line blocking when a shard is lost mid-group. */
	if (!parity)
		grp_deliver_shard(c, g, idx, out, user);

	if (g->cnt >= c->k) {
		uint64_t mask = (c->k >= 64) ? ~(uint64_t)0
					     : (((uint64_t)1 << c->k) - 1);

		grp_finish(c, g, out, user);
		/* the group is finished once every data shard has been
		 * delivered; free payload buffers immediately while keeping
		 * the gid tombstone until TTL */
		if (!g->done && (g->bitmap & mask) == mask)
			grp_drop_payloads(c, g);
	}
}
