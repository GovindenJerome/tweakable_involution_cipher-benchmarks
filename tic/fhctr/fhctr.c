/*
 * fHCTR and adapters for the Adiantum benchmark implementation.
 * Google's Adiantum mode and hash helpers are private to hbsh.c. Including
 * that pinned source once gives both constructions the same implementation.
 */
#include "../../adiantum/benchmark/src/hbsh.c"

/* fHCTR uses nonce zero and has no AES key schedule. */
static void fhctr_setkey(struct hbsh_ctx *ctx, const u8 *key)
{
	static const u8 iv[XCHACHA_IV_SIZE] = { 0 };
	u8 keys[ADIANTUM_HASH_KEY_SIZE] = { 0 };

	chacha_setkey(&ctx->chacha, key, 12);
	xchacha(&ctx->chacha, keys, keys, sizeof(keys), iv, false);
	ctx->hash_alg = HBSH_HASH_ADIANTUM;
	ctx->default_tweak_len = ADIANTUM_DEFAULT_TWEAK_LEN;
	poly1305_setkey(&ctx->hash.adiantum.polyt, keys);
	poly1305_setkey(&ctx->hash.adiantum.poly, keys + POLY1305_BLOCK_SIZE);
	nh_setkey(&ctx->hash.adiantum.nh, keys + 2 * POLY1305_BLOCK_SIZE);
}

/* The measured interface uses disjoint src and dst, with a 32-byte tweak. */
static forceinline void
fhctr_crypt(const struct hbsh_ctx *ctx, u8 *dst, const u8 *src, size_t len,
	    const u8 *tweak, bool simd)
{
	union fhctr_nonce {
		u8 bytes[XCHACHA_IV_SIZE];
		__le32 words[XCHACHA_IV_SIZE / sizeof(__le32)];
		le128 prefix;
	} x1 = { .words = { [4] = cpu_to_le32(1) } },
	  x2 = { .words = { [4] = cpu_to_le32(1) } };
	union hbsh_hash_state header;
	le128 digest;
	const size_t subblock = BLOCKCIPHER_BLOCK_SIZE;
	const size_t block = CHACHA_BLOCK_SIZE;

	ASSERT(len >= 2 * block);
	hash_header(ctx, tweak, ADIANTUM_DEFAULT_TWEAK_LEN, len - subblock, simd, &header);
	hash_msg(ctx, &header, src + subblock, len - subblock, simd, &digest);
	memcpy(&x1.prefix, src, subblock);
	le128_add(&x1.prefix, &x1.prefix, &digest);

	/* The first PRF call yields x2 and c6..c8. Save x2 before the second
	 * call writes c2..c5 into the partially overlapping output region. */
	xchacha(&ctx->chacha, dst + block, src + subblock, block, x1.bytes, simd);
	memcpy(&x2.prefix, dst + block, subblock);
	xor(&x1.prefix, &x1.prefix, src + block, subblock);
	xchacha(&ctx->chacha, dst + subblock, src + block, block, x2.bytes, simd);
	xor(dst + subblock, dst + subblock, &x1.prefix, subblock);

	/* The tail starts at counter 1 with IV = c2 XOR m2. */
	xor(&x1.prefix, dst + subblock, src + subblock, subblock);
	x1.words[6] = cpu_to_le32(1);
	xchacha(&ctx->chacha, dst + 2 * block, src + 2 * block, len - 2 * block,
		x1.bytes, simd);
	hash_msg(ctx, &header, dst + subblock, len - subblock, simd, &digest);
	le128_sub(&x2.prefix, &x2.prefix, &digest);
	memcpy(dst, &x2.prefix, subblock);
}

/* Keep Google's timing template and Adiantum operations, including its
 * generic XChaCha key setup for both the scalar and vector backends. */
#include "../paper_benchmark.h"

static void adiantum12_setkey(struct hbsh_ctx *ctx, const u8 *key)
{
	hbsh_setkey(ctx, key, 12, HBSH_HASH_ADIANTUM);
}

static void fhctr_generic(const struct hbsh_ctx *ctx, u8 *dst, const u8 *src,
			  unsigned int len, const u8 *iv)
{
	fhctr_crypt(ctx, dst, src, len, iv, false);
}

#ifdef HAVE_HBSH_SIMD
static void fhctr_simd(const struct hbsh_ctx *ctx, u8 *dst, const u8 *src,
		       unsigned int len, const u8 *iv)
{
	fhctr_crypt(ctx, dst, src, len, iv, true);
}
#endif

static forceinline void benchmark_adiantum(bool with_setup)
{
#define ALGNAME "Adiantum-XChaCha12-AES"
#define KEY struct hbsh_ctx
#define KEY_BYTES HBSH_KEYSIZE
#define IV_BYTES ADIANTUM_DEFAULT_TWEAK_LEN
#define SETKEY adiantum12_setkey
#define ENCRYPT(...) PAPER_CRYPT(SETKEY, hbsh_encrypt_generic, __VA_ARGS__)
#define DECRYPT(...) PAPER_CRYPT(SETKEY, hbsh_decrypt_generic, __VA_ARGS__)
#ifdef HAVE_HBSH_SIMD
#define ENCRYPT_SIMD(...) PAPER_CRYPT(SETKEY, hbsh_encrypt_simd, __VA_ARGS__)
#define DECRYPT_SIMD(...) PAPER_CRYPT(SETKEY, hbsh_decrypt_simd, __VA_ARGS__)
#endif
	srand(1);
#include "cipher_benchmark_template.h"
}

static forceinline void benchmark_fhctr(bool with_setup)
{
#define ALGNAME "fHCTR-AdiantumHash-XChaCha12"
#define KEY struct hbsh_ctx
#define KEY_BYTES HBSH_KEYSIZE
#define IV_BYTES ADIANTUM_DEFAULT_TWEAK_LEN
#define SETKEY fhctr_setkey
#define ENCRYPT(...) PAPER_CRYPT(SETKEY, fhctr_generic, __VA_ARGS__)
#define DECRYPT ENCRYPT
#ifdef HAVE_HBSH_SIMD
#define ENCRYPT_SIMD(...) PAPER_CRYPT(SETKEY, fhctr_simd, __VA_ARGS__)
#define DECRYPT_SIMD ENCRYPT_SIMD
#endif
	srand(1);
#include "cipher_benchmark_template.h"
}
#undef round_up

const int paper_min_length = 2 * CHACHA_BLOCK_SIZE;

void paper_benchmark(bool with_setup)
{
	if (with_setup) {
		benchmark_adiantum(true);
		benchmark_fhctr(true);
	} else {
		benchmark_adiantum(false);
		benchmark_fhctr(false);
	}
}

#include "selftest.h"
