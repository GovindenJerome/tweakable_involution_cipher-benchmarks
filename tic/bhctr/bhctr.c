/*
 * bHCTR using the AES, XCTR and framed POLYVAL of Google's
 * HCTR2 benchmark. Its hash helpers and baseline have file-local linkage.
 */
#include "hctr2.c"

static void bhctr_setkey(struct hctr2_ctx *ctx, const u8 *key, size_t key_len,
                         bool simd)
{
	u8 hash_key[16] = {0};

	aesti_expand_key(&ctx->aes_ctx.aes_ctx, key, key_len);
	ctx->default_tweak_len = HCTR2_DEFAULT_TWEAK_LEN;
	aes_encrypt(&ctx->aes_ctx, hash_key, hash_key, simd);
	polyval_setkey(&ctx->polyval_key, hash_key, simd);
	hctr2_change_tweak_len(ctx, ctx->default_tweak_len, simd);
}

/* src and dst are distinct buffers, as in the upstream benchmark. */
static void bhctr_crypt(const struct hctr2_ctx *ctx, u8 *dst, const u8 *src,
                        size_t nbytes, const u8 *tweak, size_t tweak_len,
                        bool simd)
{
	struct polyval_state prefix, hash;
	u8 digest[16], x1[16], x2[16], iv[16];

	ASSERT(nbytes >= 32);
	const size_t right_len = nbytes - 16;
	const bool aligned = right_len % 16 == 0;
	if (tweak_len == ctx->default_tweak_len) {
		prefix = ctx->initial_states[aligned ? 1 : 0];
	} else {
		le128 header = {0};
		header.b = cpu_to_le64(16 * tweak_len + (aligned ? 2 : 3));
		polyval_init(&prefix);
		polyval_update(&prefix, &ctx->polyval_key, (const u8 *)&header, 1, simd);
	}
	hctr2_hash_tweak(ctx, &prefix, tweak, tweak_len, simd);
	hash = prefix;
	hctr2_hash_message(ctx, &hash, src + 16, right_len, simd);
	polyval_emit(&hash, digest, simd);

	xor(x1, src, digest, 16);
	aes_encrypt(&ctx->aes_ctx, x2, x1, simd);
	xor(x2, src + 16, x2, 16);
	aes_encrypt(&ctx->aes_ctx, dst + 16, x2, simd);
	xor(dst + 16, x1, dst + 16, 16);
	xor(iv, dst + 16, src + 16, 16);

	xctr_crypt(&ctx->aes_ctx, dst + 32, src + 32, nbytes - 32, iv, simd);
	hctr2_hash_message(ctx, &prefix, dst + 16, right_len, simd);
	polyval_emit(&prefix, digest, simd);
	xor(dst, x2, digest, 16);
}

#include "../paper_benchmark.h"

static forceinline void bench_hctr2(bool with_setup)
{
#define ALGNAME "AES-256-HCTR2"
#define KEY_BYTES AES_KEYSIZE_256
#define IV_BYTES HCTR2_DEFAULT_TWEAK_LEN
#define KEY struct hctr2_ctx
#define SETKEY hctr2_setkey_aes256_generic
#define SETKEY_SIMD hctr2_setkey_aes256_simd
#define ENCRYPT(...) PAPER_CRYPT(SETKEY, hctr2_encrypt_generic, __VA_ARGS__)
#define DECRYPT(...) PAPER_CRYPT(SETKEY, hctr2_decrypt_generic, __VA_ARGS__)
#define ENCRYPT_SIMD(...) PAPER_CRYPT(SETKEY_SIMD, hctr2_encrypt_simd, __VA_ARGS__)
#define DECRYPT_SIMD(...) PAPER_CRYPT(SETKEY_SIMD, hctr2_decrypt_simd, __VA_ARGS__)
	srand(1);
#include "cipher_benchmark_template.h"
}

static forceinline void bench_bhctr(bool with_setup)
{
#define ALGNAME "AES-256-bHCTR"
#define KEY_BYTES AES_KEYSIZE_256
#define IV_BYTES HCTR2_DEFAULT_TWEAK_LEN
#define KEY struct hctr2_ctx
#define SETKEY(ctx, key) bhctr_setkey(ctx, key, AES_KEYSIZE_256, false)
#define SETKEY_SIMD(ctx, key) bhctr_setkey(ctx, key, AES_KEYSIZE_256, true)
#define BHCTR_GENERIC(ctx, ...) bhctr_crypt(ctx, __VA_ARGS__, (ctx)->default_tweak_len, false)
#define BHCTR_SIMD(ctx, ...) bhctr_crypt(ctx, __VA_ARGS__, (ctx)->default_tweak_len, true)
/* An involution uses the same operation in both directions. */
#define ENCRYPT(...) PAPER_CRYPT(SETKEY, BHCTR_GENERIC, __VA_ARGS__)
#define ENCRYPT_SIMD(...) PAPER_CRYPT(SETKEY_SIMD, BHCTR_SIMD, __VA_ARGS__)
#define DECRYPT ENCRYPT
#define DECRYPT_SIMD ENCRYPT_SIMD
	srand(1);
#include "cipher_benchmark_template.h"
#undef BHCTR_GENERIC
#undef BHCTR_SIMD
}
#undef round_up

const int paper_min_length = 32;

void paper_benchmark(bool with_setup)
{
	if (with_setup) {
		bench_hctr2(true);
		bench_bhctr(true);
	} else {
		bench_hctr2(false);
		bench_bhctr(false);
	}
}

#include "selftest.h"
