/* Reference vectors use the same out-of-place interface as the benchmark. */
static void vector_crypt(const u8 *key, size_t key_len, const u8 *tweak,
			 size_t tweak_len, u8 *dst, const u8 *src, size_t len,
			 bool simd)
{
	struct hctr2_ctx ctx;
	bhctr_setkey(&ctx, key, key_len, simd);
	bhctr_crypt(&ctx, dst, src, len, tweak, tweak_len, simd);
}

#include "../vector_checks.h"

/* In included mode seed the context with a different key. In excluded mode
 * give the setup wrapper a different key. Either misplaced setup fails the KAT. */
static void check_key_modes(bool baseline, bool simd, const u8 *vector_key,
			    const u8 *tweak, const u8 *plain, const u8 *ciphertext,
			    size_t len)
{
	typedef void (*crypt_fn)(const struct hctr2_ctx *, u8 *, const u8 *, size_t, const u8 *);
	void (*setup)(struct hctr2_ctx *, const u8 *) =
		simd ? hctr2_setkey_aes256_simd : hctr2_setkey_aes256_generic;
	crypt_fn encrypt = simd ? hctr2_encrypt_simd : hctr2_encrypt_generic;
	crypt_fn decrypt = simd ? hctr2_decrypt_simd : hctr2_decrypt_generic;
	u8 alternate[AES_KEYSIZE_256], result[len];
	memcpy(alternate, vector_key, sizeof(alternate));
	alternate[0] ^= 1;
	for (int direction = 0; direction < 2; direction++) {
		crypt_fn crypt = direction ? decrypt : encrypt;
		const u8 *input = direction ? ciphertext : plain;
		const u8 *expected = direction ? plain : ciphertext;
		for (int with_setup = 0; with_setup < 2; with_setup++) {
			struct hctr2_ctx ctx;
			const u8 *key = with_setup ? vector_key : alternate;
			const u8 *initial = with_setup ? alternate : vector_key;

			if (baseline) {
				setup(&ctx, initial);
				PAPER_CRYPT(setup, crypt, &ctx, result, input, len, tweak);
			} else {
#define BSETUP(c, k) bhctr_setkey(c, k, AES_KEYSIZE_256, simd)
#define BCRYPT(c, d, s, n, t) bhctr_crypt(c, d, s, n, t, (c)->default_tweak_len, simd)
				BSETUP(&ctx, initial);
				PAPER_CRYPT(BSETUP, BCRYPT, &ctx, result, input, len, tweak);
#undef BCRYPT
#undef BSETUP
			}
			ASSERT(!memcmp(result, expected, len));
		}
	}
}

static void check_candidate_modes(const struct tic_vector *v, const u8 *key,
				 const u8 *tweak, const u8 *plain, bool simd)
{
	ASSERT(v->key_len == AES_KEYSIZE_256 && v->tweak_len == HCTR2_DEFAULT_TWEAK_LEN);
	check_key_modes(false, simd, key, tweak, plain, (const u8 *)v->ciphertext, v->message_len);
}

static void check_baseline_modes(void)
{
	for (size_t i = 0; i < hctr2_aes256_tv_count; i++) {
		const struct hctr2_testvec *v = &hctr2_aes256_tv[i];
		if (v->tweak.len != HCTR2_DEFAULT_TWEAK_LEN || v->plaintext.len < 32)
			continue;
		ASSERT(v->key.len == AES_KEYSIZE_256);
		for (int simd = 0; simd <= 1; simd++)
			check_key_modes(true, simd, v->key.data, v->tweak.data,
					v->plaintext.data, v->ciphertext.data, v->plaintext.len);
		return;
	}
	ASSERT(0 && "no upstream AES-256-HCTR2 vector matches the benchmark tweak");
}

void tic_selftest(void)
{
	static const struct tic_vector vectors[] = {
#include "bhctr_vectors.h"
	};
	test_hctr2_testvecs();
	check_baseline_modes();
	check_vectors(vectors, ARRAY_SIZE(vectors), 64, 1, check_candidate_modes, 129);
	printf("HCTR2 upstream vectors and %zu bHCTR vectors passed (generic and SIMD)\n",
	       ARRAY_SIZE(vectors));
}
