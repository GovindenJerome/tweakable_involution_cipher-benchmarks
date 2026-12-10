/* fHCTR paper instantiation and the published Google Adiantum vectors. */
static void vector_crypt(const u8 *key, size_t key_len, const u8 *tweak, size_t tweak_len,
                         u8 *dst, const u8 *src, size_t len, bool simd)
{
    struct hbsh_ctx ctx;

    ASSERT(key_len == HBSH_KEYSIZE && tweak_len == ADIANTUM_DEFAULT_TWEAK_LEN);
    fhctr_setkey(&ctx, key);
    fhctr_crypt(&ctx, dst, src, len, tweak, simd);
}

#include "../vector_checks.h"

typedef void (*fhctr_test_operation)(const struct hbsh_ctx *, u8 *, const u8 *,
                                     unsigned int, const u8 *);

/* Give the template's per-message operation a wrong previous key if setup
 * is included, or a wrong key argument if it is excluded. */
static void check_key_modes(const struct hbsh_testvec *v,
                            void (*setkey)(struct hbsh_ctx *, const u8 *),
                            fhctr_test_operation encrypt, fhctr_test_operation decrypt)
{
    struct hbsh_ctx ctx;
    size_t len = v->plaintext.len;
    u8 output[len], other_key[HBSH_KEYSIZE];
    memcpy(other_key, v->key.data, sizeof(other_key));
    other_key[0] ^= 1;
    for (int i = 0; i < 2; i++) {
        bool with_setup = i != 0;
        const u8 *key = with_setup ? v->key.data : other_key;
        const u8 *prior_key = with_setup ? other_key : v->key.data;

        setkey(&ctx, prior_key);
        PAPER_CRYPT(setkey, encrypt, &ctx, output, v->plaintext.data, len, v->tweak.data);
        ASSERT(!memcmp(output, v->ciphertext.data, len));
        setkey(&ctx, prior_key);
        PAPER_CRYPT(setkey, decrypt, &ctx, output, v->ciphertext.data, len, v->tweak.data);
        ASSERT(!memcmp(output, v->plaintext.data, len));
    }
}

static void check_candidate_modes(const struct tic_vector *v, const u8 *key,
                                  const u8 *tweak, const u8 *plain, bool simd)
{
    const struct hbsh_testvec test = {
        .key = { v->key_len, key }, .tweak = { v->tweak_len, tweak },
        .plaintext = { v->message_len, plain },
        .ciphertext = { v->message_len, (const u8 *)v->ciphertext }
    };
    fhctr_test_operation operation = fhctr_generic;
#ifdef HAVE_HBSH_SIMD
    if (simd)
        operation = fhctr_simd;
#endif
    check_key_modes(&test, fhctr_setkey, operation, operation);
}

void tic_selftest(void)
{
    /* Exercise the Google implementation against its own published answers. */
    bool checked_baseline = false;
    for (size_t j = 0; j < ARRAY_SIZE(adiantum_xchacha12_aes256_tv); j++) {
        const struct hbsh_testvec *v = &adiantum_xchacha12_aes256_tv[j];
        test_hbsh_testvec(v, 12, HBSH_HASH_ADIANTUM);
        if (!checked_baseline && v->tweak.len == ADIANTUM_DEFAULT_TWEAK_LEN && v->plaintext.len == 128) {
            check_key_modes(v, adiantum12_setkey, hbsh_encrypt_generic, hbsh_decrypt_generic);
#ifdef HAVE_HBSH_SIMD
            check_key_modes(v, adiantum12_setkey, hbsh_encrypt_simd, hbsh_decrypt_simd);
#endif
            checked_baseline = true;
        }
    }
    ASSERT(checked_baseline);

    static const struct tic_vector vectors[] = {
#include "fhctr_vectors.h"
    };
    check_vectors(vectors, ARRAY_SIZE(vectors), 7, 11, check_candidate_modes, 193);
    printf("Adiantum upstream vectors and %zu fHCTR vectors passed\n", ARRAY_SIZE(vectors));
}
