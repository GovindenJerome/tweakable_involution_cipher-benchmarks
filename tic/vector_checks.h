/* Each scheme supplies vector_crypt using its own key schedule and cipher. */
struct tic_vector {
    size_t key_len, tweak_len, message_len;
    const char *ciphertext;
};

static void check_vectors(const struct tic_vector *vectors, size_t count,
                          u8 first_byte, u8 step,
                          void (*check_modes)(const struct tic_vector *, const u8 *,
                                              const u8 *, const u8 *, bool),
                          size_t mode_test_length)
{
    size_t mode_cases = 0;
    /* Keep the same number of independently generated vectors for both schemes. */
    ASSERT(count == 11);
    for (size_t i = 0; i < count; ++i) {
        const struct tic_vector *v = &vectors[i];
        const size_t len = v->message_len;
        u8 key[v->key_len], tweak[v->tweak_len ? v->tweak_len : 1];
        u8 plain[len], encrypted[len + 2], recovered[len + 2];

        for (size_t j = 0; j < v->key_len; ++j)
            key[j] = j;
        for (size_t j = 0; j < v->tweak_len; ++j)
            tweak[j] = 32 + j;
        for (size_t j = 0; j < len; ++j)
            plain[j] = first_byte + step * j;

        for (int simd = 0; simd <= 1; ++simd) {
            /* Leave a guard byte on each side of both output buffers. */
            memset(encrypted, 0x5a, sizeof(encrypted));
            memset(recovered, 0xa5, sizeof(recovered));
            vector_crypt(key, v->key_len, tweak, v->tweak_len, encrypted + 1, plain, len, simd);
            if (memcmp(encrypted + 1, v->ciphertext, len)) {
                fprintf(stderr, "%zu-byte vector (%s) ciphertext mismatch\n",
                        len, simd ? "SIMD" : "generic");
                exit(EXIT_FAILURE);
            }
            ASSERT(encrypted[0] == 0x5a && encrypted[len + 1] == 0x5a);
            vector_crypt(key, v->key_len, tweak, v->tweak_len, recovered + 1, encrypted + 1, len, simd);
            ASSERT(!memcmp(recovered + 1, plain, len));
            ASSERT(recovered[0] == 0xa5 && recovered[len + 1] == 0xa5);

            if (len == mode_test_length) {
                check_modes(v, key, tweak, plain, simd);
                key[0] ^= 1;
                vector_crypt(key, v->key_len, tweak, v->tweak_len, recovered + 1, plain, len, simd);
                ASSERT(memcmp(recovered + 1, v->ciphertext, len));
                key[0] ^= 1;
                ASSERT(v->tweak_len > 0);
                tweak[0] ^= 1;
                vector_crypt(key, v->key_len, tweak, v->tweak_len, recovered + 1, plain, len, simd);
                ASSERT(memcmp(recovered + 1, v->ciphertext, len));
                tweak[0] ^= 1;
                ++mode_cases;
            }
        }
    }
    ASSERT(mode_cases == 2);
}
