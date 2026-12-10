/* Exercise each pinned Google template with a counted, reversible operation. */
#include "../tic/paper_benchmark.h"

struct cipherbench_params g_params;
static const u64 durations[] = {30, 10, 20};
static size_t expected_bytes, batch_bytes;
static unsigned int setups_since_message, trial, results_seen;
static bool timing, expect_setup;

void assertion_failed(const char *expr, const char *file, int line)
{
    fprintf(stderr, "%s:%d: %s (length %d, setup %d)\n",
            file, line, expr, g_params.bufsize, expect_setup);
    exit(EXIT_FAILURE);
}

static void setkey(u8 *ctx, const u8 *key)
{
    *ctx = key[0] | 1;
    if (timing)
        ++setups_since_message;
}

static void crypt(u8 *ctx, u8 *dst, const u8 *src, size_t len, const u8 *iv)
{
    (void)iv;
    ASSERT(timing && len == (size_t)g_params.bufsize);
    ASSERT(setups_since_message == (unsigned int)expect_setup);
    setups_since_message = 0;
    batch_bytes += len;
    memcpy(dst, src, len);
    dst[0] ^= *ctx;
}

/* Paired reads mark each timed batch. Give the middle trial the best time. */
static u64 test_now(void)
{
    static u64 ticks;
    if (timing) {
        ASSERT(batch_bytes == expected_bytes && setups_since_message == 0);
        ASSERT(trial < ARRAY_SIZE(durations));
        ticks += durations[trial++];
    } else {
        batch_bytes = 0;
    }
    timing = !timing;
    return ticks;
}

void show_result(const char *alg, const char *op, const char *impl,
                 u64 nbytes, u64 ns_elapsed)
{
    (void)alg;
    ASSERT(!timing && trial == ARRAY_SIZE(durations));
    ASSERT(nbytes == expected_bytes && ns_elapsed == 10);
    ASSERT(!strcmp(op, "encryption") || !strcmp(op, "decryption"));
    ASSERT(!strcmp(impl, "generic") || !strcmp(impl, "test SIMD"));
    bool simd = strcmp(impl, "test SIMD") == 0;
    bool decrypt = strcmp(op, "decryption") == 0;
    unsigned int result = 1u << (2 * simd + decrypt);
    ASSERT(!(results_seen & result));
    results_seen |= result;
    trial = 0;
}

static void run(bool with_setup)
{
    expect_setup = with_setup;
    results_seen = 0;
#define ALGNAME "template check"
#define KEY_BYTES 1
#define IV_BYTES 1
#define KEY u8
#define SETKEY setkey
#define SETKEY_SIMD setkey
#define ENCRYPT(ctx, dst, src, len, iv) PAPER_CRYPT(setkey, crypt, ctx, dst, src, len, iv)
#define DECRYPT ENCRYPT
#define ENCRYPT_SIMD ENCRYPT
#define DECRYPT_SIMD ENCRYPT
#undef SIMD_IMPL_NAME
#define SIMD_IMPL_NAME "test SIMD"
#define now test_now
#include "cipher_benchmark_template.h"
#undef now
    ASSERT(results_seen == 15);
}

int main(void)
{
    /* Whole messages required to reach one million bytes, calculated independently. */
    const struct { int length; size_t bytes; } cases[] = {
        {544, 1839 * 544}, {96, 10417 * 96},
        {128, 7813 * 128}, {1000001, 1000001}
    };
    g_params.ntries = ARRAY_SIZE(durations);
    for (size_t i = 0; i < ARRAY_SIZE(cases); ++i) {
        g_params.bufsize = cases[i].length;
        expected_bytes = cases[i].bytes;
        run(false);
        run(true);
    }
    return 0;
}
