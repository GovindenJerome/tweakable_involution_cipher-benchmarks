/* Instantiate a pinned Google timing template after including the cipher source. */
#pragma once

#include <stdatomic.h>
#include "util.h"

extern const int paper_min_length;
void paper_benchmark(bool with_setup);
void tic_selftest(void);

/* The upstream bit-mask round_up only handles power-of-two message lengths.
 * Here it is used only for the template's timed byte count. */
#undef round_up
#define round_up(bytes, len) ((1 + ((bytes) - 1) / (len)) * (len))

/* Each specialization has a constant with_setup. The template supplies key. */
#define PAPER_CRYPT(setup, crypt, ctx, dst, src, len, iv) do { \
    if (with_setup)                                            \
        setup(ctx, key);                                       \
    crypt(ctx, dst, src, len, iv);                             \
    atomic_signal_fence(memory_order_seq_cst);                 \
} while (0)
