This repository contains the code used for the benchmarking done in the ACM ASIACCS 2027 paper "Symmetry Meets Security: Tweakable Involution Ciphers". It allows benchmarking bHCTR against HCTR2 and fHCTR against Adiantum.

The main cipher functions are `bhctr_crypt` in [tic/bhctr/bhctr.c](tic/bhctr/bhctr.c) and `fhctr_crypt` in [tic/fhctr/fhctr.c](tic/fhctr/fhctr.c).

## Build and test

Use x86-64 Linux with AES-NI, PCLMULQDQ, AVX and SSSE3. Install GCC, GNU Make and Python 3.10 or later.

After cloning the repository or extracting the ZIP, open a terminal in the folder containing `Makefile`.

```sh
python3 -m venv .venv
. .venv/bin/activate
python3 -m pip install meson==1.7.2 ninja==1.11.1.4 matplotlib==3.10.8
make check
```

`make check` builds both benchmark programs and runs the correctness and timing tests.

## Reproduce the benchmarks

After `make check` succeeds, run the entire block below. The first run includes key setup in the time measured for each message. The second uses a precomputed key. Each run creates a new output directory and prints `Saved measurements` when it finishes.

The loop plots both sets of measurements. By default, `benchmark.py plot` shows the vectorized (SIMD) results. The `--generic` option plots the scalar results from the same run.

```sh
python3 benchmark.py run runs/with --with-key-setup
python3 benchmark.py run runs/without --without-key-setup

for dir in runs/with runs/without; do
    python3 benchmark.py plot "$dir"
    python3 benchmark.py plot "$dir" --generic
done
```

At the default limit of 16,384 bytes, allow about 40 minutes per run (80 minutes total). Times vary by machine and load.

Each run directory holds PDF and PNG plots labeled `simd` or `generic`. The CSV records the implementation used. Keep `measurements.csv` and `run.json` together to redraw the plots.

For each plot, the command prints throughput at the largest message length shown and at 128 bytes when included. It gives the percentage change for bHCTR relative to HCTR2 and for fHCTR relative to Adiantum, using baseline encryption and decryption separately.

The measurements used in the paper are in `results/with` and `results/without`.

## Short messages

The first command benchmarks messages up to 512 bytes with per-message key setup. When it prints `Saved measurements`, run the second command to plot the SIMD results.

```sh
python3 benchmark.py run runs/short-with --with-key-setup --max-bytes 512
python3 benchmark.py plot runs/short-with
```

Allow about 1–2 minutes to benchmark messages up to 512 bytes.

Set `--max-bytes` to change the limit. For a precomputed key, use `--without-key-setup` and a new output directory.

## Measurement details

Message lengths increase in 32-byte steps from 32 bytes for bHCTR and 128 bytes for fHCTR. Each run includes its exact maximum.

Each timed batch processes at least 1,000,000 bytes in whole messages. Both key-setup modes default to 20 trials per length and report the fastest trial in kB/s. To use 40 trials per length, add `--trials 40` to the run command.

For a quick check, add `--smoke` to sample a few lengths with one trial each by default.

## Troubleshooting

On Debian or Ubuntu, if `venv` reports a missing `ensurepip`, install the package named in the error (for Python 3.14, `sudo apt install python3.14-venv`). Then rerun `python3 -m venv .venv` and continue setup.

## Licenses

The bundled revisions are [google/hctr2 at 0b0b537](https://github.com/google/hctr2/tree/0b0b5375b7aa866c6dfc55cd3f11bb07d2b7aa46) and [google/adiantum at 4feeb5a](https://github.com/google/adiantum/tree/4feeb5aada81dc2f319996acd4ac95a2a07c99a4).

Jérôme Govinden’s original contributions use the [MIT License](LICENSE). Google’s [Adiantum](adiantum/LICENSE) and [HCTR2](hctr2/LICENSE) code uses the MIT License, and both projects bundle GPLv2-covered code ([Adiantum license](adiantum/third_party/COPYING), [HCTR2 license](hctr2/third_party/linux-kernel/COPYING)).

## AI disclosure

ChatGPT generated portions of the paper-specific code in this artifact, including parts of the benchmark adapters and correctness tests.
