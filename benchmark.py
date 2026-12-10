#!/usr/bin/env python3
"""Benchmark bHCTR against HCTR2 and fHCTR against Adiantum, or plot saved measurements."""
import argparse
import csv
import hashlib
import json
import math
import platform
import re
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from itertools import chain, islice
from pathlib import Path

ROOT = Path(__file__).resolve().parent
SUITES = {
    "bHCTR": {
        "baseline_name": "HCTR2",
        "binary": "bhctr-bench", "simd_labels": ("simd",),
        "algorithms": ["AES-256-HCTR2", "AES-256-bHCTR"], "first": 32,
    },
    "fHCTR": {
        "baseline_name": "Adiantum",
        "binary": "fhctr-bench", "simd_labels": ("SSE2", "AVX2"),
        "algorithms": ["Adiantum-XChaCha12-AES", "fHCTR-AdiantumHash-XChaCha12"],
        "first": 128,
    },
}
COLUMNS = ["suite", "message_bytes", "algorithm", "direction", "implementation",
           "key_setup", "tries", "cycles_per_byte", "kB_per_s"]
RESULT = re.compile(
    r"^(\S+) (encryption|decryption)( with key setup)? \(([^)]+)\)\s+"
    r"([0-9]+\.[0-9]+) cpb \(([0-9]+) KB/s\)$"
)


def curves(suite):
    baseline, candidate = SUITES[suite]["algorithms"]
    return [(baseline, "encryption"), (baseline, "decryption"), (candidate, "encryption")]


def expected_rows(suite, backend=None):
    if backend is None:
        backend = SUITES[suite]["simd_labels"][0]
    return {(alg, direction, impl) for alg, direction in curves(suite)
            for impl in ("generic", backend)}


def simd_backend(suite, implementations):
    labels = set(implementations) - {"generic"}
    if len(labels) != 1 or not labels.issubset(SUITES[suite]["simd_labels"]):
        raise ValueError(f"{suite}: expected one supported SIMD backend, found {sorted(labels)}")
    return labels.pop()


def parse_output(output, suite, size, tries, key_setup):
    for name, value in (("bufsize", size), ("ntries", tries)):
        values = re.findall(r"^[ \t]*" + name + r"[ \t]+(\d+)[ \t]*$", output, re.MULTILINE)
        if values != [str(value)]:
            raise ValueError(f"{suite} benchmark did not confirm {name}={value}")
    required_curves = set(curves(suite))
    implementations = set()
    seen = set()
    rows = []
    for line in output.splitlines():
        match = RESULT.fullmatch(line.strip())
        if not match:
            continue
        algorithm, direction, label, implementation, cycles, throughput = match.groups()
        if algorithm not in SUITES[suite]["algorithms"]:
            continue
        implementations.add(implementation)
        key = (algorithm, direction, implementation)
        if (algorithm, direction) not in required_curves:
            continue
        if bool(label) != (key_setup == "included"):
            raise ValueError(f"{suite}: binary output disagrees with key_setup={key_setup}")
        if key in seen or int(throughput) <= 0:
            raise ValueError(f"duplicate or invalid result: {line}")
        seen.add(key)
        rows.append((suite, size, *key, key_setup, tries, cycles, throughput))
    backend = simd_backend(suite, implementations)
    required = expected_rows(suite, backend)
    if seen != required:
        raise ValueError(f"suite {suite}, {size} bytes: missing {sorted(required - seen)}")
    return rows


def cpu_model():
    try:
        table = Path("/proc/cpuinfo").read_text()
    except OSError:
        return platform.processor()
    match = re.search(r"^model name\s*:\s*(.+)$", table, re.MULTILINE)
    return match.group(1).strip() if match else platform.machine()


def run(args):
    last = args.last_size
    if last is None:
        last = 160 if args.smoke else 16384
    if not 32 <= last <= 2**31 - 1:
        raise ValueError("--max-bytes must be between 32 and 2147483647 (inclusive)")
    trials = args.trials
    if trials is None:
        trials = 1 if args.smoke else 20
    if not 1 <= trials <= 2**31 - 1:
        raise ValueError("--trials must be between 1 and 2147483647 (inclusive)")
    key_setup = "excluded" if args.without_key_setup else "included"
    plan = {}
    for suite, spec in SUITES.items():
        first = spec["first"]
        if first > last:
            continue
        binary = (getattr(args, suite.lower() + "_bin") or ROOT / "build" / spec["binary"]).resolve()
        if args.smoke:
            sizes = sorted({n for n in (first, 128, 160, last) if first <= n <= last})
        else:
            sizes = list(range(first, last, 32))
            sizes.append(last)
        plan[suite] = {
            "message_bytes": sizes, "tries": trials,
            "binary": str(binary), "binary_sha256": hashlib.sha256(binary.read_bytes()).hexdigest(),
        }

    dest = args.directory
    dest.mkdir(parents=True, exist_ok=False)
    metadata = {
        "started_utc": datetime.now(timezone.utc).isoformat(),
        "command": sys.argv, "profile": "smoke" if args.smoke else "full",
        "max_bytes": last,
        "os": platform.platform(), "architecture": platform.machine(), "cpu_model": cpu_model(),
        "python": platform.python_version(), "suites": plan, "key_setup": key_setup,
        "upstream_pins": {
            "adiantum": {"commit": "4feeb5aada81dc2f319996acd4ac95a2a07c99a4",
                         "tree": "eeb414369d6f66ca102a016e72c6536817657296"},
            "hctr2": {"commit": "0b0b5375b7aa866c6dfc55cd3f11bb07d2b7aa46",
                      "tree": "bb7a5e38c8341197f5de706af8416101447c8ed5"},
        },
        "units": "kB/s = 1000 bytes/s. Cpb is based on reported maximum CPU frequency; "
                 "it can be zero when CPU frequency is unavailable. Throughput uses elapsed time.",
    }
    if Path("/etc/os-release").is_file():
        metadata["os_release"] = Path("/etc/os-release").read_text()
    if (ROOT / ".git").exists() and shutil.which("git"):
        rev = subprocess.run(["git", "rev-parse", "HEAD"], cwd=ROOT, capture_output=True, text=True)
        status = subprocess.run(["git", "status", "--porcelain"], cwd=ROOT, capture_output=True, text=True)
        if rev.returncode == status.returncode == 0:
            metadata["git_commit"] = rev.stdout.strip()
            metadata["git_dirty"] = bool(status.stdout.strip())
    (dest / "run.json").write_text(json.dumps(metadata, indent=2) + "\n")
    partial = dest / "measurements.partial.csv"
    with partial.open("x", newline="") as data, (dest / "cipherbench.log").open("x") as log:
        writer = csv.writer(data)
        writer.writerow(COLUMNS)
        for suite, task in plan.items():
            build = Path(task["binary"]).parent
            for source in (build / "compile_commands.json", build / "meson-info/intro-compilers.json"):
                if source.is_file():
                    shutil.copyfile(source, dest / f"{suite}-{source.name}")
        # Check the first length in each suite before spending time on the rest of the sweep.
        first_jobs = ((suite, task["message_bytes"][0]) for suite, task in plan.items())
        remaining_jobs = ((suite, size) for suite, task in plan.items()
                          for size in islice(task["message_bytes"], 1, None))
        backends = {}
        print(f"Benchmarking messages up to {last:,} bytes (key setup {key_setup}).", file=sys.stderr, flush=True)
        for suite, size in chain(first_jobs, remaining_jobs):
            task = plan[suite]
            command = [task["binary"], f"--bufsize={size}", f"--ntries={task['tries']}"]
            if args.without_key_setup:
                command.append("--without-key-setup")
            result = subprocess.run(command, capture_output=True, text=True)
            log.write(json.dumps(command) + "\n" + result.stdout + "\n" + result.stderr + "\n")
            log.flush()
            if result.returncode:
                raise ValueError(f"{suite} benchmark exited with status {result.returncode} at {size} bytes; see {log.name}")
            rows = parse_output(result.stdout, suite, size, task["tries"], key_setup)
            backend = next(row[4] for row in rows if row[4] != "generic")
            if backends.setdefault(suite, backend) != backend:
                raise ValueError(f"{suite}: SIMD backend changed during collection at {size} bytes")
            writer.writerows(rows)
            data.flush()
            if size == last:
                print(f"Finished {suite} vs {SUITES[suite]['baseline_name']}.", file=sys.stderr, flush=True)
    partial.rename(dest / "measurements.csv")
    print(f"Saved measurements to {dest / 'measurements.csv'}.", file=sys.stderr, flush=True)


def read_measurements(directory):
    metadata = json.loads((directory / "run.json").read_text())
    plan = metadata["suites"]
    # Older runs always measured both suites and did not store an explicit maximum.
    expected_suites = {s for s, spec in SUITES.items() if spec["first"] <= metadata.get("max_bytes", 16384)}
    if not expected_suites or set(plan) != expected_suites:
        raise ValueError("suite coverage disagrees with the run's maximum message length")
    key_setup = metadata["key_setup"]
    if key_setup not in ("included", "excluded"):
        raise ValueError("unexpected key setup mode in run.json")
    points = {}
    csv_path = directory / "measurements.csv"
    try:
        stream = csv_path.open(newline="")
    except FileNotFoundError as error:
        if (directory / "measurements.partial.csv").is_file():
            raise ValueError(f"{directory} contains partial measurements. If collection is running, "
                             f"wait for 'Saved measurements'. If it stopped, check {directory / 'cipherbench.log'} "
                             "and rerun in a fresh directory.") from error
        raise ValueError(f"Missing {csv_path}. Plot the completed run directory containing both "
                         "run.json and measurements.csv.") from error
    with stream:
        rows = csv.DictReader(stream)
        if rows.fieldnames != COLUMNS:
            raise ValueError("unexpected CSV header")
        for r in rows:
            suite = r["suite"]
            key = (suite, int(r["message_bytes"]), r["algorithm"], r["direction"], r["implementation"])
            value = int(r["kB_per_s"])
            cycles = float(r["cycles_per_byte"])
            if (key in points or value <= 0 or not math.isfinite(cycles) or cycles < 0
                    or r["key_setup"] != key_setup or int(r["tries"]) != plan[suite]["tries"]):
                raise ValueError(f"invalid or duplicate CSV record: {key}")
            points[key] = value
    expected = set()
    for suite, task in plan.items():
        backend = simd_backend(suite, (impl for s, _, _, _, impl in points if s == suite))
        task["simd_backend"] = backend
        rows = expected_rows(suite, backend)
        expected.update((suite, size, *row) for size in task["message_bytes"] for row in rows)
    if set(points) != expected:
        raise ValueError("CSV coverage differs from the planned message lengths and curves in run.json")
    return metadata, plan, points


def plot(args):
    cutoff = getattr(args, "max_bytes", None)
    if cutoff is not None and cutoff < 32:
        raise ValueError("--max-bytes must be at least 32")
    metadata, plan, points = read_measurements(args.directory)
    key_setup = metadata["key_setup"]
    suffix = "" if cutoff is None else f"-max{cutoff}"
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    setup = "with key setup" if key_setup == "included" else "without key setup"
    print(f"Throughput (kB/s), {setup}. Change is relative to each baseline.")
    row_format = "{:<17} {:<7} {:>5} {:>11} {:>9} {:>7} {:>9} {:>7}"
    print(row_format.format("Comparison", "Impl.", "Bytes", "Cipher enc.",
                            "Base enc.", "Change", "Base dec.", "Change"))
    for suite, task in plan.items():
        spec = SUITES[suite]
        sizes = task["message_bytes"]
        if cutoff is not None:
            sizes = [size for size in sizes if size <= cutoff]
        if not sizes:
            continue
        impl = "generic" if args.generic else task["simd_backend"]
        chart, ax = plt.subplots(figsize=(7, 4))
        for alg, direction in curves(suite):
            values = [points[suite, size, alg, direction, impl] for size in sizes]
            name = spec["baseline_name"] if alg == spec["algorithms"][0] else suite
            ax.plot(sizes, values, marker="o" if len(sizes) == 1 else None, label=f"{name} {direction}")
        ax.set(xlabel="Message length (bytes)", ylabel="Throughput (kB/s)")
        ax.set_xlim(left=-0.03 * ax.get_xlim()[1])
        ax.set_ylim(bottom=-0.03 * ax.get_ylim()[1])
        ax.grid(True, alpha=0.3)
        implementation = "Generic" if args.generic else "SIMD"
        if not args.generic and impl != "simd":
            implementation += f" ({impl})"
        legend_title = f"{implementation}, {setup}"
        if metadata["profile"] == "smoke":
            count = "one trial" if task["tries"] == 1 else f"{task['tries']} trials"
            legend_title += f"\nSmoke test · {count} per message length"
        ax.legend(loc="lower right", title=legend_title, fontsize="small", title_fontsize="small")
        chart.tight_layout()
        setup_name = "with-key-setup" if key_setup == "included" else "no-key-setup"
        name = f"{suite}-{setup_name}-{'generic' if args.generic else 'simd'}{suffix}"
        chart.savefig(args.directory / f"{name}.png", dpi=180)
        chart.savefig(args.directory / f"{name}.pdf")
        plt.close(chart)

        baseline, candidate = spec["algorithms"]
        comparison = f"{suite} vs {spec['baseline_name']}"
        backend = "SIMD" if impl == "simd" else impl
        report_sizes = {128, max(sizes)}.intersection(sizes)
        for size in sorted(report_sizes):
            rate = points[suite, size, candidate, "encryption", impl]
            enc = points[suite, size, baseline, "encryption", impl]
            dec = points[suite, size, baseline, "decryption", impl]
            print(row_format.format(comparison, backend, size, rate,
                                    enc, f"{100 * (rate / enc - 1):+.2f}%",
                                    dec, f"{100 * (rate / dec - 1):+.2f}%"))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    collect = commands.add_parser("run", help="time the comparisons supported at the requested lengths")
    collect.add_argument("directory", type=Path, help="new directory for measurements, metadata and logs")
    collect.add_argument("--smoke", action="store_true", help="sample a few sizes, including the maximum")
    collect.add_argument("--trials", type=int, metavar="N",
                         help="trials per message length (default: 20, or 1 for --smoke)")
    modes = collect.add_mutually_exclusive_group()
    modes.add_argument("--with-key-setup", dest="without_key_setup", action="store_false",
                       help="include key setup for every timed message (default)")
    modes.add_argument("--without-key-setup", action="store_true",
                       help="exclude key setup from the timed loop")
    collect.set_defaults(without_key_setup=False)
    collect.add_argument("--max-bytes", "--last-size", dest="last_size", type=int, metavar="N",
                         help="time messages up to and including N bytes (default: 16384, or 160 for --smoke)")
    for suite, spec in SUITES.items():
        collect.add_argument(f"--{suite.lower()}-bin", f"--{spec['baseline_name'].lower()}-bin", type=Path,
                             help=f"override the {suite} comparison executable (default: build/{spec['binary']})")
    draw = commands.add_parser("plot", help="plot the comparisons measured in a completed run")
    draw.add_argument("directory", type=Path)
    draw.add_argument("--generic", action="store_true", help="draw scalar variants")
    draw.add_argument("--max-bytes", type=int, metavar="N",
                      help="plot only recorded message lengths at or below N bytes")
    args = parser.parse_args()
    try:
        if args.action == "run":
            run(args)
        else:
            plot(args)
    except (OSError, ValueError, KeyError, TypeError, ImportError) as error:
        parser.exit(1, f"{parser.prog}: {error}\n")


if __name__ == "__main__":
    main()
