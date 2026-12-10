"""Regression tests for collecting and plotting bHCTR and fHCTR benchmark results."""
import csv
from contextlib import redirect_stderr, redirect_stdout
from importlib.util import find_spec
from io import StringIO
import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from benchmark import COLUMNS, SUITES, main, parse_output, read_measurements


def results(suite, label, size=128, tries=20, vector=None):
    # These are labels printed by the C programs, independent of the Python reader.
    if suite == "bHCTR":
        baseline, candidate, default_vector = "AES-256-HCTR2", "AES-256-bHCTR", "simd"
    else:
        baseline, candidate, default_vector = "Adiantum-XChaCha12-AES", "fHCTR-AdiantumHash-XChaCha12", "SSE2"
    rows = [f"{alg} {direction}{label} ({backend})  0.000 cpb (43210 KB/s)"
            for alg, direction in ((baseline, "encryption"), (baseline, "decryption"), (candidate, "encryption"))
            for backend in ("generic", vector or default_vector)]
    return ["Benchmark parameters:", f"\tbufsize\t\t{size}", f"\tntries\t\t{tries}", *rows]


class BenchmarkOutputTests(unittest.TestCase):
    def test_key_setup_modes_and_units(self):
        for suite, vector in (("fHCTR", "SSE2"), ("fHCTR", "AVX2"), ("bHCTR", "simd")):
            for mode, label in (("included", " with key setup"), ("excluded", "")):
                with self.subTest(suite=suite, vector=vector, mode=mode):
                    text = "\n".join(results(suite, label, vector=vector))
                    rows = parse_output(text, suite, 128, 20, mode)
                    self.assertEqual(len(rows), 6)
                    self.assertEqual({row[4] for row in rows}, {"generic", vector})
                    self.assertTrue(all(r[5:] == (mode, 20, "0.000", "43210") for r in rows))

    def test_rejects_incomplete_or_inconsistent_output(self):
        lines = results("fHCTR", " with key setup")
        for text in ("\n".join(lines[:-1]), "\n".join(lines + lines[-1:]),
                     "\n".join(lines).replace("(SSE2)", "(AVX2)", 1),
                     "\n".join(lines).replace(" with key setup", ""),
                     "\n".join(lines).replace("128", "256"),
                     "\n".join(lines).replace("43210 KB/s", "0 KB/s")):
            with self.subTest(text=text):
                with self.assertRaises(ValueError):
                    parse_output(text, "fHCTR", 128, 20, "included")

    def test_plot_checks_csv_coverage_even_if_a_whole_length_is_lost(self):
        plan = {s: {"tries": 20, "message_bytes": [128, 160]} for s in SUITES}
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            (directory / "run.json").write_text(json.dumps({"suites": plan, "key_setup": "included"}))
            with (directory / "measurements.csv").open("w", newline="") as stream:
                writer = csv.writer(stream)
                writer.writerow(COLUMNS)
                for suite in SUITES:
                    writer.writerows(parse_output("\n".join(results(suite, " with key setup")),
                                                  suite, 128, 20, "included"))
            with self.assertRaisesRegex(ValueError, "coverage"):
                read_measurements(directory)


class RunOptionsTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        build = self.root / "build"
        build.mkdir()
        self.binaries = {build / "bhctr-bench": "bHCTR", build / "fhctr-bench": "fHCTR"}
        for binary in self.binaries:
            binary.touch()

    def collect(self, name, *options, fhctr_backends=None):
        dest = self.root / name
        real_run = subprocess.run

        def benchmark(argv, **kwargs):
            binary = Path(argv[0])
            if binary not in self.binaries:
                return real_run(argv, **kwargs)
            self.assertRegex(argv[1], r"^--bufsize=\d+$")
            self.assertRegex(argv[2], r"^--ntries=\d+$")
            self.assertIn(argv[3:], ([], ["--with-key-setup"], ["--without-key-setup"]))
            size = int(argv[1].split("=")[1])
            tries = int(argv[2].split("=")[1])
            label = "" if "--without-key-setup" in argv else " with key setup"
            suite = self.binaries[binary]
            vector = fhctr_backends.get(size) if fhctr_backends and suite == "fHCTR" else None
            rows = results(suite, label, size=size, tries=tries, vector=vector)
            return subprocess.CompletedProcess(argv, 0, stdout="\n".join(rows), stderr="")

        with patch("benchmark.ROOT", self.root), patch("sys.argv", ["benchmark.py", "run", str(dest), *options]), \
                patch("benchmark.subprocess.run", side_effect=benchmark), redirect_stderr(StringIO()):
            main()
        metadata, plan, points = read_measurements(dest)
        sizes = {suite: task["message_bytes"] for suite, task in plan.items()}
        for suite, lengths in sizes.items():
            self.assertEqual(len([key for key in points if key[0] == suite]), 6 * len(lengths))
        return metadata, sizes

    def test_both_modes_use_the_same_two_binaries_and_default_smoke_sizes(self):
        for mode, flags in (("included", []), ("included", ["--with-key-setup"]),
                            ("excluded", ["--without-key-setup"])):
            with self.subTest(flags=flags):
                metadata, sizes = self.collect("default" if not flags else flags[0], "--smoke", *flags)
                self.assertEqual(metadata["key_setup"], mode)
                self.assertEqual(sizes, {"bHCTR": [32, 128, 160], "fHCTR": [128, 160]})
                self.assertTrue(all(task["tries"] == 1 for task in metadata["suites"].values()))

    def test_full_sweep_adds_exact_maximum_for_either_option_name(self):
        for option, mode in (("--max-bytes", "--with-key-setup"), ("--last-size", "--without-key-setup")):
            with self.subTest(option=option, mode=mode):
                metadata, sizes = self.collect(option, option, "129", mode)
                self.assertEqual(sizes, {"bHCTR": [32, 64, 96, 128, 129], "fHCTR": [128, 129]})
                self.assertTrue(all(task["tries"] == 20 for task in metadata["suites"].values()))

    def test_trials_override_for_both_suites(self):
        for name, options in (("normal", ["--with-key-setup"]), ("smoke", ["--smoke", "--without-key-setup"])):
            with self.subTest(name=name):
                metadata, _ = self.collect(name, "--trials", "40", "--max-bytes", "160", *options)
                self.assertEqual({s: task["tries"] for s, task in metadata["suites"].items()},
                                 {"bHCTR": 40, "fHCTR": 40})

    def test_binary_overrides_accept_scheme_names_and_legacy_aliases(self):
        bhctr, fhctr = self.root / "custom-b", self.root / "custom-f"
        for binary, suite in ((bhctr, "bHCTR"), (fhctr, "fHCTR")):
            binary.touch()
            self.binaries[binary] = suite
        for b_option, f_option in (("--bhctr-bin", "--fhctr-bin"), ("--hctr2-bin", "--adiantum-bin")):
            with self.subTest(b_option=b_option, f_option=f_option):
                metadata, _ = self.collect(b_option, "--smoke", b_option, str(bhctr), f_option, str(fhctr))
                self.assertEqual(metadata["suites"]["bHCTR"]["binary"], str(bhctr))
                self.assertEqual(metadata["suites"]["fHCTR"]["binary"], str(fhctr))

    def test_smoke_respects_custom_minimum_and_maximum(self):
        for maximum, expected in ((32, {"bHCTR": [32]}),
                                  (129, {"bHCTR": [32, 128, 129], "fHCTR": [128, 129]}),
                                  (16401, {"bHCTR": [32, 128, 160, 16401], "fHCTR": [128, 160, 16401]})):
            with self.subTest(maximum=maximum):
                _, sizes = self.collect(str(maximum), "--smoke", "--max-bytes", str(maximum))
                self.assertEqual(sizes, expected)

    @unittest.skipUnless(find_spec("matplotlib"), "plotting requires matplotlib")
    def test_short_full_sweep_only_draws_the_bhctr_figure(self):
        _, sizes = self.collect("short", "--max-bytes", "65", "--with-key-setup")
        self.assertEqual(sizes, {"bHCTR": [32, 64, 65]})
        dest = self.root / "short"
        with patch("sys.argv", ["benchmark.py", "plot", str(dest)]), redirect_stdout(StringIO()):
            main()
        charts = {p.name for p in dest.iterdir() if p.suffix in (".pdf", ".png")}
        self.assertEqual(charts, {"bHCTR-with-key-setup-simd.png", "bHCTR-with-key-setup-simd.pdf"})

    @unittest.skipUnless(find_spec("matplotlib"), "plotting requires matplotlib")
    def test_plot_cutoff_uses_only_recorded_lengths(self):
        from matplotlib.axes import Axes

        self.collect("filtered", "--max-bytes", "160")
        dest = self.root / "filtered"
        summary = StringIO()
        with patch("sys.argv", ["benchmark.py", "plot", str(dest), "--max-bytes", "97"]), \
                patch.object(Axes, "plot", autospec=True, side_effect=Axes.plot) as lines, \
                redirect_stdout(summary):
            main()
        self.assertEqual([call.args[1] for call in lines.call_args_list], [[32, 64, 96]] * 3)
        self.assertEqual([call.kwargs["label"] for call in lines.call_args_list],
                         ["HCTR2 encryption", "HCTR2 decryption", "bHCTR encryption"])
        title, header, row = summary.getvalue().splitlines()
        self.assertTrue(title.startswith("Throughput (kB/s), with key setup"))
        self.assertEqual(header.split(), "Comparison Impl. Bytes Cipher enc. Base enc. Change Base dec. Change".split())
        self.assertEqual(row.split(), "bHCTR vs HCTR2 SIMD 96 43210 43210 +0.00% 43210 +0.00%".split())
        charts = {p.name for p in dest.iterdir() if p.suffix in (".pdf", ".png")}
        self.assertEqual(charts, {"bHCTR-with-key-setup-simd-max97.png", "bHCTR-with-key-setup-simd-max97.pdf"})

    @unittest.skipUnless(find_spec("matplotlib"), "plotting requires matplotlib")
    def test_plot_reports_throughput_at_128_and_largest_plotted_length(self):
        self.collect("throughput", "--smoke", "--without-key-setup")
        dest = self.root / "throughput"
        metadata, plan, points = read_measurements(dest)
        expected = []
        for suite, spec in SUITES.items():
            baseline, candidate = spec["algorithms"]
            for size in (128, 160):
                rate = 3 * size
                points[suite, size, candidate, "encryption", "generic"] = rate
                points[suite, size, baseline, "encryption", "generic"] = 2 * size
                points[suite, size, baseline, "decryption", "generic"] = 4 * size
                expected.append(f"{suite} vs {spec['baseline_name']} generic {size} {rate} "
                                f"{2 * size} +50.00% {4 * size} -25.00%".split())
        for cutoff in (128, 160):
            with self.subTest(cutoff=cutoff):
                output = StringIO()
                argv = ["benchmark.py", "plot", str(dest), "--generic", "--max-bytes", str(cutoff)]
                with patch("benchmark.read_measurements", return_value=(metadata, plan, points)), \
                        patch("sys.argv", argv), redirect_stdout(output):
                    main()
                title, header, *rows = output.getvalue().splitlines()
                self.assertTrue(title.startswith("Throughput (kB/s), without key setup"))
                self.assertCountEqual([row.split() for row in rows], [row for row in expected if int(row[4]) <= cutoff])

    @unittest.skipUnless(find_spec("matplotlib"), "plotting requires matplotlib")
    def test_saved_fhctr_backends_use_the_same_simd_plot_names(self):
        _, sizes = self.collect("backends", "--smoke")
        dest = self.root / "backends"
        # Older run.json files had no explicit maximum or backend field.
        suites = {suite: {"tries": 1, "message_bytes": lengths} for suite, lengths in sizes.items()}
        (dest / "run.json").write_text(json.dumps({"key_setup": "included", "profile": "smoke", "suites": suites}))
        csv_path = dest / "measurements.csv"
        original = csv_path.read_text()
        self.assertIn(",SSE2,", original)
        for vector in ("SSE2", "AVX2"):
            with self.subTest(vector=vector):
                csv_path.write_text(original.replace(",SSE2,", f",{vector},"))
                output = StringIO()
                with patch("sys.argv", ["benchmark.py", "plot", str(dest)]), redirect_stdout(output):
                    main()
                fhctr_rows = [line.split() for line in output.getvalue().splitlines() if line.startswith("fHCTR")]
                self.assertEqual([row[3] for row in fhctr_rows], [vector, vector])
                for suffix in ("pdf", "png"):
                    plot = dest / f"fHCTR-with-key-setup-simd.{suffix}"
                    self.assertGreater(plot.stat().st_size, 0)
                    plot.unlink()

    def test_saved_run_rejects_backend_change_between_lengths(self):
        self.collect("mixed", "--smoke")
        dest = self.root / "mixed"
        csv_path = dest / "measurements.csv"
        lines = csv_path.read_text().splitlines(keepends=True)
        csv_path.write_text("".join(line.replace(",SSE2,", ",AVX2,") if line.startswith("fHCTR,160,")
                                    else line for line in lines))
        with self.assertRaises(ValueError):
            read_measurements(dest)

    def test_collection_rejects_backend_change_between_lengths(self):
        with self.assertRaises(SystemExit) as error:
            self.collect("changed", "--smoke", fhctr_backends={128: "SSE2", 160: "AVX2"})
        self.assertNotEqual(error.exception.code, 0)
        self.assertFalse((self.root / "changed" / "measurements.csv").exists())

    def test_rejects_invalid_run_options_before_creating_directory(self):
        for flags in (["--max-bytes", "31"], ["--with-key-setup", "--without-key-setup"],
                      ["--trials", "0"], ["--trials", "-1"], ["--trials", "2147483648"]):
            with self.subTest(flags=flags), self.assertRaises(SystemExit) as error:
                self.collect("invalid", *flags)
            self.assertNotEqual(error.exception.code, 0)
            self.assertFalse((self.root / "invalid").exists())


if __name__ == "__main__":
    unittest.main()
