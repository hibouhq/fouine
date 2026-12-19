from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


SCRIPT = Path(__file__).with_name("benchmark.py")


class BenchmarkGuardTest(unittest.TestCase):
    def test_runner_rejects_failed_warmup_and_changed_or_missing_warm_results(self):
        with tempfile.TemporaryDirectory() as root:
            base = Path(root)
            src = base / "src"
            src.mkdir()
            (src / "a.go").write_text("package app")
            binary = base / "fouine"
            work = base / "scratch"
            for mode in ("ok", "warmup", "drift", "missing"):
                with self.subTest(mode=mode):
                    binary.write_text(f"""#!/usr/bin/env python3
import json, sys
from pathlib import Path
out = Path(sys.argv[sys.argv.index('--sarif-output') + 1])
if '{mode}' == 'warmup' and out.stem == 'fouine-warmup':
    sys.exit(1)
warm = out.stem == 'fouine-warm'
if warm and '{mode}' == 'missing':
    sys.exit(0)
results = [dict(ruleId='changed')] if warm and '{mode}' == 'drift' else []
out.write_text(json.dumps(dict(runs=[dict(results=results)])))
""")
                    binary.chmod(0o755)
                    result = subprocess.run(
                        [sys.executable, "-B", str(SCRIPT), "--target", str(src),
                         "--work-dir", str(work), "--out-dir", str(base / "out"),
                         "--fouine-bin", str(binary)], capture_output=True, text=True)
                    self.assertEqual(result.returncode == 0, mode == "ok", result.stderr)
                    self.assertEqual(list(work.iterdir()), [])

    def test_external_modes_fail_before_creating_output(self):
        cases = [
            ["--ruleset", "opengrep-compatible"],
            ["--ruleset", "custom:/tmp/rules"],
            ["--scanners", "fouine,opengrep"],
            ["--custom-scanner", "alias=echo"],
            ["--baseline-sarif", "gosec=/tmp/out.sarif"],
            ["--auto-install-opengrep"],
        ]
        for args in cases:
            with self.subTest(args=args), tempfile.TemporaryDirectory() as root:
                work = Path(root) / "work"
                out = Path(root) / "out"
                result = subprocess.run(
                    [sys.executable, "-B", str(SCRIPT), "--target", root,
                     "--work-dir", str(work), "--out-dir", str(out), *args],
                    capture_output=True, text=True, check=False,
                )
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("external scanners and rule imports are disabled", result.stderr)
                self.assertFalse(work.exists())
                self.assertFalse(out.exists())


if __name__ == "__main__":
    unittest.main()
