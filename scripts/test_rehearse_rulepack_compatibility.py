import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


SCRIPT = Path(__file__).with_name("rehearse-rulepack-compatibility.py").resolve()


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


class RehearsalTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="fouine-rehearsal-test-")
        self.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name)
        self.log = root / "calls"
        binary = root / "fouine"
        binary.write_text('#!/bin/bash\nprintf "%s\\n" "$*" >> "$TEST_CALLS"\n'
                          'if [ "$1" = --version ]; then echo "fouine 1.0"; '
                          'elif [ "${TEST_FAIL:-}" = true ]; then exit 1; '
                          'else echo "verified 1 rule"; fi\n')
        binary.chmod(0o755)
        self.manifest = {"engines": {}, "packs": {}}
        for role in ("oldest", "minimum", "stable", "candidate"):
            self.manifest["engines"][role] = {
                "path": str(binary), "sha256": sha(binary), "version": "fouine 1.0",
                "accepts_candidate": role != "oldest",
            }
        candidate = root / "candidate"
        candidate.write_text(binary.read_text().replace("fouine 1.0", "fouine 2.0"))
        candidate.chmod(0o755)
        self.manifest["engines"]["candidate"].update(
            path=str(candidate), sha256=sha(candidate), version="fouine 2.0")
        for name in ("previous", "candidate"):
            pack = root / f"{name}.rpack"
            pack.write_bytes(name.encode())
            fixtures = root / f"{name}-fixtures"
            fixtures.mkdir()
            self.manifest["packs"][name] = {
                "path": str(pack), "sha256": sha(pack), "fixtures": str(fixtures),
                "min_assertions": 1,
            }
        self.path = root / "manifest.json"

    def run_rehearsal(self, fail=False):
        self.path.write_text(json.dumps(self.manifest))
        return subprocess.run([sys.executable, "-B", str(SCRIPT), str(self.path)],
                              capture_output=True, text=True, check=False,
                              env={**os.environ, "TEST_CALLS": str(self.log),
                                   "TEST_FAIL": "true" if fail else "false"})

    def test_runs_matrix_and_rollback(self):
        result = self.run_rehearsal()
        self.assertEqual(result.returncode, 0, result.stderr)
        checks = json.loads(result.stdout)["checks"]
        self.assertEqual(len(checks), 8)
        self.assertEqual(checks[-1]["phase"], "rollback")
        self.assertEqual(len(self.log.read_text().splitlines()), 12)

    def test_repeated_binary_is_not_a_release_matrix(self):
        engines = self.manifest["engines"]
        engines["candidate"] = engines["stable"].copy()
        self.assertNotEqual(self.run_rehearsal().returncode, 0)
        self.assertFalse(self.log.exists())

    def test_bad_digest_rejected_before_execution(self):
        self.manifest["packs"]["candidate"]["sha256"] = "0" * 64
        result = self.run_rehearsal()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("SHA-256 mismatch", result.stderr)
        self.assertFalse(self.log.exists())

    def test_failed_fixture_check_fails_rehearsal(self):
        self.assertNotEqual(self.run_rehearsal(fail=True).returncode, 0)

    def test_zero_assertions_is_rejected(self):
        self.manifest["packs"]["previous"]["min_assertions"] = 0
        self.assertNotEqual(self.run_rehearsal().returncode, 0)
        self.assertFalse(self.log.exists())


if __name__ == "__main__":
    unittest.main()
