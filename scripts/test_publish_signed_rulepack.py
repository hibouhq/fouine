import os
from pathlib import Path
import subprocess
import tempfile
import unittest


SCRIPT = Path(__file__).with_name("publish-signed-rulepack.sh").resolve()


class SignedPublicationTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="fouine-publish-test-")
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        (self.root / "release-artifacts").mkdir()
        (self.root / "release-artifacts/fouine-default-1.2.3.rpack").write_bytes(b"pack")
        (self.root / "release-artifacts/fouine-tests-1.2.3.tar.zst").write_bytes(b"tests")
        cargo = self.root / "target/release/fouine"
        cargo.parent.mkdir(parents=True)
        cargo.write_text('#!/bin/bash\nprintf "%s\\n" "$@" > "$TEST_ARGS"\n')
        cargo.chmod(0o755)
        self.env = {
            **os.environ,
            "PATH": f"{self.root}:{os.environ['PATH']}",
            "TEST_ARGS": str(self.root / "args"),
            "FOUINE_RPACK_SIGNING_KEY": "a" * 64,
            "FOUINE_PUBLISHER": "example",
            "FOUINE_NAMESPACE": "example",
            "FOUINE_KEY_ID": "key-1",
            "FOUINE_OWNER": "Example",
            "FOUINE_SNAPSHOT_EPOCH": "12",
            "GITHUB_REF_NAME": "rules/v1.2.3",
        }

    def run_script(self):
        return subprocess.run(["bash", str(SCRIPT)], cwd=self.root, env=self.env,
                              capture_output=True, text=True, check=False)

    def test_signed_bundle_is_published_without_key_in_arguments(self):
        result = self.run_script()
        self.assertEqual(result.returncode, 0, result.stderr)
        args = (self.root / "args").read_text().splitlines()
        self.assertIn("ghcr.io/example/fouine-rules:1.2.3", args)
        self.assertIn("--tests", args)
        self.assertIn("--publisher", args)
        self.assertNotIn(self.env["FOUINE_RPACK_SIGNING_KEY"], args)

    def test_missing_or_invalid_inputs_fail_before_publication(self):
        for key, value in [("FOUINE_RPACK_SIGNING_KEY", ""),
                           ("FOUINE_SNAPSHOT_EPOCH", "0"),
                           ("FOUINE_OWNER", "HibouHQ"),
                           ("FOUINE_PUBLISHER", ""),
                           ("GITHUB_REF_NAME", "rules/v1.2.3+build")]:
            with self.subTest(key=key):
                original = self.env[key]
                self.env[key] = value
                self.assertNotEqual(self.run_script().returncode, 0)
                self.assertFalse((self.root / "args").exists())
                self.env[key] = original
        (self.root / "release-artifacts/fouine-tests-1.2.3.tar.zst").unlink()
        self.assertNotEqual(self.run_script().returncode, 0)
        self.assertFalse((self.root / "args").exists())


if __name__ == "__main__":
    unittest.main()
