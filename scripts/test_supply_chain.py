"""Unit tests for scripts/check_supply_chain.py (zero-third-party-action audit)."""

from __future__ import annotations

from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import check_supply_chain as sc  # noqa: E402


REPO_ROOT = Path(__file__).resolve().parents[1]


class SupplyChainAuditTests(unittest.TestCase):
    def test_workspace_offline_passes_policy(self) -> None:
        errors, warnings, stats = sc.run_audit(
            REPO_ROOT,
            offline=True,
            skip_advisories=True,
        )
        self.assertEqual(errors, [], f"unexpected policy errors: {errors}")
        self.assertEqual(warnings, [])
        self.assertGreater(stats["lock_packages"], 100)
        self.assertGreater(stats["metadata_packages"], 100)

    def test_spdx_expression_evaluator(self) -> None:
        allowed = {"Apache-2.0", "MIT", "BSD-3-Clause", "Unicode-3.0", "ISC"}
        self.assertTrue(sc.spdx_expression_allowed("(Apache-2.0 OR MIT) AND BSD-3-Clause", allowed))
        self.assertTrue(sc.spdx_expression_allowed("MIT/Apache-2.0", allowed))
        self.assertTrue(sc.spdx_expression_allowed("Apache-2.0 WITH LLVM-exception OR MIT", allowed))
        self.assertFalse(sc.spdx_expression_allowed("Apache-2.0 WITH LLVM-exception", allowed))
        self.assertFalse(sc.spdx_expression_allowed("MIT AND GPL-3.0-only", allowed))
        with self.assertRaises(ValueError):
            sc.spdx_expression_allowed("", allowed)
        with self.assertRaises(ValueError):
            sc.spdx_expression_allowed("(MIT OR Apache-2.0", allowed)

    def test_semver_requirements(self) -> None:
        self.assertTrue(sc.matches_version_req(sc.SemVer.parse("0.18.2"), "^0.18.0"))
        self.assertFalse(sc.matches_version_req(sc.SemVer.parse("0.19.0"), "^0.18.0"))
        self.assertTrue(sc.matches_version_req(sc.SemVer.parse("0.0.3"), "^0.0.3"))
        self.assertFalse(sc.matches_version_req(sc.SemVer.parse("0.0.4"), "^0.0.3"))
        self.assertTrue(sc.matches_version_req(sc.SemVer.parse("1.3.9"), ">=1.2.0, <1.4.5"))
        self.assertFalse(sc.matches_version_req(sc.SemVer.parse("1.4.5"), ">=1.2.0, <1.4.5"))
        self.assertFalse(sc.matches_version_req(sc.SemVer.parse("1.3.0-alpha.1"), ">=1.2.0"))
        self.assertTrue(sc.matches_version_req(sc.SemVer.parse("1.3.0-alpha.2"), ">=1.3.0-alpha.1"))

    def test_bans_sources_and_wildcards(self) -> None:
        deny = {
            "sources": {"allow-registry": ["https://github.com/rust-lang/crates.io-index"]},
            "bans": {"deny": [{"name": "rsa", "reason": "timing"}, {"name": "openssl-sys"}]},
        }
        lock = {
            "package": [
                {
                    "name": "rsa",
                    "version": "0.9.6",
                    "source": "registry+https://github.com/rust-lang/crates.io-index",
                },
                {
                    "name": "evil",
                    "version": "0.1.0",
                    "source": "git+https://example.com/evil.git#abc",
                },
                {"name": "mystery", "version": "0.1.0"},
            ]
        }
        errors = sc.check_lockfile_sources_and_bans(lock, deny, {"fouine-cli"})
        self.assertTrue(any("banned crate rsa" in e for e in errors))
        self.assertTrue(any("disallowed source for evil" in e for e in errors))
        self.assertTrue(any("non-workspace crate mystery" in e for e in errors))

        with tempfile.TemporaryDirectory() as td:
            mpath = Path(td) / "Cargo.toml"
            mpath.write_text('[dependencies]\nfoo = "*"\nbar = { version = "*" }\n', encoding="utf-8")
            wc_errors = sc.check_wildcards([mpath], Path(td))
            self.assertEqual(len(wc_errors), 2)

    def test_advisory_db_matching_and_empty_db_refusal(self) -> None:
        deny = {
            "advisories": {
                "vulnerability": "deny",
                "yanked": "deny",
                "unmaintained": "warn",
            }
        }
        reg = "registry+https://github.com/rust-lang/crates.io-index"
        lock = {
            "package": [
                {"name": "vuln-crate", "version": "1.2.3", "source": reg},
                {"name": "patched-crate", "version": "1.4.0", "source": reg},
                {"name": "unaff-crate", "version": "0.9.0", "source": reg},
                {"name": "old-crate", "version": "0.2.0", "source": reg},
                {"name": "yanked-crate", "version": "0.1.0", "source": reg},
            ]
        }

        with tempfile.TemporaryDirectory() as td:
            db = Path(td)
            crates_dir = db / "crates"
            crates_dir.mkdir(parents=True)

            # Empty advisory DB must fail closed.
            errs, _, count = sc.check_advisories(lock, deny, db)
            self.assertEqual(count, 0)
            self.assertTrue(any("refusing empty DB" in e for e in errs))

            def write_adv(pkg: str, adv_id: str, body: str) -> None:
                p = crates_dir / pkg / f"{adv_id}.md"
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(f"```toml\n{body}\n```\nDetails.\n", encoding="utf-8")

            write_adv(
                "vuln-crate",
                "RUSTSEC-2099-0001",
                '[advisory]\nid = "RUSTSEC-2099-0001"\npackage = "vuln-crate"\ntitle = "boom"\n\n[versions]\npatched = [">=1.2.4"]\n',
            )
            write_adv(
                "patched-crate",
                "RUSTSEC-2099-0002",
                '[advisory]\nid = "RUSTSEC-2099-0002"\npackage = "patched-crate"\ntitle = "fixed"\n\n[versions]\npatched = [">=1.4.0"]\n',
            )
            write_adv(
                "unaff-crate",
                "RUSTSEC-2099-0003",
                '[advisory]\nid = "RUSTSEC-2099-0003"\npackage = "unaff-crate"\ntitle = "newer"\n\n[versions]\npatched = [">=2.0.0"]\nunaffected = ["<1.0.0"]\n',
            )
            write_adv(
                "vuln-crate",
                "RUSTSEC-2099-0004",
                '[advisory]\nid = "RUSTSEC-2099-0004"\npackage = "vuln-crate"\nwithdrawn = "2026-01-01"\n\n[versions]\npatched = []\n',
            )
            write_adv(
                "old-crate",
                "RUSTSEC-2099-0005",
                '[advisory]\nid = "RUSTSEC-2099-0005"\npackage = "old-crate"\ninformational = "unmaintained"\n\n[versions]\npatched = []\n',
            )
            write_adv(
                "yanked-crate",
                "RUSTSEC-2099-0006",
                '[advisory]\nid = "RUSTSEC-2099-0006"\npackage = "yanked-crate"\ninformational = "yanked"\n\n[versions]\npatched = []\n',
            )

            errs, warns, count = sc.check_advisories(lock, deny, db)
            self.assertEqual(count, 6)
            self.assertEqual(len(errs), 2, errs)
            self.assertTrue(any("RUSTSEC-2099-0001" in e for e in errs))
            self.assertTrue(any("RUSTSEC-2099-0006" in e for e in errs))
            self.assertEqual(len(warns), 1, warns)
            self.assertTrue(any("RUSTSEC-2099-0005" in w for w in warns))


if __name__ == "__main__":
    unittest.main()
