#!/usr/bin/env python3
"""Offline holdout scorer wrapping `fouine scan --sarif-output`, `fouine bench score`,
and optional `ComparisonApprovalRecord`-pinned `trivy config` IaC comparison."""

from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

APPROVED_COMPARISON_SCANNERS = frozenset({"trivy"})
BLOCKED_SCANNERS = frozenset({"tflint", "gosec", "flawfinder", "grype", "osv-scanner"})
IAC_FAMILIES = frozenset(
    {
        "dockerfile",
        "terraform",
        "cloudformation",
        "arm",
        "ansible",
        "openapi",
        "github_actions",
    }
)

# Verified semantically against Trivy 0.72.0 `driver.rules[].shortDescription`.
TRIVY_TO_FOUINE_RULES: dict[tuple[str, str], str] = {
    ("dockerfile", "DS-0001"): "H-DOCKER-002",
    ("dockerfile", "DS-0002"): "H-DOCKER-001",
    ("cloudformation", "AWS-0026"): "H-CFN-003",
    ("cloudformation", "AWS-0080"): "H-CFN-006",
    ("cloudformation", "AWS-0092"): "H-CFN-001",
    ("cloudformation", "AWS-0096"): "H-CFN-007",
    ("cloudformation", "AWS-0180"): "H-CFN-004",
    ("terraform", "AWS-0096"): "H-TF-016",
    ("terraform", "AZU-0042"): "H-TF-023",
    ("terraform", "GCP-0017"): "H-TF-018",
    ("terraform", "GCP-0062"): "H-TF-024",
    ("arm", "AZU-0011"): "H-ARM-002",
    ("arm", "AZU-0022"): "H-ARM-004",
}


def validate_comparison_tool(tool: str) -> None:
    """Fail closed on blocked or unreviewed comparison tools before any I/O."""
    norm = tool.strip().lower()
    if norm in BLOCKED_SCANNERS:
        raise ValueError(f"comparison scanner `{tool}` is blocked pending approval")
    if norm not in APPROVED_COMPARISON_SCANNERS:
        raise ValueError(f"comparison scanner `{tool}` is not in the approved list")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def hash_corpus_tree(corpus_dir: Path) -> str:
    h = hashlib.sha256()
    files = sorted(p for p in corpus_dir.rglob("*") if p.is_file())
    for f in files:
        rel = f.relative_to(corpus_dir).as_posix().encode("utf-8")
        content = f.read_bytes()
        h.update(len(rel).to_bytes(8, "big"))
        h.update(rel)
        h.update(len(content).to_bytes(8, "big"))
        h.update(content)
    return h.hexdigest()


def require_complete_scan(sarif: dict) -> None:
    """A missing observation is meaningful only after a complete corpus scan."""
    runs = sarif.get("runs", [])
    if len(runs) != 1:
        raise ValueError("expected exactly one SARIF run")
    run = runs[0]
    coverage = run.get("properties", {}).get("hibouCoverage", {})
    if coverage.get("effectiveScope") != "full" or not coverage.get("totalUnits"):
        raise ValueError("missing or incomplete full-corpus coverage")
    if coverage.get("excludedPaths"):
        raise ValueError("holdout scan excluded paths")
    invocations = run.get("invocations", [])
    if len(invocations) != 1 or invocations[0].get("executionSuccessful") is not True:
        raise ValueError("missing or unsuccessful scan invocation")
    if invocations[0].get("toolExecutionNotifications"):
        raise ValueError("resolve scan notifications before scoring the frozen corpus")
    if not isinstance(run.get("results"), list):
        raise ValueError("missing SARIF results")


def collect_sarif_hits(sarif: dict) -> dict[tuple[str, str], int]:
    hits: dict[tuple[str, str], int] = {}
    for run in sarif.get("runs", []):
        for res in run.get("results", []):
            rule_id = res.get("ruleId", "")
            locs = res.get("locations", [])
            if not locs:
                continue
            uri = (
                locs[0]
                .get("physicalLocation", {})
                .get("artifactLocation", {})
                .get("uri", "")
                .lstrip("/")
            )
            key = (uri, rule_id)
            hits[key] = hits.get(key, 0) + 1
    return hits


def build_observations(
    tool: str,
    binary_sha: str,
    labels_sha: str,
    archive_sha: str,
    cases: list[dict],
    hits: dict[tuple[str, str], int],
    *,
    trivy_mode: bool = False,
) -> dict:
    rows = []
    for case in cases:
        if trivy_mode:
            target = case["target"]
            fam = case["family"]
            rid = case["rule_id"]
            count = 0
            for (tfam, trivy_id), fouine_id in TRIVY_TO_FOUINE_RULES.items():
                if tfam == fam and fouine_id == rid:
                    count += hits.get((target, trivy_id), 0)
        else:
            count = hits.get((case["target"], case["rule_id"]), 0)
        rows.append(
            [
                case["target"],
                case["rule_id"],
                {
                    "detected": count > 0,
                    "skipped_or_timed_out": False,
                    "duplicate_count": max(0, count - 1),
                },
            ]
        )
    return {
        "tool": tool,
        "binary_sha256": binary_sha,
        "labels_sha256": labels_sha,
        "archive_sha256": archive_sha,
        "rows": rows,
    }


def _resolve_trivy(binary_arg: str) -> tuple[Path, str, str]:
    validate_comparison_tool("trivy")
    found = shutil.which(binary_arg) if "/" not in binary_arg else binary_arg
    if not found:
        raise ValueError(f"trivy binary not found: {binary_arg}")
    path = Path(found).resolve()
    if not path.is_file():
        raise ValueError(f"trivy binary not found: {path}")
    sha = sha256_bytes(path.read_bytes())
    ver_proc = subprocess.run(
        [str(path), "--version"], capture_output=True, text=True, check=True
    )
    first_line = (ver_proc.stdout or ver_proc.stderr).splitlines()[0].strip()
    version = first_line.removeprefix("Version:").strip() or "unknown"
    return path, sha, version


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--binary",
        default="target/debug/fouine",
        help="Path to the Fouine CLI binary",
    )
    parser.add_argument(
        "--holdout-dir",
        default="bench/holdouts/clean-room-v1",
        help="Path to frozen holdout directory containing corpus/ and cases.json",
    )
    parser.add_argument(
        "--compare-trivy",
        action="store_true",
        help="Also run an offline ComparisonApprovalRecord-pinned `trivy config` IaC comparison",
    )
    parser.add_argument(
        "--trivy-binary",
        default="trivy",
        help="Path or command name for Trivy when --compare-trivy is set",
    )
    args = parser.parse_args()

    binary = Path(args.binary).resolve()
    holdout_dir = Path(args.holdout_dir).resolve()
    corpus_dir = holdout_dir / "corpus"
    cases_path = holdout_dir / "cases.json"
    if not binary.is_file():
        print(f"error: binary not found: {binary}", file=sys.stderr)
        return 2
    if not corpus_dir.is_dir() or not cases_path.is_file():
        print(f"error: invalid holdout directory: {holdout_dir}", file=sys.stderr)
        return 2

    trivy_info: tuple[Path, str, str] | None = None
    if args.compare_trivy:
        try:
            trivy_info = _resolve_trivy(args.trivy_binary)
        except (ValueError, subprocess.CalledProcessError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2

    archive_sha = hash_corpus_tree(corpus_dir)
    binary_sha = sha256_bytes(binary.read_bytes())
    cases = json.loads(cases_path.read_text(encoding="utf-8"))

    with tempfile.TemporaryDirectory(prefix="fouine-holdout-") as tmp:
        tmp_path = Path(tmp)
        sarif_path = tmp_path / "scan.sarif"
        scan_cmd = [
            str(binary),
            "scan",
            ".",
            "--sarif-output",
            str(sarif_path),
            "--no-cache",
        ]
        proc = subprocess.run(
            scan_cmd, cwd=corpus_dir, capture_output=True, text=True, check=False
        )
        if proc.returncode not in (0, 1):
            print(proc.stderr or proc.stdout, file=sys.stderr)
            return proc.returncode or 1

        sarif = json.loads(sarif_path.read_text(encoding="utf-8"))
        try:
            require_complete_scan(sarif)
            for case in cases:
                file = (corpus_dir / case["target"]).resolve()
                if not file.is_relative_to(corpus_dir) or not file.is_file():
                    raise ValueError(f"missing or invalid holdout target {case['target']}")
        except ValueError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2

        fouine_hits = collect_sarif_hits(sarif)

        if trivy_info is not None:
            trivy_path, trivy_sha, trivy_version = trivy_info
            iac_cases = [c for c in cases if c["family"] in IAC_FAMILIES]
            trivy_sarif_path = tmp_path / "trivy.sarif"
            tproc = subprocess.run(
                [
                    str(trivy_path),
                    "config",
                    "--skip-check-update",
                    "--skip-version-check",
                    "-q",
                    "-f",
                    "sarif",
                    ".",
                ],
                cwd=corpus_dir,
                capture_output=True,
                text=True,
                check=False,
            )
            if tproc.returncode != 0:
                print(tproc.stderr or tproc.stdout, file=sys.stderr)
                return tproc.returncode
            trivy_sarif_path.write_text(tproc.stdout, encoding="utf-8")
            trivy_sarif = json.loads(tproc.stdout)
            trivy_hits = collect_sarif_hits(trivy_sarif)

            suite = {
                "corpus": {
                    "corpus_id": f"{holdout_dir.name}-iac",
                    "license": "Apache-2.0",
                    "source_revision": "in-repo-clean-room-v1",
                    "archive_sha256": archive_sha,
                    "clean_room_or_redacted_secrets": True,
                },
                "label_reviewer": "hibou-clean-room",
                "approvals": [
                    {
                        "tool": "fouine",
                        "version": "in-tree",
                        "binary_sha256": binary_sha,
                        "engine_license": "Apache-2.0",
                        "checks_or_rules_license": "Apache-2.0",
                        "corpus_license": "Apache-2.0",
                        "reviewer": "hibou-clean-room",
                        "permitted_channels": ["internal-ci"],
                    },
                    {
                        "tool": "trivy",
                        "version": trivy_version,
                        "binary_sha256": trivy_sha,
                        "engine_license": "Apache-2.0",
                        "checks_or_rules_license": "Apache-2.0",
                        "corpus_license": "Apache-2.0",
                        "reviewer": "hibou-clean-room",
                        "permitted_channels": ["internal-ci"],
                    },
                ],
                "cases": iac_cases,
            }
            labels_bytes = json.dumps(suite, sort_keys=True, indent=2).encode("utf-8")
            labels_sha = sha256_bytes(labels_bytes)
            labels_path = tmp_path / "labels-iac.json"
            labels_path.write_bytes(labels_bytes)

            f_obs_path = tmp_path / "obs-fouine.json"
            f_obs_path.write_text(
                json.dumps(
                    build_observations(
                        "fouine",
                        binary_sha,
                        labels_sha,
                        archive_sha,
                        iac_cases,
                        fouine_hits,
                    ),
                    sort_keys=True,
                    indent=2,
                ),
                encoding="utf-8",
            )
            t_obs_path = tmp_path / "obs-trivy.json"
            t_obs_path.write_text(
                json.dumps(
                    build_observations(
                        "trivy",
                        trivy_sha,
                        labels_sha,
                        archive_sha,
                        iac_cases,
                        trivy_hits,
                        trivy_mode=True,
                    ),
                    sort_keys=True,
                    indent=2,
                ),
                encoding="utf-8",
            )
            score_proc = subprocess.run(
                [
                    str(binary),
                    "bench",
                    "score",
                    "--labels",
                    str(labels_path),
                    "--labels-sha256",
                    labels_sha,
                    "--observations",
                    str(f_obs_path),
                    "--observations",
                    str(t_obs_path),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            if score_proc.returncode != 0:
                print(score_proc.stderr, file=sys.stderr)
                return score_proc.returncode

            cmp_out = tmp_path / "compare"
            cmp_proc = subprocess.run(
                [
                    str(binary),
                    "bench",
                    "compare",
                    "--candidate",
                    str(sarif_path),
                    "--baseline",
                    f"trivy={trivy_sarif_path}",
                    "--source-root",
                    str(corpus_dir),
                    "--out-dir",
                    str(cmp_out),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            if cmp_proc.returncode != 0:
                print(cmp_proc.stderr or cmp_proc.stdout, file=sys.stderr)
                return cmp_proc.returncode

            output = {
                "trivy_version": trivy_version,
                "trivy_binary_sha256": trivy_sha,
                "mapped_rule_count": len(TRIVY_TO_FOUINE_RULES),
                "scores": json.loads(score_proc.stdout),
                "compare_stdout": cmp_proc.stdout.strip(),
            }
            print(json.dumps(output, indent=2))
            return 0

        suite = {
            "corpus": {
                "corpus_id": holdout_dir.name,
                "license": "Apache-2.0",
                "source_revision": "in-repo-clean-room-v1",
                "archive_sha256": archive_sha,
                "clean_room_or_redacted_secrets": True,
            },
            "label_reviewer": "hibou-clean-room",
            "approvals": [
                {
                    "tool": "fouine",
                    "version": "in-tree",
                    "binary_sha256": binary_sha,
                    "engine_license": "Apache-2.0",
                    "checks_or_rules_license": "Apache-2.0",
                    "corpus_license": "Apache-2.0",
                    "reviewer": "hibou-clean-room",
                    "permitted_channels": ["internal-ci"],
                }
            ],
            "cases": cases,
        }
        labels_bytes = json.dumps(suite, sort_keys=True, indent=2).encode("utf-8")
        labels_sha = sha256_bytes(labels_bytes)
        labels_path = tmp_path / "labels.json"
        labels_path.write_bytes(labels_bytes)

        obs_path = tmp_path / "observations.json"
        obs_path.write_text(
            json.dumps(
                build_observations(
                    "fouine", binary_sha, labels_sha, archive_sha, cases, fouine_hits
                ),
                sort_keys=True,
                indent=2,
            ),
            encoding="utf-8",
        )

        score_cmd = [
            str(binary),
            "bench",
            "score",
            "--labels",
            str(labels_path),
            "--labels-sha256",
            labels_sha,
            "--observations",
            str(obs_path),
        ]
        score_proc = subprocess.run(score_cmd, capture_output=True, text=True, check=False)
        print(score_proc.stdout, end="")
        if score_proc.returncode != 0:
            print(score_proc.stderr, file=sys.stderr)
            return score_proc.returncode
        score_json = json.loads(score_proc.stdout)
        entry = score_json[0] if isinstance(score_json, list) else score_json
        overall = entry["score"]["overall"] if "score" in entry else entry["overall"]
        if (
            overall["critical_misses"] > 0
            or overall["false_positives"] > 0
            or overall["false_negatives"] > 0
        ):
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
