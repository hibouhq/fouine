#!/usr/bin/env python3
"""Offline holdout scorer wrapping `fouine scan --format sarif` and `fouine bench score`."""

from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
import tempfile
from pathlib import Path


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def hash_corpus_tree(corpus_dir: Path) -> str:
    h = hashlib.sha256()
    files = sorted(
        p for p in corpus_dir.rglob("*") if p.is_file()
    )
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

        rows = []
        for case in cases:
            key = (case["target"], case["rule_id"])
            count = hits.get(key, 0)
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

        obs = {
            "tool": "fouine",
            "binary_sha256": binary_sha,
            "labels_sha256": labels_sha,
            "archive_sha256": archive_sha,
            "rows": rows,
        }
        obs_path = tmp_path / "observations.json"
        obs_path.write_text(json.dumps(obs, sort_keys=True, indent=2), encoding="utf-8")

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
