#!/usr/bin/env python3
"""Exercise pinned engines and pack/fixture pairs without publishing or updating pins."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys


ROLES = ("oldest", "minimum", "stable", "candidate")


def checked_file(item, label):
    path = Path(item["path"]).resolve(strict=True)
    expected = item["sha256"]
    if not path.is_file() or not re.fullmatch(r"[0-9a-f]{64}", expected):
        raise ValueError(f"{label}: invalid file or SHA-256")
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(chunk)
    if digest.hexdigest() != expected:
        raise ValueError(f"{label}: SHA-256 mismatch")
    return path


def run(argv):
    result = subprocess.run(argv, check=False, capture_output=True, text=True, timeout=600)
    if result.returncode:
        detail = (result.stdout + "\n" + result.stderr).strip()[-4000:]
        raise ValueError(f"{argv[0]} exited {result.returncode}: {detail}")
    return result.stdout.strip()


def rehearse(manifest):
    if set(manifest["engines"]) != set(ROLES):
        raise ValueError("engines must contain exactly oldest, minimum, stable and candidate")
    engines = {}
    for role in ROLES:
        entry = manifest["engines"][role]
        if not isinstance(entry.get("version"), str) or not entry["version"].strip():
            raise ValueError(f"{role}: expected version is required")
        if not isinstance(entry.get("accepts_candidate"), bool):
            raise ValueError(f"{role}: accepts_candidate must be a boolean")
        engines[role] = checked_file(entry, role)
    if not all(manifest["engines"][role]["accepts_candidate"] for role in ("minimum", "candidate")):
        raise ValueError("minimum and candidate engines must accept the candidate pack")

    stable = manifest["engines"]["stable"]
    candidate = manifest["engines"]["candidate"]
    if stable["sha256"] == candidate["sha256"] or stable["version"] == candidate["version"]:
        raise ValueError("stable and candidate must be distinct engine releases")
    if manifest["packs"]["previous"]["sha256"] == manifest["packs"]["candidate"]["sha256"]:
        raise ValueError("rollback requires distinct packs")
    packs = {}
    for name in ("previous", "candidate"):
        item = manifest["packs"][name]
        pack = checked_file(item, f"{name} pack")
        fixtures = Path(item["fixtures"]).resolve(strict=True)
        if not fixtures.is_dir():
            raise ValueError(f"{name}: fixtures must be a directory")
        minimum = item["min_assertions"]
        if isinstance(minimum, bool) or not isinstance(minimum, int) or minimum < 1:
            raise ValueError(f"{name}: min_assertions must be a positive integer")
        packs[name] = (pack, fixtures, minimum)

    # Check every artifact digest before executing any supplied binary.
    results = []
    for role in ROLES:
        version = run([str(engines[role]), "--version"])
        if version != manifest["engines"][role]["version"]:
            raise ValueError(f"{role}: version mismatch: {version}")
        for pack_name in ("previous", "candidate"):
            if pack_name == "candidate" and not manifest["engines"][role]["accepts_candidate"]:
                continue
            pack, fixtures, minimum = packs[pack_name]
            output = run([str(engines[role]), "rules", "verify", str(fixtures),
                          "--rpack", str(pack), "--min-assertions", str(minimum)])
            results.append({"engine": role, "version": version, "pack": pack_name,
                            "sha256": manifest["packs"][pack_name]["sha256"], "output": output})
            if role == "stable" and pack_name == "previous":
                baseline = output

    # Replay the previous engine and previous pack after the candidate checks.
    pack, fixtures, minimum = packs["previous"]
    output = run([str(engines["stable"]), "rules", "verify", str(fixtures),
                  "--rpack", str(pack), "--min-assertions", str(minimum)])
    if output != baseline:
        raise ValueError("rollback verification differs from the original stable run")
    results.append({"engine": "stable", "pack": "previous", "phase": "rollback", "output": output})
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("manifest", type=Path, help="JSON manifest of pinned local binaries and pack/fixture pairs")
    args = parser.parse_args()
    try:
        with args.manifest.open(encoding="utf-8") as source:
            manifest = json.load(source)
        print(json.dumps({"checks": rehearse(manifest)}, indent=2))
    except (OSError, KeyError, TypeError, ValueError, subprocess.SubprocessError) as error:
        print(f"rehearsal failed: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
