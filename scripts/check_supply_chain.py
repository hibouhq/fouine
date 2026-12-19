#!/usr/bin/env python3
"""Zero-third-party-action supply-chain audit for Fouine (Python 3.11+ stdlib).

Enforces deny.toml policy across Cargo.lock, workspace Cargo.toml manifests,
`cargo metadata` SPDX license expressions, and an optional local RustSec
advisory-db checkout without external GitHub Actions or downloaded binaries.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import json
from pathlib import Path
import re
import subprocess
import sys
import tomllib
from typing import Iterable


_SEMVER_RE = re.compile(
    r"^(?P<major>0|[1-9]\d*)"
    r"\.(?P<minor>0|[1-9]\d*)"
    r"\.(?P<patch>0|[1-9]\d*)"
    r"(?:-(?P<pre>[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?"
    r"(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$"
)

_PARTIAL_VER_RE = re.compile(
    r"^(?P<major>\d+)(?:\.(?P<minor>\d+)(?:\.(?P<patch>\d+))?)?"
    r"(?:-(?P<pre>[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?"
    r"(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$"
)

_TOML_FENCE_RE = re.compile(r"```toml\s*\n(.*?)\n```", re.DOTALL)

_SPDX_TOKEN_RE = re.compile(r"\(|\)|/|[^\s()/]+")


@dataclass(frozen=True)
class SemVer:
    major: int
    minor: int
    patch: int
    pre: tuple[str, ...] = ()

    @classmethod
    def parse(cls, raw: str) -> SemVer:
        m = _SEMVER_RE.match(raw.strip())
        if not m:
            raise ValueError(f"invalid SemVer: {raw!r}")
        pre_raw = m.group("pre")
        pre = tuple(pre_raw.split(".")) if pre_raw else ()
        return cls(
            int(m.group("major")),
            int(m.group("minor")),
            int(m.group("patch")),
            pre,
        )

    def _compare(self, other: SemVer) -> int:
        for a, b in (
            (self.major, other.major),
            (self.minor, other.minor),
            (self.patch, other.patch),
        ):
            if a != b:
                return -1 if a < b else 1
        if self.pre == other.pre:
            return 0
        # No prerelease > any prerelease per SemVer 2.0.0.
        if not self.pre:
            return 1
        if not other.pre:
            return -1
        for a, b in zip(self.pre, other.pre):
            if a == b:
                continue
            a_num = a.isdigit()
            b_num = b.isdigit()
            if a_num and b_num:
                ai, bi = int(a), int(b)
                if ai != bi:
                    return -1 if ai < bi else 1
            elif a_num != b_num:
                return -1 if a_num else 1
            else:
                return -1 if a < b else 1
        if len(self.pre) != len(other.pre):
            return -1 if len(self.pre) < len(other.pre) else 1
        return 0

    def __lt__(self, other: SemVer) -> bool:
        return self._compare(other) < 0

    def __le__(self, other: SemVer) -> bool:
        return self._compare(other) <= 0

    def __gt__(self, other: SemVer) -> bool:
        return self._compare(other) > 0

    def __ge__(self, other: SemVer) -> bool:
        return self._compare(other) >= 0

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, SemVer):
            return NotImplemented
        return self._compare(other) == 0


def _match_single_req(ver: SemVer, raw_comp: str) -> bool:
    comp = raw_comp.strip()
    if not comp:
        raise ValueError("empty version comparator")
    if comp == "*":
        return True

    op = ""
    for candidate in (">=", "<=", "!=", "==", ">", "<", "=", "^", "~"):
        if comp.startswith(candidate):
            op = candidate
            comp = comp[len(candidate) :].strip()
            break

    if comp in ("*", "x", "X"):
        return True

    # Wildcard minor/patch like 1.*, 1.2.*
    wildcard_minor = False
    wildcard_patch = False
    if comp.endswith(".*") or comp.endswith(".x") or comp.endswith(".X"):
        parts = comp.split(".")
        if len(parts) == 2:
            major = int(parts[0])
            minor = None
            patch = None
            wildcard_minor = True
            pre: tuple[str, ...] = ()
        elif len(parts) == 3:
            major = int(parts[0])
            minor = int(parts[1])
            patch = None
            wildcard_patch = True
            pre = ()
        else:
            raise ValueError(f"unsupported wildcard requirement: {raw_comp!r}")
    else:
        m = _PARTIAL_VER_RE.match(comp)
        if not m:
            raise ValueError(f"invalid version comparator: {raw_comp!r}")
        major = int(m.group("major"))
        minor = int(m.group("minor")) if m.group("minor") is not None else None
        patch = int(m.group("patch")) if m.group("patch") is not None else None
        pre_raw = m.group("pre")
        pre = tuple(pre_raw.split(".")) if pre_raw else ()

    # Caret (Cargo default) and tilde matching follow Cargo SemVer semantics.
    if op in ("", "^"):
        if wildcard_minor or minor is None:
            lo = SemVer(major, 0, 0)
            hi = SemVer(major + 1, 0, 0)
            return lo <= ver < hi and (not ver.pre or (ver.major, ver.minor, ver.patch) == (lo.major, lo.minor, lo.patch))
        if wildcard_patch or patch is None:
            if major == 0 and op == "^":
                lo = SemVer(0, minor, 0, pre)
                hi = SemVer(0, minor + 1, 0)
            elif major == 0 and minor == 0:
                lo = SemVer(0, 0, 0, pre)
                hi = SemVer(0, 1, 0)
            elif major == 0:
                lo = SemVer(0, minor, 0, pre)
                hi = SemVer(0, minor + 1, 0)
            else:
                lo = SemVer(major, minor, 0, pre)
                hi = SemVer(major + 1, 0, 0)
        else:
            lo = SemVer(major, minor, patch, pre)
            if major > 0:
                hi = SemVer(major + 1, 0, 0)
            elif minor > 0:
                hi = SemVer(0, minor + 1, 0)
            else:
                hi = SemVer(0, 0, patch + 1)
        if ver.pre and not (
            ver.major == lo.major
            and ver.minor == lo.minor
            and ver.patch == lo.patch
            and lo.pre
        ):
            # Prerelease matches a caret requirement only on the same base tuple
            # when the lower bound specifies a prerelease (Cargo behavior).
            return False
        return lo <= ver < hi

    if op == "~":
        if wildcard_minor or minor is None:
            lo = SemVer(major, 0, 0, pre)
            hi = SemVer(major + 1, 0, 0)
        elif wildcard_patch or patch is None:
            lo = SemVer(major, minor, 0, pre)
            hi = SemVer(major, minor + 1, 0)
        else:
            lo = SemVer(major, minor, patch, pre)
            hi = SemVer(major, minor + 1, 0)
        if ver.pre and not (
            ver.major == lo.major
            and ver.minor == lo.minor
            and ver.patch == lo.patch
            and lo.pre
        ):
            return False
        return lo <= ver < hi

    if op in ("=", "=="):
        if wildcard_minor or minor is None:
            return ver.major == major and not ver.pre
        if wildcard_patch or patch is None:
            return ver.major == major and ver.minor == minor and not ver.pre
        return ver == SemVer(major, minor, patch, pre)

    if op == "!=":
        if wildcard_minor or minor is None:
            return ver.major != major
        if wildcard_patch or patch is None:
            return not (ver.major == major and ver.minor == minor)
        return ver != SemVer(major, minor, patch, pre)

    lo_minor = 0 if minor is None else minor
    lo_patch = 0 if patch is None else patch
    target = SemVer(major, lo_minor, lo_patch, pre)

    if op == ">=":
        if ver.pre and not (
            ver.major == target.major
            and ver.minor == target.minor
            and ver.patch == target.patch
            and target.pre
        ):
            return False
        return ver >= target
    if op == ">":
        if ver.pre and not (
            ver.major == target.major
            and ver.minor == target.minor
            and ver.patch == target.patch
            and target.pre
        ):
            return False
        if minor is None:
            return (ver.major, ver.minor, ver.patch) >= (major + 1, 0, 0)
        if patch is None:
            return (ver.major, ver.minor, ver.patch) >= (major, minor + 1, 0)
        return ver > target
    if op == "<=":
        if ver.pre and not (
            ver.major == target.major
            and ver.minor == target.minor
            and ver.patch == target.patch
            and target.pre
        ):
            return False
        if minor is None:
            return ver.major <= major
        if patch is None:
            return (ver.major, ver.minor) <= (major, minor)
        return ver <= target
    if op == "<":
        if ver.pre and not (
            ver.major == target.major
            and ver.minor == target.minor
            and ver.patch == target.patch
            and target.pre
        ):
            return False
        return ver < target

    raise ValueError(f"unsupported operator {op!r} in {raw_comp!r}")


def matches_version_req(ver: SemVer, req: str) -> bool:
    """Return True if SemVer matches a Cargo comma-separated version requirement."""
    parts = [p.strip() for p in req.split(",")]
    if not parts or any(not p for p in parts):
        raise ValueError(f"invalid version requirement: {req!r}")
    return all(_match_single_req(ver, part) for part in parts)


def _tokenize_spdx(expr: str) -> list[str]:
    raw_tokens = _SPDX_TOKEN_RE.findall(expr)
    if not raw_tokens:
        raise ValueError(f"empty SPDX expression: {expr!r}")
    tokens: list[str] = []
    i = 0
    while i < len(raw_tokens):
        tok = raw_tokens[i]
        if tok == "/":
            tokens.append("OR")
            i += 1
        elif tok in ("(", ")", "AND", "OR"):
            tokens.append(tok)
            i += 1
        elif tok.upper() in ("AND", "OR", "WITH"):
            raise ValueError(f"non-canonical SPDX operator {tok!r} in {expr!r}")
        elif i + 2 < len(raw_tokens) and raw_tokens[i + 1] == "WITH":
            exc = raw_tokens[i + 2]
            if exc in ("(", ")", "/", "AND", "OR", "WITH"):
                raise ValueError(f"invalid SPDX exception after WITH in {expr!r}")
            tokens.append(f"{tok} WITH {exc}")
            i += 3
        elif tok == "WITH":
            raise ValueError(f"dangling WITH in SPDX expression: {expr!r}")
        else:
            tokens.append(tok)
            i += 1
    return tokens


def spdx_expression_allowed(expr: str, allowed: set[str]) -> bool:
    """Evaluate SPDX boolean expression against allowed identifiers.

    Precedence: parentheses > AND > OR. Cargo's legacy `/` is treated as `OR`.
    `ID WITH EXCEPTION` is kept as one compound token and allowed only when
    that exact compound token is present in `allowed`.
    """
    tokens = _tokenize_spdx(expr)
    pos = 0

    def peek() -> str | None:
        return tokens[pos] if pos < len(tokens) else None

    def parse_or() -> bool:
        nonlocal pos
        val = parse_and()
        while peek() == "OR":
            pos += 1
            rhs = parse_and()
            val = val or rhs
        return val

    def parse_and() -> bool:
        nonlocal pos
        val = parse_atom()
        while peek() == "AND":
            pos += 1
            rhs = parse_atom()
            val = val and rhs
        return val

    def parse_atom() -> bool:
        nonlocal pos
        tok = peek()
        if tok is None:
            raise ValueError(f"unexpected end of SPDX expression: {expr!r}")
        if tok == "(":
            pos += 1
            val = parse_or()
            if peek() != ")":
                raise ValueError(f"unclosed '(' in SPDX expression: {expr!r}")
            pos += 1
            return val
        if tok in (")", "AND", "OR"):
            raise ValueError(f"unexpected token {tok!r} in SPDX expression: {expr!r}")
        pos += 1
        return tok in allowed

    result = parse_or()
    if pos != len(tokens):
        raise ValueError(
            f"unexpected trailing token {tokens[pos]!r} in SPDX expression: {expr!r}"
        )
    return result


def load_toml(path: Path) -> dict:
    with path.open("rb") as f:
        return tomllib.load(f)


def discover_workspace_members(repo_root: Path) -> tuple[list[Path], set[str]]:
    root_manifest_path = repo_root / "Cargo.toml"
    root_data = load_toml(root_manifest_path)
    manifest_paths = [root_manifest_path]
    workspace_pkg_names: set[str] = set()
    if "package" in root_data and "name" in root_data["package"]:
        workspace_pkg_names.add(root_data["package"]["name"])

    members = root_data.get("workspace", {}).get("members", [])
    for pattern in members:
        matched = sorted(repo_root.glob(pattern))
        if not matched:
            raise ValueError(f"workspace member pattern matched nothing: {pattern!r}")
        for member_dir in matched:
            mpath = member_dir / "Cargo.toml"
            if not mpath.is_file():
                continue
            manifest_paths.append(mpath)
            mdata = load_toml(mpath)
            pkg_name = mdata.get("package", {}).get("name")
            if pkg_name:
                workspace_pkg_names.add(pkg_name)
    return manifest_paths, workspace_pkg_names


def _find_wildcards_in_dep_table(table: object, prefix: str) -> list[str]:
    errors: list[str] = []
    if not isinstance(table, dict):
        return errors
    for dep_name, spec in table.items():
        if isinstance(spec, str):
            if spec.strip() == "*":
                errors.append(f"{prefix}.{dep_name}: wildcard version '*' is denied")
        elif isinstance(spec, dict):
            ver = spec.get("version")
            if isinstance(ver, str) and ver.strip() == "*":
                errors.append(f"{prefix}.{dep_name}: wildcard version '*' is denied")
    return errors


def check_wildcards(manifest_paths: Iterable[Path], repo_root: Path) -> list[str]:
    errors: list[str] = []
    dep_sections = ("dependencies", "dev-dependencies", "build-dependencies")
    for mpath in manifest_paths:
        rel = mpath.relative_to(repo_root) if mpath.is_relative_to(repo_root) else mpath
        data = load_toml(mpath)
        for sec in dep_sections:
            errors.extend(_find_wildcards_in_dep_table(data.get(sec), f"{rel}:{sec}"))
        ws_deps = data.get("workspace", {}).get("dependencies")
        errors.extend(_find_wildcards_in_dep_table(ws_deps, f"{rel}:workspace.dependencies"))
        targets = data.get("target", {})
        if isinstance(targets, dict):
            for tname, tdata in targets.items():
                if not isinstance(tdata, dict):
                    continue
                for sec in dep_sections:
                    errors.extend(
                        _find_wildcards_in_dep_table(
                            tdata.get(sec), f"{rel}:target.{tname}.{sec}"
                        )
                    )
    return errors


def check_lockfile_sources_and_bans(
    lock_data: dict,
    deny_data: dict,
    workspace_pkg_names: set[str],
) -> list[str]:
    errors: list[str] = []
    allow_registries = {
        f"registry+{url}"
        for url in deny_data.get("sources", {}).get("allow-registry", [])
    }
    banned: dict[str, str] = {}
    for entry in deny_data.get("bans", {}).get("deny", []):
        if isinstance(entry, str):
            banned[entry] = "banned by deny.toml"
        elif isinstance(entry, dict) and "name" in entry:
            banned[entry["name"]] = entry.get("reason", "banned by deny.toml")

    packages = lock_data.get("package", [])
    if not packages:
        errors.append("Cargo.lock contains no packages")
        return errors

    for pkg in packages:
        name = pkg.get("name", "<unknown>")
        version = pkg.get("version", "<unknown>")
        source = pkg.get("source")
        if name in banned:
            errors.append(f"banned crate {name} {version}: {banned[name]}")
        if source is None:
            if name not in workspace_pkg_names:
                errors.append(
                    f"non-workspace crate {name} {version} has no registry source"
                )
        elif source not in allow_registries:
            errors.append(
                f"disallowed source for {name} {version}: {source!r}"
            )
    return errors


def host_target_triple() -> str:
    out = subprocess.check_output(["rustc", "-vV"], text=True)
    for line in out.splitlines():
        if line.startswith("host: "):
            return line.split("host: ", 1)[1].strip()
    raise RuntimeError("could not determine rustc host triple")


def load_cargo_metadata(repo_root: Path, offline: bool) -> dict:
    cmd = [
        "cargo",
        "metadata",
        "--locked",
        "--format-version",
        "1",
        "--manifest-path",
        str(repo_root / "Cargo.toml"),
    ]
    if offline:
        cmd.extend(["--offline", "--filter-platform", host_target_triple()])
    proc = subprocess.run(cmd, check=True, capture_output=True, text=True)
    return json.loads(proc.stdout)


def check_licenses(
    metadata: dict,
    deny_data: dict,
    workspace_pkg_names: set[str],
) -> list[str]:
    errors: list[str] = []
    allowed = set(deny_data.get("licenses", {}).get("allow", []))
    packages = metadata.get("packages", [])
    if not packages:
        return ["cargo metadata returned no packages"]
    for pkg in packages:
        name = pkg.get("name", "<unknown>")
        version = pkg.get("version", "<unknown>")
        if pkg.get("source") is None and name in workspace_pkg_names:
            continue
        lic = pkg.get("license")
        if not lic or not isinstance(lic, str):
            errors.append(f"missing SPDX license for {name} {version}")
            continue
        try:
            ok = spdx_expression_allowed(lic, allowed)
        except ValueError as exc:
            errors.append(f"invalid SPDX license for {name} {version} ({lic!r}): {exc}")
            continue
        if not ok:
            errors.append(f"disallowed license for {name} {version}: {lic!r}")
    return errors


def parse_advisory_file(path: Path) -> dict | None:
    text = path.read_text(encoding="utf-8")
    m = _TOML_FENCE_RE.search(text)
    if not m:
        return None
    return tomllib.loads(m.group(1))


def check_advisories(
    lock_data: dict,
    deny_data: dict,
    advisory_db_dir: Path,
) -> tuple[list[str], list[str], int]:
    errors: list[str] = []
    warnings: list[str] = []
    crates_dir = advisory_db_dir / "crates"
    if not crates_dir.is_dir():
        return [f"advisory-db crates directory not found: {crates_dir}"], warnings, 0

    adv_policy = deny_data.get("advisories", {})
    vuln_level = adv_policy.get("vulnerability", "deny")
    yanked_level = adv_policy.get("yanked", "deny")
    unmaintained_level = adv_policy.get("unmaintained", "warn")

    locked_versions: dict[str, list[SemVer]] = {}
    for pkg in lock_data.get("package", []):
        if pkg.get("source") is None:
            continue
        name = pkg.get("name")
        raw_ver = pkg.get("version")
        if not name or not raw_ver:
            continue
        locked_versions.setdefault(name, []).append(SemVer.parse(raw_ver))

    parsed_count = 0
    for md_path in sorted(crates_dir.rglob("*.md")):
        data = parse_advisory_file(md_path)
        if data is None:
            continue
        adv = data.get("advisory", {})
        if not isinstance(adv, dict) or not adv.get("id") or not adv.get("package"):
            continue
        parsed_count += 1
        if adv.get("withdrawn"):
            continue
        pkg_name = adv["package"]
        versions_present = locked_versions.get(pkg_name)
        if not versions_present:
            continue

        ver_sec = data.get("versions", {}) or {}
        patched = ver_sec.get("patched", []) or []
        unaffected = ver_sec.get("unaffected", []) or []
        informational = adv.get("informational")
        adv_id = adv["id"]
        title = adv.get("title", "")

        for ver in versions_present:
            try:
                is_patched = any(matches_version_req(ver, req) for req in patched)
                is_unaffected = any(matches_version_req(ver, req) for req in unaffected)
            except ValueError as exc:
                errors.append(
                    f"could not evaluate {adv_id} for {pkg_name} {ver.major}.{ver.minor}.{ver.patch}: {exc}"
                )
                continue
            if is_patched or is_unaffected:
                continue

            ver_str = f"{ver.major}.{ver.minor}.{ver.patch}" + (
                f"-{'.'.join(ver.pre)}" if ver.pre else ""
            )
            msg = f"{adv_id}: {pkg_name} {ver_str}" + (f" ({title})" if title else "")
            if informational is None:
                if vuln_level == "deny":
                    errors.append(f"vulnerability {msg}")
                else:
                    warnings.append(f"vulnerability {msg}")
            elif informational == "yanked":
                if yanked_level == "deny":
                    errors.append(f"yanked {msg}")
                else:
                    warnings.append(f"yanked {msg}")
            else:
                if unmaintained_level == "deny":
                    errors.append(f"{informational} {msg}")
                else:
                    warnings.append(f"{informational} {msg}")

    if parsed_count == 0:
        errors.append(f"parsed 0 RustSec advisories from {crates_dir} (refusing empty DB)")
    return errors, warnings, parsed_count


def run_audit(
    repo_root: Path,
    *,
    offline: bool = False,
    advisory_db: Path | None = None,
    skip_advisories: bool = False,
    metadata: dict | None = None,
) -> tuple[list[str], list[str], dict[str, int]]:
    deny_data = load_toml(repo_root / "deny.toml")
    lock_data = load_toml(repo_root / "Cargo.lock")
    manifest_paths, workspace_pkg_names = discover_workspace_members(repo_root)

    errors: list[str] = []
    warnings: list[str] = []

    errors.extend(check_wildcards(manifest_paths, repo_root))
    errors.extend(check_lockfile_sources_and_bans(lock_data, deny_data, workspace_pkg_names))

    resolved_metadata = (
        metadata if metadata is not None else load_cargo_metadata(repo_root, offline=offline)
    )
    errors.extend(check_licenses(resolved_metadata, deny_data, workspace_pkg_names))

    advisories_checked = 0
    if not skip_advisories:
        if advisory_db is None:
            errors.append("--advisory-db is required unless --skip-advisories is passed")
        else:
            adv_errors, adv_warnings, advisories_checked = check_advisories(
                lock_data, deny_data, advisory_db
            )
            errors.extend(adv_errors)
            warnings.extend(adv_warnings)

    stats = {
        "manifests": len(manifest_paths),
        "lock_packages": len(lock_data.get("package", [])),
        "metadata_packages": len(resolved_metadata.get("packages", [])),
        "advisories_parsed": advisories_checked,
    }
    return errors, warnings, stats


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo-root", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--advisory-db", type=Path, default=None)
    parser.add_argument("--skip-advisories", action="store_true")
    parser.add_argument("--offline", action="store_true")
    args = parser.parse_args(argv)

    errors, warnings, stats = run_audit(
        args.repo_root.resolve(),
        offline=args.offline,
        advisory_db=args.advisory_db,
        skip_advisories=args.skip_advisories,
    )
    for warn in warnings:
        print(f"warning: {warn}", file=sys.stderr)
    if errors:
        for err in errors:
            print(f"error: {err}", file=sys.stderr)
        return 1
    print(
        f"supply-chain ok: {stats['lock_packages']} locked crates, "
        f"{stats['metadata_packages']} resolved crates, "
        f"{stats['manifests']} manifests, "
        f"{stats['advisories_parsed']} advisories parsed, "
        f"{len(warnings)} warnings"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
