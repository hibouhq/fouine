#!/usr/bin/env python3
"""Measure cold and warm Fouine runs on an isolated source tree."""

from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from collections import Counter
from pathlib import Path
from typing import Any

LANGUAGE_EXTENSIONS = {
    "go": {".go"},
    "java": {".java"},
    "python": {".py"},
    "typescript": {".ts", ".tsx"},
    "javascript": {".js", ".jsx", ".mjs", ".cjs"},
    "rust": {".rs"},
    "kotlin": {".kt", ".kts"},
    "php": {".php"},
    "csharp": {".cs"},
    "c": {".c", ".h"},
    "cpp": {".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp", ".hxx"},
    "ruby": {".rb"},
}

LANGUAGE_ALIASES = {
    "ts": "typescript",
    "js": "javascript",
    "cs": "csharp",
    "c#": "csharp",
    "c++": "cpp",
    "py": "python",
}

FOUINE_CONCRETE_LANGS = {
    "go", "golang", "java", "python", "python3", "py", "js", "javascript",
    "ts", "typescript", "rs", "rust", "cs", "csharp", "c#", "kt", "kts",
    "kotlin", "php", "c", "cc", "cpp", "cxx", "c++", "rb", "ruby",
    "helm", "k8s", "kubernetes", "yaml", "tf", "terraform", "hcl",
    "docker", "dockerfile",
}

UNSUPPORTED_KEYS = {
    "join",
    "extract",
    "metavariable-type",
    "r2c-internal-project-depends-on",
}

DEFAULT_STRIP_DIRS = ("vendor", "node_modules", ".git")
TEST_STRIP_DIRS = {"test", "tests", "__tests__", "testdata", "integration-cli", "testFixtures"}
TEST_FILENAME_RE = re.compile(
    r"(?:_test\.go$|(?:Test|Tests|TestCase)\.java$|^test_.*\.py$|_test\.py$|\.(?:test|spec)\.[cm]?[jt]sx?$|_spec\.rb$)"
)
IGNORE_FILES = {".gitignore", ".semgrepignore", ".fouineignore"}


# ---------------------------------------------------------------------------
# YAML loading (PyYAML -> node js-yaml -> pure-Python minimal rule splitter)
# ---------------------------------------------------------------------------

def _split_rules_minimal(raw_yaml: str) -> list[dict[str, Any]]:
    """Fallback single-rule YAML text splitter when neither PyYAML nor js-yaml is present."""
    lines = raw_yaml.splitlines(keepends=True)
    in_rules = False
    chunks: list[list[str]] = []
    cur: list[str] | None = None
    for line in lines:
        stripped = line.strip()
        if not in_rules:
            if stripped == "rules:":
                in_rules = True
            continue
        if re.match(r"^\s{2}-\s+id\s*:", line):
            if cur is not None:
                chunks.append(cur)
            cur = [line]
        elif cur is not None:
            if line and not line[0].isspace() and stripped and not stripped.startswith("#"):
                chunks.append(cur)
                cur = None
                in_rules = stripped == "rules:"
            else:
                cur.append(line)
    if cur is not None:
        chunks.append(cur)

    rules: list[dict[str, Any]] = []
    for chunk in chunks:
        text = "rules:\n" + "".join(chunk)
        m = re.search(r"^\s{2}-\s+id\s*:\s*['\"]?([^\s'\"]+)", "".join(chunk), re.MULTILINE)
        rid = m.group(1) if m else f"rule-{len(rules)}"
        rules.append({"id": rid, "__raw_yaml__": text})
    return rules


def parse_yaml_rules(path: Path, fouine_root: Path | None) -> list[dict[str, Any]]:
    raw = path.read_text(encoding="utf-8", errors="replace")
    try:
        import yaml  # type: ignore

        doc = yaml.safe_load(raw)
        if isinstance(doc, dict) and isinstance(doc.get("rules"), list):
            return [r for r in doc["rules"] if isinstance(r, dict)]
        return []
    except ImportError:
        pass

    node = shutil.which("node")
    if node:
        search_paths = [
            str(Path.cwd() / "node_modules"),
            str(Path.cwd() / "docs" / "node_modules"),
        ]
        if fouine_root is not None:
            search_paths.extend([
                str(fouine_root / "node_modules"),
                str(fouine_root.parent / "docs" / "node_modules"),
            ])
        helper = (
            "const fs=require('fs');"
            "let y;"
            "for(const p of process.env.YAML_PATHS.split(':')){"
            "try{y=require(require.resolve('js-yaml',{paths:[p]}));break;}catch(_){}}"
            "if(!y)process.exit(42);"
            "const d=y.load(fs.readFileSync(process.argv[1],'utf8'));"
            "const rules=(d&&Array.isArray(d.rules))?d.rules.filter(r=>r&&typeof r==='object'):[];"
            "const out=rules.map(r=>({id:String(r.id||''),rule:r,yaml:y.dump({rules:[r]},{lineWidth:-1})}));"
            "process.stdout.write(JSON.stringify(out));"
        )
        env = dict(os.environ, YAML_PATHS=":".join(search_paths))
        res = subprocess.run([node, "-e", helper, str(path)], env=env, capture_output=True, text=True)
        if res.returncode == 0:
            items = json.loads(res.stdout or "[]")
            out: list[dict[str, Any]] = []
            for item in items:
                rule_obj = item["rule"]
                rule_obj["__raw_yaml__"] = item["yaml"]
                out.append(rule_obj)
            return out

    return _split_rules_minimal(raw)


def serialize_single_rule(rule: dict[str, Any]) -> str:
    if "__raw_yaml__" in rule:
        return str(rule["__raw_yaml__"])
    import yaml  # type: ignore

    return yaml.safe_dump({"rules": [rule]}, sort_keys=False)


# ---------------------------------------------------------------------------
# Helpers: process execution with file logs + exact Peak RSS via os.wait4
# ---------------------------------------------------------------------------

def run_timed(cmd: list[str], log_dir: Path, name: str, timeout_s: int, env: dict[str, str] | None = None) -> dict[str, Any]:
    log_dir.mkdir(parents=True, exist_ok=True)
    out_log = log_dir / f"{name}.stdout.log"
    err_log = log_dir / f"{name}.stderr.log"
    timed_out = False

    with open(out_log, "wb") as f_out, open(err_log, "wb") as f_err:
        t0 = time.monotonic()
        proc = subprocess.Popen(cmd, stdout=f_out, stderr=f_err, env=env)

        def kill_proc() -> None:
            nonlocal timed_out
            timed_out = True
            try:
                proc.kill()
            except OSError:
                pass

        timer = threading.Timer(timeout_s, kill_proc)
        timer.start()
        try:
            _, status, rusage = os.wait4(proc.pid, 0)
        finally:
            timer.cancel()
        elapsed_ms = round((time.monotonic() - t0) * 1000.0, 1)

    exit_code = -9 if timed_out else os.waitstatus_to_exitcode(status)
    peak_rss_mb = round(rusage.ru_maxrss / 1024.0, 1)
    return {
        "cmd": cmd,
        "exit_code": exit_code,
        "timed_out": timed_out,
        "elapsed_ms": elapsed_ms,
        "peak_rss_mb": peak_rss_mb,
        "stdout_log": str(out_log),
        "stderr_log": str(err_log),
    }


def detect_languages(target_dir: Path) -> list[str]:
    counts: Counter[str] = Counter()
    for p in target_dir.rglob("*"):
        if p.is_symlink() or not p.is_file():
            continue
        suf = p.suffix.lower()
        for lang, exts in LANGUAGE_EXTENSIONS.items():
            if suf in exts:
                counts[lang] += 1
    return [lang for lang, _ in counts.most_common() if counts[lang] > 0]


def count_target_files_and_loc(target_dir: Path, langs: list[str]) -> dict[str, Any]:
    exts = set().union(*(LANGUAGE_EXTENSIONS[l] for l in langs if l in LANGUAGE_EXTENSIONS))
    files = 0
    loc = 0
    total_files = 0
    for p in target_dir.rglob("*"):
        if p.is_symlink() or not p.is_file():
            continue
        total_files += 1
        if exts and p.suffix.lower() in exts:
            files += 1
            loc += len(p.read_text(encoding="utf-8", errors="replace").splitlines())
    return {"total_files": total_files, "code_files": files, "code_loc": loc, "languages": langs}


# ---------------------------------------------------------------------------
# Tool & target resolution
# ---------------------------------------------------------------------------

def resolve_fouine(explicit: str | None) -> tuple[str, Path | None]:
    script_repo = Path(__file__).resolve().parents[2]
    repo_root = script_repo if (script_repo / "Cargo.toml").is_file() else None
    if explicit:
        p = Path(explicit).resolve()
        return str(p), repo_root
    for cand in (
        script_repo / "target" / "release" / "fouine",
        Path.cwd() / "target" / "release" / "fouine",
        Path.cwd() / "fouine" / "target" / "release" / "fouine",
    ):
        if cand.is_file() and os.access(cand, os.X_OK):
            return str(cand), script_repo
    which = shutil.which("fouine")
    if which:
        return which, script_repo if (script_repo / "Cargo.toml").is_file() else None
    raise FileNotFoundError("Could not find `fouine` binary. Build with `cargo build --release --bin fouine` or pass --fouine-bin.")


def prepare_target(
    target_arg: str,
    ref: str | None,
    subdir: str | None,
    strip_dirs: list[str],
    exclude_tests: bool,
    keep_ignores: bool,
    keep_target: bool,
    work_dir: Path,
) -> tuple[Path, dict[str, Any], bool]:
    is_url = target_arg.startswith(("http://", "https://", "git@", "ssh://"))
    slug = hashlib.sha256(f"{target_arg}@{ref or ''}".encode()).hexdigest()[:12]
    targets_root = work_dir / "targets"
    targets_root.mkdir(parents=True, exist_ok=True)

    meta: dict[str, Any] = {
        "source": target_arg,
        "ref": ref,
        "subdir": subdir,
        "exclude_tests": exclude_tests,
    }
    if is_url:
        cloned = targets_root / f"clone-{slug}"
        if not (cloned / ".git").exists():
            shutil.rmtree(cloned, ignore_errors=True)
            is_sha = bool(ref and re.fullmatch(r"[0-9a-fA-F]{7,40}", ref))
            if is_sha:
                subprocess.run(
                    ["git", "clone", "--filter=blob:none", "--no-checkout", target_arg, str(cloned)],
                    check=True,
                )
                subprocess.run(["git", "-C", str(cloned), "checkout", "--detach", ref], check=True)
            else:
                clone_cmd = ["git", "clone", "--depth", "1", "--single-branch"]
                if ref:
                    clone_cmd.extend(["--branch", ref])
                clone_cmd.extend([target_arg, str(cloned)])
                try:
                    subprocess.run(clone_cmd, check=True)
                except subprocess.CalledProcessError:
                    if not ref:
                        raise
                    shutil.rmtree(cloned, ignore_errors=True)
                    subprocess.run(
                        ["git", "clone", "--filter=blob:none", "--no-checkout", target_arg, str(cloned)],
                        check=True,
                    )
                    subprocess.run(["git", "-C", str(cloned), "checkout", "--detach", ref], check=True)
        sha = subprocess.check_output(["git", "-C", str(cloned), "rev-parse", "HEAD"], text=True).strip()
        meta["commit"] = sha
        raw_root = cloned
    else:
        local_src = Path(target_arg).resolve()
        if not local_src.exists():
            raise FileNotFoundError(f"Target does not exist: {local_src}")
        raw_root = local_src
        if (local_src / ".git").exists():
            sha = subprocess.run(["git", "-C", str(local_src), "rev-parse", "HEAD"], capture_output=True, text=True)
            if sha.returncode == 0:
                meta["commit"] = sha.stdout.strip()

    src_sub = (raw_root / (subdir or ".")).resolve()
    if not src_sub.is_relative_to(raw_root) or work_dir.is_relative_to(src_sub):
        raise ValueError("target must stay within the source root and exclude the scratch directory")
    if not src_sub.exists():
        raise FileNotFoundError(f"Subdir does not exist: {src_sub}")

    isolated = targets_root / f"iso-{slug}-{'notests' if exclude_tests else 'all'}"
    shutil.rmtree(isolated, ignore_errors=True)
    strip_set = set(strip_dirs) | (TEST_STRIP_DIRS if exclude_tests else set())

    def ignore_fn(cur_dir: str, names: list[str]) -> set[str]:
        ignored = {n for n in names if n in strip_set}
        if not keep_ignores:
            ignored |= {n for n in names if n in IGNORE_FILES}
        if exclude_tests:
            cur_path = Path(cur_dir)
            for n in names:
                if n not in ignored and TEST_FILENAME_RE.search(n) and not (cur_path / n).is_dir():
                    ignored.add(n)
        return ignored

    shutil.copytree(src_sub, isolated, symlinks=True, ignore=ignore_fn)
    if is_url and not keep_target:
        shutil.rmtree(raw_root, ignore_errors=True)
    return isolated, meta, True


# ---------------------------------------------------------------------------
# On-the-fly compatible rule discovery
# ---------------------------------------------------------------------------

def find_unsupported_clause(node: Any) -> str | None:
    if isinstance(node, list):
        for item in node:
            hit = find_unsupported_clause(item)
            if hit:
                return hit
        return None
    if not isinstance(node, dict):
        return None
    if node.get("mode") in ("join", "extract"):
        return f"mode:{node['mode']}"
    for k, v in node.items():
        if k in UNSUPPORTED_KEYS:
            return k
        hit = find_unsupported_clause(v)
        if hit:
            return hit
    return None


def categorize_fouine_error(err: str) -> str:
    if "E_RULE_INVALID_CWE" in err:
        return "fouine:missing-cwe"
    if any(tok in err.lower() for tok in ("regex", "look-around", "backreference")):
        return "fouine:regex-backtracking/invalid"
    if "E_RULE_" in err:
        return "fouine:rule-schema"
    return "fouine:compile-error"


def build_compatible_ruleset(
    mode: str,
    langs: list[str],
    fouine_bin: str,
    fouine_repo: Path | None,
    work_dir: Path,
) -> dict[str, Any]:
    if mode == "fouine-builtin":
        return {
            "mode": mode,
            "rpack_path": None,
            "rules_dir": None,
            "accepted_ids": set(),
            "candidate_rules": None,
            "accepted_rules": None,
            "excluded_by_reason": {},
        }

    source_dirs: list[Path] = []
    if mode == "fouine-compatible":
        if fouine_repo is None or not (fouine_repo / "rules").is_dir():
            raise FileNotFoundError("Could not locate `fouine/rules/` for --ruleset fouine-compatible.")
        for lang in langs:
            for dname in {"c": ["cpp"]}.get(lang, [lang]):
                cand = fouine_repo / "rules" / dname
                if cand.is_dir() and cand not in source_dirs:
                    source_dirs.append(cand)
    else:
        raise ValueError(f"Unsupported ruleset mode: {mode}")

    yaml_files: list[Path] = []
    for d in source_dirs:
        for f in sorted(d.rglob("*")):
            if f.is_file() and f.suffix.lower() in {".yaml", ".yml"} and not re.search(r"\.test\.ya?ml$", f.name, re.I):
                yaml_files.append(f)

    out_dir = work_dir / f"rules-{mode.replace(':', '_')}-{'-'.join(langs) or 'all'}"
    tmp_dir = work_dir / ".tmp-single-rule"
    shutil.rmtree(out_dir, ignore_errors=True)
    out_dir.mkdir(parents=True, exist_ok=True)
    rpack_path = work_dir / f"{out_dir.name}.rpack"

    excluded: Counter[str] = Counter()
    accepted_ids: list[str] = []
    seen_ids: set[str] = set()
    candidates = 0
    idx = 0

    pre_candidates: list[tuple[int, str, str]] = []
    for yf in yaml_files:
        try:
            rules = parse_yaml_rules(yf, fouine_repo)
        except Exception:
            excluded["yaml:parse-error"] += 1
            continue
        for rule in rules:
            candidates += 1
            rule_langs = rule.get("languages")
            if isinstance(rule_langs, list) and not any(
                isinstance(x, str) and x.strip().lower() in FOUINE_CONCRETE_LANGS
                for x in rule_langs
            ):
                excluded["fouine:unsupported-language"] += 1
                continue
            rid = str(rule.get("id") or f"rule-{len(pre_candidates)}")
            if rid in seen_ids:
                excluded["duplicate-rule-id"] += 1
                continue
            raw_yaml = serialize_single_rule(rule)
            if "__raw_yaml__" in rule:
                found_key = next((k for k in UNSUPPORTED_KEYS if re.search(rf"\b{re.escape(k)}\s*:", raw_yaml)), None)
                if found_key or re.search(r"mode\s*:\s*(join|extract)\b", raw_yaml):
                    excluded[f"clause:{found_key or 'mode'}"] += 1
                    continue
            else:
                bad = find_unsupported_clause(rule)
                if bad:
                    excluded[f"clause:{bad}"] += 1
                    continue
            seen_ids.add(rid)
            pre_candidates.append((len(pre_candidates), rid, raw_yaml))

    shutil.rmtree(tmp_dir, ignore_errors=True)
    tmp_dir.mkdir(parents=True, exist_ok=True)

    def _compile_one(item: tuple[int, str, str]) -> tuple[int, str, str, str | None]:
        order_idx, rid, raw_yaml = item
        wdir = tmp_dir / f"w-{order_idx}"
        wdir.mkdir(parents=True, exist_ok=True)
        (wdir / "rule.yaml").write_text(raw_yaml, encoding="utf-8")
        f_check = subprocess.run(
            [fouine_bin, "rules", "compile", "--namespace", "custom", str(wdir), "-o", str(wdir / "out.rpack")],
            capture_output=True,
            text=True,
        )
        if f_check.returncode != 0 or not re.search(r"\bcompiled\s+1\s+rules\b", f_check.stdout):
            return (order_idx, rid, raw_yaml, categorize_fouine_error(f_check.stderr + "\n" + f_check.stdout))
        return (order_idx, rid, raw_yaml, None)

    workers = min(20, os.cpu_count() or 8)
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        compile_results = sorted(pool.map(_compile_one, pre_candidates), key=lambda r: r[0])

    written_files: list[tuple[str, Path]] = []
    for _, rid, raw_yaml, err_reason in compile_results:
        if err_reason is not None:
            excluded[err_reason] += 1
            continue
        safe_id = re.sub(r"[^A-Za-z0-9._-]+", "_", rid)
        dest = out_dir / f"{idx:04d}-{safe_id}.yaml"
        dest.write_text(raw_yaml, encoding="utf-8")
        idx += 1
        written_files.append((rid, dest))

    shutil.rmtree(tmp_dir, ignore_errors=True)
    if not written_files:
        raise RuntimeError(f"Zero compatible rules compiled for mode={mode}, langs={langs}. Exclusions: {dict(excluded)}")

    accepted_ids = [rid for rid, _ in written_files]
    subprocess.run(
        [fouine_bin, "rules", "compile", "--namespace", "custom", str(out_dir), "-o", str(rpack_path)],
        check=True,
        capture_output=True,
        text=True,
    )

    return {
        "mode": mode,
        "rpack_path": str(rpack_path),
        "rules_dir": str(out_dir),
        "accepted_ids": set(accepted_ids),
        "candidate_rules": candidates,
        "accepted_rules": len(accepted_ids),
        "excluded_by_reason": dict(excluded),
    }


# ---------------------------------------------------------------------------
# SARIF normalization, parity diff, and optional ground-truth scoring
# ---------------------------------------------------------------------------

def normalize_rule_id(raw_id: str, known_ids: set[str]) -> str:
    rid = raw_id[len("custom/"):] if raw_id.startswith("custom/") else raw_id
    if not known_ids or rid in known_ids:
        return rid
    matches = [kid for kid in known_ids if rid.endswith("." + kid) or rid.endswith("/" + kid)]
    return max(matches, key=len) if matches else rid


def normalize_path(uri: str, target_dir: Path) -> str:
    s = uri[len("file://"):] if uri.startswith("file://") else uri
    for prefix in (str(target_dir).rstrip("/") + "/", target_dir.name + "/"):
        if s.startswith(prefix):
            s = s[len(prefix):]
    return s.removeprefix("./")


def parse_sarif(sarif_path: Path, target_dir: Path, known_ids: set[str]) -> list[dict[str, Any]]:
    doc = json.loads(sarif_path.read_text(encoding="utf-8"))
    if not isinstance(doc.get("runs"), list) or not doc["runs"]:
        raise ValueError(f"missing SARIF runs in {sarif_path}")
    rows: list[dict[str, Any]] = []
    seen: set[tuple[str, int, str]] = set()
    for run in doc["runs"]:
        if not isinstance(run.get("results"), list) or any(
            inv.get("executionSuccessful") is False for inv in run.get("invocations", [])
        ):
            raise ValueError(f"incomplete SARIF run in {sarif_path}")
        for res in run["results"]:
            rid = normalize_rule_id(str(res.get("ruleId") or ""), known_ids)
            locs = res.get("locations") or []
            if locs:
                pl = locs[0].get("physicalLocation") or {}
                uri = (pl.get("artifactLocation") or {}).get("uri") or ""
                line = int(((pl.get("region") or {}).get("startLine")) or 0)
            else:
                uri, line = "", 0
            rel = normalize_path(str(uri), target_dir)
            key = (rel, line, rid)
            if key in seen:
                continue
            seen.add(key)
            msg = str(((res.get("message") or {}).get("text")) or "").partition("\n")[0][:140]
            rows.append({"key": key, "path": rel, "line": line, "rule_id": rid, "message": msg})
    return rows


def score_truth(rows: list[dict[str, Any]], truth_path: Path) -> dict[str, Any]:
    truth = json.loads(truth_path.read_text(encoding="utf-8"))
    tp_items = truth.get("true_positives") or []
    fp_items = truth.get("false_positives") or []

    def matches(item: dict[str, Any], row: dict[str, Any]) -> bool:
        if item.get("path") and item["path"] != row["path"]:
            return False
        if item.get("line") is not None and int(item["line"]) != row["line"]:
            return False
        if item.get("rule_id") and item["rule_id"] != row["rule_id"]:
            return False
        return True

    tp = sum(1 for item in tp_items if any(matches(item, r) for r in rows))
    fn = len(tp_items) - tp
    fp = sum(1 for item in fp_items if any(matches(item, r) for r in rows))
    precision = round(tp / (tp + fp), 4) if (tp + fp) else 1.0
    recall = round(tp / (tp + fn), 4) if (tp + fn) else 1.0
    f1 = round(2 * precision * recall / (precision + recall), 4) if (precision + recall) else 0.0
    return {"tp": tp, "fp": fp, "fn": fn, "precision": precision, "recall": recall, "f1": f1}


# ---------------------------------------------------------------------------
# Command line
# ---------------------------------------------------------------------------

def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Benchmark first-party Fouine rules.")
    p.add_argument("--target", required=True, help="Local codebase path or Git URL to benchmark.")
    p.add_argument("--ref", help="Optional branch, tag, or commit when --target is a Git URL.")
    p.add_argument("--subdir", help="Optional relative subdirectory inside target.")
    p.add_argument("--languages", default="auto", help="Comma-separated languages (go,java,python,typescript,...) or 'auto'.")
    p.add_argument("--ruleset", default="fouine-builtin", help="First-party rules: 'fouine-compatible' or 'fouine-builtin'.")
    p.add_argument("--scanners", default="fouine", help="Scanner to run: fouine.")
    p.add_argument("--custom-scanner", action="append", default=[], help=argparse.SUPPRESS)
    p.add_argument("--baseline-sarif", action="append", default=[], help=argparse.SUPPRESS)
    p.add_argument("--fouine-bin", help="Path to fouine binary (defaults to release build or PATH).")
    p.add_argument("--opengrep-bin", help=argparse.SUPPRESS)
    p.add_argument("--auto-install-opengrep", action="store_true", help=argparse.SUPPRESS)
    p.add_argument("--opengrep-rules-dir", help=argparse.SUPPRESS)
    p.add_argument("--codeql-bin", help=argparse.SUPPRESS)
    p.add_argument("--codeql-suite", help=argparse.SUPPRESS)
    p.add_argument("--jobs", "-j", type=int, default=(os.cpu_count() or 8), help="Parallel worker count for all scanners.")
    p.add_argument("--timeout", type=int, default=300, help="Per-scanner execution timeout in seconds.")
    p.add_argument("--strip-dirs", default=",".join(DEFAULT_STRIP_DIRS), help="Comma-separated directory names stripped from the isolated target.")
    p.add_argument("--include-tests", action="store_true", help=argparse.SUPPRESS)
    p.add_argument("--keep-ignore-files", action="store_true", help="Keep .gitignore/.semgrepignore/.fouineignore in isolated target.")
    p.add_argument("--keep-target", action="store_true", help="Keep the isolated target copy in --work-dir after benchmarking.")
    p.add_argument("--truth", help="Optional JSON manifest with true_positives / false_positives for Precision/Recall scoring.")
    p.add_argument("--work-dir", default="/tmp/fouine-bench", help="Parent directory for per-run scratch files.")
    p.add_argument("--out-dir", default=".bench-out", help="Output directory for report.md, report.json, SARIFs, and logs.")
    return p.parse_args()


def main() -> int:
    args = parse_args()
    scanners = [s.strip().lower() for s in args.scanners.split(",") if s.strip()]
    # This older harness does not implement ComparisonApprovalRecord. Refuse
    # external comparisons and rule imports before creating files or running
    # anything; otherwise aliases/custom commands could bypass the review gate.
    if (args.ruleset not in {"fouine-builtin", "fouine-compatible"}
            or scanners != ["fouine"] or args.custom_scanner or args.baseline_sarif
            or args.auto_install_opengrep or args.opengrep_rules_dir or args.opengrep_bin
            or args.codeql_bin or args.codeql_suite):
        raise ValueError("external scanners and rule imports are disabled in this harness until comparison approval is enforced")
    if args.jobs < 1 or args.timeout < 1:
        raise ValueError("jobs and timeout must be positive")
    if args.languages != "auto" and not re.fullmatch(r"[a-zA-Z0-9+#_-]+(,[a-zA-Z0-9+#_-]+)*", args.languages):
        raise ValueError("invalid language list")
    scratch = Path(args.work_dir).resolve()
    scratch.mkdir(parents=True, exist_ok=True)
    if args.keep_target:
        work = tempfile.mkdtemp(dir=scratch)
        print(f"Keeping scratch directory {work}", file=sys.stderr)
        return benchmark(args, Path(work))
    with tempfile.TemporaryDirectory(dir=scratch) as work:
        return benchmark(args, Path(work))


def benchmark(args: argparse.Namespace, work_dir: Path) -> int:
    out_dir = Path(args.out_dir).resolve()
    log_dir = out_dir / "logs"
    out_dir.mkdir(parents=True, exist_ok=True)

    fouine_bin, fouine_repo = resolve_fouine(args.fouine_bin)
    strip_dirs = [d.strip() for d in args.strip_dirs.split(",") if d.strip()]
    exclude_tests = False
    target_dir, target_meta, cleanup_target = prepare_target(
        args.target,
        args.ref,
        args.subdir,
        strip_dirs,
        exclude_tests,
        args.keep_ignore_files,
        args.keep_target,
        work_dir,
    )

    try:
        if args.languages == "auto":
            langs = detect_languages(target_dir)
        else:
            langs = [LANGUAGE_ALIASES.get(l.strip().lower(), l.strip().lower()) for l in args.languages.split(",") if l.strip()]
        target_stats = count_target_files_and_loc(target_dir, langs)

        ruleset = build_compatible_ruleset(
            args.ruleset,
            langs,
            fouine_bin,
            fouine_repo,
            work_dir,
        )

        jobs = str(args.jobs)
        runs = []
        f_cache = work_dir / "cache-fouine"
        flags = ["--no-default-rules", "--rpack", ruleset["rpack_path"]] if ruleset["rpack_path"] else []
        common = [fouine_bin, "scan", *flags, "--no-repo-rules", "--no-repo-ignore", "-j", jobs]
        for phase in ("cold", "warmup", "warm"):
            # Never reuse a previous run's output on failure.
            output = work_dir / f"fouine-{phase}.sarif"
            cache = ["--no-cache"] if phase == "cold" else ["--cache-dir", str(f_cache)]
            metrics = run_timed([*common, *cache, "--sarif-output", str(output), str(target_dir)],
                                log_dir, f"fouine-{phase}", args.timeout)
            if metrics["timed_out"] or metrics["exit_code"] != 0:
                raise RuntimeError(f"{phase} scan failed, see {metrics['stderr_log']}")
            if phase == "warmup":
                continue
            rows = parse_sarif(output, target_dir, ruleset["accepted_ids"])
            if phase == "cold":
                cold_rows = rows
            elif {row["key"] for row in rows} != {row["key"] for row in cold_rows}:
                raise RuntimeError("cold and warm findings differ")
            saved = out_dir / output.name
            shutil.copyfile(output, saved)
            runs.append({"scanner": f"fouine ({phase})", **metrics, "findings": len(rows),
                         "sarif_path": str(saved)})
        parsed_rows = {"fouine": cold_rows}
        truth_scores: dict[str, Any] = {}
        if args.truth:
            tpath = Path(args.truth).resolve()
            truth_scores = {k: score_truth(rows, tpath) for k, rows in parsed_rows.items()}

        summary_obj = {
            "target": {**target_meta, **target_stats},
            "ruleset": {k: v for k, v in ruleset.items() if k != "accepted_ids"},
            "jobs": args.jobs,
            "runs": runs,
            "parity_diffs": {},
            "compare_reports": {},
            "truth_scores": truth_scores,
        }
        (out_dir / "report.json").write_text(json.dumps(summary_obj, indent=2), encoding="utf-8")

        md = [
            "# Fouine cold and warm benchmark",
            "",
            f"- **Target:** `{target_meta['source']}`" + (f" (`{target_meta['commit'][:12]}`)" if target_meta.get("commit") else ""),
            f"- **Analyzed files:** `{target_stats['code_files']:,}` code files (`{target_stats['code_loc']:,}` LOC) · Languages: `{', '.join(langs)}` · Scope: `{'production (tests excluded symmetrically)' if exclude_tests else 'all files (tests included)'}`",
            f"- **Ruleset:** `{ruleset['mode']}`" + (f" (`{ruleset['accepted_rules']}` / `{ruleset['candidate_rules']}` compatible rules)" if ruleset["accepted_rules"] is not None else " (embedded default pack)"),
            f"- **Concurrency:** `-j {args.jobs}`",
            "",
        ]
        if ruleset["excluded_by_reason"]:
            md.append(f"- **Excluded incompatible rules:** `{ruleset['excluded_by_reason']}`")
            md.append("")
        md += [
            "## Performance",
            "",
            "| Scanner / Mode | Wall-Clock (ms) | Peak RSS (MB) | Findings | Exit |",
            "|---|---:|---:|---:|---:|",
        ]
        for r in runs:
            md.append(f"| {r['scanner']} | {r['elapsed_ms']} | {r['peak_rss_mb']} | {r['findings']} | {r['exit_code']} |")
        md.append("")

        if truth_scores:
            md += ["## Ground-Truth Precision / Recall", "", "| Scanner | TP | FP | FN | Precision | Recall | F1 |", "|---|---:|---:|---:|---:|---:|---:|"]
            for k, ts in truth_scores.items():
                md.append(f"| {k} | {ts['tp']} | {ts['fp']} | {ts['fn']} | {ts['precision']} | {ts['recall']} | {ts['f1']} |")
            md.append("")

        md_text = "\n".join(md) + "\n"
        (out_dir / "report.md").write_text(md_text, encoding="utf-8")
        print(md_text)
        return 0
    finally:
        if cleanup_target and not args.keep_target:
            shutil.rmtree(target_dir, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
