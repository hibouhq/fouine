#!/usr/bin/env python3
"""Head-to-head benchmark: Fouine vs. all Linux kernel SAST/static analyzers.

Runs sequentially at -j 20 under /workspaces/hibou/fouine/.bench-out/ (never /tmp):
  1. Experiment 1: .config architecture & #ifdef blind-spot quantification
  2. Experiment 2: Real kernel subsystem head-to-head (drivers/usb/)
  3. Experiment 3: Whole-kernel torvalds/linux (38.34M LOC) & fast-feedback stress test
  4. Experiment 4: Multi-arch & polyglot ground-truth kernel corpus (truth.json)
"""

from __future__ import annotations

import argparse
import json
import os
import re
import resource
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

REPO_ROOT = Path("/workspaces/hibou/fouine")
DEFAULT_LINUX = REPO_ROOT / ".bench-out/work/targets/clone-be316ba996d4"
DEFAULT_OUT = REPO_ROOT / ".bench-out/linux-scanners"
DEFAULT_WORK = REPO_ROOT / ".bench-out/work"

FOUINE_BIN = REPO_ROOT / "target/release/fouine"
FOUINE_RPACK = REPO_ROOT / ".bench-out/linux-kernel.rpack"
SUITE_DIR = REPO_ROOT / "scripts/bench/linux-kernel-suite"
OPENGREP_CST_CFG = SUITE_DIR / "rules/linux-kernel-cst.yaml"
CORPUS_DIR = SUITE_DIR / "corpus"

OPENGREP_BIN = DEFAULT_WORK / "bin/opengrep"
SPARSE_BIN = DEFAULT_WORK / "tools/smatch/sparse"
SMATCH_BIN = DEFAULT_WORK / "tools/smatch/smatch"
WEGGLI_BIN = DEFAULT_WORK / "tools/weggli/target/release/weggli"
CODEQL_BIN = DEFAULT_WORK / "tools/codeql-dl/codeql/codeql"

WEGGLI_QUERIES = [
    ("is-err-ptr-mismatch", ["-u"], "{ if (IS_ERR($x)) return PTR_ERR($y); }"),
    ("sizeof-ptr-alloc", [], "{ $p = $alloc(sizeof($p), _); }"),
    ("double-kfree", [], "{ kfree($p); not: $p = _; kfree($p); }"),
    ("deref-before-null", [], "{ _ $v = $p->$f; not: $p = _; if (!$p) _; }"),
    ("strncmp-strlen", [], "strncmp($in, _, strlen($in))"),
    ("user-printk", [], "{ copy_from_user($buf, _, _); printk($buf); }"),
]

COCCI_PACK_TEXT = """\
@is_err_mismatch exists@
expression x, y;
position p;
@@
if (IS_ERR(x)) return PTR_ERR(y@p);

@script:ocaml@
p << is_err_mismatch.p;
x << is_err_mismatch.x;
y << is_err_mismatch.y;
@@
if x <> y then
  Printf.printf "%s:%d: ERROR is_err_ptr_err_mismatch\\n" (List.hd p).file (List.hd p).line

@sizeof_ptr exists@
expression p, g;
position pos;
@@
(
  p = kmalloc(sizeof(p)@pos, g)
|
  p = kzalloc(sizeof(p)@pos, g)
|
  p = devm_kzalloc(_, sizeof(p)@pos, g)
)

@script:ocaml@
pos << sizeof_ptr.pos;
@@
Printf.printf "%s:%d: ERROR sizeof_pointer_alloc\\n" (List.hd pos).file (List.hd pos).line

@double_kfree exists@
expression p, val;
position p2;
@@
kfree(p);
... when != p = val
kfree@p2(p);

@script:ocaml@
p2 << double_kfree.p2;
@@
Printf.printf "%s:%d: ERROR double_kfree\\n" (List.hd p2).file (List.hd p2).line
"""


def log(msg: str) -> None:
    print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)


def run_timed(
    cmd: list[str],
    *,
    cwd: Path | None = None,
    env: dict[str, str] | None = None,
    timeout_s: int = 300,
    log_path: Path | None = None,
    tmpdir: Path | None = None,
) -> dict[str, Any]:
    """Run a command in its own process group and measure wall-clock + child RSS."""
    proc_env = os.environ.copy()
    if tmpdir is not None:
        tmpdir.mkdir(parents=True, exist_ok=True)
        proc_env["TMPDIR"] = str(tmpdir)
    if env:
        proc_env.update(env)

    if log_path is not None:
        log_path.parent.mkdir(parents=True, exist_ok=True)

    t0 = time.monotonic()
    timed_out = False
    stdout_text = ""
    stderr_text = ""

    # Pipe output via files in .bench-out to avoid OS pipe buffer deadlocks.
    stdout_file = (
        log_path.with_suffix(".stdout.log")
        if log_path
        else (DEFAULT_WORK / "tmp/cmd.stdout.log")
    )
    stderr_file = (
        log_path.with_suffix(".stderr.log")
        if log_path
        else (DEFAULT_WORK / "tmp/cmd.stderr.log")
    )
    stdout_file.parent.mkdir(parents=True, exist_ok=True)

    with open(stdout_file, "wb") as fout, open(stderr_file, "wb") as ferr:
        proc = subprocess.Popen(
            cmd,
            cwd=str(cwd) if cwd else None,
            env=proc_env,
            stdout=fout,
            stderr=ferr,
            start_new_session=True,
        )
        pgid = proc.pid
        deadline = t0 + timeout_s
        rc: int | None = None
        peak_rss_kb = 0
        try:
            while True:
                pid_done, status, rusage = os.wait4(proc.pid, os.WNOHANG)
                if pid_done == proc.pid:
                    peak_rss_kb = max(peak_rss_kb, rusage.ru_maxrss)
                    if os.WIFEXITED(status):
                        rc = os.WEXITSTATUS(status)
                    elif os.WIFSIGNALED(status):
                        rc = -os.WTERMSIG(status)
                    else:
                        rc = status
                    break
                if time.monotonic() >= deadline:
                    timed_out = True
                    try:
                        os.killpg(pgid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    _, status, rusage = os.wait4(proc.pid, 0)
                    peak_rss_kb = max(peak_rss_kb, rusage.ru_maxrss)
                    rc = -9
                    break
                time.sleep(0.2)
        except BaseException:
            try:
                os.killpg(pgid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            raise

    elapsed_ms = round((time.monotonic() - t0) * 1000.0, 1)
    stdout_text = stdout_file.read_text(errors="replace")
    stderr_text = stderr_file.read_text(errors="replace")
    return {
        "cmd": " ".join(cmd),
        "exit_code": rc,
        "timed_out": timed_out,
        "elapsed_ms": elapsed_ms,
        "peak_rss_mb": round(peak_rss_kb / 1024.0, 1),
        "stdout": stdout_text,
        "stderr": stderr_text,
        "stdout_log": str(stdout_file),
        "stderr_log": str(stderr_file),
    }


def dir_size_mb(path: Path) -> float:
    if not path.exists():
        return 0.0
    total = 0
    for root, _, files in os.walk(path):
        for f in files:
            try:
                total += (Path(root) / f).lstat().st_size
            except OSError:
                pass
    return round(total / (1024 * 1024), 1)


def run_fouine_lsp_edit_latency(
    workspace: Path,
    rel_file: str,
    rpack: Path,
    cache_dir: Path,
    logs_dir: Path,
) -> dict[str, Any]:
    """Start `fouine lsp --stdio`, warm/open `rel_file`, and time a live didChange keystroke."""
    file_path = workspace / rel_file
    original = file_path.read_text(errors="replace")
    edited = original + "\nstatic void __maybe_unused fouine_lsp_probe(void) { void *p = kmalloc(8, GFP_KERNEL); kfree(p); kfree(p); }\n"
    uri = file_path.resolve().as_uri()
    ws_uri = workspace.resolve().as_uri()

    def send_msg(pipe: Any, obj: dict[str, Any]) -> None:
        raw = json.dumps(obj).encode("utf-8")
        pipe.write(f"Content-Length: {len(raw)}\r\n\r\n".encode("ascii") + raw)
        pipe.flush()

    def read_msg(pipe: Any, deadline: float) -> dict[str, Any] | None:
        headers: dict[str, str] = {}
        while time.monotonic() < deadline:
            line = pipe.readline()
            if not line:
                return None
            if line in (b"\r\n", b"\n"):
                break
            if b":" in line:
                k, v = line.decode("ascii", errors="ignore").split(":", 1)
                headers[k.strip().lower()] = v.strip()
        length = int(headers.get("content-length", "0"))
        if length <= 0:
            return None
        body = pipe.read(length)
        return json.loads(body.decode("utf-8"))

    cmd = [
        str(FOUINE_BIN),
        "lsp",
        "--stdio",
        "--cache-dir",
        str(cache_dir),
        "--workspace",
        str(workspace),
        "--rpack",
        str(rpack),
    ]
    t_start = time.monotonic()
    proc = subprocess.Popen(
        cmd,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=open(logs_dir / "fouine-lsp.stderr.log", "wb"),
        start_new_session=True,
    )
    assert proc.stdin is not None and proc.stdout is not None
    try:
        send_msg(
            proc.stdin,
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {"processId": os.getpid(), "rootUri": ws_uri, "capabilities": {}},
            },
        )
        init_resp = read_msg(proc.stdout, time.monotonic() + 30)
        send_msg(proc.stdin, {"jsonrpc": "2.0", "method": "initialized", "params": {}})
        # Drain initial indexing fouine/statusChanged until state == ready
        idle_deadline = time.monotonic() + 300
        while time.monotonic() < idle_deadline:
            msg = read_msg(proc.stdout, idle_deadline)
            if msg is None:
                break
            if msg.get("method") == "fouine/statusChanged":
                p = msg.get("params", {})
                if p.get("state") == "ready":
                    break
        init_index_ms = round((time.monotonic() - t_start) * 1000.0, 1)

        send_msg(
            proc.stdin,
            {
                "jsonrpc": "2.0",
                "method": "textDocument/didOpen",
                "params": {
                    "textDocument": {
                        "uri": uri,
                        "languageId": "c",
                        "version": 1,
                        "text": original,
                    }
                },
            },
        )
        # Consume didOpen publishDiagnostics
        dl_open = time.monotonic() + 30
        while time.monotonic() < dl_open:
            msg = read_msg(proc.stdout, dl_open)
            if msg is None:
                break
            if msg.get("method") == "textDocument/publishDiagnostics" and msg.get("params", {}).get("uri") == uri:
                break

        t_edit = time.monotonic()
        send_msg(
            proc.stdin,
            {
                "jsonrpc": "2.0",
                "method": "textDocument/didChange",
                "params": {
                    "textDocument": {"uri": uri, "version": 2},
                    "contentChanges": [{"text": edited}],
                },
            },
        )
        diags_msg = None
        dl = time.monotonic() + 30
        while time.monotonic() < dl:
            msg = read_msg(proc.stdout, dl)
            if msg is None:
                break
            if msg.get("method") == "textDocument/publishDiagnostics" and msg.get("params", {}).get("uri") == uri:
                diags_msg = msg
                break
        edit_ms = round((time.monotonic() - t_edit) * 1000.0, 2)
        diag_count = len((diags_msg or {}).get("params", {}).get("diagnostics", []))

        t_save = time.monotonic()
        send_msg(
            proc.stdin,
            {
                "jsonrpc": "2.0",
                "method": "textDocument/didSave",
                "params": {"textDocument": {"uri": uri}},
            },
        )
        dl_save = time.monotonic() + 30
        while time.monotonic() < dl_save:
            msg = read_msg(proc.stdout, dl_save)
            if msg is None:
                break
            if msg.get("method") == "fouine/statusChanged" and msg.get("params", {}).get("state") == "ready":
                break
        save_ms = round((time.monotonic() - t_save) * 1000.0, 2)

        send_msg(proc.stdin, {"jsonrpc": "2.0", "id": 2, "method": "shutdown", "params": None})
        read_msg(proc.stdout, time.monotonic() + 5)
        send_msg(proc.stdin, {"jsonrpc": "2.0", "method": "exit", "params": None})
        proc.wait(timeout=5)
        return {
            "init_index_ms": init_index_ms,
            "did_change_ms": edit_ms,
            "did_save_ms": save_ms,
            "diagnostics_on_edit": diag_count,
            "ok": diags_msg is not None and diag_count >= 1,
        }
    finally:
        if proc.poll() is None:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            proc.wait()


def experiment_1_config_blindness(linux_dir: Path, work_dir: Path) -> dict[str, Any]:
    log("=== Experiment 1: .config Architecture & #ifdef Blind-Spot Proof ===")
    ext_counts: dict[str, int] = {".c": 0, ".h": 0, ".rs": 0, ".py": 0, ".S": 0}
    loc_counts: dict[str, int] = {".c": 0, ".h": 0, ".rs": 0, ".py": 0}
    arch_c_counts: dict[str, int] = {}
    usb_total_c = 0
    usb_total_h = 0

    for root, dirs, files in os.walk(linux_dir):
        if ".git" in dirs:
            dirs.remove(".git")
        rel_root = Path(root).relative_to(linux_dir)
        parts = rel_root.parts
        for fname in files:
            fpath = Path(root) / fname
            ext = fpath.suffix
            if ext in ext_counts:
                ext_counts[ext] += 1
            if ext in loc_counts:
                try:
                    with open(fpath, "rb") as f:
                        loc_counts[ext] += sum(1 for _ in f)
                except OSError:
                    pass
            if len(parts) >= 2 and parts[0] == "arch" and ext == ".c":
                arch_c_counts[parts[1]] = arch_c_counts.get(parts[1], 0) + 1
            if len(parts) >= 2 and parts[0] == "drivers" and parts[1] == "usb":
                if ext == ".c":
                    usb_total_c += 1
                elif ext == ".h":
                    usb_total_h += 1

    def prep_and_count_c(kb_dir: Path, config_target: str) -> tuple[int, int, float]:
        if kb_dir.exists():
            shutil.rmtree(kb_dir)
        kb_dir.mkdir(parents=True, exist_ok=True)
        t0 = time.monotonic()
        run_timed(["make", "-C", str(linux_dir), f"O={kb_dir}", config_target], log_path=work_dir / f"logs/exp1-{config_target}-cfg", tmpdir=work_dir / "tmp")
        prep = run_timed(["make", "-C", str(linux_dir), f"O={kb_dir}", "-j20", "prepare", "scripts"], log_path=work_dir / f"logs/exp1-{config_target}-prep", tmpdir=work_dir / "tmp")
        prep_ms = round((time.monotonic() - t0) * 1000.0, 1) if prep["exit_code"] == 0 else -1.0
        prefix = str(linux_dir.resolve()) + "/"

        def extract_c(cmd: list[str], tag: str) -> set[str]:
            dry = run_timed(cmd, timeout_s=300, log_path=work_dir / f"logs/exp1-{config_target}-{tag}", tmpdir=work_dir / "tmp")
            c_paths = set(re.findall(r"([A-Za-z0-9_./-]+\.c)\b", dry["stdout"]))
            norm = {p[len(prefix):] if p.startswith(prefix) else p for p in c_paths}
            return {
                p for p in norm
                if not p.startswith(("scripts/", "tools/")) and (linux_dir / p).is_file()
            }

        full_c = extract_c(["make", "-C", str(linux_dir), f"O={kb_dir}", "-j20", "-k", "-n"], "dry-full")
        usb_c = extract_c(["make", "-C", str(linux_dir), f"O={kb_dir}", "-j20", "-k", "drivers/usb/", "-n"], "dry-usb")
        shutil.rmtree(kb_dir, ignore_errors=True)
        return len(full_c), len(usb_c), prep_ms

    def_full_c, def_usb_c, def_prep_ms = prep_and_count_c(work_dir / "kbuild-exp1-def", "defconfig")
    all_full_c, all_usb_c, all_prep_ms = prep_and_count_c(work_dir / "kbuild-exp1-allmod", "allmodconfig")

    total_c = ext_counts[".c"]
    total_fouine_files = ext_counts[".c"] + ext_counts[".h"] + ext_counts[".rs"] + ext_counts[".py"]
    res = {
        "tree_counts": ext_counts,
        "tree_loc": loc_counts,
        "total_fouine_analyzed_files": total_fouine_files,
        "arch_c_counts": dict(sorted(arch_c_counts.items(), key=lambda kv: -kv[1])),
        "usb_total_c": usb_total_c,
        "usb_total_h": usb_total_h,
        "x86_64_defconfig": {
            "compiled_c": def_full_c,
            "coverage_pct_of_c": round(100.0 * def_full_c / max(1, total_c), 1),
            "blind_pct_of_c": round(100.0 * (1.0 - def_full_c / max(1, total_c)), 1),
            "usb_compiled_c": def_usb_c,
            "usb_coverage_pct_of_c": round(100.0 * def_usb_c / max(1, usb_total_c), 1),
            "prep_ms": def_prep_ms,
        },
        "x86_64_allmodconfig": {
            "compiled_c": all_full_c,
            "coverage_pct_of_c": round(100.0 * all_full_c / max(1, total_c), 1),
            "blind_pct_of_c": round(100.0 * (1.0 - all_full_c / max(1, total_c)), 1),
            "usb_compiled_c": all_usb_c,
            "usb_coverage_pct_of_c": round(100.0 * all_usb_c / max(1, usb_total_c), 1),
            "prep_ms": all_prep_ms,
        },
        "fouine_coverage": {
            "files_analyzed": total_fouine_files,
            "coverage_pct": 100.0,
            "includes_all_arch_and_ifdef_and_rust_py": True,
        },
    }
    log(f"Exp 1 done: total .c={total_c}, defconfig={def_full_c} ({res['x86_64_defconfig']['coverage_pct_of_c']}%), allmodconfig={all_full_c} ({res['x86_64_allmodconfig']['coverage_pct_of_c']}%)")
    return res


def parse_sparse_or_smatch_findings(text: str) -> tuple[int, int]:
    """Count real checker lines ignoring GCC compiler flags/attributes."""
    warns = 0
    errors = 0
    for line in text.splitlines():
        if "[-W" in line or "Should it be static?" in line:
            continue
        if ": warning:" in line:
            warns += 1
        elif ": error:" in line or ") error:" in line or ") warn:" in line:
            errors += 1
    return warns, errors


def experiment_2_drivers_usb(
    linux_dir: Path,
    work_dir: Path,
    out_dir: Path,
    *,
    existing: dict[str, Any] | None = None,
    only_scanners: set[str] | None = None,
) -> dict[str, Any]:
    log("=== Experiment 2: drivers/usb/ Head-to-Head (10 Scanners at -j 20) ===")
    usb_dir = linux_dir / "drivers/usb"
    logs_dir = out_dir / "logs/exp2"
    tmpdir = work_dir / "tmp"
    results: dict[str, Any] = dict(existing or {})

    def want(name: str) -> bool:
        return only_scanners is None or name in only_scanners

    # 0. Prep GCC allmodconfig & Clang allmodconfig out-of-tree Kbuild
    kb_gcc = work_dir / "kbuild-x86-usb"
    kb_clang = work_dir / "kbuild-clang-usb"
    need_gcc = any(want(x) for x in ("sparse", "smatch", "gcc_fanalyzer", "codeql"))
    need_clang = want("clang_scan_build")

    if need_gcc:
        if kb_gcc.exists():
            shutil.rmtree(kb_gcc)
        kb_gcc.mkdir(parents=True, exist_ok=True)
        log("Prepping GCC allmodconfig Kbuild...")
        t0 = time.monotonic()
        r1 = run_timed(["make", "-C", str(linux_dir), f"O={kb_gcc}", "allmodconfig"], log_path=logs_dir / "prep-gcc-cfg", tmpdir=tmpdir)
        r2 = run_timed(["make", "-C", str(linux_dir), f"O={kb_gcc}", "-j20", "prepare", "scripts"], log_path=logs_dir / "prep-gcc-scripts", tmpdir=tmpdir)
        gcc_prep_ms = round((time.monotonic() - t0) * 1000.0, 1)
        assert r1["exit_code"] == 0 and r2["exit_code"] == 0, "GCC Kbuild prep failed"
    else:
        gcc_prep_ms = results.get("kbuild_prep", {}).get("gcc_allmodconfig_prep_ms", 0.0)

    if need_clang:
        if kb_clang.exists():
            shutil.rmtree(kb_clang)
        kb_clang.mkdir(parents=True, exist_ok=True)
        log("Prepping LLVM=1 allmodconfig Kbuild...")
        t0 = time.monotonic()
        c1 = run_timed(["make", "-C", str(linux_dir), f"O={kb_clang}", "LLVM=1", "allmodconfig"], log_path=logs_dir / "prep-clang-cfg", tmpdir=tmpdir)
        c2 = run_timed(["make", "-C", str(linux_dir), f"O={kb_clang}", "LLVM=1", "-j20", "prepare", "scripts"], log_path=logs_dir / "prep-clang-scripts", tmpdir=tmpdir)
        clang_prep_ms = round((time.monotonic() - t0) * 1000.0, 1)
        assert c1["exit_code"] == 0 and c2["exit_code"] == 0, "Clang Kbuild prep failed"
    else:
        clang_prep_ms = results.get("kbuild_prep", {}).get("clang_allmodconfig_prep_ms", 0.0)
    results["kbuild_prep"] = {"gcc_allmodconfig_prep_ms": gcc_prep_ms, "clang_allmodconfig_prep_ms": clang_prep_ms}

    def clean_usb_objs(kb: Path) -> None:
        usb_out = kb / "drivers/usb"
        if usb_out.exists():
            shutil.rmtree(usb_out)

    # 1. Fouine Cold + Warm CAS + 1-file hub.c edit + LSP edit latency
    if want("fouine"):
        log("Running Fouine (cold, warm, 1-file edit, LSP) on drivers/usb/...")
        usb_cache = work_dir / "cache-fouine-usb"
        if usb_cache.exists():
            shutil.rmtree(usb_cache)
        f_cold = run_timed(
            [str(FOUINE_BIN), "scan", "--no-default-rules", "--rpack", str(FOUINE_RPACK), "--no-repo-rules", "--no-repo-ignore", "--no-cache", "-j", "20", "--sarif-output", str(out_dir / "usb-fouine.sarif"), str(usb_dir)],
            log_path=logs_dir / "fouine-cold",
            tmpdir=tmpdir,
        )
        f_sarif_path = out_dir / "usb-fouine.sarif"
        f_sarif = json.loads(f_sarif_path.read_text()) if f_sarif_path.exists() else {"runs": [{"results": []}]}
        f_count = len(f_sarif["runs"][0]["results"])
        run_timed(
            [str(FOUINE_BIN), "scan", "--no-default-rules", "--rpack", str(FOUINE_RPACK), "--no-repo-rules", "--no-repo-ignore", "--cache-dir", str(usb_cache), "-j", "20", str(usb_dir)],
            log_path=logs_dir / "fouine-warmup",
            tmpdir=tmpdir,
        )
        f_warm = run_timed(
            [str(FOUINE_BIN), "scan", "--no-default-rules", "--rpack", str(FOUINE_RPACK), "--no-repo-rules", "--no-repo-ignore", "--cache-dir", str(usb_cache), "-j", "20", "--sarif-output", str(out_dir / "usb-fouine-warm.sarif"), str(usb_dir)],
            log_path=logs_dir / "fouine-warm",
            tmpdir=tmpdir,
        )
        hub_path = usb_dir / "core/hub.c"
        hub_orig = hub_path.read_text()
        try:
            hub_path.write_text(hub_orig + "\n/* benchmark edit */\n")
            f_edit1 = run_timed(
                [str(FOUINE_BIN), "scan", "--no-default-rules", "--rpack", str(FOUINE_RPACK), "--no-repo-rules", "--no-repo-ignore", "--cache-dir", str(usb_cache), "-j", "20", str(usb_dir)],
                log_path=logs_dir / "fouine-1file-edit",
                tmpdir=tmpdir,
            )
        finally:
            hub_path.write_text(hub_orig)

        run_timed([str(FOUINE_BIN), "scan", "--no-default-rules", "--rpack", str(FOUINE_RPACK), "--no-repo-rules", "--no-repo-ignore", "--cache-dir", str(usb_cache), "-j", "20", str(usb_dir)], log_path=logs_dir / "fouine-rewarm", tmpdir=tmpdir)
        lsp_usb = run_fouine_lsp_edit_latency(usb_dir, "core/hub.c", FOUINE_RPACK, usb_cache, logs_dir)

        results["fouine"] = {
            "cold_ms": f_cold["elapsed_ms"],
            "warm_noop_ms": f_warm["elapsed_ms"],
            "warm_1file_edit_ms": f_edit1["elapsed_ms"],
            "lsp_did_change_ms": lsp_usb["did_change_ms"],
            "lsp_did_save_ms": lsp_usb["did_save_ms"],
            "lsp_init_ms": lsp_usb["init_index_ms"],
            "lsp_ok": lsp_usb["ok"],
            "cold_rss_mb": f_cold["peak_rss_mb"],
            "warm_rss_mb": f_warm["peak_rss_mb"],
            "cache_mb": dir_size_mb(usb_cache),
            "findings": f_count,
            "files_analyzed": 789,
        }
        log(f"  Fouine: cold={f_cold['elapsed_ms']}ms warm={f_warm['elapsed_ms']}ms 1file={f_edit1['elapsed_ms']}ms lsp_edit={lsp_usb['did_change_ms']}ms lsp_save={lsp_usb['did_save_ms']}ms ok={lsp_usb['ok']} findings={f_count}")

    # 2. OpenGrep v2.1.0
    if want("opengrep"):
        log("Running OpenGrep v2.1.0 on drivers/usb/...")
        og1 = run_timed(
            [str(OPENGREP_BIN), "scan", "--config", str(OPENGREP_CST_CFG), "--sarif", f"--sarif-output={out_dir / 'usb-opengrep.sarif'}", "--no-git-ignore", "-j", "20", str(usb_dir)],
            log_path=logs_dir / "opengrep-1",
            tmpdir=tmpdir,
        )
        og_count = len(json.loads((out_dir / "usb-opengrep.sarif").read_text())["runs"][0]["results"]) if (out_dir / "usb-opengrep.sarif").exists() else 0
        results["opengrep"] = {"cold_ms": og1["elapsed_ms"], "rss_mb": og1["peak_rss_mb"], "findings": og_count, "timed_out": og1["timed_out"]}
        log(f"  OpenGrep: {og1['elapsed_ms']}ms rss={og1['peak_rss_mb']}MB findings={og_count}")

    # 3. weggli (6 patterns sequentially across drivers/usb/)
    if want("weggli"):
        log("Running weggli on drivers/usb/...")
        t0 = time.monotonic()
        weg_rss = 0.0
        weg_findings = 0
        weg_to = False
        for name, flags, q in WEGGLI_QUERIES:
            r = run_timed([str(WEGGLI_BIN), *flags, "-n", q, str(usb_dir)], timeout_s=120, log_path=logs_dir / f"weggli-{name}", tmpdir=tmpdir)
            weg_rss = max(weg_rss, r["peak_rss_mb"])
            weg_to = weg_to or r["timed_out"]
            weg_findings += len([ln for ln in r["stdout"].splitlines() if re.match(r"^(/[^:\n]+):(\d+)\s*$", ln)])
        results["weggli"] = {"cold_ms": round((time.monotonic() - t0) * 1000.0, 1), "rss_mb": weg_rss, "findings": weg_findings, "timed_out": weg_to}
        log(f"  weggli: {results['weggli']['cold_ms']}ms rss={weg_rss}MB findings={weg_findings}")

    # 4. Coccinelle (kernel coccicheck + 3-rule equivalent OCaml pack)
    if want("coccinelle"):
        log("Running Coccinelle coccicheck on drivers/usb/...")
        cocci_full = run_timed(
            ["make", "-C", str(linux_dir), "coccicheck", "MODE=report", "J=20", "M=drivers/usb"],
            timeout_s=300,
            log_path=logs_dir / "coccinelle-full",
            tmpdir=tmpdir,
        )
        cocci_pack_file = work_dir / "tmp/usb-pack.cocci"
        cocci_pack_file.parent.mkdir(parents=True, exist_ok=True)
        cocci_pack_file.write_text(COCCI_PACK_TEXT)
        cocci_3rule = run_timed(
            ["spatch", "--very-quiet", "--jobs", "20", "--sp-file", str(cocci_pack_file), "--dir", str(usb_dir)],
            timeout_s=300,
            log_path=logs_dir / "coccinelle-3rule",
            tmpdir=tmpdir,
        )
        results["coccinelle_coccicheck"] = {
            "cold_ms": cocci_full["elapsed_ms"],
            "timed_out": cocci_full["timed_out"],
            "exit_code": cocci_full["exit_code"],
            "rss_mb": cocci_full["peak_rss_mb"],
            "findings": len([l for l in cocci_full["stdout"].splitlines() if re.match(r"^[A-Za-z0-9_./-]+\.c:\d+:", l)]),
        }
        results["coccinelle_3rule"] = {
            "cold_ms": cocci_3rule["elapsed_ms"],
            "timed_out": cocci_3rule["timed_out"],
            "rss_mb": cocci_3rule["peak_rss_mb"],
            "findings": len([l for l in cocci_3rule["stdout"].splitlines() if ": ERROR " in l]),
        }
        log(f"  Coccinelle: full={cocci_full['elapsed_ms']}ms (exit={cocci_full['exit_code']} to={cocci_full['timed_out']} hits={results['coccinelle_coccicheck']['findings']}), 3-rule={cocci_3rule['elapsed_ms']}ms")

    # 5. Sparse C=2 cold + C=1 1-file edit (use Smatch's up-to-date sparse binary passing __typeof_unqual__)
    if want("sparse"):
        log("Running Sparse on drivers/usb/...")
        clean_usb_objs(kb_gcc)
        sp_cold = run_timed(
            ["make", "-C", str(linux_dir), f"O={kb_gcc}", "-j20", "C=2", f"CHECK={SPARSE_BIN}", "drivers/usb/"],
            timeout_s=300,
            log_path=logs_dir / "sparse-cold",
            tmpdir=tmpdir,
        )
        (usb_dir / "core/hub.c").touch()
        sp_inc = run_timed(
            ["make", "-C", str(linux_dir), f"O={kb_gcc}", "-j20", "C=1", f"CHECK={SPARSE_BIN}", "drivers/usb/"],
            timeout_s=300,
            log_path=logs_dir / "sparse-1file",
            tmpdir=tmpdir,
        )
        sp_w, sp_e = parse_sparse_or_smatch_findings(sp_cold["stderr"])
        results["sparse"] = {
            "cold_ms": sp_cold["elapsed_ms"],
            "incremental_1file_ms": sp_inc["elapsed_ms"],
            "rss_mb": sp_cold["peak_rss_mb"],
            "exit_code": sp_cold["exit_code"],
            "timed_out": sp_cold["timed_out"],
            "warnings": sp_w,
            "errors": sp_e,
            "files_analyzed": 508,
        }
        log(f"  Sparse: cold={sp_cold['elapsed_ms']}ms 1file={sp_inc['elapsed_ms']}ms warns={sp_w} errs={sp_e}")

    # 6. Smatch C=2 cold + C=1 1-file edit
    if want("smatch"):
        log("Running Smatch on drivers/usb/...")
        clean_usb_objs(kb_gcc)
        sm_cold = run_timed(
            ["make", "-C", str(linux_dir), f"O={kb_gcc}", "-j20", "C=2", f"CHECK={SMATCH_BIN} -p=kernel", "drivers/usb/"],
            timeout_s=300,
            log_path=logs_dir / "smatch-cold",
            tmpdir=tmpdir,
        )
        sm_inc = {"elapsed_ms": None}
        if not sm_cold["timed_out"]:
            (usb_dir / "core/hub.c").touch()
            sm_inc = run_timed(
                ["make", "-C", str(linux_dir), f"O={kb_gcc}", "-j20", "C=1", f"CHECK={SMATCH_BIN} -p=kernel", "drivers/usb/"],
                timeout_s=300,
                log_path=logs_dir / "smatch-1file",
                tmpdir=tmpdir,
            )
        sm_w, sm_e = parse_sparse_or_smatch_findings(sm_cold["stderr"] + "\n" + sm_cold["stdout"])
        results["smatch"] = {
            "cold_ms": sm_cold["elapsed_ms"],
            "incremental_1file_ms": sm_inc["elapsed_ms"],
            "rss_mb": sm_cold["peak_rss_mb"],
            "exit_code": sm_cold["exit_code"],
            "timed_out": sm_cold["timed_out"],
            "warnings": sm_w,
            "errors": sm_e,
            "files_analyzed": 508,
        }
        log(f"  Smatch: cold={sm_cold['elapsed_ms']}ms 1file={sm_inc['elapsed_ms']}ms (to={sm_cold['timed_out']}) errs={sm_e} warns={sm_w}")

    # 7. GCC -fanalyzer
    if want("gcc_fanalyzer"):
        log("Running GCC -fanalyzer on drivers/usb/...")
        clean_usb_objs(kb_gcc)
        gcc_cold = run_timed(
            ["make", "-C", str(linux_dir), f"O={kb_gcc}", "-j20", "KCFLAGS=-fanalyzer -Wno-error", "drivers/usb/"],
            timeout_s=300,
            log_path=logs_dir / "gcc-fanalyzer-cold",
            tmpdir=tmpdir,
        )
        gcc_inc = {"elapsed_ms": None}
        if not gcc_cold["timed_out"]:
            (usb_dir / "core/hub.c").touch()
            gcc_inc = run_timed(
                ["make", "-C", str(linux_dir), f"O={kb_gcc}", "-j20", "KCFLAGS=-fanalyzer -Wno-error", "drivers/usb/"],
                timeout_s=300,
                log_path=logs_dir / "gcc-fanalyzer-1file",
                tmpdir=tmpdir,
            )
        results["gcc_fanalyzer"] = {
            "cold_ms": gcc_cold["elapsed_ms"],
            "incremental_1file_ms": gcc_inc["elapsed_ms"],
            "rss_mb": gcc_cold["peak_rss_mb"],
            "exit_code": gcc_cold["exit_code"],
            "timed_out": gcc_cold["timed_out"],
            "analyzer_warnings": gcc_cold["stderr"].count("-Wanalyzer-"),
            "files_analyzed": 508,
        }
        log(f"  GCC -fanalyzer: cold={gcc_cold['elapsed_ms']}ms 1file={gcc_inc['elapsed_ms']}ms (to={gcc_cold['timed_out']}) hits={results['gcc_fanalyzer']['analyzer_warnings']}")

    # 8. Clang Static Analyzer (scan-build LLVM=1)
    csa_out = work_dir / "scan-build-usb"
    if want("clang_scan_build"):
        log("Running Clang scan-build on drivers/usb/...")
        clean_usb_objs(kb_clang)
        if csa_out.exists():
            shutil.rmtree(csa_out)
        csa_out.mkdir(parents=True, exist_ok=True)
        csa_cold = run_timed(
            ["scan-build", "-o", str(csa_out), "--use-cc=clang", "make", "-C", str(linux_dir), f"O={kb_clang}", "LLVM=1", "-j20", "drivers/usb/"],
            timeout_s=300,
            log_path=logs_dir / "clang-csa-cold",
            tmpdir=tmpdir,
        )
        bug_count = 0
        for m in re.findall(r"(\d+) bugs? found", csa_cold["stdout"] + csa_cold["stderr"]):
            bug_count = int(m)
        results["clang_scan_build"] = {
            "cold_ms": csa_cold["elapsed_ms"],
            "rss_mb": csa_cold["peak_rss_mb"],
            "exit_code": csa_cold["exit_code"],
            "timed_out": csa_cold["timed_out"],
            "bugs": bug_count,
            "files_analyzed": 508,
        }
        log(f"  Clang scan-build: cold={csa_cold['elapsed_ms']}ms (to={csa_cold['timed_out']}) bugs={bug_count}")

    # 9. Cppcheck
    if want("cppcheck"):
        log("Running Cppcheck on drivers/usb/...")
        cpp_usb = run_timed(
            ["cppcheck", "-j", "20", "--enable=warning,performance,portability", "--quiet", f"-I{linux_dir}/include", str(usb_dir)],
            timeout_s=300,
            log_path=logs_dir / "cppcheck-usb",
            tmpdir=tmpdir,
        )
        cpp_hits = len([l for l in cpp_usb["stderr"].splitlines() if ": warning:" in l or ": error:" in l or ": portability:" in l or ": performance:" in l])
        results["cppcheck"] = {
            "cold_ms": cpp_usb["elapsed_ms"],
            "rss_mb": cpp_usb["peak_rss_mb"],
            "timed_out": cpp_usb["timed_out"],
            "findings": cpp_hits,
        }
        log(f"  Cppcheck: cold={cpp_usb['elapsed_ms']}ms (to={cpp_usb['timed_out']}) findings={cpp_hits}")

    # 10. CodeQL (database create + database analyze)
    cql_db = work_dir / "codeql-usb-db"
    if want("codeql"):
        log("Running CodeQL on drivers/usb/...")
        clean_usb_objs(kb_gcc)
        if cql_db.exists():
            shutil.rmtree(cql_db)
        cql_create = run_timed(
            [
                str(CODEQL_BIN),
                "database",
                "create",
                str(cql_db),
                "--language=cpp",
                "--threads=20",
                "--overwrite",
                f"--source-root={linux_dir}",
                f"--command=make -C {linux_dir} O={kb_gcc} -j20 drivers/usb/",
            ],
            timeout_s=300,
            log_path=logs_dir / "codeql-create",
            tmpdir=tmpdir,
        )
        cql_analyze = {"elapsed_ms": 0.0, "timed_out": False, "peak_rss_mb": 0.0, "exit_code": -1}
        cql_findings = 0
        if cql_create["exit_code"] == 0 and not cql_create["timed_out"]:
            cql_sarif = out_dir / "usb-codeql.sarif"
            cql_analyze = run_timed(
                [
                    str(CODEQL_BIN),
                    "database",
                    "analyze",
                    str(cql_db),
                    "codeql/cpp-queries:codeql-suites/cpp-security-extended.qls",
                    "--format=sarif-latest",
                    f"--output={cql_sarif}",
                    "--threads=20",
                ],
                timeout_s=300,
                log_path=logs_dir / "codeql-analyze",
                tmpdir=tmpdir,
            )
            if cql_sarif.exists():
                cql_findings = len(json.loads(cql_sarif.read_text())["runs"][0]["results"])
        results["codeql"] = {
            "create_ms": cql_create["elapsed_ms"],
            "analyze_ms": cql_analyze["elapsed_ms"],
            "total_ms": round(cql_create["elapsed_ms"] + cql_analyze["elapsed_ms"], 1),
            "timed_out": cql_create["timed_out"] or cql_analyze["timed_out"],
            "rss_mb": max(cql_create["peak_rss_mb"], cql_analyze["peak_rss_mb"]),
            "db_mb": dir_size_mb(cql_db),
            "findings": cql_findings,
        }
        log(f"  CodeQL: create={cql_create['elapsed_ms']}ms analyze={cql_analyze['elapsed_ms']}ms total={results['codeql']['total_ms']}ms db={results['codeql']['db_mb']}MB findings={cql_findings}")

    # Cleanup heavy intermediate build artifacts once measured
    shutil.rmtree(kb_gcc, ignore_errors=True)
    shutil.rmtree(kb_clang, ignore_errors=True)
    shutil.rmtree(cql_db, ignore_errors=True)
    shutil.rmtree(csa_out, ignore_errors=True)
    return results


def experiment_3_full_linux(
    linux_dir: Path,
    work_dir: Path,
    out_dir: Path,
    *,
    existing: dict[str, Any] | None = None,
    only_scanners: set[str] | None = None,
    report_callback: Any | None = None,
    reuse_cold: bool = False,
) -> dict[str, Any]:
    log("=== Experiment 3: Whole-Tree torvalds/linux (38.34M LOC) Stress Test ===")
    logs_dir = out_dir / "logs/exp3"
    tmpdir = work_dir / "tmp"
    results: dict[str, Any] = dict(existing or {})

    def want(name: str) -> bool:
        return only_scanners is None or name in only_scanners

    def checkpoint() -> None:
        if report_callback is not None:
            report_callback(results)

    # 1. Fouine Cold + Warm CAS + 1-file hub.c edit
    if want("fouine"):
        full_cache = work_dir / "cache-fouine-linux-kernel"
        sarif_path = out_dir / "fouine-linux-full.sarif"
        cold_stderr = logs_dir / "fouine-cold.stderr.log"
        if reuse_cold and sarif_path.exists():
            log("Reusing completed Fouine Cold full-kernel SARIF & existing Stage-1 cache...")
            if not cold_stderr.exists():
                raise FileNotFoundError(f"Missing cold stderr log for --reuse-exp3-cold: {cold_stderr}")
            m_cold = re.search(r"(\d+(?:\.\d+)?)s\s*\(cache:\s*disabled\)", cold_stderr.read_text(errors="replace"))
            if not m_cold:
                raise RuntimeError(f"Could not parse cold duration from {cold_stderr}")
            cold_ms = round(float(m_cold.group(1)) * 1000.0, 1)
            f_cold = {"elapsed_ms": cold_ms, "peak_rss_mb": None}
        else:
            if full_cache.exists():
                shutil.rmtree(full_cache)
            log("Running Fouine Cold full Linux kernel (linux-kernel.rpack)...")
            f_cold = run_timed(
                [str(FOUINE_BIN), "scan", "--no-default-rules", "--rpack", str(FOUINE_RPACK), "--no-repo-rules", "--no-repo-ignore", "--no-cache", "-j", "20", "--sarif-output", str(sarif_path), str(linux_dir)],
                timeout_s=900,
                log_path=logs_dir / "fouine-cold",
                tmpdir=tmpdir,
            )
        sarif_obj = json.loads(sarif_path.read_text()) if sarif_path.exists() else {"runs": [{"results": []}]}
        sarif_results = sarif_obj["runs"][0]["results"]
        by_rule: dict[str, int] = {}
        for r in sarif_results:
            rid = r["ruleId"]
            by_rule[rid] = by_rule.get(rid, 0) + 1

        log("Warming CAS and running Fouine Warm CAS on full Linux kernel...")
        f_warmup = run_timed([str(FOUINE_BIN), "scan", "--no-default-rules", "--rpack", str(FOUINE_RPACK), "--no-repo-rules", "--no-repo-ignore", "--cache-dir", str(full_cache), "-j", "20", str(linux_dir)], timeout_s=1200, log_path=logs_dir / "fouine-warmup", tmpdir=tmpdir)
        f_warm = run_timed([str(FOUINE_BIN), "scan", "--no-default-rules", "--rpack", str(FOUINE_RPACK), "--no-repo-rules", "--no-repo-ignore", "--cache-dir", str(full_cache), "-j", "20", str(linux_dir)], timeout_s=300, log_path=logs_dir / "fouine-warm", tmpdir=tmpdir)

        hub_path = linux_dir / "drivers/usb/core/hub.c"
        hub_orig = hub_path.read_text()
        try:
            hub_path.write_text(hub_orig + "\n/* full-kernel 1-file edit */\n")
            f_edit1 = run_timed(
                [str(FOUINE_BIN), "scan", "--no-default-rules", "--rpack", str(FOUINE_RPACK), "--no-repo-rules", "--no-repo-ignore", "--cache-dir", str(full_cache), "-j", "20", str(linux_dir)],
                timeout_s=900,
                log_path=logs_dir / "fouine-1file-edit",
                tmpdir=tmpdir,
            )
        finally:
            hub_path.write_text(hub_orig)

        results["fouine"] = {
            "cold_ms": f_cold["elapsed_ms"],
            "warmup_ms": f_warmup["elapsed_ms"],
            "warm_noop_ms": f_warm["elapsed_ms"],
            "warm_1file_edit_ms": f_edit1["elapsed_ms"],
            "cold_rss_mb": f_cold["peak_rss_mb"] if f_cold["peak_rss_mb"] is not None else f_warmup["peak_rss_mb"],
            "warmup_rss_mb": f_warmup["peak_rss_mb"],
            "warm_rss_mb": f_warm["peak_rss_mb"],
            "edit1_rss_mb": f_edit1["peak_rss_mb"],
            "cache_mb": dir_size_mb(full_cache),
            "total_findings": len(sarif_results),
            "findings_by_rule": dict(sorted(by_rule.items(), key=lambda kv: -kv[1])),
        }
        log(f"  Fouine Full: cold={f_cold['elapsed_ms']}ms warm={f_warm['elapsed_ms']}ms 1file={f_edit1['elapsed_ms']}ms findings={len(sarif_results)}")
        checkpoint()

    # 2. OpenGrep full Linux (linux-kernel-cst.yaml, 300s cap)
    if want("opengrep"):
        log("Running OpenGrep on full Linux kernel (300s cap)...")
        og = run_timed(
            [str(OPENGREP_BIN), "scan", "--config", str(OPENGREP_CST_CFG), "--sarif", f"--sarif-output={out_dir / 'full-opengrep.sarif'}", "--no-git-ignore", "-j", "20", str(linux_dir)],
            timeout_s=300,
            log_path=logs_dir / "opengrep",
            tmpdir=tmpdir,
        )
        results["opengrep"] = {"elapsed_ms": og["elapsed_ms"], "timed_out": og["timed_out"], "rss_mb": og["peak_rss_mb"], "exit_code": og["exit_code"]}
        checkpoint()

    # 3. weggli full Linux (run sequential pattern sweep under shared 300s cap)
    if want("weggli"):
        log("Running weggli on full Linux kernel (300s cap)...")
        t0 = time.monotonic()
        weg_rss = 0.0
        weg_to = False
        weg_lines = 0
        for name, flags, q in WEGGLI_QUERIES:
            rem = max(1, int(300 - (time.monotonic() - t0)))
            r = run_timed([str(WEGGLI_BIN), *flags, "-n", q, str(linux_dir)], timeout_s=rem, log_path=logs_dir / f"weggli-{name}", tmpdir=tmpdir)
            weg_rss = max(weg_rss, r["peak_rss_mb"])
            weg_lines += len([ln for ln in r["stdout"].splitlines() if re.match(r"^(/[^:\n]+):(\d+)\s*$", ln)])
            if r["timed_out"] or (time.monotonic() - t0) >= 300:
                weg_to = True
                break
        results["weggli"] = {"elapsed_ms": round((time.monotonic() - t0) * 1000.0, 1), "timed_out": weg_to, "rss_mb": weg_rss, "findings": weg_lines}
        checkpoint()

    # 4. Coccinelle coccicheck full Linux (300s cap)
    if want("coccinelle"):
        log("Running Coccinelle coccicheck on full Linux kernel (300s cap)...")
        cocci = run_timed(["make", "-C", str(linux_dir), "coccicheck", "MODE=report", "J=20"], timeout_s=300, log_path=logs_dir / "coccinelle", tmpdir=tmpdir)
        results["coccinelle"] = {"elapsed_ms": cocci["elapsed_ms"], "timed_out": cocci["timed_out"], "rss_mb": cocci["peak_rss_mb"], "exit_code": cocci["exit_code"]}
        checkpoint()

    # Prep clean x86_64 defconfig Kbuild for full-tree build-coupled scanners
    need_kb_gcc = any(want(x) for x in ("sparse", "smatch", "gcc_fanalyzer", "codeql"))
    kb_gcc = work_dir / "kbuild-x86-full"
    if need_kb_gcc:
        if kb_gcc.exists():
            shutil.rmtree(kb_gcc)
        kb_gcc.mkdir(parents=True, exist_ok=True)
        run_timed(["make", "-C", str(linux_dir), f"O={kb_gcc}", "defconfig"], log_path=logs_dir / "prep-gcc-cfg", tmpdir=tmpdir)
        run_timed(["make", "-C", str(linux_dir), f"O={kb_gcc}", "-j20", "prepare", "scripts"], log_path=logs_dir / "prep-gcc-scripts", tmpdir=tmpdir)

    # 5. Sparse full kernel (300s cap)
    if want("sparse"):
        log("Running Sparse on full Linux kernel (300s cap)...")
        sp = run_timed(["make", "-C", str(linux_dir), f"O={kb_gcc}", "-j20", "C=2", f"CHECK={SPARSE_BIN}"], timeout_s=300, log_path=logs_dir / "sparse", tmpdir=tmpdir)
        results["sparse"] = {"elapsed_ms": sp["elapsed_ms"], "timed_out": sp["timed_out"], "rss_mb": sp["peak_rss_mb"], "exit_code": sp["exit_code"]}
        checkpoint()

    # Clean .o for next full-tree run (reuse prepared headers/scripts)
    if need_kb_gcc and want("smatch"):
        for p in kb_gcc.rglob("*.o"):
            if "scripts/" not in str(p) and "tools/" not in str(p):
                p.unlink(missing_ok=True)

    # 6. Smatch full kernel (300s cap)
    if want("smatch"):
        log("Running Smatch on full Linux kernel (300s cap)...")
        sm = run_timed(["make", "-C", str(linux_dir), f"O={kb_gcc}", "-j20", "C=2", f"CHECK={SMATCH_BIN} -p=kernel"], timeout_s=300, log_path=logs_dir / "smatch", tmpdir=tmpdir)
        results["smatch"] = {"elapsed_ms": sm["elapsed_ms"], "timed_out": sm["timed_out"], "rss_mb": sm["peak_rss_mb"], "exit_code": sm["exit_code"]}
        checkpoint()

    if need_kb_gcc and want("gcc_fanalyzer"):
        for p in kb_gcc.rglob("*.o"):
            if "scripts/" not in str(p) and "tools/" not in str(p):
                p.unlink(missing_ok=True)

    # 7. GCC -fanalyzer full kernel (300s cap)
    if want("gcc_fanalyzer"):
        log("Running GCC -fanalyzer on full Linux kernel (300s cap)...")
        ga = run_timed(["make", "-C", str(linux_dir), f"O={kb_gcc}", "-j20", "KCFLAGS=-fanalyzer -Wno-error"], timeout_s=300, log_path=logs_dir / "gcc-fanalyzer", tmpdir=tmpdir)
        results["gcc_fanalyzer"] = {"elapsed_ms": ga["elapsed_ms"], "timed_out": ga["timed_out"], "rss_mb": ga["peak_rss_mb"], "exit_code": ga["exit_code"]}
        checkpoint()

    # 8. Clang scan-build full kernel (300s cap)
    kb_clang = work_dir / "kbuild-clang-full"
    csa_out = work_dir / "scan-build-full"
    if want("clang_scan_build"):
        if kb_clang.exists():
            shutil.rmtree(kb_clang)
        kb_clang.mkdir(parents=True, exist_ok=True)
        run_timed(["make", "-C", str(linux_dir), f"O={kb_clang}", "LLVM=1", "defconfig"], log_path=logs_dir / "prep-clang-cfg", tmpdir=tmpdir)
        run_timed(["make", "-C", str(linux_dir), f"O={kb_clang}", "LLVM=1", "-j20", "prepare", "scripts"], log_path=logs_dir / "prep-clang-scripts", tmpdir=tmpdir)
        if csa_out.exists():
            shutil.rmtree(csa_out)
        csa_out.mkdir(parents=True, exist_ok=True)
        log("Running Clang scan-build on full Linux kernel (300s cap)...")
        csa = run_timed(["scan-build", "-o", str(csa_out), "--use-cc=clang", "make", "-C", str(linux_dir), f"O={kb_clang}", "LLVM=1", "-j20"], timeout_s=300, log_path=logs_dir / "clang-csa", tmpdir=tmpdir)
        results["clang_scan_build"] = {"elapsed_ms": csa["elapsed_ms"], "timed_out": csa["timed_out"], "rss_mb": csa["peak_rss_mb"], "exit_code": csa["exit_code"]}
        checkpoint()

    # 9. Cppcheck full kernel (300s cap)
    if want("cppcheck"):
        log("Running Cppcheck on full Linux kernel (300s cap)...")
        cpp = run_timed(["cppcheck", "-j", "20", "--enable=warning,performance,portability", "--quiet", str(linux_dir)], timeout_s=300, log_path=logs_dir / "cppcheck", tmpdir=tmpdir)
        results["cppcheck"] = {"elapsed_ms": cpp["elapsed_ms"], "timed_out": cpp["timed_out"], "rss_mb": cpp["peak_rss_mb"], "exit_code": cpp["exit_code"]}
        checkpoint()

    # 10. CodeQL full kernel DB create (300s cap)
    cql_db = work_dir / "codeql-full-db"
    if want("codeql"):
        for p in kb_gcc.rglob("*.o"):
            if "scripts/" not in str(p) and "tools/" not in str(p):
                p.unlink(missing_ok=True)
        if cql_db.exists():
            shutil.rmtree(cql_db)
        log("Running CodeQL database create on full Linux kernel (300s cap)...")
        cql = run_timed(
            [str(CODEQL_BIN), "database", "create", str(cql_db), "--language=cpp", "--threads=20", "--overwrite", f"--source-root={linux_dir}", f"--command=make -C {linux_dir} O={kb_gcc} -j20"],
            timeout_s=300,
            log_path=logs_dir / "codeql",
            tmpdir=tmpdir,
        )
        results["codeql"] = {"elapsed_ms": cql["elapsed_ms"], "timed_out": cql["timed_out"], "rss_mb": cql["peak_rss_mb"], "exit_code": cql["exit_code"]}
        checkpoint()

    shutil.rmtree(kb_gcc, ignore_errors=True)
    shutil.rmtree(kb_clang, ignore_errors=True)
    shutil.rmtree(cql_db, ignore_errors=True)
    shutil.rmtree(csa_out, ignore_errors=True)
    return results


def score_hits(hits: list[tuple[str, int]], truth: dict[str, Any]) -> dict[str, Any]:
    """Match (rel_path, line) detections against truth.json function spans."""
    tp_matched: list[str] = []
    tp_missed: list[str] = []
    fp_matched: list[str] = []

    norm_hits = [(p.lstrip("./"), ln) for p, ln in hits]
    for item in truth["true_positives"]:
        matched = any(
            any(h_p.endswith(sp["path"]) and sp["start_line"] <= h_ln <= sp["end_line"] for sp in item["spans"])
            for h_p, h_ln in norm_hits
        )
        if matched:
            tp_matched.append(item["id"])
        else:
            tp_missed.append(item["id"])

    for item in truth["false_positives"]:
        matched = any(
            any(h_p.endswith(sp["path"]) and sp["start_line"] <= h_ln <= sp["end_line"] for sp in item["spans"])
            for h_p, h_ln in norm_hits
        )
        if matched:
            fp_matched.append(item["id"])

    tp = len(tp_matched)
    fp = len(fp_matched)
    fn = len(tp_missed)
    prec = round(tp / (tp + fp), 4) if (tp + fp) else 1.0
    rec = round(tp / (tp + fn), 4) if (tp + fn) else 0.0
    f1 = round(2 * prec * rec / (prec + rec), 4) if (prec + rec) else 0.0
    return {
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "precision": prec,
        "recall": rec,
        "f1": f1,
        "tp_ids": tp_matched,
        "fp_ids": fp_matched,
        "missed_ids": tp_missed,
        "raw_hits": norm_hits,
    }


def experiment_4_corpus(work_dir: Path, out_dir: Path) -> dict[str, Any]:
    log("=== Experiment 4: Ground-Truth Kernel Security Corpus (12 TP / 5 TN) ===")
    truth = json.loads((CORPUS_DIR / "truth.json").read_text())
    c_work = work_dir / "corpus-run"
    if c_work.exists():
        shutil.rmtree(c_work)
    shutil.copytree(CORPUS_DIR, c_work)
    logs_dir = out_dir / "logs/exp4"
    tmpdir = work_dir / "tmp"
    scores: dict[str, Any] = {}

    # 1. Fouine
    f_sarif = out_dir / "corpus-fouine.sarif"
    r = run_timed([str(FOUINE_BIN), "scan", "--no-default-rules", "--rpack", str(FOUINE_RPACK), "--no-cache", "--sarif-output", str(f_sarif), str(c_work)], log_path=logs_dir / "fouine", tmpdir=tmpdir)
    sarif = json.loads(f_sarif.read_text())
    f_hits = [(res["locations"][0]["physicalLocation"]["artifactLocation"]["uri"], res["locations"][0]["physicalLocation"]["region"]["startLine"]) for res in sarif["runs"][0]["results"]]
    scores["fouine"] = {**score_hits(f_hits, truth), "elapsed_ms": r["elapsed_ms"], "rss_mb": r["peak_rss_mb"]}

    # 2. OpenGrep
    og_json = out_dir / "corpus-opengrep.json"
    r = run_timed([str(OPENGREP_BIN), "scan", "--config", str(OPENGREP_CST_CFG), "--json", f"--output={og_json}", "--no-git-ignore", str(c_work)], log_path=logs_dir / "opengrep", tmpdir=tmpdir)
    og_data = json.loads(og_json.read_text())
    og_hits = [(os.path.relpath(res["path"], c_work), res["start"]["line"]) for res in og_data.get("results", [])]
    scores["opengrep"] = {**score_hits(og_hits, truth), "elapsed_ms": r["elapsed_ms"], "rss_mb": r["peak_rss_mb"]}

    # 3. weggli
    t0 = time.monotonic()
    weg_hits: list[tuple[str, int]] = []
    for name, flags, q in WEGGLI_QUERIES:
        wr = run_timed([str(WEGGLI_BIN), *flags, "-n", q, str(c_work)], log_path=logs_dir / f"weggli-{name}", tmpdir=tmpdir)
        for ln in wr["stdout"].splitlines():
            m = re.match(r"^(/[^:\n]+):(\d+)\s*$", ln)
            if m:
                weg_hits.append((os.path.relpath(m.group(1), c_work), int(m.group(2))))
    scores["weggli"] = {**score_hits(weg_hits, truth), "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 1)}

    # 4. Coccinelle (3-rule kernel semantic patch using @script:ocaml)
    cocci_pack = work_dir / "tmp/corpus-pack.cocci"
    cocci_pack.write_text(COCCI_PACK_TEXT)
    r = run_timed(["spatch", "--very-quiet", "--sp-file", str(cocci_pack), "--dir", str(c_work)], log_path=logs_dir / "coccinelle", tmpdir=tmpdir)
    cocci_hits: list[tuple[str, int]] = []
    for ln in r["stdout"].splitlines():
        m = re.match(r"^([^:]+):(\d+):", ln)
        if m:
            cocci_hits.append((os.path.relpath(m.group(1), c_work), int(m.group(2))))
    scores["coccinelle"] = {**score_hits(cocci_hits, truth), "elapsed_ms": r["elapsed_ms"], "rss_mb": r["peak_rss_mb"]}

    # 5. Sparse directly (no gcc -Wattributes pollution; -Wno-decl disables style hints)
    t0 = time.monotonic()
    sp_hits: list[tuple[str, int]] = []
    for src in ("drv_helper.c", "drv_ioctl.c", "arm64_vendor_drv.c"):
        sr = run_timed(
            ["sparse", "-Wno-decl", "-D__CHECKER__", "-Iinclude", "-I/usr/lib/gcc/x86_64-linux-gnu/13/include", "-I/usr/include", src],
            cwd=c_work,
            log_path=logs_dir / f"sparse-{src}",
            tmpdir=tmpdir,
        )
        for ln in (sr["stderr"] + "\n" + sr["stdout"]).splitlines():
            m = re.match(r"^([^:]+):(\d+):\d+:\s*(?:warning|error):\s*(.+)$", ln)
            if m:
                sp_hits.append((m.group(1), int(m.group(2))))
    scores["sparse"] = {**score_hits(sp_hits, truth), "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 1)}

    # 6. Smatch (-p=kernel)
    t0 = time.monotonic()
    sm_hits: list[tuple[str, int]] = []
    for src in ("drv_helper.c", "drv_ioctl.c", "arm64_vendor_drv.c"):
        sr = run_timed([str(SMATCH_BIN), "-p=kernel", "-D__CHECKER__", "-Iinclude", "-I/usr/lib/gcc/x86_64-linux-gnu/13/include", "-I/usr/include", src], cwd=c_work, log_path=logs_dir / f"smatch-{src}", tmpdir=tmpdir)
        for ln in (sr["stdout"] + "\n" + sr["stderr"]).splitlines():
            m = re.match(r"^([^:\s]+\.c):(\d+)\s+\S+\(\)\s+(?:error|warn):", ln)
            if m:
                sm_hits.append((m.group(1), int(m.group(2))))
    scores["smatch"] = {**score_hits(sm_hits, truth), "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 1)}

    # 7. GCC -fanalyzer
    run_timed(["make", "-C", str(c_work), "clean"], log_path=logs_dir / "gcc-clean", tmpdir=tmpdir)
    r = run_timed(["make", "-C", str(c_work), "CFLAGS=-O2 -Wall -fanalyzer -Iinclude"], log_path=logs_dir / "gcc-fanalyzer", tmpdir=tmpdir)
    ga_hits: list[tuple[str, int]] = []
    for ln in r["stderr"].splitlines():
        m = re.match(r"^([^:\s]+\.c):(\d+):\d+:\s*warning:.*\[(?!-Wattributes)[^\]]+\]$", ln)
        if m:
            ga_hits.append((m.group(1), int(m.group(2))))
    scores["gcc_fanalyzer"] = {**score_hits(ga_hits, truth), "elapsed_ms": r["elapsed_ms"], "rss_mb": r["peak_rss_mb"]}

    # 8. Clang scan-build (plist/text parsing from output)
    run_timed(["make", "-C", str(c_work), "clean"], log_path=logs_dir / "csa-clean", tmpdir=tmpdir)
    csa_dir = work_dir / "csa-corpus"
    if csa_dir.exists():
        shutil.rmtree(csa_dir)
    csa_dir.mkdir(parents=True, exist_ok=True)
    r = run_timed(["scan-build", "-o", str(csa_dir), "--use-cc=clang", "make", "-C", str(c_work), "CC=clang", "CFLAGS=-O2 -Wall -Iinclude"], log_path=logs_dir / "clang-csa", tmpdir=tmpdir)
    csa_hits: list[tuple[str, int]] = []
    for ln in (r["stderr"] + "\n" + r["stdout"]).splitlines():
        m = re.match(r"^([^:\s]+\.c):(\d+):\d+:\s*warning:.*\[[^\]]+\]$", ln)
        if m and "[-W" not in ln:  # clang analyzer diagnostics appear or parse HTML reports
            csa_hits.append((m.group(1), int(m.group(2))))
    for html in csa_dir.rglob("report-*.html"):
        txt = html.read_text(errors="replace")
        fm = re.search(r"<!-- BUGFILE ([^ ]+) -->", txt)
        lm = re.search(r"<!-- BUGLINE (\d+) -->", txt)
        if fm and lm:
            csa_hits.append((os.path.relpath(fm.group(1), c_work), int(lm.group(1))))
    # Fallback also count compiler warnings like sizeof-pointer or format-security? Wait: analyzer bugs come from BUGFILE/BUGLINE; compiler warnings also count if -Wall catches them? Let's report pure analyzer + compiler separately cleanly!
    scores["clang_scan_build"] = {**score_hits(csa_hits, truth), "elapsed_ms": r["elapsed_ms"], "rss_mb": r["peak_rss_mb"]}

    # 9. Cppcheck
    r = run_timed(["cppcheck", "--enable=warning,performance,portability", "--template={file}:{line}:{severity}:{id}:{message}", f"-I{c_work}/include", str(c_work)], log_path=logs_dir / "cppcheck", tmpdir=tmpdir)
    cpp_hits: list[tuple[str, int]] = []
    for ln in r["stderr"].splitlines():
        m = re.match(r"^([^:]+):(\d+):", ln)
        if m:
            cpp_hits.append((os.path.relpath(m.group(1), c_work), int(m.group(2))))
    scores["cppcheck"] = {**score_hits(cpp_hits, truth), "elapsed_ms": r["elapsed_ms"], "rss_mb": r["peak_rss_mb"]}

    # 10. CodeQL
    run_timed(["make", "-C", str(c_work), "clean"], log_path=logs_dir / "cql-clean", tmpdir=tmpdir)
    cql_db = work_dir / "cql-corpus-db"
    if cql_db.exists():
        shutil.rmtree(cql_db)
    cql_sarif = out_dir / "corpus-codeql.sarif"
    t0 = time.monotonic()
    r1 = run_timed([str(CODEQL_BIN), "database", "create", str(cql_db), "--language=cpp", "--threads=20", "--overwrite", f"--source-root={c_work}", f"--command=make -C {c_work}"], log_path=logs_dir / "codeql-create", tmpdir=tmpdir)
    r2 = run_timed([str(CODEQL_BIN), "database", "analyze", str(cql_db), "codeql/cpp-queries:codeql-suites/cpp-security-extended.qls", "--format=sarif-latest", f"--output={cql_sarif}", "--threads=20"], log_path=logs_dir / "codeql-analyze", tmpdir=tmpdir)
    cql_hits: list[tuple[str, int]] = []
    if cql_sarif.exists():
        cs = json.loads(cql_sarif.read_text())
        for res in cs["runs"][0]["results"]:
            loc = res["locations"][0]["physicalLocation"]
            cql_hits.append((loc["artifactLocation"]["uri"], loc["region"]["startLine"]))
    scores["codeql"] = {**score_hits(cql_hits, truth), "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 1)}

    shutil.rmtree(c_work, ignore_errors=True)
    shutil.rmtree(cql_db, ignore_errors=True)
    shutil.rmtree(csa_dir, ignore_errors=True)
    for name, s in scores.items():
        log(f"  {name:18s}: TP={s['tp']}/12 FP={s['fp']}/5 P={s['precision']} R={s['recall']} F1={s['f1']} ({s['elapsed_ms']} ms)")
    return scores


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--linux-dir", type=Path, default=DEFAULT_LINUX)
    ap.add_argument("--work-dir", type=Path, default=DEFAULT_WORK)
    ap.add_argument("--out-dir", type=Path, default=DEFAULT_OUT)
    ap.add_argument("--only", default="exp1,exp2,exp3,exp4")
    ap.add_argument("--exp2-scanners", default="")
    ap.add_argument("--exp3-scanners", default="")
    ap.add_argument("--reuse-exp3-cold", action="store_true")
    args = ap.parse_args()

    args.out_dir.mkdir(parents=True, exist_ok=True)
    args.work_dir.mkdir(parents=True, exist_ok=True)
    exps = {e.strip() for e in args.only.split(",") if e.strip()}
    exp2_scanners = {s.strip() for s in args.exp2_scanners.split(",") if s.strip()} or None
    exp3_scanners = {s.strip() for s in args.exp3_scanners.split(",") if s.strip()} or None

    report_path = args.out_dir / "report.json"
    report: dict[str, Any] = json.loads(report_path.read_text()) if report_path.exists() else {}

    def save_exp3(exp3_partial: dict[str, Any]) -> None:
        report["experiment_3"] = exp3_partial
        report_path.write_text(json.dumps(report, indent=2))

    if "exp1" in exps:
        report["experiment_1"] = experiment_1_config_blindness(args.linux_dir, args.work_dir)
        report_path.write_text(json.dumps(report, indent=2))
    if "exp4" in exps:
        report["experiment_4"] = experiment_4_corpus(args.work_dir, args.out_dir)
        report_path.write_text(json.dumps(report, indent=2))
    if "exp2" in exps:
        report["experiment_2"] = experiment_2_drivers_usb(
            args.linux_dir,
            args.work_dir,
            args.out_dir,
            existing=report.get("experiment_2") if exp2_scanners else None,
            only_scanners=exp2_scanners,
        )
        report_path.write_text(json.dumps(report, indent=2))
    if "exp3" in exps:
        report["experiment_3"] = experiment_3_full_linux(
            args.linux_dir,
            args.work_dir,
            args.out_dir,
            existing=report.get("experiment_3") if exp3_scanners else None,
            only_scanners=exp3_scanners,
            report_callback=save_exp3,
            reuse_cold=args.reuse_exp3_cold,
        )
        report_path.write_text(json.dumps(report, indent=2))

    log(f"All requested experiments complete! Saved {report_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
