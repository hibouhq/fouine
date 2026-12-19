"""Linux release-binary capacity probe. Synthetic Go workspace, no external tools."""
import argparse
import hashlib
import json
import math
import os
from pathlib import Path
import statistics
import subprocess
import tempfile
import time


def binary_digest(binary):
    with binary.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def summarize(samples):
    return {"median": statistics.median(samples),
            "p95": sorted(samples)[math.ceil(.95 * len(samples)) - 1]}


def edits(command, root, source, runs, count):
    def send(method, params, **extra):
        data = json.dumps(dict(jsonrpc="2.0", method=method, params=params, **extra)).encode()
        proc.stdin.write(f"Content-Length: {len(data)}\r\n\r\n".encode() + data)
        proc.stdin.flush()

    def receive():
        size = 0
        while (line := proc.stdout.readline()) != b"\r\n":
            if not line:
                raise RuntimeError("LSP closed stdout")
            if line.lower().startswith(b"content-length:"):
                size = int(line.split(b":")[1])
        return json.loads(proc.stdout.read(size))

    proc = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    try:
        send("initialize", {"rootUri": root.as_uri(), "capabilities": {}}, id=1)
        while (reply := receive()).get("id") != 1:
            pass
        if "error" in reply:
            raise RuntimeError(reply["error"])
        if reply["result"]["capabilities"]["experimental"]["fouine"]["ruleCount"] != count:
            raise RuntimeError("loaded rule count mismatch")
        send("initialized", {})
        for _ in range(2):
            while receive().get("method") != "fouine/statusChanged":
                pass
        times = []
        uri = (root / "main.go").as_uri()
        for i in range(runs + 1):
            doc = {"uri": uri, "version": i + 1}
            text = source if i % 2 == 0 else source.replace("probe0()", "safe()")
            start = time.monotonic_ns()
            if i:
                send("textDocument/didChange", {"textDocument": doc, "contentChanges": [{"text": text}]})
            else:
                send("textDocument/didOpen", {"textDocument": dict(doc, languageId="go", text=text)})
            while True:
                msg = receive()
                params = msg.get("params", {})
                if msg.get("method") == "textDocument/publishDiagnostics" and params.get("uri") == uri:
                    break
            if i:
                times.append((time.monotonic_ns() - start) / 1e6)
            expected = [] if i % 2 else ["benchmark/check-0"]
            if [d["code"] for d in params["diagnostics"]] != expected:
                raise RuntimeError(f"unexpected diagnostics on edit {i}: {params}")
        return summarize(times)
    finally:
        proc.kill()
        proc.wait()


def measure(binary, count, runs, files, temp):
    rules, root = temp / "rules", temp / "workspace"
    rules.mkdir()
    root.mkdir()
    source = "package probe\nfunc entry() { probe0() }\n"
    (root / "main.go").write_text(source)
    for i in range(1, files):
        (root / f"source{i}.go").write_text(f"package probe\nfunc entry{i}() {{ safe() }}\n")
    pack = temp / "probe.rpack"
    for start in range(0, count, 1000):
        (rules / f"probe-{start}.yaml").write_text("rules: " + json.dumps([
            dict(id=f"check-{i}", languages=["go"], severity="WARNING", concern="maintainability",
                 message="Capacity probe", pattern=f"probe{i}()")
            for i in range(start, min(start + 1000, count))
        ]))
    subprocess.run([binary, "rules", "compile", rules, "--namespace", "benchmark",
                    "--bundle-version", "1.0.0", "-o", pack], check=True, stdout=subprocess.DEVNULL)
    cache = temp / "cache"
    sarif = temp / "scan.sarif"
    common = ["--rpack", pack, "--cache-dir", cache]
    report = {"rules": count, "files": files, "runs": runs, "pack_bytes": pack.stat().st_size,
              "binary_sha256": binary_digest(binary)}
    expected = None
    for mode in ("cold", "warm"):
        wall, cpu, rss = [], [], []
        for iteration in range(runs + 1):
            sarif.unlink(missing_ok=True)
            command = [binary, "scan", root, "--no-repo-rules", "--no-repo-ignore", *common,
                       "--sarif-output", sarif, "-j", "1"]
            if mode == "cold":
                command.append("--no-cache")
            start = time.monotonic_ns()
            with subprocess.Popen(command, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE) as proc:
                errors = proc.stderr.read()
                _, status, usage = os.wait4(proc.pid, 0)
                proc.returncode = os.waitstatus_to_exitcode(status)
                if proc.returncode not in (0, 1) or not sarif.exists():
                    raise RuntimeError(errors.decode())
            elapsed = (time.monotonic_ns() - start) / 1e6
            results = json.loads(sarif.read_bytes())["runs"][0]["results"]
            keys = [(r["ruleId"], r["locations"]) for r in results]
            if len(keys) != 1 or keys[0][0] != "benchmark/check-0" or (expected is not None and keys != expected):
                raise RuntimeError(f"result drift: {keys}")
            expected = keys
            if iteration:
                wall.append(elapsed)
                cpu.append(1000 * (usage.ru_utime + usage.ru_stime))
                rss.append(usage.ru_maxrss)
        report[mode] = dict(wall_ms=summarize(wall), cpu_ms=summarize(cpu),
                            peak_kib=max(rss), files_per_second=1000 * files / statistics.median(wall))
    report["cache_bytes"] = sum(p.stat().st_size for p in cache.rglob("*") if p.is_file())
    report["edit_ms"] = edits([binary, "lsp", "--stdio", "--workspace", root, *common],
                              root, source, runs, count)
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, default=Path("target/release/fouine"))
    parser.add_argument("--runs", type=int, default=30)
    parser.add_argument("--files", type=int, default=100)
    parser.add_argument("--counts", type=int, nargs="+", default=[1000, 10000, 20000])
    args = parser.parse_args()
    if min(args.runs, args.files, *args.counts) < 1:
        parser.error("positive counts required")
    for count in args.counts:
        with tempfile.TemporaryDirectory() as name:
            print(json.dumps(measure(args.binary.resolve(), count, args.runs, args.files, Path(name))), flush=True)
