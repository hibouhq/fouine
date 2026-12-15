# Fouine Benchmark & Parity Harness

Reusable, scanner-agnostic runner ([benchmark.py](./benchmark.py)) to measure wall-clock speed, Peak RSS, rule compatibility, and potential false positives/negatives across any parameterized local directory or Git repository without committing third-party rules.

## Features

- **Parameterized target (`--target`):** Accepts any local path or Git URL (optional `--ref` and `--subdir`), builds an isolated copy with configurable `--strip-dirs` (default `vendor,node_modules,.git`) and uniform ignore handling so all scanners run over the exact same files, symmetrically excludes test paths (`*_test.go`, `*Test*.java`, `test/`, `tests/`, `testdata/`, etc.) when `opengrep` is in `--scanners` to match Opengrep's default audit scope (override with `--include-tests`), and cleans up temporary checkouts automatically.
- **On-the-fly compatible rule discovery (`--ruleset`):**
  - `opengrep-compatible` *(default)*: Clones/reuses `opengrep-rules`, auto-detects target languages, excludes unsupported clauses (`join`, `extract`, cross-language `metavariable-pattern`, etc.), compiles every rule through `fouine rules compile --namespace custom` (filtering PCRE backtracking regexes and missing-CWE rules automatically) and validates through `opengrep scan --validate`.
  - `fouine-compatible`: Runs Fouine's own Apache-2.0 YAML rules filtered for cross-engine compatibility.
  - `fouine-builtin`: Runs Fouine's full embedded rules + cross-file taint models (use when comparing against another open-source scanner; see [`docs/LICENSING-NOTES.md`](../../docs/LICENSING-NOTES.md)).
  - `custom:<dir>`: Filters any external YAML rule pack on the fly.
- **Scanner-agnostic (`--scanners`, `--custom-scanner`, `--baseline-sarif`):** Built-in runners for `fouine`, `opengrep`, and `codeql`, plus command templates (`--custom-scanner`) and offline SARIF baselines (`--baseline-sarif`) wired into `fouine bench compare` for `ADR-012` CWE-family gap diagnosis.

## Examples

Build Fouine first (`cargo build --release --bin fouine`) or pass `--fouine-bin /path/to/fouine`. Run from the `fouine` repository root:

### 1. Head-to-head vs Opengrep on any Git repo (rules discovered on the fly)
```bash
python3 scripts/bench/benchmark.py \
  --target https://github.com/moby/moby.git \
  --languages go \
  --auto-install-opengrep \
  --ruleset opengrep-compatible \
  --scanners fouine,opengrep \
  --out-dir .bench-out/moby
```

### 2. Local directory reusing an existing Opengrep binary & rules checkout
```bash
python3 scripts/bench/benchmark.py \
  --target /path/to/repo \
  --languages go \
  --ruleset opengrep-compatible \
  --scanners fouine,opengrep \
  --opengrep-bin /path/to/opengrep \
  --opengrep-rules-dir /path/to/opengrep-rules \
  --out-dir .bench-out/local
```

### 3. Compare Fouine built-in rules against an existing SARIF baseline
```bash
python3 scripts/bench/benchmark.py \
  --target /path/to/repo \
  --ruleset fouine-builtin \
  --scanners fouine \
  --baseline-sarif codeql=/path/to/codeql.sarif \
  --out-dir .bench-out/compare
```

Run `python3 scripts/bench/benchmark.py --help` for all flags (`--ref`, `--subdir`, `--custom-scanner`, `--truth`, `--scanners fouine,codeql`, etc.).
