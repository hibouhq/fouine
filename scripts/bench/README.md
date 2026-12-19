# Fouine benchmark harness

`benchmark.py` measures a local Fouine scan using the built-in rules by default.
It can also build a compatible subset of the first-party rules. Results include
elapsed time and peak RSS. The target may be a local directory or a Git URL;
check its license before using a repository as a corpus.

```bash
python3 scripts/bench/benchmark.py \
  --target /path/to/authorized/repository \
  --fouine-bin /path/to/fouine \
  --ruleset fouine-builtin --scanners fouine \
  --out-dir /path/to/results
```

Each invocation has its own temporary directory under `--work-dir`. Use
`--keep-target` to retain that directory. A failed scan or warmup, malformed
SARIF, or differing sets of (path, line, rule ID) fail the benchmark.
This check does not compare evidence, fingerprints or duplicate counts.

External scanners, SARIF baselines, custom commands and imported rules are
disabled in this legacy script: it does not yet enforce a
`ComparisonApprovalRecord`. In particular, it must not download or transform
third-party rules. Do not treat its results as the fixed-hardware, 30-run
release or independently labeled holdout evidence required by ADR-021.
