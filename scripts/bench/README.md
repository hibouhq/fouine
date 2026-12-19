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

## Synthetic capacity probe

Run `timeout 600 python3 -B scripts/bench/capacity.py --files 1000` from the Fouine root on Linux with Python 3.11+. The probe creates 1,000-rule YAML shards in a temporary directory, compiles each pack, then runs one discarded warmup and 30 measured scans per mode. Each CLI sample starts a process with `-j 1`. Cold disables the Fouine cache. Warm reuses it. The OS page cache is uncontrolled. The LSP sample measures full-text edits until diagnostics arrive, alternating between one match and zero. The probe checks the active rule count, SARIF locations and diagnostic transitions.

### Local observations, 2026-12-19

Pre-existing release build SHA-256 `39b16f84d6dc22f377aa9149509b9203a2acc200e5bd062d2ca775dff8fb4e94`. This predates the current changes. The workspace contained 1,000 tiny Go files. The structural rules share a template and only one matches. These highly compressible inputs measure scale overhead. They cannot establish production artifact sizes or a release gate on dedicated hardware.

| Rules | Pack bytes | Cache bytes | Cold / warm wall p95 ms | Cold / warm CPU median ms | Cold / warm files/s | Cold / warm max RSS KiB | Edit p95 ms |
|---:|---:|---:|---:|---:|---:|---:|---:|
| 1,000 | 4,405 | 86,884 | 25.4 / 21.9 | 59.5 / 41.4 | 61,618 / 66,102 | 19,640 / 19,640 | 0.37 |
| 10,000 | 37,162 | 86,954 | 90.9 / 90.2 | 104.3 / 102.4 | 12,271 / 12,499 | 31,484 / 30,600 | 1.95 |
| 20,000 | 72,623 | 87,135 | 272.6 / 249.5 | 262.3 / 240.2 | 4,346 / 4,548 | 51,716 / 50,408 | 3.13 |

Files/s uses median wall time. CPU and maximum resident memory come from Linux wait4 per CLI process. Startup and pack loading remain in the measurement. Doubling from 10k to 20k nearly tripled cold p95. Profile pack activation and process startup separately before extrapolating.

After that measurement, four root causes were identified and fixed in `fouine-rules`:

1. `CompiledRulePack::from_bytes` called `derive_min_engine_version()` twice across all rules.
2. Pack loading eagerly invoked `ensure_prefilters()`, `ensure_secret_matcher()`, and `ensure_top_level_regex_index()`, defeating `OnceLock` even on warm CLI cache hits where no files are scanned.
3. `AhoCorasick::builder()` used `Auto`, triggering DFA transition-table construction above 10k literals (`ContiguousNFA` is now selected at `>= 4,096` literals).
4. Post-prefilter matching linearly scanned all rules with `BTreeSet<RuleId>::contains` per file instead of indexing directly via `IndexedPrefilter` candidate indices.

An unoptimized **debug** probe (5 runs, 50 files, `target/debug/fouine`, SHA-256 `5a193b8344f8362a4c5bb1dfd4de84db12bf11553c99271b293166b64725770a`) confirmed linear warm and LSP scaling after the fix — warm median `209.4 -> 409.1 ms` (`1.95x`, `41.1 -> 56.5 MiB` RSS) and LSP edit median `1.90 -> 3.35 ms` (`1.76x`) from 10k to 20k rules, while cold debug median was `429.8 -> 1,171.3 ms` (`2.72x`, `45.4 -> 64.3 MiB` RSS). A fresh 30-run **release** measurement on dedicated hardware is still needed to replace the baseline table above.

## Offline holdout scoring

Run `fouine bench score --labels labels.json --labels-sha256 DIGEST --observations candidate.json --observations baseline.json`. Pin the reviewed labels digest independently before collecting observations. Each file has a 32 MiB limit.

- Labels contain `corpus`, `label_reviewer`, `approvals` and `cases`. Use the [typed records](../../crates/fouine-bench/src/lib.rs) for provenance, comparison approvals and cases. Each target and rule pair must be unique. Use location-qualified target identifiers for repeated instances.
- Each observations file contains `tool`, `binary_sha256`, `archive_sha256`, `labels_sha256` and `rows`. A row is `[target, rule_id, {"detected":false,"skipped_or_timed_out":true,"duplicate_count":0}]`. Supply exactly one per label. Skipped positives count as misses.
- The [scorer and fixture](../../crates/fouine-bench/src/holdout.rs) require a matching approval for the internal-ci channel and corpus license. Scores include per-family Wilson intervals. Reviewers must verify independence, actual executable and archive digests, and observation provenance outside this offline scorer. It reads reported digests and never launches a comparison tool.
