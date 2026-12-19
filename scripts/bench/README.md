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

After that measurement, five root causes were identified and fixed in `fouine-rules` and `fouine-worker`:

1. `CompiledRulePack::from_bytes_for_engine` called `derive_min_engine_version()` twice across all rules; validation now runs once using `regex_syntax::Parser::new().parse` instead of compiling Thompson NFAs.
2. Pack loading eagerly invoked `ensure_prefilters()`, `ensure_secret_matcher()`, and `ensure_top_level_regex_index()`, defeating `OnceLock` even on warm CLI cache hits where no files are scanned.
3. `aho-corasick-1.1.5`'s `Remapper::remap` (`util/remapper.rs`) executes an `O(S²/M)` permutation-cycle inversion loop when shuffling shared-prefix non-match states across thousands of match states (both `ContiguousNFA` and `NoncontiguousNFA` exhibited the `~4×` jump between 10k and 20k `"probeN"` literals). `PrefilterIndex`, `IndexedPrefilter`, and `RegexGate` now use linear-time `FlatAtomAutomaton` (2-level dense lookup for depths 0–1 plus BFS-ordered sorted sparse edges and dictionary suffix links).
4. Post-prefilter matching linearly scanned all rules with `BTreeSet<RuleId>::contains` per file instead of indexing directly via borrowed `LiteralFormulaRef` and `IndexedPrefilter` candidate indices.
5. Every scan eagerly built `pack.ast_rule_meta()` (20k `BTreeMap` entries), `pack.known_rule_ids_ref()` (20k `BTreeSet` entries), and `rule_index_cache`. `contains_rule_id` / `rule_by_id` now binary-search sorted `CompiledRule` slices with zero allocations, `known_rule_ids_ref()` is called lazily only when suppressions/ignores/extraction/IaC need it, and `fouine-worker` uses per-match `ast_rule_meta_for_ids`.

An unoptimized **debug** probe (5 runs, 50 files, `target/debug/fouine`, SHA-256 `42041bb758d6b22ae7166a5b90fbf9dbe6415f683cdd707ebd9b2f7ba19daeef`) confirmed linear scaling across cold, warm, and LSP paths after these fixes:

| Rules | Cold wall median / p95 ms | Warm wall median / p95 ms | Cold / warm peak RSS MiB | Edit median / p95 ms |
|---:|---:|---:|---:|---:|
| 1,000 | 31.2 / 37.7 | 31.8 / 33.8 | 27.4 / 26.0 | 0.54 / 0.79 |
| 10,000 | 204.5 / 214.4 | 194.7 / 202.5 | 40.7 / 38.9 | 2.35 / 4.73 |
| 20,000 | 415.8 / 431.1 | 393.2 / 402.9 | 56.0 / 54.0 | 3.20 / 6.62 |

From 10k to 20k rules, debug cold median dropped from `436.5 -> 1,186.2 ms` (`2.72x`, pre-`FlatAtomAutomaton` SHA-256 `f5f1094f77b7ec8a5bf10cba75513c6cd8db279d7e854d1ccc20a25cfc6d534c`) to `204.5 -> 415.8 ms` (`2.03x`), warm scaled `2.02x`, and the cold-vs-warm delta at 20k shrank from `779.4 ms` to `22.7 ms`. A fresh 30-run **release** measurement on dedicated hardware is still needed to replace the release baseline table above.

## Offline holdout scoring

Run `fouine bench score --labels labels.json --labels-sha256 DIGEST --observations candidate.json --observations baseline.json`. Pin the reviewed labels digest independently before collecting observations. Each file has a 32 MiB limit.

- Labels contain `corpus`, `label_reviewer`, `approvals` and `cases`. Use the [typed records](../../crates/fouine-bench/src/lib.rs) for provenance, comparison approvals and cases. Each target and rule pair must be unique. Use location-qualified target identifiers for repeated instances.
- Each observations file contains `tool`, `binary_sha256`, `archive_sha256`, `labels_sha256` and `rows`. A row is `[target, rule_id, {"detected":false,"skipped_or_timed_out":true,"duplicate_count":0}]`. Supply exactly one per label. Skipped positives count as misses.
- The [scorer and fixture](../../crates/fouine-bench/src/holdout.rs) require a matching approval for the internal-ci channel and corpus license. Scores include per-family Wilson intervals. Reviewers must verify independence, actual executable and archive digests, and observation provenance outside this offline scorer. It reads reported digests and never launches a comparison tool.
