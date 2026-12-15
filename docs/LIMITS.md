# Known limits, verification queue, and non-goals

This document exists to hit hard static-analysis walls on paper before writing code
against them. Every performance or recall target in
[ADR-001](adr/001-compositional-sast-and-iac-engine.md) is an engineering budget to be
measured against the queue in §2, never claimed as achieved until a benchmark fixture
backs it.

---

## 1. Hard walls

These are fundamental properties of static analysis and infrastructure languages. The
architecture absorbs them explicitly rather than pretending they do not exist.

| Wall | Consequence for the design |
|---|---|
| **Rice's theorem: no static taint engine is simultaneously sound, complete, and fast without executing the program** | Summary design chooses a deliberate point: **bounded access paths (`k ≤ 4`), flow-sensitive CFG within functions, context-sensitive via compositional summaries across functions, path-insensitive branch joins** (with lightweight `if x != null` / guard refinement only for registered sanitizer patterns). |
| **Source-only analysis (`no-build` default) sees syntax and project source files, not third-party `.jar` / crate / `node_modules` bodies or generated code** | External library calls have no source body in the checkout. Transfer behavior for standard libraries and frameworks (Spring, Jakarta, JDBC, `net/http`, `sqlx`, `axum`, Express, Prisma, Node `child_process`) comes from **explicit, versioned framework taint models**; unknown external methods apply a documented conservative propagation rule (`tainted receiver/arg → tainted return` only when configured by rule strictness) rather than silently dropping or tainting everything. Optional `SCIP` import refines types when CI runs a build. |
| **Java dynamic dispatch, reflection, annotations, and Spring / CDI dependency injection hide concrete call edges** | Resolving calls by bare method name (like `Foxguard`) explodes into false positives on `execute()`/`save()`/`get()`, while ignoring interfaces misses `UserRepository` → `UserRepositoryImpl`. Stage 2 must build a **project-wide package + import + class/interface hierarchy + DI-bean index**, and record the resolved target set in the caller's summary key (`max_dispatch_targets`, e.g. `≤ 16`; above cap, mark edge `megamorphic` and avoid quadratic summary blowup). Reflection (`Class.forName`, `Method.invoke`) is flagged as a sink/uncertainty rather than resolved magically. |
| **Rust macros (`macro_rules!`, proc-macros like `sqlx::query!`, `#[tokio::main]`, `derive`) are opaque to `tree-sitter` before `rustc` expansion** | `tree-sitter-rust` sees token trees inside macro invocations (`foo!(...)`), not expanded AST. Stage 1 includes a **token-tree heuristic scanner + built-in macro models** for high-value macros (`format!`, `println!`, `vec!`, `sqlx::query!`, `tracing::*`, `anyhow!`), and records unmodeled proc-macro bodies as partial flow boundaries rather than running `cargo check` by default. |
| **JavaScript / TypeScript dynamic property access (`obj[key]`), higher-order callbacks, `Promise` chains, and destructuring** | `FlowIR` models lexical closures (1-level capture bindings), `async`/`await` as linear flow edges, object/array destructuring slots, and common array combinators (`.map`, `.filter`, `.forEach`). Computed dynamic keys (`obj[arbitraryExpr]`) collapse field sensitivity on `obj` to whole-object taint. |
| **Unbounded function summaries cause super-linear blowup in deep call graphs** | If a summary recorded every concrete caller trace, cache keys would change on every line-number edit in a callee (**destroying early cutoff!**). **Crucial separation:** the *transfer summary* hashed for early cutoff contains **only relative parameter/return/sink transfer facts** (line-number-independent!), while concrete witness locations inside a function are stored alongside in `UnitFacts` and stitched lazily only when a `Source → Sink` pair actually fires! |
| **Helm templates are Turing-ish Go `text/template` + Sprig + `tpl` dynamic string evaluation + cluster `lookup`** | `lookup` queries a live Kubernetes API server and **must return empty (`{}`) deterministically** in offline static scans (matching `helm template --dry-run=client`). Dynamic `tpl` strings can nest; recursion/expansion fuel must be strictly bounded (`max_tpl_depth = 8`, `max_rendered_bytes = 16 MiB`) so a pathological chart cannot hang a worker or LSP. |
| **Terraform `count`, `for_each`, `dynamic` blocks, and remote registry modules (`registry.terraform.io/...`)** | Local relative modules (`./modules/vpc`) resolve directly in the repo graph; unvendored remote modules without `.terraform/modules` emit a structured `fouine.boundary.external_module_unresolved` notification ([ADR-010 §4](adr/010-sarif-contract-and-hibou-presence-proofs.md)), paired with a Hibou `internal/sarif` update so `main.tf` stays `covered` while the unvendored module boundary is surfaced honestly rather than silently assumed safe. |
| **A corrupted or poisoned remote cache turns a scanner into a blindfold** | PRs, forks, and developer workstations **never** get write credentials to the shared CI CAS. Every CAS blob is content-addressed by `BLAKE3` and verified on read (`BLAKE3(payload) == key`); `CacheManifest`s written by default-branch CI carry HMAC/cosign provenance bound to `(repo, engine_digest, rulepack_digest)`. |

---

## 2. Verification queue (measure before claiming)

Ordered by architectural risk. Each item requires a reproducible benchmark or differential
fixture before its corresponding ADR transitions from `Proposed` to `Accepted`.

| ID | Claim / Budget to verify | Why it matters | How to measure |
|---|---|---|---|
| **V1** | **Line-independent summary hashing achieves ≥ 85% early-cutoff rate** on real commits in a large Java repository | If routine method edits change summary hashes > 50% of the time, reverse-cone invalidation cascades and local/IDE rechecks slow down | Replay 100 consecutive real commits on a ≥ 500k–2M LOC OSS Java repo (e.g., Elasticsearch, Kafka, Spring Boot, or DBeaver); measure `% modified files whose summary hash is unchanged` and `% total SCCs recomputed per commit` |
| **V2** | **Cold 2M-LOC Java scan completes in < 45 s on 8–16 cores (< 20 s across 4 distributed workers)** with peak RSS < 2.5 GB per worker | Proves we beat OpenGrep (`v2.1.0` `--enable-interfile`) by an order of magnitude on memory and wall clock | Benchmark `fouine scan` vs `opengrep scan --enable-interfile` on the same 2M-LOC corpus and equivalent taint ruleset |
| **V3** | **Warm local pre-push / PR scan completes in < 2 s p95** on a 2M-LOC repo with 1–10 changed files | Core promise of `hibou scan --local` before `git push` | Measure cold-OS-page-cache + warm-CAS run latency and HTTP batch round-trips against S3/SeaweedFS |
| **V4** | **IDE live recheck latency:** `< 15 ms` p95 for file-local AST/intra-taint on `didChange`, and `< 150 ms` p95 (`< 30 ms` on early cutoff) for cross-file recheck on `didSave` | Determines whether `fouine lsp` feels instantaneous like `rust-analyzer`/`oxlint` or sluggish | Automated LSP replay harness typing 50 realistic edits into a 2M-LOC workspace |
| **V5** | **Bit-for-bit determinism across thread counts and sharded workers** | Non-negotiable requirement for Hibou snapshot diffs ([Hibou ADR-016](https://github.com/hibouhq/hibou/blob/main/docs/adr/016-snapshot-comparison.md), [ADR-034](https://github.com/hibouhq/hibou/blob/main/docs/adr/034-absence-is-not-resolution.md)) | Property/CI test asserting `SHA256(sarif(j=1, cold)) == SHA256(sarif(j=16, warm)) == SHA256(sarif(workers=4))` |
| **V6** | **Incremental equivalence (`incremental == full`)** across edits to sources, intermediate helpers, sanitizers, interfaces, deleted/renamed files, `values.yaml`, and `.tfvars` | Unlocks [Hibou ADR-036](https://github.com/hibouhq/hibou/blob/main/docs/adr/036-automatic-scan-planning-and-verification.md) Rollout Steps 3–4 without false fixes or missed flows | Mutation fuzzing harness: apply random AST/file mutations `C0 → C1`, assert `scan_incremental(C0_cache, C1) == scan_cold(C1)` on 1,000 mutation sequences! |
| **V7** | **OpenGrep YAML compiler parity:** load ≥ 95% of declarative AST + taint rules and match annotated `// ruleid:` / `// ok:` fixtures at ≥ 92% recall/precision parity | Validates that rule compatibility works in behavior, not merely YAML syntax parsing | Differential test runner against OpenGrep's test suite (`// ruleid:` / `// todoruleid:` / `// ok:`) |
| **V8** | **Java virtual/interface & Spring DI call resolution recall vs precision** without bytecode compilation | Determines how close source-level Java taint gets to SpotBugs + FSB / CodeQL on enterprise Spring apps | Benchmark on OWASP BenchmarkJava + Juliette CWE subset + multi-module Spring microservice fixture; compare with and without optional `SCIP` index |
| **V9** | **Rust `FlowIR` taint recall** across `?`, closures, `async`, traits, and `sqlx`/`axum`/`Command` sinks | Neither Sighthound nor Foxguard supports Rust taint; proves Rust is truly Tier-1 | Curated Rust web/CLI vulnerability corpus (SQLi, SSRF, command injection, path traversal, deserialization) + [`hibou-sample-project/rust`](https://github.com/hibouhq/hibou-sample-project/tree/main/rust) |
| **V10** | **Span-preserving Helm template evaluator fidelity** across Hibou's [`chart/hibou`](https://github.com/hibouhq/hibou/tree/main/chart/hibou) and top 30 Bitnami/ArtifactHub charts | If our custom Go-template + Sprig subset fails to render real charts, Helm scanning degrades to partial skips | Compare rendered YAML AST against `helm template` output on 30 real-world charts, and verify findings carry exact `(templates/x.yaml:line, values.yaml:line)` dual locations |
| **V11** | **Remote CAS manifest & blob transfer overhead** | A 2M-LOC repo has ~180k methods; 180k individual HTTP `GET`s would take minutes! | Verify packed/chunked CAS blobs (content-defined or SCC-batched zstd packs + HTTP range/batch fetch) keep PR cache hydration under `< 10 MB` and `< 500 ms` |
| **V12** | **Aho-Corasick prefilter soundness** | Extracting literal requirements wrongly from `pattern-either`, metavariables, or implicit aliases causes silent false negatives | Formal/property test of literal-extractor monotonicity: for every compiled rule, if `matches_ast(rule, file)` is true, `prefilter(rule, file)` **must** be true |
| **V13** | **Hard `--max-memory` & cgroup v2 enforcement preserves bit-for-bit identical SARIF** | Ensures low-memory CI pods (`512M`–`2G`) spill to disk and throttle threads rather than OOMing (`exit 137`) or silently dropping findings like SonarQube | Run the 2M-LOC corpus inside a `memory.max = 768M, cpu.max = 2` cgroup container and assert zero OOM + `SHA256(sarif)` equals an unconstrained 16-core / 16-GiB run |
| **V14** | **Chained-call ANF lowering & multi-argument sink parity across all Tier-1 frontends (`ADR-015 P0`)** — *Verified (2026-12-10; `ADR-016`: `94` / `99` / `42` after removing duplicate `FJ611`)* | Dropping call receivers or breaking after the first non-constant arg causes silent false negatives on idiomatic code (`exec.Command(...).CombinedOutput()`, `db.Query(...).Scan(...)`, `exec.Command(shell, "-c", tainted)`) | Verified by `adr015_p0_anf_chained_sinks_scan_all_args_and_go_multi_return` and full `gate6` corpus (`94` verified rules, `99` positive / `42` negative assertions, `0` failures) |
| **V15** | **Closure sinks, struct/DTO field isolation, negated early-return guards, and Go structural interface dispatch (`ADR-015 P1–P2`)** — *Verified (2026-12-10)* | Real enterprise code passes taint through goroutines/callbacks, DTO fields, early-return allowlist guards, and Go interfaces; misses or over-taint here dominate real-world FN/FP rates | Verified by `adr015_p1_closures_field_isolation_negated_guards_and_sibling_sinks`, `adr015_p2_structural_interfaces_receiver_types_4way_propagators_and_scalars`, and `adr015_p4_cross_file_tier1_languages_tier2_ruby_and_rpack_min_engine_version` |
| **V16** | **Measured per-CWE recall & precision on labelled suites (`ADR-012`, `ADR-015 P3`)** — *In-repo OWASP Top 10 suite verified (`16/16` recall, `0/10` FP); external 2,740-case BenchmarkJava run ongoing* | Detection claims must be backed by empirical numbers, not rule counts. No commercial scanner is run or measured for this budget ([licensing notes](LICENSING-NOTES.md)) | Verified in CI via `adr015_p3_owasp_top10_precision_recall_benchmark` (`fouine_bench::compare_observations`); next step is running `fouine bench compare` on external OWASP BenchmarkJava (2,740 cases), Juliet CWE subset, and SecBench.js, scored against each suite's own ground truth |

---

## 3. Resolved design questions

All four initial architecture questions are now settled in their respective ADRs:

1. ~~**Project & ruleset licensing**~~ — **Resolved in
   [ADR-013](adr/013-licensing-supply-chain-and-roadmap.md):** **`MPL-2.0`**
   ([`LICENSE`](../LICENSE)) for `fouine` engine crates and binaries + **`Apache-2.0`**
   ([`rules/LICENSE`](../rules/LICENSE)) for `fouine-rules`, framework taint models, and
   SARIF/schema contracts; DCO sign-off (no CLA) and **zero open-core gating**.
2. ~~**Remote CAS protocol and backend modes**~~ — **Resolved in
   [ADR-006](adr/006-merkle-packfile-cache-and-distributed-workers.md):** zstd seekable
   `.fpack` packfiles + signed `CacheManifest`, zero presigned S3 URLs, supporting both
   **Option A (`hibou://` HTTPS streaming proxy)** and **Option B (`https://` Artifactory /
   Nexus / OCI with read-only dev/agent ACLs)**.
3. ~~**LSP hosting topology with `hibou lsp`**~~ — **Resolved in
   [ADR-009](adr/009-incremental-salsa-lsp-and-ide-integration.md):** `hibou lsp`
   supervises `fouine lsp` as a child process for `hibou-ide` (merging server triage with
   live diagnostics), while `fouine lsp --stdio` also runs standalone in any editor.
4. ~~**`oxc` vs `tree-sitter-typescript` for JS/TS**~~ — **Resolved in
   [ADR-003](adr/003-unified-facts-flow-ir-and-lowering.md):** `tree-sitter-typescript` /
   `tsx` is used for Stage 1 CST matching so OpenGrep pattern compilation remains 100%
   uniform across all languages.

---

## 4. Non-goals

- **Not a findings management platform, dashboard, VEX database, or PR gate.** That is
  **Hibou**. `fouine` produces deterministic SARIF 2.1.0, code flows, suppressions, and
  coverage proofs; Hibou owns snapshots, triage, VEX, gates, releases, and CRA impact.
- **Not a dependency/SCA vulnerability or secret scanner.** Hibou already runs
  in-process dependency inventory (`osv-scalibr` + OSV/Trivy/CVE5) and dedicated secret
  scanning (`Gitleaks` + `Betterleaks`). Duplicating SCA/secrets (as `Foxguard` does)
  would waste maintenance budget and double-count findings ([`internal/sarif/parser.go`](https://github.com/hibouhq/hibou/blob/main/internal/sarif/parser.go)).
- **Not an LLM wrapper or probabilistic AI auditor.** Taint flows, cache hits, and
  findings must be **100% deterministic, explainable, and bit-for-bit reproducible**
  without API keys or model calls. AI agents consume `fouine` via Hibou's MCP/LSP
  surfaces rather than sitting inside the scan loop.
- **Not a compiler replacement.** It will not re-implement `rustc`'s borrow checker,
  `javac`'s full generic type solver, or execute untrusted repository build scripts
  (`pom.xml` plugins, `build.rs`, `postinstall`, Terraform providers).
