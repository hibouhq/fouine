# ADR-011: Verification, mutation-equivalence fuzzing, and soundness proofs (proving `fouine` code is valid)

## Status

Proposed (2026-12-07; amended 2026-12-11 by [ADR-016](016-rule-identity-naming-spec-and-unified-suppressions.md)). Governs every crate and rule in `hibouhq/fouine`.

## Context

A security scanner whose cache silently serves stale clean verdicts, whose prefilter
drops valid matches, whose multithreaded scheduler changes findings between runs, or
whose parser panics on malformed syntax is **worse than having no scanner**: it produces
false confidence and corrupts Hibou's snapshot history ([Hibou ADR-034](https://github.com/hibouhq/hibou/blob/main/docs/adr/034-absence-is-not-resolution.md)).

Because `fouine` will be built rapidly (including AI-assisted implementation), unit tests
written alongside each module are **not sufficient proof** — unit tests share the author's
blind spots. We need **automated, adversarial, oracle-backed verification gates** built
*before* scaling language and IaC lowerers, so any invalid code fails CI immediately.

## Decision

Every pull request in `hibouhq/fouine` must pass **seven automated verification gates**
(`cargo xtask verify`). No crate or frontend transitions from prototype to supported
until all seven gates run green on it.

```text
  PR / Generated Code
   ├─► Gate 1: Static Architecture, Unsafe & No-HashMap/Clock Gate (`fouine-arch-test`)
   ├─► Gate 2: 4-Way Schedule & Memory-Pressure Bit-Identity Matrix (SHA-256 SARIF ==)
   ├─► Gate 3: Incremental Cache Soundness Mutation Fuzzer (`incremental(S0→S1) == cold(S1)`)
   ├─► Gate 4: Prefilter Monotonicity Oracle (`scan(prefilter=on) == scan(prefilter=off)`)
   ├─► Gate 5: End-to-End Hibou Go Ingestion & Presence Contract Test (`internal/sarif` + `presence`)
   ├─► Gate 6: Ground-Truth CWE & Helm/OpenGrep Differential Corpus (`// ruleid:` + `helm template`)
   └─► Gate 7: Continuous Adversarial Fuzzing (`cargo-fuzz`: zero panics, zero OOMs, fuel bounds)
```

---

### Gate 1 — Compile-Time Architecture & Determinism Audit (`fouine-arch-test`)

- **What it proves:** Structural impossibility of upward crate imports, `HashMap`
  ordering bugs, unseeded hashers, wall-clock dependence, or unauthorized `unsafe`.
- **Mechanism:**
  1. `cargo clippy --workspace --all-targets -- -D warnings` with `disallowed-types` and
     `disallowed-methods` (`HashMap`, `HashSet`, `RandomState`, `DefaultHasher`,
     `SystemTime::now`, `Instant::now` in L1/L2/`fouine-sarif`).
  2. `fouine-arch-test` parses `cargo metadata` + Rust source ASTs to enforce the
     [ADR-002](002-workspace-architecture-and-determinism.md) inward crate DAG, verifies
     that non-test Rust code under `crates/*` defines **zero hardcoded security rules**
     (matching `^H-[A-Z][A-Z0-9]{1,7}-\d{3,4}$` or any compiled rule ID in `rules/**`,
     excluding engine meta-diagnostic `H-META-001`; [ADR-014 §2.4](014-zero-hardcoded-rules-and-decoupled-rpack-distribution.md),
     [ADR-016 §7](016-rule-identity-naming-spec-and-unified-suppressions.md)),
     and verifies that injecting a synthetic forbidden edge causes `fouine-arch-test` to
     **fail** (a guard test that cannot fail is decoration).

---

### Gate 2 — Multi-Schedule & Low-Memory Bit-Identity Matrix

- **What it proves:** The **Golden Determinism Invariant** ([ADR-005](005-work-stealing-scheduler-and-resource-budgets.md)) —
  thread count, OS line endings, cache warmth, distributed sharding, and aggressive
  memory spilling **never** alter a single byte of SARIF output.
- **Mechanism:** Runs the polyglot integration corpus (Code + IaC, cyclic SCCs, multi-hop
  witness tie-breaks, fuel-limit triggers, CRLF-converted clone) across **five**
  executions and asserts **exact `SHA-256` equality** of the emitted SARIF files:
  1. `fouine scan -j 1 --max-memory 512M --no-cache` *(single-threaded, forced spill)*
  2. `fouine scan -j 8 --max-memory 4G --no-cache` *(parallel work-stealing, cold)*
  3. `fouine scan -j 8 --max-memory 4G` *(100% warm local CAS hit)*
  4. `fouine worker --shard 0/3` + `1/3` + `2/3` + merge *(distributed sharding)*
  5. CRLF (`\r\n`) checkout vs LF (`\n`) checkout *(Windows/Linux digest & span parity)*

---

### Gate 3 — Incremental Cache Soundness Mutation Fuzzer (`Oracle: Cold Full Scan`)

- **What it proves:** Early cutoff, reverse-SCC-cone invalidation, interface/DI hierarchy
  updates, and Helm/Terraform overlay invalidation have **zero stale-cache false
  negatives and zero ghost false positives** ([LIMITS `V6`](../LIMITS.md)).
- **Why this works so well:** We have a **perfect mathematical oracle** — `fouine scan`
  with `--no-cache` (a fresh cold full scan of state `S_1`)!
- **Mechanism (`proptest` stateful workspace mutator, ≥ 1,000 sequences in CI, 50,000+
  nightly):**
  Starting from multi-file polyglot seed workspaces `S_0` (Java Spring + interfaces +
  MyBatis XML, Go multi-package, Rust workspace, TS monorepo, Helm chart with subcharts +
  `values-prod.yaml`, Terraform root + child modules), the mutator applies random valid
  chains of edits `S_0 → S_1 → S_2 → S_3`:
  - Insert/delete blank lines & comments above methods *(asserts `early_cutoff == true`
    AND identical SARIF)*;
  - Remove or add a sanitizer inside a 3-hop callee;
  - Add a new `class EvilRepo implements UserRepo` in a *different* package;
  - Rename, delete, or move a file across directories;
  - Change a parameter type / arity (overload switch);
  - Add an inline `// #nosec <ID> -- reason` (or `fouine:disable <ID> -- reason`) directive;
  - Override a safe default in `values-prod.yaml` or `prod.tfvars`.
  At **every** step `S_i`, the harness asserts:
  ```text
  assert_eq!(
      sarif_bytes(scan_incremental(cas_from_S_{i-1}, S_i)),
      sarif_bytes(scan_cold_no_cache(S_i))
  );
  assert_eq!(
      lsp_diagnostics_after_did_save(S_{i-1} -> S_i),
      sarif_to_lsp_diagnostics(scan_cold_no_cache(S_i))
  );
  ```
  If incremental mode or `fouine lsp` ever disagrees with a cold scan on **any** seed,
  `proptest` shrinks the minimal 2-file reproducer automatically and saves it permanently
  under `tests/regressions/incremental/`.

---

### Gate 4 — Prefilter Monotonicity & CST Matcher Equivalence Oracle

- **What it proves:** The `aho-corasick` literal prefilter and node-kind dispatch table
  ([ADR-007](007-aot-rule-compiler-and-opengrep-compatibility.md)) **never** drop a match
  that a brute-force AST walk would find ([LIMITS `V12`](../LIMITS.md)).
- **Mechanism:** Runs the entire rule test suite and randomized AST snippets with
  `--debug-disable-prefilter --debug-exhaustive-dispatch` against normal execution and
  asserts **100% identical match sets**.

---

### Gate 5 — Cross-Repo Contract Test Against Real `hibou` Ingestion & Presence

- **What it proves:** `fouine`'s SARIF is not merely "valid JSON", but drives Hibou's
  real Go `internal/sarif` parser, `internal/presence`, and `internal/delta` invariants
  end-to-end without quirks ([ADR-010](010-sarif-contract-and-hibou-presence-proofs.md)).
- **Mechanism:** Golden SARIF fixtures generated by `fouine` (covering active cross-file
  taint, Helm dual-span flows, `#nosec` / `fouine:disable` with justification, line-shifted code
  moves, and fuel-limit skipped files) are validated against:
  1. Official OASIS SARIF 2.1.0 JSON Schema;
  2. Every `threadFlowLocation` and `physicalLocation` span checked against actual file
     line/column bounds (proving zero out-of-range or off-by-one UTF-8/UTF-16 spans!);
  3. Hibou's `internal/sarif` + `internal/presence` test harness: verifying that
     `trace_files` populates, `inSource` justification lands on the transition, moving a
     method 50 lines down preserves `matchBasedId/v1`, and a fuel-skipped file yields
     `presence = not_rechecked (file_skipped:resource_limit)` rather than `fixed`.

---

### Gate 6 — Annotated Rule Corpus & `helm template` Differential Parity

- **What it proves:** Semantic accuracy of language lowerers, OpenGrep compatibility, and
  Helm rendering on real-world code rather than toy examples.
- **Mechanism:**
  1. **Inline Annotation Harness (`// ruleid: <id>`, `// ok: <id>`, `// flow: lineA -> lineB`):**
     Compatible with OpenGrep/Semgrep's test annotation syntax so thousands of public
     annotated test files run unmodified. Every SAST/IaC rule in `fouine-rules` requires
     compile-time ID/name/domain/retired compliance ([ADR-016 §7](016-rule-identity-naming-spec-and-unified-suppressions.md))
     plus **at least 2 positive fixtures** (including a multi-hop/aliased variant) and **2 negative
     near-miss fixtures** (sanitized, parameterized, dead-branch, or constant literal) —
     enforced by `fouine rules verify`!
  2. **Helm Differential Oracle:** Renders Hibou's [`chart/hibou`](https://github.com/hibouhq/hibou/tree/main/chart/hibou)
     and a pinned corpus of 30 real-world charts through both `fouine-iac::helm` and
     upstream `helm template` (when installed in CI), asserting normalized YAML AST
     equivalence **plus** verifying that every reported `OriginSpan` slices valid YAML
     keys/values in both `templates/*.yaml` and `values*.yaml`.
  3. **Locked Parity Ratchet (`parity-lock.json`):** Records exact pass/TPR/FPR counts on
     OpenGrep's test suite and CWE micro-benchmarks (OWASP BenchmarkJava subset,
     [`hibou-sample-project`](https://github.com/hibouhq/hibou-sample-project), Rust/Go/TS/IaC corpora).
     CI **fails** if any change regresses TPR or increases FPR without an explicit
     reviewed ratchet update.

---

### Gate 7 — Adversarial Robustness & Fuel-Bound Fuzzing (`cargo-fuzz`)

- **What it proves:** Untrusted or malicious repositories cannot panic `fouine`, exhaust
  stack/heap memory, hang infinite loops, or exploit `.fpack`/`.rpack` deserializers.
- **Fuzz targets (`fuzz/fuzz_targets/`):**
  1. `fuzz_lang_lowerers`: arbitrary / mutated byte streams fed into Java, Go, Rust, TS,
     HCL, YAML, and Dockerfile Stage 1 extractors → asserts `No Panic` + `RSS < cap`.
  2. `fuzz_helm_bombs`: deeply nested `include`/`tpl` cycles, YAML billion-laughs
     anchors/aliases (`*a`), and 100k-item `range` loops → asserts clean deterministic
     `SkipReasonResourceLimit` termination within `< 50 ms`!
  3. `fuzz_rule_compiler`: arbitrary YAML + pathological regexes fed into
     `fouine rules compile` → asserts clean `Result::Err` diagnostic, never panic or
     exponential regex hang.
  4. `fuzz_cas_pack_reader`: corrupted / bit-flipped `.fpack` and `CacheManifest` bytes →
     asserts clean `BLAKE3` / bounds rejection with zero out-of-bounds reads or OOM
     capacity pre-allocations (`Vec::with_capacity(untrusted_u64)` is banned!).

## Consequences

- Writing Gates 1–5 in Milestone `M0`/`M1` means every subsequent language lowerer,
  optimization, or AI-generated PR is checked against a **cold-scan equivalence oracle**
  and **4-way determinism matrix** automatically.
- Cache bugs — historically the hardest bugs in incremental compilers and static
  analyzers — are caught automatically by `proptest` shrinking before code ever merges.
