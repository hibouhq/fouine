# ADR-002: Cargo workspace crate architecture, strict dependency DAG, and compile-time determinism enforcement

## Status

Proposed (2026-12-07). Refines [ADR-001](001-compositional-sast-and-iac-engine.md).

## Context

Static analyzers rot in two predictable ways:

1. **Language and vendor specifics leak into the core solver.** A Java annotation name,
   a `tree-sitter` node kind, or an HTTP/S3 client type crosses into the taint engine,
   forcing every subsequent language or IaC format to work around the first one.
2. **Subtle non-determinism creeps in during feature work.** A single `HashMap`
   iteration, `DefaultHasher`, `rayon` first-wins race, OS path separator (`\` vs `/`),
   CRLF line ending, or `SystemTime::now()` call inside an analysis crate breaks bit-for-bit
   reproducibility across OSes, thread counts, and distributed CI workers.

Discipline in code review is not enough — especially when code is written rapidly by
humans and AI agents. Both invariants must be enforced mechanically by the Rust compiler
and CI architecture tests.

## Decision

### 1. Four-layer Cargo workspace with inward-only imports

One Cargo workspace (`resolver = "2"`, Rust 2024 edition), producing one primary release
binary (`fouine`) plus an internal test-only architecture verifier (`xtask` /
`fouine-arch-test`). **Crate dependencies point strictly downward:**

```text
Layer 4 — Edges & Surfaces (CLI, Worker, LSP, Benchmarking)
  fouine-cli ──► fouine-lsp · fouine-worker · fouine-bench
        │
Layer 3 — Orchestration, Caching & Output Formats
  fouine-scheduler · fouine-cache · fouine-sarif
        │
Layer 2 — Analysis Engines & Language / IaC Frontends
  fouine-taint · fouine-rules · fouine-lang-{java,go,rust,ts} · fouine-iac
        │
Layer 1 — Pure Domain & Intermediate Representation (zero I/O, zero network, zero async)
  fouine-ir ──► fouine-core
```

| Crate | Layer | Responsibility & hard boundary |
|---|:---:|---|
| `fouine-core` | L1 | Canonical repo-relative UTF-8 paths (`RepoPath`), `ContentDigest` (`BLAKE3`), interned IDs (`SymbolId`, `FileId`, `CallableId`, `RuleId`), `LineIndex` (CRLF-normalized byte ↔ 1-based line/col), deterministic collections (`DetMap` = `BTreeMap`, `DetSet` = `BTreeSet`), logical fuel counters, stable refusal/diagnostic codes. **Zero external I/O, filesystem, clock, or parser crates.** |
| `fouine-ir` | L1 | `UnitFacts`, `FlowIr` (CFG basic blocks + SSA-lite `Place`s), `SpanTable` (separating byte/line spans from line-independent IR hashes), `ResourceGraph` (IaC nodes & selectors), `Summary` types, and the `LanguageFrontend` / `IacFrontend` traits. Imports only `fouine-core`, `serde`, `rkyv`/`postcard`, `smallvec`. |
| `fouine-rules` | L2 | AOT compiler (`semgrep-compat` YAML + `fouine/v1` YAML → `.rpack`), shared `aho-corasick` literal prefilter builder, single-pass `tree-sitter` CST matcher, and the `FlowRule` / `GraphRule` Rust SDK ([ADR-007](007-aot-rule-compiler-and-opengrep-compatibility.md)). |
| `fouine-taint` | L2 | Language-neutral Tarjan SCC condensation, monotonic semilattice CFG fixpoint solver, compositional summary composer, project-wide symbol/hierarchy/DI resolver, optional `SCIP` symbol overlay, and lazy witness path stitcher ([ADR-004](004-compositional-taint-summaries-and-symbol-resolution.md)). **Never imports `tree-sitter` or any `fouine-lang-*` crate.** |
| `fouine-lang-java`<br>`fouine-lang-go`<br>`fouine-lang-rust`<br>`fouine-lang-ts` | L2 | One crate per Tier-1 code language implementing `LanguageFrontend`: `tree-sitter` CST → `UnitFacts` + `FlowIr` lowering, suppression comment extraction, and language-specific desugaring (e.g., Lombok/Spring/MyBatis in Java; `?`/closures/macros in Rust). Language crates **never** import each other or `fouine-taint`. |
| `fouine-iac` | L2 | Implements `IacFrontend` for Helm (span-preserving Go-template + Sprig evaluator), Kubernetes/Kustomize, Terraform/OpenTofu (`hcl-rs` + `tree-sitter-hcl`), Dockerfile, and optional `regorus` Rego policies ([ADR-008](008-iac-graph-and-helm-provenance.md)). |
| `fouine-cache` | L3 | Local mmap/zstd packfile CAS + remote streaming CAS clients (`hibou://` HTTPS proxy and `https://` Artifactory/OCI Generic repo; [ADR-006](006-merkle-packfile-cache-and-distributed-workers.md)). The **only** crate permitted to perform network I/O (`reqwest` + `rustls`, zero OpenSSL). |
| `fouine-scheduler` | L3 | Unified LPT work-stealing `rayon` pipeline, Stage 1 / Stage 2 domain overlap, cgroup v2/v1 CPU & RAM discovery, `CountingAllocator`, and deterministic memory-spill backpressure ([ADR-005](005-work-stealing-scheduler-and-resource-budgets.md)). |
| `fouine-sarif` | L3 | Pure deterministic SARIF 2.1.0 serializer (`inSource` suppressions + justifications, `matchBasedId/v1`, `hibou/flowHash/v1`, `codeFlows`, `hibouCoverage` run properties; [ADR-010](010-sarif-contract-and-hibou-presence-proofs.md)). |
| `fouine-lsp` | L4 | Hand-written/minimal stdio LSP 3.17/3.18 loop + `salsa` `0.28+` incremental database ([ADR-009](009-incremental-salsa-lsp-and-ide-integration.md)). Never writes to remote CAS; never uploads source buffers. |
| `fouine-worker` | L4 | Stateless distributed CI worker loop claiming file-fact and SCC-level batches ([ADR-006](006-merkle-packfile-cache-and-distributed-workers.md)). |
| `fouine-bench` | L4 | Offline multi-scanner differential comparator & benchmark runner (SARIF, CodeQL/GHAS, SonarQube JSON, Veracode XML/JSON, OpenGrep test suite; [ADR-012](012-multi-scanner-differential-benchmarking.md)). Zero network access; kept out of the critical scan path. |
| `fouine-cli` | L4 | Binary composition root (`src/main.rs`), `clap` subcommands (`scan`, `worker`, `lsp`, `rules`, `cache`, `bench`), exit-code mapping, and global allocator registration. |

### 2. The `LanguageFrontend` extension contract

Adding a new language (such as **Python** or **Kotlin** in Tier-2) implements a single
stateless trait in a new `fouine-lang-<name>` crate and registers it in the frontend
table:

```rust
pub trait LanguageFrontend: Send + Sync + 'static {
    fn language_id(&self) -> LanguageId;
    fn grammar_version(&self) -> &'static str;
    fn extensions(&self) -> &'static [&'static str];
    fn tree_sitter_language(&self) -> tree_sitter::Language;

    /// Stage 1: lower a parsed CST + compiled rule anchors into canonical UnitFacts.
    /// Must be pure, deterministic, and independent of any other file.
    fn extract_unit_facts(
        &self,
        ctx: &ExtractionContext<'_>,
        tree: &tree_sitter::Tree,
        matched_anchors: &[RawAnchorMatch],
    ) -> Result<UnitFacts, FrontendDiagnostic>;
}
```

If adding a language requires editing `fouine-taint`, `fouine-cache`, `fouine-scheduler`,
or `fouine-lsp`, `fouine-ir` is missing a general primitive and must be extended via an
ADR amendment rather than a language `match` branch in the solver.

### 3. Compile-time determinism and safety enforcement

Every crate in Layers 1–3 (`fouine-core`, `fouine-ir`, `fouine-rules`, `fouine-taint`,
`fouine-lang-*`, `fouine-iac`, `fouine-sarif`) is compiled under strict workspace lints
enforced with `-D warnings`:

1. **Banned non-deterministic types & functions (`clippy.toml`):**
   - `std::collections::HashMap` and `std::collections::HashSet` — **disallowed**
     (use `fouine_core::DetMap` / `DetSet` backed by `BTreeMap` / `BTreeSet`, or
     `IndexMap` with explicit `ahash`/`fxhash` *only* where insertion order is proven
     canonical and key lookup is read-only).
   - `std::collections::hash_map::DefaultHasher` and `RandomState` — **disallowed**
     (all persisted or key-bearing hashes use `fouine_core::blake3_hash` with an
     explicit domain-separation tag, e.g., `b"fouine.unit.v1\0"`).
   - `std::time::SystemTime::now` and `std::time::Instant::now` — **disallowed** in L1,
     L2, and `fouine-sarif` (telemetry timings live exclusively in `fouine-scheduler` /
     `fouine-cli` and are excluded from deterministic SARIF comparison mode).
   - `std::env::var` and `std::fs::*` — **disallowed** in L1 and L2 (all config and
     normalized file bytes are passed explicitly as immutable slices).
2. **Input normalization at the boundary (CRLF & path canonicalization):**
   - Before hashing or parsing, file bytes normalize `\r\n` → `\n` while `LineIndex`
     retains original line numbers (which match 1:1 across LF and CRLF!). All repository
     paths normalize to forward-slash UTF-8 `RepoPath` (`src/main/App.java`), so a scan
     on Windows and a scan on Linux hash to the exact same `UnitFacts` and `Summary`
     digests.
3. **Memory safety (`#[forbid(unsafe_code)]`):**
   - Every workspace crate sets `unsafe_code = "forbid"` in `[lints.rust]`, with two
     narrow, audited exceptions:
     1. Tree-sitter C grammar extern linkers (isolated in grammar crates);
     2. Read-only `memmap2::Mmap` wrapper inside `fouine-cache::mmap` (< 100 LOC,
        fuzz-tested and fallback-capable to `pread` when `--no-mmap` is set).
4. **Architecture test (`fouine-arch-test`):**
   - Runs `cargo metadata` in `cargo test` to verify the exact L1←L2←L3←L4 crate DAG,
     confirm `fouine-taint` has zero parser/language dependencies, confirm only
     `fouine-cache` links `reqwest`, and inject a synthetic forbidden dependency edge in
     a unit test to prove the guard actually fails when broken.

## Consequences

- Parallel compilation scales across crates because `fouine-lang-*`, `fouine-taint`,
  `fouine-iac`, and `fouine-cache` compile concurrently without waiting on a monolith.
- Replacing `HashMap` with `BTreeMap` in L1/L2 trades ~5–10% hash-lookup micro-latency
  for a **structural guarantee** against iteration-order bugs — a net win when most hot
  lookups inside a function use dense integer `LocalId` / `BlockId` `Vec` indexing anyway.
- No C/OpenSSL dynamic library headaches: pure Rust (`rustls`, `zstd-safe` / `ruzstd`,
  bundled static C `tree-sitter` grammars) produces static `musl` Linux binaries ready
  for `hibou scan` and scratch/apko containers.
