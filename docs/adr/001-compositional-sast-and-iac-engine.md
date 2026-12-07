# ADR-001: `fouine` — single Rust binary, compositional summary engine, and Hibou-shared Merkle cache across CI, CLI, and IDE

## Status

Proposed (2026-12-07).

Repository: `https://github.com/hibouhq/fouine` (checked out locally under `fouine/`).
Naming rationale and collision checks are recorded in
[LANDSCAPE.md §6](../LANDSCAPE.md#6-naming-decision-fouine-hibouhqfouine).

## Context

Hibou currently has no SAST or IaC misconfiguration engine of its own. It orchestrates
external producers via `hibou scan` ([Hibou ADR-035](https://github.com/hibouhq/hibou/blob/main/docs/adr/035-bundled-scanners-and-coverage-policy.md),
[ADR-036](https://github.com/hibouhq/hibou/blob/main/docs/adr/036-automatic-scan-planning-and-verification.md)) and ingests
their SARIF 2.1.0 output under strict presence and suppression invariants
([ADR-026](https://github.com/hibouhq/hibou/blob/main/docs/adr/026-in-source-suppression-directives.md),
[ADR-034](https://github.com/hibouhq/hibou/blob/main/docs/adr/034-absence-is-not-resolution.md)).

In practice, every evaluated open-source producer hits at least two structural walls
(full evidence verified on 2026-12-07 in [LANDSCAPE.md](../LANDSCAPE.md) and
[Hibou SAST-SCANNERS.md](https://github.com/hibouhq/hibou/blob/main/docs/SAST-SCANNERS.md)):

1. **Monolithic, cacheless cross-file taint does not scale to 2M+ LOC monorepos or IDEs.**
   - **OpenGrep (`v2.1.0`, OCaml, LGPL-2.1)** added opt-in `--enable-interfile` in
     `v2.0.0` (2026-11-13) and removed `pattern-where-python`, which is real progress.
     However, interfile analysis runs as a monolithic ~160 MB OCaml process with high
     GC/AST memory footprint, no persistent disk or shared remote summary cache, no
     distributed worker sharding, and no incremental LSP mode. Furthermore,
     `opengrep-rules` remains in `NOASSERTION` licence limbo in Hibou's catalog, and
     `// noopengrep` carries no justification string for [ADR-026](https://github.com/hibouhq/hibou/blob/main/docs/adr/026-in-source-suppression-directives.md).
   - **SpotBugs + Find Security Bugs** requires a prior JVM bytecode build, emits no
     fingerprints, drops suppressed findings from SARIF, and covers JVM only.
   - **Recent Rust scanners (`Sighthound`, `Foxguard`, `Qryon`)** prove that Rust +
     `tree-sitter` achieves linter-class single-file throughput, and `Foxguard`
     (`0sec-labs/0security`, MIT/Apache-2.0) proves a Rust loader can parse **98.2%**
     (2,106 / 2,144) of public Semgrep YAML rules. Yet none of them solves sound
     incremental cross-file taint or shared caching:
     - `Sighthound` (`0.1.3`, MIT) has no Rust target support, no persistent cache, no
       suppressions, no fingerprints, drops `codeFlows` in SARIF, and limits cross-file
       taint to an early Python/JS import map.
     - `Foxguard` (`0.14.3`) has no Rust taint engine, is flow-insensitive (no CFG),
       resolves Java cross-file helper calls only by bare method name *within the same
       directory* (missing cross-package/cross-module calls and instance dispatch across
       a Java monorepo), and has no persistent or remote cache.
     - `Qryon` (`0.20.1`) caches `{content_hash}.json` *per file* using Rust's
       non-deterministic `DefaultHasher`. Per-file result caching is **unsound for
       cross-file taint** ([Hibou ADR-036 §5](https://github.com/hibouhq/hibou/blob/main/docs/adr/036-automatic-scan-planning-and-verification.md)):
       when a helper or sanitizer in `FileB.java` changes, `ControllerA.java`'s file
       hash is untouched, silently serving stale clean verdicts or ghost findings.

2. **Infrastructure-as-Code (Helm, Terraform, Kubernetes, Dockerfile) is artificially split
   into separate uncached tools.**
   Static YAML scanners fail on Helm templates (`{{ .Values.x }}`), ignore Terraform
   `module` input/output flow, or check Kubernetes `Deployment`s in isolation from
   their `ServiceAccount`, `RoleBinding`, and `NetworkPolicy`. Yet cross-file IaC
   evaluation (Helm values → template → K8s resource graph; Terraform caller variable →
   module → resource attribute; Dockerfile multi-stage `COPY --from=`) is *the exact
   same problem* as cross-file code analysis: **per-file fact extraction followed by
   dependency-graph resolution and compositional summaries**.

3. **Four developer surfaces need one deterministic engine, not four divergent tools:**
   - **CI baseline / distributed workers** populating a shared cache across runners on
     a 2M+ LOC Java/polyglot monorepo;
   - **CI pull-request / change-impact runs** computing only the invalidated subgraph
     while proving full-scan equivalence to Hibou ([ADR-034](https://github.com/hibouhq/hibou/blob/main/docs/adr/034-absence-is-not-resolution.md));
   - **Local pre-push CLI** (`hibou scan --local`) pulling CI's warm cache so a
     developer validates multi-file SAST and IaC in ~1 second before pushing;
   - **Live IDE / LSP** (`didChange` / `didSave`) re-checking edited buffers and their
     cross-file taint/infra blast radius in tens of milliseconds without uploading
     uncommitted code ([Hibou ADR-042](https://github.com/hibouhq/hibou/blob/main/docs/adr/042-ide-extensions.md)).

## Decision

### 1. One static Rust binary, six subcommands, library-first crates

Ship a single static Rust binary (musl/glibc Linux `amd64`/`arm64`, macOS `arm64`/`amd64`,
Windows `amd64`) built over a pure library workspace ([ADR-002](002-workspace-architecture-and-determinism.md))
so every surface executes the exact same semantics:

```text
fouine scan      # Local pre-push or CI scan (full, change-impact, or sweep); emits SARIF 2.1.0
fouine worker    # Stateless distributed worker claiming file-fact and SCC-summary batches against a shared CAS
fouine lsp       # Long-lived stdio Language Server (Salsa incremental DB hydrated from local/remote CAS)
fouine rules     # Compile, verify, and test OpenGrep/native YAML rule packs (.rpack)
fouine cache     # Pull, push, inspect, verify, and garbage-collect local and remote CAS packfiles
fouine bench     # Offline multi-scanner differential benchmark & gap analyzer (CodeQL, SonarQube, Veracode, SARIF)
```

`hibou scan` ([Hibou ADR-035](https://github.com/hibouhq/hibou/blob/main/docs/adr/035-bundled-scanners-and-coverage-policy.md))
fetches, SHA-256-verifies, and invokes `fouine scan` as a first-party `hibouhq`
catalogued producer — no JVM, no Python, no OCaml runtime, no Node.js, and no network
access required during offline analysis. Standalone `fouine` also works outside Hibou
against local disk (`file://`) or enterprise artifact repositories (`https://`
Artifactory/Nexus/OCI; [ADR-006](006-merkle-packfile-cache-and-distributed-workers.md)).

### 2. Stand on proven Rust crates; build only the missing middle

We explicitly do **not** write parsers, regex engines, or local memoization frameworks
from scratch:

| Layer | Reused building block | Role |
|---|---|---|
| Concrete syntax & incremental buffer edits | `tree-sitter` (+ pinned language grammars) | Uniform concrete ASTs, error recovery on broken IDE buffers, sub-millisecond `Tree::edit` |
| Structural pattern matching | `ast-grep-core` (MIT) / compiled node-kind matcher | Fast structural AST matching and metavariable capture |
| Literal prefiltering | `aho-corasick` + `regex-automata` (MIT/Apache-2.0) | Linear-time SIMD multi-pattern prefilter; skips irrelevant rules/files before AST traversal |
| In-process incremental demand graph | `salsa` `0.28+` (Apache-2.0, used by `rust-analyzer` & Astral `ty`) | Fine-grained query memoization and **early cutoff** inside `fouine lsp` and local watch mode |
| HCL2 / Terraform expressions | `hcl-rs` (Apache-2.0) + `tree-sitter-hcl` | Typed HCL block/expression evaluation with source spans |
| Optional IaC Rego bridge | `regorus` (MIT, Microsoft) | Optional secondary evaluator for teams migrating existing OPA/Rego K8s/Terraform policies |
| Content addressing & serialization | `blake3` + canonical `postcard` / `rkyv` | Deterministic 256-bit Merkle keys across OS/CPU/thread counts; fast validated deserialization |
| Optional compiler-grade symbol import | `scip` `0.10+` (Apache-2.0) | Optional "precision boost" when CI already emits a SCIP index (`scip-java`, `scip-go`, `rust-analyzer scip`, `scip-typescript`); never required (`no-build` remains the default) |

**What we build** is the piece that does not exist anywhere in open source:
1. A **deterministic, compositional summary IR** unifying cross-file code taint
   (**Java, Go, Rust, JS/TS** as Tier-1 targets) and multi-file IaC graphs (**Helm,
   Kubernetes/Kustomize, Terraform, Dockerfile**);
2. A **content-addressed two-tier Merkle cache** (in-memory `salsa` ↔ local disk CAS ↔
   CI-populated remote S3/HTTP/OCI CAS) with **early cutoff** and **multi-worker SCC
   parallelism**;
3. An **ahead-of-time (AOT) rule compiler** supporting both native rules and the
   declarative ~95% core of **OpenGrep / Semgrep YAML** (AST + taint mode);
4. A **span-preserving Helm template renderer** that maps findings in rendered K8s
   manifests back to *both* `templates/*.yaml` and the originating `values*.yaml` line.

### 3. Unified two-stage compositional architecture (Code + IaC)

Every supported language and infrastructure format lowers into the **same two-stage
Merkle pipeline**. No rule ever holds whole-repository ASTs in memory.

```text
                       STAGE 1: Per-Unit Fact Extraction (embarrassingly parallel)
  Source / IaC file ──► [Prefilter + Parse + Single-Pass AST Matcher + Lowering]
                        Cache key: BLAKE3("unit/v1", engine_ir_ver, grammar_ver, file_bytes)
                        (Independent of rule pack! Rule updates never re-parse 2M LOC.)
                                              │
                                              ▼
                                      Canonical UnitFacts
         ┌────────────────────────────────────┴────────────────────────────────────┐
         │ Code (Java, Go, Rust, JS/TS)                                            │ IaC (Helm, K8s, Terraform, Docker)
         │ • Exported symbols, imports, package/module scope                       │ • K8s resources (GVK, ns, name, refs/selectors)
         │ • Class/interface/trait/impl hierarchy stubs                            │ • Terraform vars, locals, modules, resources, outputs
         │ • Per-callable lowered FlowIR (CFG basic blocks + SSA-lite places)      │ • Helm templates + values trees with dual-span map
         │ • Suppression directives + rule-independent call/member sites           │ • Dockerfile stage DAG (FROM..AS, COPY --from, ENV/ARG)
         └────────────────────────────────────┬────────────────────────────────────┘
                                              │
                       STAGE 2: Graph Condensation & Compositional Summaries
                                              ▼
                       Resolve cross-unit bindings ──► Tarjan SCC Condensation
                                              │        (strict topological DAG: L0 → L1 → … → Lk)
                                              ▼
                       Bottom-up SCC Summary Fixpoint (parallel across independent SCCs at each level)
                       Cache key: BLAKE3("summary/v1", rulepack_digest, scc_ir_hashes, callee_SUMMARY_hashes)
                                              │
                                              ▼
                       Deterministic Findings + Witness CodeFlows + Recheck-Scope Proof (SARIF 2.1.0)
```

#### Why Infrastructure fits the exact same summary graph as Taint

| Construct | Code SAST (Java / Go / Rust / JS/TS) | Terraform / HCL | Helm + Kubernetes | Dockerfile |
|---|---|---|---|---|
| **Compilation unit** | `.java` / `.go` / `.rs` / `.ts` file | `.tf` / `.tfvars` file | `Chart.yaml`, `values*.yaml`, `templates/*.tpl/*.yaml`, K8s `.yaml` | `Dockerfile` / `Containerfile` |
| **Callable / Node** | Function, method, closure | `module` block, `resource`, `local` | Helm `define` / template + rendered K8s `(GVK, ns, name)` object | Build stage (`FROM … AS <stage>`) |
| **Parameters** | Formal parameters `param[i]`, receiver `this`/`self` | Module `variable` inputs | `.Values.*` paths, `.Release.*` | `ARG`, base image metadata |
| **Return / Export** | `return` value, mutated receiver/arg (`by-side-effect`) | Module `output` blocks, resource attributes | Rendered resource fields, exported `ServiceAccount` / `Role` / `Service` | Stage filesystem exports + `USER`/`ENV` state |
| **Cross-file edge** | Function/method call, trait/interface dispatch | `module.m.out`, `aws_iam_role.r.arn` | `COPY`-like `include`, `serviceAccountName` → `RoleBinding` → `ClusterRole` | `COPY --from=<stage>`, `FROM <stage>` |

Because both domains reduce to a **typed dependency graph condensed into Strongly
Connected Components (SCCs)**, one cache store, one invalidation algorithm, one
distributed worker scheduler, and one LSP dependency tracker serve both SAST and IaC.

### 4. Early cutoff, 2M-LOC Java scaling, and distributed CI workers

On a 2,000,000 LOC Java monorepo (~15,000 files, ~180,000 methods), naive cross-file
engines fail because editing one utility file forces re-analyzing the whole call graph,
and caching by sink-file hash is unsound.

We combine **Infer-style compositional transfer summaries** with **Salsa/Buck2-style
early cutoff**:

1. **Compact Transfer Summaries.** For each method (or mutually recursive SCC), the
   engine computes a canonical summary independent of callers:
   - `Param(i, access_path) ──[labels, not_sanitized_by]──► Return(access_path)`
   - `Param(i, access_path) ──[labels]──► ArgMut(j, access_path)` (for `by-side-effect` / builders / buffers)
   - `Param(i, access_path) ──[labels, witness_steps]──► Sink(rule_id, sink_id)`
   - `Source(rule_id, source_id) ──[labels, witness_steps]──► Return(access_path)`
   - `Source(rule_id, source_id) ──[witness_steps]──► Sink(rule_id, sink_id)` (complete finding)
   Access-path depth is bounded (e.g., `k = 4` field projections) so summaries remain
   small (typically 64–512 bytes) and fixpoints always terminate.

2. **Early Cutoff on Summary Content Hash (the 2M-LOC key).**
   A caller `Controller.handle()` keys its summary computation on the **BLAKE3 content
   hashes of its callees' computed summaries**, *never* on its callees' raw file hashes:
   - Developer edits `UserService.java` (formatting, comments, logging, or internal
     logic that does not change taint transfer or exported method signatures).
   - `UserService.java` is re-parsed (`<5 ms`) and `UserService` methods recompute their
     summaries (`<10 ms`).
   - Their summary bytes hash to the **exact same `BLAKE3` digest** as `main`.
   - **Invalidation stops immediately (`0` upstream callers re-evaluated out of 180,000
     methods).**
   - When a summary *does* change (e.g., a sanitizer is removed in `SqlUtil.escape()`),
     invalidation walks **only the reverse-call-graph cone** of `SqlUtil.escape()`, and
     cuts off again at any caller whose own outward summary does not change.

3. **Java-specific cross-file resolution without requiring `mvn compile`.**
   Unlike `Foxguard` (same-directory bare method names), Stage 2 builds a lightweight
   project-wide **Source Symbol & Hierarchy Table** directly from `UnitFacts` across all
   Maven/Gradle modules:
   - `package` declarations, explicit and wildcard `import`s, and multi-module reactor
     boundaries;
   - class `extends` and interface `implements` edges + field/parameter declared type
     names and arity (which Java writes explicitly on declarations);
   - code-generation desugaring without running annotation processors: **Lombok**
     (`@Data`, `@Value`, `@Getter`, `@Setter`, `@Builder`), **MapStruct** (`@Mapper`),
     and JavaBean `getX`/`setX` field-slot summaries for generated DTOs (`XSD`/`JAXB`,
     `Protobuf`, `OpenAPI`);
   - **Annotation + XML wiring**: Spring / Jakarta / Micronaut / Quarkus annotations
     (`@RestController`, `@GetMapping`, `@Inject`, `@Autowired`) *plus* classic enterprise
     XML descriptors (`web.xml`, Spring `<bean>` XML, and **MyBatis `Mapper.xml`**
     distinguishing unsafe `${…}` interpolation from safe `#{…}` parameters);
   - virtual/interface calls resolve to the bounded set of concrete implementations in
     the hierarchy (`max_dispatch_targets`, recorded explicitly in the summary key so
     adding a new `implements FooRepository` class invalidates callers of
     `FooRepository` deterministically!).
   When compiled classes or a `SCIP` index are available in CI, an optional adapter
   refines overload/generic types further without changing the summary IR.

4. **Multi-worker distributed execution (`fouine worker`) and Hibou-brokered remote CAS.**
   - **Cold baseline on 2M LOC:**
     - *Phase A (UnitFacts):* `N` stateless workers on separate CI runners partition
       files by content-hash ranges, parse/lower in parallel across cores, and batch-upload
       `UnitFacts` blobs to the shared remote CAS.
     - *Phase B (SCC DAG Levels):* Coordinator (or leader worker) condenses the symbol
       graph into topological SCC levels `L_0, L_1, …, L_k`. All SCCs within level
       `L_i` are data-independent and execute in parallel across workers and cores,
       streaming `Summary` blobs to the shared CAS and sealing a signed commit-anchored
       `CacheManifest` (~3–8 MB zstd-compressed index for 2M LOC).
   - **Dual-mode remote CAS (presigned S3 URLs explicitly forbidden):**
     - **No presigned S3 URLs** (even when Hibou's backing store is AWS S3): presigned
       URLs act as unrevocable bearer tokens in query strings, leak into proxy/CI logs,
       bypass application-level `BLAKE3` stream validation on `PUT`, and expose bucket
       endpoints directly.
     - **Option A — Hibou-streamed HTTPS proxy (`hibou://`, default zero-extra-infra):**
       Streams zstd cache packs directly through Hibou's Go API (`Authorization: Bearer
       <hibou_token>`, [Hibou ADR-020](https://github.com/hibouhq/hibou/blob/main/docs/adr/020-fine-grained-api-tokens.md),
       [ADR-043](https://github.com/hibouhq/hibou/blob/main/docs/adr/043-cli-browser-login-device-flow.md)) into Hibou's
       private S3/SeaweedFS store, verifying `BLAKE3` on the fly, enforcing repository
       RBAC, and honoring instant token revocation.
     - **Option B — Direct Enterprise Artifact Repository (`https://` Generic Repo / OCI —
       e.g., JFrog Artifactory, Nexus, Harbor):** Offloads 100% of cache traffic from
       Hibou. Reuses the artifact repository's native permissions: **read-only** access
       for developers, IDEs, AI agents, and PR jobs (using existing dev Artifactory/OCI
       credentials), and **write/delete** credentials restricted to trusted CI `fouine`
       runs and Hibou retention cleanup.
     - *(Offline / air-gapped runs additionally support local `file://` directories.)*
   - **Local CLI (`hibou scan --local` / `fouine scan`) & PR runs:**
     - Using the developer's existing `hibou login` session, `fouine` downloads the base
       branch's compact `CacheManifest` once, diffs local file hashes against it, fetches
       only the required boundary `Summary` packs in a single pipelined HTTP batch,
       recomputes the dirty cone locally, and finishes in seconds.
   - **Cache trust boundary ([Hibou ADR-035 §4](https://github.com/hibouhq/hibou/blob/main/docs/adr/035-bundled-scanners-and-coverage-policy.md)):**
     - Only trusted default/release branch CI jobs (bound to a Hibou `scan_plan` job on
       a protected ref) receive remote CAS **write** grants.
     - Pull requests, fork builds, developer laptops, and IDEs have **read-only** remote
       access plus an isolated local disk write-back layer (`~/.cache/fouine/cas`),
       preventing untrusted PR cache poisoning. Every read verifies `BLAKE3(bytes) == digest`.

5. **Unified work-stealing pipeline & deterministic CPU/RAM budgets (no serial "sensors", no heap spikes).**
   - **Zero serial language sensors:** Unlike SonarQube (`JavaSensor` → `JsTsSensor` →
     `IaCSensor` → end-of-build `UcfgSensor`), `fouine` schedules **all** languages and
     IaC formats onto one shared `rayon` work-stealing pool. Files are dispatched
     **largest-first (LPT)** so a 15,000-line generated Java file never creates a
     single-core tail. Disjoint language/IaC graphs overlap Stage 2 with Stage 1: as soon
     as Helm/Terraform/Go files finish Stage 1, their Stage 2 SCC graphs solve on free
     cores while Java Stage 1 is still parsing. And because `fouine` requires no build,
     CI runs it **in parallel with `mvn compile` / tests** ([Hibou ADR-035 §4](https://github.com/hibouhq/hibou/blob/main/docs/adr/035-bundled-scanners-and-coverage-policy.md))
     rather than as a serial post-build bottleneck.
   - **Streaming arenas + mmap spill instead of whole-program heap:** Sonar's taint step
     holds every method CFG in JVM heap simultaneously (8–24+ GB on 2M LOC). `fouine`
     writes Stage 1 `UnitFacts` straight to disk/mmap packs, solves SCCs bottom-up using
     a **per-thread bump arena (`bumpalo`)** reset after each function/SCC (`~100–250 KB`
     per thread), keeps only compact summaries (`~150 B` × 180k methods ≈ `~30 MB`), and
     evicts summaries once all callers in higher DAG levels have consumed them.
   - **Container-aware CPU & RAM caps (`--jobs`, `--max-memory`, `--profile`):**
     - On startup, `fouine` inspects Linux **cgroup v2/v1** (`cpu.max`, `memory.max`) and
       `sched_getaffinity` rather than trusting host `nproc` (avoiding 64-thread
       oversubscription inside a 2-CPU / 2-GiB K8s runner).
     - Explicit `--jobs <N>` (`FOUINE_MAX_CPUS`) and `--max-memory <bytes>`
       (`FOUINE_MAX_MEMORY`) enforce hard ceilings via a global atomic `CountingAllocator`
       and bounded arena permits, with presets (`ci-fast`, `balanced`, `low-resource`,
       `ide-background`).
   - **Crucial determinism rule — resource limits govern *residency and parallelism*,
     NEVER *findings*:**
     - When memory approaches `85%` of `--max-memory`, the scheduler **throttles active
       worker tasks** and **spills warm `UnitFacts`/`Summary` buffers to disk CAS** — it
       **never** drops taint paths or truncates exploration based on available RAM or
       wall-clock per-rule timers.
     - Analysis bounds are strictly **code-only logical fuel counters**
       (`max_access_path_depth`, `max_scc_iterations`, `max_tpl_expansions`), so
       `fouine --max-memory 512M -j 1` and `fouine --max-memory 16G -j 16` always emit
       **byte-identical SARIF**.

### 5. Tier-1 targets and pluggable language extensibility

| Category | Tier-1 targets (initial architecture & test corpus) | Analysis depth |
|---|---|---|
| **Code SAST** | **Java**, **Go**, **Rust**, **JavaScript / TypeScript (incl. JSX/TSX)** | Single-pass AST pattern rules + CFG intra-procedural taint + compositional cross-file/cross-package taint summaries + framework entrypoint/DI models |
| **Infrastructure / IaC** | **Helm charts**, **Kubernetes / Kustomize YAML**, **Terraform / OpenTofu (HCL2)**, **Dockerfile / Containerfile** | Single-resource pattern rules + cross-file/cross-module/cross-resource graph evaluation + span-preserving Helm template rendering (`templates/*.yaml` ↔ `values*.yaml`) |
| **Tier-2 expansion** | **Python** (first Tier-2 target), Kotlin, C#, Ruby, PHP, C/C++, GitHub Actions / GitLab CI YAML | Added cleanly via the `LanguageFrontend` trait (~2k LOC per language); **zero** changes to `fouine-taint`, SCC engine, CAS, worker, LSP, or SARIF |

**Language extensibility contract (e.g. adding Python next):**
Because taint solving, SCC condensation, Merkle caching, distributed sharding, and LSP
invalidation operate strictly on language-neutral `UnitFacts` + `FlowIR`, adding **Python**
requires only `tree-sitter-python` in the single-pass AST matcher, a ~1,800–2,500 LOC
`FlowIR` lowerer (`def`/`async def`, `@decorator` routes, `*args`/`**kwargs`, `f"…"`
strings, comprehensions, relative `from .pkg import x`), and declarative YAML models for
FastAPI/Django/Flask/SQLAlchemy/`subprocess`.

Note on **Rust SAST**: existing tree-sitter scanners (`Sighthound`, `Foxguard`) skip
Rust taint or check only `unsafe` syntax. Our Tier-1 Rust lowering models `?` (`Try`
unwrap propagation), `Result`/`Option` combinators (`.map`, `.and_then`, `.unwrap_or`),
trait-method dispatch, `tokio::spawn` closure captures, and web/RPC extractors (`axum`,
`actix-web`, `tonic`, `sqlx`, `tokio::process::Command`). Declarative macros (`macro_rules!`)
are handled conservatively at call sites in no-build mode (see [LIMITS.md](../LIMITS.md)).

### 6. Rule authoring & OpenGrep / Semgrep rule compatibility: compile, never interpret

Rewriting 2,000+ community rules from scratch would stall adoption; interpreting YAML
rules at scan time like Semgrep would forfeit our performance target.

**Decision: AOT-compiled OpenGrep compatibility + two clean native authoring tiers.**

1. **OpenGrep / Semgrep YAML Compiler (`semgrep-compat`):**
   - `fouine rules compile` ingests standard OpenGrep/Semgrep YAML rules and compiles
     the declarative ~95% subset into a deterministic, digest-pinned `.rpack` bundle:
     - **Supported AST operators:** `pattern`, `patterns`, `pattern-either`,
       `pattern-not`, `pattern-inside`, `pattern-not-inside`, `metavariable-regex`,
       `metavariable-pattern`, `metavariable-comparison`, `focus-metavariable`, `fix`.
     - **Supported Taint operators:** `mode: taint`, `pattern-sources`,
       `pattern-propagators`, `pattern-sanitizers` (including `not_conflicting` / exact),
       `pattern-sinks`, `by-side-effect`, taint labels, and boolean `requires`.
   - **How compilation makes it fast:**
     1. Required literal tokens are extracted from every rule into **one shared
        Aho-Corasick automaton** per language; files missing a rule's required literals
        never activate that rule.
     2. Pattern ASTs are compiled into a **node-kind-dispatched decision table**; a
        file's `tree-sitter` CST is walked **once**, firing all matching structural
        rules and emitting taint anchors (`Source`, `Propagator`, `Sanitizer`, `Sink`)
        into `FlowIR` in a single pass.
   - **Explicitly refused constructs (no silent skips):**
     - `pattern-where-python` (unsafe arbitrary code execution; already removed in
       OpenGrep `v2.0.0`);
     - Catastrophic backtracking PCRE lookarounds that cannot be compiled into bounded
       automata (unless explicitly isolated under a strict step fuel cap);
     - Proprietary Semgrep Pro-only keywords without public semantics.
     Any unsupported rule is rejected at `rules compile` time with an exact diagnostic,
     or emitted as a SARIF `toolConfigurationNotification` in dynamic mode so Hibou
     [ADR-034](https://github.com/hibouhq/hibou/blob/main/docs/adr/034-absence-is-not-resolution.md) never mistakes an
     unloaded rule for a clean scan.

2. **Native Declarative YAML (`kind: fouine/v1`):**
   - Clean superset for rules that Semgrep syntax expresses poorly: **IaC cross-resource
     joins** (e.g., *"Pod mounts serviceAccountToken where bound ClusterRole grants
     `secrets` `get`/`list`"*), Helm value-provenance assertions, and reusable
     framework taint models (`sources`/`propagators`/`sanitizers` separated cleanly from
     individual CWE rules so 50 injection rules share one Spring or Axum source pass!).

3. **Typed Rust Rule SDK (`FlowRule` / `GraphRule` traits):**
   - Reserved for the ~5% of checks needing deep state machines or framework semantics
     (e.g., Spring Security filter-chain config, JWT verification state machines, AWS
     IAM policy Sid/Condition evaluation). Compiled directly into the binary with zero
     FFI/Wasm overhead.

4. **Licensing Cleanliness ([ADR-013](013-licensing-supply-chain-and-roadmap.md), [Hibou PRODUCT-STRATEGY 1.4](https://github.com/hibouhq/hibou/blob/main/docs/PRODUCT-STRATEGY.md)):**
   - The `fouine` engine crates and binary are licensed under **`MPL-2.0`** (file-level
     copyleft with patent protection and zero enterprise CLI/IDE friction), while all
     first-party rules, framework models, and schema contracts (`fouine-rules`) ship under
     **`Apache-2.0`** — giving `hibou scan` an out-of-the-box, redistribution-clean
     catalog ruleset (`fouine-rules`, signed and exportable via `hibou scanners bundle
     export`) with zero `NOASSERTION` or Semgrep Rules License contamination. Users and
     enterprises can additionally compile any external OpenGrep/custom YAML pack via
     `fouine rules compile`.

### 7. Live IDE / LSP architecture (`fouine lsp` + `hibou-ide`)

`fouine lsp` embeds a `salsa` incremental database backed by the local disk CAS
(automatically seeded from Hibou's remote CAS when `hibou` CLI / `hibou lsp` is logged in):

```text
IDE keystroke (textDocument/didChange, debounced 40 ms)
  └─► tree-sitter Tree::edit (< 1 ms)
  └─► Single-pass AST rules + intra-function FlowIR taint (< 10 ms)
  └─► Publish immediate file-local diagnostics + quick-fix code actions

IDE save / idle pause (textDocument/didSave or 150 ms idle)
  └─► Salsa recomputes edited callable / IaC resource Summary
        ├─► Summary hash UNCHANGED (early cutoff, ~90–95% of edits):
        │     0 callers invalidated ──► done in < 25 ms even on 2M LOC!
        └─► Summary or signature CHANGED:
              Salsa re-evaluates only reverse-dependency SCC cone against
              hydrated CAS summaries ──► cross-file squiggles + code-flow
              relatedInformation updated in ~50–300 ms
```

- **Zero uncommitted source leaves the machine:** `fouine lsp` only *reads* summary
  packs from Hibou's remote CAS; unsaved buffers remain strictly in process memory,
  preserving [Hibou ADR-042](https://github.com/hibouhq/hibou/blob/main/docs/adr/042-ide-extensions.md)'s privacy invariant.
- **Zero-setup `hibou-ide` integration:** Because `fouine` is a first-party `hibouhq`
  tool distributed through Hibou's verified scanner catalog, `hibou lsp` can fetch/verify
  `fouine` and supervise `fouine lsp` automatically under the user's existing `hibou login`
  session (or run standalone in Neovim, Zed, Helix, VS Code, and IntelliJ). Server-side
  triaged findings and live pre-commit SAST/IaC diagnostics share one UX and one
  suppression quick-fix format.

### 8. Determinism and Hibou SARIF / Presence contract

1. **Bit-for-bit determinism invariant:**
   - `HashMap` / `HashSet` iteration and `std::hash::DefaultHasher` are banned across
     all analysis and report crates via workspace Clippy `disallowed_types` lints;
     `BTreeMap`, `BTreeSet`, and `BLAKE3` are mandatory.
   - Tarjan SCC discovery runs in canonical symbol-ID order; intra-SCC fixpoints iterate
     over a finite join-semilattice (`⊔` associative, commutative, idempotent); witness
     paths break ties by `(hop_count, canonical_location_tuple)`.
   - **CI Gate:** Every test fixture asserts byte-identical SARIF across
     `(threads=1, cold_cache)`, `(threads=8, warm_cache)`, and `(workers=3, remote_cache)`.

2. **First-class Hibou SARIF 2.1.0 output (closing every gap in [SAST-SCANNERS.md](https://github.com/hibouhq/hibou/blob/main/docs/SAST-SCANNERS.md)):**
   - **Driver identity:** `tool.driver.name = "fouine"`, matching a first-party entry in
     Hibou's `scancatalog/catalog.json` and `hibou`'s reproducible apko/cosign release
     pipeline ([Hibou ADR-011](https://github.com/hibouhq/hibou/blob/main/docs/adr/011-reproducible-builds.md)).
   - **Unique compact `ruleId` (`FJ*`, `FG*`, `FR*`, `FT*`, `FK*`, `FH*`, `FD*`)** +
     descriptive `rule.name` slug + full CWE `taxa`/`relationships` (never collapsing
     distinct rules onto one CWE ID like Sighthound).
   - **In-source suppressions with justification ([Hibou ADR-026](https://github.com/hibouhq/hibou/blob/main/docs/adr/026-in-source-suppression-directives.md)):**
     `gosec`-style `// #nosec <ID…> -- <mandatory reason>` (and `# nosec <ID…> -- <reason>`
     in YAML/HCL/Dockerfile) plus explicit `fouine:disable <ID…> -- <reason>` and
     migration aliases (`noopengrep`, `nosemgrep`). Suppressed findings are **always
     emitted** in SARIF with `suppressions: [{ "kind": "inSource", "justification": "…" }]`.
   - **Stable fingerprints:** `fingerprints["matchBasedId/v1"]` + flow-aware
     `partialFingerprints["hibou/flowHash/v1"]`.
   - **Complete `codeFlows`:** Cross-file taint paths and Helm `values.yaml` →
     `templates/*.yaml` provenance chains are emitted as `codeFlows[].threadFlows[]`,
     populating Hibou's `metadata.trace_files` automatically.
   - **Verified incremental coverage manifest ([Hibou ADR-034](https://github.com/hibouhq/hibou/blob/main/docs/adr/034-absence-is-not-resolution.md) / [ADR-036](https://github.com/hibouhq/hibou/blob/main/docs/adr/036-automatic-scan-planning-and-verification.md)):**
     Emits `run.properties.hibouCoverage` proving semantic equivalence to a full scan
     when backed by a verified base `CacheManifest`, plus exact per-file skip reasons
     in `toolExecutionNotifications`.

## Consequences

- **What becomes easy and fast:**
  - Warm PR, pre-push CLI, and IDE saves on a 2M LOC Java/polyglot + IaC monorepo drop
    from tens of minutes to sub-second / single-digit seconds, with mathematical
    equivalence to a full scan rather than unsound diff-file heuristics.
  - Hibou gains a clean-licensed, single-binary SAST + IaC engine that satisfies every
    `ADR-026`, `ADR-034`, `ADR-035`, `ADR-036`, and `ADR-042` contract natively.
  - Separating **framework taint models** (`UnitFacts` + shared source/sanitizer/sink
    catalogs) from individual rules avoids re-walking dataflow `R` times for `R` taint
    rules.

- **Real costs we accept (and bound in [LIMITS.md](../LIMITS.md)):**
  - Building `FlowIR` lowerers for four Tier-1 code languages (Java, Go, Rust, JS/TS)
    plus four IaC formats (Helm, K8s, Terraform, Dockerfile) is substantial compiler
    engineering. We mitigate this by keeping `FlowIR` deliberately small (~15 statement/
    expression forms) and shipping a differential parity harness against OpenGrep's
    annotated rule test corpus from day one.
  - Source-only cross-file resolution without running `javac`/`rustc`/`tsc` is an
    **honest approximation** on heavy reflection, procedural macros, or dynamic monkey-
    patching. Summaries must record conservative resolution bounds rather than silently
    inventing certainty, and optional `SCIP` ingestion provides the escape hatch when a
    build index exists.
  - A custom span-preserving Go-template evaluator for Helm (covering the ~40 core
    Helm/Sprig functions: `include`, `tpl`, `toYaml`, `nindent`, `default`, `merge`,
    `coalesce`, range/with/if) is non-trivial, because existing Rust crates (`gtmpl`)
    are unmaintained and discard spans — see [ADR-008](008-iac-graph-and-helm-provenance.md)
    and [LIMITS.md](../LIMITS.md).

## Alternatives considered

1. **Embed or fork `Corgea/Sighthound` (MIT).**
   *Rejected as engine foundation; accepted as test/rule reference.* Sighthound has no
   Rust language support, no CFG/SSA, no compositional function summaries, no persistent
   cache, and broken SARIF rule IDs/suppressions/codeFlows. Retrofitting compositional
   summaries and IaC graphs onto its heuristic AST provenance walker is harder than a
   clean `FlowIR` + `salsa` core.
2. **Fork `0sec-labs/0security` (`packages/foxguard`, MIT/Apache-2.0).**
   *Rejected as engine foundation; its `semgrep_compat` registry parity methodology is
   adopted as prior art.* `foxguard`'s taint engine is flow-insensitive, lacks Rust
   taint, resolves Java cross-file calls only by bare method name within the same
   directory, has no persistent/remote cache, no distributed worker sharding, and no
   Helm/Terraform-module/K8s graph model.
3. **Wrap `OpenGrep v2.1` and add an external file-hash wrapper cache.**
   *Rejected.* Per-file caching of cross-file taint results is unsound
   ([Hibou ADR-036 §5](https://github.com/hibouhq/hibou/blob/main/docs/adr/036-automatic-scan-planning-and-verification.md)),
   OpenGrep's internal OCaml AST/IL state is not content-addressed or shardable across
   runners, its binary is ~160 MB without an incremental LSP server, and `opengrep-rules`
   has unresolved licensing.
4. **Whole-program CPG / Datalog (`Joern` / `CodeQL` architecture in Rust).**
   *Rejected.* Materializing a whole-program Code Property Graph for 2M LOC of Java
   consumes tens of gigabytes of RAM, resists sharding across small stateless CI workers,
   and lacks clean per-function early cutoff for 50 ms IDE edits. Compositional bottom-up
   summaries (the Meta `Infer` / `Buck2` / `salsa` lineage) trade unbounded whole-heap
   aliasing queries for O(cone) incrementality, bounded memory, and trivial remote CAS
   distribution.
5. **Separate IaC scanner (ship `Trivy` or `KICS` alongside a code-only Rust SAST).**
   *Rejected for core IaC.* Keeping Helm, Terraform, K8s, and Dockerfiles in the same
   summary graph gives developers one rule toolchain, one suppression syntax with
   justifications, one remote cache, live IDE Helm/Terraform cross-file diagnostics, and
   eliminates a 100+ MB Go+Rego runtime dependency. `regorus` (MIT) keeps optional Rego
   policy migration open where needed.
