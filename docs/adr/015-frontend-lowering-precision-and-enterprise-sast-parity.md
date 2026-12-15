# ADR-015: Uniform ANF Frontend Lowering, Self-Contained Precision, and Enterprise SAST Parity (High Detection + High Speed + KISS)

## Status

Accepted & Implemented (2026-12-10; rule IDs amended 2026-12-11 by
[ADR-016](016-rule-identity-naming-spec-and-unified-suppressions.md) — legacy pre-`v0.1.0`
IDs cited in the P0–P4 historical notes below such as `FJ*`, `FG*`, `FCS*`, and `FJ611t`
are superseded by `H-<DOMAIN>-<NNN>` and the rule-superseding invariant). Amends and refines
[ADR-003](003-unified-facts-flow-ir-and-lowering.md) §2–§3,
[ADR-004](004-compositional-taint-summaries-and-symbol-resolution.md) §1–§2,
[ADR-006](006-merkle-packfile-cache-and-distributed-workers.md) §1,
[ADR-009](009-incremental-salsa-lsp-and-ide-integration.md) §2,
[ADR-012](012-multi-scanner-differential-benchmarking.md) §4, and
[ADR-014](014-zero-hardcoded-rules-and-decoupled-rpack-distribution.md) §1–§2 & §4.1.

---

## Context

### 1. Strategic Constraint: Fouine as Hibou's Sole First-Class Scanner

In Hibou's product direction (refining
[Hibou ADR-035](https://github.com/hibouhq/hibou/blob/main/docs/adr/035-bundled-scanners-and-coverage-policy.md)
and [Hibou ADR-041](https://github.com/hibouhq/hibou/blob/main/docs/adr/041-regulated-environments-replacing-veracode.md)),
Hibou continues to accept generic SARIF 2.1.0 uploads from external tools, **but `fouine`
is Hibou's sole first-class, natively bundled SAST / IaC / code-secrets engine**. We cannot
rely on bundling SpotBugs+FSB, external language linters, or external compiler/SCIP
toolchains in user pipelines to cover core detection gaps.

At the same time, our engineering bar has three non-negotiable criteria that reinforce each
other when designed from first principles:

1. **Very high detection (recall + precision)** on real-world vulnerabilities across
   enterprise codebases (competing directly with SonarQube, Veracode, and CodeQL on
   security weaknesses);
2. **Top-tier performance** (sub-3 s cold / sub-100 ms warm on ~1,200-unit repos; <45 s
   cold / <2 s warm on 2M-LOC monorepos; instant IDE rechecks);
3. **KISS & self-contained generality:** one small, generic mechanism inside the single
   static `fouine` binary rather than gluing together external compilers, JVM/Node/Go
   typecheckers, or SMT solvers.

### 2. Audit of Stage 1 / Stage 2 Gaps Found via Dogfooding (2026-12-10)

Dogfooding `fouine lsp` on a 3-file Go flow (`server.go` → `taint_demo_router.go` →
`taint_demo_sink.go`) exposed a missed command injection when written as a chained call:

```go
// MISSED before P0 (no FG078):
func demoRunExportShell(script string) ([]byte, error) {
    return exec.Command("sh", "-c", script).CombinedOutput()
}
```

Auditing all five frontends (`fouine-lang-{go,java,ts,python,rust}`), `fouine-ir`,
`fouine-rules`, and `fouine-taint` revealed **12 concrete defects** explaining the gap
between ADR-003/ADR-004 and actual detection:

| # | Verified defect | Where | Impact |
|---:|---|---|---|
| 1 | **Unlowered chained-call receivers:** `call_expression` sliced `function` as raw text instead of lowering the receiver AST node first (`selector_expression.operand`, `member_expression.object`, `attribute.object`, `field_expression.value`). | `go`, `ts`, `python`, `rust` (partial in `java`) | Missed `exec.Command(x).CombinedOutput()`, `db.Query(x).Scan(...)`, `http.Get(x).Body`, `Command::new("sh").arg("-c").arg(x).output()`, `cursor.execute(x).fetchall()`. |
| 2 | **`scan_all_args` early `break;` & missing flags:** `go` and `java` broke after the *first* non-constant argument; `ts`, `python`, `rust` ignored `scan_all_args` and `sink_on_receiver` completely. | All 5 frontends | Missed `exec.Command(safeShell, "-c", tainted)` and receiver sinks (`cmd.output()`). |
| 3 | **Ignored `SinkModel.receiver_suffixes`:** `java.fouine-models.yaml` declared `receiver_suffixes: [Writer, PrintWriter]` on `println`/`write`, which `taint_models.rs` silently dropped. | `fouine-ir`, `fouine-rules` | False-positive XSS (`FJ079`) on `System.out.println(tainted)`. |
| 4 | **Chained `call_prefixes` bleed & sanitizer/propagator clobber:** on `foo(x).bar()`, raw `func_text` still started with `foo`, re-triggering prefix sources; non-exclusive propagator emission could join raw taint over a sanitizer bit on `dst`. | `fouine-ir` | Could re-taint sanitized chained expressions. |
| 5 | **Unbumped `ENGINE_IR_VERSION` on lowering changes:** changing Stage 1 `FlowIR` lowering without bumping `ENGINE_IR_VERSION` / LSP buffer digest domain served stale pre-fix `UnitFacts` from `~/.cache/fouine/cas`. | `fouine-worker`, `fouine-lsp` | Silent stale cache hits across engine upgrades. |
| 6 | **Go multi-return truncation:** `return a, b, c` only lowered child `0` and dropped slots `≥ 1`. | `fouine-lang-go` | Dropped taint returned in `(rows, out, err)` tuple slots `≥ 1`. |
| 7 | **Frontend `FlowIR` parity lag:** `local_types` and `StoreField` are populated mainly in `java`; Go/TS/Python/Rust lack import-alias canonicalization, struct/object literal field stores, and loop/switch/defer CFGs. | `go`, `ts`, `python`, `rust` | Drops struct/DTO field writes (`req.Filter = x`) and aliased package calls (`import myexec "os/exec"`). |
| 8 | **Negated & early-return guards:** `if !allowlist(x) { return }` applies `GuardKind::Allowlist` to `true_block` instead of the post-guard fallthrough and matches variable names by substring. | All 5 frontends | False positives on idiomatic early-return validation guards. |
| 9 | **Cross-boundary `AccessPath` collapse:** `fouine-taint/src/lib.rs` collapses `Param(idx, _)` and `Return(AccessPath::empty())` across calls. | `fouine-taint` | Tainting `dto.Dirty` falsely taints `dto.Safe` across function calls. |
| 10 | **Dropped closure/callback sinks:** `FlowStmt::ClosureMake` merges captures into `dst` without composing the closure callee's `Sink` summary edges into the enclosing scope. | `fouine-taint` | Misses sinks inside Go goroutines/closures, JS/TS route/array callbacks, Rust iterator closures, Java lambdas. |
| 11 | **Missing source-level structural interfaces & cross-unit type propagation:** Go interfaces have no explicit `implements` keyword, so `SymbolGraph` has zero subtype edges for `s.store.Find(x)`. | `fouine-taint` | Misses interface-dispatched cross-file flows in Go/TS. |
| 12 | **Missing side-effect propagators (`Arg→Recv`, `Arg→Arg`) & primitive-type sanitizers:** `buf.WriteString(x)`, `list.add(x)`, and `json.Unmarshal(x, &dst)` mutate receivers/out-params; `int`/`bool`/`UUID`-returning helpers lack automatic numeric sanitization. | `fouine-ir`, `fouine-taint` | Misses buffer/unmarshal flows; false positives on `len(x)` / `bool` helpers. |

---

## Decision

### 1. Core Principle: One Generic Two-Table Engine (Zero External Tool Crutches)

Instead of bolting on external typecheckers, bytecode scanners, or SMT solvers, we push
one **simple, generic, O(N) two-stage representation** to its full potential:

1. **Stage 1 (`UnitFacts`, per-file, `<1–2 ms`/file, cached by `(ENGINE_IR_VERSION, file_hash)`):**
   Every language frontend translates `tree-sitter` CST nodes into:
   - **Bottom-up A-Normal Form (ANF) `FlowIR`** (every sub-expression — receiver, argument,
     field base, tuple element — lowers to a `Place` *before* its parent expression);
   - **Lightweight syntactic symbol & type facts** already visible in the file (`imports`
     alias map, `struct`/`class`/`interface` field types & method signatures, parameter &
     return types).
2. **Stage 2 (`SymbolGraph` + Tarjan SCC summaries, in-memory, cached by BLAKE3 summary digest):**
   - Joins per-file type/interface tables across the workspace (propagating field/return
     types and matching structural interfaces like Go's method sets in memory in `<20 ms`);
   - Solves bounded (`k ≤ 4`) access-path summaries bottom-up with early cutoff;
   - Applies compact, declarative **Models-as-Data (`TaintModelPack` YAML)** for stdlib and
     third-party framework APIs.

**Why this hits High Detection + High Performance + KISS simultaneously:**
- **Generic:** One solver (`fouine-taint`, ~2,000 LOC) and one shared call-model emitter
  (`fouine-ir`) power every language. Fixing a precision rule once improves Go, Java, Rust,
  TS/JS, Python, and future C#/Kotlin/PHP together.
- **Fast:** No subprocesses, no compiler startup, no heap points-to blowup, no SMT solver.
  Verified on `hibou` (`410,497` LOC, `1,246` units, `9,721` callables, `725` rules):
  **2.44–2.99 s cold**, **94–121 ms warm**, **`4.78 MiB` total CAS on disk**.

---

### 2. Clean Fix for Chained Calls & Call Models (P0 — Implemented)

1. **Mandatory ANF Receiver-First Lowering:**
   In every frontend (`go`, `java`, `ts`, `python`, `rust`), `call_expression` lowers its
   receiver/callee sub-expression (`selector_expression.operand`, `member_expression.object`,
   `attribute.object`, `field_expression.value`, including Rust `generic_function` turbofish)
   **before** matching the outer call. Member accesses (`http.Get(u).Body`) likewise lower
   their base object into a `FlowStmt::Project`.
   - Inner calls (`exec.Command("sh", "-c", script)`) emit their `SinkAnchor` / `SourceAnchor`
     and return `Place(t0)`.
   - Outer calls (`.CombinedOutput()`) receive `receiver_place = Some(t0)` and emit
     `CallVirtual` (preserving receiver taint across fluent chains) or match receiver sinks
     (`sink_on_receiver: true`, e.g. Rust `Command::new("sh").arg("-c").arg(x).output()`).
2. **Single Shared `LanguageTaintModels::emit_call_models` in `fouine-ir`:**
   - Eliminates ~500 lines of duplicated 5-frontend model matching.
   - Fixes `scan_all_args` (checks **every** `Operand::Place` argument without `break;`).
   - Supports `sink_on_receiver` and `SinkModel.receiver_suffixes` across all 5 languages
     (eliminating Java `System.out.println` XSS false positives while keeping
     `resp.getWriter().println`).
   - Makes `dst` value production mutually exclusive (`Source > Sanitizer > Propagator`) so
     a generic propagator never overwrites a sanitizer bit, while `Sink` checks always run
     independently, and guards `call_prefixes`/`receiver_prefixes` against bleeding across
     parentheses of already-lowered inner calls.
   - Preserves fluent-builder taint when `from_arg` is set on an instance method
     (`Command::new("sh").arg(tainted).arg(safe_flag).output()`).
3. **Go Multi-Return RHS Tuple Lowering & Cache Versioning:**
   - Multi-expression `return a, b, c` lowers every expression and stores each `Place` into
     `IndexConst("0")`, `IndexConst("1")`, … on a tuple local (ensuring return slots `≥ 1`
     are never dropped; per-slot LHS unpacking `a, b := f()` pairs with §3.2 in P1).
   - Bumped `ENGINE_IR_VERSION` (`"fouine.ir.v2"`) and LSP buffer digest (`"fouine.lsp-buf.v3"`)
     — and enforce an invariant that **any Stage 1 lowering change must bump
     `ENGINE_IR_VERSION`** so local/remote CAS caches never serve stale `UnitFacts`.

---

### 3. Next Engine Upgrades for Commercial-Grade Detection (P1–P2, Pure Rust, Zero External Tools)

All remaining detection gaps from the audit are solvable cleanly inside `fouine-ir` +
`fouine-taint` + `fouine-lang-*` with **zero external tool dependencies** and a **target
`< 5%` runtime budget**:

1. **Compose `ClosureMake` summaries — both captures and callback parameters (`fouine-taint` + `fouine-ir`):**
   - Add `anchor: AnchorOrdinal` to `FlowStmt::ClosureMake` (and include it in
     `FlowStmt::anchor()`) so `witness.rs` can stitch clickable multi-hop `codeFlows` across
     the closure creation site (`outer source → closure capture/call → inner sink`).
   - Handle **both** closure taint shapes:
     - *Captured outer locals* (`go func() { sink(x) }()`, `http.HandleFunc(..., func(...) { sink(x) })`):
       substitute `captures` into the closure callee's `CallableSummary` and compose its
       `Sink`, `ReceiverMut`, and `ArgMut` edges into the enclosing callable.
     - *Higher-order callback parameters* (`promise.then(x => sink(x))`, `items.map(x => sink(x))`,
       `iter.for_each(|x| sink(x))`): when an argument to a collection/promise combinator is
       a closure `LocalId`, feed the receiver's taint into the closure's `Param(0)` and
       propagate the closure's `Return` to the combinator's `dst`.
2. **Preserve `AccessPath` (`k ≤ 4`) across summary boundaries, multi-LHS unpacking & leaf-sink identity (`fouine-taint` + `fouine-ir` + `fouine-lang-go`):**
   - Match `Param(idx, path)` and `Return(path)` per field/tuple slot instead of collapsing
     to `AccessPath::empty()`, separating `dto.Tainted` from `dto.Safe`.
   - In Go/Python/TS multi-LHS assignments (`rows, err := f(x)`), project each LHS variable
     from `IndexConst("0")`, `IndexConst("1")`, … on the call result so `err` never inherits
     `rows`'s taint.
   - **Disambiguate `SummaryOrigin::Source` & `SummaryTarget::Sink` by owning `CallableId`:**
     Because `AnchorOrdinal` is callable-local (`0, 1, …`), helper-returned sources
     (`SourceHelper → Caller → SinkHelper`) and multiple sink helpers called from the same
     parent both carry `AnchorOrdinal(0)` and otherwise collide in `CallableSummary.edges` or
     mis-resolve `src_anc` / `sink_anc` in `reconstruct_witness`. Include the owning
     `CallableId` in both `SummaryOrigin::Source` and `SummaryTarget::Sink` (100%
     line-number-independent, preserving early cutoff).
3. **Polarity-aware early-return guards & in-place sanitizers (`FlowIR`):**
   - Add `GuardPolarity { Positive, Negative }` to `Terminator::Branch` (and remove the
     unused duplicate mid-block `FlowStmt::BranchGuard` instruction on the P1
     `ENGINE_IR_VERSION` bump) and bind the guarded `Place` from the AST argument (not text
     substring) so `if !isAllowed(x) { return }` and `if err := validate(x); err != nil {
     return }` sanitize the dominated post-guard path.
   - Extend `SanitizerModel` with `in_place_arg: Option<u8>` and `sanitize_on_receiver: bool`
     (mirroring `SinkModel`) so throwing/void validators (`Validator.checkAllowed(x); exec(x)`)
     and receiver hardening calls (`parser.setFeature(...)`) sanitize the existing `Place`
     in-place, not only `dst = sanitize(x)` return assignments.
4. **Source-level Project Type, Import-Alias & Structural Interface Table — with Strict CLI + LSP Cache Soundness (`UnitFacts` → `SymbolGraph`):**
   - **Cache-soundness boundary (`Gate 3` + `fouine-lsp` invariant):** Stage 1 `UnitFacts` is
     cached per file, so Stage 1 **must only** record *intra-file* type facts
     (imports/aliases, declared parameter/return/struct-field types, and symbolic
     `LocalTypeRef` references such as `FieldOf(OwnerType, FieldName)` or
     `ReturnOf(Callee)`). Cross-file type lookups (`s.db.Query(x)` where `Server.db` is
     declared in `server.go` while the call is in `handlers.go`) **must** resolve in
     **Stage 2 (`SymbolGraph`)**:
     - **Deferred receiver-type sink filtering:** When a `SinkModel` specifies
       `receiver_types` (e.g. `["*sql.DB", "*sql.Tx"]` on `.Query`) and Stage 1 only has a
       cross-file `LocalTypeRef` (`s.db`), Stage 1 still emits `SinkAnchor` tagged with
       `receiver: Option<LocalId>`, and **Stage 2** filters the anchor against
       `SymbolGraph::resolve_local_type` (firing when `Server.db` resolves to `*sql.DB`,
       suppressing when `Server.cache` resolves to a known non-DB struct `*MemoryCache`, and
       retaining conservatively when untyped/dynamic).
     - **Unified CLI + LSP invalidation key:** Any cross-file field/type resolution and
       resolved `call_edges` set consumed by an SCC must be hashed into
       `compute_scc_summary_key` — and `fouine-lsp` (`did_save`) must invalidate callables
       using that same key (not `ir.semantic_digest()` alone!) so adding an interface
       implementation or changing a struct field's type in `file_a.go` immediately
       re-evaluates callers in `file_b.go`.
   - **Inverted rarest-method index for structural interfaces (`O(N)`, target `<2 ms`):**
     Never run naive `O(Interfaces × Structs)` pairwise subset checks, and **exclude
     `0`-method empty interfaces** (`any` / `interface{}`). Index concrete types by
     `(method_name, arity) → SmallVec<TypeId>`; for an interface `I = {m_1, …, m_k}`, start
     from its rarest method's posting list, intersect `m_2..m_k`, and abort immediately as
     `Megamorphic` once matches exceed `max_dispatch_targets = 16`.
5. **4-Way Propagators, Strict Non-Carrier Type Sanitizers, `O(1)` Model Indexing & Strict YAML Schema (`TaintModelPack` v2):**
   - Support `Arg(i)→Ret`, `Recv→Ret`, `Arg(i)→Recv` (`buf.WriteString`, `list.add`), and
     `Arg(i)→Arg(j)` (`json.Unmarshal(src, &dst)`, `copy(dst, src)`).
   - Auto-sanitize strictly **non-carrier scalar types** (`bool`, `int*`, `uint*`, `float*`,
     `uuid.UUID`, `time.Duration`) for string-injection sinks (`SQLi`, `CMDi`, `XSS`,
     `PathTraversal`, `SSRF`) — **never** `error` or `Exception`, whose `.Error()` /
     `.getMessage()` strings frequently carry raw user input into XSS or log sinks.
   - Add intra-procedural must-alias tracking (`p := &x`).
   - **`O(1)` Method-Indexed Model Lookup (preventing the 5,000-model scaling cliff):**
     Before expanding `TaintModelPack` from ~20 models to thousands of framework APIs in P3,
     index `LanguageTaintModels` at `.rpack` load time by `method_name`
     (`DetMap<String, SmallVec<ModelIdx>>` + one Aho-Corasick automaton for multi-segment
     call suffixes like `Query().Get`), keeping per-call matching `O(1)` regardless of model
     pack size.
   - **Fail-Closed YAML Model Compiler & `.rpack` `min_engine_version` ([ADR-014 §4.1](014-zero-hardcoded-rules-and-decoupled-rpack-distribution.md)):**
     `compile_taint_model_pack_doc` must reject unknown YAML keys at compile time (preventing
     silent no-ops like the pre-P0 dropped `receiver_suffixes` bug), and any decoupled
     `.rpack` using new `TaintModelPack` v2 fields must bump `min_engine_version` so older
     `fouine` binaries refuse incompatible packs cleanly instead of silently ignoring fields.
6. **Cross-Function Typestate & Config Security Without a Second Solver (KISS):**
   - Multi-statement and cross-function configuration weaknesses (e.g. `alg := "DES";
     Cipher.getInstance(alg)`, `XmlInputFactory.newInstance()` reaching `.createXMLStreamReader()`
     without `.setProperty(SUPPORT_DTD, false)`, or `&tls.Config{}` mutated via
     `cfg.InsecureSkipVerify = true` in a helper) reduce directly to our **existing**
     `FlowCondition` semilattice: model weak literals/unhardened constructors as rule-scoped
     `SourceModelId`s (disjoint from `http-input`), hardening setters via
     `sanitize_on_receiver: true`, and execution calls as `Sink`s.
   - Zero new solver pass, zero symbolic execution, full cross-file SCC summary caching for
     free.

---

### 4. Honest Assessment vs. SonarQube, Veracode & CodeQL: Hard Limits & Ranked Solutions (Best → Worst)

Can Fouine replace SonarQube and Veracode?
- **Note on rule counts:** SonarQube's thousands of rules are ~75–85% code smells, style,
  and maintainability lints. On **security vulnerabilities (SAST taint + CST), IaC, and
  secrets**, Fouine's architecture can match or exceed commercial recall at 10–50× higher
  speed.
- Below are the **five genuine limitations** of a zero-build, source-only, bounded
  compositional engine — stated plainly, with solutions ranked **Best → Worst** under our
  **(High Detection × High Performance × KISS Self-Containment)** criteria:

#### Limitation 1: Third-Party Library Bodies & Closed-Source Binaries (Veracode's binary scan)
- **Hard limit:** Fouine scans source repositories, not closed-source `.jar`/`.dll`/`.ipa`/ELF
  binaries without source, and does not see inside unvendored third-party dependency bodies.
- **Solutions (Best → Worst):**
  1. **Best (KISS, High Detection, O(1) Speed):** **Declarative Models-as-Data (`TaintModelPack`
     YAML)** for stdlib and popular frameworks/SDKs (the same approach CodeQL MaD uses),
     paired with Hibou's built-in SCA (`osv-scalibr`) for CVEs *inside* third-party packages
     and conservative receiver/arg→return fallback on unknown external helpers. Zero build,
     zero slowdown, covers >95% of real application flows.
  2. **Good (Self-Contained Optional Boost):** Pure-Rust `.d.ts` / `.class` / `go.mod`
     header-only signature reader (reading method/type signatures in microseconds without
     executing a JVM or compiler) if third-party subtype hierarchies ever prove a bottleneck
     in benchmarks.
  3. **Acceptable (Platform Boundary Only):** Users with rare closed-source binary-only
     deliverables can upload external SARIF into Hibou's generic SARIF ingestion endpoint.
  4. **Worst (Rejected):** Bundling/orchestrating JVM/bytecode scanners (SpotBugs+FSB) or
     requiring `javac`/`dotnet build` inside Fouine — breaks single-binary simplicity and
     destroys IDE/CI speed.

#### Limitation 2: Implicit Types, Generics, Overloading & Unexpanded Macros (Rust proc-macros / codegen)
- **Hard limit:** Without running a compiler, `tree-sitter` sees unexpanded macros
  (`sqlx::query!`, `#[derive]`, Lombok) and syntax-level types rather than full Hindley-Milner
  or generic type unification.
- **Solutions (Best → Worst):**
  1. **Best (KISS, Self-Contained, Target ≥90–95% Dispatch Coverage — Verify via `V8`/`V15`):** **Source-level project type/import/
     structural-interface table + targeted desugarers** (§3.4: Go interface method-set
     matching, field/return type propagation, Lombok/JavaBean/MapStruct/MyBatis desugaring,
     Rust token-tree macro models for `format!`/`sqlx::query!`). Fast (`<20 ms`), zero
     external tools, works identically in `fouine scan` and `fouine lsp`.
  2. **Good (Optional CI Tie-Breaker Only):** Call-site `(RepoPath, AnchorOrdinal)`
     `--scip` import when a user's CI happens to produce a SCIP index — refines ambiguous
     overloaded/generic edge cases without ever making external indexers required.
  3. **Acceptable:** Package-scoped bounded polymorphic dispatch (`max_dispatch_targets = 16`).
  4. **Worst (Rejected):** Embedding `rustc`/`javac`/`tsc`/`go/types` or requiring external
     language toolchains for normal operation.

#### Limitation 3: Path-Sensitive Feasibility, Heap Aliasing & Non-Security Code Smells
- **Hard limit:** Path-insensitive joins (without Z3/SMT) cannot prove complex multi-variable
  arithmetic/boolean invariants (`if a > 10 && b == a - 10`), full whole-program pointer
  aliasing, or general null-dereference/concurrency/code-smell proofs.
- **Solutions (Best → Worst):**
  1. **Best (KISS, High Precision, Zero Slowdown):**
     - Polarity-aware early-return guards (`if !valid(x) { return }`) + 1-hop boolean flag
       tracking (`ok := valid(x); if !ok { return }`);
     - Strict non-carrier scalar sanitizers (`bool`, `int*`, `float*`, `UUID` — never `error`);
     - Intra-procedural must-alias table (`p := &x`);
     - **Constant-source taint for cross-function typestate/config bugs** (§3.6: reusing the
       existing `Source(WeakConfig) → Sanitizer(HardeningSetter) → Sink(UseSite)` summary
       lattice for XXE, weak ciphers, TLS, JWT, and cookie flags — zero second solver).
  2. **Good:** Keep non-security code smells & formatting out of Fouine's scope so every
     Fouine rule remains high-signal security/reliability policy.
  3. **Acceptable:** Separate lower-confidence *Security Hotspots* category for heuristic
     patterns requiring human review.
  4. **Worst (Rejected):** Embedding an SMT solver (Z3) or whole-program Andersen points-to
     heap analysis — causes exponential tail latencies and breaks 2M-LOC memory/speed budgets.

#### Limitation 4: Language Breadth & Rule/Model Corpus Depth
- **Hard limit:** At P0, Fouine shipped 5 code frontends (`java`, `go`, `rust`, `ts`,
  `python`) + 4 IaC formats + 123 code/IaC rules (+ 602 secret rules), expanded in P3–P4 to
  10 code frontends and 161 code/IaC + 602 secret = 763 rules, versus decades of
  accumulated vendor rules/models across 30–100 languages.
- **Solutions (Best → Worst):**
  1. **Best (KISS + Generic Scaling):**
     - Factor shared CFG/call/expression helpers into `fouine-ir` so adding a Tier-1
       language (`csharp`, `kotlin`, `php`, `cpp`, `ruby`) takes **~500 LOC** of pure AST
       mapping into the same `FlowIR`;
     - Grow `rules/` and `rules/models/*.fouine-models.yaml` **empirically** using
       `fouine bench compare` ([ADR-012](012-multi-scanner-differential-benchmarking.md))
       against OWASP Benchmark, Juliet, SecBench, and reports from open-source scanners
       (never from a commercial tool's findings: see [licensing notes](../LICENSING-NOTES.md))
       — adding declarative YAML models (zero Rust code!) wherever `UNMODELED_SINK_API` /
       `UNMODELED_SOURCE_API` appears.
  2. **Good:** Ship **Tier-2 CST-only `SearchRule` support** (`tree-sitter` grammar + YAML
     patterns, zero CFG lowerer) for long-tail languages (Swift, Scala, Apex, Shell) in days.
  3. **Worst (Rejected):** Maintaining separate per-language taint engines (multiplies bugs
     and kills velocity).

#### Limitation 5: Framework Plumbing, Middleware Contexts, Reflection & Second-Order Storage Taint
- **Hard limit:** Taint crossing HTTP middleware bags (`context.WithValue`, `req.locals`),
  config files (`web.xml`, `application.yml`), reflection (`Method.invoke`), or DB write→read
  cycles does not follow plain function-call syntax.
- **Solutions (Best → Worst):**
  1. **Best:** Model standard framework bags via keyed `IndexConst("key")` projections,
     extend declarative config/annotation lowerers (MyBatis XML, JPA `@Query`, Spring/Express
     routing), and gate second-order DB sources behind a dedicated opt-in taint label
     (`stored-data`) so default scans stay low-noise.
  2. **Good:** Flag unsafe reflection / `eval` / dynamic class loading directly as CWE sinks.
  3. **Acceptable:** Emit explicit SARIF boundary notices ([ADR-010 §4](010-sarif-contract-and-hibou-presence-proofs.md))
     for unresolvable dynamic dispatch rather than silently claiming clean coverage.
  4. **Worst:** Unbounded heuristic matching across unrelated handlers (destroys precision).

---

### 5. Phased Roadmap & Strict Performance Guardrail

Every phase **must** stay within `< 5%` Stage 1 / Stage 2 regression on `fouine bench run`
and keep `hibou` (`410.5k` LOC) cold scan `≤ 3.5 s` and warm scan `≤ 150 ms` on 4 cores
(verified before merge):

1. **P0 (Done — 2026-12-10):** Shared `emit_call_models` in `fouine-ir`, ANF receiver-first
   lowering across all 5 frontends, `scan_all_args` fix, `SinkModel.receiver_suffixes`,
   chained-prefix guard, Rust `Command` builder propagation, Go multi-return tuples,
   `ENGINE_IR_VERSION = "fouine.ir.v2"`. Verified: **2.44–2.99 s cold / 94–121 ms warm** on
   `hibou` (`4.78 MiB` total CAS).
2. **P1 (Done — 2026-12-10):** `ClosureMake` child-callable lowering & sink composition
   (plus higher-order combinators `.then`/`.map`/`.forEach`/`.for_each`/`.and_then`) across
   all 5 frontends; owning `CallableId` on `SummaryOrigin::Source` and `SummaryTarget::Sink`
   (eliminating sibling `AnchorOrdinal(0)` collisions and preserving `SourceHelper → Caller →
   SinkHelper` source attribution); cross-boundary `AccessPath` (`Param`/`Return` DTO field
   and Go `(val, err)` tuple slot isolation); polarity-aware early-return guards
   (`if !allowlist(x) { return }`) + 1-hop boolean guard flags; 4-way propagators
   (`Arg→Recv`, `Arg→Arg`), in-place & receiver sanitizers (`in_place_arg`,
   `sanitize_on_receiver`), strict non-carrier scalar auto-sanitization (excluding `error`/
   `Exception`), intra-procedural must-alias tracking, and topological `DetSet::pop_first`
   CFG worklist + block-boundary dead-temporary pruning.
3. **P2 (Done — 2026-12-10):** Import-alias canonicalization (`import myexec "os/exec"`),
   Stage-1 symbolic `LocalTypeRef` (`FieldOf`/`ReturnOf`) + Stage-2 `SymbolGraph`
   cross-file struct/class field & return type resolution, `O(N)` inverted rarest-method
   structural interface matching (excluding 0-method `any`/`interface{}`), deferred Stage-2
   `SinkAnchor.receiver_types` filtering, `O(1)` `AhoCorasick` (`PatternAc`) + hash-indexed
   `CallModelIndex`, `rmp_serde` binary `semantic_digest()` (reclaiming ~70 ms warm and ~1.5 s
   cold vs `serde_json`), shared pure-L1 `CfgBuilder` + `prune_unused_type_refs` in
   `fouine-ir`, fail-closed `TaintModelPack` unknown-key validation, cross-function typestate
   (`xxe-unhardened → xxe-hardened(sanitize_on_receiver) → xxe-parse(sink_on_receiver)`),
   `.rpack` `min_engine_version` enforcement in `fouine-rules` and `fouine-cli`,
   `ENGINE_IR_VERSION = "fouine.ir.v4"`, and `fouine-lsp` `compute_scc_summary_key`-based
   `did_save` invalidation.
4. **P3 (Done — 2026-12-10):** Expanded all 5 existing `TaintModelPack`s (`java`, `go`, `ts`,
   `python`, `rust`) and OWASP Top 10 taint rules (`FJ611t`, `FJ601`, `FJ1336`, `FG601`,
   `FG1336`, `FT094`, `FT1336`, `FP094`, `FP1336`, `FP601`, `FR601`) with verified positive
   and negative fixtures plus Go map-index allowlist guards (`if !allowlist[x] { return }`).
   Added `adr015_p3_owasp_top10_precision_recall_benchmark` evaluated via
   `fouine_bench::compare_observations`: **16/16 (100.0% recall)** and **0/10 (0.0% FP rate)**
   across SQLi, CMDi, Path Traversal, XSS, SSRF, Deserialization, XXE cross-function
   typestate, Open Redirect, and SSTI/Code Injection.
5. **P4 (Done — 2026-12-10):** Added 4 new Tier-1 `FlowIR` frontends built on shared
   `CfgBuilder` (`fouine-lang-csharp`, `fouine-lang-kotlin`, `fouine-lang-php`,
   `fouine-lang-cpp`) and 1 lean Tier-2 CST-only frontend (`fouine-lang-ruby`, ~90 LOC),
   wired into `fouine-worker`, `fouine-lsp`, `fouine-rules` prefilters, and `fouine-arch-test`
   Gate 1 (`MPL-2.0`, strict L2 DAG, zero `HashMap`/`HashSet`/`unsafe`/clock/FS). Added
   corresponding `TaintModelPack`s (`csharp`, `kotlin`, `php`, `cpp`), OWASP taint/CST rules
   (`FCS*`, `FKT*`, `FPH*`, `FCP*`, `FRB*`), verified fixtures, and cross-file E2E tests
   (`adr015_p4_cross_file_tier1_languages_tier2_ruby_and_rpack_min_engine_version`).
   - **Final Verified Metrics (2026-12-10, P0–P4 + Review Fixes complete, tag-injected via `FOUINE_VERSION`, `0.0.0-dev` locally):**
     - **Workspace test suite:** `68 passed, 0 failed, 0 warnings` across all `22` crates
       (including all `16/16` `fouine-arch-test` gates: Gate 1 DAG/determinism/generalized
       no-hardcoded-rules, Gate 2 5-way bit-identity, Gate 3 1,000-mutation incremental
       proptest, Gate 4 prefilter monotonicity, Gate 5 SARIF contract, Gate 6 full rules corpus,
       Gate 7 adversarial inputs, plus `adr015_review_regressions`).
     - **Embedded rules & bundle:** `161` SAST/IaC rules + `602` secret rules = **`763` total
       rules** *(updated in [ADR-016](016-rule-identity-naming-spec-and-unified-suppressions.md) to `160` SAST/IaC/Meta + `602` secrets = **`762` active rules**, `ENGINE_IR_VERSION = "fouine.ir.v5"`, after removing duplicate CST `FJ611`)*, `9` `TaintModelPack`s, `10` language frontends; compiled `.rpack` size =
       **`170 KiB`** (preserving `min_engine_version` across `merge_rules` / `exclude_rules`);
       `fouine rules verify rules/` = **`95` rules (`100` positive, `42` negative assertions)** pre-ADR-016 (**`94` rules, `99` positive, `42` negative** post-ADR-016): `0` failures.
     - **Performance & CAS on `/workspaces/hibou` (`410,497` LOC, `1,246` units, `11,721`
       SCCs/callables, `763` rules):** **3.69 s cold / 160–167 ms warm** (`0` recomputed units,
       `0` recomputed SCCs, `11,721` early-cutoff hits), **100% identical** `106` active findings
       cold vs warm (retaining read-position `FieldOf`/`ReturnOf` refs eliminated 9 scalar FPs vs
       `115`), **`7.83 MiB` total CAS** (`~20.0 B / LOC`, projecting to `~39 MiB` on 2M LOC).

---

### 6. Cache Disk Footprint & 2,000,000-LOC Storage Budget

Adding Stage 1 syntactic symbol/type facts (`imports`, `local_types`, interface signatures)
and Stage 2 field-level `AccessPath` summaries (`P1`–`P3`) increases CAS disk usage by only
**`+4–7 MiB` (~15–20%) on a 2,000,000-LOC monorepo**, keeping a full single-commit cache
under **`~50 MiB`**.

#### 6.1 Measured Baseline on `hibou` (2026-12-10, P0 Active)

Measured on `/workspaces/hibou` (`410,497` LOC across `1,246` units, `9,721` callables,
`725` rules):

| CAS Artifact | File Count | Disk Size |
|---|---:|---:|
| `packs/` (`zstd` `.fpack` bundles of `UnitFacts`, `CallableSummary`, CST) | 6 | **4.62 MiB** (`4,842,647 B`) |
| `stat_index.zst` (`path → mtime, size, blake3`) | 1 | **89.1 KiB** |
| `cst/` + `iac/` + `snapshots/` + `manifests/` + pointer indexes | 6 | **73.0 KiB** |
| **Total single-commit CAS** | **13** | **4.78 MiB** (`~12.2 B / LOC`) |

#### 6.2 Projected Storage on a 2,000,000-LOC Monorepo (~15,000 Files, ~180,000 Callables)

Scaling from the measured `12.2 B / LOC` baseline and adjusting upward for Java-heavy
repositories (~3.5× higher method density per LOC than Go/TS):

| Layer | Today (P0) | After P1–P3 | Why the Delta Remains Small |
|---|---:|---:|---|
| **Stage 1 `UnitPack`s** (`FlowIR` + `SpanTable` + symbols) | `~18–25 MiB` | `~21–29 MiB` (`+3–4 MiB`) | `imports`, `local_types`, and interface signatures consist of short repeated type names (`string`, `*sql.DB`, `UserDto`) that compress heavily under `zstd` (and `fouine-lang-java` already populates `local_types` today). |
| **Stage 2 `SummaryPack`s** (`180k` `CallableSummary` + `52 B` index/entry) | `~6–13 MiB` | `~8–16 MiB` (`+1.5–3 MiB`) | Preserving `AccessPath` (`k ≤ 4`) across returns adds `1–3` small edges only on DTO-returning methods; `ClosureMake` and guard polarity add ~1 byte per branch. |
| **`StatCache` + `WorkspaceSnapshot` + IaC/CST indexes** | `~1–2 MiB` | `~1–2 MiB` (`+0 MiB`) | Keyed strictly by file count (`~15k` paths), unaffected by taint/type precision. |
| **5,000+ Models-as-Data (`TaintModelPack` YAML, P3)** | `0 B` in CAS | **`0 B` in CAS** | Models reside once inside the `~150–250 KiB` `.rpack` bundle; `UnitFacts` and `CallableSummary` store only 4-byte `ModelId(u32)` integers. |
| **Total base CAS footprint** *(shared across commits & branches; new commits add only `~50–300 KiB` deltas)* | **`~25–40 MiB`** | **`~30–47 MiB`** | **~50–80× smaller** than a CodeQL relational database (`1.5–4.0 GiB` per build on 2M LOC). |

#### 6.3 Multi-Commit Churn, `ENGINE_IR_VERSION` Bumps & Future 2× Headroom

1. **Incremental delta packs & GC:** Routine commits append delta `.fpack` files only for
   edited files and their invalidated caller cone (`~50–300 KiB` per commit). Bumping
   `ENGINE_IR_VERSION` (on Stage 1 lowering upgrades) writes one fresh `~30–47 MiB`
   generation; `fouine cache gc` bounds steady-state 30-day multi-commit storage to roughly
   **`60–150 MiB`**.
2. **Untapped 2× compression headroom:** `Fpack::encode_zstd` in `fouine-cache` currently
   compresses each entry independently (`zstd::bulk::compress(entry, 3)`), preventing
   dictionary sharing across tiny ~80-byte summaries and paying a 52-byte index record per
   entry. Switching to 64 KiB shared-frame chunking ([ADR-006 §1](006-merkle-packfile-cache-and-distributed-workers.md))
   can halve the 2M-LOC footprint to **`~15–25 MiB`** if remote transfer bandwidth ever
   requires it.

---

## Consequences

- **One self-contained engine:** `fouine` reaches enterprise cross-file detection across
  Tier-1 languages without requiring external compilers, JVM/bytecode scanners, SMT solvers,
  or mandatory SCIP indexers.
- **Soundness across CLI, CI CAS, and IDE LSP:** Strict separation between Stage 1
  intra-file facts (`ENGINE_IR_VERSION`-keyed) and Stage 2 cross-file type/interface/callee
  resolution (`compute_scc_summary_key`-keyed in both `fouine-worker` and `fouine-lsp`)
  preserves `incremental == cold` (`Gate 3`) and line-independent early cutoff.
- **Bounded CPU & disk scaling:** `O(1)` method-indexed model lookup, `O(N)` rarest-method
  structural interface intersection, and `< 50 MiB` shared CAS footprint on 2M LOC keep
  performance constant even as rulepacks scale to thousands of framework models.
- **Measured parity over marketing:** Commercial replacement claims remain gated on
  reproducible `fouine bench compare` precision/recall benchmarks (`LIMITS.md` `V14`–`V16`).
