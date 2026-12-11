# ADR-004: Compositional taint summaries, Tarjan SCC fixpoints, source-level hierarchy resolution, and lazy witness stitching

## Status

Proposed (2026-12-07; amended 2026-12-10 by [ADR-015](015-frontend-lowering-precision-and-enterprise-sast-parity.md) — cross-boundary `AccessPath` preservation, `ClosureMake` sink composition, Go structural interfaces, and call-site SCIP overlays). Refines [ADR-001](001-compositional-sast-and-iac-engine.md) and
depends on [ADR-003](003-unified-facts-flow-ir-and-lowering.md).

## Context

To scan a 2,000,000 LOC Java/polyglot monorepo deterministically, cache summaries in CI,
and invalidate only affected callers in the CLI and IDE, our inter-procedural taint
analysis must satisfy four mathematical and systems properties simultaneously:

1. **Bottom-up compositionality:** Analyzing `f()` must depend *only* on `f()`'s own
   `CallableIr` and the **summaries** of `f()`'s callees — never on `f()`'s callers or
   callees' ASTs.
2. **Termination and order-independence on recursive call cycles:** Mutually recursive
   functions (`A ↔ B`) must converge to the exact same summary regardless of which node
   is visited first or how many threads are running.
3. **High early-cutoff rate:** Routine edits inside `f()` that do not change how taint
   flows from `f()`'s inputs/sources to `f()`'s outputs/sinks must produce **byte-for-byte
   identical summary bytes**, halting upward invalidation immediately.
4. **Full `codeFlows` traces without bloating summaries:** SARIF requires multi-file
   step-by-step witness paths (`source → hop1 → hop2 → sink`), yet storing concrete file
   line numbers inside summaries would destroy early cutoff whenever lines shift!

## Decision

### 1. The Finite Join-Semilattice of Transfer Summaries

Each `CallableSummary` is a canonical, sorted set of **Transfer Edges** over a finite
join-semilattice `(Summary, ⊑, ⊔, ⊥)`:

```text
SummaryOrigin  ::= Param(u16, AccessPath)
                 | Receiver(AccessPath)          // `this` / `self`
                 | Source(SourceModelId, AnchorOrdinal)

SummaryTarget  ::= Return(AccessPath)
                 | ArgMut(u16, AccessPath)       // `by-side-effect` (e.g., list.add, buf.write)
                 | ReceiverMut(AccessPath)       // builder / setter mutation `this.x = param`
                 | Sink(SinkModelId, u8, AnchorOrdinal)
```

Each edge `(SummaryOrigin, SummaryTarget)` carries a `FlowCondition`:
- `labels: LabelBitSet` — active taint labels (supporting Semgrep taint labels & boolean
  `requires` expressions);
- `sanitized_by: SanitizerBitSet` — sanitizers unconditionally dominating this transfer
  path (so a rule sanitized by `S_sql` drops the edge while a rule requiring `S_xss`
  retains it — solving **per-rule sanitization** cleanly in one shared summary pass!);
- `hop_rank: u16` — minimal call-depth length (used only for deterministic shortest-path
  witness selection, capped at `MAX_HOPS = 32`);
- `via_call: Option<AnchorOrdinal>` — the callable-local ordinal of the call/anchor that
  realized the shortest edge (**ordinal, never line number!**).

**Monotonicity & Determinism Proof Sketch:**
- For a given callable, the sets of parameters, bounded `AccessPath`s (`k ≤ 4` over
  syntactic field names in the SCC), and active `ModelId`s are **finite**.
- Joining two parallel control-flow paths `(c1 ⊔ c2)` unions active `labels`, **intersects**
  unconditional `sanitized_by` bitsets (`must-sanitize` semantics: a value sanitized in
  only one `if` branch remains unsanitized after the join!), and picks the minimum
  `(hop_rank, via_call)` tuple.
- Because `⊔` is associative, commutative, and idempotent over a finite domain, chaotic
  iteration within any CFG or recursive SCC is guaranteed to reach a **unique least
  fixpoint** in finite steps.

### 2. Project-wide Symbol, Type Hierarchy, and DI Resolution (No-Build + Optional SCIP)

Before condensing the call graph, Stage 2 constructs a deterministic `SymbolGraph` from
all `UnitFacts` (cached incrementally per file):

1. **Resolution cascade for `CallVirtual(receiver, method, arity)`:**
   - **Step A — Exact Concrete Type:** Constructor assignment (`x = new UserDao()`),
     return type of resolved call, or `final` class / Go struct / Rust concrete `impl` →
     **1 target**.
   - **Step B — Declared Interface / Superclass / Trait + DI Binding:**
     - Looks up all concrete subtypes `T ≤ DeclaredType(receiver)` in `TypeHierarchy`
       that implement `(method, arity)`.
     - If `receiver` is a DI-injected field/parameter (`@Autowired`, `@Inject`, `@Bean`,
       constructor-injected `@Service`, or Spring `<bean>` XML), prioritizes `@Primary` /
       `@Qualifier` bindings when unambiguous; otherwise includes all concrete bean
       implementations in the workspace.
   - **Step C — Bounded Polymorphic Fan-out (`MAX_DISPATCH_TARGETS = 16`):**
     - `1..=16` targets: join (`⊔`) the summaries of all candidate implementations, and
       include the sorted list of resolved `CallableId`s in the caller's summary cache key
       (so adding a new `MaliciousRepo implements UserRepo` deterministically invalidates
       callers of `UserRepo.save`!).
     - `> 16` targets (e.g., `Object.toString()`, generic `Command.execute()` with 90
       implementations) or untyped dynamic receiver: mark call site `Megamorphic`, apply
       standard library transfer model if matched (e.g. `toString()` propagates receiver
       taint to return!), and **do not** union 90 unrelated class summaries (preventing
       both false-positive explosions and quadratic invalidation).
2. **Optional `SCIP` Compiler Overlay (`--scip index.scip`):**
   - When CI already produces a `scip-java`, `scip-go`, `rust-analyzer scip`, or
     `scip-typescript` index, `fouine-taint` overlays exact `(file, byte_offset) -> Symbol`
     resolutions onto `CallStatic`/`CallVirtual` sites before Tarjan condensation —
     upgrading overloaded generic calls to 100% compiler precision without changing a
     single line of `FlowIR` or summary solving.

### 3. Canonical Tarjan SCC Condensation & Bottom-Up DAG Execution

1. All callables and IaC resources are sorted by canonical `CallableId`
   (`BLAKE3(repo_path, symbol_qname, signature_arity)`).
2. Iterative (non-recursive, zero stack-overflow risk on deep graphs!) Tarjan SCC
   algorithm condenses the `SymbolGraph` into a strict DAG of SCCs and assigns each SCC
   its topological level:
   - `L_0`: leaf callables (no project callees, or only external modeled stdlib calls);
   - `L_i`: SCCs whose callees all reside in `L_0 … L_{i-1}`.
3. **Summary Cache Key:**
   ```text
   summary_key(scc) = BLAKE3(
       "fouine.summary.v1",
       taint_model_pack_digest,
       sorted_scc_callable_ir_digests,
       sorted_resolved_callee_SUMMARY_digests   // <-- SUMMARY digest, NOT file digest!
   )
   ```
   - Single-callable SCC: 1 forward CFG dataflow pass substituting callee `CallableSummary`
     transfers at each call site.
   - Multi-callable recursive SCC (`|SCC| > 1`): worklist iteration in canonical
     `CallableId` order until summaries stabilize, bounded by `max_scc_iterations = 64`
     (widening to conservative top transfer + emitting a deterministic partial notice if
     exceeded).

### 4. Lazy Witness Stitching (Full `codeFlows` at Zero Summary Cost)

Summaries store **only** `AnchorOrdinal`s, never `RepoPath` or line numbers.

When — and **only** when — an active rule matches a `Source(src_model) -> Sink(sink_model)`
pair whose `labels` satisfy the rule's `requires` formula and whose `sanitized_by` bitset
does **not** contain any sanitizer of that rule:

1. The **Witness Stitcher** walks `via_call` ordinals from caller to callee across the
   firing chain (`O(hop_count)`, typically 1–8 callables out of 180,000!).
2. For just those 1–8 callables, it loads their `SpanTable` from `UnitFacts`, runs a local
   intra-CFG backward slice from the call/sink ordinal to the parameter/source ordinal,
   and maps byte offsets through `LineIndex` into exact 1-based `(file, startLine,
   startCol, endLine, endCol)` SARIF `threadFlowLocation`s.
3. Ties between multiple witness paths for the same `(rule, source_anchor, sink_anchor)`
   are broken deterministically by `(hop_count, lexicographical_anchor_path)`.

## Consequences

- **99.9%+ of callables never pay trace-materialization or line-mapping cost**, yet every
  reported finding carries a complete, clickable multi-file `codeFlows` trace in Hibou and
  IDEs.
- Editing lines above a helper method, or refactoring internals inside a helper without
  changing its outward taint transfer, produces the **exact same `summary_key` and summary
  bytes**, achieving maximum early cutoff on 2M-LOC monorepos.
- Separating `taint_model_pack_digest` from pure AST pattern rules means adding a new
  AST-only rule never invalidates cached taint summaries.
