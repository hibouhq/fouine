# ADR-003: Unified `UnitFacts`, line-independent `FlowIR` (CFG + SSA-lite), and `ResourceGraph`

## Status

Proposed (2026-12-07; amended 2026-12-10 by [ADR-015](015-frontend-lowering-precision-and-enterprise-sast-parity.md) — mandatory ANF receiver-first call lowering, shared call-model emitter, and Tier-1 frontend lowering parity). Refines [ADR-001](001-compositional-sast-and-iac-engine.md) and
depends on [ADR-002](002-workspace-architecture-and-determinism.md).

## Context

In `0security/foxguard`, each of 14 languages maintains its own `*_taint.rs` AST walker,
which is flow-insensitive, duplicates propagation bugs 14 times, and cannot express loop
reassignments or branch sanitizers cleanly. Conversely, full compiler IRs (LLVM IR, Rust
MIR, JVM bytecode) require running a full compiler toolchain (`javac`, `rustc`, `tsc`)
before scanning — breaking instant IDE feedback, unbuildable PR branches, and polyglot
zero-setup CI.

At the same time, a subtle caching hazard lurks in IR design: **if a function's IR hash
embeds absolute file line numbers**, inserting a license header or comment at line 1 of
a 2,000-line Java file changes the IR hash of *every* method in that file, wasting local
and remote work.

## Decision

### 1. Stage 1 output: `UnitFacts` with strict separation of `SpanTable`

Every source or IaC file lowers into one canonical `UnitFacts` value, cached under
`BLAKE3("fouine.unit.v1", engine_ir_ver, grammar_ver, normalized_file_bytes)`:

```rust
pub struct UnitFacts {
    pub file_id: FileId,
    pub language: LanguageId,
    /// Exported types, functions, methods, traits/interfaces, DI annotations, XML beans.
    pub declarations: Vec<SymbolDecl>,
    /// Explicit & wildcard imports, module/package header.
    pub imports: ImportScope,
    /// Lowered intra-procedural CFGs, keyed by stable CallableId.
    /// Contains ZERO absolute byte offsets or file line numbers!
    pub callables: DetMap<CallableId, CallableIr>,
    /// IaC resource nodes and cross-resource reference edges (empty for pure code files).
    pub resources: Vec<ResourceNode>,
    /// Parsed in-source suppression directives with rule IDs and justification text.
    pub suppressions: Vec<SuppressionDirective>,
    /// Side-table mapping (CallableId, AnchorOrdinal) -> exact source Span(start_byte..end_byte).
    /// Excluded from CallableIr's semantic digest so formatting/comment edits outside a
    /// callable never invalidate its CallableIr digest!
    pub spans: SpanTable,
}
```

**Why `SpanTable` is separate from `CallableIr`:**
Every instruction, call site, parameter, and AST anchor inside `CallableIr` carries a
dense callable-local `AnchorOrdinal(u32)` (`0, 1, 2, …`). Adding 50 lines of comments or
editing method `bar()` above method `foo()` shifts `foo()`'s byte offsets in `SpanTable`,
while `foo()`'s `CallableIr` bytes and `BLAKE3` digest remain **100% unchanged**.

### 2. `FlowIR`: a 15-instruction SSA-lite CFG shared by all languages

`CallableIr` represents one function, method, constructor, closure, module init block,
or IaC evaluation unit as a Control-Flow Graph (`Vec<BasicBlock>`) over **SSA-lite
`Place`s**:

- **Bounded `Place`:** `(LocalId, SmallVec<[Projection; 4]>)` where `Projection` is:
  - `Field(InternedName)` — e.g., `req.user.email`
  - `IndexConst(InternedName)` — e.g., `headers["host"]`, `tuple.0`
  - `IndexAny` — e.g., `arr[i]` or `map.get(dynamicKey)` (collapses element sensitivity)
  - `Deref` / `Unwrap` — e.g., Rust `*x`, `x?` (`Try` payload), `await` future output
  Access paths deeper than `k = 4` truncate monotonically to `k = 4` + `WildcardTail`,
  bounding state space while preserving soundness (over-approximation, never dropping taint).

- **The 15 `FlowStmt` instructions (the entire taint vocabulary):**

| # | Instruction | Semantics across languages |
|---:|---|---|
| 1 | `Assign { dst: Place, src: Rvalue }` | Variable/field copy, literal, or reference alias (`dst ← src`) |
| 2 | `Phi { dst: LocalId, inputs: SmallVec<[(BlockId, LocalId); 4]> }` | Join at `if`/`switch`/`match`/loop merge blocks |
| 3 | `Project { dst: Place, base: Place, kind: Projection }` | Attribute/subscript/destructuring read |
| 4 | `StoreField { base: Place, proj: Projection, src: Place }` | Mutation `this.sql = x`, `dto.setName(x)`, `map.put("k", x)` |
| 5 | `Concat { dst: LocalId, parts: SmallVec<[Operand; 6]> }` | String `+`, Java `StringBuilder.append`, Go `fmt.Sprintf`, JS `` `${x}` ``, Python `f"{x}"`, Rust `format!` |
| 6 | `CallStatic { dst: Option<Place>, target: UnresolvedCallee, args: Vec<Operand>, anchor: AnchorOrdinal }` | Free function, static method, constructor, Terraform `module` call, Helm `include` |
| 7 | `CallVirtual { dst: Option<Place>, receiver: Place, method: InternedName, arity: u16, args: Vec<Operand>, anchor: AnchorOrdinal }` | Instance/interface/trait method call `repo.findByName(x)` |
| 8 | `ClosureMake { dst: LocalId, callee: CallableId, captures: Vec<(LocalId, Place)> }` | Lambda / arrow function / Go `func()` / Rust `\|\|` closure binding outer places |
| 9 | `TryUnwrap { dst: LocalId, src: Place, early_return_block: BlockId }` | Rust `?`, Go `if err != nil { return }`, JS `await` / Promise `.then` value unwrap |
| 10 | `SourceAnchor { place: Place, model_id: SourceModelId, anchor: AnchorOrdinal }` | Marks `place` as producing taint from a matched rule/framework source |
| 11 | `PropagatorAnchor { src: Place, dst: Place, model_id: PropModelId, anchor: AnchorOrdinal }` | Explicit rule/model transfer (`pattern-propagators`, collection/builder copy) |
| 12 | `SanitizerAnchor { place: Place, model_id: SanitizerModelId, exact: bool, anchor: AnchorOrdinal }` | Applies sanitizer bit to `place` along dominated CFG paths |
| 13 | `BranchGuard { place: Place, guard: GuardKind, true_bb: BlockId, false_bb: BlockId }` | Path-sensitive narrowing for `if (allowlist.contains(x))`, `switch (enum)`, type/regex validation guards |
| 14 | `SinkAnchor { place: Place, model_id: SinkModelId, arg_slot: u8, anchor: AnchorOrdinal }` | Records a sink observation (`stmt.executeQuery(sql)`, `Command::new(cmd)`) |
| 15 | `Return { value: Option<Place> }` | Normal return exit (exceptions/panics exit via `UnwindReturn` without falsely tainting normal returns) |

### 3. Tier-1 language lowering specifics

1. **Java (`fouine-lang-java`, `tree-sitter-java` + XML companion):**
   - **Namespace & Types:** Reads `package`, explicit/wildcard `import`s, `class`/`record`/`enum`/`interface`, `extends`/`implements`, and declared field/parameter/local types (resolving Java 10+ `var` locally from RHS constructor/call return types).
   - **Enterprise Desugaring (no `javac` required):**
     - **Lombok:** `@Getter`/`@Setter`/`@Data`/`@Value` synthesize `getX()`/`setX()` field transfer stubs; `@Builder` synthesizes builder chain `x(v) -> this.x` + `build() -> TargetClass`.
     - **JavaBean DTO fallback:** Calls `obj.setFoo(v)` / `obj.getFoo()` on unresolved/generated DTO types (JAXB/XSD, Protobuf, OpenAPI) automatically map to `StoreField(obj, .foo, v)` / `Project(obj, .foo)`.
     - **MapStruct (`@Mapper`):** Maps parameter fields to return DTO fields by matching property names + `@Mapping(source=…, target=…)`.
     - **Spring / Jakarta / XML / MyBatis:** Extracts `@RestController`, `@RequestMapping`/`@GetMapping`/`@PostMapping`, `@RequestParam`, `@PathVariable`, `@RequestBody`, `@Autowired`/`@Inject`/constructor-DI, classic `web.xml` + Spring `<bean>` XML, and **MyBatis `Mapper.xml`** (`${param}` lowered as `SinkAnchor(SQLi)` bound to the Java `@Mapper` interface method parameter!).
2. **Go (`fouine-lang-go`, `tree-sitter-go`):**
   - Package-level scope across sibling `*_test.go`-excluded `.go` files + `go.mod` import paths; multi-value return tuples `(val, err) := f(x)` lowered via `IndexConst("0")` / `IndexConst("1")` so taint on `val` never bleeds into `err`; `defer` lowered onto exit blocks; `go func(x)` closure capture propagation; `net/http`, `gin`, `echo`, `chi`, `database/sql`, `pgx`, `os/exec` framework models.
3. **Rust (`fouine-lang-rust`, `tree-sitter-rust`):**
   - Module tree resolution (`mod foo;` → `foo.rs` / `foo/mod.rs`, `use crate::…`); `?` operator lowered to `TryUnwrap`; `Option`/`Result`/`Iterator` combinators (`.map`, `.and_then`, `.unwrap`, `.unwrap_or`, `.ok`) lowered inline as value-preserving closure/projection flows; `impl Trait for Type` recorded in hierarchy table; **built-in token-tree macro lowerers** for `format!`, `write!`, `println!`, `vec!`, `anyhow!`, `sqlx::query!` / `sqlx::query_as!` (safe parameterized vs `sqlx::raw_sql`), plus `axum`, `actix-web`, `tonic`, `reqwest`, `tokio::process::Command` models.
4. **JavaScript / TypeScript (`fouine-lang-ts`):**
   - **Decision on Open Question 4 (`LIMITS.md`):** Use **`tree-sitter-typescript` / `tsx`** for CST parsing so 100% of compiled OpenGrep AST patterns share one uniform CST matcher across every language, paired with lightweight lexical scope + `tsconfig.json` `paths` / ESM / CommonJS (`import` / `export` / `require` / `module.exports`) resolution. Lower object/array destructuring `const { id } = req.query`, spread `{ ...a }`, template literals, `async`/`await`, `.then()`, and React/Next.js/Express/Fastify/NestJS/Prisma/Node `child_process`/`fs` sinks.

### 4. `ResourceGraph` for IaC inside `UnitFacts`

Infrastructure files populate `UnitFacts.resources` using the exact same `AnchorOrdinal` +
`SpanTable` contract (detailed in [ADR-008](008-iac-graph-and-helm-provenance.md)):
each resource node declares typed **Inputs** (e.g., Terraform `var.cidr`, Helm
`.Values.image.tag`), **Attributes** (constant-folded scalar/map trees with `OriginSpan`s),
and **Symbol/Selector References** (e.g., `Ref(ServiceAccount, ns, name)`,
`LabelMatch(app=web)`), enabling Stage 2 to condense Code and IaC with the identical
graph machinery.

## Consequences

- Every language lowerer is ~1,800–3,000 LOC of pure AST-to-`FlowIR` translation with
  zero dataflow fixpoint logic inside it.
- Separating `SpanTable` from `CallableIr` eliminates false cache invalidations from
  comment/formatting/sibling-method edits before Stage 2 even runs.
- Truncating access paths at `k = 4` trades deep nested-struct precision (`a.b.c.d.e`
  merges with `a.b.c.d.f`) for guaranteed small summaries and fast fixpoint convergence.
