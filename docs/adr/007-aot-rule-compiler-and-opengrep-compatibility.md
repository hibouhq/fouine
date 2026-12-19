# ADR-007: AOT rule compiler — OpenGrep/Semgrep YAML compatibility and `fouine/v1` declarative rules

## Status

Proposed (2026-12-07; amended 2026-12-08 by [ADR-014](014-zero-hardcoded-rules-and-decoupled-rpack-distribution.md), 2026-12-11 by [ADR-016](016-rule-identity-naming-spec-and-unified-suppressions.md), 2026-12-12 for cold-scan CST fast paths, deterministic DP memoization, and OpenGrep YAML parity). Refines [ADR-001](001-compositional-sast-and-iac-engine.md) §6
and depends on [ADR-003](003-unified-facts-flow-ir-and-lowering.md).

**Implementation status (2026-12-19)**

Supported taint clauses lower to FlowIR models with a dynamic fallback. The CST matcher also supports `pattern-not-regex` alongside a direct `pattern` in a `patterns` list. It tests original matched source bytes, including whitespace. Standalone negative filters are rejected. See [regression cases](../../crates/fouine-arch-test/tests/extended_iac_and_java.rs).

## Context

A SAST engine with zero rules finds zero bugs, while a SAST engine that interprets
thousands of YAML pattern snippets at scan time (like Semgrep/OpenGrep) pays massive
per-file overhead. As verified in [`LANDSCAPE.md`](../LANDSCAPE.md), `0security/foxguard`
demonstrated that **98.2% (2,106 / 2,144)** of public Semgrep rules use a clean
declarative YAML core, and OpenGrep `v2.0.0` removed `pattern-where-python`.

Meanwhile, taint rules in Semgrep suffer from **redundant source/sanitizer scanning**: if
50 Java rules all declare `@RequestParam` as a `pattern-source` and `PreparedStatement` or
`ESAPI` as a `pattern-sanitizer`, naive engines match those AST patterns 50 separate
times per file and run 50 separate dataflow passes!

## Decision

### 1. Ahead-of-Time Compilation into Signed `.rpack` Artifacts

`fouine rules compile` compiles any mix of OpenGrep/Semgrep YAML files and native
`fouine/v1` YAML files into a single deterministic, versioned binary bundle (`.rpack`),
identified by `BLAKE3` digest:

- First-party rules and framework taint models live **100% as external YAML files**
  under [`rules/`](../../rules/README.md) (`0` security rules hardcoded in Rust — see
  [ADR-014 §1](014-zero-hardcoded-rules-and-decoupled-rpack-distribution.md)). At
  `cargo build` time, `build.rs` compiles `rules/**/*.yaml` into a baseline
  `default.rpack` embedded in the binary for zero-setup offline execution, while
  `.fouine.yaml` (`rules.default` + `rules.packs`), `fouine rules upgrade`, and
  `fouine rules pull` manage decoupled SemVer/OCI updates ([ADR-014 §3–§4](014-zero-hardcoded-rules-and-decoupled-rpack-distribution.md)).
- Raw `.yaml` directories — both auto-discovered in-repo `<target>/.fouine/{models,rules}/`
  (additive-only, disableable via `--no-repo-rules`; see
  [ADR-014 §4.6](014-zero-hardcoded-rules-and-decoupled-rpack-distribution.md)) and
  explicit `--rules <dir>` overlays — compile in memory in `< 50 ms` through the exact
  same compiler pipeline (caching the compiled `.rpack` in local CAS by directory digest
  and precomputing one `PrefilterIndex` per language at pack load time).

### 2. Three Compiler Optimizations That Make 2,000+ Rules Run at Linter Speed

1. **Sound Monotonic Literal Prefiltering (One `aho-corasick` Automaton per Language):**
   - Each rule's AST pattern boolean tree lowers into a monotonic Required-Literal
     Formula `L(P)`:
     - `L(pattern)` = conjunction (`AND`) of fixed identifier/keyword/operator tokens in
       the pattern snippet after stripping metavariables (`$X`, `$_`, `...`), quoted
       string-regexes (`"=~/.../"`), and language-aliased syntactic sugar;
     - `L(P1 AND P2) = L(P1) ∧ L(P2)` (evaluated recursively across arbitrarily nested
       `patterns`, `pattern-inside`, and `pattern-either` clauses);
     - `L(P1 OR P2) = L(P1) ∨ L(P2)` (`pattern-either`);
     - `L(mode: taint) = L(Or(pattern-sources)) ∧ L(Or(pattern-sinks))` — every intra-file
       `dynamic_taint` fallback rule participates in the exact same `AhoCorasick`
       prefilter so files lacking either a source or a sink literal never trigger
       `tree-sitter` parsing or AST taint walks;
     - `L(NOT P) = TRUE` (`pattern-not` and `pattern-not-inside` **never** contribute
       required literals — guaranteeing monotonicity so negations can never cause a false
       skip!).
     - If `L(rule)` reduces to `TRUE` (e.g., a rule matching purely structural `$X == $X`
       with no fixed identifier), that rule goes into the `always_active` small set.
   - All unique literal atoms across all rules for language `L` compile into **one SIMD-
     accelerated `aho_corasick::AhoCorasick` automaton**. One linear pass over raw file
     bytes (`> 2 GB/s`) outputs a bitset of candidate rules for that file — typically
     eliminating **85–98% of rules** before touching the `tree-sitter` CST!

2. **Node-Kind-Dispatched Single-Pass CST Automaton:**
   - Every pattern's root `tree-sitter` node kind (`method_invocation`,
     `object_creation_expression`, `call_expression`, `binary_expression`, …) indexes into
     a dense `Vec<Vec<CompiledPatternId>>` dispatch table (`u16` grammar `kind_id`).
   - Stage 1 walks the file's `tree-sitter` CST **once** in pre/post-order:
     - Maintains an active ancestor stack for zero-cost `pattern-inside` /
       `pattern-not-inside` evaluation;
     - Checks only patterns whose `kind_id` matches `node.kind_id()` **and** whose bit is
       set in the file's prefilter bitset;
     - Performs structural unification on metavariables (`$X` bound twice requires AST
       token-equivalence modulo trivia and redundant parentheses!), ellipsis `...`
       sequence/statement matching, `metavariable-regex` (compiled once per thread in a
       deterministic `DetMap` cache via linear `regex-automata` DFA, zero backtracking!),
       `metavariable-comparison` (fail-closed base-aware numeric evaluator supporting
       decimal, `0o`/leading-zero octal, `0x` hex, `0b` binary, and explicit `base: 8|16`),
       `metavariable-pattern`, string-regex literals (`"=~/.../[i]"`), `paths.include` /
       `paths.exclude` glob scoping, and `focus-metavariable` (string or list);
     - Shares **one** tokenized CST leaf array and leaf-token `DetSet` across all active
       CST and `dynamic_taint` rules per file, applies an `O(1)` per-node `NodeFastFilter`
       (`min_tokens`, head/tail literal anchors, required literal) before allocating
       `MatchEnv`, and bounds adversarial multi-ellipsis patterns (`... A ... B ...`) via
       **deterministic DP memoization** of failed `(pattern_idx, token_idx, fnv1a_bindings_hash)`
       states capped at `65,536` states per AST node (~`1.5 MiB` max scratch RAM/thread,
       zero wall-clock timers, 100% bit-identical across runs and machines);
     - Normalizes Go grouped `import ( ... )` specs for `pattern-inside: import "pkg"`,
       Go method receivers / return signatures on `func $F(...) { ... }`, and optional
       list-separator commas adjacent to `...` in struct/call/array literals.

4. **CST-Only Language Fast Path (Zero Dead `FlowIR` / `SymbolGraph` Work):**
   - When the active `.rpack` contains **zero** cross-file `TaintRuleSpec`s targeting a
     language (and OpenGrep `mode: taint` rules that execute via `dynamic_taint` fallback
     are marked `RuleMode::Search` rather than orphan `RuleMode::Taint`), Stage 1 skips
     ANF `FlowIR` lowering and `unit_facts` CAS serialization for that language while still
     enforcing `FuelLimits` and extracting `#nosec` / `fouine:disable` suppressions
     (`H-META-001`), and Stage 2 skips `SymbolGraph` construction and SCC fixpoint solving
     entirely when `taint_specs` is empty — parsing each candidate file at most once.

3. **Global Taint Anchor & Framework Model Deduplication:**
   - Across 200 taint rules, canonicalized `pattern-sources`, `pattern-propagators`,
     `pattern-sanitizers`, and `pattern-sinks` are **interned and deduplicated** in the
     `.rpack`:
     - If 45 rules share `@GetMapping` / `HttpServletRequest.getParameter` as a source,
       it receives **one** `SourceModelId(7)`, matched **once** during Stage 1 and
       propagated **once** in Stage 2 summaries!
     - Rule-specific source/sink/sanitizer bindings map onto bitsets (`LabelBitSet`,
       `SanitizerBitSet`) evaluated when checking `(SourceModelId, SinkModelId)` pairs.

### 3. Supported vs. Refused OpenGrep/Semgrep Matrix (No Silent Drops)

| Category | Status | Handling |
|---|---|---|
| `pattern`, `patterns`, `pattern-either`, `pattern-not`, `pattern-inside`, `pattern-not-inside`, `$VAR`, `$_`, `$...VARS`, `...`, `focus-metavariable`, `fix` | ✅ **Supported** | Compiled to CST automaton |
| `metavariable-regex`, `metavariable-pattern`, `metavariable-comparison` | ✅ **Supported** | Linear `regex-automata` + safe constant arithmetic evaluator |
| `mode: taint` (`pattern-sources`, `pattern-propagators`, `pattern-sanitizers` incl. `exact` / `not_conflicting`, `pattern-sinks`, `by-side-effect`, `label`, `requires`) | ✅ **Supported** | Lowered to deduplicated `FlowIR` anchors + summary lattice |
| Typed metavariables `(HttpServletRequest $REQ)` / `($X : String)` | ✅ **Supported** | Checked against Stage 1/Stage 2 local & hierarchy type table |
| `languages: [generic]` / `languages: [regex]` | ⚠️ **Bounded support** | Compiled via `regex-automata` multi-pattern DFA over normalized lines |
| Backtracking PCRE lookarounds (`(?=...)`, `(?!...)`, `\1` backrefs) in `metavariable-regex` | ⚠️ **Isolated fallback** | Rewritten to non-backtracking intersection where equivalent; else executed with strict deterministic step cap (`100_000` DFA/pikevm steps) |
| `pattern-where-python` | ❌ **Refused (`E_RULE_PYTHON_EVAL`)** | Removed in OpenGrep `v2.0.0`; RCE hazard |
| Proprietary Semgrep Pro-only undocumented keys (`r2c-internal-*`, proprietary deep-semgrep directives) | ❌ **Refused (`E_RULE_UNSUPPORTED_OP`)** | Rejected at `fouine rules compile` with exact line/column; emitted as SARIF `toolConfigurationNotification` in dynamic `--rules` mode so Hibou ADR-034 never treats an unloaded rule as a clean scan |

### 4. Native `fouine/v1` YAML & Zero-Rust-Rule Parity ([ADR-014](014-zero-hardcoded-rules-and-decoupled-rpack-distribution.md))

1. **Native `fouine/v1` YAML (`apiVersion: fouine.hibou.dev/v1`):**
   - **Reusable Taint Model Packs (`.fouine-models.yaml`):** Declare framework or
     company-internal `sources`, `propagators`, `sanitizers`, and `sinks` once per
     library (`spring-web`, `jakarta-persistence`, `axum`, or a repo's internal DAO
     layer) decoupled from CWE rules. Both `.fouine-models.yaml` and OpenGrep
     `mode: taint` rules lower directly into Stage 1 `FlowIR` anchors so custom user
     rules enjoy full cross-file Stage 2 summaries and remote CAS caching.
   - **Declarative IaC & Cross-Resource Graph Rules:** Express relational joins cleanly:
     ```yaml
     apiVersion: fouine.hibou.dev/v1
     kind: GraphRule
     id: H-K8S-012
     name: pod-bound-to-secret-reader-clusterrole
     cwe: [CWE-250, CWE-269]
     severity: HIGH
     match:
       pod: { kind: [Deployment, StatefulSet, DaemonSet, Pod] }
       where:
         - pod.automountServiceAccountToken != false
         - edge(pod -> ServiceAccount -> RoleBinding|ClusterRoleBinding -> Role|ClusterRole) as role
         - role.grants(resources: ["secrets"], verbs: ["get", "list", "watch", "*"])
     ```
   - **Unified Hibou Domain-Prefixed Rule IDs (`H-<DOMAIN>-<NNN>`):** First-party rules use
     compact monotonic codes (`H-JAVA-001..`, `H-GO-001..`, `H-RUST-001..`, `H-TS-001..`,
     `H-PY-001..`, `H-CS-001..`, `H-KT-001..`, `H-PHP-001..`, `H-CPP-001..`, `H-RB-001..`,
     `H-K8S-001..`, `H-TF-001..`, `H-DOCKER-001..`, `H-SEC-001..`, `H-META-001..`) paired
     with a domain-free kebab-case `name` slug (`sql-injection`, `privileged-container`),
     never encoding CWE numbers or mode letters into IDs — keeping `#nosec H-JAVA-001 -- reason`
     compact and readable ([ADR-010](010-sarif-contract-and-hibou-presence-proofs.md),
     [ADR-016](016-rule-identity-naming-spec-and-unified-suppressions.md)).
2. **No Hardcoded Rust Rules (Amended by [ADR-014](014-zero-hardcoded-rules-and-decoupled-rpack-distribution.md)):**
   - First-party security rules **never** bypass the YAML compiler via bespoke Rust
     `FlowRule` / `GraphRule` implementations. When a rule class needs richer semantics
     (e.g., JSON IAM policy wildcard inspection or builder-chain ordering), `fouine/v1`
     exposes a general declarative operator so external rule authors always have 100%
     capability and performance parity with first-party `rules/**`.

### 5. Mandatory CWE Validation Across Both Code and IaC (`E_RULE_INVALID_CWE`)

In Hibou ([Hibou ADR-037](https://github.com/hibouhq/hibou/blob/main/docs/adr/037-cwe-weakness-model.md)),
CWE is the unified dimension linking code findings, IaC misconfigurations, and dependency
CVEs (`cwe:89`, `cwe-tree:`, Top 25, OWASP Top 10, compliance mappings, and quality gates).
Most IaC scanners (`Trivy`, `Checkov`) emit **zero** CWEs in SARIF, stranding IaC results
under `cwe:none`.

`fouine rules compile` embeds MITRE's CWE ID catalog metadata and enforces:
1. **Every security rule (SAST *and* IaC — Helm, K8s, Terraform, Dockerfile) must map to
   ≥ 1 valid MITRE CWE integer** (`CWE-89`, `CWE-250`, `CWE-284`, `CWE-732`, `CWE-829`, …).
2. **Concrete Base/Variant/Class CWEs required:** Pillar/View-only IDs (e.g., `CWE-1000`,
   `CWE-699`), `NVD-CWE-noinfo`/`Other`, unknown IDs, and deprecated IDs fail compilation
   with `E_RULE_INVALID_CWE` and suggest the concrete child CWE.
3. **Automatic OpenGrep/Semgrep CWE Normalization:** Imported Semgrep rules with strings
   such as `metadata.cwe: "CWE-089: Improper Neutralization..."` or `["CWE-79: ..."]` are
   normalized at compile time to canonical positive integers (`89`, `79`).

## Consequences

- Users can bring existing OpenGrep/Semgrep rule investments on day one and immediately
  gain single-pass speed, cross-file summaries, and remote caching.
- Deduplicating framework taint models across rules reduces Stage 2 summary size and
  CPU work by an order of magnitude compared to per-rule taint execution.
