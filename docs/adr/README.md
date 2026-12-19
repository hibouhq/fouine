# Architecture Decision Records

See the [prioritized implementation checklist](../../TODO-rulepacks-and-coverage.md) for current Fouine and Hibou integration work, verification gaps and rollout priorities.

Each ADR is one architectural decision, its verified context, and the trade-offs we
accept. Read [ADR-001](001-compositional-sast-and-iac-engine.md) alongside
[LANDSCAPE.md](../LANDSCAPE.md) and [LIMITS.md](../LIMITS.md) first — `002` through `021`
form a complete, implementation-ready specification for `hibouhq/fouine`.

## Foundations & Intermediate Representation

| # | Decision | Status |
|---|---|---|
| [001](001-compositional-sast-and-iac-engine.md) | `fouine` — single Rust binary, compositional summary engine, and Hibou-shared Merkle cache across CI, CLI, and IDE | Proposed (2026-12-07) |
| [002](002-workspace-architecture-and-determinism.md) | Cargo workspace crate architecture, strict inward dependency DAG, and compile-time determinism enforcement | Proposed (2026-12-07) |
| [003](003-unified-facts-flow-ir-and-lowering.md) | Unified `UnitFacts`, line-independent `FlowIR` (CFG + SSA-lite), `SpanTable`, and Tier-1 language lowering | Proposed (2026-12-07; amended by ADR-015) |
| [004](004-compositional-taint-summaries-and-symbol-resolution.md) | Compositional taint summaries, Tarjan SCC semilattice fixpoints, source-level hierarchy/DI resolution, and lazy witness stitching | Proposed (2026-12-07; amended by ADR-015) |
| [015](015-frontend-lowering-precision-and-enterprise-sast-parity.md) | Uniform ANF frontend lowering, compositional precision upgrades, and honest enterprise SAST parity (SonarQube / Veracode / CodeQL) | Accepted & Implemented (2026-12-10) |

## Execution, Caching, Rules & Infrastructure

| # | Decision | Status |
|---|---|---|
| [005](005-work-stealing-scheduler-and-resource-budgets.md) | Work-stealing LPT scheduler, streaming arena/mmap memory model, cgroup v2 auto-tuning, and deterministic resource backpressure | Proposed (2026-12-07) |
| [006](006-merkle-packfile-cache-and-distributed-workers.md) | Two-tier content-addressed `.fpack` cache, dual remote backends (`hibou://` & Artifactory/OCI; no presigned URLs), and distributed `fouine worker` sharding | Proposed (2026-12-07) |
| [007](007-aot-rule-compiler-and-opengrep-compatibility.md) | AOT rule compiler — OpenGrep/Semgrep YAML compatibility, monotonic prefiltering, and `fouine/v1` declarative rules | Proposed (2026-12-07; amended by ADR-014, ADR-016) |
| [008](008-iac-graph-and-helm-provenance.md) | Infrastructure-as-Code graph semantics and span-preserving Helm template engine (`templates/*.yaml` ↔ `values*.yaml`) | Proposed (2026-12-07; amended by ADR-016, ADR-017, ADR-018) |
| [009](009-incremental-salsa-lsp-and-ide-integration.md) | Incremental `salsa` Language Server (`fouine lsp`), two-speed diagnostic loop, and `hibou lsp` / `hibou-ide` integration | Proposed (2026-12-07; amended by ADR-015, ADR-016) |
| [014](014-zero-hardcoded-rules-and-decoupled-rpack-distribution.md) | Zero hardcoded Rust rules, external-author parity, `.fouine.yaml` config, and decoupled SemVer/OCI rulepacks (`fouine rules upgrade` / `pull` / `diff`) | Proposed (2026-12-08; amended by ADR-016, ADR-019) |
| [017](017-optional-regorus-opa-rego-policy-engine.md) | Optional pure-Rust `regorus` OPA/Rego policy engine for custom IaC, structured configs, and Hibou org governance | Proposed (2026-12-11) |
| [018](018-cross-file-effective-iac-build-and-deployment-graph.md) | Cross-file effective-state IaC analysis — container build DAGs (Bake, Compose, apko, Dockerfile), effective Kubernetes/Helm security contexts, Terraform companion resources, and CI workflow graphs | Proposed (2026-12-18) |
| [019](019-self-verifying-rulepacks-and-engine-compatibility.md) | Portable rulepacks with separate signed test artifacts, auto-derived engine compatibility, additive fact-schema stability, and simple rulepack UX | Proposed (2026-12-18) |
| [020](020-finding-concerns.md) | Finding categories across rules, CLI, LSP and SARIF | Proposed (2026-12-18) |
| [021](021-misconfiguration-coverage-and-validation.md) | Misconfiguration coverage, comparison rights and validation gates | Proposed (2026-12-18) |
| [022](022-bash-and-embedded-shell-evaluation.md) | Standalone `fouine-lang-shell` (`tree-sitter-bash`), dialect resolution, and polyglot embedded scripts | Accepted (2026-12-19) |

## Ecosystem Contract, Verification, Benchmarking & Roadmap

| # | Decision | Status |
|---|---|---|
| [010](010-sarif-contract-and-hibou-presence-proofs.md) | SARIF 2.1.0 contract, `#nosec` / `fouine:disable` justifications, Hibou `H-<DOMAIN>-<NNN>` rule IDs, flow fingerprints, and Hibou ADR-034/036 coverage proofs | Proposed (2026-12-07; amended by ADR-016) |
| [011](011-verification-fuzzing-and-soundness-proofs.md) | Verification, mutation-equivalence fuzzing, and soundness proofs (7 automated CI gates proving generated code is valid) | Proposed (2026-12-07; amended by ADR-016, ADR-019) |
| [012](012-multi-scanner-differential-benchmarking.md) | Multi-scanner differential comparison (`fouine bench` vs. open-source scanners: OpenGrep, SpotBugs, gosec, Trivy, KICS) | Proposed (2026-12-07; amended by ADR-018) |
| [013](013-licensing-supply-chain-and-roadmap.md) | Licensing (`MPL-2.0` engine + `Apache-2.0` rules/schemas), reproducible supply chain, and `M0`–`M5` implementation roadmap | Accepted (2026-12-07) |
| [016](016-rule-identity-naming-spec-and-unified-suppressions.md) | Unified Hibou rule identity (`H-<DOMAIN>-<NNN>`), complete rule naming spec, rule superseding, and unified suppression contract | Accepted (2026-12-11) |

## Conventions

Matching the `hibouhq` repository conventions:

- **One decision per record.** Keep deep subsystem designs in their dedicated ADR
  rather than bloating ADR-001.
- **Status** is `Proposed`, `Accepted`, `Superseded by ADR-NNN`, or `Rejected`,
  always with the `YYYY-MM-DD` date the status last changed.
- **Numbers are never reused** and records are never deleted. A reversal is a new
  record that supersedes the old one.
- **Every external claim carries a verification date and source.** Scanner versions,
  licences, capabilities, and crate health rot quickly; unmeasured hypotheses belong in
  the verification queue in [LIMITS.md](../LIMITS.md), never stated as measured fact.
