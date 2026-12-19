# ADR-017: Optional Pure-Rust `regorus` OPA/Rego Policy Engine for Custom IaC, Structured Configs, and Hibou Org Governance

## Status

Proposed (2026-12-11; targeted post-`v0.1.0`, conditional on adopter demand).
Refines and extends [ADR-001](001-compositional-sast-and-iac-engine.md) §3,
[ADR-002](002-workspace-architecture-and-determinism.md),
[ADR-008](008-iac-graph-and-helm-provenance.md) §5,
[ADR-014](014-zero-hardcoded-rules-and-decoupled-rpack-distribution.md) §2.3 & §4.5, and
[ADR-016](016-rule-identity-naming-spec-and-unified-suppressions.md) §3 & §5.

**Implementation status (2026-12-19)**

The current library prototype compares resource attributes and tests suppression spans. It has no Rego parser or policy execution in normal scans. The design below remains conditional on adopter demand.

---

## Context

`fouine` already compiles and evaluates first-party IaC policies (`H-K8S-*`, `H-TF-*`,
`H-DOCKER-*`) using declarative `fouine/v1` YAML `GraphRule`s ([ADR-008](008-iac-graph-and-helm-provenance.md),
`fouine-rules/src/graph_rule.rs`). `GraphRule` is intentionally minimal, zero-serialization,
and fast — which raises a natural architectural question:

> **Why embed Microsoft's `regorus` (`MIT`, `#![forbid(unsafe_code)]`, verified `0.15.0` on crates.io 2026-12-11) at all, what can it do that `GraphRule` cannot, and how does it plug into both `fouine` and `hibou` without breaking simplicity or performance?**

### 1. Real Value-Add ("Plus-Value"): What `regorus` Unlocks

#### Value 1 — Zero-Rewrite Enterprise Migration & Admission-to-IDE Shift-Left
Large platform/security teams already maintain libraries of **OPA / Rego** policies for:
- **Kubernetes Admission Control:** OPA Gatekeeper `ConstraintTemplate`s & Kyverno/Conftest bundles;
- **CI Gates:** Conftest `.rego` policies and custom Trivy / KICS checks.

Without `regorus`, teams adopting `hibou` + `fouine` must either rewrite every Rego policy into
`fouine/v1` YAML or run separate `opa`/`conftest`/`trivy` binaries in CI (breaking Hibou's
direction of `fouine` as the sole first-class scanner and failing on Helm/`values-*.yaml`
provenance). With `regorus`, those `.rego` policies run inside `fouine` with **zero Go runtime,
zero subprocesses, and exact `OriginSpan` provenance** — shifting cluster admission rules left
from Kubernetes admission failures all the way into the developer's editor before `git commit`.

#### Value 2 — Rich Relational Logic, Math, CIDR & `forall` Without Bloating YAML `GraphRule`
`GraphRule` handles ~85% of common security checks cleanly (`attr` predicates + 1-hop/2-hop
resource joins). Adding Turing-like expression trees, arithmetic, string parsing, or universal
quantifiers to `GraphRule` YAML would turn `fouine/v1` YAML into an ad-hoc programming
language.

Rego is a Datalog-derived, **guaranteed-terminating** (non-Turing-complete) declarative query
language built specifically for nested JSON/YAML tree queries:

| Capability | YAML `GraphRule` | `regorus` Rego Policy |
|---|---|---|
| Simple attribute & regex checks (`privileged == true`) | **Best** (`< 1 ms`, 0 JSON alloc) | Supported |
| Cross-resource 2-hop RBAC join (`Deployment -> SA -> Role`) | **Best** (native `GraphJoinSpec`) | Supported |
| **Arithmetic & resource ratios** (`limits.memory / requests.memory <= 4`, port ranges) | Requires new operators | **Native** |
| **IP / CIDR subnet checks** (`net.cidr_contains`, `0.0.0.0/0` vs RFC1918) | String equality/regex hacks | **Native** |
| **Embedded JSON unmarshaling** (Terraform `aws_iam_policy` `json.unmarshal(policy)` `Statement[*].Action == "*"`) | Awkward regexes | **Native** |
| **Universal quantification (`every`) & set difference** (*"every prod `Deployment` has a `NetworkPolicy` and `PodDisruptionBudget`"*) | Not expressible cleanly | **Native** |
| **Arbitrary nested array/map comprehensions** (`.github/workflows`, Helm values invariants, org tagging policies) | Not expressible | **Native** |

Keeping `GraphRule` simple (KISS) and delegating complex org policies to `regorus` gives us
**both** a clean YAML DSL and full enterprise expressiveness.

#### Value 3 — What `fouine + regorus` Does That Standalone OPA / Conftest / Trivy Cannot
Running Rego *inside* `fouine` is strictly stronger than running `conftest` or `trivy`
separately because `regorus` evaluates over **`fouine-iac`'s normalized, post-resolution IR**:
1. **Rendered Helm + Overlays (`values-prod.yaml`):** Standalone Conftest fails to parse
   raw Go templates (`{{ .Values.image }}`). `fouine` renders the chart first with
   `OriginSpan` tracking, runs `regorus` on the rendered manifests, and emits a **2-hop
   SARIF `codeFlow`** linking the offending `values-prod.yaml` line to `templates/deployment.yaml`!
2. **Folded Terraform Modules & `.tfvars`:** `regorus` evaluates resolved `variable` /
   `locals` / `module` outputs rather than failing on unevaluated `var.*` references, while
   preserving origins back to `terraform.tfvars` / caller `module` blocks.
3. **Linked Dockerfiles (`docker-bake.hcl`):** Evaluates merged stage/target build context
   graphs rather than isolated single-file lines.
4. **Unified `# nosec` + Hibou 4-Eyes Audit & Deterministic Absence:** Unlike Conftest
   (no suppression comments) or Trivy (drops suppressed findings), findings from `regorus`
   automatically support `# nosec acme/K8S-NET-001 -- <reason>`, emit `inSource` SARIF
   suppressions for Hibou's Dispute workflow ([Hibou ADR-026](https://github.com/hibouhq/hibou/blob/main/docs/adr/026-in-source-suppression-directives.md)),
   cache incrementally in `.fpack` CAS, and resolve deterministically on scan #1 ([ADR-010 §4.3](010-sarif-contract-and-hibou-presence-proofs.md)).

#### Value 4 — Custom Org Guardrails Across Arbitrary Structured Config Files
Using `custom.input_globs` (e.g., `[".github/workflows/*.yml", "package.json", "docker-bake.hcl", "service.yaml", "openapi.yaml"]`), security teams can enforce organization-specific posture policies (pinned GitHub Action SHAs, disallowed npm lifecycle scripts, required SLO metadata, approved base registries) without writing or releasing any Rust parser code in `fouine`.

### 2. Explicit Non-Goals & Fast-Path Invariant

1. **Zero Code SAST (`FlowIR`) usage:** `regorus` **never** runs on Go/Java/Rust/TS/Python source ASTs or taint graphs; Code SAST remains 100% Stage 1 `FlowIR` + Stage 2 `fouine-taint`.
2. **Zero First-Party `hibouhq/fouine-rules` usage:** All official `H-K8S-*`, `H-TF-*`, and `H-DOCKER-*` rules remain `fouine/v1` YAML `GraphRule`s so built-in rules have zero JSON serialization overhead.
3. **Zero Overhead When Unused (`0 µs`, `0 B`):** If the loaded `CompiledRulePack` contains **zero** `.rego` rules (`!pack.has_rego_rules()`), `fouine-iac` skips `IacDocument` JSON construction completely and `regorus` is never initialized.

---

## Decision

### 1. Deterministic, Offline, `#![forbid(unsafe_code)]` Engine Sandbox

`fouine-rules` embeds `regorus` (`0.15.x`, `MIT`, `#![forbid(unsafe_code)]` matching [ADR-002](002-workspace-architecture-and-determinism.md)) with **`default-features = false`**, enabling only pure deterministic data builtins (`std`, `regex`, `glob`, `semver`, `base64`, `base64url`, `hex`, `json`, `yaml`, `urlquery`, plus `opa-cidr` / `net.cidr_*` helpers).

To preserve the **Golden Determinism Invariant** ([ADR-005](005-work-stealing-scheduler-and-resource-budgets.md)) and **IDE Offline Privacy** ([ADR-009](009-incremental-salsa-lsp-and-ide-integration.md)):
1. **Forbidden side-effect builtins:** Network (`http.send`), filesystem (`rego.metadata`), environment variables, `rand.*`, and `time.now_ns` are stripped/rejected at rule compile time (`E_RULE_UNSUPPORTED_OP`).
2. **Deterministic execution order:** Evaluation iterates units, bundles, packages, and findings in canonical sorted `RepoPath` / `BTreeSet` order — bit-identical across thread counts and OSes.
3. **Bounded fuel & memory (`FuelLimits`):** `regorus` statement/loop execution is bounded per document and per deployment unit using `regorus`'s step/execution-timer fuel hook (`FuelLimits`). Pathological comprehensions in untrusted `.fouine/rules/*.rego` PRs abort cleanly and emit `fouine.skip.resource_limit` (`ADR-010 §4.2`) rather than hanging CI or LSP.

---

### 2. How `regorus` Plugs Into `fouine`

```text
  Source / IaC Files (templates/*.yaml, values.yaml, *.tf, Dockerfile, custom globs)
        │
        ▼
  Stage 1 (`fouine-iac` — cached per UnitPack in `.fpack` CAS)
   ├─► ResourceNode[] + ResourceEdge[] + OriginSpan        (always built — fast path)
   └─► Lazy IacDocument { value_json, pointer_spans }      (built ONLY if `pack.has_rego_rules()`)
        │
        ▼
  Stage 2 (`fouine-rules` + `fouine-taint`)
   ├─► GraphRule evaluator  ──► fast structural checks over ResourceNode[] (`H-K8S-*`, `H-TF-*`, `H-DOCKER-*`)
   └─► RegoEngine (regorus) ──► evaluates compiled `.rego` modules over `document` or cohesive `bundle`
        │                         └─ resolves finding `path` -> `pointer_spans` -> OriginSpan
        ▼
  Unified Finding[] (suppress via `# nosec` / `fouine:disable`, `matchBasedId/v1`, SARIF 2.1.0, `fouine lsp`)
```

#### 2.1 Two Evaluation Scopes (`# METADATA` `custom.scope`)

| Scope | `input` Passed to `regorus` | Best For | Compatibility |
|---|---|---|---|
| `document` *(default)* | One normalized K8s resource, Terraform resource/module block, Dockerfile stage graph, or `input_globs`-matched YAML/JSON/TOML/HCL document | Single-manifest/single-resource checks (tag rules, IAM policies, GHA steps) | 100% drop-in compatible with **Conftest** & **Trivy** policies |
| `bundle` | `{ "root": "<chart_or_module_root>", "kind": "helm\|kustomize\|terraform\|docker_bake", "resources": [...] }` covering one cohesive deployment unit | Cross-resource completeness checks (*"every Deployment has a NetworkPolicy"*, *"no Ingress exposes port without Auth annotation"*) | Compatible with **OPA Gatekeeper** / cross-resource policies |

Optional filtering via OPA `# METADATA` `custom.match_kinds` (e.g., `["Deployment", "StatefulSet"]`) or `custom.input_globs` ensures unrelated files never invoke `regorus`.

#### 2.2 Finding Extraction & 2-Hop `OriginSpan` Span Recovery

`fouine-rules::rego` compiles modules for `deny`, `warn`, and `info` rules (mapping `deny` → `Error` unless overridden by `custom.severity`, `warn` → `Warning`, `info` → `Note`) and supports three output shapes:
1. **Conftest string:** `deny contains "msg"` → locates the root of the evaluated `IacDocument` (plus `values.yaml` origin if Helm-templated).
2. **Structured map (recommended):**
   ```rego
   package acme.k8s
   # METADATA
   # title: Production workloads require NetworkPolicy isolation
   # custom:
   #   id: K8S-NET-001
   #   severity: HIGH
   #   cwe: [CWE-284]
   #   scope: bundle
   deny contains {
     "msg": sprintf("Deployment '%s' in prod namespace has no matching NetworkPolicy", [d.metadata.name]),
     "resource": d.metadata.name,
     "path": "/metadata/labels"
   } if { ... }
   ```
   `fouine-rules` resolves `path` (JSON Pointer `/spec/...` or dotted path `spec...`) against `IacDocument.pointer_spans`, attaching:
   - Exact line/column span in `templates/deployment.yaml` (or `main.tf` / `.github/workflows/ci.yml`);
   - **2-hop SARIF `codeFlow`** back to `values-prod.yaml` / `terraform.tfvars` whenever `OriginSpan.value_origin` is populated!
3. **Trivy `result` object:** Reads `msg` / `message`, `filepath`, and `startline` when present.

---

### 3. Rule Identity, CWE Mapping, Suppressions & `.rpack` Packaging ([ADR-016](016-rule-identity-naming-spec-and-unified-suppressions.md))

1. **Strict Namespace Separation (`<owner>/` or `local/` only):**
   - Official `hibouhq/fouine-rules` never ship `.rego` rules ([ADR-016 §3](016-rule-identity-naming-spec-and-unified-suppressions.md)).
   - Custom `.rego` files in an org OCI pack or repo `.fouine/rules/` derive `(id, name)` deterministically:
     - `id`: `<namespace>/<custom.id>` (from OPA `# METADATA` `custom.id` or legacy `__rego__metadoc__.id`), or synthesized `<namespace>/<package>.<rule_head>` when unannotated; colons `:` are rejected (`E_RULE_INVALID_ID`).
     - `name`: `custom.name` / `<package>.<rule_head>`.
2. **MITRE CWE Mapping ([Hibou ADR-037](https://github.com/hibouhq/hibou/blob/main/docs/adr/037-cwe-weakness-model.md)):**
   - Parses `custom.cwe` (`["CWE-284"]`) using the same MITRE validator (`E_RULE_INVALID_CWE`).
   - For unannotated legacy Conftest/Gatekeeper `.rego` files dropped directly into repo-local `.fouine/rules/`, unmapped policies default to **`CWE-710`** (*Improper Adherence to Coding Standards*) with a non-blocking compile hint so findings remain filterable in Hibou rather than stranding in `cwe:none`; `fouine rules verify` requires explicit `custom.cwe` for published OCI `.rpack` packs.
3. **Suppressions & Fingerprints:**
   - Normalized into `fouine-core::suppression` ([ADR-016 §5](016-rule-identity-naming-spec-and-unified-suppressions.md)): supports `# nosec acme/K8S-NET-001 -- <reason>`, `# fouine:disable`, `# fouine:ignore`, and legacy `# trivy:ignore:<ID>` migration alias, emitted in SARIF with `inSource` suppression + justification.
   - Fingerprinted via `matchBasedId/v1` over `(repo_path, rule_id, resource_kind_and_name, normalized_path_token)`.
4. **Unified `.rpack` Bundle Distribution ([ADR-014](014-zero-hardcoded-rules-and-decoupled-rpack-distribution.md)):**
   - `fouine rules compile` validates all `.rego` modules and embeds their sources + metadata inside the existing `.rpack` (`yaml_sources_zstd`), alongside YAML rules and models.
   - `fouine rules push`, `pull`, `upgrade`, `diff`, and `show` work identically for mixed YAML+Rego enterprise rulepacks with zero new registry format.

---

### 4. How `regorus` Plugs Into `hibou` & `hibou-ide`

**Zero changes are needed in `hibou`'s Go server (`internal/sarif`, `internal/presence`, `internal/scanrun/adapters.go`)**:

1. **Governance (`hibou` Tier 1 & Tier 2 — [ADR-014 §4.5](014-zero-hardcoded-rules-and-decoupled-rpack-distribution.md)):**
   - A platform/AppSec team publishes `ghcr.io/acme/org-iac-policies:1.2.0@sha256:...` (mixing custom YAML SAST models/rules + Gatekeeper/Conftest `.rego` policies) via `fouine rules push`.
   - The Hibou instance admin registers it in `scancatalog` with canonical `as: acme` and enables it in org `scanpolicy` (or ships `.fouine/rules/*.rego` per-repo for standalone runs).
2. **CI / Managed Scan Execution (`hibou scan`):**
   - `hibou` downloads & verifies the `.rpack` and runs `fouine scan --managed --rpack <verified.rpack>` — one binary, one Merkle CAS (`.rego` edits invalidate `rpack_digest` cleanly without re-parsing unchanged code files), one SARIF 2.1.0 log.
   - Hibou's existing UI, CWE quality gates, deterministic 1-scan absence resolution (`ADR-010 §4.3`), and 4-eyes Dispute workflow (`ADR-026`) handle every `acme/*` Rego finding identically to `H-*` findings.
3. **Live Shift-Left Feedback (`hibou-ide` → `hibou lsp` → `fouine lsp`):**
   - When a developer opens `deployment.yaml`, `values-prod.yaml`, or `main.tf` in VS Code or JetBrains, `fouine lsp` re-evaluates affected `IacDocument`s through `regorus` incrementally on save/edit (`< 20 ms`), showing the exact `acme/K8S-NET-001` squiggle, hover card with 2-hop `values-prod.yaml` provenance, and one-click `# nosec acme/K8S-NET-001 -- ...` quick-fix.

---

## Consequences

- **Best of both worlds:** Built-in `fouine-rules` stay fast, zero-alloc YAML `GraphRule`s; custom enterprise Gatekeeper/Conftest/Trivy Rego policies plug cleanly into `.rpack` bundles and `.fouine/rules/` with full Helm/Terraform provenance, CAS caching, `# nosec`, and live IDE feedback.
- **Zero Go/Hibou orchestration bloat:** `hibou` gains full OPA/Rego organizational policy enforcement across CI and IDE without embedding a Go OPA runtime or adding another scanner adapter.
- **Acceptable footprint trade-off:** Stripped `regorus` (`default-features = false` + pure builtins) adds `~1.5–2.0 MB` to the static Rust binary (and can sit behind a default-on Cargo feature `rego` if minimal builds ever want it omitted).
