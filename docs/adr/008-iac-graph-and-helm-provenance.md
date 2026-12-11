# ADR-008: Infrastructure-as-Code graph semantics and span-preserving Helm template engine (`templates/*.yaml` ↔ `values*.yaml`)

## Status

Proposed (2026-12-07; amended 2026-12-11 by [ADR-016](016-rule-identity-naming-spec-and-unified-suppressions.md) §1.2 & §3 — `H-DOCKER-*` Bake/Compose cross-Dockerfile build graph and Rego rule namespace/ID extraction). Refines [ADR-001](001-compositional-sast-and-iac-engine.md) §3
and depends on [ADR-003](003-unified-facts-flow-ir-and-lowering.md) and
[ADR-004](004-compositional-taint-summaries-and-symbol-resolution.md).

## Context

Infrastructure vulnerabilities rarely live in a single isolated YAML or HCL block:
- A Kubernetes `Deployment` looks harmless until `values-prod.yaml` sets
  `securityContext.privileged: true` or binds its `serviceAccountName` to a
  `ClusterRole` with `secrets` read access.
- A Terraform `aws_s3_bucket` or `aws_security_group_rule` receives `0.0.0.0/0` from a
  caller `module` block in `envs/prod/main.tf` passing through `variables.tf`.
- A multi-stage `Dockerfile` sets `USER nonroot` in stage 1, or bakes an `ARG` token into
  an intermediate layer, then `FROM`s a root runtime image in stage 2.

Existing tools split this badly: static YAML regex/AST rules cannot parse Helm's
`{{ .Values.foo }}` Go templates at all, while tools that shell out to `helm template`
lose the `values-prod.yaml` line provenance, require an external `helm` binary, and
re-render everything from scratch without incremental caching.

## Decision

### 1. Span-Preserving Pure-Rust Helm Template Evaluator (`fouine-iac::helm`)

We build a bounded, deterministic, pure-Rust Go `text/template` + Helm/Sprig evaluator
where every evaluated value and emitted character range carries **`OriginSpan`
provenance**:

```rust
pub struct ProvenancedString {
    pub rendered: String,
    /// Non-overlapping sorted runs mapping rendered byte ranges -> source OriginSpan
    pub runs: Vec<(Range<u32>, OriginSpan)>,
}

pub struct OriginSpan {
    /// Where the template text/action sits (e.g., charts/api/templates/deployment.yaml:42)
    pub template_span: FileSpan,
    /// Where the data value originated, if driven by values/helpers (e.g., values-prod.yaml:18)
    pub value_origin: Option<Box<FileSpan>>,
}
```

1. **Chart & Overlay Discovery:**
   - Detects `Chart.yaml`, `values.yaml`, sibling `values-*.yaml` / environment overlays
     (configurable in `.hibou.yaml` or auto-discovered as distinct overlay profiles),
     `templates/_*.tpl` (`define` blocks), `templates/*.{yaml,yml}`, and unpacked
     `charts/*` subcharts.
2. **Core Go-Template + ~45 Deterministic Sprig/Helm Builtins:**
   - Control structures: `if`/`else`/`else if`, `with`, `range`, `define`, `template`,
     `block`, `{{-` / `-}}` whitespace chomp, local `$var :=` bindings, pipelines `|`.
   - Helm/Sprig functions: `include`, `tpl` (bounded by `max_tpl_depth = 8`), `toYaml`,
     `fromYaml`, `toJson`, `fromJson`, `indent`, `nindent`, `quote`, `squote`, `default`,
     `empty`, `coalesce`, `ternary`, `required` (treated symbolically rather than failing
     when an optional prod value is unset in base `values.yaml`!), `merge`,
     `mustMergeOverwrite`, `dict`, `list`, `get`, `hasKey`, `pluck`, `keys`, `values`,
     `printf`, `trim*`, `replace`, `lower`, `upper`, `trunc`, `sha256sum`, `b64enc`,
     `semverCompare`.
   - **Determinism & Offline Safety:** `lookup` always returns `{}` (matching offline
     `helm template --dry-run=client`); random/time Sprig functions (`randAlphaNum`,
     `now`, `uuidv4`) return deterministic canonical placeholders so rendered digests
     never vary across runs!
3. **Dual-Location SARIF Reporting:**
   - Rendered YAML documents are parsed with `tree-sitter-yaml`, mapping every AST node's
     rendered byte span back through `ProvenancedString.runs`:
     - `result.locations[0]` points to the exact `templates/deployment.yaml` line;
     - When `value_origin` is present (e.g., `values-prod.yaml:18` set `privileged: true`
       or `tag: latest`), `result.codeFlows` + `relatedLocations` record the exact flow
       `values-prod.yaml:18 ──► _helpers.tpl:11 ──► templates/deployment.yaml:42`!
   - **Incremental Merkle Caching:** Each chart's `templates/*.tpl` + `templates/*.yaml`
     parse into `UnitFacts`; changing only `values-staging.yaml` re-evaluates only that
     overlay's affected templates in single-digit milliseconds (including live in
     `fouine lsp` while editing `values.yaml`!).

### 2. Kubernetes & Kustomize Cross-Resource Graph (`fouine-iac::k8s`)

Rendered Helm manifests, plain Kubernetes multi-document YAML files, and Kustomize
overlays (`kustomization.yaml` strategic-merge + JSON6902 patches) normalize into typed
`ResourceNode`s keyed by `(ClusterScope | Namespace, Group, Kind, Name)`:

- **Typed Graph Edges Resolved in Stage 2:**
  1. `Workload (Deployment/StatefulSet/DaemonSet/Job/CronJob/Pod)` ──`serviceAccountName`──► `ServiceAccount`
  2. `RoleBinding` / `ClusterRoleBinding` ──`subjects`──► `ServiceAccount` **and** ──`roleRef`──► `Role` / `ClusterRole`
  3. `Service` / `NetworkPolicy` ──`spec.selector` / `podSelector`──► `Workload.spec.template.metadata.labels`
  4. `Ingress` / `HTTPRoute` ──`backendRef`──► `Service`
  5. `Workload` ──`envFrom` / `volumes`──► `Secret` / `ConfigMap` / `PersistentVolumeClaim`
- **Absence-Aware Scoping:** Cross-resource "missing NetworkPolicy" or "default
  ServiceAccount" rules evaluate per cohesive deployment unit (one Helm chart render or
  Kustomize overlay root) so unrelated manifests in different directories never pollute
  each other.

### 3. Terraform / OpenTofu Cross-Module Summary Graph (`fouine-iac::terraform`)

Using `hcl-rs` + `tree-sitter-hcl`:
- Every directory of `.tf` files is a **Module Callable**:
  - `variable "x" { default = … }` = formal parameter with default;
  - `locals { … }` = intra-module SSA bindings;
  - `resource "type" "name"` / `data "type" "name"` = resource nodes + sinks;
  - `output "y" { value = … }` = module return value;
  - `module "child" { source = "../vpc", cidr = var.cidr }` = `CallStatic` to child
    module!
- Stage 2 computes **Compositional Module Summaries** bottom-up over local module DAGs
  (identical to Java/Go function summaries!). Editing `envs/dev/terraform.tfvars` only
  re-evaluates the `envs/dev` root binding against the cached `./modules/vpc` summary.
- Unvendored remote modules (`registry.terraform.io/…` or `git::https://…` when
  `.terraform/modules` is absent) are **never** fetched over the network; `fouine` emits
  a structured `fouine.boundary.external_module_unresolved` notification ([ADR-010 §4](010-sarif-contract-and-hibou-presence-proofs.md))
  and updates Hibou's `internal/sarif/evidence.go` so the calling `.tf` file remains
  `covered` while the unvendored module sub-scope is honestly surfaced as an uninspected
  boundary.

### 4. Multi-Stage & Cross-Dockerfile / Docker Bake Build DAG (`fouine-iac::dockerfile`, `H-DOCKER-*`)

- **Intra-file stage DAG:** Each `FROM <image> [AS <stage>]` lowers to a Stage node in `UnitFacts`.
  `ARG` and `ENV` propagate through instructions in source order; `COPY --from=<stage>`
  and `FROM <earlier-stage>` create cross-stage edges.
- **Cross-file Docker Bake & Compose build graph (`docker-bake.hcl`, `docker-bake.json`, `compose.yaml`):**
  - Bake `target "<name>"` blocks (`dockerfile`, `target`, `contexts = { <alias> = "target:<upstream>" }`,
    `args`, `secret`, `ssh`) and Compose `services.*.build` definitions link separate
    `Dockerfile`s into a single Stage-2 cross-file build DAG under the same **`H-DOCKER-*`**
    rule domain ([ADR-016 §1.2](016-rule-identity-naming-spec-and-unified-suppressions.md)).
  - Inherited state (`USER root`, persisted `ARG`/`ENV` secrets, unpinned base digests,
    dangerous `CAP_*` / `chmod 777` layers) propagates across `target:` context edges so a
    `USER root` set in an upstream base `Dockerfile` that is never dropped in a downstream
    service `Dockerfile` fires the canonical `H-DOCKER-*` rule with a multi-file SARIF
    `codeFlow` (`base.Dockerfile` ──► `docker-bake.hcl` ──► `app.Dockerfile`).
- **Core hazard classes detected across both single-file and Bake-linked builds:**
  - unpinned / mutable `:latest` tags without `@sha256:` digest;
  - final runtime stage inheriting `USER root` (locally or from an upstream Bake `target:`
    context) without dropping privileges;
  - secrets/tokens passed via `ARG`/`ENV` (persisted in image config history across stages)
    vs safe `RUN --mount=type=secret`;
  - `curl | sh` unverified downloads and `chmod 777` / `CAP_SYS_ADMIN` patterns.

### 5. Optional Rego Policy Compatibility (`regorus`) — [ADR-017](017-optional-regorus-opa-rego-policy-engine.md)

For organizations migrating existing OPA/Rego policies (from Trivy, Conftest, or Gatekeeper),
`fouine-rules` embeds Microsoft's pure-Rust `regorus` (`MIT`, `#![forbid(unsafe_code)]`)
behind an opt-in rule runner (post-`v0.1.0`, see [ADR-017](017-optional-regorus-opa-rego-policy-engine.md))
that feeds the normalized K8s/Terraform/Dockerfile/custom-config JSON AST (plus `OriginSpan` lookup
table) into compiled Rego bundles. First-party `fouine-rules` use declarative `fouine/v1`
YAML `GraphRule`s ([ADR-014 §2.3](014-zero-hardcoded-rules-and-decoupled-rpack-distribution.md))
compiled over `ResourceNode`s so the default fast path pays zero JSON-serialization
overhead while keeping 0 rules hardcoded in Rust. Custom Rego policies execute under
`<owner>/` or `local/` namespaces (`<namespace>/<metadata.id>` from OPA `# METADATA` /
`__rego__metadoc__`, or `<namespace>/<package>.<rule_head>` when unannotated), inheriting
`# nosec` / `fouine:disable` and `trivy:ignore:` suppressions seamlessly ([ADR-016 §3, §5](016-rule-identity-naming-spec-and-unified-suppressions.md)).

## Consequences

- Editing `values-prod.yaml` or `variables.tf` in VS Code / IntelliJ immediately
  highlights the downstream Kubernetes `Deployment` or Terraform `aws_iam_policy` hazard
  with a two-hop `codeFlow` connecting the override file to the template/resource line.
- Zero external `helm`, `kubectl`, `kustomize`, or `terraform` binaries are required on
  CI runners or developer machines, eliminating untrusted plugin/hook execution risks.
