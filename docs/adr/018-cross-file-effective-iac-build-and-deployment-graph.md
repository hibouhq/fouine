# ADR-018: Cross-File Effective-State IaC Analysis — Container Build DAGs (Bake, Compose, apko, Dockerfile), Effective Kubernetes/Helm Security Contexts, Terraform Companion Resources, and CI Workflow Graphs

## Status

Proposed (2026-12-18).

**Implementation status (2026-12-19)**

Static Bake JSON and multiline HCL support ordered target inheritance, argument overrides and named target contexts. Compose supports short and long-form local `include` (`path`, `project_directory`), bounded same-file and cross-file `extends` with context rebasing, sibling overrides of the same filename extension, sequence and key-value merges, and service contexts. Paths resolve inside the supplied workspace. Dynamic configuration and remote includes remain explicit boundaries.

Dockerfile parsing honors `# escape=`, joins multiline continuations, skips heredoc bodies, unquotes scalar `USER` tokens, and redacts `ARG`/`ENV` RHS values inside `UnitFacts` and `LocalCas` while keeping variable names for secret-exposure checks. The bounded build graph caches parsed `(path, target_stage, args)` variants, follows local FROM edges to propagate explicit users into selected stages, rejects cyclic `inherits_from` edges, skips oversized sibling targets without aborting smaller ones, and deduplicates identical `DockerStage` resources and findings across shared variants while unioning dependency files. COPY cannot transfer user state. An unknown external user does not imply root. Missing targets, cycles and exhausted traversal budgets produce boundary notices. Findings trace user origins through build declarations. Sensitive ARG and ENV declarations retain their instruction locations and link to a build declaration without interpolating values into messages. See [effective configuration tests](../../crates/fouine-arch-test/tests/effective_config.rs).

- Amends and extends [ADR-008](008-iac-graph-and-helm-provenance.md) (§2–§5), [ADR-012](012-multi-scanner-differential-benchmarking.md), [ADR-014](014-zero-hardcoded-rules-and-decoupled-rpack-distribution.md) (§2.3), and [ADR-016](016-rule-identity-naming-spec-and-unified-suppressions.md) (§1.2 domain activation for `GHA` and `GLCI`, plus expanded `DOCKER` scope).
- Pairs with Hibou [`ADR-070`](https://github.com/hibouhq/hibou/blob/main/docs/adr/070-source-configuration-analysis-with-fouine.md) (source misconfiguration checks) and [ADR-019](019-self-verifying-rulepacks-and-engine-compatibility.md) (additive-only fact-schema stability and multi-file `rules verify`).

---

## Context

[`analyze_iac_workspace`](../../crates/fouine-iac/src/lib.rs) already runs
Helm, Kustomize, Kubernetes and Terraform analysis. Dockerfiles are processed
individually and the last textual stage cannot identify every deployed target.
Two builds can share source and have different users, inputs and outputs.

## Decision

### 1. Workspace build graph

#### 1.1 Resolve per invocation

Key each variant by workspace, declared invocation, target, platform, input
digests and ordered overrides. Track known, unknown and conflicting facts
with origin spans from definition through overrides to consumer. Only evaluate
absence on a complete scoped graph. Unresolved expressions, cycles, unsupported
features and truncated joins produce `fouine.boundary.*` and incomplete
coverage. Keep provable positives even in partial graphs.

1. Parse Dockerfile and Containerfile ASTs including continuations, heredocs,
   global and stage ARG scope, ENV, USER, secret mounts, ONBUILD, FROM aliases
   and COPY flags. Inherit configuration through FROM. COPY transfers files
   only. Track sensitive input locations without storing values.
2. Resolve Bake includes, groups, inheritance, matrix, CLI overrides, args,
   target contexts, Compose services and output selection. Follow apko
   `accounts.run-as` only through an explicit build edge. A matching local
   tag, group name or vendor wildcard proves neither provenance nor UID.
   Use only already-supplied, verified digest and platform metadata for
   external parents. Never pull images or inspect layers. Unknown
   base users remain unknown. A named user needs a resolved account before
   making numeric UID claims.
3. Distinguish built, published, deployed and unknown targets. Model the
   default final stage as a candidate when invocation is unknown. A locally
   produced base can avoid a mutable remote-pull warning, but its upstream
   bases still need checks. Scan intermediate stages for secret exposure.
4. Sort edges and diagnostics by stable IDs and spans. Bound input bytes,
   depth, expression steps, variants, nodes, edges and joins per workspace.
   Index adjacency by scope, kind and identity. Memoize resolved variants,
   never enumerate every path. Invalidate reverse dependencies including
   previously absent companion files. Compare incremental and clean results.
   Read only confined workspace files. Never execute builds, plugins,
   templates as external programs, scripts or network fetches.

#### 1.2 Compatibility

Extend DOCKER for Bake, Compose and apko. Add effective user, provenance,
context identity and selected-target facts. Retain the old textual
`is_final_stage` and `user` meaning per [ADR-019](019-self-verifying-rulepacks-and-engine-compatibility.md).
Test a shipped intermediate stage, an unused trailing stage, a remote tag
collision and an unresolved override. Preserve both declaration and use spans.

### 2. Helm and Kubernetes

Render each explicit release separately with chart defaults and ordered
overrides, including list replacement, null deletion, set values and supported
Flux or Argo CD precedence. Keep speculative overlays labelled. Never merge
unrelated values files or downgrade enforcement from filenames. Scope joins
to the rendered release, cluster and namespace. Record exact overriding
locations or mark provenance approximate.

Resolve runAsUser and runAsNonRoot independently with explicit container
values overriding Pod defaults, including false and zero. Track app, init
and ephemeral containers and OS. Preserve container-only privilege escalation,
capability and read-only-root settings. Evaluate versioned
[Pod Security Standards](https://kubernetes.io/docs/concepts/security/pod-security-standards/)
separately from image UID. An image user alone cannot satisfy Restricted's
runAsNonRoot requirement. Flag conflicting settings as deployment risks.

Join routes, Services, selectors, workloads, volumes and RBAC by typed
references. Check ingress and egress separately, all selecting policies,
additive allows and unknown enforcement. An empty pod selector alone cannot
prove isolation. Test two releases sharing names and a permissive sibling rule.

### 3. Terraform

Scope typed edges by root, module instance, provider alias and resource
address. Resolve local variables, outputs, explicit tfvars order, count and
for_each conservatively. Never combine unrelated roots or fetch remote
modules. Make `not_exists_edge` true only for complete joins with no matching
edge. A possible unresolved target yields unknown. Define bucket → public
access block direction and require all four block settings for that control.
Distinguish a missing control from proven public exposure. Evaluate security
groups through attachments, routes, ports and target types. Test identical
names across modules, dynamic references and an added companion file.

### 4. Workflow graphs and migration

Activate GHA and GLCI for workflows, actions, local reusable jobs and includes.
Track event trust, token permissions and overrides, checkout identity, untrusted
expressions, secret availability, mutable remote refs, artifact transfers and
script sinks. Unresolved remote workflows remain boundaries. Keep credentials
and substituted values out of logs, caches and SARIF. Test trusted versus
untrusted inputs and partial includes.

Legacy ignore import emits a reviewable mapping only. Never convert an
untrusted file directly into SARIF suppressions. Require exact rule, path,
target scope, justification, reviewer and expiry before activation. Unmapped,
expired and ambiguous entries remain visible.

### 5. Verification

[ADR-021](021-misconfiguration-coverage-and-validation.md) defines the format backlog, comparison permissions and automated validation gates.

Use original paired cases plus unknowns per variant. Assert facts, rule IDs,
spans, traces and boundary counts. Include cache invalidation after edits,
deletion and reordering, adversarial fan-out and stable results across thread
counts. Measure precision, recall and incomplete coverage separately on
held-out repositories. Use Hibou ADR-070 §6 for approved external comparisons.
A self-scan finding requires adjudication. Never tune for an empty report.

## Consequences

The graph engine exposes facts and bounded joins to declarative rules.
Explicit unknowns trade some automation for explainable coverage. Implement
Docker and Bake first, then release-scoped Kubernetes, Terraform and workflows
behind separate capability flags.
