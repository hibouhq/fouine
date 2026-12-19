# ADR-021 — How Fouine earns coverage for configuration checks

Proposed, 2026-12-18. Extends [ADR-018](018-cross-file-effective-iac-build-and-deployment-graph.md)
and [ADR-012](012-multi-scanner-differential-benchmarking.md).

## Implementation evidence, 2026-12-19

[Capacity measurements and pinned scoring](../../scripts/bench/README.md) cover 30 synthetic repetitions per scale and an offline holdout scorer. Independent labels, approved comparison runs, fixed hardware and large repositories remain release prerequisites for comparative claims.

## Decision

Aim to outperform the strongest applicable open-source tool on each supported
task. Track feature coverage, accuracy and cost separately. A fast scan that
skips a format cannot win. A large rule count cannot compensate for missed
deployment variants. Limit this work to source configuration and supplied
rendered inputs. Exclude built images, package inventories and live clusters.

### 1. Coverage backlog

Start with [Trivy configuration formats](https://trivy.dev/docs/latest/guide/scanner/misconfiguration/),
[Checkov](https://github.com/bridgecrewio/checkov) and [KICS](https://github.com/Checkmarx/kics).
Count [tfsec](https://github.com/aquasecurity/tfsec) separately only for a
specific legacy migration. Use specialists to identify tasks a broad tool
might miss. These are research references. Each comparison needs §2 review.

| Order | Task to demonstrate on original inputs | Specialist references |
|---|---|---|
| 1 | Resolve Dockerfile and Containerfile stages, target selection, Compose, Bake and apko overrides. Distinguish syntax, cache efficiency, user inheritance and embedded shell semantics. | [Buildx](https://github.com/docker/buildx), [Hadolint](https://github.com/hadolint/hadolint), [ShellCheck](https://github.com/koalaman/shellcheck) |
| 1 | Render Helm values and Kustomize overlays per release. Cover Pod defaults, RBAC, network selectors, service dependencies and versioned schema checks including local CRDs. | [Helm](https://github.com/helm/helm), [KubeLinter](https://github.com/stackrox/kube-linter), [Kubeconform](https://github.com/yannh/kubeconform), [Polaris](https://github.com/FairwindsOps/polaris) |
| 1 | Follow Terraform and OpenTofu modules, variables, instance keys and related resources across AWS, Azure and GCP. Score supplied plan JSON separately, preserve unknowns and redact sensitive fields. | [TFLint](https://github.com/terraform-linters/tflint) on hold, see §2 |
| 2 | Cover AWS CloudFormation JSON/YAML, conditions, references, nested stacks and SAM. Track Azure ARM expressions, modules and Bicep source mapping separately. | [cfn-lint](https://github.com/aws-cloudformation/cfn-lint), [Guard](https://github.com/aws-cloudformation/cloudformation-guard), [Bicep](https://github.com/Azure/bicep), [Checkov Bicep](https://www.checkov.io/7.Scan%20Examples/Bicep.html) |
| 3 | Resolve GitHub Actions reusable workflows and GitLab CI local includes. Test trigger context, permissions, expression flow, obsolete syntax and cache use. Score each CI provider separately. | [actionlint](https://github.com/rhysd/actionlint) and [zizmor](https://github.com/zizmorcore/zizmor) for GitHub Actions |
| 3 | Detect YAML ambiguity, Ansible task and role defaults, offline policy violations and API schema mistakes. Track each as an optional capability. | [yamllint](https://github.com/adrienverge/yamllint), [ansible-lint](https://github.com/ansible/ansible-lint), [Conftest](https://github.com/open-policy-agent/conftest), [Kyverno](https://github.com/kyverno/kyverno), [Gatekeeper](https://github.com/open-policy-agent/gatekeeper), [Spectral](https://github.com/stoplightio/spectral) |

A schema validator can check structural validity without establishing safe
behavior. Test these tasks independently. For a rendered defect, show the
effective value, winning override, target and editable source location.
Count one remediation once across traces and concerns per [ADR-020](020-finding-concerns.md).
Show partial coverage alongside the result even when there are no findings.

### 2. Rights before automation

Apply [licensing rules 1–8](../LICENSING-NOTES.md) and Hibou's public comparison
policy. Derive checks independently from permitted specifications and observed
configuration semantics. Write original examples, messages and remediation.
Keep commercial tools, reports and derived material out of this effort, including
tuning, fixture generation and AI processing. Do not copy upstream tests, rule
IDs, mappings, text, CIS content or logos into packs or reports.
Keep factual identifiers for independent review in the [documentation-only inventory](../rule-inventory.md).
Distinguish imported detector provenance from topic overlap. Do not copy upstream
mapping tables or treat a shared topic as equivalent evidence.

* Default CI runs Fouine on original inputs. Adding a name above grants no
  permission to download, run, redistribute or publish. No hosted service,
  account token, live deployment, provider initialization or repository script
  is required to evaluate a fixture.
* Before an optional OSS comparison, record the exact revision and digest,
  license evidence, reviewer, permitted actions and distribution channels for
  the executable, checks, plugins, schemas, input corpus and output. Check
  contracts, attribution, database rights and publication terms separately.
  Missing evidence or a changed revision blocks that comparison. Isolate
  approved pinned tools offline with read-only inputs, bounded resources
  and no credentials. Keep raw reports private and publish only cleared data.
* Review components individually. [Trivy](https://github.com/aquasecurity/trivy)
  and its [MIT checks](https://github.com/aquasecurity/trivy-checks/blob/main/LICENSE)
  have different licenses. [TFLint](https://github.com/terraform-linters/tflint#license)
  documents BUSL-1.1 files in its executable. Exclude it from automated
  comparisons and reuse pending review. Keep GPL tools such as Hadolint and
  ShellCheck as references here. Any future port needs separate compatibility,
  provenance, change records and notices in every shipped artifact.

### 3. What runs today

Run `cargo test --locked -p fouine-arch-test --test iac_matrix -- --nocapture`.
The [matrix](../../crates/fouine-arch-test/tests/iac_matrix.rs) checks the embedded
graph rule inventory against 36 pairs (7 Docker, 14 Kubernetes, 15 Terraform).
LF, CRLF and missing final newline give 216 cases. A new graph ID without a
pair fails CI. Additional tests exercise partial inputs, cross-file joins,
overrides, pack decoding, input order and a 1,000-file graph. Workspace tests
cover PRs. [Release validation](../../.github/workflows/iac-validation.yml)
gates engine and rule publication. This measures a subset of §1. The graph
timer excludes parsing, pack loading and process startup. For a local timing
series run the command below on an idle machine. It repeats evaluation 30
times each at 100, 1,000 and 10,000 Dockerfiles, reusing parsed inputs.
These counts refer to files. Rule-count scaling is a separate measurement.

```sh
cargo test --locked --release -p fouine-arch-test --test iac_matrix graph_latency -- --ignored --exact --nocapture
```

### 4. Promotion gates to implement

1. **Every PR** adds positive, safe near miss and unknown cases per supported
   variant. Check exact target, rule, span, trace, deduplication, diagnostic
   and redaction in CLI, SARIF and IDE outputs. Require zero unexpected results
   on reviewed fixtures. Unsupported, timed out and truncated inputs remain
   visible. A parser that skips a safe case fails the test.
2. **Scheduled and before release**, mutate names, types, order, references,
   overrides and file boundaries. Reverse a single security-relevant setting
   and check that only expected findings change. Fuzz parsers and joins under
   memory and time limits. Replay minimized failures. Compare cold, warm,
   changed-only, deleted-file and parallel runs against a clean full scan.
3. **Holdout validation** uses independently reviewed labels frozen before
   comparison. Split by repository family to avoid template leakage. Match
   one-to-one by task, resource, target and variant. Record duplicates,
   unsupported inputs, unknowns, crashes and timeouts separately. Count missed
   labelled positives in end-to-end recall even on skipped inputs. Report
   precision, recall, false positives per 1,000 safe resources, denominators,
   confidence intervals and critical misses by family. Adjudicate disagreements
   from source semantics. Never treat another tool's output as truth.
4. **Performance** compares release builds on fixed hardware and resource
   limits with pinned inputs, flags, versions and cache state. Alternate order
   across at least 30 runs. Report native defaults and matched work separately.
   Measure full CLI cold and warm p50/p95, edit p95, CPU, peak RSS, throughput,
   pack load and artifact bytes at 1k, 10k and 20k rules including high fan-out.
   Keep generated fixtures outside the runtime pack. Investigate repeatable
   p95 or RSS regressions above 10% against the previous release before promotion.
   Prefer lower latency once correctness and memory budgets pass. Shared CI
   timing is informational.
5. **Cutover** requires a versioned task manifest with tested, partial and
   unsupported constructs, no unresolved critical misses, reviewed tradeoffs,
   and Hibou ingestion, gating and rollback tests per family. Retain the old
   path for remaining gaps. Claim a lead only for a reproducible task where
   uncertainty supports it. Report ties, losses and unknowns alongside wins.
