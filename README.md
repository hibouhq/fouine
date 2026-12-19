# fouine

**Fast, deterministic SAST, Infrastructure-as-Code, and secret scanner in Rust — with a shared cross-file cache for CI, local pre-push, and live IDEs.**

[![License: MPL-2.0](https://img.shields.io/badge/engine_license-MPL--2.0-blue)](LICENSE)
[![Rules: Apache-2.0 AND MIT](https://img.shields.io/badge/rules_license-Apache--2.0_AND_MIT-blue)](THIRD_PARTY_NOTICES.md)
[![Status: Alpha](https://img.shields.io/badge/status-alpha_implemented-brightgreen)](docs/adr/README.md)
[![Built with Rust](https://img.shields.io/badge/built_with-Rust-dea584)](docs/adr/002-workspace-architecture-and-determinism.md)

`fouine` scans application source code, infrastructure manifests, and hardcoded credentials in a single static binary, tracing multi-file taint flows and cross-resource misconfigurations without requiring a project build. Built for the [Hibou](https://github.com/hibouhq/hibou) ecosystem, it works standalone from any terminal or editor and integrates natively with `hibou scan`, `hibou lsp`, and Hibou quality gates.

> [!NOTE]
> **Full 4-layer Rust workspace implemented (`ADR-001`–`ADR-017`).** All 23 crates across L1–L4 (`fouine-core`, `fouine-ir`, `fouine-taint`, `fouine-rules`, `fouine-lang-{java,go,rust,ts,python,csharp,kotlin,php,cpp,ruby}`, `fouine-iac`, `fouine-cache`, `fouine-scheduler`, `fouine-sarif`, `fouine-worker`, `fouine-lsp`, `fouine-bench`, `fouine-cli`, `fouine-arch-test`) and automated Verification Gates 1–7 (`16/16` suites) are active and verified with zero `unsafe` code.

[Highlights](#highlights) · [Supported Targets](#supported-targets) · [Usage](#usage) · [Suppressions & CWEs](#suppressions--cwes) · [Shared Cache](#shared-cache) · [Documentation](#documentation)

---

## Highlights

- **Code, Infrastructure & Secrets in one pass** — Cross-file `FlowIR` taint analysis across **10 languages** (**Java, Go, Rust, JS/TS, Python, C#, Kotlin, PHP, C, C++**), AST pattern checks for **Ruby**, cross-resource graph analysis for **Helm** (tracing `values.yaml` overrides directly into `templates/*.yaml`), **Kubernetes / Kustomize**, **Terraform / OpenTofu**, and **Dockerfile**, plus streaming Aho-Corasick + regex + entropy secret detection.
- **CI-warmed cache, sub-second warm scans & `< 2 ms` live IDE edits** — CI builds a compact content-addressed summary pack (`~3–6 MB` even on a 2M-LOC Java monorepo; verified `~3.3 s` cold / `~148 ms` warm on `hibou`'s ~410k LOC). Pre-push CLI runs, PR pipelines, and `fouine lsp` hydrate from cache and re-evaluate **only** the functions or resources affected by your edit.
- **Bit-for-bit deterministic under strict CPU/RAM caps** — No serial per-language stages and no multi-GB JVM heap spikes. `fouine` auto-detects container `cgroup` limits (`--jobs`, `--max-memory`) and spills to disk under pressure — guaranteeing `512M -j 1` and `16G -j 16` emit **identical SARIF**.
- **First-class CWEs & unified rule IDs across Code and IaC** — Every SAST and IaC security rule pairs a canonical `H-<DOMAIN>-<NNN>` ID and kebab-case `name` slug with validated **MITRE CWE IDs** (`CWE-89`, `CWE-250`, …) across CLI, IDE hovers, and SARIF 2.1.0, powering unified `cwe:` queries, OWASP/Top-25 rollups, and gates in Hibou.
- **OpenGrep / Semgrep YAML rule compatibility** — Compiles the declarative ~95% core of OpenGrep/Semgrep YAML rules (AST + taint mode) ahead of time into a single-pass matcher, alongside an **`Apache-2.0`** first-party [`fouine-rules`](rules/) catalog and embedded framework `TaintModelPack`s.

---

## Supported Targets

| Domain | Targets | What `fouine` Analyzes |
|---|---|---|
| **Code SAST (Cross-file)** | **Java**, **Go**, **Rust**, **JavaScript / TypeScript (`js`/`jsx`/`ts`/`tsx`)**, **Python**, **C#**, **Kotlin**, **PHP**, **C**, **C++** | AST patterns, receiver-first ANF `FlowIR`, flow-sensitive CFG taint, cross-file / cross-package taint summaries, interface/trait dispatch, and embedded YAML framework `TaintModelPack`s (`rules/models/`) |
| **Code SAST (AST)** | **Ruby** | Tree-sitter CST `SearchRule` pattern checks and inline suppressions |
| **Infra / IaC** | **Helm charts**, **Kubernetes / Kustomize**, **Terraform / OpenTofu (HCL2)**, **Dockerfile / Containerfile** | Span-preserving Helm template rendering (`values*.yaml` ↔ `templates/*.yaml`), K8s workload ↔ `ServiceAccount` ↔ RBAC ↔ `NetworkPolicy` graphs, cross-module Terraform variable/output flow, multi-stage Dockerfiles |
| **Secrets & Meta** | **Secrets (`SEC`)**, **Engine Meta (`META`)** | Streaming Aho-Corasick + regex + entropy detectors (`H-SEC-*`) with path/value noise filters; `H-META-001` (`invalid-suppression`) directive validation |

---

## Usage

### Scan locally or in CI

```sh
# Scan current repository (uses warm cache automatically when available)
fouine scan .

# Emit SARIF 2.1.0 with CWEs, codeFlows, fingerprints, and inline suppressions
fouine scan --sarif-output fouine.sarif .

# Enforce strict container/runner CPU and memory ceilings (never alters findings)
fouine scan --jobs 2 --max-memory 1024M --sarif-output fouine.sarif .

# Orchestrated automatically by Hibou (plan + verified fetch + cache + upload)
hibou scan
```

### Live IDE feedback (`fouine lsp`)

When using [Hibou IDE extensions](https://github.com/hibouhq/hibou-ide) (VS Code family and JetBrains), `hibou lsp` supervises `fouine lsp` automatically — merging server-triaged states with sub-2 ms keystroke updates, cross-file taint squiggles, Helm/Terraform diagnostics, and one-click suppression quick-fixes. Uncommitted code never leaves your machine.

For standalone editors (Neovim, Zed, Helix, Emacs):

```sh
fouine lsp --stdio
```

### Repository configuration (`.fouine.yaml`), rulepack upgrades & custom rules

Without configuration, `fouine` runs the baseline rulepack compiled into the binary from [`rules/`](rules/) plus any additive in-repo `.fouine/rules/` and `.fouine/models/`. To pin decoupled rulepack releases, layer custom org packs, or configure repo-level exclusions with mandatory reasons, commit a `.fouine.yaml`:

```yaml
apiVersion: fouine.hibou.dev/v1
kind: Config

rules:
  default: "1.3.0@sha256:4f8b..."    # true (embedded) | false (disable built-ins) | "<semver>@sha256:..."
  packs:
    - artifactory.corp.internal/sec-oci/acme-rules:0.4.1@sha256:9c12...

scan:
  excludePaths: ["vendor/**", "**/testdata/**"]

ignore:
  - id: H-JAVA-012
    reason: "SHA-1 used only for non-cryptographic legacy cache keys"
    paths: ["src/legacy-cache/**"]
    expires: "2027-06-01"
```

**Pre-GA format change.** Only FRPK v2 loads. Rebuild older packs from the
original YAML using `fouine rules compile`, verify fixtures and repin to a new
release. Keep YAML under version control. The runtime pack contains compiled
definitions and omits source files and tests.

```sh
# Inspect any built-in rule definition or secret detector
fouine rules show H-GO-008

# Upgrade pinned rulepacks in .fouine.yaml (defaults to --major compatible with running engine)
fouine rules upgrade --dry-run --impact .
fouine rules upgrade              # or: --minor (new rules only) / --patch (FP fixes only)

# Fetch & verify exact rulepacks pinned in .fouine.yaml into local cache (for CI / offline)
fouine rules pull

# Diff compiled definitions AND exact finding delta on your codebase (reusing warm CAS)
fouine rules diff 1.2.3 1.3.0 -p --impact .

# One-off ephemeral scan against another version without editing .fouine.yaml
fouine scan --rules-version 1.2.3 .

# Compile & push a custom versioned org rulepack to an OCI registry
fouine rules compile ./my-rules -o acme.rpack
fouine rules push artifactory.corp.internal/sec-oci/acme-rules:0.4.1 acme.rpack

# Run annotated rule tests (// ruleid: ... and // ok: ...)
fouine rules verify ./my-rules
```

### Compare with other open-source scanners (`fouine bench`)

Compare findings offline inside your own environment by CWE family and enclosing function. Baselines are SARIF 2.1.0 files:

```sh
fouine bench compare \
  --candidate fouine.sarif \
  --baseline opengrep=opengrep.sarif \
  --baseline spotbugs=spotbugs.sarif \
  --source-root . \
  --out-dir ./bench-report
```

The scanner list in `fouine bench` controls when it prints a licensing notice. Before running or publishing any comparison, review the exact tool, checks and corpus under [`docs/LICENSING-NOTES.md`](docs/LICENSING-NOTES.md).

---

## Suppressions & CWEs

[Browse the full rule inventory](docs/rule-inventory.md) by Fouine ID, source file,
category or reviewed upstream ID. A rule has one primary concern, independent
of its severity. Security rules include a CWE. Reliability, performance and
maintainability findings omit security metadata. In the IDE, combine a source
filter with a category, for example `type:iac concern:maintainability`.

To suppress a false positive or accepted risk across **SAST**, **IaC**, or **Secrets** in `//`, `#`, `/* ... */`, `--`, or `<!-- ... -->` comments, use `#nosec` (matching `gosec` ergonomics) with a selector (rule ID or slug) and a mandatory justification after `--`:

```java
// #nosec H-JAVA-001 -- table name comes from internal compile-time enum
stmt.executeQuery("SELECT id FROM " + table.columnName());
```

```yaml
# nosec H-K8S-001 -- eBPF node agent DaemonSet requires CAP_BPF
privileged: true
```

When another `#nosec` scanner runs on the same file and needs separate scoping, use the explicit `fouine:disable` or `fouine:ignore` form (`// fouine:disable H-JAVA-001 -- reason`). Bare directives without rule IDs, missing `-- <reason>`, malformed syntax, or unknown `H-*` IDs emit an `H-META-001` (`invalid-suppression`) diagnostic rather than silently hiding defects.

Suppressed findings are **kept** in SARIF (`suppressions[].kind = "inSource"`) with your justification attached, so reviewers and Hibou's finding timeline see *why* a finding was silenced instead of mistaking it for fixed code. Migration aliases (`noopengrep`, `nosemgrep`, `eslint-disable-next-line`, `kingfisher:ignore`, `gitleaks:allow`, `trivy:ignore`) are also recognized.

---

## Shared Cache

CI populates a signed, content-addressed cache on protected branches so developer laptops, IDEs, and pull requests only compute deltas. Operators can choose between two remote cache backends (with **zero presigned S3 URLs**):

1. **Hibou-streamed proxy (`hibou://`, default with Hibou)** — Streams compressed `.fpack` archives through the Hibou API using your existing `hibou login` / `HIBOU_TOKEN` credentials into Hibou's private object store.
2. **Enterprise Artifact Repository (`https://` — Artifactory, Nexus, Harbor / OCI)** — Offloads cache traffic directly to your artifact registry with native **read-only** permissions for developers/IDEs/agents and **write/delete** restricted to CI and retention cleanup.

Offline and air-gapped environments can also point `fouine` at a local `file://` cache directory.

---

## Documentation

| Document | Description |
|---|---|
| [`docs/adr/README.md`](docs/adr/README.md) | Index of all **17 Architecture Decision Records** (`ADR-001`–`ADR-017`), including external-rule parity & decoupled `.rpack` updates ([ADR-014](docs/adr/014-zero-hardcoded-rules-and-decoupled-rpack-distribution.md)), frontend lowering & SAST parity ([ADR-015](docs/adr/015-frontend-lowering-precision-and-enterprise-sast-parity.md)), unified rule identity & suppressions ([ADR-016](docs/adr/016-rule-identity-naming-spec-and-unified-suppressions.md)), optional `regorus` OPA/Rego evaluation ([ADR-017](docs/adr/017-optional-regorus-opa-rego-policy-engine.md)), verification gates ([ADR-011](docs/adr/011-verification-fuzzing-and-soundness-proofs.md)), and the `M0`–`M5` roadmap ([ADR-013](docs/adr/013-licensing-supply-chain-and-roadmap.md)) |
| [`docs/LANDSCAPE.md`](docs/LANDSCAPE.md) | Technical comparison of existing SAST & IaC engines, reused Rust crates, and naming record |
| [`docs/LIMITS.md`](docs/LIMITS.md) | Static-analysis boundaries, measurable verification budgets (`V1`–`V16`), and explicit non-goals |
| [`rules/`](rules/README.md) | First-party `fouine-rules` layout, CWE requirements, and rule authoring guide |

## License

- **Engine, CLI, Worker, and LSP (`crates/*`):** [Mozilla Public License 2.0 (`MPL-2.0`)](LICENSE).
- **Rules, Framework Taint Models, and Fixtures ([`rules/`](rules/README.md)):** [Apache License 2.0 (`Apache-2.0`)](rules/LICENSE), except the secret detector catalogue.
- **Secret detector catalogue ([`rules/secrets/H-SEC-catalog.yaml`](rules/secrets/H-SEC-catalog.yaml)):** `Apache-2.0 AND MIT`. It is converted from Kingfisher, Betterleaks and OSV-SCALIBR rules; their notices are in [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md) and must travel with any copy of the binary, the rules or a compiled `.rpack`.
- **Comparing with other tools:** read [`docs/LICENSING-NOTES.md`](docs/LICENSING-NOTES.md) before running or publishing a comparison.

There is **no open-core tier**: cross-file taint, IaC graph analysis, distributed workers, remote caching, and IDE integration are all open source.
