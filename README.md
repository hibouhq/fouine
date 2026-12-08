# fouine

**Fast, deterministic SAST and Infrastructure-as-Code scanner in Rust — with a shared cross-file cache for CI, local pre-push, and live IDEs.**

[![License: MPL-2.0](https://img.shields.io/badge/engine_license-MPL--2.0-blue)](LICENSE)
[![Rules: Apache-2.0](https://img.shields.io/badge/rules_license-Apache--2.0-blue)](rules/LICENSE)
[![Status: Alpha](https://img.shields.io/badge/status-alpha_implemented-brightgreen)](docs/adr/README.md)
[![Built with Rust](https://img.shields.io/badge/built_with-Rust-dea584)](docs/adr/002-workspace-architecture-and-determinism.md)

`fouine` scans application source code and infrastructure manifests in a single static binary, tracing multi-file taint flows and cross-resource misconfigurations without requiring a project build. Built for the [Hibou](https://github.com/hibouhq/hibou) ecosystem, it works standalone from any terminal or editor and integrates natively with `hibou scan`, `hibou lsp`, and Hibou quality gates.

> [!NOTE]
> **Full 4-layer Rust workspace implemented (`ADR-001`–`ADR-013`).** All 18 crates across L1–L4 (`fouine-core`, `fouine-ir`, `fouine-taint`, `fouine-rules`, `fouine-lang-{java,go,rust,ts,python}`, `fouine-iac`, `fouine-cache`, `fouine-scheduler`, `fouine-sarif`, `fouine-worker`, `fouine-lsp`, `fouine-bench`, `fouine-cli`, `fouine-arch-test`) and automated Verification Gates 1–6 are active and verified with zero `unsafe` code.

[Highlights](#highlights) · [Supported Targets](#supported-targets) · [Usage](#usage) · [Suppressions & CWEs](#suppressions--cwes) · [Shared Cache](#shared-cache) · [Documentation](#documentation)

---

## Highlights

- **Code + Infrastructure in one pass** — Cross-file taint analysis for **Java, Go, Rust, and JS/TS** alongside cross-resource graph analysis for **Helm** (tracing `values.yaml` overrides directly into `templates/*.yaml`), **Kubernetes / Kustomize**, **Terraform / OpenTofu**, and **Dockerfile**.
- **CI-warmed cache, 1-second local & live IDE checks** — CI builds a compact content-addressed summary pack (`~3–6 MB` even on a 2M-LOC Java monorepo). Pre-push CLI runs, PR pipelines, and `fouine lsp` download that pack once and re-evaluate **only** the functions or resources affected by your edit.
- **Bit-for-bit deterministic under strict CPU/RAM caps** — No serial per-language stages and no multi-GB JVM heap spikes. `fouine` auto-detects container `cgroup` limits (`--jobs`, `--max-memory`) and spills to disk under pressure — guaranteeing `512M -j 1` and `16G -j 16` emit **identical SARIF**.
- **First-class CWEs across Code and IaC** — Every SAST and IaC security rule carries validated **MITRE CWE IDs** (`CWE-89`, `CWE-250`, …) in CLI, IDE hovers, and SARIF 2.1.0, powering unified `cwe:` queries, OWASP/Top-25 rollups, and gates in Hibou.
- **OpenGrep / Semgrep YAML rule compatibility** — Compiles the declarative ~95% core of OpenGrep/Semgrep YAML rules (AST + taint mode) ahead of time into a single-pass matcher, alongside an **`Apache-2.0`** first-party [`fouine-rules`](rules/) catalog.

---

## Supported Targets

| Domain | Tier-1 Targets | What `fouine` Analyzes |
|---|---|---|
| **Code SAST** | **Java**, **Go**, **Rust**, **JavaScript / TypeScript (`js`/`jsx`/`ts`/`tsx`)** | AST patterns, flow-sensitive CFG taint, cross-file / cross-package taint summaries, interface/trait dispatch, Spring / Jakarta / MyBatis XML / Lombok / Axum / Express models |
| **Infra / IaC** | **Helm charts**, **Kubernetes / Kustomize**, **Terraform / OpenTofu (HCL2)**, **Dockerfile / Containerfile** | Span-preserving Helm template rendering (`values*.yaml` ↔ `templates/*.yaml`), K8s workload ↔ `ServiceAccount` ↔ RBAC ↔ `NetworkPolicy` graphs, cross-module Terraform variable/output flow, multi-stage Dockerfiles |
| **Planned Tier-2** | **Python** *(first Tier-2 target)*, Kotlin, C#, Ruby, PHP, CI workflows | Pluggable via the `LanguageFrontend` trait |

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

When using [Hibou IDE extensions](https://github.com/hibouhq/hibou-ide) (VS Code family and JetBrains), `hibou lsp` supervises `fouine lsp` automatically — merging server-triaged states with sub-100ms live local SAST and Helm/Terraform diagnostics. Uncommitted code never leaves your machine.

For standalone editors (Neovim, Zed, Helix, Emacs):

```sh
fouine lsp --stdio
```

### Compile custom or OpenGrep-compatible rules

```sh
# Compile OpenGrep YAML and native fouine/v1 rules into a verified .rpack bundle
fouine rules compile ./my-rules -o custom.rpack

# Run annotated rule tests (// ruleid: ... and // ok: ...)
fouine rules verify ./my-rules
```

### Benchmark & compare against other scanners (`fouine bench`)

When migrating from GitHub CodeQL (GHAS), SonarQube, Veracode, OpenGrep, or SpotBugs, compare findings offline inside your own environment by CWE family and enclosing function:

```sh
fouine bench compare \
  --candidate fouine.sarif \
  --baseline codeql=codeql.sarif \
  --baseline sonar=sonar-issues.json \
  --baseline veracode=veracode-detailed.xml \
  --source-root . \
  --out-dir ./bench-report
```

---

## Suppressions & CWEs

Every first-party finding pairs a compact **domain-prefixed rule ID** with a descriptive slug and validated **CWE ID(s)** — for example `[CWE-89] FJ089 (jdbc-sqli-concat)` or `[CWE-250] FK001 (privileged-container)` (`FJ` Java, `FG` Go, `FR` Rust, `FT` JS/TS, `FK` K8s/Helm, `FH` HCL/Terraform, `FD` Dockerfile).

To suppress a false positive or accepted risk in code, use `#nosec` (matching `gosec` ergonomics) with the specific rule ID(s) and a mandatory justification after `--`:

```java
// #nosec FJ089 -- table name comes from internal compile-time enum
stmt.executeQuery("SELECT id FROM " + table.columnName());
```

```yaml
# nosec FK001 -- eBPF node agent DaemonSet requires CAP_BPF
privileged: true
```

When another `#nosec` scanner runs on the same file and needs separate scoping, use the explicit `fouine:disable` form (`// fouine:disable FJ089 -- reason`). Suppressed findings are **kept** in SARIF (`suppressions[].kind = "inSource"`) with your justification attached, so reviewers and Hibou's finding timeline see *why* a finding was silenced instead of mistaking it for fixed code. Migration aliases (`noopengrep`, `nosemgrep`, `eslint-disable-next-line`) are also recognized.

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
| [`docs/adr/README.md`](docs/adr/README.md) | Index of all **13 Architecture Decision Records** (`ADR-001`–`ADR-013`), including verification gates ([ADR-011](docs/adr/011-verification-fuzzing-and-soundness-proofs.md)) and the `M0`–`M5` roadmap ([ADR-013](docs/adr/013-licensing-supply-chain-and-roadmap.md)) |
| [`docs/LANDSCAPE.md`](docs/LANDSCAPE.md) | Technical comparison of existing SAST & IaC engines, reused Rust crates, and naming record |
| [`docs/LIMITS.md`](docs/LIMITS.md) | Static-analysis boundaries, measurable verification budgets (`V1`–`V13`), and explicit non-goals |
| [`rules/`](rules/README.md) | First-party `fouine-rules` layout, CWE requirements, and rule authoring guide |

## License

- **Engine, CLI, Worker, and LSP (`crates/*`):** [Mozilla Public License 2.0 (`MPL-2.0`)](LICENSE).
- **Rules, Framework Taint Models, and Fixtures ([`rules/`](rules/README.md)):** [Apache License 2.0 (`Apache-2.0`)](rules/LICENSE).

There is **no open-core tier**: cross-file taint, IaC graph analysis, distributed workers, remote caching, and IDE integration are all open source.
