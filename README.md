# fouine

**Fast, deterministic SAST, Infrastructure-as-Code, and secret scanner in Rust — with a shared cross-file cache for CI, local pre-push, and live IDEs.**

[![License: MPL-2.0](https://img.shields.io/badge/engine_license-MPL--2.0-blue)](LICENSE)
[![Rules: Apache-2.0 AND MIT](https://img.shields.io/badge/rules_license-Apache--2.0_AND_MIT-blue)](THIRD_PARTY_NOTICES.md)
[![Status: Alpha](https://img.shields.io/badge/status-alpha_implemented-brightgreen)](docs/adr/README.md)
[![Built with Rust](https://img.shields.io/badge/built_with-Rust-dea584)](docs/adr/002-workspace-architecture-and-determinism.md)

`fouine` scans application source code, infrastructure manifests, and hardcoded credentials in a single static binary, tracing multi-file taint flows and cross-resource misconfigurations without requiring a project build. Built for the [Hibou](https://github.com/hibouhq/hibou) ecosystem, it works standalone from any terminal or editor and integrates natively with `hibou scan`, `hibou lsp`, and Hibou quality gates.

[Highlights](#highlights) · [Supported Targets](#supported-targets) · [Usage](#usage) · [Suppressions & CWEs](#suppressions--cwes) · [Shared Cache](#shared-cache) · [Documentation](#documentation)

---

## Highlights

- **Code, Shell, Infrastructure & Secrets in one pass** — Cross-file `FlowIR` taint analysis across **10 languages** (**Java, Go, Rust, JS/TS, Python, C#, Kotlin, PHP, C, C++**) covering SQLi, command injection, SSRF, XSS, deserialization, XXE, SSTI, path traversal, and weak crypto (with external `return_types:` models and `metavariable-type`), AST pattern checks and `return_types:` models for **Ruby**, standalone **Shell** (`sh`, `bash`, `dash`, `ash`, `zsh`, `ksh`, and extensionless `#!` scripts) with branch-local variable guards, **polyglot embedded script extraction** (Dockerfile `RUN`/`COPY <<EOF`/`python3 -c`/`node -e`, GitHub Actions `run:`, GitLab CI `script:`) with cross-layer host→script taint and undefined-variable analysis, effective-configuration graphs for **Helm** (ordered values, Flux/Argo CD), **Kubernetes / Kustomize** (local CRDs), **Terraform / OpenTofu** (HCL2 & Plan JSON), **Dockerfile / Bake / Compose / apko**, **GitHub Actions** (`pull_request_target` checkouts, reusable workflows), **GitLab CI**, **CloudFormation / SAM (`H-CFN-*`)**, **Azure ARM / Bicep (`H-ARM-*`)**, **Ansible (`H-ANS-*`)**, and **OpenAPI / Swagger (`H-OAS-*`)**, plus streaming local secret detection (**950+ built-in rules and growing** across SAST, framework checks, IaC, Shell, declarative graph, and secrets — actively expanding toward 4,000+ rules; exact catalog counts are tracked in [`docs/rule-inventory.md`](docs/rule-inventory.md)).
- **CI-warmed cache, sub-second warm scans & `< 1 ms` live IDE edits** — CI builds a compact content-addressed summary pack (`~3–6 MB` even on a 2M-LOC Java monorepo; verified `~3.3 s` cold / `~148 ms` warm on `hibou`'s ~410k LOC). Linear-time `FlatAtomAutomaton` prefiltering keeps 1k–20k rule scaling linear with `< 1 ms` median LSP edit latency (`0.78 ms` at 20k synthetic rules). Pre-push CLI runs, PR pipelines, and `fouine lsp` hydrate from cache and re-evaluate **only** the functions or resources affected by your edit.
- **Bit-for-bit deterministic under strict CPU/RAM caps** — No serial per-language stages and no multi-GB JVM heap spikes. `fouine` auto-detects container `cgroup` limits (`--jobs`, `--max-memory`) and spills to disk under pressure — guaranteeing `512M -j 1` and `16G -j 16` emit **identical SARIF**. Incomplete scans never silently report clean.
- **Typed finding concerns, CWEs & unified rule IDs** — Every rule carries exactly one primary concern (`security`, `reliability`, `performance`, or `maintainability`) plus optional secondary `tags:`, a canonical `H-<DOMAIN>-<NNN>` ID, and kebab-case `name`. Security rules carry validated **MITRE CWE IDs** (`CWE-89`, `CWE-250`, …) across CLI, IDE hovers, and SARIF 2.1.0, powering unified `concern:`/`tag:`/`cwe:` queries and gates in Hibou.
- **FRPK v2 signed rulepacks & OpenGrep / Semgrep compatibility** — Compiles the declarative core of OpenGrep/Semgrep YAML rules (AST + taint mode) ahead of time into self-verifying FRPK v2 `.rpack` bundles alongside an **`Apache-2.0`** first-party [`fouine-rules`](rules/) catalog, with optional offline keyless **Sigstore** verification (`--features sigstore`) for official releases and Ed25519 signing for third-party/org packs.

---

## Supported Targets

| Domain | Targets | What `fouine` Analyzes |
|---|---|---|
| **Code SAST (Cross-file)** | **Java**, **Go**, **Rust**, **JavaScript / TypeScript (`js`/`jsx`/`ts`/`tsx`)**, **Python**, **C#**, **Kotlin**, **PHP**, **C**, **C++** | AST patterns, receiver-first ANF `FlowIR`, flow-sensitive CFG taint, cross-file / cross-package taint summaries, interface/trait dispatch, Java package/import resolution, external `return_types:` models + `metavariable-type`, and embedded YAML framework `TaintModelPack`s (`rules/models/`) |
| **Code SAST (AST)** | **Ruby** | Tree-sitter CST `SearchRule` pattern checks (incl. Rails), external `return_types:` models + `metavariable-type`, and inline suppressions |
| **Shell & Polyglot Scripts (`SH`)** | **sh**, **bash**, **dash**, **ash**, **zsh**, **ksh**, extensionless `#!` scripts, plus embedded Dockerfile/GHA/GitLab CI blocks | `tree-sitter-bash` CST checks (`H-SH-001`–`H-SH-010`), strict POSIX bashism detection, branch-local variable guards (`if [ -n/-v/-z ]`, `&&`/`|| exit`), unquoted destructive `rm`/`chmod`, `curl`/`wget` TLS & pipe-to-shell, predictable `/tmp` writes, and cross-layer host→script taint & undefined-variable flow into shell, Python (`os.environ`/`os.getenv`), and JS/TS (`process.env`) |
| **Infra / IaC & CI** | **Helm / Flux / Argo CD**, **Kubernetes / Kustomize**, **Terraform / OpenTofu (HCL2 & Plan JSON)**, **Dockerfile / Containerfile / Bake / Compose / apko**, **GitHub Actions (`H-GHA-*`)**, **GitLab CI (`H-GLCI-*`)**, **CloudFormation / SAM (`H-CFN-*`)**, **Azure ARM / Bicep (`H-ARM-*`)**, **Ansible (`H-ANS-*`)**, **OpenAPI / Swagger (`H-OAS-*`)**, **local CRDs** | Cross-file effective-configuration graphs, ordered Helm overrides, multi-stage Docker/Bake/Compose build DAGs, reusable GHA workflows (`pull_request_target` checkouts & `env:`→script taint), cycle-guarded GitLab CI includes, Terraform module/companion/plan JSON analysis (`after_sensitive` redaction, `after_unknown` preservation), CloudFormation/ARM/Bicep/Ansible/OpenAPI/CI `GraphRule`s, and local CRD/YAML 1.1 checks |
| **Secrets & Meta** | **Secrets (`SEC`)**, **Engine Meta (`META`)** | Streaming Aho-Corasick + regex + entropy detectors (`H-SEC-001`–`H-SEC-602`) with path/value noise filters; `H-META-001` (`invalid-suppression`) directive validation |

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

- **Suppression visibility in-editor:** inline inlay hints after each Fouine rule ID show its concern icon, rule name, and match/staleness status; hovering either the directive or the suppressed code itself reveals the full rule summary, escaped reason, directive line, and CWE links.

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

# Scaffold a new external rulepack or search the signed metadata catalog offline
fouine rules init ./my-rules
fouine rules search sql-injection

# Run annotated rule tests (// ruleid: ... and // ok: ...)
fouine rules verify ./my-rules

# Score a pinned clean-room holdout suite offline
fouine bench score --labels labels.json --labels-sha256 <sha256> --observations obs.json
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
| [`docs/adr/README.md`](docs/adr/README.md) | Index of all **22 Architecture Decision Records** (`ADR-001`–`ADR-022`), including external-rule parity & decoupled `.rpack` updates ([ADR-014](docs/adr/014-zero-hardcoded-rules-and-decoupled-rpack-distribution.md)), frontend lowering ([ADR-015](docs/adr/015-frontend-lowering-precision-and-enterprise-sast-parity.md)), unified rule identity & suppressions ([ADR-016](docs/adr/016-rule-identity-naming-spec-and-unified-suppressions.md)), optional `regorus` Rego runner ([ADR-017](docs/adr/017-optional-regorus-opa-rego-policy-engine.md)), effective IaC/build graphs ([ADR-018](docs/adr/018-cross-file-effective-iac-build-and-deployment-graph.md)), self-verifying FRPK v2 packs ([ADR-019](docs/adr/019-self-verifying-rulepacks-and-engine-compatibility.md)), finding concerns ([ADR-020](docs/adr/020-finding-concerns.md)), misconfiguration coverage ([ADR-021](docs/adr/021-misconfiguration-coverage-and-validation.md)), and shell/polyglot embedded script evaluation ([ADR-022](docs/adr/022-bash-and-embedded-shell-evaluation.md)) |
| [`docs/rule-inventory.md`](docs/rule-inventory.md) | Full built-in rule catalog inventory mapped by Fouine ID, source file, concern, and reviewed upstream IDs |
| [`docs/LANDSCAPE.md`](docs/LANDSCAPE.md) | Technical comparison of existing SAST & IaC engines, reused Rust crates, and naming record |
| [`docs/LIMITS.md`](docs/LIMITS.md) | Static-analysis boundaries, measurable verification budgets (`V1`–`V16`), and explicit non-goals |
| [`rules/`](rules/README.md) | First-party `fouine-rules` layout, CWE requirements, and rule authoring guide |

## License

- **Engine, CLI, Worker, and LSP (`crates/*`):** [Mozilla Public License 2.0 (`MPL-2.0`)](LICENSE).
- **Rules, Framework Taint Models, and Fixtures ([`rules/`](rules/README.md)):** [Apache License 2.0 (`Apache-2.0`)](rules/LICENSE), except the secret detector catalogue.
- **Secret detector catalogue ([`rules/secrets/H-SEC-catalog.yaml`](rules/secrets/H-SEC-catalog.yaml)):** `Apache-2.0 AND MIT`. It is converted from Kingfisher, Betterleaks and OSV-SCALIBR rules; their notices are in [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md) and must travel with any copy of the binary, the rules or a compiled `.rpack`.
- **Comparing with other tools:** read [`docs/LICENSING-NOTES.md`](docs/LICENSING-NOTES.md) before running or publishing a comparison.

There is **no open-core tier**: cross-file taint, IaC graph analysis, distributed workers, remote caching, and IDE integration are all open source.
