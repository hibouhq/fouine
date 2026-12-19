# ADR-014: Zero hardcoded Rust rules, external-author engine parity, `.fouine.yaml` repo configuration, and decoupled SemVer/OCI rulepacks (`fouine rules upgrade` / `pull` / `diff`)

## Status

Proposed (2026-12-08; amended 2026-12-11 by [ADR-016](016-rule-identity-naming-spec-and-unified-suppressions.md)). Refines and amends [ADR-007](007-aot-rule-compiler-and-opengrep-compatibility.md) §1, §2, and §4,
[ADR-008](008-iac-graph-and-helm-provenance.md) §5, [ADR-010](010-sarif-contract-and-hibou-presence-proofs.md) §1.2 & §2.4,
[ADR-011](011-verification-fuzzing-and-soundness-proofs.md) Gate 1,
and [ADR-013](013-licensing-supply-chain-and-roadmap.md) §2.

**Implementation status (2026-12-19)**

The release workflow signs checksums covering both the runtime and a separate zstd fixture archive. The optional Ed25519 publishing path is restricted to third-party owners. Release binaries include opt-in offline Sigstore verification for pull and upgrade. Validation on an official tagged release remains open.

The OCI client requires the token realm and upload endpoint to share the
registry scheme, host and port. Deployments with a separate authentication
host need a same-origin gateway or a future explicit trust mapping. Token
requests and uploads reject HTTP redirects. A failed index read stops
publication unless the registry explicitly reports a missing index. Publish
one version at a time per repository because the index update is a
read-modify-write operation.

## Context

During the initial workspace implementation review (`M0`–`M5`), we uncovered two tightly
coupled architectural hazards in how security rules were wired:

1. **Bootstrap shortcuts in Rust broke external-author parity:**
   - Defining first-party rules (`builtin_rules()`) or hardcoding framework taint
     anchors (`@RequestParam`, `Statement.executeQuery`, `sqlx::raw_sql`) and IaC
     predicates (`FK001`–`FK012`, `FH001`–`FH003`, `FD001`–`FD004`) in Rust meant
     first-party rules had privileges that external YAML rule authors could not reach.
   - Specifically, user-authored YAML `mode: taint` rules on custom internal APIs fell
     back to single-file CST tracing instead of Stage 1 `FlowIR` anchors + Stage 2
     compositional cross-file summaries, `kind: GraphRule` compiled metadata without
     declarative resource/edge evaluation, and CST prefilters rebuilt per file rather
     than once per compiled pack.
2. **Engine release cadence vs. rule release cadence:**
   - Shipping a standalone single binary (`fouine scan .` working offline with zero
     configuration) is essential for CLI ergonomics, air-gapped CI runners, and
     `hibou-ide`.
   - At the same time, security rules, false-positive fixes, and framework taint models
     evolve **weekly or daily**, whereas engine releases (`tree-sitter` grammars, CFG
     lowering, SCC solver) evolve **monthly**. Inspired by Docker Buildx / BuildKit check
     bundles and OCI policy distribution, users and `hibou` must be able to pull signed
     rulepack updates (`~100 KB`) independently without rebuilding or re-downloading the
     `fouine` engine binary — **without** sacrificing offline determinism or air-gap
     safety.

## Decision

### 1. Strict Engine vs. Rules Boundary: Zero Security Rules or Framework Models in Rust

1. **`crates/*` (`MPL-2.0`) Is Pure Mechanism — Zero Hardcoded Rules:**
   - Workspace Rust crates contain **zero security rule definitions** (no `builtin_rules()`
     in Rust) and **zero hardcoded library/framework source, sanitizer, propagator, sink,
     or IaC misconfiguration checks**.
   - Rust implements strictly **language and infrastructure semantics** (*how code and
     manifests work*):
     - Parsing and lowering source files into `UnitFacts` + `FlowIR` CFGs (`if`/`else`
       must-sanitize joins, Lombok/JavaBeans, MapStruct, Spring/Jakarta DI resolution,
       MyBatis XML structural lowering, `--scip` symbol resolution);
     - Span-preserving Helm Go-template rendering (`OriginSpan` `values*.yaml` ↔
       `templates/*.yaml`), Kustomize overlay merging, Kubernetes `ResourceNode` +
       `ResourceEdge` graph extraction, Terraform HCL2 `module`/`variable`/`locals`
       graph extraction, and multi-stage Dockerfile DAG extraction;
     - Parallel Tarjan SCC summary solving, `.fpack` CAS storage, `fouine lsp`,
       `fouine worker`, and SARIF 2.1.0 emission.
   - *(Only parser-level directive diagnostics such as `H-META-001` `invalid-suppression` —
     malformed `#nosec` / `fouine:disable` syntax — belong to the engine itself.)*
2. **`rules/**` (`Apache-2.0`) Is the Single Source of Truth for 100% of First-Party Content:**
   - Every first-party rule and framework taint model lives as human-readable YAML under
     [`rules/`](../../rules/README.md) alongside mandatory `// ruleid:` and `// ok:`
     verification fixtures:
     - `rules/models/*.fouine-models.yaml` — reusable framework/SDK **Taint Models**
       (*API vocabulary*: declaring how external/internal APIs produce, propagate,
       sanitize, or sink data across Java Servlet/Spring/JDBC, Go `net/http`/`database/sql`,
       Rust `axum`/`sqlx`, JS/TS Express/Node, Python Flask/Django/SQLAlchemy; models
       never emit findings on their own);
     - `rules/{java,go,rust,ts,python}/*.yaml` — SAST **Rules** (*security policy*:
       `SearchRule`s, `TaintRule`s connecting model categories to CWEs/severities/messages,
       and standalone OpenGrep `mode: taint` rules whose inline `pattern-*` clauses lower
       automatically into Stage 1 models);
     - `rules/iac/*.yaml` — Kubernetes/Helm (`H-K8S-*`), Terraform (`H-TF-*`), and Dockerfile
       (`H-DOCKER-*`) declarative `GraphRule`s;
     - `rules/secrets/*.yaml` — Secret detection packs (`H-SEC-*`).
   - **No Rust Rule SDK Escape Hatch (amends [ADR-007 §4.2](007-aot-rule-compiler-and-opengrep-compatibility.md)):**
     First-party rules **never** implement bespoke Rust `FlowRule` / `GraphRule` traits.
     Whenever a new class of rule requires structural expressiveness (e.g., IAM policy
     JSON projection, ordered builder call chains, RBAC verb matching), we add a
     **general declarative operator** to `fouine/v1` YAML so external rule authors gain
     the exact same capability at the exact same speed.

---

### 2. Full Engine & Optimization Parity for External Rule Authors

Every external YAML file (`--rules <dir>` or compiled `.rpack`) compiles through the
**exact same AOT compiler** (`fouine-rules`) and executes on the **exact same runtime
fast paths** as `rules/**`:

1. **Pack-Level Precomputed `PrefilterIndex`:**
   - `CompiledRulePack` builds and stores one SIMD `aho-corasick` `PrefilterIndex` per
     `LanguageId` **once** when the pack is compiled/loaded — never rebuilding the
     automaton per scanned file.
2. **Unified Stage 1 `FlowIR` Lowering for Custom Taint Models & OpenGrep `mode: taint`:**
   - Both `fouine/v1` `.fouine-models.yaml` declarations and OpenGrep `mode: taint`
     clauses (`pattern-sources`, `pattern-propagators`, `pattern-sanitizers`,
     `pattern-sinks`, including typed metavariables and `by-side-effect`) compile into
     interned, deduplicated `SourceModelId`, `PropagatorModelId`, `SanitizerBitSet`, and
     `SinkModelId` CST matchers attached to Stage 1 extraction.
   - Stage 1 emits `FlowStmt::{SourceAnchor, Sanitize, SinkAnchor}` directly into
     `CallableIr` for custom user patterns just like first-party framework models.
   - Consequently, **any external user's custom taint rule automatically gets full
     cross-file, cross-package Stage 2 compositional summaries, interface/DI dispatch,
     early cutoff, and remote CAS caching** — eliminating the single-file dynamic taint
     fallback.
3. **Compiled Declarative IaC `GraphRule` Evaluator:**
   - `kind: GraphRule` compiles declarative resource selectors, attribute predicates
     (`==`, `!=`, `in`, `contains`, `matches`, missing/default checks, CIDR/wildcard
     helpers), and multi-hop `edge(...)` joins into a compact predicate plan evaluated
     over `UnitFacts.resources` (`ResourceNode` + `ResourceEdge`), preserving dual-file
     `OriginSpan` provenance across Helm `values.yaml` and Terraform `module`/`var`/`locals`.
4. **Acceptance & Gate 1 Invariant:**
   - **Gate 1 ([ADR-011](011-verification-fuzzing-and-soundness-proofs.md), amended by [ADR-016 §7](016-rule-identity-naming-spec-and-unified-suppressions.md))**
     scans `crates/*` (excluding test modules) and fails CI if any security rule ID literal
     matching `^H-[A-Z][A-Z0-9]{1,7}-\d{3,4}$` or matching any compiled rule ID in
     `rules/**` (excluding `H-META-001`) appears in Rust source code.
   - **Parity Proof:** An external `--rules` directory defining a brand-new custom source
     annotation/method in File A and a custom sink in File B must detect the multi-file
     flow on a cold scan **and** reuse Stage 2 `CallableSummary` entries from `.fpack`
     CAS on a warm scan with zero engine code changes.

---

### 3. Embedded baseline

The build script checks catalog identity, naming and explicit categories and
generates a manifest of included YAML files. The engine compiles that baseline
once per process on first access. CI validates compilation and fixtures.
Standalone FRPK v2 artifacts omit source files. Preserve the [catalog notices](../../THIRD_PARTY_NOTICES.md)
with binaries and rulepacks, including the MIT portion of the secret catalog.

---

### 4. Unified `.fouine.yaml` Config, Stateless Cache & SemVer/OCI Rulepack Lifecycle (`upgrade` / `pull` / `diff`)

Inspired by Docker Buildx / BuildKit check distribution, Trivy (`trivy.yaml` +
`.trivyignore.yaml`), and `cargo` / `uv` lock hygiene, `hibouhq/fouine` decouples
rulepack releases from engine binary releases using **SemVer + OCI `@sha256:` artifacts**,
a **stateless local blob cache**, and **one unified `.fouine.yaml` repository config**:

1. **SemVer (`rules/vX.Y.Z`) + OCI Artifact Distribution (`[:tag][@sha256:<hex>]`):**
   - Engine binary Git tags use `vX.Y.Z`; decoupled rulepack Git tags use **`rules/vX.Y.Z`**
     and publish both a GitHub Release asset (`fouine-default.rpack` + `.sig`) and an OCI
     artifact at **`ghcr.io/hibouhq/fouine-rules`** (mirrorable to private enterprise
     Artifactory, Harbor, or Nexus OCI registries):
     - **Patch (`1.2.1`):** Non-breaking false-positive fixes, sanitizer refinements,
       CWE/message/metadata fixes;
     - **Minor (`1.3.0`):** New rules (`H-JAVA-*`, `H-K8S-*`, …) or new framework taint models;
     - **Major (`2.0.0`):** Breaking rule removals/renames or a new `.rpack`
       `rpack_format_version` requiring a newer `fouine` engine.
   - **Standard OCI `@sha256:` Transport Digest vs. Internal `BLAKE3` CAS Keys:**
     - External pull and pinning syntax uses standard OCI `[:tag][@sha256:<64-hex>]`
       references (`ghcr.io/hibouhq/fouine-rules:1.2.3@sha256:...`), natively supported
       by OCI Distribution registries, `cosign`, `oras`, Renovate, and Dependabot.
     - On loading a v2 `.rpack`, `fouine` computes `BLAKE3` digests for internal
       Stage 1/Stage 2 CAS keys and SARIF `rulepackBlake3`.
   - **OCI Version Discovery (`:index` + `/v2/<repo>/tags/list`) & `fouine rules push`:**
     - Every pushed OCI manifest carries lightweight compatibility annotations
       (`org.opencontainers.image.version`, `dev.hibou.fouine.rpack.format_version`,
       `dev.hibou.fouine.min_engine_version`) so `hibou`, Renovate, and
       `fouine rules upgrade` can inspect candidate SemVer releases in a single `~1 KB`
       manifest `GET` without downloading `.rpack` blobs.
     - The proposed publishing flow extends `fouine rules push <oci-ref>`
       to publish `<repo>:<semver>` and update a signed OCI Image Index
       at `<repo>:index` cataloging released SemVer tags, `@sha256:` digests, and
       `min_engine_version`.
     - Version discovery checks `GET /v2/<repo>/manifests/index` first (succeeds even on
       locked-down corporate Artifactory/ECR registries where `pull`-only tokens forbid
       tag listing) and falls back to standard OCI `GET /v2/<repo>/tags/list` (supporting
       packs pushed manually via `oras push`).
   - [ADR-019](019-self-verifying-rulepacks-and-engine-compatibility.md) defines
     the sole runtime format, FRPK v2. Keep original YAML in version control.

2. **Unified `.fouine.yaml` Repository Configuration (Separating `default` from `packs`):**
   Instead of scattered lockfiles or long CLI flags, a repository can commit **one**
   `.fouine.yaml` (or `.fouine/config.yaml`, overridable via `--config <path>`) shared
   automatically by `fouine scan`, `fouine worker`, and `fouine lsp`:
   ```yaml
   apiVersion: fouine.hibou.dev/v1
   kind: Config

   rules:
     # Built-in Layer 1 control (never accidentally wiped out when adding custom `packs`!):
     #   true                   -> binary's embedded default.rpack (default when omitted)
     #   false                  -> disable built-in Layer 1 completely
     #   "1.3.0@sha256:4f8b..." -> pin a specific decoupled release of ghcr.io/hibouhq/fouine-rules
     default: "1.3.0@sha256:4f8b..."

     # Optional community or enterprise OCI packs layered ADDITIVELY on top of `default`
     # (works across GitHub GHCR, GitLab, Codeberg, self-hosted Forgejo, Artifactory, Harbor):
     packs:
       - ghcr.io/trailofbits/fouine-crypto:0.3.0@sha256:81c2...
       - codeberg.org/eurosec/gdpr-sast:0.2.0@sha256:7e11...
       - ref: artifactory.corp.internal/sec-oci/acme-rules:0.4.1@sha256:9c12...
         as: acme                          # optional namespace alias when path[0] is a bucket name
         publicKey: "ed25519:MCowBQYDK..." # optional per-pack/org Ed25519 key enforcement

   scan:
     failOnSeverity: error        # error | warning | note | never
     excludePaths:
       - "vendor/**"
       - "**/testdata/**"
       - "**/*.pb.go"

   # Repo-level or path-scoped rule exclusions (Trivy-style, with mandatory reason & SARIF auditability)
   ignore:
     - id: H-JAVA-012
       reason: "SHA-1 used only for non-cryptographic legacy cache keys"
       paths: ["src/legacy-cache/**"]   # optional glob filter; omit for repo-wide
       expires: "2027-06-01"            # optional ISO YYYY-MM-DD expiry
   ```
   - **Zero Accidental Wipeout:** Because `rules.default` is separate from `rules.packs`,
     adding a company or community pack under `rules.packs` **keeps** Layer 1 enabled
     unless the repo explicitly sets `rules.default: false` (or passes `--no-default-rules`).
   - **Cross-Pack Taint Model Synergy, Forge-Agnostic `<owner>/` Validation & Trust:**
     - Merging `default` + `packs` unifies all taint models into one Stage 1 `FlowIR`
       table (`< 2 ms`), so an internal SDK source in `acme-rules` (`@AcmeHttpParam` →
       `http-input`) automatically feeds all CWE taint rules in `hibouhq/fouine-rules`.
     - **Disjoint Rule ID Namespaces (Like Docker Images `ubuntu` vs. `acme/ubuntu`):**
       - **Un-slashed Official IDs (`H-JAVA-001`, `H-K8S-001`, `H-SEC-001` — no `/`):**
         Reserved 100% for official `hibouhq/fouine-rules`, validated at compile time
         against the closed `<DOMAIN>` registry and grammar in [ADR-016 §1–§2](016-rule-identity-naming-spec-and-unified-suppressions.md).
       - **Slashed IDs (`<namespace>/<id>`, e.g. `trailofbits/C001`, `acme/C001`,
         `local/check-tenant`):** Required for all external packs and repo-local rules.
     - **Forge-Agnostic OCI `<owner>/` Binding (Zero Central Registry Needed):**
       - `fouine` speaks pure standard OCI Distribution v2 over HTTPS with zero
         forge-proprietary APIs — any user on **GitHub (`ghcr.io/<owner>/<pack>`)**,
         **GitLab (`registry.gitlab.com/<group>/.../<pack>`)**, **Codeberg
         (`codeberg.org/<owner>/<pack>`)**, **self-hosted Forgejo / Gitea
         (`git.example.eu/<owner>/<pack>`)**, or **Artifactory / Harbor** can publish and
         share `.rpack` bundles directly from their repository's built-in registry.
       - By default, `fouine` validates that every rule ID in `<host>/<owner>/...` is
         scoped under **`<owner>/`** (the tenant boundary enforced by the forge itself,
         preventing `ghcr.io/mallory/pack` from spoofing `trailofbits/C001`). When a
         private registry uses a shared bucket prefix (e.g. `artifactory.../sec-oci/acme-rules`)
         or two registries share the same owner name, `as: <alias>` binds the pack's
         expected `<alias>/` prefix cleanly.
     - **Zero-Friction Community Trust + Optional Enterprise Key Pinning:**
       - `ghcr.io/hibouhq/fouine-rules` is **always** verified against `hibouhq`'s
         embedded Ed25519 verifying key + `@sha256:`.
       - Community packs on GitHub, GitLab, Codeberg, or Forgejo are locked by their
         immutable `@sha256:` digest in `.fouine.yaml` over TLS + `<owner>/` namespace
         validation (requiring zero manual key setup since `.rpack` bundles are purely
         declarative data), while teams/enterprises can optionally enforce Ed25519
         signatures via `publicKey:` in `.fouine.yaml` or `FOUINE_RPACK_PUBLIC_KEY`.
   - **Auditable `ignore:` (Fixing Trivy's Silent-Drop Pitfall):** Every `ignore:` entry
     requires a non-empty `reason:` and emits matched findings in SARIF with
     `suppressions[]` (`kind: "external"`, `justification: reason`) plus
     `hibouCoverage.excludedPaths` ([ADR-010 §2.4](010-sarif-contract-and-hibou-presence-proofs.md));
     Hibou org policy can bypass repo-level ignores via `--no-repo-ignore`.

3. **Stateless Blob Cache & Offline Scan Invariant (No Global `active.ptr` or `rules use`):**
   - `${XDG_CACHE_HOME:-~/.cache}/fouine/rulepacks/` is **strictly a content-addressed
     blob cache** — there is **no** sticky machine-global `active.ptr` or `fouine rules use`
     command that could diverge across teammates or get silently shadowed by `.fouine.yaml`.
   - `fouine scan`, `fouine worker`, and `fouine lsp` **never** make implicit network
     calls: without `.fouine.yaml` they run the binary's embedded `default.rpack`
     reproducibly; with `.fouine.yaml` pins they read verified blobs from local cache
     (emitting an actionable `run 'fouine rules pull'` message if a pinned blob has not
     been fetched yet).

4. **Rulepack Lifecycle CLI (`upgrade` / `pull` / `diff` / `show`):**
   - **`fouine rules upgrade [--major|--minor|--patch] [--dry-run] [--impact <dir>]`:**
     - Queries OCI registries for newer SemVer releases of `rules.default` (bootstrapping
       `.fouine.yaml` with `rules.default: "<latest>@sha256:..."` if unpinned) and every
       entry in `rules.packs`:
       - **Default (`--major`):** Selects the highest SemVer **compatible with the running
         `fouine` binary** (`min_engine_version <= current_engine_version`; prints an
         informational hint if an even newer major requires upgrading `fouine`, and warns
         if any rule ID in `.fouine.yaml`'s `ignore:` was renamed/removed across majors);
       - **`--minor`:** Highest `X.*.*` within the currently pinned major `X` (new rules
         and models only, no breaking rule removals/renames);
       - **`--patch`:** Highest `X.Y.*` within the currently pinned `X.Y` (false-positive,
         sanitizer, and metadata fixes only).
     - Downloads & Ed25519-verifies the new `.rpack`(s) into local cache, prints the
       rule diff (plus codebase finding delta when `--impact <dir>` is given), and
       **updates the `@sha256:` pins in `.fouine.yaml` in place** (unless `--dry-run`).
       Reverting is standard `git checkout .fouine.yaml`.
   - **`fouine rules pull`:**
     - Deterministic `cargo fetch` / `npm ci` equivalent: downloads, `@sha256:`-checks,
       and Ed25519-verifies all rulepacks pinned in `.fouine.yaml` into
       `~/.cache/fouine/rulepacks/` without modifying `.fouine.yaml`.
   - **`fouine rules diff [from] [to] [-p|--patch] [--impact <dir>]` (What SonarQube Cannot Do):**
     - **Level 1** compares compiled rules and reports model changes.
       `--patch` shows removed and added compiled definitions.
     - **Level 2 — Codebase Finding Impact Diff (`--impact <dir>`, `~1–2 s` on warm CAS):**
       Evaluates **only the delta rules and affected taint models** between `[from]` and
       `[to]` against `<dir>` — reusing 100% of unchanged Stage 1 `UnitFacts` and Stage 2
       `CallableSummary` packs from `.fpack` CAS — and diffs findings by `matchBasedId/v1`
       (`+ introduced`, `- eliminated` false positives, `~ severity/CWE shifts`).
   - **`fouine scan --rules-version <semver|embedded> <dir>` & `fouine rules show <ID>`:**
     - `--rules-version` runs a one-off ephemeral scan against a specific version without
       modifying `.fouine.yaml` or leaving sticky state; `show` prints compiled metadata and logic.

5. **Standalone `fouine` vs. Hibou-Managed Multi-Repo / Multi-Org Consistency (`--managed`):**
   - **Standalone `fouine` (without Hibou):** `.fouine.yaml` is the self-contained
     repository configuration (one branch-agnostic config per checkout).
   - **Hibou-Managed Execution (`hibou scan` / `hibou lsp`, aligning with
     [Hibou ADR-035 §1, §5](https://github.com/hibouhq/hibou/blob/main/docs/adr/035-bundled-scanners-and-coverage-policy.md)
     and [ADR-036 §2–§3](https://github.com/hibouhq/hibou/blob/main/docs/adr/036-automatic-scan-planning-and-verification.md)):**
     To prevent cross-repo drift, PR policy tampering, or unapproved outbound registry
     fetches across an organization (or across multiple organizations on one Hibou
     instance), Hibou enforces a strict **three-tier hierarchy**:
     1. **Tier 1 — Hibou Instance Catalog (`internal/scancatalog` & `scanbundle`, Multi-Org):**
        Hibou operators control approved OCI registries/mirrors (`upstream-enabled`,
        `mirror-only`, `offline`), trusted `publicKey`s, and **canonical immutable pack
        namespaces** (`as:` is fixed once in the catalog, never per-repo — guaranteeing
        `acme/C001` or `trailofbits/C001` identifies the exact same rule across every
        org and repository, and allowing `hibou scanners bundle export` to bundle both
        `fouine` binaries and `.rpack` artifacts for air-gapped sites).
     2. **Tier 2 — Hibou Org Policy (`internal/scanpolicy` & `scanplan`, Org-Wide):**
        Org admins configure required and default rulepack stacks + SemVer/`@sha256:`
        pins in Hibou's database (with optional rollout/branch pins). Upgrading a pack
        once in Hibou updates `scanplan.Job` across all repositories in the org with zero
        `.fouine.yaml` PR churn and keeps runs plan-bound (`Bound: true` →
        `scancoverage.StateCovered`, never `StateUnverified`).
     3. **Tier 3 — `fouine scan --managed` Invocation Contract (`internal/scanrun/adapters.go`):**
        - **Hibou fetches, `fouine` executes offline:** `scanrun.Fetcher` downloads and
          SHA-256-verifies all `.rpack` files on the host (reusing Hibou's mirror, CA,
          and credential policy) and invokes `fouine` without a shell:
          ```text
          fouine scan --managed [--rpack <verified-path>...] [--exclude=<glob>...] \
            --sarif-output <out.sarif> -- <target_1> [<target_2>...]
          ```
          (`fouine scan` accepts `1..N` positional `<targets>` after `--`, repeatable
          `--exclude=<glob>`, and exits `0` on completed scans matching `adapters.go`.)
        - **Repo `.fouine.yaml` cannot loosen Hibou policy:** Under `--managed`, `fouine`
          **ignores** `.fouine.yaml`'s `rules` (`default`, `packs`, `as`, `publicKey`),
          `scan.failOnSeverity`, `scan.excludePaths`, and `ignore:` (unless Hibou passes
          `--allow-repo-ignore`), emitting an informational `level: "note"` SARIF notice
          if `.fouine.yaml` was present so PRs can never downgrade rules, inject
          unapproved OCI URLs, or bypass Hibou's `finding_acceptances` / 4-eyes Dispute
          workflow ([Hibou ADR-026](https://github.com/hibouhq/hibou/blob/main/docs/adr/026-in-source-suppression-directives.md)).

6. **Deterministic Resolution Precedence & Monotonic In-Repo `.fouine/{models,rules}/`:**
   1. Explicit CLI flags (`--managed` / `--rpack` repeatable / `--extra-rpack` /
      `--rules-version` / `--no-default-rules` / `--no-repo-ignore` / `--no-repo-rules`);
   2. Environment variables (`FOUINE_CONFIG`, `FOUINE_RPACK`, `FOUINE_RULES_VERSION`);
   3. `<target>/.fouine.yaml` (or `.fouine/config.yaml`, skipped for policy fields under
      `--managed`);
   4. Built-in defaults (`rules.default = true` → embedded `default.rpack` inside the
      `fouine` binary).
   - **Automatic In-Repo Discovery (`.fouine/rules/` & `.fouine/models/`):**
     - Unless `--no-repo-rules` is passed, `fouine` compiles and merges
       `<target>/.fouine/models/**/*.yaml` and `<target>/.fouine/rules/**/*.yaml` (cached
       in local CAS by directory `BLAKE3` in `< 20 ms`).
     - **Safe, Monotonic & Non-Breaking on Untrusted PRs and Upgrades:**
       - Bound parsing, compilation and execution of untrusted rules.
       - **No Fake-Sanitizer Bypass ([Hibou ADR-036 §2](https://github.com/hibouhq/hibou/blob/main/docs/adr/036-automatic-scan-planning-and-verification.md)):**
         In-repo `.fouine/models/` may add `sources`, `propagators`, and `sinks` globally
         (strictly monotonic — they can only uncover *more* flows), whereas **in-repo
         `sanitizers` scope exclusively to in-repo `local/*` rules** and **never** silence
         findings from base or org `.rpack` rules (only trusted `.rpack` bundles can
         register cross-pack sanitizers).
       - Because un-slashed `H-<DOMAIN>-<NNN>` IDs (`H-JAVA-001`, `H-K8S-001`) belong exclusively to official
         `fouine-rules` while in-repo rules use `<namespace>/<id>` (auto-prefixed to
         `local/<id>` if written without `/`), a PR in `.fouine/rules/` can **never**
         overwrite or silence a built-in rule.
       - If an in-repo rule `acme/C001` later graduates into the org's central
         `acme-rules` pack, upgrading `acme-rules` **neither breaks CI nor lets the
         local file shadow the pack rule**: `fouine` keeps the pack's `acme/C001` active,
         evaluates the local copy alongside it as `local/acme/C001`, and emits a
         `level: "note"` `fouine.info.rule_id_collision` notice to clean up the local duplicate.
     - Explicit `--rules <dir>` CLI overlays merge on top when passed by an operator.
     - If the final effective pack has `0` rules, `fouine` exits with a configuration
       error rather than emitting a false clean scan.

7. **Two-Digest CAS Preservation Across Rulepack Updates ([ADR-006](006-merkle-packfile-cache-and-distributed-workers.md)):**
   - Because `.rpack` separates `taint_model_pack_digest` (Stage 1 anchor extraction)
     from `rpack_digest` (Stage 2 rule evaluation & metadata), upgrading a rulepack
     whose taint models did not change **reuses 100% of cached Stage 1 `UnitPack`s**
     without re-parsing the monorepo.

## Consequences

- **Guaranteed dogfooding:** Because first-party rules live 100% in `rules/**` YAML with
  zero Rust privileges, every optimization we build for `fouine` benefits external rule
  authors automatically.
- **Zero-surprise UX:** Eliminating global `~/.cache` pointers in favor of embedded
  defaults + Git-tracked `.fouine.yaml` + `fouine rules upgrade` ensures two developers
  and CI on the same commit **always** run the exact same rules, while `fouine rules diff --impact .`
  previews exact codebase effects in seconds before committing an upgrade.

## Amendment — Official Rulepack Signing & Key Rotation (Keyless GitHub OIDC / Sigstore)

- **Decision:** Official `ghcr.io/hibouhq/fouine-rules` releases **must not** use a
  long-lived Ed25519 private key (`FOUINE_RPACK_SIGNING_KEY`) or a single static compiled-in
  public key (`FOUINE_OFFICIAL_RPACK_PUBLIC_KEY`).
- **Why:** A single static compiled-in public key creates both private-key exfiltration risk
  and key-rotation / revocation breakage across already-installed `fouine` binaries,
  undermining decoupled rulepack releases.
- **Official trust model:**
  1. `.github/workflows/release-rules.yml` signs every `rules/v*` release with **keyless
     GitHub OIDC** (`actions/attest-build-provenance` SLSA Build L3 + `cosign sign-blob --yes`
     via Sigstore Fulcio/Rekor) — zero long-lived private keys exist anywhere.
  2. Consumers pin immutable `@sha256:<digest>` refs in `.fouine.yaml` and Hibou's
     `scancatalog`, verifiable out-of-band via `gh attestation verify` / `cosign verify-blob`
     pinned to workflow identity `hibouhq/fouine/.github/workflows/release-rules.yml@refs/tags/rules/v*`.
  3. Release builds enable the `sigstore` feature. Set `--sigstore-dir DIR` on
     `rules pull` or `rules upgrade` to require `DIR/VERSION/SHA256SUMS` and
     `DIR/VERSION/SHA256SUMS.sigstore.json` for each requested download.
     Each file is limited to 1 MiB. The production trust root ships with the verifier.
     The issuer must equal `https://token.actions.githubusercontent.com` and the
     certificate identity must match the exact official workflow URL and version tag.
     The signed runtime checksum and OCI digest pin are independent checks.
     This mode requires official SemVer tags and excludes private packs and
     third-party trust policies. Missing support or proofs fail closed when requested.
     Without the flag existing pin verification applies.
  4. `rules verify-release PACK --version VERSION --sigstore-dir DIR` checks the
     runtime offline. Official publishing also checks every listed artifact, including
     the test archive, and exercises wrong-tag and altered-checksum rejection.
     Rehearse rollback separately using [the compatibility matrix](../../scripts/RELEASE-REHEARSAL.md).
- **Optional Ed25519 retained strictly for third-party / air-gapped packs:** `fouine rules keygen`,
  `--signing-key`, and `.fouine.yaml` `publicKey: "ed25519:<hex>"` remain supported for
  self-hosted or non-GitHub OCI registries (GitLab, Codeberg, Forgejo, Artifactory) where
  operators manage their own internal keys.

