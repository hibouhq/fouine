# ADR-016: Unified Hibou Rule Identity (`H-<DOMAIN>-<NNN>`), Complete Rule Naming Specification, Rule Superseding, and Unified Suppression Contract

## Status

Accepted (2026-12-11). Amends and supersedes rule identity, naming, display, and suppression details in
[ADR-007](007-aot-rule-compiler-and-opengrep-compatibility.md) §4.1,
[ADR-008](008-iac-graph-and-helm-provenance.md) §5,
[ADR-009](009-incremental-salsa-lsp-and-ide-integration.md) §4,
[ADR-010](010-sarif-contract-and-hibou-presence-proofs.md) §1.2 & §2,
[ADR-011](011-verification-fuzzing-and-soundness-proofs.md) Gate 1 & Gate 6,
[ADR-014](014-zero-hardcoded-rules-and-decoupled-rpack-distribution.md) §1.1, §1.2, §2.4, §4.1, §4.2, & §4.6, and
[ADR-015](015-frontend-lowering-precision-and-enterprise-sast-parity.md).

---

## Context

Expanding `fouine` across 10 languages, IaC, and 602 secret rules before `v0.1.0` surfaced six structural defects in the initial `F[JGRTPKHDM]<NNN>` rule identity scheme:

1. **Overloading CWE numbers into rule IDs broke 1:1 identity:**
   [ADR-010 §1.2](010-sarif-contract-and-hibou-presence-proofs.md) stated rules would never collapse onto CWE numbers, yet SAST rules encoded CWEs directly (`FJ089`, `FJ611`, `FG078`). Because CWE-to-rule is **many-to-many**, multiple rules targeting the same CWE within one language immediately forced:
   - **Ad-hoc lowercase suffixes:** `FJ611t` (typestate XXE vs `FJ611` CST XXE), `FT079r` (React XSS), `FT079w` (`document.write`), `FR078s`/`FP078s`/`FT078s` (static/shell CWE-78 vs taint CWE-78).
   - **Misleading neighbor numbers:** `FJ503`/`FJ504`/`FP503`/`FP504`/`FRB503` actually test CWE-502 (CWE-503 does not exist in MITRE), `FG296`/`FR296`/`FT296` test CWE-295, `FJ1336` maps to CWE-94, and `FJ1004`/`FJ1336` broke the original 3-digit width (`FJ089` vs `FJ1004`).
2. **1-letter language prefixes exhausted immediately on [ADR-015](015-frontend-lowering-precision-and-enterprise-sast-parity.md) P4:**
   The initial 9 letters (`J`, `G`, `R`, `T`, `P`, `K`, `H`, `D`, `M`) collided as soon as Kotlin (`K` taken by K8s → `FKT`), C# & C++ (`FCS`, `FCP`), PHP (`P` taken by Python → `FPH`), and Ruby (`R` taken by Rust → `FRB`) arrived.
3. **Engine suppression detection silently missed suffixed and P4 rules:**
   `RuleId::is_fouine_prefixed` only recognized `F[JGRTPKHDM]\d{3,}`, causing inline `#nosec` typo validation to diverge from the actual rule corpus (`FJ611t`, `FT079r`, `FCS089`, `FKT089`, etc.).
4. **Secret rules lived in a disconnected, vendor-leaking namespace:**
   First-party secrets used unprefixed `hibou-pat` while imported rules leaked upstream scanner prefixes (`betterleaks.*`, `kingfisher.*`, `veles.*`).
5. **Compile-time validation only checked `/` absence:**
   Nothing prevented inconsistent IDs, domain mismatches, mode suffixes, or malformed `name` slugs from compiling into `default.rpack`.
6. **Duplicate rule overlap & split suppression syntax:**
   - Naive CST rule `FJ611` (`DocumentBuilderFactory.newInstance()`) stayed enabled alongside cross-function typestate `FJ611t`, producing false positives on properly hardened factories and duplicate alerts on vulnerable ones.
   - `suppression.rs` (SAST/IaC) parsed `#nosec` / `fouine:disable`, while `secrets.rs` and `hibou/internal/lsp/directives.go` used `fouine:ignore`.

### Why `H-<DOMAIN>-<NNN>` + Canonical `name` Slug

- **Compact in Hibou's `IDENTIFIER` table column:** An 8–11 char token (`H-GO-002`, `H-JAVA-001`, `H-K8S-001`, `H-SEC-001`) fits on one line like `G104` / `G404` while `DESCRIPTION` and `CWE-*` chips carry the prose explanation. Pure name-as-ID schemes (e.g., Semgrep's 60-character dotted paths) clutter tables and invite naming collisions when multiple rules target similar patterns.
- **`H-` unifies Hibou's catalog brand:** Just as Sonar uses `S` across SonarQube/SonarLint and Aqua uses `AVD` across Trivy/Aqua, `H-` makes **Hibou** the single unified identifier across standalone `fouine`, Hibou-managed scans, IDE diagnostics, and future Hibou platform rules (`H-DEP-*`, `H-LIC-*`, `H-POSTURE-*`).
- **Disambiguates `#nosec` & issue trackers:** Unlike bare `GO-001` or `SEC-001` (which resemble Jira keys), `H-` cannot collide with `gosec` (`G*`), `bandit` (`B*`), `hadolint` (`DL*`), `checkov` (`CKV_*`), or `trivy` (`AVD-*`).
- **Safe across every parser & OS:** Contains no `:` (would break Hibou/LSP unquoted `field:value` filter parsing and Windows paths) and no `/` on official rules (preserves [ADR-014 §4.2](014-zero-hardcoded-rules-and-decoupled-rpack-distribution.md) Docker-Hub-style `<owner>/<id>` anti-spoofing).

---

## Decision

### 1. Official Rule ID Grammar & Closed `<DOMAIN>` Registry

#### 1.1 Syntax

Every first-party official rule in `hibouhq/fouine-rules` (SAST, IaC, Secrets, and Engine Meta) MUST have an `id` matching:

```text
^H-[A-Z][A-Z0-9]{1,7}-(?:00[1-9]|0[1-9][0-9]|[1-9][0-9]{2,3})$
```

- **Prefix:** Literal uppercase `H-`.
- **Domain:** Closed uppercase token from §1.2 (`2..=8` ASCII alphanumeric chars starting with `A-Z`).
- **Ordinal (`<NNN>`):**
  - Minimum `001` (`000` is **forbidden**).
  - Zero-padded to **at least 3 digits** (`001`..`999`; `H-GO-1` is **forbidden**).
  - Naturally expands to 4 digits (`1000`..`9999`) if a single domain exceeds `999` rules — never add letters or sub-prefixes.
- **No `/` allowed** in official IDs; **no `:` allowed** in any rule ID.

#### 1.2 Closed Canonical `<DOMAIN>` Registry

A rule's `<DOMAIN>` MUST match its declared `languages:` (or pack kind). Adding a new domain requires updating **both** this table and `fouine-core::OFFICIAL_DOMAINS` in the same PR.

| Category | `<DOMAIN>` | Required YAML Scope (`languages:` / Pack Kind) | Rule File Prefix Example |
|---|---|---|---|
| **Code (Tier 1)** | `JAVA` | `[java]` | `rules/java/H-JAVA-*.yaml` |
| **Code (Tier 1)** | `GO` | `[go]` | `rules/go/H-GO-*.yaml` |
| **Code (Tier 1)** | `RUST` | `[rust]` | `rules/rust/H-RUST-*.yaml` |
| **Code (Tier 1)** | `TS` | `[ts]` / `[typescript]` / `[javascript]` (subset of JS/TS) | `rules/ts/H-TS-*.yaml` |
| **Code (Tier 1)** | `PY` | `[python]` | `rules/python/H-PY-*.yaml` |
| **Code (Tier 1)** | `CS` | `[csharp]` | `rules/csharp/H-CS-*.yaml` |
| **Code (Tier 1)** | `KT` | `[kotlin]` | `rules/kotlin/H-KT-*.yaml` |
| **Code (Tier 1)** | `PHP` | `[php]` | `rules/php/H-PHP-*.yaml` |
| **Code (Tier 1)** | `CPP` | `[cpp]` / `[c]` (subset of C/C++) | `rules/cpp/H-CPP-*.yaml` |
| **Code (Tier 2)** | `RB` | `[ruby]` | `rules/ruby/H-RB-*.yaml` |
| **Code** | `SH` | Shell and embedded scripts | `rules/shell/H-SH-*.yaml` |
| **IaC** | `CFN` | CloudFormation via `[terraform]` | `rules/iac/H-CFN-*.yaml` |
| **IaC** | `ARM` | Azure Resource Manager via `[terraform]` | `rules/iac/H-ARM-*.yaml` |
| **IaC** | `ANS` | Ansible via `[kubernetes]` | `rules/iac/H-ANS-*.yaml` |
| **IaC** | `OAS` | OpenAPI documents via `[kubernetes]` | `rules/iac/H-OAS-*.yaml` |
| **IaC** | `GHA` | GitHub Actions workflows via `[kubernetes]` | `rules/iac/H-GHA-*.yaml` |
| **IaC** | `GLCI` | GitLab CI pipelines via `[kubernetes]` | `rules/iac/H-GLCI-*.yaml` |
| **IaC** | `K8S` | Subset of `[kubernetes, helm]` | `rules/iac/H-K8S-*.yaml` |
| **IaC** | `TF` | `[terraform]` | `rules/iac/H-TF-*.yaml` |
| **IaC** | `DOCKER` | Subset of `[dockerfile]` *(plus future `docker_bake`, `docker_compose` cross-file build graphs)* | `rules/iac/H-DOCKER-*.yaml` |
| **Secrets** | `SEC` | `kind: SecretRulePack` | `rules/secrets/H-SEC-*.yaml` |
| **Engine Meta** | `META` | Engine diagnostics (`H-META-001` = `invalid-suppression`) | `rules/meta/H-META-*.yaml` |

**Reserved Domain Codes (Do Not Allocate for Other Purposes):**
- **Future Fouine Languages / IaC:** `SWIFT`, `SCALA`, `DART`, `EX` (Elixir), `PWSH` (PowerShell), `SQL`, `PLSQL` (Oracle PL/SQL), `GROOVY`, `APEX` (Salesforce Apex), `OBJC` (Objective-C), `VB` (VB.NET), `PERL`, `RLANG` (R), `ABAP` (SAP ABAP), `COBOL`, `SOL` (Solidity), `LUA`, `ZIG`, `CLJ` (Clojure), `FS` (F#), `ERL` (Erlang), `HS` (Haskell), `OCAML`, `HTML`, `GQL` (GraphQL), `PROTO` (Protobuf), `JENKINS` (Jenkinsfile), `BICEP`, `ANDROID` (`AndroidManifest.xml` / Android XML config), `NGINX`, `GEN` (cross-language generic checks).
- **Future Hibou Platform Domains:** `DEP` (SCA/dependencies), `LIC` (license policy), `POSTURE` (repository/CI posture), `IMG` (container image policy), `MAL` (package/supply-chain malware), `API` (API/OpenAPI security), `AI` (LLM/agent/MCP config security).

*(Language-specific rules spanning multiple languages MUST be authored as separate per-domain rules, or under `GEN` when genuinely language-agnostic — never mix `[go, java]` under `H-GO-*` or `H-JAVA-*`. Framework and SDK rules written in a programming language — e.g., Spring in `JAVA`, Django in `PY`, Rails in `RB`, Express/React in `TS`, Ktor and Android SDK APIs in `KT` — keep the source language's `<DOMAIN>` and use secondary `tags:` such as `tags: [android]` for cross-language filtering per [ADR-020](020-finding-concerns.md). Distinct declarative configuration formats such as `GHA`, `GLCI`, `CFN`, `ARM`, `ANS`, `OAS`, and future `ANDROID` XML manifests receive dedicated IaC domains. `META` rules such as `H-META-001` and future `GEN` rules are permitted to span all supported languages.)*

#### 1.3 Ordinal Allocation, Lifecycle & Retirement Rules

1. **Zero CWE coupling:** `<NNN>` MUST NEVER be copied from a CWE number. CWE membership belongs exclusively in `cwe: [CWE-...]` / `metadata.cwe`.
2. **Zero mode/variant suffixes:** NEVER append `t`, `s`, `r`, `w`, `a`, `b`, or any letter after `<NNN>`.
3. **Monotonic independent allocation per domain:** Every new rule in domain `D` takes `max_ordinal(D) + 1` (accounting for any post-GA retired ordinals). Because counters are per-domain, parallel PRs on `GO` and `TF` never conflict.
4. **Never reuse retired IDs (post-GA `rules/RETIRED.yaml`):** Pre-`v0.1.0`, no rules have been released, so no `RETIRED.yaml` exists and pre-release `F*` prototypes leave zero legacy state. Once `v0.1.0` ships, if a rule is ever retired in a future major release (`rules/v2.0.0+`), an optional `rules/RETIRED.yaml` (`kind: RetiredRules`, listing `[{ id, name, retired_in, reason, replaced_by? }]`) records retired IDs so compile-time validation rejects accidental reuse (`E_RULE_RETIRED_ID`).
5. **Post-`v0.1.0` immutability:** Once shipped in `rules/v0.1.0+`, a rule's `id` MUST NOT change on minor or patch upgrades — including when upgrading an implementation from CST `SearchRule` to cross-file `TaintRule` or adding sanitizers/propagators. Only a `rules/v2.0.0` major release may retire or split an ID ([ADR-014 §4.1](014-zero-hardcoded-rules-and-decoupled-rpack-distribution.md)).
6. **Secret Rule Schema & Allocation (`H-SEC-001..`):**
   - `SecretRulePack` (`CompiledSecretRule`) carries **three** distinct identity/text fields matching SAST and IaC rules 1:1:
     - `id`: `"H-SEC-001"`..`"H-SEC-NNN"` (`H-SEC-001` is reserved for `hibou-pat`).
     - `name`: canonical vendor-free kebab-case slug (e.g., `"hibou-pat"`, `"1password-secret-key"`, `"bitbucketcredentials"`).
     - `message`: concise human prose description rendered in SARIF `shortDescription`/`message` and Hibou's `DESCRIPTION` column (replacing the pre-`v0.1.0` overload where `name` stored prose).
   - `fouine rules import-kingfisher` normalizes upstream IDs by stripping `betterleaks.`, `kingfisher.`, `veles.secrets/`, and `veles.`, replacing `.`, `/`, and `_` with `-`, and lowercasing. Initial migration deterministically sorts all 601 imported rules by `name` and assigns `H-SEC-002`..`H-SEC-602` (verified: 601 unique slugs, 0 collisions).
   - Future upstream secret pack syncs read existing `H-SEC-catalog.yaml` (and optional post-GA `RETIRED.yaml`), preserve existing `H-SEC-NNN` IDs by matching canonical `name`, and allocate `max + 1` only to brand-new secret types.

---

### 2. Complete Rule `name`, `message`, File, and Fixture Naming Specification

#### 2.1 Official `name` Slug Grammar

Every **official** rule in `hibouhq/fouine-rules` (`expected_ns == None && !repo_local_only`, across both `RuleSet` and `SecretRulePack`) MUST declare a descriptive `name` field obeying **all** of:

- **Regex:** `^[a-z0-9]+(?:-[a-z0-9]+)*$` (lowercase ASCII kebab-case; single hyphens only; no dots, slashes, underscores, spaces, uppercase, leading/trailing hyphens).
- **Length:** `3..=64` characters.
- **No redundant self-domain prefix:** `name` MUST NOT repeat **its own `<DOMAIN>`'s** lowercase prefix or alias (e.g., `H-JAVA-*` cannot start with `java-`; `H-TS-*` cannot start with `ts-`/`js-`/`typescript-`/`javascript-`; `H-PY-*` cannot start with `py-`/`python-`; `H-CS-*` cannot start with `cs-`/`csharp-`; `H-KT-*` cannot start with `kt-`/`kotlin-`; `H-RB-*` cannot start with `rb-`/`ruby-`; `H-K8S-*` cannot start with `k8s-`/`kubernetes-`/`helm-`; `H-TF-*` cannot start with `tf-`/`terraform-`; `H-DOCKER-*` cannot start with `docker-`/`dockerfile-`; `H-GHA-*` cannot start with `gha-`/`github-actions-`/`github-workflow-`; `H-GLCI-*` cannot start with `glci-`/`gitlab-`/`gitlab-ci-`; `H-SEC-*` cannot start with `sec-`/`secret-`/`secrets-`; `H-META-*` cannot start with `meta-`).
  - *Cross-domain technology names are valid:* `H-SEC-*` MAY be named `docker-swarm-join-token`, `kubernetes-secret-yaml`, or `meta-model-api-key` (Meta Platforms), and `H-K8S-*` MAY be named `docker-socket-mount`, because those name the target technology/provider rather than repeating the rule's own `<DOMAIN>`.
  - Good: `id: H-JAVA-001`, `name: sql-injection`; `id: H-SEC-142`, `name: docker-swarm-join-token`
  - Bad: `id: H-JAVA-001`, `name: java-sql-injection`; `id: H-SEC-001`, `name: secret-hibou-pat`
- **No CWE or engine-mode tokens:** None of the hyphen-delimited tokens in `name` may equal `cwe` (or match `cwe-\d+`), `cst`, `taint`, `typestate`, `ast`, `flowir`, `searchrule`, `taintrule`, or `graphrule`. *(Legitimate security terms like `regex-dos` or `static-iv` remain valid.)*
- **No upstream vendor leakage (Secrets):** `name` MUST NOT start with `betterleaks-`, `kingfisher-`, `veles-`, or contain dots/slashes (`veles.secrets/bitbucketcredentials` → `bitbucketcredentials`, `betterleaks.abuseipdb-api-key.1` → `abuseipdb-api-key-1`).
- **Unique `(domain, name)` pair:** Two active official rules in the same `<DOMAIN>` MUST NOT share the same `name` (`E_RULE_DUPLICATE_NAME`), while identical weaknesses across *different* domains SHOULD share the exact same canonical `name` so cross-language searches (`rule:sql-injection`) match every language uniformly.

#### 2.2 Canonical Cross-Language `name` Vocabulary

Rule authors MUST reuse canonical slugs from this hierarchy before inventing new terms:

1. **Primary weakness per domain** uses the short canonical slug directly:
   - Injection / execution: `sql-injection`, `nosql-injection`, `command-injection`, `code-injection`, `template-injection`, `ldap-injection`, `jndi-injection`, `xpath-injection`, `header-injection`
   - Web / network / file: `reflected-xss`, `dom-xss`, `stored-xss`, `ssrf`, `open-redirect`, `path-traversal`, `xxe`, `unsafe-deserialization`, `cors-wildcard`, `csrf-disabled`, `cookie-insecure`, `cookie-not-httponly`
   - Crypto / TLS / auth: `weak-hash`, `weak-cipher`, `weak-random`, `weak-rsa-key`, `tls-skip-verify`, `tls-deprecated-version`, `jwt-unverified`, `jwt-none-alg`, `hardcoded-credential`
   - Memory / permissions: `buffer-overflow`, `world-writable-permissions`, `predictable-temp-path`
2. **Additional rules in the same weakness class** use `<api-or-surface>-<weakness>` or `<mechanism>-<risk>`:
   - Java CWE-502: `unsafe-deserialization` (`ObjectInputStream`), `jackson-default-typing`, `xstream-unsafe-deser`
   - Python CWE-502: `unsafe-yaml-load`, `pickle-loads`
   - TypeScript CWE-79: `reflected-xss` (taint), `react-unsafe-html`, `document-write-xss`
   - Rust/Python/TS CWE-78: `command-injection` (taint), `shell-command-invocation` / `subprocess-shell-true` / `child-process-shell-true` (unsafe API/flag audit)
3. **IaC rules (`K8S`, `TF`, `DOCKER`, `CFN`, `ARM`, `ANS`, `OAS`, `GHA`, `GLCI`)** use `<resource-or-setting>-<risk>`:
   - `privileged-container`, `run-as-root`, `writable-root-filesystem`, `mutable-latest-image-tag`, `host-network-enabled`, `s3-public-acl`, `security-group-open-ingress`, `root-user`, `unpinned-base-image`.
4. **Secret rules (`SEC`)** use `<provider>-<credential-type>` (plus `-1`, `-2` when a provider has multiple distinct token formats):
   - `hibou-pat`, `aws-access-key`, `github-pat`, `stripe-secret-key`, `abuseipdb-api-key-1`.
5. **Engine Meta rules (`META`)** use `<condition>`:
   - `invalid-suppression` (`H-META-001`).

#### 2.3 `message`, File, and Fixture Naming

- **`message`:** One concise, self-contained sentence naming the dangerous sink/setting and remediation direction (rendered verbatim in Hibou's `DESCRIPTION` column and SARIF `shortDescription`/`message`). Append `(CWE-<N>)` only when clarifying multiple mapped CWEs, since Hibou renders CWE chips separately.
- **Rule pack YAML filenames (`rules/`):**
  - Multi-rule category files: `rules/<lang>/H-<DOMAIN>-taint.yaml`, `rules/<lang>/H-<DOMAIN>-security.yaml`, `rules/iac/H-K8S-kubernetes.yaml`, `rules/iac/H-TF-terraform.yaml`, `rules/iac/H-DOCKER-dockerfile.yaml`, `rules/meta/H-META-invalid-suppression.yaml`, `rules/secrets/H-SEC-hibou.yaml`, `rules/secrets/H-SEC-catalog.yaml`.
  - Standalone single-rule YAML files: `H-<DOMAIN>-<NNN>-<name>.yaml` (e.g., `H-JAVA-001-sql-injection.yaml`).
- **Verification fixtures (`// ruleid:` & `// ok:`):**
  - Named `H-<DOMAIN>-<NNN>-<name>.<ext>` alongside the rule file (or shared grouped suite files whose assertions reference exact `H-<DOMAIN>-<NNN>` IDs).
  - Newly authored SAST and IaC rules target at least **2 positive (`// ruleid: H-<DOMAIN>-<NNN>`)** and **2 negative (`// ok: H-<DOMAIN>-<NNN>`)** assertions (checkable with `fouine rules verify rules/ --min-assertions 2`).

#### 2.4 Good vs. Bad Checklist

| Field / Pattern | Valid (Accepted) | Invalid (Rejected at Compile Time) | Why Rejected |
|---|---|---|---|
| `id` | `H-JAVA-001`, `H-K8S-012`, `H-SEC-602` | `FJ089`, `H-JAVA-001t`, `H-GO-1`, `H-GO-000` | Wrong prefix, mode suffix, unpadded ordinal, or `000` |
| `id` vs `languages` | `H-KT-001` + `languages: [kotlin]` | `H-JAVA-001` + `languages: [kotlin]` | `E_RULE_DOMAIN_MISMATCH` |
| `id` vs CWE | `H-GO-001` + `cwe: [CWE-89]` | `H-GO-089` (skipping `001`..`088`) | Never encode CWE numbers in `id` |
| `name` | `sql-injection`, `xstream-unsafe-deser` | `java-sql-injection`, `sql_injection`, `xxe-taint` | Domain repeat, underscore, or mode suffix |
| Secrets `id` + `name` | `H-SEC-004` + `abuseipdb-api-key-1` | `betterleaks.abuseipdb-api-key.1` | Vendor prefix + dots forbidden |
| Retired `id` (post-GA) | Allocate `max + 1` in `rules/` | Reusing a post-GA deleted ID in `RETIRED.yaml` | `E_RULE_RETIRED_ID` |

---

### 3. External Packs, Repo-Local Rules, OpenGrep YAML & Future `regorus` Rego Policies ([ADR-008 §5](008-iac-graph-and-helm-provenance.md), [ADR-014](014-zero-hardcoded-rules-and-decoupled-rpack-distribution.md))

Strict `H-<DOMAIN>-<NNN>` and domain-free `name` rules apply **only to official `hibouhq/fouine-rules`**, preserving 100% frictionless compatibility with external OpenGrep/Semgrep YAML and future `regorus` OPA/Rego policies:

- **Official (`hibouhq/fouine-rules`, `expected_ns == None && !repo_local_only`):** Un-slashed `H-<DOMAIN>-<NNN>` exclusively, validated across **both** `pack.rules` and `pack.secret_rules`.
- **External OCI packs (`ghcr.io/<owner>/<pack>` / `as: <alias>`):** Slashed `<owner>/<local-id>` (e.g., `trailofbits/go.weak-nonce`, `acme/ACME-K8S-001`). External rules MUST start with `<owner>/`, MUST NOT contain `:`, and match `^[A-Za-z0-9._-]+/[A-Za-z0-9._/-]+$` (compatible with `hibou/internal/lsp/directives.go` `safeRuleID`). `name` is optional and defaults cleanly to `id` for OpenGrep YAML compatibility.
- **Repo-local (`.fouine/rules/`):** Strictly additive `local/<local-id>` (auto-prefixed if written without `/`), never shadowing official `H-*` rules or external pack rules.
- **Future Optional `regorus` OPA/Rego IaC Runner ([ADR-008 §5](008-iac-graph-and-helm-provenance.md), [ADR-017](017-optional-regorus-opa-rego-policy-engine.md)):**
  - First-party IaC rules remain `fouine/v1` YAML `GraphRule`s (`H-K8S-*`, `H-TF-*`, `H-DOCKER-*`).
  - Custom enterprise / repo-local `.rego` policies (migrated from Trivy, Conftest, or Gatekeeper) live under external `<owner>/` packs or `.fouine/rules/` (`local/`) and derive `(id, name, message, cwe)` deterministically without inventing a second naming system:
    1. **Rule ID:** Uses `# METADATA` `custom.id` (standard OPA metadata annotation) or legacy `__rego__metadoc__.id` when present (scoped as `<namespace>/<metadata_id>`, e.g. `acme/AVD-KSV-0001` or `acme/ACME-K8S-001`); when absent (standard Conftest policies), synthesizes `<namespace>/<rego_package>.<rule_head>` (e.g. `local/kubernetes.admission.deny_privileged`). Colons `:` in any metadata ID are rejected (`E_RULE_INVALID_ID`).
    2. **`name` & `message`:** `name` uses `# METADATA` `custom.name` (or `<rego_package>.<rule_head>`); `message` uses the emitted `deny[msg]` string (falling back to `# METADATA` `title` / `__rego__metadoc__.title`).
    3. **Suppressions:** Because all Rego IDs carry `<owner>/` or `local/`, `# nosec acme/ACME-K8S-001 -- <reason>` and `# fouine:disable local/kubernetes.admission.deny_privileged -- <reason>` work out of the box via §5 with zero special cases (and `trivy:ignore:` is recognized as a migration alias).

---

### 4. Rule Superseding & Zero-Duplicate Invariant

1. When a higher-precision `TaintRule` (or typestate `TaintRule`) strictly subsumes a naive CST `SearchRule` for the exact same API and weakness, the naive CST duplicate **MUST be removed** rather than kept alongside the taint rule.
   - Concretely: delete naive CST `FJ611` (`DocumentBuilderFactory.newInstance()` in `rules/java/FJ-security.yaml`) and retain only the cross-function XXE typestate `TaintRule` under one canonical ID (`H-JAVA-008` `xxe`).
2. Multiple rules with the same CWE in one domain are valid **only** when they inspect genuinely distinct APIs, sinks, or security surfaces (e.g., `H-JAVA-004` `unsafe-deserialization` via `ObjectInputStream` vs. `H-JAVA-015` `jackson-default-typing` vs. `H-JAVA-016` `xstream-unsafe-deser`), each carrying its own monotonic sequential ID.

---

### 5. Unified In-Source Suppression Contract (SAST, IaC, and Secrets)

SAST, IaC, and Secrets MUST share **one** suppression parser in `fouine-core::suppression` (replacing the separate substring parser previously in `fouine-rules/src/secrets.rs`):

1. **Accepted Native Directives** (all requiring `-- <non_empty_justification>` under default `--require-justification=true`):
   - `#nosec <ID…> -- <reason>` (and `# nosec <ID…> -- <reason>` in `#`-comment languages such as YAML, Helm, HCL, Dockerfile, Python, Ruby) — primary `gosec`-compatible syntax.
   - `fouine:disable <ID…> -- <reason>` — explicit tool-scoped syntax.
   - `fouine:ignore <ID…> -- <reason>` — accepted synonym (unifying [Hibou `internal/lsp/directives.go`](../../../internal/lsp/directives.go) and existing secret suppressions; new LSP code actions standardize on `#nosec` or `fouine:disable`).
   - Empty ID list (`#nosec -- reason` or `fouine:ignore -- reason`) is **rejected** across SAST, IaC, and Secrets with **`H-META-001` (`invalid-suppression`)** — explicit rule IDs are mandatory everywhere.
2. **Comment Leaders & Migration Compatibility Aliases:**
   - Comment scanner in `fouine-core::suppression` recognizes `//`, `#`, `/* ... */`, `--` (SQL/Lua/Haskell, matching `hibou/internal/lsp/directives.go`), and `<!-- ... -->` (XML/HTML/MyBatis). *(For `--` comments such as `-- fouine:disable H-SEC-001 -- reason`, the leading `--` comment starter is stripped before splitting `<ids> -- <reason>`.)*
   - Non-AST text files scanned by `SecretMatcher` (`.env`, `.ini`, `.properties`, `.toml`, `.sql`, `.xml`) emit `H-META-001` on malformed directives, deduplicated by `(path, line)` when a file is analyzed by both AST and Secret pipelines.
   - Migration aliases: `noopengrep:`, `nosemgrep:`, `eslint-disable-next-line`, `kingfisher:ignore`, `gitleaks:allow`, `trivy:ignore:`.
3. **Rule ID Recognition & Typo Detection (`RuleId::is_hibou_official`):**
   - `RuleId::is_hibou_official(tok)` returns `true` iff `tok` matches `^H-[A-Z][A-Z0-9]{1,7}-(?:00[1-9]|0[1-9][0-9]|[1-9][0-9]{2,3})$`.
   - On a native suppression line:
     - Tokens matching `RuleId::is_hibou_official`, containing `/`, or matching a loaded pack rule ID are checked against `known_rules`; missing IDs emit `H-META-001`.
     - Tokens starting with `H-` followed by an ASCII uppercase letter (e.g., `H-GO-1`, `H-GO-999`, `H-JVA-001`) that fail syntax or lookup also emit `H-META-001`.
     - Foreign IDs (`G104`, `G204`, `B602`, `CKV_K8S_1`, `AVD-KSV-0001`, Jira ticket IDs like `SEC-123`) on a shared `#nosec` line are **silently ignored**.
4. **Always Emitted in SARIF:** Suppressed SAST, IaC, and Secret findings always appear in SARIF `results[]` with `suppressions[{ kind: "inSource", status: "accepted", justification }]` ([ADR-010 §2.3](010-sarif-contract-and-hibou-presence-proofs.md)).
5. **IDE Visibility:** `fouine-lsp` surfaces suppressed rule concern, name, reason, and staleness across inline inlay hints (`textDocument/inlayHint`), directive hovers, and suppressed-code hovers ([ADR-009 §4](009-incremental-salsa-lsp-and-ide-integration.md)).

---

### 6. Multi-Surface Display & UX Contract

Every rule exposes the pair `(id, name)` consistently across all tools:

| Surface | Canonical Output Contract | Example |
|---|---|---|
| **SARIF 2.1.0 (`fouine-sarif`)** | `driver.rules[].id = "<id>"`, `driver.rules[].name = "<name>"`, `shortDescription.text = "<message>"`; CWEs in `run.taxonomies`, `relationships[]` (`kinds: ["superset"]`), and `properties.tags[]` (`"CWE-78"`, `"external/cwe/cwe-78"`) | `id: "H-GO-002"`, `name: "command-injection"` |
| **Hibou Web UI (`IDENTIFIER` / `DESCRIPTION`)** | `IDENTIFIER` column renders compact `<id>`; `DESCRIPTION` renders `<message>`, `file:line`, and `CWE-*` chip. Search bar supports unquoted `<id>`, `rule:<id>`, and `rule:<name>` (cross-language!). | `H-GO-002` \| `Untrusted input flows into os/exec Command invocation` `CWE-78` |
| **IDE Diagnostic (`fouine-lsp` / `hibou lsp`)** | `diagnostic.code = "<id>"`; `diagnostic.message = "[CWE-78] H-GO-002 (command-injection): <message>"` *(omits `(<name>)` whenever `name == id`, e.g. un-named OpenGrep/Rego rules)* | `[CWE-78] H-GO-002 (command-injection): ...` |
| **IDE Hover Markdown (`fouine-lsp`)** | **1.** Header: `` `H-GO-002` **(`command-injection`)** — *High* `` *(omits `(<name>)` when `name == id`)*<br>**2.** Message body<br>**3.** Clickable MITRE links: `**Weaknesses:** [CWE-78](https://cwe.mitre.org/data/definitions/78.html)`<br>**4.** `**Data / Provenance Flow:**` numbered clickable `path:line` witness steps | `` `H-GO-002` **(`command-injection`)** — *High* `` + clickable steps |
| **IDE Quick-Fix (`fouine-lsp` & `hibou/internal/lsp/directives.go`)** | **1.** Deterministic AST `fix:` auto-remediation (when present)<br>**2.** Primary suppression (`// #nosec H-GO-002 -- ${1:reason}` or `# nosec H-K8S-001 -- ${1:reason}`)<br>**3.** Tool-scoped suppression (`// fouine:disable H-GO-002 -- ${1:reason}`) across SAST, IaC, and Secrets identically | `Suppress H-GO-002 with justification (#nosec)` & `(fouine:disable)` |
| **CLI (`fouine scan` / `fouine rules show`)** | Finding header: `[CWE-78] H-GO-002 (command-injection) path:line:col - <message>` *(omits `(<name>)` when `name == id`)*; `fouine rules show <ID>` works across SAST, IaC, and `H-SEC-*` Secret rules | `[CWE-78] H-GO-002 (command-injection)` |

---

### 7. Compile-Time & CI Enforcement (Zero-Error Guarantee)

1. **`fouine-rules` Compile-Time Validation (`fouine_core::DiagnosticCode`)** (fails `cargo build` via `fouine-rules/build.rs` and `fouine rules compile` / `verify`):
   - `E_RULE_INVALID_ID` (`DiagnosticCode::RuleInvalidId`): Official rule `id` (in `rules` or `secret_rules`) fails §1.1 regex / closed `<DOMAIN>`, or any external/local/Rego rule `id` contains `:` or invalid characters (§3).
   - `E_RULE_DOMAIN_MISMATCH` (`DiagnosticCode::RuleDomainMismatch`): Official `<DOMAIN>` does not match rule `languages:` or pack kind (§1.2; `META` and `GEN` permit multi-language scope).
   - `E_RULE_INVALID_NAME` (`DiagnosticCode::RuleInvalidName`): Official rule `name` fails §2.1 regex, length `3..=64`, repeats its own `<domain>-` prefix/alias, embeds CWE/engine-mode tokens, or leaks secret vendor prefixes.
   - `E_RULE_DUPLICATE_ID` (`DiagnosticCode::RuleDuplicateId`): Duplicate `id` across active pack layers (`rules` + `secret_rules`).
   - `E_RULE_DUPLICATE_NAME` (`DiagnosticCode::RuleDuplicateName`): Duplicate `(domain, name)` within the official pack.
   - `E_RULE_RETIRED_ID` (`DiagnosticCode::RuleRetiredId`): `id` present in optional post-GA `rules/RETIRED.yaml` (no-op when `RETIRED.yaml` is absent pre-`v0.1.0`).
   - `E_RULE_INVALID_CWE` (`DiagnosticCode::RuleInvalidCwe`): Unmapped or abstract/deprecated MITRE CWE ([ADR-007 §5](007-aot-rule-compiler-and-opengrep-compatibility.md)).
2. **`fouine rules verify` Fixture Oracle (ADR-011 Gate 6):**
   - Rejects any `// ruleid: <ID>` or `// ok: <ID>` annotation referencing an unknown or retired `H-*` rule ID.
   - Verifies 100% pass rate on all declared annotations, and supports `--min-assertions 2` to enforce ≥ 2 positive and ≥ 2 negative assertions per SAST/IaC rule.
3. **Architecture Gate 1 (`fouine-arch-test`, amending ADR-011 & ADR-014 §2.4):**
   - Scans non-test Rust source under `crates/*` and fails CI if any string literal:
     - Matches `^H-[A-Z][A-Z0-9]{1,7}-\d{3,4}$` (excluding `"H-META-001"`), **OR**
     - Matches any active rule ID from the compiled `rules/**` corpus (excluding `"H-META-001"`).

---

### 8. Pre-`v0.1.0` Implementation & Migration Plan (Zero Legacy)

Because `fouine` is pre-`v0.1.0` and retains zero legacy aliases:
1. **Engine Crates & Hibou Integration:** Update `fouine-core` (`OFFICIAL_DOMAINS`, `RuleId::is_hibou_official`, new `DiagnosticCode` variants, unified `suppression.rs` supporting `#nosec`/`fouine:disable`/`fouine:ignore` + `--` and `<!--` comments), `fouine-rules` (`message` field on `CompiledSecretRule`, `import-kingfisher` slug normalization + ID preservation, compile-time §7 validators across `rules` & `secret_rules`, unified secret suppression & deduplicated `H-META-001`), `fouine-taint` (`H-META-001`), `fouine-lsp` (clean hover omitting duplicate `name == id` & unified quick-fixes), `fouine-arch-test` (Gate 1), and `hibou/internal/lsp/directives.go` (`fouine:disable`).
2. **SAST, IaC & Meta Rules + Fixtures:** Rename all SAST/IaC/Meta rules, file names, `// ruleid:` / `// ok:` fixtures, and workspace tests to `H-<DOMAIN>-001..` + canonical self-domain-free `name` slugs; expand `H-META-001` to all supported languages; delete duplicate naive CST `FJ611` (zero `RETIRED.yaml` needed pre-`v0.1.0`).
3. **Secret Rules:** Migrate `hibou-pat` (`H-SEC-001`) and all 601 imported secret rules (`H-SEC-002..H-SEC-602`) with vendor-stripped kebab-case `name` slugs and dedicated `message` prose descriptions.
4. **Full Verification:** Pass `cargo test --workspace`, `fouine rules verify rules/`, Gate 1–6 tests, and verify Hibou SARIF / LSP compatibility.

---

## Consequences

- **Zero CWE/prefix collisions permanently:** Adding 30 languages and 5,000+ rules requires zero rule-ID workarounds, zero mode suffixes, and zero fake CWE numbers.
- **Readable everywhere, compact where it counts:** Hibou tables stay crisp (`H-JAVA-001`), while hover cards, CLI output, SARIF, and filter search expose canonical `name` slugs (`sql-injection`) across every language.
- **Mistake-proof authoring:** Compile-time validation in `fouine-rules/build.rs` and `fouine rules verify` rejects domain mismatches, duplicate names, retired IDs, and naming errors before code even compiles.
- **Single breaking cleanup pre-`v0.1.0`:** Existing unreleased test fixtures and demo suppressions must be updated in one clean migration pass before `v0.1.0` freezes rule IDs.
