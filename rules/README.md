# `fouine-rules`

First-party SAST rules, Infrastructure-as-Code (`Kubernetes`, `Helm`, `Terraform`,
`Dockerfile`) rules, Secret detection packs, reusable framework taint models, and
annotated verification fixtures.

> [!IMPORTANT]
> **Normative Specification:** Every rule in `rules/**` MUST conform to
> **[ADR-016 — Unified Hibou Rule Identity & Naming Spec](../docs/adr/016-rule-identity-naming-spec-and-unified-suppressions.md)**.
> `cargo build` and `fouine rules verify rules/` fail automatically on any mismatch.

---

## Authoring Checklist (Zero-Error Quick Reference)

1. **Strict Rule ID (`id`):**
   - Format: **`H-<DOMAIN>-<NNN>`** matching `^H-[A-Z][A-Z0-9]{1,7}-(?:00[1-9]|0[1-9][0-9]|[1-9][0-9]{2,3})$`.
   - Zero-padded to ≥ 3 digits starting at `001` (`000` and `H-GO-1` are rejected).
   - Allocated **monotonically per domain** (`max + 1`) — **never** encode CWE numbers (`H-JAVA-089` is wrong) and **never** append mode letters (`t`, `s`, `r`, `w`).
   - Post-GA retired IDs (if any rule is ever retired in a future major `v2.0.0+` release) are recorded in an optional `RETIRED.yaml` and never reused.

   | Domain Code | Scope (`languages:` / Pack Kind) |
   |---|---|
   | `JAVA` | `[java]` |
   | `GO` | `[go]` |
   | `RUST` | `[rust]` |
   | `TS` | `[ts]` / `[typescript]` / `[javascript]` |
   | `PY` | `[python]` |
   | `CS` | `[csharp]` |
   | `KT` | `[kotlin]` |
   | `PHP` | `[php]` |
   | `CPP` | `[cpp]` / `[c]` |
   | `RB` | `[ruby]` |
   | `SH` | Shell and embedded scripts (`[shell, dockerfile, kubernetes]`) |
   | `K8S` | `[kubernetes, helm]` |
   | `TF` | `[terraform]` |
   | `CFN` | CloudFormation / SAM via `[terraform]` |
   | `ARM` | Azure ARM / Bicep via `[terraform]` |
   | `ANS` | Ansible playbooks & tasks via `[kubernetes]` |
   | `OAS` | OpenAPI / Swagger schemas via `[kubernetes]` |
   | `DOCKER` | `[dockerfile]` *(plus future `docker_bake`, `docker_compose`)* |
   | `SEC` | `kind: SecretRulePack` |
   | `META` | Engine diagnostics (`H-META-001`) |

   **Reserved future domain codes** (do not reuse for other scopes; see [ADR-016 §1.2](../docs/adr/016-rule-identity-naming-spec-and-unified-suppressions.md)):
   - **Languages / IaC:** `SWIFT`, `SCALA`, `DART`, `EX`, `PWSH`, `SQL`, `PLSQL`, `GROOVY`, `APEX`, `OBJC`, `VB`, `PERL`, `RLANG`, `ABAP`, `COBOL`, `SOL`, `LUA`, `ZIG`, `CLJ`, `FS`, `ERL`, `HS`, `OCAML`, `HTML`, `GQL`, `PROTO`, `GHA`, `GLCI`, `JENKINS`, `BICEP`, `NGINX`, `GEN`.
   - **Hibou Platform:** `DEP`, `LIC`, `POSTURE`, `IMG`, `MAL`, `API`, `AI`.

2. **Canonical `name` Slug & `message`:**
   - Lowercase ASCII kebab-case (`^[a-z0-9]+(?:-[a-z0-9]+)*$`, 3–64 chars).
   - **Never repeat the rule's own domain prefix** (`id: H-JAVA-001` + `name: sql-injection`, **not** `java-sql-injection`; cross-domain targets like `H-SEC-*` `docker-swarm-join-token` or `H-K8S-*` `docker-socket-mount` are valid).
   - **Never include CWE tokens (`cwe`, `cwe-89`), engine-mode tokens** (`cst`, `taint`, `typestate`, `ast`, `flowir`), **or secret vendor prefixes** (`betterleaks.`, `kingfisher.`, `veles.`).
   - Unique `(domain, name)` within a domain; reuse shared primary slugs across domains (`sql-injection`, `command-injection`, `path-traversal`, `ssrf`, `reflected-xss`, `open-redirect`, `template-injection`, `unsafe-deserialization`, `xxe`, `weak-hash`, `weak-cipher`, `tls-skip-verify`).
   - Both `RuleSet` and `SecretRulePack` rules carry a concise prose `message` field for SARIF and Hibou's `DESCRIPTION` column.

3. **Primary concern and CWE**
   - Choose one top-level `concern` from 🛡️ `security`, 🔧 `reliability`, ⚡ `performance` or 🧹 `maintainability`. Secret detectors always use security. External rules without an explicit concern follow the security validation path.
   - Omit CWE and security tags for other concerns. Add the rule to the [inventory](../docs/rule-inventory.md). A blank comparison means the mapping still needs review. Use `—` for that case.
   - Add every graph rule to the [positive and safe matrix](../crates/fouine-arch-test/tests/iac_matrix.rs). Include incomplete inputs when the rule depends on graph completeness.
   - Every SAST and IaC security rule MUST declare one or more concrete Base/Variant CWEs (e.g., `cwe: [CWE-89]`, `cwe: [CWE-250]`). Abstract Pillar/View-only IDs and deprecated IDs fail compilation.

4. **Rule Superseding Invariant:**
   - When a precise `TaintRule` strictly subsumes a noisy CST `SearchRule` for the same API/sink, remove the CST duplicate rather than shipping both. Upgrading CST → Taint keeps the exact same `H-<DOMAIN>-<NNN>` ID.

5. **File & Annotated Fixture Naming:**
   - Grouped files: `H-<DOMAIN>-taint.yaml`, `H-<DOMAIN>-security.yaml`, `H-K8S-kubernetes.yaml`, `H-TF-terraform.yaml`, `H-DOCKER-dockerfile.yaml`, `H-SEC-*.yaml`.
   - Standalone rules & fixtures: `H-<DOMAIN>-<NNN>-<name>.<ext>`.
   - Every SAST and IaC rule MUST have at least **2 positive (`// ruleid: H-...`)** and **2 negative (`// ok: H-...`)** assertions verified by:
     ```bash
     fouine rules verify rules/
     ```

---

## License

First-party rules use [Apache-2.0](LICENSE). The converted secret detector
catalog uses `Apache-2.0 AND MIT`. Preserve the [third-party notices](../THIRD_PARTY_NOTICES.md)
with distributed artifacts. External packs require their own provenance review.
