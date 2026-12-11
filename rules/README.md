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
   | `K8S` | `[kubernetes, helm]` |
   | `TF` | `[terraform]` |
   | `DOCKER` | `[dockerfile]` *(plus future `docker_bake`, `docker_compose`)* |
   | `SEC` | `kind: SecretRulePack` |
   | `META` | Engine diagnostics (`H-META-001`) |

   **Reserved future domain codes** (do not reuse for other scopes; see [ADR-016 §1.2](../docs/adr/016-rule-identity-naming-spec-and-unified-suppressions.md)):
   - **Languages / IaC:** `SWIFT`, `SCALA`, `DART`, `EX`, `SH`, `PWSH`, `SQL`, `PLSQL`, `GROOVY`, `APEX`, `OBJC`, `VB`, `PERL`, `RLANG`, `ABAP`, `COBOL`, `SOL`, `LUA`, `ZIG`, `CLJ`, `FS`, `ERL`, `HS`, `OCAML`, `HTML`, `GQL`, `PROTO`, `GHA`, `GLCI`, `JENKINS`, `ANS`, `CFN`, `ARM`, `BICEP`, `NGINX`, `GEN`.
   - **Hibou Platform:** `DEP`, `LIC`, `POSTURE`, `IMG`, `MAL`, `API`, `AI`.

2. **Canonical `name` Slug & `message`:**
   - Lowercase ASCII kebab-case (`^[a-z0-9]+(?:-[a-z0-9]+)*$`, 3–64 chars).
   - **Never repeat the rule's own domain prefix** (`id: H-JAVA-001` + `name: sql-injection`, **not** `java-sql-injection`; cross-domain targets like `H-SEC-*` `docker-swarm-join-token` or `H-K8S-*` `docker-socket-mount` are valid).
   - **Never include CWE tokens (`cwe`, `cwe-89`), engine-mode tokens** (`cst`, `taint`, `typestate`, `ast`, `flowir`), **or secret vendor prefixes** (`betterleaks.`, `kingfisher.`, `veles.`).
   - Unique `(domain, name)` within a domain; reuse shared primary slugs across domains (`sql-injection`, `command-injection`, `path-traversal`, `ssrf`, `reflected-xss`, `open-redirect`, `template-injection`, `unsafe-deserialization`, `xxe`, `weak-hash`, `weak-cipher`, `tls-skip-verify`).
   - Both `RuleSet` and `SecretRulePack` rules carry a concise prose `message` field for SARIF and Hibou's `DESCRIPTION` column.

3. **Mandatory MITRE CWE Mapping (`cwe` / `metadata.cwe`):**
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

Everything under `rules/` is licensed under the **Apache License, Version 2.0**
([`LICENSE`](./LICENSE), `SPDX-License-Identifier: Apache-2.0`), so enterprises can
freely bundle `fouine-rules` or compile internal `.fouine-models.yaml` files alongside it
into `.rpack` artifacts with zero copyleft obligations.
