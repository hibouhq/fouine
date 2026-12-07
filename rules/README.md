# `fouine-rules`

First-party SAST rules, Infrastructure-as-Code (`Helm`, `Kubernetes`, `Terraform`,
`Dockerfile`) rules, reusable framework taint models, and annotated test fixtures.

## Rule Requirements

Every security rule in `fouine-rules` (both Code SAST and IaC) is validated at compile
time by `fouine rules verify`:

1. **Compact Domain-Prefixed Rule ID + Descriptive Slug:**
   - `FJ001..` (Java), `FG001..` (Go), `FR001..` (Rust), `FT001..` (JS/TS), `FP001..`
     (Python);
   - `FK001..` (Kubernetes & Helm), `FH001..` (Terraform / HCL2), `FD001..` (Dockerfile);
   - Paired with a kebab-case `name` slug (e.g., `id: FK001`, `name: privileged-container`)
     so `#nosec FK001 -- reason` / `fouine:disable FK001 -- reason` stays short and
     never collides with `gosec` (`G*`) or `bandit` (`B*`).
2. **Mandatory MITRE CWE ID(s):** Must declare one or more concrete Base/Variant CWEs
   (e.g., `cwe: [CWE-89]`, `cwe: [CWE-250]`). Abstract Pillar/View-only IDs, deprecated
   IDs, and unmapped rules are rejected at compile time.
3. **Annotated Test Fixtures:** Must ship with at least 2 positive (`// ruleid: <ID>`)
   and 2 negative (`// ok: <ID>`) fixtures covering sanitized/safe near-misses.

## License

Everything under `rules/` is licensed under the **Apache License, Version 2.0**
([`LICENSE`](./LICENSE), `SPDX-License-Identifier: Apache-2.0`), so enterprises can
freely bundle `fouine-rules` or compile internal `.fouine-models.yaml` files alongside it
into `.rpack` artifacts with zero copyleft obligations.
