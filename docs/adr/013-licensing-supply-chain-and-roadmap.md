# ADR-013: Licensing (`MPL-2.0` engine + `Apache-2.0` rules), reproducible supply chain, and `M0`–`M5` implementation roadmap

## Status

Accepted (2026-12-07).

## Context

1. **Hibou's immediate 1.0 blocker ([`PRODUCT-STRATEGY.md` Priority 1.4](https://github.com/hibouhq/hibou/blob/main/docs/PRODUCT-STRATEGY.md)):**
   `hibou scan` currently ships OpenGrep in its scanner catalog with **zero selectable
   rulesets** because `opengrep-rules` reports `NOASSERTION` on GitHub and Semgrep's
   Registry uses a proprietary anti-competitive licence.
2. **No open-core bait-and-switch:** Semgrep CE gated cross-file taint (`--pro`) behind a
   commercial paywall, forcing the community to fork OpenGrep. If `fouine` ever gated
   cross-file taint, distributed workers, Artifactory caching, or IDE LSP behind a licence
   key, it would recreate the exact problem it exists to solve.
3. **Why `AGPL-3.0` and `LGPL-2.1` fail for a Rust CLI/LSP scanner:**
   - `AGPL-3.0` works well on `hibouhq/hibou` (a networked web/API server), where hosting
     a modified server triggers §13. On a CLI/CI subprocess (`fouine`), commercial SaaS
     wrappers invoke an unmodified binary over standard SARIF I/O without triggering AGPL,
     while corporate compliance scanners (`Black Duck`, `FOSSA`) block `AGPL-3.0` binaries
     on regulated developer laptops (`fouine lsp`) and CI runners.
   - `LGPL-2.1` (used by Semgrep/OpenGrep) targets C dynamic libraries (`.so`/`.dll`) and
     creates relinking ambiguity with Rust's static monomorphization.
4. **Implementation sequencing risk:** Building 4 code frontends + 4 IaC frontends before
   proving early cutoff, determinism, and cache equivalence on one vertical slice would
   multiply any IR design flaw by eight.

## Decision

### 1. Locked Licensing & Governance Split (`MPL-2.0` Engine + `Apache-2.0` Rules/Schemas)

1. **Zero Open-Core Gating — Ever:**
   Every capability in `hibouhq/fouine` — cross-file taint, all language and IaC
   frontends, distributed `fouine worker`, `hibou://` and Artifactory/OCI remote CAS,
   `fouine lsp`, and `fouine bench` — is 100% open source in one repository with zero
   `if licensed` code paths. Contributions use **DCO sign-off (`Signed-off-by:`)** with no
   CLA, so no single party can relicense the project proprietary later.
2. **`MPL-2.0` for `fouine` Engine Crates & Binary ([`LICENSE`](../../LICENSE)):**
   All workspace crates (`crates/*`) and the `fouine` binary are licensed under the
   **Mozilla Public License 2.0 (`MPL-2.0`)**:
   - **File-level copyleft built for static compilation:** Any commercial vendor or fork
     that modifies `fouine`'s `.rs` files (e.g., improving Java DI taint, `FlowIR`, or
     span-preserving Helm rendering) must publish those modified files under `MPL-2.0`,
     keeping engine improvements flowing back upstream.
   - **Enterprise laptop & CI friendly:** Cleared by corporate legal/compliance policies
     for IDE extensions (`fouine lsp`) and CI pipelines without AGPL exception battles.
   - **Explicit patent grant & patent retaliation:** Protects contributors and adopters
     against legacy static-analysis patent assertion.
3. **`Apache-2.0` for First-Party Rules & Framework Models ([`rules/LICENSE`](../../rules/LICENSE)):**
   Every YAML/native rule, framework taint model (`rules/**` / `fouine-rules`), and test
   fixture is licensed under **`Apache-2.0`**:
   - **GitHub `licensee` layout invariant (DO NOT place a second `LICENSE-*` file at repo
     root):** GitHub's [`licensee`](https://github.com/licensee/licensee) scanner inspects
     all `LICENSE*` files in `.` (and `LICENSES/`). Whenever more than one distinct
     non-LGPL license matches at the repository root (`licenses_without_copyright.count > 1`
     in `Licensee::Projects::Project#license`), GitHub degrades the repository's API
     `spdx_id` to `"NOASSERTION"` (`"Other"`). Keeping **only** GitHub's byte-exact
     `MPL-2.0` template at `/LICENSE` and placing GitHub's byte-exact `Apache-2.0`
     template at `/rules/LICENSE` ensures GitHub reports `spdx_id: "MPL-2.0"` cleanly at
     the repo level while `rules/` and `fouine-rules` tarballs match `Apache-2.0` at 100%
     confidence.
   - **Zero contamination on `.rpack` compilation:** Enterprises compiling proprietary
     internal `.fouine-models.yaml` or custom org rules alongside `fouine-rules` into a
     `.rpack` bundle incur zero copyleft obligations on their internal rules.
   - **Clean third-party rule provenance (`THIRD_PARTY_NOTICES.md`):** Only `Apache-2.0` /
     `MIT` / `BSD` rule sources are eligible for inclusion, enforced in CI by
     `cargo xtask license-check` + `cargo-deny`. Elastic-licensed (`Bearer`) and
     Semgrep-Rules-Licensed files are **strictly forbidden**.
   - Immediately provides `hibou scan` (`scancatalog/catalog.json`) with an `approved`,
     redistribution-clean, offline-bundleable ruleset, closing Hibou Priority `1.4`.

### 2. Reproducible Static Releases & Supply-Chain Provenance ([Hibou ADR-011](https://github.com/hibouhq/hibou/blob/main/docs/adr/011-reproducible-builds.md))

- Static `CGO`/`OpenSSL`-free builds (`x86_64-unknown-linux-musl`,
  `aarch64-unknown-linux-musl`, `x86_64-apple-darwin`, `aarch64-apple-darwin`,
  `x86_64-pc-windows-msvc`) with `Cargo.lock` pinned, `SOURCE_DATE_EPOCH`, `--remap-path-prefix`,
  and `cargo-auditable` dependency metadata embedded.
- Every binary release publishes `SHA256SUMS`, keyless Sigstore `cosign` signatures (`.sig` /
  `.cert`), GitHub SLSA Build Level 3 provenance attestations, CycloneDX/SPDX SBOMs, and
  the signed default `fouine-default.rpack` — plugging directly into Hibou's
  `scancatalog/catalog.json` and `hibou scanners bundle export` for air-gapped sites.
- In addition, `hibouhq/fouine` publishes **decoupled SemVer signed rulepack releases**
  (`rules/vX.Y.Z` + OCI `ghcr.io/hibouhq/fouine-rules:<semver>@sha256:<digest>`,
  [ADR-014 §4](014-zero-hardcoded-rules-and-decoupled-rpack-distribution.md)) with
  embedded canonical YAML sources (`fouine rules diff -p`), so `hibou` and
  `fouine rules pull` can update, pin, and diff `Apache-2.0` rules and taint models in
  `< 100 ms` between `MPL-2.0` engine releases while keeping `fouine scan` 100% offline.

### 3. Verification-First Implementation Roadmap (`M0` → `M5`)

We build **constraints and verification harnesses first (`M0`)**, prove the hardest
2M-LOC target end-to-end (`M1`: Java + K8s/Helm + Cache), and only then fan out across the
remaining frontends (`M2`–`M4`):

| Milestone | Scope | Exit Proof (Automated Gate Required to Advance) |
|---|---|---|
| **`M0` — Spine, IR & Verification Harness** | Workspace (`fouine-core`, `fouine-ir`, `fouine-arch-test`), `UnitFacts` + `SpanTable` + 15-op `FlowIR`, `CountingAllocator` + cgroup v2 reader, local `.fpack` CAS, SARIF writer, and **Gates 1, 2, 3, 4, 5 harnesses** on a synthetic toy frontend | `fouine-arch-test` passes (and fails on injected `HashMap`); `proptest` incremental mutation fuzzer (`Gate 3`) runs 1,000 random CFG mutations with `incremental == cold` bit-for-bit; `512M -j1 == 4G -j8` (`Gate 2`) |
| **`M1` — The Enterprise Wedge: Java + OpenGrep Compiler + `fouine bench`** | `fouine-rules` (OpenGrep YAML AST + taint compiler, Aho-Corasick prefilter), `fouine-taint` (Tarjan SCC + summary semilattice + lazy witness stitcher), `fouine-lang-java` (packages, imports, hierarchy, Lombok/JavaBeans, Spring + MyBatis XML), and `fouine-bench` (`compare` for SARIF + CodeQL/GHAS + SonarQube JSON + Veracode XML) | Beats `opengrep --enable-interfile` on a ≥ 500k–2M LOC public OSS Java repo (`V1` ≥ 85% early cutoff, `V2` < 45 s cold / < 2 s warm, RSS < 2.5 GB); `Gate 3` Java mutation fuzzer green; `fouine bench compare` produces root-cause gap diagnostics against CodeQL/Sonar/OpenGrep |
| **`M2` — Unified IaC Graph: Helm, K8s/Kustomize, Terraform & Dockerfile** | `fouine-iac`: span-preserving Go-template + Sprig Helm engine (`templates/*.yaml` ↔ `values*.yaml`), K8s/Kustomize RBAC/NetPol resource graph, Terraform `hcl-rs` module summaries, multi-stage Dockerfile DAG, core `Apache-2.0` IaC rules | Renders [`chart/hibou`](https://github.com/hibouhq/hibou/tree/main/chart/hibou) + 30 real charts matching `helm template` (`Gate 6` / `V10`) with verified dual-location `codeFlows` and `Gate 3` incremental `values.yaml` / `.tfvars` equivalence |
| **`M3` — Remote Shared CAS (`hibou://` + Artifactory), Distributed Workers & Hibou Integration** | Remote CAS streaming client (`hibou://` + `https://` Artifactory/OCI, Ed25519 manifest signing, zero presigned URLs), `fouine worker` sharding; in `hibouhq/hibou`: streaming CAS proxy, `scancatalog` (`deterministic: true`), `internal/sarif` `fouine.{skip,boundary}.*` + `hibouCoverage` parser, and `internal/presence` 1-scan deterministic resolution | `hibou scan` runs `fouine` end-to-end in CI and locally (`< 2 s` warm on 2M LOC, `V3` & `V11`); `Gate 5` Hibou `presence` + `ADR-026` suppression justification + `ADR-036` incremental coverage E2E tests pass |
| **`M4` — Polyglot Tier-1 Completion: Rust, Go, and JS/TS** | `fouine-lang-rust` (`?`, combinators, traits, closures, core macros + `axum`/`sqlx`), `fouine-lang-go` (tuples, packages, `net/http`/`sql`), `fouine-lang-ts` (JSX/TSX, destructuring, `async`/`await`, Express/Next/Node), first-party `Apache-2.0` rule pack across all Tier-1 targets | All 7 verification gates (`Gate 1`–`Gate 7` incl. `cargo-fuzz`) green across Java, Go, Rust, JS/TS, Helm, K8s, Terraform, and Dockerfile; scans `hibou` + `fouine` + `hibou-sample-project` cleanly |
| **`M5` — Sub-100ms Live IDE (`fouine lsp` + `hibou lsp`) & Tier-2 Python** | `fouine-lsp` (`salsa` `0.28+` two-speed `didChange`/`didSave` loop, snippet suppressions, read-only CAS hydration), `hibou lsp` child supervision in `hibou-ide`, plus `fouine-lang-python` proving the ~2k-LOC `LanguageFrontend` extension contract | `< 15 ms` p95 `didChange` and `< 30 ms` early-cutoff / `< 150 ms` cone `didSave` on 2M-LOC workspace (`V4`); `lsp_diagnostics == cold_scan` (`Gate 3`); zero network writes verified |

## Consequences

- Every milestone produces a working, independently testable artifact with hard numerical
  exit gates rather than big-bang integration at the end.
- Putting `fouine-bench` ([ADR-012](012-multi-scanner-differential-benchmarking.md)) in
  **`M1`** means as soon as Java works, teams can run offline shadow comparisons inside
  their own boundary, where their agreement with the other vendor permits it
  ([licensing notes](../LICENSING-NOTES.md)), and author clean-room synthetic
  fixtures in `fouine` while `M2`–`M5` proceed.
