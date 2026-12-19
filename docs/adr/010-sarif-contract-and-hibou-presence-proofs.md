# ADR-010: SARIF 2.1.0 contract, in-source suppressions with mandatory justification, flow fingerprints, and Hibou ADR-034/036 coverage proofs

## Status

Proposed (2026-12-07; amended 2026-12-11 by [ADR-016](016-rule-identity-naming-spec-and-unified-suppressions.md)). Refines [ADR-001](001-compositional-sast-and-iac-engine.md) §8
and aligns directly with [Hibou ADR-026](https://github.com/hibouhq/hibou/blob/main/docs/adr/026-in-source-suppression-directives.md),
[ADR-034](https://github.com/hibouhq/hibou/blob/main/docs/adr/034-absence-is-not-resolution.md),
[ADR-035](https://github.com/hibouhq/hibou/blob/main/docs/adr/035-bundled-scanners-and-coverage-policy.md), and
[ADR-036](https://github.com/hibouhq/hibou/blob/main/docs/adr/036-automatic-scan-planning-and-verification.md).

## Context

When auditing 19 scanners in [`docs/SAST-SCANNERS.md`](https://github.com/hibouhq/hibou/blob/main/docs/SAST-SCANNERS.md),
every single scanner failed at least one Hibou ingestion invariant:
- **Semgrep CE** writes `"requires login"` as every fingerprint when logged out and
  forbids inline justifications on `# nosemgrep`.
- **OpenGrep** fixes the fingerprint, but `// noopengrep: rule-id` still carries no
  justification string.
- **SpotBugs, Bandit, PMD, KICS, and Sighthound** drop suppressed findings from SARIF
  altogether (making an unreviewed `// nosec` look identically "fixed" to a real code
  repair!).
- **Sighthound** collapses `ruleId` to `cwe-78` and omits `codeFlows`.
- **Nuclei** writes **no SARIF file** when 0 findings match.
- **None** of the 19 scanners emits cryptographic proof that an incremental PR scan
  covered the full cross-file taint context required by [Hibou ADR-036 §6](https://github.com/hibouhq/hibou/blob/main/docs/adr/036-automatic-scan-planning-and-verification.md).

`fouine` is Hibou's native engine: its SARIF output must satisfy every `internal/sarif`
and `internal/presence` contract with **zero quirks**.

## Decision

### 1. Canonical SARIF 2.1.0 Document Shape

1. **Always valid, even on 0 findings:** `fouine scan --sarif-output out.sarif` always
   writes a schema-valid SARIF 2.1.0 document containing `runs[0]` with `results: []` and
   complete `invocations[0]` evidence.
2. **Driver & Compact Prefixed Rule Identity:**
   - `tool.driver.name`: `"fouine"` (`producer_names: ["fouine"]` in Hibou's
     `scancatalog/catalog.json`).
   - `tool.driver.semanticVersion`: exact SemVer (`"0.1.0"`), plus
     `tool.driver.properties.engineBlake3`, composite `rulepackBlake3`, and ordered
     `rulepacks[]` (`{ ref, version, sha256, blake3 }` for each loaded pack — see
     [ADR-014 §4.2](014-zero-hardcoded-rules-and-decoupled-rpack-distribution.md)).
   - **Domain-prefixed Hibou `ruleId` (`H-<DOMAIN>-<NNN>`) + canonical `rule.name` slug ([ADR-016](016-rule-identity-naming-spec-and-unified-suppressions.md)):**
     Every first-party official rule pairs a compact, table- and comment-friendly `rule.id`
     matching `^H-[A-Z][A-Z0-9]{1,7}-(?:00[1-9]|0[1-9][0-9]|[1-9][0-9]{2,3})$` with a
     domain-free kebab-case `rule.name` slug (**never** encoding CWE numbers or mode
     letters in `rule.id`, and allocating ordinals monotonically per closed domain):
     - **Code:** `H-JAVA-001..`, `H-GO-001..`, `H-RUST-001..`, `H-TS-001..`, `H-PY-001..`,
       `H-CS-001..`, `H-KT-001..`, `H-PHP-001..`, `H-CPP-001..`, `H-RB-001..`;
     - **IaC:** `H-K8S-001..` (Kubernetes & Helm), `H-TF-001..` (Terraform / HCL2),
       `H-DOCKER-001..` (Dockerfile);
     - **Secrets & Engine Meta:** `H-SEC-001..` (`hibou-pat` & normalized credential catalog),
       `H-META-001..` (Meta diagnostics, e.g., `H-META-001` `invalid-suppression`).
     See [ADR-016 §1–§2](016-rule-identity-naming-spec-and-unified-suppressions.md) for the
     normative closed domain registry, canonical slug vocabulary, and retirement rules.
     *(Un-slashed `H-<DOMAIN>-<NNN>` IDs belong exclusively to official `hibouhq/fouine-rules`;
     custom org packs, repo-local `.fouine/rules/`, and imported OpenGrep packs use
     `<namespace>/<id>` such as `acme/C001` or `local/check-tenant` so official ID growth can
     never collide with custom rules — see [ADR-014 §4.2](014-zero-hardcoded-rules-and-decoupled-rpack-distribution.md).
     Both `tool.driver.rules[].id` and `results[].ruleId` emit the exact full string
     `"acme/C001"` so `hibou/internal/sarif/parser.go` `ruleIDMatches` and
     `hibou/internal/lsp/directives.go` `safeRuleID` resolve CWEs and `#nosec` quick-fixes
     with zero stripping.)*
   - **First-class CWE emission ([Hibou ADR-037](https://github.com/hibouhq/hibou/blob/main/docs/adr/037-cwe-weakness-model.md)):**
     Every Code SAST and IaC security rule carries compile-time-validated MITRE CWE
     integers ([ADR-007 §5](007-aot-rule-compiler-and-opengrep-compatibility.md)), emitted
     in **three** synchronized places:
     1. **SARIF Taxonomy (`run.taxonomies` + `rule.relationships[]`):** One inline
        taxonomy component with `name: "CWE"`, deduplicated non-zero-padded string IDs
        (`"89"`, `"250"` — never `"089"`), and `rule.relationships[]` entries with
        `kinds: ["superset"]` (SARIF §3.27.8 membership by definition, matching Hibou's
        `internal/sarif` primary extractor; rule-instance overrides use `result.taxa[]`);
     2. **SARIF Tags (`rule.properties.tags[]`):** Anchored `"external/cwe/cwe-89"` and
        `"CWE-89"` tags for GitHub Code Scanning and third-party SARIF tools;
     3. **Developer Surfaces (CLI, JSON, `fouine lsp`):** Displays `[CWE-89]` alongside
        severity, compact ID (`H-JAVA-001`), and slug (`sql-injection`) in terminal output
        and IDE hovers with a direct MITRE reference link ([ADR-016 §6](016-rule-identity-naming-spec-and-unified-suppressions.md)).
3. **Repo-Relative Forward-Slash Paths:** Every `artifactLocation.uri` is normalized
   repo-relative (`src/main/java/com/acme/Dao.java`, `uriBaseId: "%SRCROOT%"`), never
   `file:///` absolute paths or source-root-stripped paths.

### 2. `gosec`-Style In-Source Suppressions (`#nosec` + `fouine:disable`) with Mandatory Justification ([Hibou ADR-026](https://github.com/hibouhq/hibou/blob/main/docs/adr/026-in-source-suppression-directives.md))

1. **Unified In-Source Directives Across SAST, IaC & Secrets (`#nosec` + `fouine:disable` / `fouine:ignore`):**
   Placed on the finding line or immediately preceding comment line (parsed uniformly by
   `fouine-core::suppression` across SAST, IaC, and Secrets — see [ADR-016 §5](016-rule-identity-naming-spec-and-unified-suppressions.md)):
   - **Primary (`#nosec` / `nosec`, `gosec`-style):**
     ```go
     // #nosec H-JAVA-001 -- table name comes from internal compile-time enum
     // #nosec G204 H-GO-002 -- fixed program names, arguments built by caller
     ```
     ```yaml
     # nosec H-K8S-001 -- eBPF node agent DaemonSet requires CAP_BPF
     ```
     *(In `#`-comment languages such as YAML, Helm, HCL, Dockerfile, Python, and Ruby, both
     `# nosec <ID…> -- <reason>` and `# #nosec <ID…> -- <reason>` are accepted so authors
     never have to write a redundant double `#`.)*
   - **Explicit Tool-Scoped Forms (`fouine:disable` and accepted synonym `fouine:ignore`):**
     ```java
     // fouine:disable H-JAVA-001 H-JAVA-002 -- legacy report query validated by allowlist enum
     ```
     ```yaml
     # fouine:disable H-K8S-001 -- eBPF node agent DaemonSet requires CAP_BPF
     ```
     Used when another `#nosec`-consuming tool on the same line requires separate scoping;
     `fouine:ignore <ID…> -- <reason>` is parsed identically (requiring explicit rule IDs).
   - **Grammar:** `(?:(?:#\s*)?nosec|fouine:(?:disable|ignore))\s+<rule_id_ws_list>\s+--\s+<non_empty_justification>`
   - **Seamless Co-existence with `gosec` / `bandit`:** Whitespace-separated rule IDs
     from other scanners (`G204`, `B602`) on a shared `#nosec` line are silently ignored
     by `fouine`, while unknown **`H-`-prefixed** typos (e.g., `H-JAVA-999`, `H-GO-1`),
     bare `#nosec` without rule IDs, or CWE wildcards emit `H-META-001` (`invalid-suppression`)
     naming the exact rule ID(s) that fired on that line.
   - **Mandatory justification:** Under default policy (`--require-justification=true`),
     a directive missing `-- <reason>` **does not suppress** a `fouine` finding and emits
     `H-META-001` explaining why; under `--require-justification=warn`, it suppresses with an
     empty justification.
2. **Migration Compatibility Aliases (Opt-In / Configurable):**
   - Recognizes `// eslint-disable-next-line <id> -- <reason>` and `// noopengrep: <id>` /
     `# nosemgrep: <id>` (extracting any trailing `# reason` or `// reason` comment so
     migrated codebases carry justification text into Hibou's timeline).
3. **Always Emitted in SARIF:**
   - Suppressed findings are **never** dropped from `results[]`. They carry:
     ```json
     "suppressions": [
       {
         "kind": "inSource",
         "status": "accepted",
         "justification": "query table name comes from compile-time enum"
       }
     ]
     ```
   - Hibou's `internal/sarif` ingests this directly into `scan_status = 'suppressed'`
     with the justification rendered on the finding timeline, while keeping Hibou's
     4-eyes **Dispute** workflow ([ADR-026](https://github.com/hibouhq/hibou/blob/main/docs/adr/026-in-source-suppression-directives.md))
     fully operational.
4. **Repo-Level `ignore:` in `.fouine.yaml` ([ADR-014 §4.2, §4.5](014-zero-hardcoded-rules-and-decoupled-rpack-distribution.md)):**
   - In standalone `fouine`, when a repository defines rule-wide or path-scoped `ignore:`
     entries in `.fouine.yaml` (`id`, mandatory `reason`, optional `paths` globs, optional
     `expires: YYYY-MM-DD`), matched findings are **still emitted** in SARIF with
     `suppressions[]` (`"kind": "external"`, `"justification": "<reason>"`) and excluded
     path globs are recorded in `hibouCoverage.excludedPaths`.
   - Under `hibou scan` (`fouine scan --managed`), repo-level `.fouine.yaml` `ignore:` is
     **disabled by default** (unless `--allow-repo-ignore` is passed by Hibou policy) so
     findings can only be waived via auditable `#nosec <ID> -- <reason>` in-source
     directives (with 4-eyes Dispute) or Hibou's database-backed `finding_acceptances` /
     `exceptions` ([Hibou ADR-035 §5](https://github.com/hibouhq/hibou/blob/main/docs/adr/035-bundled-scanners-and-coverage-policy.md)).

### 3. Move-Resilient Dual Fingerprints

Every SARIF `result` populates both `fingerprints` and `partialFingerprints`:

1. **`fingerprints["matchBasedId/v1"]`:**
   - `BLAKE3_hex("fouine.fp.v1", repo_path, rule_id, enclosing_callable_qname, normalized_matched_ast_tokens, intra_callable_occurrence_ordinal)`.
   - **Line-number independent:** Inserting 200 lines above `UserController.login()`
     leaves `enclosing_callable_qname`, `normalized_matched_ast_tokens`, and
     `intra_callable_occurrence_ordinal` **100% unchanged**, so findings never churn when
     code moves within a file!
2. **`partialFingerprints["hibou/flowHash/v1"]` (for taint & cross-resource findings):**
   - Hashes `(rule_id, source_repo_path, source_callable_qname, source_token_norm, sink_repo_path, sink_callable_qname, sink_token_norm)`.
   - Keeps a cross-file taint finding's identity stable even when an intermediate helper
     method in the middle of the call chain is refactored!

### 4. `codeFlows` and Hibou Incremental Coverage Proofs ([ADR-034](https://github.com/hibouhq/hibou/blob/main/docs/adr/034-absence-is-not-resolution.md) / [ADR-036](https://github.com/hibouhq/hibou/blob/main/docs/adr/036-automatic-scan-planning-and-verification.md))

1. **Complete `codeFlows`:**
   - Every intra-file taint, cross-file taint, Terraform module flow, K8s RBAC chain, and
     Helm `values.yaml → templates/*.yaml` finding emits `codeFlows[0].threadFlows[0].locations[]`
     with `nestingLevel` and step `kinds` (`"source"`, `"propagator"`, `"call"`, `"return"`,
     `"sink"`).
   - Hibou's `codeFlowFiles(result.CodeFlows)` automatically extracts every touched file
     into `metadata.trace_files`.
2. **Semantic Full-Scope Equivalence Manifest (`run.properties.hibouCoverage`):**
   - Under [Hibou ADR-036 §4–§6](https://github.com/hibouhq/hibou/blob/main/docs/adr/036-automatic-scan-planning-and-verification.md),
     a partial changed-files scan cannot resolve a prior cross-file taint finding, whereas
     a verified native incremental engine backed by a compatible baseline **can** establish
     full-scope coverage.
   - `fouine` records exact machine-verifiable run evidence in `run.invocations[0]` and
     `run.properties.hibouCoverage`:
     ```json
     {
       "mode": "incremental-equivalent",
       "effectiveScope": "full",
       "baseCommitSha": "a1b2c3d4...",
       "baseManifestDigest": "blake3:...",
       "rulepackDigest": "blake3:...",
       "totalUnits": 14820,
       "recomputedUnits": 7,
       "recomputedSccs": 19,
       "earlyCutoffHits": 14,
       "excludedPaths": ["vendor/**"],
       "targetPaths": ["src/app.go"]
     }
     ```
   - **Per-finding dependency scope (`results[].properties.fouineDependencies`):**
     Each result declares its required re-check scope (`{ "scope": "file" | "directory" | "workspace", "scopePath"?: "...", "files"?: [...] }`). Single-file CST, secret, Dockerfile, standalone Kubernetes single-resource checks, and `H-META-001` emit `file`; Helm charts and cross-resource standalone Kubernetes checks emit `directory`; Terraform, Kustomize, and taint findings emit `workspace`. Hibou uses this together with `hibouCoverage.targetPaths`, `hibouCoverage.excludedPaths`, located `fouine.boundary.*` notifications, and `fouine.skip.{parse_error,resource_limit,timeout,too_large}` so partial scans can resolve provably unaffected findings without weakening closure guarantees on affected or global gaps.
   - **Four structured SARIF notification classes (upgrading `hibou/internal/sarif/evidence.go`
     rather than working around Semgrep heuristics):**
     Hibou's current `evidence.go` assumes every `warning`/`error` `toolExecutionNotification`
     with a location means the entire file was skipped. Because we own both `fouine` and
     `hibou`, we define explicit `descriptor.id` prefixes and update `hibou/internal/sarif`
     to distinguish four static-analysis states:
     1. **`fouine.skip.{parse_error,resource_limit,too_large}` (`effect = file_skipped`):**
        The file itself could not be analyzed. Hibou marks that file `Skipped` (`not_rechecked`).
     2. **`fouine.boundary.*`** signals an unresolved dependency, invalid
        input or unknown selector. Keep valid evidence from analyzed files
        and mark the run partial. A missing input can affect another file.
     3. **`fouine.config.*` (`effect = run_degraded`, `level = "warning" | "error"`):**
        Global configuration/rule error affecting the run (`Outcome = partial`).
     4. **`fouine.info.*` (`effect = informational`, `level = "note"`):** Non-degrading
        informational notices (such as `fouine.info.managed_config_ignored` when `--managed`
        skips a repo `.fouine.yaml`, or `fouine.info.rule_id_collision` when both base and
        `local/*` rules evaluated). Because `hibou/internal/sarif/evidence.go`
        (`notificationMatters`) treats `"warning"`/`"error"` as `RunOutcomePartial`
        (`scancoverage` gap) and ignores `"note"`, emitting `"note"` ensures informational
        notices never falsely fail required org coverage checks.
3. **Deterministic Covered Absence == Immediate Resolution (Updating `hibou/internal/presence`):**
   - Today, Hibou's `presence.Plan` holds an absent finding on unchanged `trace_files` in
     `unconfirmed` for `N = 3` consecutive runs (`DefaultAbsenceThreshold = 3`) because
     non-deterministic scanners (Semgrep, SonarQube) can drop findings on wall-clock
     timeouts or heap pressure.
   - Because `fouine` obeys the **Golden Determinism Invariant** ([ADR-005](005-work-stealing-scheduler-and-resource-budgets.md)),
     we add `deterministic: true` to `hibou/internal/scancatalog` and update
     `hibou/internal/presence`:
     - A successful full-scope scan in `full` or `incremental-equivalent`
       mode can prove absence when the engine, pack and supplied configuration
       match the original reporting snapshot. Require consistent rulepack
       digests in the driver and coverage manifest.
     - Mark targeted subsets as `effectiveScope: partial` even on cache hits.
       Preserve reported findings. Hold closure for explicit exclusions, gaps,
       missing history and changed packs until coverage can be demonstrated.
       A repeated scan using a pack that dropped a rule cannot prove a fix.
       [Hibou ADR-066](https://github.com/hibouhq/hibou/blob/main/docs/adr/066-zero-ci-server-side-fouine-sast-and-ci-coexistence.md)
       describes managed execution and the current conservative fallback.

## Consequences

- Hibou ingests `fouine` with zero post-hoc path rewriting or heuristic fingerprint
  guessing, and unlocks [ADR-036](https://github.com/hibouhq/hibou/blob/main/docs/adr/036-automatic-scan-planning-and-verification.md)
  Rollout Steps 3–4 (fast incremental PR verification that lawfully resolves repaired
  cross-file taint findings).
