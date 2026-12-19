# ADR-020 — Give Fouine rules a finding category

## Status

Proposed, 2026-12-18. Extends [ADR-007 §5](007-aot-rule-compiler-and-opengrep-compatibility.md),
[ADR-010 §1](010-sarif-contract-and-hibou-presence-proofs.md),
[ADR-016](016-rule-identity-naming-spec-and-unified-suppressions.md) and
[ADR-019](019-self-verifying-rulepacks-and-engine-compatibility.md).

## Context

A rule about cache invalidation and one about credential exposure can both
inspect a Dockerfile. The developer needs to know why each matters, even
when running Fouine offline without Hibou.

The original compiler required a CWE on every rule and the original SARIF
writer assigned security metadata to every finding. The [LSP](../../crates/fouine-lsp/src/lib.rs)
uses `category` and `type` for source filters. Existing queries must keep working.

**Implementation status, 2026-12-19.** The compiler, v2 pack, findings, CLI,
SARIF, IDE diagnostics, local query and change review carry the primary concern.
Secondary tag search, additional CLI display filters and the Hibou UI remain
proposals. Invalid-suppression diagnostics are emitted as unclassified.

## Decision

### 1. Author once in Fouine

Use **Category** in the UI and **concern** on the wire. Choose one primary
concern per rule, based on the direct consequence a developer should address.

| Label | YAML value | Example |
|---|---|---|
| 🛡️ Security | `security` | A credential is exposed in a build argument |
| 🔧 Reliability | `reliability` | A service depends on a health check the target never defines |
| ⚡ Performance | `performance` | A frequently changing copy invalidates an expensive install layer |
| 🧹 Maintainability | `maintainability` | A workflow uses deprecated syntax |

These are descriptive software quality terms also found in
[ISO/IEC 25010:2011](https://www.iso.org/obp/ui/?_escaped_fragment_=iso%3Astd%3Aiso-iec%3A25010%3Aed-1%3Av1%3Aen)
and [other analysis tools](https://learn.microsoft.com/en-us/dotnet/fundamentals/code-analysis/categories).
Develop checks, examples, messages, scoring and presentation
independently. Reference a standard without reproducing its definitions or claiming certification.

Proposed fragment inside an external rule definition

```yaml
id: acme/repeated-install
name: repeated-install
concern: performance
severity: warning
```

- Keep the ADR-016 ID, domain, engine mode, severity and confidence independent.
  For the example above, the source is IaC, domain is Docker, category is
  ⚡ Performance and severity is Warning. The default enforcement is advisory.
- No Licensing choice. A dependency's acceptability depends on product and
  distribution policy in Hibou ADR-067. A source observation such as a
  missing header alone establishes no license breach.
- No author-selectable Other. Unknown imported metadata displays as
  **Unclassified**. Scanner failures and incomplete coverage stay in scan
  health. Preserve existing invalid-suppression diagnostics and enforcement
  without counting them as vulnerabilities.
- Secrets always remain security with mandatory redaction. Preserve the CWE
  requirement for security code and IaC rules. Non-security rules need no
  CWE and must not invent one. Reject contradictory or misspelled native
  metadata. Keep legacy security imports on the existing validation path.
  Never infer a downgrade from an absent CWE, severity, tag or file path.

#### 1.1 One primary concern, optional secondary effects

Reject lists and duplicate keys for `concern`. Multiple equal categories
make totals overlap and leave the default queue and policy ambiguous.
Choose the consequence established by the evidence. If the rule establishes
a security weakness, choose 🛡️ Security even when it also affects availability.
A speculative security consequence alone does not justify that classification.

For example, a retry loop can keep a worker busy indefinitely and waste CPU.
The same evidence and fix support both observations. Publish one rule.

```yaml
id: acme/unbounded-retry
name: unbounded-retry
concern: reliability
tags: [performance, retries]
severity: warning
```

- `concern:reliability` and `tag:performance` each find this rule.
  `concern:performance` does not. Count each occurrence once, under Reliability.
  Display secondary effects in details only. Tags never change a gate, owner,
  severity, suppression scope or triage record.
- Keep optional tags as deduplicated rule metadata. Use lowercase ASCII slugs
  and reserve security, secret and vulnerability classification markers for
  the engine. Export author tags separately as `properties.fouineTags` on
  SARIF rule descriptors so consumers cannot mistake them for scanner tags.
- Split checks when independent evidence supports separate fixes. For example,
  exposing a credential and invalidating the build cache require different
  fixes even if both occur in one Dockerfile instruction. Give each rule its
  own ID, tests and triage. Never duplicate a finding just to populate a filter.

### 2. Carry the value to developers

```text
3 findings   🛡️ Security 1   🔧 Reliability 1   ⚡ Performance 1

⚡ Performance · Warning · Dockerfile:14
Repeated dependency install
Copy dependency manifests before application sources.
```

- Use the four emoji and text pairs in §1 for category labels in rich CLI
  output and IDE views. Render the icon once beside the label. Plain text,
  pipes and terminals without emoji support use the label alone. Keep the
  accessible name textual and independent of icon width or color. Reserve
  diagnostic icons for severity. Keep emoji out of machine fields, IDs,
  fingerprints, query values and authored messages.
- CLI and IDE show the label alongside urgency. Show only populated filters.
  Keep all findings available. A display filter such as `concern:performance`
  cannot change the exit status, suppression, evidence or required coverage.
  Preserve `type:iac` and legacy `category:iac` searches. An IDE query can
  combine `type:iac concern:performance`. Distinguish **Source** and
  **Category** in the UI. Do not rely on color.
- Add a stable lowercase `concern` to JSON, LSP diagnostics and change review
  results. Preserve it in [finding construction](../../crates/fouine-taint/src/witness.rs)
  and [change review](../../crates/fouine-lsp/src/changes.rs), including
  cached and distributed paths. Keep severity and fingerprint unchanged.
- SARIF uses `tool.driver.rules[].properties.fouineConcern` once per rule.
  Retain ordinary result levels for all concerns. Emit the security tag,
  `security-severity`, CWE tags, taxonomy relationships and security links
  only where applicable to security. Omit absent properties entirely.
  Consumers resolve the descriptor within the same run and component.
- A managed scan pins its approved rulepack and target-branch policy. Hibou
  validates the producer, digest and rule identity before using the claim.
  Existing gates keep their behavior. New non-security rules start advisory.
  Neither an upload nor a display filter may exempt an existing security rule.

### 3. Compatibility and cost

FRPK v2 requires a typed concern for each compiled rule. Rebuild v1 packs
from source. Existing security YAML defaults to security and requires a CWE.
Use explicit concerns in the first-party catalog. Reject unknown categories.

Include effective metadata in pack identity and impact previews. A concern
change refreshes presentation and policy review without changing the finding
ID, reopening triage or invalidating unrelated parsed source facts.
Build one immutable lookup per stack by rule ID or compiled index. Reuse
existing metadata tables and carry a small enum through the hot path.
Avoid a linear rule search per finding and repeated strings in the pack.

### 4. Acceptance tests

1. A mixed pack produces matching category labels offline, in the IDE and
   in Hibou. JSON and SARIF carry the corresponding lowercase values.
   A performance rule compiles without CWE and emits no security fields.
   A security code rule missing CWE fails compilation.
2. Reject v1 packs. Recompiled security rules preserve IDs and suppressions.
   Unknown imports cannot bypass policy. Secret relabelling fails.
3. Filtered results preserve total counts and blocking decisions. Test
   non-security findings in changed lines and old saved IDE queries.
4. Compare pack bytes, load RSS, scan and LSP p95 on the ADR-019 10k and
   20k fixtures with mixed concerns. Verify no per-result pack traversal.
5. Reject a concern array, repeated key and forged security tag. The retry
   example yields one finding and one category count across CLI, IDE and
   SARIF. Adding a tag changes neither its fingerprint nor its gate result.
6. Snapshot rich and plain output. Assert the four emoji match §1 and
   removing them preserves the same labels, counts and diagnostic levels.

## Consequences

Authors make one explicit choice. Fouine works independently of a server.
The additional field preserves legacy source filters during migration.
Hibou ADR-072 owns cross-producer display, licensing and historical storage.
