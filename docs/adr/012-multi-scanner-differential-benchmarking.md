# ADR-012: Multi-scanner differential benchmarking and shadow migration (`fouine bench` vs. CodeQL, SonarQube, Veracode, OpenGrep, SpotBugs, Trivy)

## Status

Proposed (2026-12-07; amended 2026-12-12 with ephemeral on-the-fly parity harness `scripts/bench/benchmark.py`). Complements [ADR-011](011-verification-fuzzing-and-soundness-proofs.md)
and directly supports [Hibou ADR-041 §18](https://github.com/hibouhq/hibou/blob/main/docs/adr/041-regulated-environments-replacing-veracode.md)
(*parallel-run comparison to replace incumbent enterprise scanners*).

## Context

To benchmark against — and confidently replace — incumbent commercial or OSS scanners
(**GitHub CodeQL / GitHub Advanced Security**, **SonarQube Developer/Enterprise**,
**Veracode Static Analysis**, **OpenGrep**, **SpotBugs + Find Security Bugs**, **gosec**,
**Trivy / KICS**) on a real 2,000,000 LOC enterprise monorepo, we need two things:

1. **Fast engineering feedback ("what did CodeQL/Sonar/Veracode catch that `fouine`
   missed, and *why*?")** so we can iteratively add missing framework models, XML
   bindings, or rules until `fouine` matches or beats the incumbent on recall with lower
   false positives and 10–50× lower runtime/RAM.
2. **Audit-grade migration evidence ([Hibou ADR-041 §18](https://github.com/hibouhq/hibou/blob/main/docs/adr/041-regulated-environments-replacing-veracode.md))**
   demonstrating to a CISO or external auditor on the organization's **actual codebase**
   that retiring GHAS/CodeQL, Veracode, or SonarQube leaves **zero unexplained detection
   gaps**.

Naive SARIF diff scripts fail miserably at this because:
- Scanners export incompatible schemas and quirks: **CodeQL** writes zero-padded multi-CWE
  tags (`external/cwe/cwe-079`) and query-pack descriptors in `tool.extensions[]` (or is
  exported from GitHub's `/code-scanning/alerts` REST API); **SonarQube** exports
  `/api/issues/search` JSON (`javasecurity:S3649`); **Veracode** exports Detailed XML
  (`detailedreport.xml`) or Pipeline Scan JSON.
- Even when two tools find the **exact same SQL injection**, Tool A reports the line of
  `String sql = "SELECT …" + id` (line 84), Tool B reports `stmt.executeQuery(sql)`
  (line 91), and Tool C reports the controller `@GetMapping` parameter (line 40) under
  `CWE-564` (Hibernate SQLi) instead of `CWE-89` (SQLi)!
- Shadow runs on proprietary enterprise repositories are **sensitive security artifacts**:
  even stripped of identifier names, vulnerability counts, framework combinations, and
  AST/call-graph shapes leak unpatched weakness inventories and structural fingerprints.

## Decision

### 1. First-Class Offline `fouine bench` Subcommands (`fouine-bench` crate)

Ship built-in, strictly offline multi-scanner benchmarking and report correlation in `fouine`:

```text
# 1. Compare pre-existing reports locally inside your environment (zero network egress)
fouine bench compare \
  --candidate fouine.sarif \
  --baseline  codeql=codeql.sarif \
  --baseline  sonar=sonar-issues.json \
  --baseline  veracode=veracode-detailed.xml \
  --baseline  opengrep=opengrep.sarif \
  --source-root . \
  --out-dir ./bench-report/

# 2. Orchestrate live head-to-head timing, CPU, DB-size, and peak-RSS benchmarks
fouine bench run \
  --target ./corpus-repo \
  --runner "fouine=fouine scan --sarif-output {out} {target}" \
  --runner "codeql=codeql database create {scratch}/db --language=java --build-mode=none --source-root={target} && codeql database analyze {scratch}/db java-security-extended.qls --format=sarifv2.1.0 --output={out}" \
  --runner "opengrep=opengrep scan --enable-interfile --sarif-output={out} -f rules/ {target}" \
  --runner "sonar=sonar-scanner -Dsonar.projectBaseDir={target} ..." \
  --cold-and-warm --out-dir ./bench-run/
```

### 2. Multi-Vendor Report Importers (`NormalizedObservation`)

`fouine-bench` normalizes findings from both open and proprietary formats into one
canonical `NormalizedObservation` record:

| Producer Format | Importer Flag | Extracted Fields & Quirks Handled |
|---|---|---|
| **SARIF 2.1.0** (`fouine`, **CodeQL**, OpenGrep, Semgrep, SpotBugs+FSB, gosec, Trivy, KICS, Sighthound, Foxguard) | `name=path.sarif` | Reads `results[]`, `driver.rules` **and** `tool.extensions[]` (CodeQL packs), normalizes CodeQL's zero-padded multi-CWE tags (`external/cwe/cwe-079` → `79`), `codeFlows`, `suppressions`, and `uriBaseId` / SpotBugs source-root-relative paths |
| **GitHub Code Scanning API JSON** (`gh api repos/{o}/{r}/code-scanning/alerts --paginate`, GHAS / CodeQL) | `ghas=alerts.json` | Maps `most_recent_instance.location`, `rule.tags` (`external/cwe/cwe-*`), `state` (`open`/`dismissed`), and `dismissed_reason` without needing raw SARIF artifacts |
| **SonarQube Server / Cloud JSON** (`/api/issues/search?types=VULNERABILITY` + `/api/hotspots/search` + rule metadata dump) | `sonar=issues.json` | Maps `component` (`projectKey:src/…`) → `RepoPath`, `textRange.startLine`, `flows[].locations[]` → source/sink trace endpoints, and built-in Sonar `S-rule → CWE` table (`S3649 → CWE-89`, `S5131 → CWE-79`, `S2076 → CWE-78`, `S2083 → CWE-22`, `S5144 → CWE-918`, `S5135 → CWE-502`, `S2755 → CWE-611`, …) |
| **Veracode Detailed XML & Pipeline Scan JSON** (`detailedreport.xml` / `results.json`) | `veracode=report.xml` | Maps `cweid`, `sourcefilepath` + `functionprototype` + `line` (resolving bytecode class/filename back to `RepoPath` via `fouine`'s Stage 1 Java `SymbolDecl` index!), and `mitigation_status` |
| **GitLab SAST JSON** (`gl-sast-report.json`, e.g., GitLab Advanced SAST) | `gitlab=gl-sast.json` | Maps `vulnerabilities[].location`, `identifiers[type=cwe]`, and `tracking` flows |

### 3. Semantic Correlation: CWE Weakness Families + Enclosing Callable Matching

Instead of brittle `(rule_id, exact_line)` matching, `fouine bench compare` correlates
findings using `fouine`'s Stage 1 AST symbol index on `--source-root`:

1. **CWE Family Canonicalization:**
   Uses a curated CWE hierarchy table (matching [Hibou ADR-037](https://github.com/hibouhq/hibou/blob/main/docs/adr/037-cwe-weakness-model.md))
   so child/sibling CWEs correlate under both **Exact CWE** and **Weakness Family**:
   - `SQLi Family`: `CWE-89`, `CWE-564` (Hibernate), `CWE-943`
   - `Path Traversal Family`: `CWE-22`, `CWE-23`, `CWE-36`, `CWE-73`
   - `XSS Family`: `CWE-79`, `CWE-80`, `CWE-83`
   - `Command Injection Family`: `CWE-78`, `CWE-77`, `CWE-88`
   - `Crypto Weak Hash / Cipher Family`: `CWE-327`, `CWE-328`, `CWE-916`
   - *(and IaC normalized `(ResourceKind, ResourceName, ControlCategory)` for K8s/Helm/TF)*
2. **Three-Tier Location & Flow Matching (Confidence-Scored):**
   - **Tier 1 — Exact Sink/Trace Match:** Same `CWE Family` + sink within `±3 lines` (or
     same AST statement) + matching source callable when both tools emit flows.
   - **Tier 2 — Same Enclosing Callable Match:** Same `CWE Family` + both findings fall
     inside the **exact same `CallableId`** (`OrderDao.findOrders`) — catching cases
     where Veracode flags the `StringBuilder` line and `fouine` flags `executeQuery` 12
     lines below!
   - **Tier 3 — Cross-Callable Trace Endpoint Match:** Tool A reported at the controller
     entrypoint (without sink location) or sink helper, and that callable appears in Tool
     B's `codeFlows` trace for the same `CWE Family`.

### 4. Automated Root-Cause Gap Classifier (Telling Us *Exactly* What to Fix!)

For every **`Baseline-Only` (`baseline \ fouine`)** finding where SonarQube or Veracode
reported an issue and `fouine` did not, `fouine bench compare` queries `fouine`'s own
`UnitFacts` and `CallableSummary` on that callable and **automatically diagnoses the
likely cause**:

| Auto-Diagnosis Code | How `fouine-bench` detects it | Actionable Fix |
|---|---|---|
| `NO_RULE_FOR_CWE` | `fouine`'s active `.rpack` has 0 rules targeting that CWE + language | Author or import rule for that CWE |
| `UNMODELED_SINK_API` | Baseline sink line calls external method `M` (e.g., `EntityManager.createNativeQuery`), and `M` has no `SinkAnchor` in `UnitFacts` | Add `M` to `fouine-rules` framework sink models (5-line YAML fix!) |
| `UNMODELED_SOURCE_API` | `fouine` **did** place a `SinkAnchor` on the sink line, and intra/inter-procedural walk reached an external call/annotation `S` with no `SourceAnchor` | Add `S` to framework source models |
| `BROKEN_CALL_OR_DI_EDGE` | Both baseline `flows[]` source and sink exist as anchors in `fouine`, but `SymbolGraph` has no call edge between hop `k` and `k+1` (e.g., reflection, XML bean, dynamic event bus, megamorphic cap) | Inspect hop `k → k+1` dispatch/DI resolver or add propagator model |
| `SANITIZED_IN_FOUINE` | `fouine` traced the exact source → sink path, **and** blocked it via `SanitizerBitSet` (e.g., `PreparedStatement`, `Integer.parseInt`, enum guard) | Likely **Sonar/Veracode False Positive** — verify & record as precision win! |
| `DEAD_OR_TEST_EXCLUDED` | File was excluded by test/generated scope rules while baseline scanned it | Align scope configuration |

### 5. Confidentiality Boundary: Why `--anonymize` / AST-Shape Export Is Explicitly Rejected

We explicitly **reject** shipping an `--anonymize` flag that claims to make private-repo
benchmark reports safe for public GitHub issues or external sharing:

1. **Why "anonymized" scan exports still leak critical information:**
   - **Live vulnerability oracle:** Publishing that a company's private monorepo has `N`
     open `CWE-89` or `CWE-502` findings on specific framework sinks (`EntityManager`,
     `MyBatis`, `ObjectInputStream`) hands attackers a roadmap of unpatched weakness
     classes.
   - **Structural & tech-stack fingerprinting:** Even with HMAC-hashed class/method names
     (`pkg_7f3a/Class_0192`), AST shapes, call-graph hop topologies, module distributions,
     and public library combinations uniquely fingerprint proprietary software architecture.
2. **Hard operational boundary instead of false anonymization:**
   - **Private shadow runs never leave the corporate boundary:** `fouine bench compare`
     has zero network code (`fouine-bench` cannot import `fouine-cache` / `reqwest` per
     [ADR-002](002-workspace-architecture-and-determinism.md)). Reports on proprietary
     repositories are inspected strictly inside the organization's own environment (and
     retained internally for auditors under [Hibou ADR-041](https://github.com/hibouhq/hibou/blob/main/docs/adr/041-regulated-environments-replacing-veracode.md)).
   - **Public benchmarks use 100% open-source repositories:** Published `fouine`
     benchmarks run exclusively on public OSS projects (`Keycloak`, `Apache Fineract`,
     `Spring PetClinic`, `OWASP BenchmarkJava`, `Juliet`, `hibou-sample-project`, and
     public ArtifactHub Helm charts).
   - **Clean-room synthetic fixtures only:** When an internal shadow run uncovers an
     unmodeled public framework API (e.g., `jakarta.persistence.EntityManager.createNativeQuery`)
     or language pattern, the engineer authors a brand-new, minimal synthetic fixture from
     scratch in `hibouhq/fouine` — never exporting counts, AST shapes, or call graphs from
     the private codebase.

### 6. Resource & Throughput Harness (`fouine bench run`)

On Linux CI/dev boxes, `fouine bench run` executes each configured scanner inside an
optional transient systemd/cgroup scope (`systemd-run --user --scope -p MemoryMax=…`) or
`rusage` wrapper, recording in `metrics.json` and `scorecard.md`:
- Cold wall-clock (`s`), Warm-cache wall-clock (`s`), User+Sys CPU (`s`), Peak RSS (`MiB`),
  Disk CAS / DB bytes written, and True Positive / False Positive / Youden Index
  (`J = TPR - FPR`) when ground-truth annotations exist.

### 7. Ephemeral Apples-to-Apples Parity Harness (`scripts/bench/benchmark.py`)

For continuous head-to-head parity and throughput regression testing against upstream rule
packs (`opengrep-rules`, `fouine/rules`, or future scanner adapters such as `codeql`) on
arbitrary local directories or shallow-cloned large OSS repositories (`moby/moby`,
`spring-projects/spring-framework`):

1. **Zero External Rules Stored in Repository:** `scripts/bench/benchmark.py` clones or
   reads external rule corpora exclusively in ephemeral scratch storage (`/tmp` /
   `.bench-out`, gitignored), splits single rules on the fly, and filters them
   symmetrically through **every** participating scanner's validator (`fouine rules compile
   --namespace custom` and `opengrep scan --validate`) so neither engine runs rules
   unsupported by the other (e.g., PCRE backtracking or unsupported rule keys).
2. **Symmetric Competitor Scope Alignment:** Fouine's core CLI scans test files by default
   so first-party users never lose test-code coverage unless a rule explicitly sets
   `paths.exclude`. When benchmarking head-to-head against a competitor whose default audit
   scope skips test paths (such as `opengrep`), `benchmark.py` stages an isolated target
   tree with standard test directories and test filenames stripped symmetrically for
   **both** scanners by default (overridable via `--include-tests`), ensuring Cold/Warm
   wall-clock, Peak RSS, Exact Matches, False Negatives (`baseline \ fouine`), and Extra
   Detections (`fouine \ baseline`) measure pure engine parity rather than file-scope drift.

## Consequences

- Replacing CodeQL, SonarQube, or Veracode stops being a leap of faith: teams run both in
  shadow mode inside their own boundary, drive unexplained `baseline \ fouine` gaps to
  zero using `UNMODELED_*` diagnostics, and keep the comparative scorecard internally as
  audit evidence for [Hibou ADR-041](https://github.com/hibouhq/hibou/blob/main/docs/adr/041-regulated-environments-replacing-veracode.md).
- Refusing pseudo-anonymized AST/graph exports eliminates accidental disclosure of
  proprietary software structure, dependency stack, or unpatched vulnerability counts.
