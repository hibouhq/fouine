# ADR-009: Incremental `salsa` Language Server (`fouine lsp`), two-speed diagnostic loop, and `hibou lsp` / `hibou-ide` integration

## Status

Proposed (2026-12-07; amended 2026-12-10 by [ADR-015](015-frontend-lowering-precision-and-enterprise-sast-parity.md) — unified Stage 2 `compute_scc_summary_key` invalidation on `did_save`; amended 2026-12-11 by [ADR-016](016-rule-identity-naming-spec-and-unified-suppressions.md) — hover/diagnostic UX & unified suppression quick-fixes). Refines [ADR-001](001-compositional-sast-and-iac-engine.md) §7
and complements [Hibou ADR-042](https://github.com/hibouhq/hibou/blob/main/docs/adr/042-ide-extensions.md).

## Context

In [Hibou ADR-042](https://github.com/hibouhq/hibou/blob/main/docs/adr/042-ide-extensions.md), `hibou lsp` intentionally
dropped running `hibou scan` from the IDE because `hibou scan` uploaded snapshots to the
Hibou server — and uncommitted developer work must never be persisted on the server. Yet
waiting until `git push` or CI to discover a cross-file SQL injection or broken Helm
security context wastes the exact moment when fixing the bug takes ten seconds.

Meanwhile, traditional SAST IDE plugins (SonarLint, Checkmarx, Semgrep) either restrict
live checks to single-file lint rules (missing cross-file taint and Helm/Terraform
graphs) or freeze the editor CPU/RAM when re-analyzing callers.

## Decision

### 1. Demand-Driven `salsa` Query Graph Hydrated from Local / Remote CAS

`fouine-lsp` embeds `salsa` (`0.28+`, Apache-2.0) — the exact incremental computation
engine proven in `rust-analyzer` and Astral `ty`:

```text
#[salsa::input]
SourceFile { path: RepoPath, bytes: Arc<[u8]>, tree: Arc<tree_sitter::Tree> }
RulePackInput { rpack: Arc<CompiledRulePack> }

#[salsa::tracked]  (automatic Eq / Backdate early cutoff at EVERY arrow!)
  parse_and_extract_facts(db, SourceFile) ──► Arc<UnitFacts>
          │
          ├──► local_ast_and_intra_findings(db, SourceFile, RulePackInput) ──► Vec<Diagnostic>   [Tier A: < 15 ms]
          │
          ├──► exported_signature_stub(db, SourceFile) ──► Arc<SymbolStubs>
          │        (cuts off 99% of body-only edits from touching symbol resolution!)
          │
          └──► callable_summary(db, CallableId) ──► Arc<CallableSummary>
                   (depends ONLY on own CallableIr + callees' callable_summary!)
                   │
                   └──► cross_file_findings(db, SourceFile) ──► Vec<Diagnostic>                  [Tier B: < 25–200 ms]
```

- **Instant Cold-Start Hydration:** On `initialize`, `fouine lsp` loads the latest base-
  branch `SummaryPack` (`~3–6 MiB`) from `~/.cache/fouine/cas` (or streams it read-only
  from `hibou://` / Artifactory in the background if missing). Even on a **2,000,000 LOC**
  monorepo, `fouine lsp` never has to cold-parse all 15,000 untouched files on startup —
  untouched files are represented as virtual `PrecomputedSummary` inputs until opened or
  dirtied on disk!

### 2. Two-Speed Non-Blocking Diagnostic Loop

`fouine lsp` runs under the `ide-background` resource profile ([ADR-005](005-work-stealing-scheduler-and-resource-budgets.md):
`clamp(cpus/4, 1, 4)` threads, `512 MiB` ceiling, `nice +10`):

1. **Fast Path — Keystroke (`textDocument/didChange`, 40 ms debounce, `< 15 ms` p95):**
   - Applies incremental UTF-16/UTF-8 LSP text edits directly to the open buffer's
     `tree_sitter::Tree` via `Tree::edit` + incremental re-parse (`< 1 ms`, fault-tolerant
     on incomplete syntax while typing!).
   - Evaluates `local_ast_and_intra_findings` on the edited file only and publishes
     immediate squiggles. Any newer `didChange` cancels an in-flight `salsa` revision
     cooperatively via `salsa::Cancelled`.
2. **Graph Path — Save or Idle Pause (`textDocument/didSave` or 200 ms typing pause):**
   - Updates `SourceFile` in `salsa` and evaluates `callable_summary` for modified
     callables / Helm values / Terraform variables:
     - **Case 1 — Early Cutoff (~90% of edits):** Summary bytes equal the previous
       revision (`Backdate`). `0` callers are invalidated; cross-file diagnostics confirm
       in **`< 25 ms`**.
     - **Case 2 — Summary or Signature Changed:** `salsa` walks only the reverse-caller
       cone (using pre-hydrated CAS summaries for untouched transitive callees) and
       publishes updated diagnostics across **both** the edited file and any open caller/
       sink files (`50–250 ms` typical), complete with clickable `DiagnosticRelatedInformation`
       for every hop of the taint or Helm `values.yaml → templates/*.yaml` trace!
3. **Git Working-Tree Watcher (`workspace/didChangeWatchedFiles`):**
   - Branch switches (`git checkout` / `git rebase`) diff the new `HEAD` against the
     nearest cached `CacheManifest` and swap clean precomputed summaries in bulk rather
     than re-parsing thousands of switched files.

### 3. Hosting Topology with `hibou lsp` and `hibou-ide` (Resolving Open Question 3)

We support **both** managed zero-setup integration inside `hibou-ide` and standalone
editor usage with **zero code duplication**:

1. **Managed Child Supervision inside `hibou lsp` (Default for VS Code & JetBrains
   `hibou-ide`):**
   - Neither the TypeScript VS Code extension nor the Kotlin JetBrains plugin changes its
     single-server connection!
   - When `hibou lsp` starts in a trusted workspace where `fouine` is enabled (fetched &
     SHA-256-verified via Hibou's `scanrun.Fetcher` cache), `hibou lsp` spawns
     `fouine lsp --stdio --cas-from-hibou-env` as a supervised child process.
   - `hibou lsp` merges and deduplicates diagnostics by `(ruleId, matchBasedId/v1)`:
     - **Server-triaged state wins on display metadata:** If a finding in the buffer was
       already accepted (`false_positive` / `risk_accepted`) in Hibou, `hibou lsp`
       suppresses or dims the live squiggle so accepted risk never nags the developer
       again!
     - **Live fixes clear stale server squiggles immediately:** Once `fouine lsp` proves
       a finding on an edited file disappeared locally (with valid cross-file context),
       `hibou lsp` clears the diagnostic immediately instead of waiting for the next CI
       push!
2. **Standalone `fouine lsp --stdio` (Neovim, Zed, Helix, Emacs, or offline without
   Hibou server):**
   - Speaks standard LSP 3.17/3.18 directly over `stdin`/`stdout` with zero dependency on
     `hibou`.

### 4. Diagnostic Display, Hover Card, Code Actions & Privacy Invariants ([ADR-016 §5–§6](016-rule-identity-naming-spec-and-unified-suppressions.md))

- **Diagnostic & Hover Display Contract:**
  - Every LSP diagnostic sets `code: "<id>"` (e.g., `"H-GO-002"`) and formats its
    summary as `[CWE-78] H-GO-002 (command-injection): <message>`.
  - `textDocument/hover` renders a structured Markdown card combining:
    1. Header: `` `H-GO-002` **(`command-injection`)** — *High* ``
    2. Concise description message
    3. `**Weaknesses:**` clickable MITRE CWE links (`[CWE-78](https://cwe.mitre.org/data/definitions/78.html)`)
    4. `**Data / Provenance Flow:**` numbered clickable `path:line` witness steps (for taint / cross-resource / Helm flows).
- **Snippet Quick-Fixes (Unified Across SAST, IaC & Secrets):** Offers consistent code actions on every finding:
  1. Rule-remediation auto-fix when the rule declares a deterministic AST `fix:` rewrite;
  2. Native suppression insertion (`// #nosec <ID> -- ${1:reason}`, `# nosec <ID> -- ${1:reason}`
     in `#`-comment languages, or `fouine:disable <ID> -- ${1:reason}`) using LSP 3.18
     snippet cursor placement on `reason` (falling back to plain template on 3.17 clients,
     matching [Hibou ADR-042](https://github.com/hibouhq/hibou/blob/main/docs/adr/042-ide-extensions.md)
     and aligning `hibou/internal/lsp/directives.go` so SAST, IaC, and Secrets share one contract).
- **Suppression Visibility (`textDocument/inlayHint` + Hover):**
  - Inline inlay hints after each Fouine rule ID in `#nosec` / `fouine:disable` / `fouine:ignore` comments show the concern icon, rule `name`, and match status (`×N` for multiple suppressed findings, `· no match` when complete and stale, `⊘ excluded` for excluded rules).
  - Hovering the directive (rule ID or directive text from `#nosec` / `fouine:` onward) shows a Markdown **Suppressed** card with rule metadata, escaped reason, target line count/staleness, and CWE links.
  - Hovering the suppressed code itself shows a `🔕 Suppressed` card with the rule ID/name, concern, severity, escaped finding message, escaped reason, directive line reference, and CWE links.
- **Hard Privacy Invariant:** `fouine-lsp` links `fouine-cache` in **strict read-only
  remote mode** (`RemoteAccess::ReadOnly`). Uncommitted source code, ASTs, summaries, and
  findings **never** leave the developer's machine.

## Consequences

- Developers get `rust-analyzer`-speed live cross-file taint and Helm/Terraform feedback
  while typing, backed by CI's remote cache, without maintaining two separate IDE
  extensions per editor family.
