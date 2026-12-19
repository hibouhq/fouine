# ADR-022: Standalone `fouine-lang-shell` (`tree-sitter-bash`), Dialect Resolution, and Polyglot Embedded Scripts

## Status

Accepted and implemented (2026-12-19; updated to ship standalone `tree-sitter-bash`).

## Context

Fouine analyzes shell and scripting logic across three surfaces:

1. **Standalone scripts**: `.sh`, `.bash`, `.zsh`, `.ksh`, `.dash`, `.ash`, and extensionless scripts identified by a leading `#!` shebang.
2. **Embedded shell blocks**: GitHub Actions `run:`, GitLab CI `before_script:`/`script:`/`after_script:`, and Dockerfile `RUN` instructions (inline and heredoc).
3. **Polyglot embedded scripts**: Dockerfile `RUN <<'EOF'` / `COPY <<'EOF' /path/script.py` / `RUN python3 -c '...'` and GitHub Actions `shell: python` (plus `node`, `ruby`, `php`, and shebang-identified snippets).

Additionally, data and scope cross host→script boundaries: pre-`FROM` Dockerfile `ARG`s become out of scope after `FROM`; GitHub Actions `env:` entries carry untrusted `${{ github.event.* }}` taint and `$GITHUB_ENV` exports flow sequentially between steps; and POSIX bashisms depend on the resolved shell dialect (`sh`/`dash`/`ash` vs `bash`/`zsh`/`ksh`).

## Decision

1. **Centralize shebang, interpreter, shell dialect, and span-mapping primitives in `fouine-ir::script`.**
   - `ShellDialect` (`PosixSh`, `Dash`, `Ash`, `Bash`, `Zsh`, `Ksh`) and `EmbeddedScriptTarget` (`Shell`, `Language(LanguageId)`, `Unsupported(String)`) classify shebangs (`#!/usr/bin/env -S bash -euo pipefail`, `#!/bin/dash`, `#!/usr/bin/env python3.12`), GHA `shell:` specs, Dockerfile `SHELL [...]`, and extensions in one DRY module.
   - `EmbeddedSnippet` maps virtual script byte spans back to exact host byte spans in `Dockerfile`, `.github/workflows/*.yml`, and `.gitlab-ci.yml`. Non-shell snippets mask `${{ ... }}` expressions using exact same-length ASCII identifiers so `tree-sitter` parses cleanly with zero byte-offset drift.
2. **Ship standalone `fouine-lang-shell` using `tree-sitter-bash = "0.23"` (`MIT`, pure C grammar, zero extra crates).**
   - `ShellFrontend` handles standalone shell files and extensionless `#!` scripts in CLI and LSP.
   - `analyze_shell_with_context(&EmbeddedSnippet, &HostScriptContext, max_nodes)` is the single shared AST analyzer used by `ShellFrontend`, `fouine-iac::shell`, `fouine-iac::docker`, and `fouine-iac::ci`.
   - Emits declarative `ShellIssue` `ResourceNode`s (`dynamic_eval`, `host_tainted_command`, `undefined_variable`, `posix_bashism`) with zero hardcoded rule IDs.
   - Precision rule for GitHub Actions taint: inline `${{ github.event.* }}` in `run:` always triggers `host_tainted_command` (substituted before Bash quote parsing), whereas `env: VAR: ${{ github.event.* }}` only triggers when expanded unquoted or passed to `eval`/`sh -c`/`bash -c`; double-quoted `echo "$VAR"` remains clean.
3. **Evaluate embedded polyglot snippets through existing language frontends.**
   - `CompiledRulePack::evaluate_embedded_snippets` runs CST rules, dynamic taint, and intra-snippet FlowIR taint over extracted `EmbeddedSnippet`s and maps findings back to exact host lines.
   - First-party rules `H-SH-001` through `H-SH-005` live declaratively in `rules/shell/H-SH-security.yaml` with annotated fixtures (`H-SH-security.sh`, `H-SH-posix.dash`) and `docs/rule-inventory.md` entries.
   - `SHELL_ENGINE_FLOOR = "0.4.0"` prevents older engines from silently ignoring `LanguageId::Shell` rules.

## Consequences

- Zero duplicate shell lexer logic: `fouine-iac::shell::analyze_shell_script` delegates directly to `fouine-lang-shell::analyze_shell_with_context`.
- Windows runners (`runs-on: windows-*`) default to `Unsupported("pwsh")` so PowerShell scripts are never misparsed as Bash.
- Embedded Python, TypeScript/JS, Ruby, and PHP inside Dockerfiles and CI workflows reuse existing `H-PY-*`, `H-TS-*`, `H-RB-*`, and `H-PHP-*` CST and taint rules with exact host line diagnostics in CLI, SARIF, and LSP.
- Licensing: `tree-sitter-bash` is `MIT` and verified by `scripts/check_supply_chain.py`. GPL-3.0 `ShellCheck` remains excluded from bundled execution and unapproved comparisons.
