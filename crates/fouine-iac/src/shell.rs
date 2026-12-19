#![forbid(unsafe_code)]

//! Thin wrapper delegating embedded shell script analysis to the shared
//! `tree-sitter-bash` analyzer in `fouine-lang-shell` (`ADR-022`).

use fouine_ir::{EmbeddedSnippet, LanguageId, ShellDialect};
use fouine_lang_shell::{HostScriptContext, analyze_shell_with_context};

/// Extracted factual properties for an embedded shell script snippet.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ShellScriptFacts {
    /// True if a `curl`/`wget` command pipes directly into `sh`/`bash` (or `dash`/`ash`/`zsh`).
    pub has_curl_pipe_shell: bool,
    /// True if `eval` or `sh -c` is invoked with variable expansion or command substitution.
    pub has_unquoted_eval: bool,
    /// True if an untrusted GitHub Actions expression (`${{ github.event.* }}` or
    /// `${{ github.head_ref }}`) appears outside shell `#` comments.
    pub has_untrusted_gha_expr: bool,
    /// True if a multi-stage pipeline (`|`) appears without `set -o pipefail` or `set -euo pipefail`.
    pub has_pipeline_without_pipefail: bool,
    /// Number of non-empty top-level shell commands observed.
    pub command_count: usize,
}

/// Analyzes an embedded shell script snippet using `tree-sitter-bash` (`fouine-lang-shell`).
pub fn analyze_shell_script(script: &str) -> ShellScriptFacts {
    let snippet = EmbeddedSnippet::identity(LanguageId::Shell, Some(ShellDialect::Bash), script);
    let host = HostScriptContext {
        dialect: Some(ShellDialect::Bash),
        explicit_dialect: false,
        default_pipefail: false,
        ..Default::default()
    };
    let rep = analyze_shell_with_context(&snippet, &host, 0);
    ShellScriptFacts {
        has_curl_pipe_shell: rep.has_curl_pipe_shell,
        has_unquoted_eval: rep.has_unquoted_eval,
        has_untrusted_gha_expr: rep.has_untrusted_gha_expr,
        has_pipeline_without_pipefail: rep.has_pipeline_without_pipefail,
        command_count: rep.command_count,
    }
}
