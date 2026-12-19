#![forbid(unsafe_code)]

//! Unified shebang, interpreter, shell dialect, and embedded-snippet span-mapping primitives.
//!
//! Shared across standalone frontends (`fouine-lang-shell`, `fouine-worker`, `fouine-lsp`) and
//! embedded script extractors (`fouine-iac` Dockerfile, GitHub Actions, GitLab CI) so language
//! and dialect classification lives in one place (`ADR-022`).

use serde::{Deserialize, Serialize};

use fouine_core::RepoPath;

use crate::{LanguageId, SourceSpan};

/// POSIX-family shell dialects recognized from shebangs, extensions, and host config.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ShellDialect {
    PosixSh,
    Dash,
    Ash,
    Bash,
    Zsh,
    Ksh,
}

impl ShellDialect {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::PosixSh => "sh",
            Self::Dash => "dash",
            Self::Ash => "ash",
            Self::Bash => "bash",
            Self::Zsh => "zsh",
            Self::Ksh => "ksh",
        }
    }

    /// True for strict POSIX shells where bashisms (`[[`, `source`, arrays, `<(...)`, `function`) fail.
    pub fn is_strict_posix(self) -> bool {
        matches!(self, Self::PosixSh | Self::Dash | Self::Ash)
    }

    /// True for dialects supporting `set -o pipefail`.
    pub fn supports_pipefail(self) -> bool {
        matches!(self, Self::Bash | Self::Zsh | Self::Ksh | Self::Ash)
    }
}

/// Resolved execution target for a standalone or embedded script.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EmbeddedScriptTarget {
    Shell {
        dialect: ShellDialect,
        explicit_dialect: bool,
        default_pipefail: bool,
    },
    Language(LanguageId),
    Unsupported(String),
}

impl EmbeddedScriptTarget {
    pub fn shell(dialect: ShellDialect, explicit_dialect: bool, default_pipefail: bool) -> Self {
        Self::Shell {
            dialect,
            explicit_dialect,
            default_pipefail,
        }
    }

    pub fn language_id(&self) -> Option<LanguageId> {
        match self {
            Self::Shell { .. } => Some(LanguageId::Shell),
            Self::Language(lang) => Some(*lang),
            Self::Unsupported(_) => None,
        }
    }
}

/// Byte-accurate mapping between a de-indented embedded snippet line and its host file span.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct EmbeddedLineMap {
    pub virtual_start: u32,
    pub virtual_end: u32,
    pub host_start: u32,
    pub host_end: u32,
}

/// Virtual sub-buffer extracted from a host file (Dockerfile, GitHub Actions, GitLab CI, etc.).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct EmbeddedSnippet {
    pub language: LanguageId,
    pub dialect: Option<ShellDialect>,
    pub virtual_source: String,
    pub line_map: Vec<EmbeddedLineMap>,
    pub fallback_host_span: SourceSpan,
}

impl EmbeddedSnippet {
    /// Builds a virtual script buffer from `(line_text, host_start_byte, host_end_byte)` entries.
    /// When `mask_gha_for_ast` is true, replaces `${{ ... }}` expressions with exact same-length
    /// valid identifiers so non-shell AST grammars parse cleanly with zero byte-offset drift.
    pub fn from_host_lines(
        language: LanguageId,
        dialect: Option<ShellDialect>,
        host_lines: &[(&str, u32, u32)],
        fallback_host_span: SourceSpan,
        mask_gha_for_ast: bool,
    ) -> Self {
        let mut virtual_source = String::new();
        let mut line_map = Vec::with_capacity(host_lines.len());
        for (idx, &(text, h_start, h_end)) in host_lines.iter().enumerate() {
            if idx > 0 {
                virtual_source.push('\n');
            }
            let v_start = u32::try_from(virtual_source.len()).unwrap_or(u32::MAX);
            virtual_source.push_str(text);
            let v_end = u32::try_from(virtual_source.len()).unwrap_or(u32::MAX);
            line_map.push(EmbeddedLineMap {
                virtual_start: v_start,
                virtual_end: v_end,
                host_start: h_start,
                host_end: h_end,
            });
        }
        if mask_gha_for_ast && virtual_source.contains("${{") {
            let mut masked = String::with_capacity(virtual_source.len());
            mask_gha_expressions_same_len(&virtual_source, &mut masked);
            virtual_source = masked;
        }
        Self {
            language,
            dialect,
            virtual_source,
            line_map,
            fallback_host_span,
        }
    }

    /// Creates a 1:1 identity snippet over an entire standalone script file.
    pub fn identity(language: LanguageId, dialect: Option<ShellDialect>, source: &str) -> Self {
        let len = u32::try_from(source.len()).unwrap_or(u32::MAX);
        Self {
            language,
            dialect,
            virtual_source: source.to_string(),
            line_map: vec![EmbeddedLineMap {
                virtual_start: 0,
                virtual_end: len,
                host_start: 0,
                host_end: len,
            }],
            fallback_host_span: SourceSpan::new(0, len),
        }
    }

    /// Maps a virtual byte offset back into the host file byte offset.
    pub fn map_byte(&self, vbyte: u32) -> u32 {
        if self.line_map.is_empty() {
            return self.fallback_host_span.start_byte;
        }
        let idx = self.line_map.partition_point(|seg| seg.virtual_end < vbyte);
        let seg = self
            .line_map
            .get(idx)
            .unwrap_or_else(|| self.line_map.last().expect("non-empty line_map"));
        if vbyte <= seg.virtual_start {
            seg.host_start
        } else {
            let delta = vbyte - seg.virtual_start;
            seg.host_start.saturating_add(delta).min(seg.host_end)
        }
    }

    /// Maps a virtual `SourceSpan` back into the host file `SourceSpan`.
    pub fn map_span(&self, vspan: SourceSpan) -> SourceSpan {
        if self.line_map.is_empty() {
            return self.fallback_host_span;
        }
        let start = self.map_byte(vspan.start_byte);
        let end = self.map_byte(vspan.end_byte).max(start);
        SourceSpan::new(start, end)
    }
}

/// Replaces every `${{ ... }}` occurrence with an exact same-length ASCII identifier,
/// preserving `\r`/`\n` bytes in multi-line expressions so byte and line offsets never drift.
pub fn mask_gha_expressions_same_len(input: &str, out: &mut String) {
    let mut rest = input;
    while let Some(pos) = rest.find("${{") {
        out.push_str(&rest[..pos]);
        let after = &rest[pos + 3..];
        let Some(end_rel) = after.find("}}") else {
            out.push_str(&rest[pos..]);
            return;
        };
        let total_len = 3 + end_rel + 2;
        let expr_full = &rest.as_bytes()[pos..pos + total_len];
        let expr = &after[..end_rel];
        let prefix = if expr.contains("github.event.") || expr.contains("github.head_ref") {
            b"__fouine_gha_untrusted_".as_slice()
        } else {
            b"__fouine_gha_expr_".as_slice()
        };
        let mut saw_newline = false;
        for (i, &b) in expr_full.iter().enumerate() {
            if b == b'\r' || b == b'\n' {
                out.push(b as char);
                if b == b'\n' {
                    saw_newline = true;
                }
            } else if saw_newline {
                out.push(' ');
            } else if i < prefix.len() {
                out.push(prefix[i] as char);
            } else {
                out.push('_');
            }
        }
        rest = &after[end_rel + 2..];
    }
    out.push_str(rest);
}

fn is_shell_ident_bytes(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && (b[0].is_ascii_alphabetic() || b[0] == b'_')
        && b[1..]
            .iter()
            .all(|c| c.is_ascii_alphanumeric() || *c == b'_')
}

fn extract_dotted_ref_token(s: &str, needle: &str) -> Option<String> {
    let pos = s.find(needle)?;
    let start = pos;
    let rest = &s[start..];
    let end = rest
        .bytes()
        .position(|b| !(b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'*' | b'-')))
        .unwrap_or(rest.len());
    Some(rest[..end].trim_end_matches('.').to_string())
}

/// Finds `${{ ... }}` expressions referencing `github.event.*` or `github.head_ref`,
/// including multi-line expressions. Returns `(start_byte, end_byte, redacted_ref_token)`
/// so literal operands (e.g. comparison tokens/secrets) are never leaked into diagnostics.
pub fn find_untrusted_gha_expressions(raw: &str) -> Vec<(usize, usize, String)> {
    let mut out = Vec::new();
    let mut offset = 0usize;
    while let Some(rel) = raw[offset..].find("${{") {
        let start = offset + rel;
        let after = start + 3;
        let Some(end_rel) = raw[after..].find("}}") else {
            break;
        };
        let end = after + end_rel + 2;
        let expr = raw[after..after + end_rel].trim();
        if let Some(tok) = extract_dotted_ref_token(expr, "github.event.")
            .or_else(|| extract_dotted_ref_token(expr, "github.head_ref"))
        {
            out.push((start, end, tok));
        }
        offset = end;
    }
    out
}

/// Finds `${{ ... env.VAR ... }}` references across single-line and multi-line expressions,
/// rejecting property chains such as `inputs.my_env.FOO` or `needs.job.outputs.env.FOO`.
pub fn find_gha_env_expressions(raw: &str) -> Vec<(usize, usize, String)> {
    let mut out = Vec::new();
    let mut offset = 0usize;
    while let Some(rel) = raw[offset..].find("${{") {
        let start = offset + rel;
        let after = start + 3;
        let Some(end_rel) = raw[after..].find("}}") else {
            break;
        };
        let end = after + end_rel + 2;
        let expr = raw[after..after + end_rel].trim();
        let mut rest = expr;
        while let Some(env_pos) = rest.find("env.") {
            let before_ok = env_pos == 0 || {
                let prev = rest.as_bytes()[env_pos - 1];
                !(prev.is_ascii_alphanumeric() || prev == b'_' || prev == b'.')
            };
            let ident_start = env_pos + 4;
            let ident_end = rest[ident_start..]
                .bytes()
                .position(|b| !(b.is_ascii_alphanumeric() || b == b'_'))
                .map_or(rest.len(), |p| ident_start + p);
            let var = &rest[ident_start..ident_end];
            if before_ok && is_shell_ident_bytes(var) {
                out.push((start, end, var.to_string()));
            }
            rest = &rest[ident_end..];
        }
        offset = end;
    }
    out
}

fn normalize_program_base(prog: &str) -> String {
    let trimmed = prog.trim().trim_matches(|c| c == '"' || c == '\'');
    let base = trimmed.rsplit(['/', '\\']).next().unwrap_or(trimmed);
    let lower = base.to_ascii_lowercase();
    lower.strip_suffix(".exe").unwrap_or(&lower).to_string()
}

/// Classifies an executable/interpreter name (e.g. `/usr/bin/python3.12`, `bash`, `pwsh.exe`).
pub fn classify_program_name(prog: &str) -> Option<EmbeddedScriptTarget> {
    let base = normalize_program_base(prog);
    if base.is_empty() {
        return None;
    }
    let target = match base.as_str() {
        "sh" => EmbeddedScriptTarget::shell(ShellDialect::PosixSh, true, false),
        "dash" => EmbeddedScriptTarget::shell(ShellDialect::Dash, true, false),
        "ash" | "busybox" => EmbeddedScriptTarget::shell(ShellDialect::Ash, true, false),
        "bash" => EmbeddedScriptTarget::shell(ShellDialect::Bash, true, false),
        "zsh" => EmbeddedScriptTarget::shell(ShellDialect::Zsh, true, false),
        "ksh" | "mksh" | "pdksh" => EmbeddedScriptTarget::shell(ShellDialect::Ksh, true, false),
        "python" | "python2" | "python3" | "pypy" | "pypy3" => {
            EmbeddedScriptTarget::Language(LanguageId::Python)
        }
        b if b.starts_with("python3.") || b.starts_with("python2.") => {
            EmbeddedScriptTarget::Language(LanguageId::Python)
        }
        "node" | "nodejs" | "deno" | "bun" | "ts-node" | "tsx" => {
            EmbeddedScriptTarget::Language(LanguageId::TypeScript)
        }
        "ruby" => EmbeddedScriptTarget::Language(LanguageId::Ruby),
        b if b.starts_with("ruby2.") || b.starts_with("ruby3.") => {
            EmbeddedScriptTarget::Language(LanguageId::Ruby)
        }
        "php" => EmbeddedScriptTarget::Language(LanguageId::Php),
        b if b.starts_with("php7") || b.starts_with("php8") => {
            EmbeddedScriptTarget::Language(LanguageId::Php)
        }
        "pwsh" | "powershell" | "cmd" | "perl" | "lua" | "awk" | "rscript" => {
            EmbeddedScriptTarget::Unsupported(base)
        }
        _ => return None,
    };
    Some(target)
}

fn tokens_enable_pipefail(tokens: &[&str]) -> bool {
    let mut i = 0usize;
    while i < tokens.len() {
        let tok = tokens[i];
        if tok == "-o" && tokens.get(i + 1) == Some(&"pipefail") {
            return true;
        }
        if tok.starts_with('-')
            && !tok.starts_with("--")
            && tok.contains('o')
            && tokens.get(i + 1) == Some(&"pipefail")
        {
            return true;
        }
        if tok.starts_with("--") && tok.ends_with("pipefail") {
            return true;
        }
        i += 1;
    }
    false
}

fn classify_command_tokens(tokens: &[&str]) -> Option<EmbeddedScriptTarget> {
    if tokens.is_empty() {
        return None;
    }
    let mut idx = 0usize;
    let first_base = normalize_program_base(tokens[0]);
    if first_base == "env" {
        idx = 1;
        while idx < tokens.len() {
            let t = tokens[idx];
            if t == "-S" || t == "--split-string" {
                idx += 1;
                continue;
            }
            if t == "-u" || t == "--unset" {
                idx += 2;
                continue;
            }
            if t == "-i" || t == "--ignore-environment" || t == "--" {
                idx += 1;
                continue;
            }
            if t.starts_with('-') {
                idx += 1;
                continue;
            }
            if t.contains('=') && !t.starts_with('=') {
                idx += 1;
                continue;
            }
            break;
        }
    }
    let prog = *tokens.get(idx)?;
    let mut target = classify_program_name(prog)?;
    if let EmbeddedScriptTarget::Shell {
        ref mut default_pipefail,
        ..
    } = target
    {
        *default_pipefail = tokens_enable_pipefail(&tokens[idx + 1..]);
    }
    Some(target)
}

/// Classifies a leading `#!` shebang line and returns `(target, line_end_byte_offset)`.
pub fn classify_shebang(source: &str) -> Option<(EmbeddedScriptTarget, usize)> {
    let rest = source.strip_prefix("#!")?;
    let line_end = source.find('\n').unwrap_or(source.len());
    let shebang_line = rest[..line_end.saturating_sub(2)]
        .trim_end_matches('\r')
        .trim();
    if shebang_line.is_empty() {
        return None;
    }
    let tokens: Vec<&str> = shebang_line.split_whitespace().collect();
    let target = classify_command_tokens(&tokens)?;
    Some((target, line_end))
}

/// Classifies a GitHub Actions `shell:` string or Dockerfile `SHELL [...]` instruction tokens.
pub fn classify_interpreter_spec(spec: &str) -> Option<EmbeddedScriptTarget> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return None;
    }
    let tokens: Vec<&str> =
        if let Some(inner) = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            inner
                .split(',')
                .map(|p| p.trim().trim_matches(|c| c == '"' || c == '\''))
                .filter(|p| !p.is_empty())
                .collect()
        } else {
            trimmed
                .split_whitespace()
                .map(|p| p.trim_matches(|c| c == '"' || c == '\''))
                .filter(|p| !p.is_empty())
                .collect()
        };
    classify_command_tokens(&tokens)
}

/// Classifies a script file extension without reading file contents.
pub fn classify_extension(ext: &str) -> Option<EmbeddedScriptTarget> {
    match ext.to_ascii_lowercase().as_str() {
        "sh" => Some(EmbeddedScriptTarget::shell(
            ShellDialect::PosixSh,
            false,
            false,
        )),
        "bash" => Some(EmbeddedScriptTarget::shell(ShellDialect::Bash, true, false)),
        "zsh" => Some(EmbeddedScriptTarget::shell(ShellDialect::Zsh, true, false)),
        "ksh" => Some(EmbeddedScriptTarget::shell(ShellDialect::Ksh, true, false)),
        "dash" => Some(EmbeddedScriptTarget::shell(ShellDialect::Dash, true, false)),
        "ash" => Some(EmbeddedScriptTarget::shell(ShellDialect::Ash, true, false)),
        "py" => Some(EmbeddedScriptTarget::Language(LanguageId::Python)),
        "ts" | "tsx" | "js" | "jsx" | "mjs" | "cjs" => {
            Some(EmbeddedScriptTarget::Language(LanguageId::TypeScript))
        }
        "rb" => Some(EmbeddedScriptTarget::Language(LanguageId::Ruby)),
        "php" | "phtml" => Some(EmbeddedScriptTarget::Language(LanguageId::Php)),
        _ => None,
    }
}

fn is_known_non_script_filename(fname: &str) -> bool {
    matches!(
        fname,
        "Dockerfile"
            | "Containerfile"
            | "Makefile"
            | "GNUmakefile"
            | "Jenkinsfile"
            | "Vagrantfile"
            | "Tiltfile"
            | "BUILD"
            | "BUILD.bazel"
            | "WORKSPACE"
            | "Chart.yaml"
            | ".env"
    ) || fname.starts_with("Dockerfile.")
        || fname.starts_with("Containerfile.")
        || fname.starts_with(".env.")
        || fname.ends_with(".Dockerfile")
}

/// Resolves a standalone repository script from optional leading `#!` shebang first,
/// falling back to the path extension. Non-script extensions (`.yaml`, `.tf`, `.java`, etc.)
/// and known config filenames (`Dockerfile`, `Makefile`, etc.) never trigger shebang sniffing.
pub fn resolve_standalone_script(
    path: &RepoPath,
    source_head: Option<&str>,
) -> Option<EmbeddedScriptTarget> {
    if is_known_non_script_filename(path.file_name()) {
        return None;
    }
    if let Some(ext) = path.extension() {
        let ext_target = classify_extension(ext)?;
        if let Some(src) = source_head
            && let Some((target, _)) = classify_shebang(src)
        {
            return Some(target);
        }
        return Some(ext_target);
    }
    source_head
        .and_then(classify_shebang)
        .map(|(target, _)| target)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shebang_and_interpreter_classification_handles_dialects_and_polyglot() {
        assert_eq!(
            classify_shebang("#!/bin/sh\necho hi\n").map(|(t, _)| t),
            Some(EmbeddedScriptTarget::shell(
                ShellDialect::PosixSh,
                true,
                false
            ))
        );
        assert_eq!(
            classify_shebang("#!/usr/bin/env -S bash -euo pipefail\necho hi\n").map(|(t, _)| t),
            Some(EmbeddedScriptTarget::shell(ShellDialect::Bash, true, true))
        );
        assert_eq!(
            classify_shebang("#!/bin/dash\necho hi\n").map(|(t, _)| t),
            Some(EmbeddedScriptTarget::shell(ShellDialect::Dash, true, false))
        );
        assert_eq!(
            classify_shebang("#!/usr/bin/env python3.12\nprint(1)\n").map(|(t, _)| t),
            Some(EmbeddedScriptTarget::Language(LanguageId::Python))
        );
        assert_eq!(
            classify_interpreter_spec("bash --noprofile --norc -eo pipefail {0}"),
            Some(EmbeddedScriptTarget::shell(ShellDialect::Bash, true, true))
        );
        assert_eq!(
            classify_interpreter_spec(r#"["python3", "-c"]"#),
            Some(EmbeddedScriptTarget::Language(LanguageId::Python))
        );
        assert_eq!(
            classify_interpreter_spec("pwsh"),
            Some(EmbeddedScriptTarget::Unsupported("pwsh".into()))
        );
    }

    #[test]
    fn embedded_snippet_maps_spans_and_masks_gha_with_zero_drift() {
        let line1 = "x = ${{ github.event.pull_request.title }}";
        let line2 = "eval(x)";
        let snippet = EmbeddedSnippet::from_host_lines(
            LanguageId::Python,
            None,
            &[(line1, 100, 100 + line1.len() as u32), (line2, 150, 157)],
            SourceSpan::new(90, 160),
            true,
        );
        let mapped_lines: Vec<&str> = snippet.virtual_source.split('\n').collect();
        assert_eq!(mapped_lines[0].len(), line1.len());
        assert!(mapped_lines[0].contains("__fouine_gha_untrusted_"));
        let v_eval_start = snippet.virtual_source.find("eval(x)").unwrap() as u32;
        assert_eq!(
            snippet.map_span(SourceSpan::new(v_eval_start, v_eval_start + 7)),
            SourceSpan::new(150, 157)
        );
    }

    #[test]
    fn multiline_masking_redaction_env_boundaries_and_non_script_routing() {
        let line1 = "x = ${{\n";
        let line2 = "  github.event.pull_request.title == 'MY_SECRET_TOKEN'\n";
        let line3 = "}}\n";
        let line4 = "eval(x)";
        let raw = format!("{line1}{line2}{line3}{line4}");
        let mut masked = String::with_capacity(raw.len());
        mask_gha_expressions_same_len(&raw, &mut masked);
        assert_eq!(masked.len(), raw.len());
        assert_eq!(
            masked.bytes().filter(|&b| b == b'\n').count(),
            raw.bytes().filter(|&b| b == b'\n').count()
        );
        assert!(masked.starts_with("x = __f"));
        assert!(masked.ends_with("eval(x)"));
        assert!(!masked.contains("MY_SECRET_TOKEN"));

        let untrusted = find_untrusted_gha_expressions(&raw);
        assert_eq!(untrusted.len(), 1);
        assert_eq!(untrusted[0].2, "github.event.pull_request.title");
        assert!(!untrusted[0].2.contains("MY_SECRET_TOKEN"));

        let env_refs = find_gha_env_expressions(
            "${{ inputs.my_env.FOO }} ${{ needs.a.outputs.env.BAR }} ${{ env.REAL_VAR }}",
        );
        assert_eq!(env_refs.len(), 1);
        assert_eq!(env_refs[0].2, "REAL_VAR");

        let shebang_comment = "#!/bin/sh\necho hi\n";
        assert_eq!(
            resolve_standalone_script(&RepoPath::new("ci.yaml").unwrap(), Some(shebang_comment)),
            None
        );
        assert_eq!(
            resolve_standalone_script(&RepoPath::new("Dockerfile").unwrap(), Some(shebang_comment)),
            None
        );
        assert!(
            resolve_standalone_script(
                &RepoPath::new("scripts/deploy").unwrap(),
                Some(shebang_comment)
            )
            .is_some()
        );
    }
}
