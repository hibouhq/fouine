#![forbid(unsafe_code)]

use serde_json::Value;

use fouine_core::{
    ContentDigest, DetMap, DetSet, DiagnosticCode, FileId, FuelLimits, RepoPath, SuppressionPolicy,
    extract_suppressions,
};
use fouine_ir::{
    EmbeddedScriptTarget, EmbeddedSnippet, FileSpan, ImportScope, LanguageId, OriginSpan,
    ResourceEdge, ResourceNode, ShellDialect, SourceSpan, SpanTable, UnitFacts,
    script::{
        classify_extension, classify_interpreter_spec, classify_program_name, classify_shebang,
    },
};
use fouine_lang_shell::{HostScriptContext, analyze_shell_with_context};

const DOCKER_PREDEFINED_ARGS: &[&str] = &[
    "TARGETPLATFORM",
    "TARGETOS",
    "TARGETARCH",
    "TARGETVARIANT",
    "BUILDPLATFORM",
    "BUILDOS",
    "BUILDARCH",
    "BUILDVARIANT",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "FTP_PROXY",
    "NO_PROXY",
    "ALL_PROXY",
];

#[derive(Clone, Debug)]
struct DockerStage {
    name: String,
    base_image: String,
    from_span: SourceSpan,
    user: Option<String>,
    user_known: bool,
    user_span: Option<SourceSpan>,
    inherited_from: Option<String>,
    args: DetMap<String, String>,
    arg_spans: DetMap<String, SourceSpan>,
    envs: DetSet<String>,
    env_spans: DetMap<String, SourceSpan>,
    shell_target: EmbeddedScriptTarget,
    is_closed_scratch: bool,
}

#[derive(Clone, Debug)]
struct HeredocBlock<'a> {
    dest_hint: Option<String>,
    lines: Vec<(&'a str, u32, u32)>,
}

#[derive(Clone, Debug)]
struct DockerInstruction<'a> {
    logical: String,
    span: SourceSpan,
    raw_lines: Vec<(&'a str, u32, u32)>,
    escape_is_backslash: bool,
    heredocs: Vec<HeredocBlock<'a>>,
}

fn expand_docker_args(input: &str, scope: &DetMap<String, String>) -> String {
    // Never materialize credential-like arguments in USER or FROM facts.
    let sensitive = |key: &str| {
        let key = key.to_ascii_uppercase();
        [
            "PASSWORD",
            "TOKEN",
            "SECRET",
            "PRIVATE_KEY",
            "API_KEY",
            "APIKEY",
            "CREDENTIAL",
            "PASSWD",
        ]
        .iter()
        .any(|name| key.contains(name))
    };
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if out.len() > 65536 {
            return "$UNRESOLVED".into();
        }
        if bytes[i] == b'$' {
            if bytes.get(i + 1) == Some(&b'{')
                && let Some(rel_end) = input[i + 2..].find('}')
            {
                let expr = &input[i + 2..i + 2 + rel_end];
                let (var, default) = expr
                    .split_once(":-")
                    .or_else(|| expr.split_once('-'))
                    .map_or((expr, None), |(v, d)| (v, Some(d)));
                if sensitive(var) {
                    return "$REDACTED".into();
                }
                if let Some(val) = scope.get(var) {
                    if val.is_empty()
                        && expr.contains(":-")
                        && let Some(d) = default
                    {
                        out.push_str(d);
                    } else {
                        out.push_str(val);
                    }
                } else if let Some(d) = default {
                    out.push_str(d);
                } else {
                    out.push_str(&input[i..i + 3 + rel_end]);
                }
                i += 3 + rel_end;
                continue;
            }
            let start = i + 1;
            let mut end = start;
            while end < bytes.len() && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_') {
                end += 1;
            }
            if end > start {
                let var = &input[start..end];
                if sensitive(var) {
                    return "$REDACTED".into();
                }
                if let Some(val) = scope.get(var) {
                    out.push_str(val);
                } else {
                    out.push_str(&input[i..end]);
                }
                i = end;
                continue;
            }
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    if out.len() > 65536 {
        return "$UNRESOLVED".into();
    }
    out
}

/// Compute facts while the value is borrowed. Never store RHS text in the graph.
fn is_valid_docker_var_key(key: &str) -> bool {
    !key.is_empty()
        && key
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.' | b'-'))
}

fn scan_docker_value_end(rhs: &str, escape: char) -> usize {
    let mut quote = None;
    let mut escaped = false;
    for (i, c) in rhs.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if c == escape && quote != Some('\'') {
            escaped = true;
            continue;
        }
        if quote == Some(c) {
            quote = None;
        } else if quote.is_none() {
            if matches!(c, '"' | '\'') {
                quote = Some(c);
            } else if c.is_whitespace() {
                return i;
            }
        }
    }
    rhs.len()
}

fn parse_arg_decls(raw: &str, escape: char) -> Vec<(String, Option<String>)> {
    let mut decls = Vec::new();
    let mut rest = raw.trim();
    while !rest.is_empty() {
        let key_end = rest
            .find(|c: char| c == '=' || c.is_whitespace())
            .unwrap_or(rest.len());
        let key = &rest[..key_end];
        if !is_valid_docker_var_key(key) {
            break;
        }
        if let Some(rhs) = rest[key_end..].strip_prefix('=') {
            let end = scan_docker_value_end(rhs, escape);
            let val = unquote_docker_token(&rhs[..end]).to_owned();
            decls.push((key.to_owned(), Some(val)));
            rest = rhs[end..].trim_start();
        } else {
            decls.push((key.to_owned(), None));
            rest = rest[key_end..].trim_start();
        }
    }
    decls
}

fn instruction_args(
    instr: &str,
    raw: &str,
    escape_is_backslash: bool,
    mut record: impl FnMut(&str),
) -> (String, bool) {
    let escape = if escape_is_backslash { '\\' } else { '`' };
    if !matches!(instr, "ARG" | "ENV") {
        return (raw.to_owned(), false);
    }
    fn disables_tls(key: &str, value: &str) -> bool {
        let v = unquote_docker_token(value.trim());
        match key {
            "NODE_TLS_REJECT_UNAUTHORIZED" | "PYTHONHTTPSVERIFY" => v == "0",
            "GIT_SSL_NO_VERIFY" => v == "1" || v.eq_ignore_ascii_case("true"),
            _ => false,
        }
    }
    let mut rest = raw.trim();
    let mut keys = Vec::new();
    let mut disabled = false;
    while !rest.is_empty() {
        let key_end = rest
            .find(|c: char| c == '=' || c.is_whitespace())
            .unwrap_or(rest.len());
        let key = &rest[..key_end];
        if !is_valid_docker_var_key(key) {
            break;
        }
        let Some(rhs) = rest[key_end..].strip_prefix('=') else {
            // In legacy ENV syntax the entire remainder is one value, even with '='.
            if instr == "ENV" && keys.is_empty() {
                record(key);
                disabled = disables_tls(key, &rest[key_end..]);
                keys.push(format!("{key}=<redacted>"));
            } else if instr == "ARG" {
                keys.push(key.to_owned());
                rest = rest[key_end..].trim_start();
                continue;
            }
            break;
        };
        let end = scan_docker_value_end(rhs, escape);
        record(key);
        disabled |= disables_tls(key, &rhs[..end]);
        keys.push(format!("{key}=<redacted>"));
        rest = rhs[end..].trim_start();
    }
    (keys.join(" "), disabled)
}

fn copy_has_sensitive_host_source(instr: &str, rest: &[&str]) -> bool {
    if !matches!(instr, "COPY" | "ADD") || rest.iter().any(|t| t.starts_with("--from=")) {
        return false;
    }
    let operands: Vec<String> = rest
        .iter()
        .filter(|t| !t.starts_with("--"))
        .map(|t| {
            t.trim_matches(|c: char| matches!(c, '[' | ']' | ',' | '"' | '\''))
                .to_string()
        })
        .filter(|s| !s.is_empty())
        .collect();
    if operands.len() < 2 {
        return false;
    }
    operands[..operands.len() - 1].iter().any(|src| {
        let base = src
            .trim_end_matches('/')
            .rsplit('/')
            .next()
            .unwrap_or("")
            .to_ascii_lowercase();
        matches!(
            base.as_str(),
            ".env"
                | ".env.local"
                | ".env.production"
                | ".git"
                | "id_rsa"
                | "id_dsa"
                | "id_ecdsa"
                | "id_ed25519"
                | ".npmrc"
                | ".pypirc"
                | ".netrc"
        ) || base.ends_with(".pem")
            || base.ends_with(".key")
            || base.ends_with(".p12")
            || base.ends_with(".pfx")
    })
}

fn run_pip_missing_no_cache(raw: &str, stage_envs: Option<&DetSet<String>>) -> bool {
    if stage_envs.is_some_and(|e| e.contains("PIP_NO_CACHE_DIR"))
        || raw.contains("--no-cache-dir")
        || raw.contains("PIP_NO_CACHE_DIR=")
        || raw.contains("--mount=type=cache")
    {
        return false;
    }
    let toks: Vec<&str> = raw
        .split(|c: char| c.is_ascii_whitespace() || matches!(c, ';' | '&' | '|'))
        .filter(|s| !s.is_empty())
        .collect();
    toks.windows(2).any(|w| {
        matches!(w[0].rsplit('/').next().unwrap_or(w[0]), "pip" | "pip3") && w[1] == "install"
    })
}

fn run_apk_missing_no_cache(raw: &str) -> bool {
    if raw.contains("--no-cache")
        || raw.contains("--mount=type=cache")
        || raw.contains("/var/cache/apk")
    {
        return false;
    }
    for segment in raw.split([';', '&', '|']) {
        let mut toks = segment.split_whitespace();
        if toks.any(|t| t.rsplit('/').next().unwrap_or(t) == "apk") {
            let mut saw_apk = false;
            for t in segment.split_whitespace() {
                if !saw_apk {
                    if t.rsplit('/').next().unwrap_or(t) == "apk" {
                        saw_apk = true;
                    }
                    continue;
                }
                if t == "add" {
                    return true;
                }
                if !t.starts_with('-') {
                    break;
                }
            }
        }
    }
    false
}

/// Strip matching surrounding quotes from a Dockerfile scalar token (e.g. `USER "0"`).
fn unquote_docker_token(raw: &str) -> &str {
    raw.strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .or_else(|| raw.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')))
        .unwrap_or(raw)
}

/// Extract a trailing heredoc delimiter from `<<EOF`, `<<-EOF`, `<<'EOF'`, or `<<"EOF"`.
fn detect_heredoc_delim(logical_line: &str) -> Option<String> {
    let mut rest = logical_line;
    while let Some(pos) = rest.find("<<") {
        let after = &rest[pos + 2..];
        let after = after.strip_prefix('-').unwrap_or(after);
        let after = after.trim_start();
        let (delim, _) = if let Some(q) = after.strip_prefix('\'') {
            let end = q.find('\'')?;
            (&q[..end], &q[end + 1..])
        } else if let Some(q) = after.strip_prefix('"') {
            let end = q.find('"')?;
            (&q[..end], &q[end + 1..])
        } else {
            let end = after
                .find(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                .unwrap_or(after.len());
            (&after[..end], &after[end..])
        };
        if !delim.is_empty()
            && delim
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_')
        {
            return Some(delim.to_string());
        }
        rest = &rest[pos + 2..];
    }
    None
}

/// Collect logical Dockerfile instructions, honoring optional `# escape=` header,
/// joining line continuations, skipping embedded comments, and capturing heredoc bodies
/// with exact host byte offsets for polyglot embedded script analysis (`ADR-022`).
fn collect_dockerfile_instructions(src: &str) -> Vec<DockerInstruction<'_>> {
    let mut out = Vec::new();
    let mut escape_char = b'\\';
    let mut saw_instruction = false;
    let mut offset = 0usize;
    let lines: Vec<&str> = src.split_inclusive('\n').collect();
    let mut i = 0usize;

    while i < lines.len() {
        let raw_line = lines[i];
        let line_start = offset;
        let line_len = raw_line.len();
        offset += line_len;
        i += 1;

        let content = raw_line.trim_end_matches(['\r', '\n']);
        let trimmed = content.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.starts_with('#') {
            if !saw_instruction
                && let Some(rest) = trimmed.strip_prefix('#').map(str::trim_start)
                && let Some((k, v)) = rest.split_once('=')
                && k.trim().eq_ignore_ascii_case("escape")
            {
                let v = v.trim();
                if v == "`" {
                    escape_char = b'`';
                } else if v == "\\" {
                    escape_char = b'\\';
                }
            }
            continue;
        }
        saw_instruction = true;

        let mut logical = String::new();
        let mut cur_content = content;
        let mut span_end = line_start + content.len();
        let mut raw_lines = vec![(
            content,
            line_start as u32,
            (line_start + content.len()) as u32,
        )];
        loop {
            let trimmed_end = cur_content.trim_end();
            let esc_bytes = trimmed_end.as_bytes();
            let mut trailing_escapes = 0usize;
            for &b in esc_bytes.iter().rev() {
                if b == escape_char {
                    trailing_escapes += 1;
                } else {
                    break;
                }
            }
            let has_continuation = trailing_escapes % 2 == 1;
            if has_continuation {
                logical.push_str(&trimmed_end[..trimmed_end.len() - 1]);
                logical.push(' ');
                let mut found_next = false;
                while i < lines.len() {
                    let next_raw = lines[i];
                    let next_start = offset;
                    offset += next_raw.len();
                    i += 1;
                    let next_content = next_raw.trim_end_matches(['\r', '\n']);
                    raw_lines.push((
                        next_content,
                        next_start as u32,
                        (next_start + next_content.len()) as u32,
                    ));
                    let next_trimmed = next_content.trim();
                    if next_trimmed.is_empty() || next_trimmed.starts_with('#') {
                        continue;
                    }
                    cur_content = next_trimmed;
                    span_end = next_start + next_content.len();
                    found_next = true;
                    break;
                }
                if !found_next {
                    break;
                }
            } else {
                logical.push_str(cur_content.trim());
                break;
            }
        }

        let upper_head = logical
            .split_whitespace()
            .next()
            .unwrap_or("")
            .to_ascii_uppercase();
        let mut heredocs = Vec::new();
        if matches!(upper_head.as_str(), "RUN" | "COPY" | "ADD")
            && let Some(delim) = detect_heredoc_delim(&logical)
        {
            let dest_hint = if matches!(upper_head.as_str(), "COPY" | "ADD") {
                logical
                    .split_whitespace()
                    .rev()
                    .find(|tok| !tok.starts_with("--") && !tok.contains("<<"))
                    .map(unquote_docker_token)
                    .map(String::from)
            } else {
                None
            };
            let mut body_lines = Vec::new();
            while i < lines.len() {
                let body_raw = lines[i];
                let bstart = offset;
                offset += body_raw.len();
                i += 1;
                let bcontent = body_raw.trim_end_matches(['\r', '\n']);
                if bcontent.trim() == delim {
                    break;
                }
                body_lines.push((bcontent, bstart as u32, (bstart + bcontent.len()) as u32));
            }
            if !body_lines.is_empty() {
                heredocs.push(HeredocBlock {
                    dest_hint,
                    lines: body_lines,
                });
            }
        }

        out.push(DockerInstruction {
            logical,
            span: SourceSpan::new(line_start as u32, span_end as u32),
            raw_lines,
            escape_is_backslash: escape_char == b'\\',
            heredocs,
        });
    }
    out
}

/// Detects `python3 -c '...'`, `node -e "..."`, `ruby -e '...'`, `php -r '...'`, or `bash -c '...'`
/// on a single-line `RUN` body and returns `(target, quoted_inner_text, host_start, host_end)`.
fn extract_inline_interpreter_code<'a>(
    src: &'a str,
    run_span: SourceSpan,
    raw_args: &str,
) -> Option<(EmbeddedScriptTarget, &'a str, u32, u32)> {
    let span_text = src.get(run_span.start_byte as usize..run_span.end_byte as usize)?;
    if span_text.contains('\n') {
        return None;
    }
    let after_run_rel = span_text.find(raw_args.trim_start())?;
    let body = &span_text[after_run_rel..];
    let body_host_start = run_span.start_byte + after_run_rel as u32;

    let mut pos = 0usize;
    let bytes = body.as_bytes();
    let read_token = |p: &mut usize| -> Option<(&str, usize, usize)> {
        while *p < bytes.len() && bytes[*p].is_ascii_whitespace() {
            *p += 1;
        }
        if *p >= bytes.len() {
            return None;
        }
        let s = *p;
        if matches!(bytes[*p], b'\'' | b'"') {
            let q = bytes[*p];
            *p += 1;
            let mut esc = false;
            while *p < bytes.len() {
                if esc {
                    esc = false;
                    *p += 1;
                    continue;
                }
                if bytes[*p] == b'\\' && q == b'"' {
                    esc = true;
                    *p += 1;
                    continue;
                }
                if bytes[*p] == q {
                    *p += 1;
                    break;
                }
                *p += 1;
            }
            Some((&body[s..*p], s, *p))
        } else {
            while *p < bytes.len() && !bytes[*p].is_ascii_whitespace() {
                *p += 1;
            }
            Some((&body[s..*p], s, *p))
        }
    };

    let (prog_tok, _, _) = read_token(&mut pos)?;
    let target = classify_program_name(prog_tok)?;
    let flag_wanted = match target {
        EmbeddedScriptTarget::Language(LanguageId::Python) => "-c",
        EmbeddedScriptTarget::Language(LanguageId::TypeScript) => "-e",
        EmbeddedScriptTarget::Language(LanguageId::Ruby) => "-e",
        EmbeddedScriptTarget::Language(LanguageId::Php) => "-r",
        EmbeddedScriptTarget::Shell { .. } => "-c",
        _ => return None,
    };
    while let Some((tok, _, _)) = read_token(&mut pos) {
        if tok == flag_wanted {
            let (code_tok, cs, ce) = read_token(&mut pos)?;
            if code_tok.len() >= 2
                && ((code_tok.starts_with('\'') && code_tok.ends_with('\''))
                    || (code_tok.starts_with('"') && code_tok.ends_with('"')))
            {
                let inner_s = body_host_start + cs as u32 + 1;
                let inner_e = body_host_start + ce as u32 - 1;
                let inner = src.get(inner_s as usize..inner_e as usize)?;
                return Some((target, inner, inner_s, inner_e));
            }
            return None;
        }
        if !tok.starts_with('-') {
            return None;
        }
    }
    None
}

fn build_docker_host_context(
    path: &RepoPath,
    stage: Option<&DockerStage>,
    global_args: &DetMap<String, String>,
    global_arg_spans: &DetMap<String, SourceSpan>,
    all_stages: &[DockerStage],
    stage_idx: Option<usize>,
    target: &EmbeddedScriptTarget,
) -> HostScriptContext {
    let mut defined_env: DetSet<String> = DOCKER_PREDEFINED_ARGS
        .iter()
        .map(|s| (*s).to_string())
        .collect();
    if let Some(st) = stage {
        defined_env.extend(st.args.keys().cloned());
        defined_env.extend(st.envs.iter().cloned());
    }
    let mut out_of_scope_vars: DetMap<String, (String, Option<FileSpan>)> = DetMap::new();
    let stage_name = stage.map_or("global", |s| s.name.as_str());
    for k in global_args.keys() {
        if !defined_env.contains(k) {
            let origin = global_arg_spans.get(k).map(|&span| FileSpan {
                path: path.clone(),
                span,
            });
            out_of_scope_vars.insert(
                k.clone(),
                (
                    format!(
                        "Pre-FROM ARG `{k}` is out of scope in stage `{stage_name}`; re-declare `ARG {k}` after FROM"
                    ),
                    origin,
                ),
            );
        }
    }
    for (idx, other) in all_stages.iter().enumerate() {
        if Some(idx) == stage_idx {
            continue;
        }
        for k in other.args.keys() {
            if !defined_env.contains(k) && !out_of_scope_vars.contains_key(k) {
                let origin = other.arg_spans.get(k).map(|&span| FileSpan {
                    path: path.clone(),
                    span,
                });
                out_of_scope_vars.insert(
                    k.clone(),
                    (
                        format!(
                            "ARG `{k}` is scoped to stage `{}` and not defined in stage `{stage_name}`",
                            other.name
                        ),
                        origin,
                    ),
                );
            }
        }
        for k in &other.envs {
            if !defined_env.contains(k) && !out_of_scope_vars.contains_key(k) {
                let origin = other.env_spans.get(k).map(|&span| FileSpan {
                    path: path.clone(),
                    span,
                });
                out_of_scope_vars.insert(
                    k.clone(),
                    (
                        format!(
                            "ENV `{k}` is scoped to stage `{}` and not defined in stage `{stage_name}`",
                            other.name
                        ),
                        origin,
                    ),
                );
            }
        }
    }
    let (dialect, explicit_dialect, default_pipefail) = match target {
        EmbeddedScriptTarget::Shell {
            dialect,
            explicit_dialect,
            default_pipefail,
        } => (Some(*dialect), *explicit_dialect, *default_pipefail),
        _ => (None, false, false),
    };
    HostScriptContext {
        host_path: Some(path.clone()),
        dialect,
        explicit_dialect,
        default_pipefail,
        closed_host_env: stage.is_some_and(|s| s.is_closed_scratch),
        defined_env,
        allowed_env_prefixes: Vec::new(),
        out_of_scope_vars,
        tainted_env: DetMap::new(),
    }
}

fn default_docker_shell_target() -> EmbeddedScriptTarget {
    EmbeddedScriptTarget::shell(ShellDialect::PosixSh, true, false)
}

fn resolve_run_head_interpreter(head: &str) -> Option<EmbeddedScriptTarget> {
    let trimmed = head.trim_start();
    let mut toks = trimmed.split_whitespace();
    let first = toks.next()?;
    if first.starts_with("--") {
        // Skip RUN flags like `--mount=...`, `--network=...`.
        for t in toks {
            if t.starts_with("--") || t.contains("<<") {
                continue;
            }
            return classify_program_name(t);
        }
        return None;
    }
    classify_program_name(first)
}

fn strip_leading_shebang_line<'a>(lines: &'a [(&'a str, u32, u32)]) -> &'a [(&'a str, u32, u32)] {
    if lines
        .first()
        .is_some_and(|(t, _, _)| t.trim_start().starts_with("#!"))
    {
        &lines[1..]
    } else {
        lines
    }
}

/// Multi-stage Dockerfile / Containerfile DAG extractor (`ADR-008 §4`, `ADR-014`):
/// Extracts `DockerStage` and `DockerInstruction` `ResourceNode`s with zero hardcoded rule IDs.
pub fn analyze_dockerfile(
    path: &RepoPath,
    src: &str,
    known_rule_ids: Option<&DetSet<String>>,
) -> UnitFacts {
    analyze_dockerfile_with_limits(path, src, FuelLimits::default(), known_rule_ids)
}

pub fn analyze_dockerfile_with_limits(
    path: &RepoPath,
    src: &str,
    limits: FuelLimits,
    known_rule_ids: Option<&DetSet<String>>,
) -> UnitFacts {
    let empty_args = DetMap::new();
    analyze_dockerfile_for_target(path, src, None, &empty_args, None, limits, known_rule_ids)
}

/// Target-aware Dockerfile / Containerfile analysis resolving global vs stage `ARG` scope,
/// `USER` inheritance vs unknown external bases, `COPY --from` edges, selected target stage,
/// and intermediate-stage instructions (`ADR-018`, `ADR-021`).
pub fn analyze_dockerfile_for_target(
    path: &RepoPath,
    src: &str,
    target_stage: Option<&str>,
    build_args: &DetMap<String, String>,
    platform: Option<&str>,
    limits: FuelLimits,
    known_rule_ids: Option<&DetSet<String>>,
) -> UnitFacts {
    analyze_dockerfile_for_target_with_snippets(
        path,
        src,
        target_stage,
        build_args,
        platform,
        limits,
        known_rule_ids,
    )
    .0
}

/// Target-aware Dockerfile analysis that also returns embedded shell and polyglot script snippets
/// (`RUN <<EOF`, `COPY <<EOF /path.py`, `RUN python3 -c '...'`, etc.) with exact host spans (`ADR-022`).
pub fn analyze_dockerfile_for_target_with_snippets(
    path: &RepoPath,
    src: &str,
    target_stage: Option<&str>,
    build_args: &DetMap<String, String>,
    platform: Option<&str>,
    limits: FuelLimits,
    known_rule_ids: Option<&DetSet<String>>,
) -> (UnitFacts, Vec<EmbeddedSnippet>) {
    let sup = extract_suppressions(src, known_rule_ids, SuppressionPolicy::RequireJustification);
    let mut unit = UnitFacts {
        file_id: FileId::from_path(path),
        path: path.clone(),
        language: LanguageId::Dockerfile,
        content_digest: ContentDigest::hash("fouine.src.v1", &[src.as_bytes()]),
        declarations: Vec::new(),
        imports: ImportScope::default(),
        callables: DetMap::new(),
        resources: Vec::new(),
        suppressions: sup.records,
        invalid_suppression_lines: sup
            .invalid_notices
            .into_iter()
            .map(|n| (n.line, n.message))
            .collect(),
        ast_findings: Vec::new(),
        spans: SpanTable::default(),
        skipped: None,
        boundary_notices: Vec::new(),
    };

    let mut global_args: DetMap<String, String> = DetMap::new();
    let mut global_arg_spans: DetMap<String, SourceSpan> = DetMap::new();
    let mut stages: Vec<DockerStage> = Vec::new();
    let mut aliases: DetMap<String, usize> = DetMap::new();
    let mut snippets: Vec<EmbeddedSnippet> = Vec::new();
    struct PendingShellCheck<'a> {
        res_idx: usize,
        stage_idx_opt: Option<usize>,
        stage_shell: EmbeddedScriptTarget,
        raw_joined: String,
        span: SourceSpan,
        raw_lines: Vec<(&'a str, u32, u32)>,
        escape_is_backslash: bool,
        heredocs: Vec<HeredocBlock<'a>>,
    }
    let mut pending_shell_checks: Vec<PendingShellCheck<'_>> = Vec::new();
    let mut instr_ordinal = 0usize;
    let mut truncated = false;
    let mut instr_stage_idx: Vec<(usize, usize)> = Vec::new();

    for DockerInstruction {
        logical: line,
        span,
        raw_lines,
        escape_is_backslash,
        heredocs,
    } in collect_dockerfile_instructions(src)
    {
        let mut parts = line.split_whitespace();
        let Some(instr_raw) = parts.next() else {
            continue;
        };
        let instr = instr_raw.to_ascii_uppercase();
        let rest: Vec<&str> = parts.collect();

        match instr.as_str() {
            "FROM" => {
                let mut idx = 0;
                while idx < rest.len() && rest[idx].starts_with("--") {
                    idx += 1;
                }
                let raw_base = rest.get(idx).copied().unwrap_or("");
                if stages.len() + unit.resources.len() >= limits.max_graph_nodes {
                    truncated = true;
                    break;
                }
                let base_image = expand_docker_args(raw_base, &global_args);
                let base_lower = base_image.to_ascii_lowercase();
                let explicit_alias = if rest
                    .get(idx + 1)
                    .is_some_and(|word| word.eq_ignore_ascii_case("AS"))
                {
                    rest.get(idx + 2).copied()
                } else {
                    None
                };
                // Guard against self-referential alias (`FROM foo AS foo`).
                let is_self_alias =
                    explicit_alias.is_some_and(|alias| alias.to_ascii_lowercase() == base_lower);
                let parent_idx = if is_self_alias {
                    None
                } else {
                    aliases.get(&base_lower).copied()
                };
                let (
                    inherited_user,
                    inherited_user_known,
                    inherited_from,
                    inherited_envs,
                    inherited_env_spans,
                    inherited_shell,
                    inherited_scratch,
                ) = match parent_idx {
                    Some(index) => (
                        stages[index].user.clone(),
                        stages[index].user_known,
                        Some(stages[index].name.clone()),
                        stages[index].envs.clone(),
                        stages[index].env_spans.clone(),
                        stages[index].shell_target.clone(),
                        stages[index].is_closed_scratch,
                    ),
                    None => (
                        None,
                        false,
                        None,
                        DetSet::new(),
                        DetMap::new(),
                        default_docker_shell_target(),
                        base_lower == "scratch",
                    ),
                };
                // Only explicit aliases participate in FROM resolution.
                let stage_name = if let Some(alias) = explicit_alias {
                    aliases.insert(alias.to_ascii_lowercase(), stages.len());
                    alias.to_string()
                } else {
                    format!("stage_{}", stages.len())
                };
                stages.push(DockerStage {
                    name: stage_name,
                    base_image,
                    from_span: span,
                    user: inherited_user,
                    user_known: inherited_user_known,
                    user_span: parent_idx.and_then(|i| stages[i].user_span),
                    inherited_from,
                    args: DetMap::new(),
                    arg_spans: DetMap::new(),
                    envs: inherited_envs,
                    env_spans: inherited_env_spans,
                    shell_target: inherited_shell,
                    is_closed_scratch: inherited_scratch,
                });
            }
            "ARG" => {
                let raw = rest.join(" ");
                let escape = if escape_is_backslash { '\\' } else { '`' };
                for (key, default_val) in parse_arg_decls(&raw, escape) {
                    let effective = if let Some(val) = default_val {
                        build_args.get(&key).cloned().unwrap_or(val)
                    } else if stages.is_empty() {
                        build_args.get(&key).cloned().unwrap_or_default()
                    } else {
                        build_args
                            .get(&key)
                            .cloned()
                            .or_else(|| global_args.get(&key).cloned())
                            .unwrap_or_default()
                    };
                    if let Some(cur) = stages.last_mut() {
                        cur.args.insert(key.clone(), effective);
                        cur.arg_spans.insert(key, span);
                    } else {
                        global_args.insert(key.clone(), effective);
                        global_arg_spans.insert(key, span);
                    }
                }
                if stages.len() + unit.resources.len() >= limits.max_graph_nodes {
                    truncated = true;
                    continue;
                }
                let (stage_label, stage_idx_opt) = if let Some(cur) = stages.last() {
                    (cur.name.clone(), Some(stages.len() - 1))
                } else {
                    ("0".into(), None)
                };
                let mut attrs = DetMap::new();
                attrs.insert("instruction".into(), instr.clone());
                let (safe_args, tls_disabled) =
                    instruction_args(&instr, &raw, escape_is_backslash, |_| {});
                attrs.insert("args".into(), safe_args);
                attrs.insert("stage".into(), stage_label.clone());
                if tls_disabled {
                    attrs.insert("tls_verification_disabled".into(), "true".into());
                }
                instr_ordinal += 1;
                let res_idx = unit.resources.len();
                unit.resources.push(ResourceNode {
                    id: format!("stage:{stage_label}:{instr}:{instr_ordinal}"),
                    kind: "DockerInstruction".into(),
                    name: format!("{instr}:{instr_ordinal}"),
                    namespace: None,
                    deployment_unit: Some(path.as_str().to_string()),
                    attributes: attrs,
                    attribute_origins: DetMap::new(),
                    labels: DetMap::new(),
                    edges: Vec::new(),
                    origin: Some(OriginSpan {
                        template_span: FileSpan {
                            path: path.clone(),
                            span,
                        },
                        value_origin: None,
                        helper_chain: Vec::new(),
                    }),
                });
                if let Some(si) = stage_idx_opt {
                    instr_stage_idx.push((res_idx, si));
                }
            }
            "USER" => {
                if let Some(u) = rest.first()
                    && let Some(cur) = stages.last_mut()
                {
                    let expanded = expand_docker_args(unquote_docker_token(u), &cur.args);
                    let known = !expanded.is_empty() && !expanded.contains('$');
                    cur.user_span = Some(span);
                    cur.user = Some(expanded);
                    cur.user_known = known;
                }
            }
            "SHELL" => {
                let raw = rest.join(" ");
                if let Some(cur) = stages.last_mut()
                    && let Some(target) = classify_interpreter_spec(&raw)
                {
                    cur.shell_target = target;
                }
                if stages.len() + unit.resources.len() >= limits.max_graph_nodes {
                    truncated = true;
                    continue;
                }
                let (stage_label, stage_idx_opt) = if let Some(cur) = stages.last() {
                    (cur.name.clone(), Some(stages.len() - 1))
                } else {
                    ("0".into(), None)
                };
                let mut attrs = DetMap::new();
                attrs.insert("instruction".into(), instr.clone());
                attrs.insert("args".into(), raw);
                attrs.insert("stage".into(), stage_label.clone());
                instr_ordinal += 1;
                let res_idx = unit.resources.len();
                unit.resources.push(ResourceNode {
                    id: format!("stage:{stage_label}:{instr}:{instr_ordinal}"),
                    kind: "DockerInstruction".into(),
                    name: format!("{instr}:{instr_ordinal}"),
                    namespace: None,
                    deployment_unit: Some(path.as_str().to_string()),
                    attributes: attrs,
                    attribute_origins: DetMap::new(),
                    labels: DetMap::new(),
                    edges: Vec::new(),
                    origin: Some(OriginSpan {
                        template_span: FileSpan {
                            path: path.clone(),
                            span,
                        },
                        value_origin: None,
                        helper_chain: Vec::new(),
                    }),
                });
                if let Some(si) = stage_idx_opt {
                    instr_stage_idx.push((res_idx, si));
                }
            }
            _ => {
                if stages.len() + unit.resources.len() >= limits.max_graph_nodes {
                    truncated = true;
                    continue;
                }
                let raw_joined = rest.join(" ");
                let stage_idx_opt = stages.len().checked_sub(1);
                let stage_label = stages
                    .last()
                    .map_or_else(|| "0".to_owned(), |cur| cur.name.clone());
                let mut attrs = DetMap::new();
                attrs.insert("instruction".into(), instr.clone());
                // Keep COPY/ADD references symbolic. Expanding their operands
                // would copy build arguments into persistent graph attributes.
                let (safe_args, tls_disabled) =
                    instruction_args(&instr, &raw_joined, escape_is_backslash, |key| {
                        if let Some(cur) = stages.last_mut() {
                            cur.envs.insert(key.to_owned());
                            cur.env_spans.insert(key.to_owned(), span);
                        }
                    });
                attrs.insert("args".into(), safe_args);
                attrs.insert("stage".into(), stage_label.clone());
                if tls_disabled {
                    attrs.insert("tls_verification_disabled".into(), "true".into());
                }
                if copy_has_sensitive_host_source(&instr, &rest) {
                    attrs.insert("copies_sensitive_source".into(), "true".into());
                }
                if instr == "RUN" {
                    let stage_envs = stage_idx_opt.map(|i| &stages[i].envs);
                    if run_pip_missing_no_cache(&raw_joined, stage_envs) {
                        attrs.insert("pip_install_without_no_cache".into(), "true".into());
                    }
                    if run_apk_missing_no_cache(&raw_joined) {
                        attrs.insert("apk_add_without_no_cache".into(), "true".into());
                    }
                }
                let mut edges = Vec::new();
                if instr == "COPY"
                    && let Some(from_src) = rest.iter().find_map(|tok| tok.strip_prefix("--from="))
                {
                    let expanded_from = stages
                        .last()
                        .map(|s| expand_docker_args(from_src, &s.args))
                        .filter(|name| aliases.contains_key(&name.to_ascii_lowercase()))
                        .unwrap_or_else(|| from_src.to_string());
                    attrs.insert("copy_from".into(), expanded_from.clone());
                    let target_kind = if aliases.contains_key(&expanded_from.to_ascii_lowercase()) {
                        "DockerStage"
                    } else {
                        "ContainerImage"
                    };
                    edges.push(ResourceEdge {
                        target_kind: target_kind.into(),
                        target_name: expanded_from,
                        target_namespace: None,
                        relation: "copies_from".into(),
                    });
                }
                instr_ordinal += 1;
                // Rule messages interpolate {name}. Never include instruction
                // arguments here, even for custom rules and non-secret checks.
                let node_name = format!("{instr}:{instr_ordinal}");
                let res_idx = unit.resources.len();
                unit.resources.push(ResourceNode {
                    id: format!("stage:{stage_label}:{instr}:{instr_ordinal}"),
                    kind: "DockerInstruction".into(),
                    name: node_name,
                    namespace: None,
                    deployment_unit: Some(path.as_str().to_string()),
                    attributes: attrs,
                    attribute_origins: DetMap::new(),
                    labels: DetMap::new(),
                    edges,
                    origin: Some(OriginSpan {
                        template_span: FileSpan {
                            path: path.clone(),
                            span,
                        },
                        value_origin: None,
                        helper_chain: Vec::new(),
                    }),
                });
                if let Some(si) = stage_idx_opt {
                    instr_stage_idx.push((res_idx, si));
                }
                if matches!(instr.as_str(), "RUN" | "COPY" | "ADD")
                    && (instr == "RUN" || !heredocs.is_empty())
                {
                    let cur_shell = stages
                        .last()
                        .map(|s| s.shell_target.clone())
                        .unwrap_or_else(default_docker_shell_target);
                    pending_shell_checks.push(PendingShellCheck {
                        res_idx,
                        stage_idx_opt,
                        stage_shell: cur_shell,
                        raw_joined,
                        span,
                        raw_lines,
                        escape_is_backslash,
                        heredocs,
                    });
                }
            }
        }
    }

    // Analyze embedded RUN scripts and COPY/ADD heredocs once all stage scopes are known
    // (so sibling-stage out-of-scope ARG/ENV detection works in both directions).
    for PendingShellCheck {
        res_idx,
        stage_idx_opt,
        stage_shell,
        raw_joined,
        span,
        raw_lines,
        escape_is_backslash,
        heredocs,
    } in pending_shell_checks
    {
        let instr = unit.resources[res_idx]
            .attributes
            .get("instruction")
            .cloned()
            .unwrap_or_default();
        let stage = stage_idx_opt.and_then(|i| stages.get(i));

        if !heredocs.is_empty() {
            for hdoc in &heredocs {
                let first_line = hdoc.lines.first().map(|(t, _, _)| *t).unwrap_or("");
                let target = if let Some((t, _)) = classify_shebang(first_line) {
                    t
                } else if instr == "RUN" {
                    resolve_run_head_interpreter(&raw_joined).unwrap_or_else(|| stage_shell.clone())
                } else if let Some(ref dest) = hdoc.dest_hint {
                    RepoPath::new(dest.trim_start_matches('/'))
                        .ok()
                        .and_then(|rp| rp.extension().and_then(classify_extension))
                        .unwrap_or_else(|| EmbeddedScriptTarget::Unsupported("data".into()))
                } else {
                    EmbeddedScriptTarget::Unsupported("data".into())
                };
                match &target {
                    EmbeddedScriptTarget::Shell { dialect, .. } => {
                        let snippet = EmbeddedSnippet::from_host_lines(
                            LanguageId::Shell,
                            Some(*dialect),
                            &hdoc.lines,
                            span,
                            false,
                        );
                        if instr == "RUN" {
                            let host = build_docker_host_context(
                                path,
                                stage,
                                &global_args,
                                &global_arg_spans,
                                &stages,
                                stage_idx_opt,
                                &target,
                            );
                            let remaining =
                                limits.max_graph_nodes.saturating_sub(unit.resources.len());
                            let rep = analyze_shell_with_context(&snippet, &host, remaining);
                            if rep.has_curl_pipe_shell {
                                unit.resources[res_idx]
                                    .attributes
                                    .insert("has_curl_pipe_shell".into(), "true".into());
                            }
                            if rep.has_unquoted_eval {
                                unit.resources[res_idx]
                                    .attributes
                                    .insert("has_unquoted_eval".into(), "true".into());
                            }
                            unit.resources.extend(rep.issue_nodes);
                        }
                        snippets.push(snippet);
                    }
                    EmbeddedScriptTarget::Language(lang) => {
                        let body = strip_leading_shebang_line(&hdoc.lines);
                        if !body.is_empty() {
                            snippets.push(EmbeddedSnippet::from_host_lines(
                                *lang, None, body, span, false,
                            ));
                        }
                    }
                    EmbeddedScriptTarget::Unsupported(_) => {}
                }
            }
            continue;
        }

        // Skip JSON exec-form `RUN ["executable", "arg1", ...]` without skipping shell `[`/`[[`.
        let is_exec_form = {
            let t = raw_joined.trim();
            t.starts_with('[') && t.ends_with(']') && serde_json::from_str::<Vec<String>>(t).is_ok()
        };
        if instr != "RUN" || is_exec_form {
            continue;
        }
        // Check inline interpreter invocations (`RUN python3 -c '...'`, `RUN node -e '...'`, etc.).
        if let Some((inline_target, code_inner, hs, he)) =
            extract_inline_interpreter_code(src, span, &raw_joined)
        {
            match &inline_target {
                EmbeddedScriptTarget::Language(lang) => {
                    snippets.push(EmbeddedSnippet::from_host_lines(
                        *lang,
                        None,
                        &[(code_inner, hs, he)],
                        span,
                        false,
                    ));
                    continue;
                }
                EmbeddedScriptTarget::Shell { dialect, .. } => {
                    let snip = EmbeddedSnippet::from_host_lines(
                        LanguageId::Shell,
                        Some(*dialect),
                        &[(code_inner, hs, he)],
                        span,
                        false,
                    );
                    let host = build_docker_host_context(
                        path,
                        stage,
                        &global_args,
                        &global_arg_spans,
                        &stages,
                        stage_idx_opt,
                        &inline_target,
                    );
                    let remaining = limits.max_graph_nodes.saturating_sub(unit.resources.len());
                    let rep = analyze_shell_with_context(&snip, &host, remaining);
                    if rep.has_curl_pipe_shell {
                        unit.resources[res_idx]
                            .attributes
                            .insert("has_curl_pipe_shell".into(), "true".into());
                    }
                    unit.resources.extend(rep.issue_nodes);
                    snippets.push(snip);
                    continue;
                }
                EmbeddedScriptTarget::Unsupported(_) => continue,
            }
        }

        // Standard shell-form `RUN ...`: evaluate under stage's active `SHELL` (default `/bin/sh`).
        let EmbeddedScriptTarget::Shell { dialect, .. } = stage_shell else {
            continue;
        };
        let host_lines: Vec<(&str, u32, u32)> = if escape_is_backslash && !raw_lines.is_empty() {
            let mut lines_out = raw_lines;
            let (first_txt, first_s, first_e) = lines_out[0];
            let lead_ws = first_txt.len() - first_txt.trim_start().len();
            let after_lead = &first_txt[lead_ws..];
            if after_lead.len() >= 3 && after_lead[..3].eq_ignore_ascii_case("RUN") {
                let after_kw = &after_lead[3..];
                let ws_after_kw = after_kw.len() - after_kw.trim_start().len();
                let strip_bytes = lead_ws + 3 + ws_after_kw;
                lines_out[0] = (
                    &first_txt[strip_bytes..],
                    first_s.saturating_add(strip_bytes as u32).min(first_e),
                    first_e,
                );
            }
            lines_out
        } else if let Some(raw_span_str) = src.get(span.start_byte as usize..span.end_byte as usize)
            && !raw_span_str.contains('\n')
            && let Some(pos) = raw_span_str.find(raw_joined.trim_start())
        {
            let hstart = span.start_byte + pos as u32;
            vec![(
                raw_joined.trim_start(),
                hstart,
                hstart + raw_joined.trim_start().len() as u32,
            )]
        } else {
            vec![(raw_joined.as_str(), span.start_byte, span.end_byte)]
        };
        let snip = EmbeddedSnippet::from_host_lines(
            LanguageId::Shell,
            Some(dialect),
            &host_lines,
            span,
            false,
        );
        let host = build_docker_host_context(
            path,
            stage,
            &global_args,
            &global_arg_spans,
            &stages,
            stage_idx_opt,
            &stage_shell,
        );
        let remaining = limits.max_graph_nodes.saturating_sub(unit.resources.len());
        let rep = analyze_shell_with_context(&snip, &host, remaining);
        if rep.has_curl_pipe_shell {
            unit.resources[res_idx]
                .attributes
                .insert("has_curl_pipe_shell".into(), "true".into());
        }
        if rep.has_unquoted_eval {
            unit.resources[res_idx]
                .attributes
                .insert("has_unquoted_eval".into(), "true".into());
        }
        unit.resources.extend(rep.issue_nodes);
        snippets.push(snip);
    }

    let stage_count = stages.len();
    let selected_idx = match target_stage {
        Some(name) => aliases.get(&name.to_ascii_lowercase()).copied(),
        None => stage_count.checked_sub(1),
    };
    if target_stage.is_some() && selected_idx.is_none() {
        unit.boundary_notices.push((
            "fouine.boundary.unknown_build_stage".into(),
            "Selected Dockerfile stage was not found".into(),
        ));
    }

    for (res_idx, si) in instr_stage_idx {
        let is_intermediate = selected_idx.is_some_and(|sel| si != sel);
        unit.resources[res_idx]
            .attributes
            .insert("is_intermediate_stage".into(), is_intermediate.to_string());
    }

    for (idx, stage) in stages.iter().enumerate() {
        if unit.resources.len() >= limits.max_graph_nodes {
            truncated = true;
            break;
        }
        let is_final = idx + 1 == stage_count;
        let is_selected = selected_idx == Some(idx);
        let mut attrs = DetMap::new();
        attrs.insert("base_image".into(), stage.base_image.clone());
        attrs.insert("is_final_stage".into(), is_final.to_string());
        attrs.insert("is_selected_stage".into(), is_selected.to_string());
        attrs.insert("user".into(), stage.user.clone().unwrap_or_default());
        attrs.insert("user_known".into(), stage.user_known.to_string());
        if let Some(plat) = platform {
            attrs.insert("platform".into(), plat.to_string());
        }
        let mut edges = Vec::new();
        if let Some(ref parent) = stage.inherited_from {
            edges.push(ResourceEdge {
                target_kind: "DockerStage".into(),
                target_name: parent.clone(),
                target_namespace: None,
                relation: "inherits_from".into(),
            });
        }
        unit.resources.push(ResourceNode {
            id: format!("stage:{}", stage.name),
            kind: "DockerStage".into(),
            name: stage.name.clone(),
            namespace: None,
            deployment_unit: Some(path.as_str().to_string()),
            attributes: attrs,
            attribute_origins: stage
                .user_span
                .map(|span| {
                    (
                        "user".into(),
                        OriginSpan {
                            template_span: FileSpan {
                                path: path.clone(),
                                span: stage.from_span,
                            },
                            value_origin: Some(Box::new(FileSpan {
                                path: path.clone(),
                                span,
                            })),
                            helper_chain: Vec::new(),
                        },
                    )
                })
                .into_iter()
                .collect(),
            labels: DetMap::new(),
            edges,
            origin: Some(OriginSpan {
                template_span: FileSpan {
                    path: path.clone(),
                    span: stage.from_span,
                },
                value_origin: None,
                helper_chain: Vec::new(),
            }),
        });
    }

    if truncated {
        unit.boundary_notices.push((
            DiagnosticCode::ResourceBudgetExceeded.as_str().to_string(),
            format!(
                "Dockerfile graph node limit exceeded ({})",
                limits.max_graph_nodes
            ),
        ));
    }

    (unit, snippets)
}

fn empty_docker_unit(path: &RepoPath, src: &str, lang: LanguageId) -> UnitFacts {
    UnitFacts {
        file_id: FileId::from_path(path),
        path: path.clone(),
        language: lang,
        content_digest: ContentDigest::hash("fouine.src.v1", &[src.as_bytes()]),
        declarations: Vec::new(),
        imports: ImportScope::default(),
        callables: DetMap::new(),
        resources: Vec::new(),
        suppressions: Vec::new(),
        invalid_suppression_lines: Vec::new(),
        ast_findings: Vec::new(),
        spans: SpanTable::default(),
        skipped: None,
        boundary_notices: Vec::new(),
    }
}

fn local_dockerfile(base_dir: &str, context: &str, file: &str) -> Option<String> {
    for value in [context, file] {
        if value.is_empty() || value.starts_with('/') || value.contains([':', '$', '\\']) {
            return None;
        }
    }
    let clean = format!("{context}/{file}");
    let joined = if base_dir.is_empty() || base_dir == "." {
        clean
    } else {
        format!("{base_dir}/{clean}")
    };
    let mut parts = Vec::new();
    for seg in joined.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            other => parts.push(other),
        }
    }
    Some(parts.join("/"))
}

fn strip_hcl_comment_preserving_quotes(line: &str) -> &str {
    let bytes = line.as_bytes();
    let mut in_quotes = false;
    let mut escaped = false;
    for (i, &b) in bytes.iter().enumerate() {
        if escaped {
            escaped = false;
            continue;
        }
        if b == b'\\' && in_quotes {
            escaped = true;
            continue;
        }
        if b == b'"' {
            in_quotes = !in_quotes;
            continue;
        }
        if b == b'#' && !in_quotes {
            return &line[..i];
        }
        if b == b'/' && !in_quotes && bytes.get(i + 1) == Some(&b'/') {
            return &line[..i];
        }
    }
    line
}

fn parse_hcl_string_list(raw: &str) -> Vec<String> {
    let inner = raw.trim().trim_start_matches('[').trim_end_matches(']');
    inner
        .split(',')
        .map(|s| s.trim().trim_matches('"').to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

// Build argument values belong to this invocation and never enter the descriptor facts.
pub(crate) type BuildInputs = DetMap<(RepoPath, String), DetMap<String, String>>;
fn string_map(value: Option<&Value>) -> DetMap<String, String> {
    match value {
        Some(Value::Object(obj)) => obj
            .iter()
            .map(|(key, value)| {
                let text = match value {
                    Value::String(s) => s.clone(),
                    Value::Number(_) | Value::Bool(_) => value.to_string(),
                    _ => format!("${key}"),
                };
                (key.clone(), text)
            })
            .collect(),
        Some(Value::Array(entries)) => entries
            .iter()
            .filter_map(Value::as_str)
            .map(|s| {
                s.split_once('=').map_or_else(
                    || (s.into(), format!("${s}")),
                    |(k, v)| (k.into(), v.into()),
                )
            })
            .collect(),
        _ => DetMap::new(),
    }
}

/// Offline extractor for Docker Buildx Bake files (`docker-bake.json` / `docker-bake.hcl`).
/// Connects targets to local Dockerfiles, contexts, target stages, platforms, matrices, and
/// flags tag collisions without pulling images (`ADR-018`, `ADR-021`).
pub fn analyze_docker_bake(
    path: &RepoPath,
    src: &str,
    workspace_files: &DetMap<RepoPath, String>,
    limits: FuelLimits,
) -> UnitFacts {
    analyze_docker_bake_inputs(path, src, workspace_files, limits, &mut DetMap::new())
}

pub(crate) fn analyze_docker_bake_inputs(
    path: &RepoPath,
    src: &str,
    workspace_files: &DetMap<RepoPath, String>,
    limits: FuelLimits,
    inputs: &mut BuildInputs,
) -> UnitFacts {
    let mut unit = empty_docker_unit(path, src, LanguageId::Dockerfile);
    let base_dir = path.parent().unwrap_or("");
    let variant_limit = limits.max_iac_variants;

    #[derive(Default)]
    struct BakeTarget {
        parents: Vec<String>,
        name: String,
        context: String,
        dockerfile: String,
        target: Option<String>,
        platforms: Vec<String>,
        tags: Vec<String>,
        contexts: Vec<(String, String)>,
        args: DetMap<String, String>,
        unresolved_matrix: bool,
        matrix_dims: Vec<usize>,
    }

    let mut targets: Vec<BakeTarget> = Vec::new();
    if path.file_name().ends_with(".json") {
        let Ok(doc) = serde_json::from_str::<Value>(src) else {
            unit.boundary_notices.push((
                DiagnosticCode::InvalidKubernetesYaml.as_str().into(),
                "Cannot parse Docker Bake JSON document".into(),
            ));
            return unit;
        };
        if let Some(tmap) = doc.get("target").and_then(Value::as_object) {
            for (tname, spec) in tmap {
                let mut bt = BakeTarget {
                    name: tname.clone(),
                    parents: spec
                        .get("inherits")
                        .and_then(Value::as_array)
                        .into_iter()
                        .flatten()
                        .map(|p| p.as_str().unwrap_or("").to_string())
                        .collect(),
                    context: spec
                        .get("context")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_string(),
                    dockerfile: spec
                        .get("dockerfile")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_string(),
                    target: spec.get("target").and_then(Value::as_str).map(String::from),
                    ..Default::default()
                };
                bt.args = string_map(spec.get("args"));
                if let Some(arr) = spec.get("platforms").and_then(Value::as_array) {
                    bt.platforms = arr
                        .iter()
                        .filter_map(Value::as_str)
                        .map(String::from)
                        .collect();
                }
                if let Some(arr) = spec.get("tags").and_then(Value::as_array) {
                    bt.tags = arr
                        .iter()
                        .filter_map(Value::as_str)
                        .map(String::from)
                        .collect();
                }
                if let Some(ctxs) = spec.get("contexts").and_then(Value::as_object) {
                    for (k, v) in ctxs {
                        if let Some(vs) = v.as_str() {
                            bt.contexts.push((k.clone(), vs.to_string()));
                        }
                    }
                }
                if let Some(mobj) = spec.get("matrix").and_then(Value::as_object) {
                    for values in mobj.values() {
                        match values.as_array() {
                            Some(items) if !items.is_empty() => bt.matrix_dims.push(items.len()),
                            _ => bt.unresolved_matrix = true,
                        }
                    }
                }
                targets.push(bt);
            }
        }
    } else {
        // Lightweight HCL target block parser.
        let mut cur: Option<BakeTarget> = None;
        let mut depth: usize = 0;
        let mut in_matrix = false;
        let mut in_contexts = false;
        let mut in_args = false;
        for line in src.lines() {
            let trimmed = strip_hcl_comment_preserving_quotes(line).trim();
            if trimmed.is_empty() {
                continue;
            }
            if cur.is_none()
                && let Some(rest) = trimmed.strip_prefix("target ")
                && let Some(q1) = rest.find('"')
                && let Some(q2) = rest[q1 + 1..].find('"')
            {
                let tname = rest[q1 + 1..q1 + 1 + q2].to_string();
                cur = Some(BakeTarget {
                    name: tname,

                    ..Default::default()
                });
                depth = trimmed
                    .matches('{')
                    .count()
                    .saturating_sub(trimmed.matches('}').count());
                if depth == 0 {
                    unit.boundary_notices.push((
                        "fouine.boundary.unsupported_bake_target".into(),
                        "Malformed or inline Bake target".into(),
                    ));
                    cur = None;
                }
                continue;
            }
            if let Some(ref mut bt) = cur {
                if let Some((k, v)) = trimmed.split_once('=') {
                    let key = k.trim();
                    let val = v.trim();
                    if depth == 1 && matches!(key, "matrix" | "contexts" | "args") {
                        in_matrix = key == "matrix";
                        in_contexts = key == "contexts";
                        in_args = key == "args";
                        if let Some(body) = val.strip_prefix('{').and_then(|v| v.strip_suffix('}'))
                        {
                            if in_args {
                                for pair in body.split(',') {
                                    if let Some((name, v)) = pair.split_once('=') {
                                        bt.args.insert(
                                            name.trim().trim_matches('"').into(),
                                            v.trim().trim_matches('"').into(),
                                        );
                                    }
                                }
                            }
                            for entry in body.split(',').filter(|_| in_contexts) {
                                if let Some((alias, target)) = entry.split_once('=') {
                                    bt.contexts.push((
                                        alias.trim().trim_matches('"').into(),
                                        target.trim().trim_matches('"').into(),
                                    ));
                                }
                            }
                            if in_matrix && !body.trim().is_empty() {
                                bt.unresolved_matrix = true;
                            }
                        }
                    } else if in_matrix {
                        let list = parse_hcl_string_list(val);
                        if !list.is_empty() {
                            bt.matrix_dims.push(list.len());
                        }
                    } else if in_args {
                        bt.args
                            .insert(key.trim_matches('"').into(), val.trim_matches('"').into());
                    } else if in_contexts {
                        bt.contexts
                            .push((key.to_string(), val.trim_matches('"').to_string()));
                    } else if depth == 1 {
                        match key {
                            "inherits" => bt.parents = parse_hcl_string_list(val),
                            "context" => bt.context = val.trim_matches('"').to_string(),
                            "dockerfile" => bt.dockerfile = val.trim_matches('"').to_string(),
                            "target" => bt.target = Some(val.trim_matches('"').to_string()),
                            "platforms" => bt.platforms = parse_hcl_string_list(val),
                            "tags" => bt.tags = parse_hcl_string_list(val),
                            _ => {}
                        }
                    }
                }
                depth = depth
                    .saturating_add(trimmed.matches('{').count())
                    .saturating_sub(trimmed.matches('}').count());
                if depth <= 1 {
                    in_matrix = false;
                    in_contexts = false;
                    in_args = false;
                }
                if depth == 0 {
                    targets.push(cur.take().unwrap());
                }
            }
        }
        if cur.is_some() {
            unit.boundary_notices.push((
                "fouine.boundary.unsupported_bake_target".into(),
                "Unterminated Bake target".into(),
            ));
        }
    }

    // Visit parents left to right, applying the child last. Charge repeated
    // visits and copied bytes even for diamonds in the inheritance graph.
    fn apply(
        target: &BakeTarget,
        index: &DetMap<&str, &BakeTarget>,
        result: &mut BakeTarget,
        depth: usize,
        steps: &mut usize,
        bytes: &mut usize,
    ) -> Option<()> {
        *steps = steps.checked_sub(1)?;
        for parent in &target.parents {
            apply(
                index.get(parent.as_str())?,
                index,
                result,
                depth.checked_sub(1)?,
                steps,
                bytes,
            )?;
        }
        let cost = target.context.len()
            + target.dockerfile.len()
            + target.target.as_ref().map_or(0, String::len)
            + target
                .args
                .iter()
                .map(|(k, v)| k.len() + v.len() + 64)
                .sum::<usize>()
            + target
                .contexts
                .iter()
                .map(|(k, v)| k.len() + v.len() + 48)
                .sum::<usize>()
            + target
                .tags
                .iter()
                .chain(&target.platforms)
                .map(|s| s.len() + 24)
                .sum::<usize>();
        *bytes = bytes.checked_sub(cost)?;
        if !target.context.is_empty() {
            result.context.clone_from(&target.context);
        }
        if !target.dockerfile.is_empty() {
            result.dockerfile.clone_from(&target.dockerfile);
        }
        if target.target.is_some() {
            result.target.clone_from(&target.target);
        }
        if !target.tags.is_empty() {
            result.tags.clone_from(&target.tags);
        }
        if !target.platforms.is_empty() {
            result.platforms.clone_from(&target.platforms);
        }
        result.args.extend(target.args.clone());
        result.contexts.extend(target.contexts.clone());
        result.unresolved_matrix |= target.unresolved_matrix || !target.matrix_dims.is_empty();
        Some(())
    }
    let mut budget = limits.max_workspace_bytes;
    let mut steps = limits.max_graph_join_steps;
    let originals = targets;
    let index: DetMap<_, _> = originals.iter().map(|t| (t.name.as_str(), t)).collect();
    if originals.iter().filter(|t| !t.parents.is_empty()).count() > variant_limit {
        unit.boundary_notices.push((
            DiagnosticCode::IacVariantLimit.as_str().into(),
            "Too many inherited Bake targets".into(),
        ));
    }
    let mut resolved = DetMap::new();
    for target in originals
        .iter()
        .filter(|t| !t.parents.is_empty())
        .take(variant_limit)
    {
        let mut merged = BakeTarget {
            name: target.name.clone(),
            ..Default::default()
        };
        if index.len() != originals.len()
            || apply(
                target,
                &index,
                &mut merged,
                limits.max_expr_depth.min(64),
                &mut steps,
                &mut budget,
            )
            .is_none()
        {
            unit.boundary_notices.push((
                "fouine.boundary.unresolved_build".into(),
                "Missing, cyclic or oversized Bake inheritance".into(),
            ));
            continue;
        }
        merged.contexts.reverse();
        let mut seen = DetSet::new();
        merged
            .contexts
            .retain(|(alias, _)| seen.insert(alias.clone()));
        resolved.insert(target.name.clone(), merged);
    }
    let targets: Vec<_> = originals
        .into_iter()
        .filter_map(|mut t| {
            if !t.parents.is_empty() {
                t = resolved.remove(&t.name)?;
            }
            if t.context.is_empty() {
                t.context = ".".into();
            }
            if t.dockerfile.is_empty() {
                t.dockerfile = "Dockerfile".into();
            }
            Some(t)
        })
        .collect();
    // Track tag ownership to detect collisions across Bake targets.
    // Keep borrowed tag keys and a target index. Repeating a large target
    // name per tag can turn a small input into a quadratic allocation.
    let mut tag_owners: DetMap<&str, Option<usize>> = DetMap::new();
    let mut expanded_variants = 0usize;
    let mut admitted = Vec::new();

    for bt in &targets {
        let matrix_count: usize = bt
            .matrix_dims
            .iter()
            .fold(1usize, |acc, count| acc.saturating_mul(*count));
        if bt.unresolved_matrix {
            unit.boundary_notices.push((
                "fouine.boundary.unsupported_bake_target".into(),
                "Unsupported Bake matrix dimension".into(),
            ));
            continue;
        }
        if matrix_count > variant_limit - expanded_variants {
            unit.boundary_notices.push((
                DiagnosticCode::IacVariantLimit.as_str().into(),
                format!(
                    "Docker Bake matrix variant count exceeded max_iac_variants ({variant_limit})"
                ),
            ));
            break;
        }
        expanded_variants += matrix_count;
        let owner = Some(admitted.len());
        admitted.push(bt);
        for tag in &bt.tags {
            let previous = tag_owners.entry(tag).or_insert(owner);
            if *previous != owner {
                *previous = None;
            }
        }
    }

    let mut origins = descriptor_origins(path, src);
    for bt in admitted {
        inputs.insert((path.clone(), bt.name.clone()), bt.args.clone());
        let mut attrs = DetMap::new();
        attrs.insert("context".into(), bt.context.clone());
        attrs.insert("dockerfile".into(), bt.dockerfile.clone());
        if let Some(ref t) = bt.target {
            attrs.insert("target".into(), t.clone());
        }
        if !bt.platforms.is_empty() {
            attrs.insert("platforms".into(), bt.platforms.join(","));
        }
        if !bt.tags.is_empty() {
            attrs.insert("tags".into(), bt.tags.join(","));
        }
        let collision = bt
            .tags
            .iter()
            .any(|tag| tag_owners.get(tag.as_str()).is_some_and(Option::is_none));
        attrs.insert("tag_collision".into(), collision.to_string());

        let mut edges = Vec::new();
        let local = local_dockerfile(base_dir, &bt.context, &bt.dockerfile);
        let found = local.as_ref().is_some_and(|df| {
            RepoPath::new(df).is_ok_and(|path| workspace_files.contains_key(&path))
        });
        attrs.insert("local_dockerfile_found".into(), found.to_string());
        if let Some(df_rel) = local {
            edges.push(ResourceEdge {
                target_kind: "Dockerfile".into(),
                target_name: df_rel,
                target_namespace: bt.target.clone(),
                relation: "builds_dockerfile".into(),
            });
        } else {
            unit.boundary_notices.push((
                "fouine.boundary.unresolved_build_context".into(),
                "Bake context cannot be resolved locally".into(),
            ));
        }
        for (cname, ctarget) in &bt.contexts {
            edges.push(ResourceEdge {
                target_kind: if ctarget.starts_with("target:") {
                    "DockerBakeTarget".into()
                } else {
                    "BuildContext".into()
                },
                target_name: ctarget
                    .strip_prefix("target:")
                    .unwrap_or(ctarget)
                    .to_string(),
                target_namespace: Some(cname.clone()),
                relation: "uses_context".into(),
            });
        }
        unit.resources.push(ResourceNode {
            id: format!("bake:target:{}", bt.name),
            kind: "DockerBakeTarget".into(),
            name: bt.name.clone(),
            namespace: None,
            deployment_unit: Some(path.as_str().to_string()),
            attributes: attrs,
            attribute_origins: DetMap::new(),
            labels: DetMap::new(),
            edges,
            origin: origins.remove(&bt.name),
        });
    }
    unit
}

/// Offline extractor for Docker Compose files connecting `services.<name>.build` to local
/// Dockerfiles and target stages without pulling images (`ADR-018`, `ADR-021`).
pub fn analyze_compose(
    path: &RepoPath,
    src: &str,
    workspace_files: &DetMap<RepoPath, String>,
    limits: FuelLimits,
) -> UnitFacts {
    analyze_compose_inputs(path, src, workspace_files, limits, &mut DetMap::new())
}

fn kv_entries(val: &Value) -> Option<serde_json::Map<String, Value>> {
    match val {
        Value::Object(map) => Some(map.clone()),
        Value::Array(items) => {
            let mut out = serde_json::Map::new();
            for item in items {
                let s = item.as_str()?;
                let (k, v) = s.split_once('=').map_or_else(
                    || (s.to_string(), Value::Null),
                    |(k, v)| (k.into(), v.into()),
                );
                out.insert(k, v);
            }
            Some(out)
        }
        _ => None,
    }
}

fn merge_compose(base: &mut Value, overlay: Value) {
    merge_compose_at(base, overlay, None);
}

fn merge_compose_at(base: &mut Value, overlay: Value, field_key: Option<&str>) {
    if matches!(
        field_key,
        Some("args" | "additional_contexts" | "environment" | "labels")
    ) && let (Some(mut left), Some(right)) = (kv_entries(base), kv_entries(&overlay))
    {
        for (k, v) in right {
            left.insert(k, v);
        }
        *base = Value::Object(left);
        return;
    }
    if matches!(
        field_key,
        Some(
            "ports"
                | "expose"
                | "dns"
                | "dns_search"
                | "tmpfs"
                | "volumes"
                | "security_opt"
                | "cap_add"
                | "cap_drop"
                | "include"
        )
    ) && let (Value::Array(left), Value::Array(right)) = (&mut *base, &overlay)
    {
        for item in right {
            if item.is_string() || item.is_number() || item.is_boolean() {
                if !left.contains(item) {
                    left.push(item.clone());
                }
            } else {
                left.push(item.clone());
            }
        }
        return;
    }
    if let Value::Object(left) = base
        && let Value::Object(right) = overlay
    {
        for (key, value) in right {
            let child_key = key.as_str();
            merge_compose_at(
                left.entry(key.clone()).or_insert(Value::Null),
                value,
                Some(child_key),
            );
        }
    } else {
        *base = overlay;
    }
}

fn parse_compose_include_item(
    item: &Value,
    current_dir: &str,
    workspace_files: &DetMap<RepoPath, String>,
) -> Option<(Vec<RepoPath>, bool)> {
    if let Some(s) = item.as_str() {
        let p = local_dockerfile(current_dir, ".", s).and_then(|r| RepoPath::new(r).ok())?;
        return workspace_files.contains_key(&p).then_some((vec![p], false));
    }
    let obj = item.as_object()?;
    let mut partial = false;
    if let Some(env_file) = obj.get("env_file") {
        // Unsupported external env_file interpolation marks boundary without reading secrets.
        let s = serde_json::to_string(env_file).unwrap_or_default();
        if s.contains('$') {
            partial = true;
        }
    }
    let base_dir_owned;
    let base_dir = if let Some(pd) = obj.get("project_directory").and_then(Value::as_str) {
        base_dir_owned = local_dockerfile(current_dir, ".", pd)?;
        base_dir_owned.as_str()
    } else {
        current_dir
    };
    let paths_val = obj.get("path")?;
    let raw_paths: Vec<&str> = if let Some(s) = paths_val.as_str() {
        vec![s]
    } else {
        let arr = paths_val.as_array()?;
        arr.iter().filter_map(Value::as_str).collect()
    };
    if raw_paths.is_empty() {
        return None;
    }
    let mut resolved = Vec::with_capacity(raw_paths.len());
    for rp in raw_paths {
        let child = local_dockerfile(base_dir, ".", rp).and_then(|r| RepoPath::new(r).ok())?;
        if !workspace_files.contains_key(&child) {
            return None;
        }
        resolved.push(child);
    }
    Some((resolved, partial))
}

#[allow(clippy::too_many_arguments)]
fn resolve_compose_extends(
    svc_name: &str,
    file: &RepoPath,
    svc: &Value,
    file_services: &DetMap<RepoPath, serde_json::Map<String, Value>>,
    workspace_files: &DetMap<RepoPath, String>,
    limits: FuelLimits,
    depth: usize,
    visited: &mut DetSet<(RepoPath, String)>,
    remaining: &mut usize,
    partial: &mut bool,
) -> Option<Value> {
    let ext = match svc.get("extends") {
        Some(v) => v,
        None => return Some(svc.clone()),
    };
    if depth > limits.max_expr_depth.min(32) {
        *partial = true;
        return None;
    }
    let (parent_name, parent_file_opt) = if let Some(s) = ext.as_str() {
        (s.to_string(), None)
    } else if let Some(obj) = ext.as_object() {
        let sname = obj.get("service").and_then(Value::as_str)?.to_string();
        let pf = obj.get("file").and_then(Value::as_str).map(String::from);
        (sname, pf)
    } else {
        *partial = true;
        return None;
    };
    let parent_file = if let Some(ref rel) = parent_file_opt {
        let Some(p) = local_dockerfile(file.parent().unwrap_or(""), ".", rel)
            .and_then(|s| RepoPath::new(s).ok())
        else {
            *partial = true;
            return None;
        };
        p
    } else {
        file.clone()
    };
    let parent_key = (parent_file.clone(), parent_name.clone());
    if !visited.insert(parent_key.clone()) {
        *partial = true;
        return None;
    }
    let parent_raw = if let Some(map) = file_services.get(&parent_file) {
        map.get(&parent_name).cloned()
    } else if let Some(text) = workspace_files.get(&parent_file) {
        if text.len() > *remaining {
            *partial = true;
            visited.remove(&parent_key);
            return None;
        }
        *remaining -= text.len();
        serde_saphyr::from_str::<Value>(text)
            .ok()
            .and_then(|d| d.get("services")?.as_object()?.get(&parent_name).cloned())
    } else {
        None
    };
    let Some(parent_raw) = parent_raw else {
        *partial = true;
        visited.remove(&parent_key);
        return None;
    };
    let mut resolved_parent = resolve_compose_extends(
        &parent_name,
        &parent_file,
        &parent_raw,
        file_services,
        workspace_files,
        limits,
        depth + 1,
        visited,
        remaining,
        partial,
    )?;
    visited.remove(&parent_key);
    // Rebase inherited `build.context` from parent file dir when child omits `build.context`.
    if parent_file != *file
        && let Some(p_build) = resolved_parent.get_mut("build")
        && let Some(p_dir) = parent_file.parent()
        && !p_dir.is_empty()
    {
        let p_ctx = if let Some(s) = p_build.as_str() {
            Some(s.to_string())
        } else {
            p_build
                .as_object()
                .and_then(|o| o.get("context").and_then(Value::as_str).map(String::from))
        };
        if let Some(ctx) = p_ctx
            && let Some(rebased) = local_dockerfile(p_dir, &ctx, ".")
                .map(|s| s.strip_suffix("/.").unwrap_or(&s).to_string())
        {
            if let Some(obj) = p_build.as_object_mut() {
                obj.insert("context".into(), Value::String(rebased));
            } else {
                let mut m = serde_json::Map::new();
                m.insert("context".into(), Value::String(rebased));
                *p_build = Value::Object(m);
            }
        }
    }
    let mut child = svc.clone();
    if let Some(obj) = child.as_object_mut() {
        obj.remove("extends");
    }
    merge_compose(&mut resolved_parent, child);
    let _ = svc_name;
    Some(resolved_parent)
}

fn descriptor_origins(path: &RepoPath, src: &str) -> DetMap<String, OriginSpan> {
    let mut origins = DetMap::new();
    let mut offset = 0;
    for line in src.split_inclusive('\n') {
        let start = offset;
        offset += line.len();
        let trimmed = line.trim();
        let key = trimmed
            .strip_prefix("target ")
            .and_then(|s| s.split_once('{').map(|x| x.0))
            .or_else(|| trimmed.split_once(':').map(|x| x.0));
        if let Some(key) = key {
            let key = key.trim().trim_matches(['"', '\'']);
            origins.entry(key.into()).or_insert_with(|| OriginSpan {
                template_span: FileSpan {
                    path: path.clone(),
                    span: SourceSpan::new(start as u32, offset as u32),
                },
                value_origin: None,
                helper_chain: vec![],
            });
        }
    }
    origins
}

pub(crate) fn analyze_compose_inputs(
    path: &RepoPath,
    src: &str,
    workspace_files: &DetMap<RepoPath, String>,
    limits: FuelLimits,
    inputs: &mut BuildInputs,
) -> UnitFacts {
    let mut unit = empty_docker_unit(path, src, LanguageId::Dockerfile);
    let mut queue: Vec<(Vec<RepoPath>, usize)> = vec![(vec![path.clone()], 0usize)];
    let mut seen = DetSet::new();
    let mut services: DetMap<String, (Value, RepoPath, Option<OriginSpan>)> = DetMap::new();
    let mut file_services: DetMap<RepoPath, serde_json::Map<String, Value>> = DetMap::new();
    let mut remaining = limits.max_workspace_bytes;
    let mut partial = false;
    while let Some((file_group, depth)) = queue.pop() {
        let Some(primary_file) = file_group.first().cloned() else {
            continue;
        };
        if depth > limits.max_expr_depth || seen.len() >= limits.max_iac_variants {
            partial = true;
            continue;
        }
        let mut merged_doc: Option<Value> = None;
        let mut origins: DetMap<String, OriginSpan> = DetMap::new();
        for f in &file_group {
            let text = if f == path {
                src
            } else if let Some(data) = workspace_files.get(f) {
                data.as_str()
            } else {
                partial = true;
                continue;
            };
            if text.len() > remaining || !seen.insert(f.clone()) {
                partial = true;
                continue;
            }
            remaining -= text.len();
            let Ok(doc) = serde_saphyr::from_str::<Value>(text) else {
                unit.boundary_notices.push((
                    DiagnosticCode::InvalidKubernetesYaml.as_str().into(),
                    "Cannot parse Compose YAML document".into(),
                ));
                continue;
            };
            origins.extend(descriptor_origins(f, text));
            match merged_doc.as_mut() {
                None => merged_doc = Some(doc),
                Some(base) => merge_compose(base, doc),
            }
        }
        let Some(mut doc) = merged_doc else {
            continue;
        };
        let file = primary_file;
        if &file == path {
            let (stem, ext) = file
                .file_name()
                .rsplit_once('.')
                .unwrap_or(("compose", "yaml"));
            let overlay = local_dockerfile(
                file.parent().unwrap_or(""),
                ".",
                &format!("{stem}.override.{ext}"),
            )
            .and_then(|s| RepoPath::new(s).ok());
            if let Some(overlay) = overlay
                && let Some(data) = workspace_files.get(&overlay)
            {
                if data.len() > remaining {
                    partial = true;
                    continue;
                }
                remaining -= data.len();
                let Ok(patch) = serde_saphyr::from_str::<Value>(data) else {
                    partial = true;
                    continue;
                };
                merge_compose(&mut doc, patch);
                origins.extend(descriptor_origins(&overlay, data));
            }
        }
        if let Some(includes) = doc.get("include") {
            if let Some(items) = includes.as_array() {
                for item in items {
                    if queue.len() >= limits.max_iac_variants {
                        partial = true;
                        break;
                    }
                    if let Some((children, item_partial)) = parse_compose_include_item(
                        item,
                        file.parent().unwrap_or(""),
                        workspace_files,
                    ) {
                        partial |= item_partial;
                        queue.push((children, depth + 1));
                    } else {
                        partial = true;
                    }
                }
            } else {
                partial = true;
            }
        }
        if let Some(map) = doc.get_mut("services").and_then(Value::as_object_mut) {
            let taken = std::mem::take(map);
            file_services.insert(file.clone(), taken.clone());
            for (name, svc) in taken {
                if services.len() >= limits.max_graph_nodes {
                    partial = true;
                    break;
                }
                if services.contains_key(&name) {
                    partial = true;
                    continue;
                }
                let origin = origins.remove(&name);
                services.insert(name, (svc, file.clone(), origin));
            }
        }
    }
    let mut resolved_services: DetMap<String, (Value, RepoPath, Option<OriginSpan>)> =
        DetMap::new();
    for (name, (svc, file, origin)) in services {
        let mut visited = DetSet::from([(file.clone(), name.clone())]);
        if let Some(resolved) = resolve_compose_extends(
            &name,
            &file,
            &svc,
            &file_services,
            workspace_files,
            limits,
            0,
            &mut visited,
            &mut remaining,
            &mut partial,
        ) {
            resolved_services.insert(name, (resolved, file, origin));
        } else {
            partial = true;
        }
    }
    let services = resolved_services;
    if partial {
        unit.boundary_notices.push((
            "fouine.boundary.unresolved_build".into(),
            "Unsupported, missing, ambiguous or cyclic Compose input".into(),
        ));
    }
    for (svc_name, (svc, file, origin)) in services {
        let base_dir = file.parent().unwrap_or("");
        let mut attrs = DetMap::new();
        let mut edges = Vec::new();
        if let Some(img) = svc.get("image").and_then(Value::as_str) {
            attrs.insert("image".into(), img.to_string());
        }
        if let Some(build) = svc.get("build") {
            inputs.insert(
                (path.clone(), svc_name.clone()),
                string_map(build.get("args")),
            );
            for (name, target) in string_map(build.get("additional_contexts")) {
                if let Some(service) = target.strip_prefix("service:") {
                    edges.push(ResourceEdge {
                        target_kind: "ComposeService".into(),
                        target_name: service.into(),
                        target_namespace: Some(name),
                        relation: "uses_context".into(),
                    });
                }
            }
            let (ctx, df, target) = if let Some(s) = build.as_str() {
                (s.to_string(), "Dockerfile".to_string(), None)
            } else if let Some(obj) = build.as_object() {
                let ctx = obj
                    .get("context")
                    .and_then(Value::as_str)
                    .unwrap_or(".")
                    .to_string();
                let df = obj
                    .get("dockerfile")
                    .and_then(Value::as_str)
                    .unwrap_or("Dockerfile")
                    .to_string();
                let target = obj.get("target").and_then(Value::as_str).map(String::from);
                if let Some(plats) = obj.get("platforms").and_then(Value::as_array) {
                    let list: Vec<&str> = plats.iter().filter_map(Value::as_str).collect();
                    if !list.is_empty() {
                        attrs.insert("platforms".into(), list.join(","));
                    }
                }
                (ctx, df, target)
            } else {
                continue;
            };
            let Some(df_rel) = local_dockerfile(base_dir, &ctx, &df) else {
                unit.boundary_notices.push((
                    "fouine.boundary.unresolved_build_context".into(),
                    "Compose context cannot be resolved locally".into(),
                ));
                continue;
            };
            attrs.insert("context".into(), ctx);
            attrs.insert("dockerfile".into(), df_rel.clone());
            if let Some(ref t) = target {
                attrs.insert("target".into(), t.clone());
            }
            let local_df_present =
                RepoPath::new(&df_rel).is_ok_and(|path| workspace_files.contains_key(&path));
            attrs.insert(
                "local_dockerfile_found".into(),
                local_df_present.to_string(),
            );
            edges.push(ResourceEdge {
                target_kind: "Dockerfile".into(),
                target_name: df_rel,
                target_namespace: target,
                relation: "builds_dockerfile".into(),
            });
        }
        unit.resources.push(ResourceNode {
            id: format!("compose:service:{svc_name}"),
            kind: "ComposeService".into(),
            name: svc_name.clone(),
            namespace: None,
            deployment_unit: Some(path.as_str().to_string()),
            attributes: attrs,
            attribute_origins: DetMap::new(),
            labels: DetMap::new(),
            edges,
            origin,
        });
    }
    unit
}

/// Offline extractor for `apko` image configs capturing `accounts.run-as`, `archs`, and
/// `contents.packages` without pulling images (`ADR-018`, `ADR-021`).
pub fn analyze_apko(path: &RepoPath, src: &str, _limits: FuelLimits) -> UnitFacts {
    let mut unit = empty_docker_unit(path, src, LanguageId::Dockerfile);
    let Ok(doc) = serde_saphyr::from_str::<Value>(src) else {
        unit.boundary_notices.push((
            DiagnosticCode::InvalidKubernetesYaml.as_str().into(),
            "Cannot parse apko YAML document".into(),
        ));
        return unit;
    };
    let mut attrs = DetMap::new();
    let run_as = doc
        .get("accounts")
        .and_then(|a| a.get("run-as"))
        .and_then(|v| {
            v.as_u64()
                .map(|n| n.to_string())
                .or_else(|| v.as_str().map(String::from))
        });
    if let Some(ra) = run_as {
        attrs.insert("run_as".into(), ra);
        attrs.insert("user_known".into(), "true".into());
    } else {
        attrs.insert("user_known".into(), "false".into());
    }
    if let Some(archs) = doc.get("archs").and_then(Value::as_array) {
        let list: Vec<&str> = archs.iter().filter_map(Value::as_str).collect();
        if !list.is_empty() {
            attrs.insert("platforms".into(), list.join(","));
        }
    }
    if let Some(pkgs) = doc
        .get("contents")
        .and_then(|c| c.get("packages"))
        .and_then(Value::as_array)
    {
        let list: Vec<&str> = pkgs.iter().filter_map(Value::as_str).collect();
        attrs.insert("package_count".into(), list.len().to_string());
    }
    unit.resources.push(ResourceNode {
        id: format!("apko:{}", path.as_str()),
        kind: "ApkoConfig".into(),
        name: path.file_name().to_string(),
        namespace: None,
        deployment_unit: Some(path.as_str().to_string()),
        attributes: attrs,
        attribute_origins: DetMap::new(),
        labels: DetMap::new(),
        edges: Vec::new(),
        origin: None,
    });
    unit
}

#[cfg(test)]
mod instruction_args_tests {
    fn instruction_args(instr: &str, raw: &str) -> (String, bool) {
        super::instruction_args(instr, raw, true, |_| {})
    }
    #[test]
    fn sensitive_arguments_never_expand_into_facts() {
        let args = super::DetMap::from([("BUILD_TOKEN".into(), "example-value".into())]);
        for input in ["$BUILD_TOKEN", "${BUILD_TOKEN:-fallback}"] {
            assert_eq!(super::expand_docker_args(input, &args), "$REDACTED");
        }
    }
    #[test]
    fn legacy_and_escaped_values_never_become_keys() {
        for raw in [
            "PASSWORD example-value mode=normal",
            "PASSWORD=sample` mode=normal",
        ] {
            let mut keys = Vec::new();
            let (args, _) =
                super::instruction_args("ENV", raw, false, |key| keys.push(key.to_owned()));
            assert_eq!(keys, ["PASSWORD"]);
            assert_eq!(args, "PASSWORD=<redacted>");
        }
    }
    #[test]
    fn redact_values_and_only_match_explicit_tls_settings() {
        for input in [
            "PASSWORD example-value mode=normal",
            r#"PASSWORD=prefix"private words"suffix"#,
            r"PASSWORD=private\ words",
        ] {
            assert_eq!(
                instruction_args("ENV", input),
                ("PASSWORD=<redacted>".to_owned(), false)
            );
        }
        for input in [
            "node_tls_reject_unauthorized=0",
            "NODE_TLS_REJECT_UNAUTHORIZED=false",
            "NOTE NODE_TLS_REJECT_UNAUTHORIZED=0",
        ] {
            assert!(!instruction_args("ENV", input).1);
        }
        assert!(
            instruction_args(
                "ENV",
                r#"NOTE="some words" NODE_TLS_REJECT_UNAUTHORIZED="0""#
            )
            .1
        );
    }

    #[test]
    fn multi_name_arg_declarations_and_redaction() {
        assert_eq!(
            super::parse_arg_decls(r#"C=1 D="two words" E F='three'"#, '\\'),
            vec![
                ("C".to_owned(), Some("1".to_owned())),
                ("D".to_owned(), Some("two words".to_owned())),
                ("E".to_owned(), None),
                ("F".to_owned(), Some("three".to_owned())),
            ]
        );
        assert_eq!(
            instruction_args("ARG", r#"C=1 D="two words" E"#),
            ("C=<redacted> D=<redacted> E".to_owned(), false)
        );
        assert_eq!(
            instruction_args("ARG", "X A B"),
            ("X A B".to_owned(), false)
        );
    }

    #[test]
    fn multi_name_arg_redeclare_controls_shell_scope() {
        let parse = |src: &str| {
            super::analyze_dockerfile(
                &fouine_core::RepoPath::new("Dockerfile").unwrap(),
                src,
                None,
            )
        };
        let has_undef = |unit: &super::UnitFacts, var: &str| {
            unit.resources.iter().any(|r| {
                r.kind == "ShellIssue"
                    && r.attributes.get("issue").map(String::as_str) == Some("undefined_variable")
                    && r.attributes.get("variable").map(String::as_str) == Some(var)
            })
        };

        // Global ARGs redeclared in a multi-name stage ARG are in scope.
        let ok = parse("ARG A='1'\nARG B=2\nFROM alpine\nARG X A B\nRUN echo \"${A}\" \"${B}\"\n");
        assert!(
            !has_undef(&ok, "A"),
            "A should be in scope: {:?}",
            ok.resources
        );
        assert!(
            !has_undef(&ok, "B"),
            "B should be in scope: {:?}",
            ok.resources
        );
        assert!(ok.resources.iter().any(|r| {
            r.kind == "DockerInstruction"
                && r.attributes.get("instruction").map(String::as_str) == Some("ARG")
                && r.attributes.get("args").map(String::as_str) == Some("X A B")
        }));

        // Multi-name ARG with defaults records and redacts every entry.
        let mixed =
            parse("FROM alpine\nARG C=1 D=\"two words\" E\nRUN echo \"${C}\" \"${D}\" \"${E}\"\n");
        for v in ["C", "D", "E"] {
            assert!(!has_undef(&mixed, v), "{v} should be in scope");
        }
        assert!(mixed.resources.iter().any(|r| {
            r.kind == "DockerInstruction"
                && r.attributes.get("instruction").map(String::as_str) == Some("ARG")
                && r.attributes.get("args").map(String::as_str)
                    == Some("C=<redacted> D=<redacted> E")
        }));

        // Negative: global ARG not redeclared in the stage remains out of scope.
        let bad = parse("ARG A=1\nFROM alpine\nRUN echo \"$A\"\n");
        assert!(
            has_undef(&bad, "A"),
            "global ARG without redeclare should flag"
        );

        // Single-name ARG / ARG=val still behave identically.
        let single = parse("ARG A='1'\nFROM alpine\nARG A\nARG B=2\nRUN echo \"$A\" \"$B\"\n");
        assert!(!has_undef(&single, "A"));
        assert!(!has_undef(&single, "B"));
    }
}
