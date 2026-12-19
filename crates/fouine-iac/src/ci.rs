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
        classify_interpreter_spec, classify_shebang, find_gha_env_expressions,
        find_untrusted_gha_expressions,
    },
};
use fouine_lang_shell::{HostScriptContext, analyze_shell_with_context};

const GHA_ALLOWED_ENV_PREFIXES: &[&str] = &[
    "GITHUB_", "RUNNER_", "ACTIONS_", "INPUT_", "STATE_", "STEPS_", "AGENT_",
];
const GHA_BUILTIN_ENV: &[&str] = &["CI", "IMAGE_OS", "ImageOS", "ACT"];
const GITLAB_ALLOWED_ENV_PREFIXES: &[&str] = &["CI_", "GITLAB_", "FF_", "RUNNER_", "DOCKER_"];

fn empty_ci_unit(path: &RepoPath, src: &str, known_rule_ids: Option<&DetSet<String>>) -> UnitFacts {
    let sup = extract_suppressions(src, known_rule_ids, SuppressionPolicy::RequireJustification);
    UnitFacts {
        file_id: FileId::from_path(path),
        path: path.clone(),
        language: LanguageId::Kubernetes,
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
    }
}

fn origin_for_needle(path: &RepoPath, src: &str, needle: &str) -> OriginSpan {
    let start = src.find(needle).unwrap_or(0) as u32;
    let end = start + needle.len() as u32;
    OriginSpan {
        template_span: FileSpan {
            path: path.clone(),
            span: SourceSpan::new(start, end),
        },
        value_origin: None,
        helper_chain: Vec::new(),
    }
}

/// Pre-split line byte index for a YAML file so repeated key/script lookups stay linear.
struct YamlLineIndex<'a> {
    lines: Vec<(&'a str, usize, usize)>,
}

impl<'a> YamlLineIndex<'a> {
    fn new(src: &'a str) -> Self {
        let mut lines = Vec::new();
        let mut off = 0usize;
        for raw in src.split_inclusive('\n') {
            let content = raw.trim_end_matches(['\r', '\n']);
            lines.push((content, off, off + content.len()));
            off += raw.len();
        }
        Self { lines }
    }
}

type LocatedLines<'a> = Vec<(&'a str, u32, u32)>;

/// Locates a YAML script block or inline scalar matching `script` inside `idx`, searching
/// forward from `*cursor` first so duplicate `run:`/`script:` blocks map sequentially to their
/// actual host lines in linear total time.
fn locate_yaml_script_lines<'a>(
    idx: &YamlLineIndex<'a>,
    script: &str,
    cursor: &mut usize,
) -> LocatedLines<'a> {
    let script_lines: Vec<&str> = script.lines().collect();
    if script_lines.is_empty() {
        return Vec::new();
    }
    let first_non_empty = script_lines
        .iter()
        .position(|l| !l.trim().is_empty())
        .unwrap_or(0);
    let anchor = script_lines[first_non_empty].trim();
    if anchor.is_empty() {
        return Vec::new();
    }

    let try_match_range = |start: usize, end: usize| -> Option<(usize, LocatedLines<'a>)> {
        for hi in start..end {
            let (hline, hstart, hend) = idx.lines[hi];
            let htrimmed = hline.trim();
            let exact_line_match = htrimmed == anchor;
            let inline_match = !exact_line_match && hline.contains(anchor);
            if !exact_line_match && !inline_match {
                continue;
            }
            if script_lines.len() == 1 {
                if let Some(pos) = hline.find(anchor) {
                    let s = (hstart + pos) as u32;
                    let e = (hstart + pos + anchor.len()) as u32;
                    return Some((hi + 1, vec![(&hline[pos..pos + anchor.len()], s, e)]));
                }
                return Some((hi + 1, vec![(htrimmed, hstart as u32, hend as u32)]));
            }
            let base_host_idx = hi.saturating_sub(first_non_empty);
            let mut matched = Vec::with_capacity(script_lines.len());
            let mut all_ok = true;
            for (si, sline) in script_lines.iter().enumerate() {
                let Some(&(cand, cs, ce)) = idx.lines.get(base_host_idx + si) else {
                    all_ok = false;
                    break;
                };
                let st = sline.trim();
                if st.is_empty() {
                    matched.push((cand, cs as u32, ce as u32));
                    continue;
                }
                if let Some(pos) = cand.find(st) {
                    let lead = cand.len() - cand.trim_start().len();
                    let slice_start = if pos >= lead { lead } else { pos };
                    matched.push((&cand[slice_start..], (cs + slice_start) as u32, ce as u32));
                } else {
                    all_ok = false;
                    break;
                }
            }
            if all_ok {
                return Some((base_host_idx + script_lines.len(), matched));
            }
        }
        None
    };

    let start = (*cursor).min(idx.lines.len());
    if let Some((next_cursor, matched)) = try_match_range(start, idx.lines.len()) {
        *cursor = next_cursor;
        return matched;
    }
    if start > 0
        && let Some((_, matched)) = try_match_range(0, start)
    {
        return matched;
    }
    Vec::new()
}

fn find_yaml_key_span(path: &RepoPath, idx: &YamlLineIndex<'_>, key: &str) -> Option<FileSpan> {
    let needle = format!("{key}:");
    for &(content, line_start, _) in &idx.lines {
        let trimmed = content.trim_start();
        if trimmed.starts_with(&needle) {
            let col = content.len() - trimmed.len();
            let s = (line_start + col) as u32;
            let e = s + key.len() as u32;
            return Some(FileSpan {
                path: path.clone(),
                span: SourceSpan::new(s, e),
            });
        }
    }
    None
}

fn value_is_untrusted_gha_expr(v: &Value) -> Option<String> {
    let s = v.as_str()?;
    let mut rest = s;
    while let Some(pos) = rest.find("${{") {
        let after = &rest[pos + 3..];
        let Some(end) = after.find("}}") else {
            break;
        };
        let expr = after[..end].trim();
        if expr.contains("github.event.") || expr.contains("github.head_ref") {
            return Some(expr.to_string());
        }
        rest = &after[end + 2..];
    }
    None
}

struct EnvScopeFacts {
    keys: DetSet<String>,
    spans: DetMap<String, Option<FileSpan>>,
    tainted: DetMap<String, (String, Option<FileSpan>)>,
}

fn collect_env_map(
    path: &RepoPath,
    idx: &YamlLineIndex<'_>,
    env_val: Option<&Value>,
) -> EnvScopeFacts {
    let mut keys = DetSet::new();
    let mut spans = DetMap::new();
    let mut tainted = DetMap::new();
    if let Some(obj) = env_val.and_then(Value::as_object) {
        for (k, v) in obj {
            let sp = find_yaml_key_span(path, idx, k);
            keys.insert(k.clone());
            spans.insert(k.clone(), sp.clone());
            if let Some(expr) = value_is_untrusted_gha_expr(v) {
                tainted.insert(k.clone(), (expr, sp));
            }
        }
    }
    EnvScopeFacts {
        keys,
        spans,
        tainted,
    }
}

fn is_windows_runner(runs_on: Option<&Value>) -> bool {
    match runs_on {
        Some(Value::String(s)) => s.to_ascii_lowercase().contains("windows"),
        Some(Value::Array(arr)) => arr.iter().any(|v| {
            v.as_str()
                .is_some_and(|s| s.to_ascii_lowercase().contains("windows"))
        }),
        _ => false,
    }
}

struct NonShellExprContext<'a> {
    path: &'a RepoPath,
    lang: LanguageId,
    defined_env: &'a DetSet<String>,
    out_of_scope_vars: &'a DetMap<String, (String, Option<FileSpan>)>,
    closed_env: bool,
    max_nodes: usize,
}

fn check_non_shell_gha_expressions(
    ctx: &NonShellExprContext<'_>,
    snippet: &EmbeddedSnippet,
    raw_script: &str,
    out_nodes: &mut Vec<ResourceNode>,
) {
    let path = ctx.path;
    let lang = ctx.lang;
    let defined_env = ctx.defined_env;
    let out_of_scope_vars = ctx.out_of_scope_vars;
    let closed_env = ctx.closed_env;
    let max_nodes = ctx.max_nodes;
    let comment_prefix = match lang {
        LanguageId::Python | LanguageId::Ruby => "#",
        LanguageId::TypeScript | LanguageId::Php => "//",
        _ => "#",
    };
    let mut comment_ranges: Vec<(usize, usize)> = Vec::new();
    let mut voff = 0usize;
    for line in raw_script.split('\n') {
        if line.trim_start().starts_with(comment_prefix) {
            comment_ranges.push((voff, voff + line.len()));
        }
        voff += line.len() + 1;
    }
    let is_comment = |off: usize| -> bool {
        let i = comment_ranges.partition_point(|&(s, _)| s <= off);
        i > 0 && off < comment_ranges[i - 1].1
    };

    for (start, end, redacted_ref) in find_untrusted_gha_expressions(raw_script) {
        if is_comment(start) || out_nodes.len() >= max_nodes {
            continue;
        }
        let host_span = snippet.map_span(SourceSpan::new(start as u32, end as u32));
        let mut attrs = DetMap::new();
        attrs.insert("issue".into(), "host_tainted_command".into());
        attrs.insert("variable".into(), redacted_ref);
        attrs.insert(
            "reason".into(),
            "Untrusted GitHub Actions expression interpolated directly into script".into(),
        );
        out_nodes.push(ResourceNode {
            id: format!(
                "shell:host_tainted_command:gha-expr:{}",
                host_span.start_byte
            ),
            kind: "ShellIssue".into(),
            name: "github-event-expr".into(),
            namespace: None,
            deployment_unit: Some(path.as_str().to_string()),
            attributes: attrs,
            attribute_origins: DetMap::new(),
            labels: DetMap::new(),
            edges: Vec::new(),
            origin: Some(OriginSpan {
                template_span: FileSpan {
                    path: path.clone(),
                    span: host_span,
                },
                value_origin: None,
                helper_chain: Vec::new(),
            }),
        });
    }

    if closed_env {
        for (start, end, var) in find_gha_env_expressions(raw_script) {
            if is_comment(start) || out_nodes.len() >= max_nodes {
                continue;
            }
            if defined_env.contains(&var)
                || GHA_ALLOWED_ENV_PREFIXES.iter().any(|p| var.starts_with(p))
                || GHA_BUILTIN_ENV.contains(&var.as_str())
            {
                continue;
            }
            let host_span = snippet.map_span(SourceSpan::new(start as u32, end as u32));
            let (reason, origin) = out_of_scope_vars
                .get(&var)
                .map(|(r, o)| (r.clone(), o.clone()))
                .unwrap_or_else(|| (format!("Workflow env.{var} is not defined in scope"), None));
            let mut attrs = DetMap::new();
            attrs.insert("issue".into(), "undefined_variable".into());
            attrs.insert("variable".into(), var.clone());
            attrs.insert("scope_detail".into(), reason);
            out_nodes.push(ResourceNode {
                id: format!("shell:undefined_variable:{var}:{}", host_span.start_byte),
                kind: "ShellIssue".into(),
                name: var,
                namespace: None,
                deployment_unit: Some(path.as_str().to_string()),
                attributes: attrs,
                attribute_origins: DetMap::new(),
                labels: DetMap::new(),
                edges: Vec::new(),
                origin: Some(OriginSpan {
                    template_span: FileSpan {
                        path: path.clone(),
                        span: host_span,
                    },
                    value_origin: origin.map(Box::new),
                    helper_chain: Vec::new(),
                }),
            });
        }
    }
}

fn is_simple_identifier(ident: &str) -> bool {
    let mut bytes = ident.bytes();
    bytes
        .next()
        .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
        && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

type HostTaint = (String, String, Option<FileSpan>);

/// Tokenizes the supported single-line expressions without interpreting string contents.
fn polyglot_tokens<'a>(
    line: &'a str,
    lang: LanguageId,
    open: &mut Option<&'static str>,
) -> Vec<&'a str> {
    let mut tokens = Vec::new();
    let mut rest = line.trim_start();
    while !rest.is_empty() {
        if let Some(delimiter) = *open {
            let Some(end) = rest.find(delimiter) else {
                break;
            };
            *open = None;
            rest = rest[end + delimiter.len()..].trim_start();
            continue;
        }
        let first = rest.as_bytes()[0];
        if (lang == LanguageId::Python && first == b'#')
            || (lang == LanguageId::TypeScript && rest.starts_with("//"))
        {
            break;
        }
        let block = match lang {
            LanguageId::Python if rest.starts_with("\"\"\"") => Some(("\"\"\"", "\"\"\"")),
            LanguageId::Python if rest.starts_with("'''") => Some(("'''", "'''")),
            LanguageId::TypeScript if rest.starts_with("/*") => Some(("/*", "*/")),
            _ => None,
        };
        if let Some((start, end)) = block {
            if let Some(offset) = rest[start.len()..].find(end) {
                let length = start.len() + offset + end.len();
                if lang == LanguageId::Python {
                    tokens.push(&rest[..length]);
                }
                rest = rest[length..].trim_start();
                continue;
            }
            *open = Some(end);
            break;
        }
        let length = if matches!(first, b'\'' | b'"' | b'`') {
            let mut escaped = false;
            let end = rest.bytes().enumerate().skip(1).find_map(|(i, b)| {
                let ends = !escaped && b == first;
                escaped = !escaped && b == b'\\';
                ends.then_some(i + 1)
            });
            if end.is_none() && lang == LanguageId::TypeScript && first == b'`' {
                *open = Some("`");
                break;
            }
            end.unwrap_or(rest.len())
        } else if first.is_ascii_alphanumeric() || matches!(first, b'_' | b'$' | b'.') {
            rest.bytes()
                .take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'$' | b'.'))
                .count()
        } else {
            rest.chars().next().expect("nonempty expression").len_utf8()
        };
        tokens.push(&rest[..length]);
        rest = rest[length..].trim_start();
    }
    tokens
}

fn tainted_tokens(
    tokens: &[&str],
    lang: LanguageId,
    tainted_env: &DetMap<String, (String, Option<FileSpan>)>,
    tainted_locals: &DetMap<String, HostTaint>,
) -> Option<HostTaint> {
    for (i, &token) in tokens.iter().enumerate() {
        let bracket_key = tokens.get(i + 1..i + 3).and_then(|next| {
            let access = match lang {
                LanguageId::Python => {
                    (token == "os.environ" && next[0] == "[")
                        || (matches!(token, "os.environ.get" | "os.getenv") && next[0] == "(")
                }
                LanguageId::TypeScript => token == "process.env" && next[0] == "[",
                _ => false,
            };
            let value = next[1];
            if access
                && value.len() >= 2
                && matches!(value.as_bytes()[0], b'\'' | b'"')
                && value.as_bytes()[0] == value.as_bytes()[value.len() - 1]
            {
                Some(&value[1..value.len() - 1])
            } else {
                None
            }
        });
        let env_key = bracket_key.or_else(|| {
            (lang == LanguageId::TypeScript)
                .then(|| token.strip_prefix("process.env."))
                .flatten()
                .and_then(|key| key.split('.').next())
        });
        if let Some((key, (reason, origin))) =
            env_key.and_then(|key| tainted_env.get_key_value(key))
        {
            return Some((key.clone(), reason.clone(), origin.clone()));
        }
        if let Some(hit) = tainted_locals.get(token) {
            return Some(hit.clone());
        }
    }
    None
}

fn tainted_expression(
    tokens: &[&str],
    lang: LanguageId,
    tainted_env: &DetMap<String, (String, Option<FileSpan>)>,
    tainted_locals: &DetMap<String, HostTaint>,
) -> Option<HostTaint> {
    tainted_tokens(tokens, lang, tainted_env, tainted_locals).or_else(|| {
        for (i, &token) in tokens.iter().enumerate() {
            let javascript = lang == LanguageId::TypeScript && token.starts_with('\x60');
            let python = lang == LanguageId::Python
                && i > 0
                && matches!(tokens[i - 1], "f" | "F")
                && token.starts_with(['\'', '"']);
            if !javascript && !python {
                continue;
            }

            // Inspect simple interpolations once. Escaped JS markers and doubled
            // Python braces are literal text.
            let mut cursor = 0;
            let bytes = token.as_bytes();
            while cursor < bytes.len() {
                let start = match bytes[cursor..] {
                    [b'\\', _, ..] if javascript => {
                        cursor += 2;
                        continue;
                    }
                    [b'{', b'{', ..] if python => {
                        cursor += 2;
                        continue;
                    }
                    [b'$', b'{', ..] if javascript => cursor + 2,
                    [b'{', ..] if python => cursor + 1,
                    _ => {
                        cursor += 1;
                        continue;
                    }
                };
                let Some(end) = token[start..].find('}').map(|offset| start + offset) else {
                    break;
                };
                let inner = polyglot_tokens(&token[start..end], lang, &mut None);
                if let Some(hit) = tainted_tokens(&inner, lang, tainted_env, tainted_locals) {
                    return Some(hit);
                }
                cursor = end + 1;
            }
        }
        None
    })
}

fn parse_simple_assignment_lhs(line: &str, lang: LanguageId) -> Option<(&str, &str)> {
    let trimmed = line.trim();
    if matches!(lang, LanguageId::TypeScript)
        && let Some((lhs_raw, rhs)) = trimmed.split_once('=')
    {
        if rhs.starts_with('=') || lhs_raw.ends_with(['!', '<', '>']) {
            return None;
        }
        let lhs = lhs_raw.trim();
        let lhs = lhs
            .strip_prefix("const ")
            .or_else(|| lhs.strip_prefix("let "))
            .or_else(|| lhs.strip_prefix("var "))
            .unwrap_or(lhs)
            .trim();
        return Some((lhs, rhs.trim()));
    }
    if matches!(lang, LanguageId::Python)
        && let Some((lhs_raw, rhs)) = trimmed.split_once('=')
    {
        if rhs.starts_with('=') || lhs_raw.ends_with(['!', '<', '>', ':', '+', '-']) {
            return None;
        }
        let lhs = lhs_raw.trim();
        return Some((lhs, rhs.trim()));
    }
    None
}

fn polyglot_sink_arguments<'a>(
    tokens: &'a [&'a str],
    lang: LanguageId,
    mut check: impl FnMut(&[&str]) -> Option<HostTaint>,
) -> Result<Option<(&'a str, HostTaint)>, ()> {
    let mut budget = tokens.len().saturating_mul(2);
    for (index, pair) in tokens.windows(2).enumerate() {
        if pair[1] != "(" {
            continue;
        }
        let sink = pair[0];
        let (direct, shell_option) = match lang {
            LanguageId::Python => (
                matches!(sink, "os.system" | "os.popen" | "eval" | "exec"),
                matches!(
                    sink,
                    "subprocess.run"
                        | "subprocess.Popen"
                        | "subprocess.call"
                        | "subprocess.check_output"
                        | "subprocess.check_call"
                )
                .then_some(["shell", "=", "True"]),
            ),
            LanguageId::TypeScript => (
                matches!(
                    sink,
                    "execSync"
                        | "exec"
                        | "eval"
                        | "Function"
                        | "child_process.execSync"
                        | "child_process.exec"
                ),
                matches!(
                    sink,
                    "spawn" | "spawnSync" | "child_process.spawn" | "child_process.spawnSync"
                )
                .then_some(["shell", ":", "true"]),
            ),
            _ => (false, None),
        };
        if !direct && shell_option.is_none() {
            continue;
        }
        let tail = &tokens[index + 2..];
        let mut depth = 0usize;
        let mut first_end = None;
        let mut second_end = None;
        for (i, &token) in tail.iter().enumerate() {
            budget = budget.checked_sub(1).ok_or(())?;
            match token {
                ")" if depth == 0 => {
                    let end = if sink == "Function" {
                        i
                    } else if lang == LanguageId::TypeScript && shell_option.is_some() {
                        // The three-argument spawn form sends both command and argv
                        // through the shell. Its options object comes afterward.
                        second_end.unwrap_or_else(|| first_end.unwrap_or(i))
                    } else {
                        first_end.unwrap_or(i)
                    };
                    if (direct
                        || shell_option
                            .is_some_and(|opt| tail[end..i].windows(3).any(|w| w == opt)))
                        && let Some(hit) = check(&tail[..end])
                    {
                        return Ok(Some((sink, hit)));
                    }
                    break;
                }
                "," if depth == 0 && first_end.is_none() => first_end = Some(i),
                "," if depth == 0 && second_end.is_none() => second_end = Some(i),
                "(" | "[" | "{" => depth += 1,
                ")" | "]" | "}" => depth = depth.saturating_sub(1),
                _ => {}
            }
        }
    }
    Ok(None)
}

fn check_polyglot_host_env_taint(
    ctx: &NonShellExprContext<'_>,
    snippet: &EmbeddedSnippet,
    raw_script: &str,
    tainted_env: &DetMap<String, (String, Option<FileSpan>)>,
    out_nodes: &mut Vec<ResourceNode>,
) -> bool {
    if tainted_env.is_empty() || !matches!(ctx.lang, LanguageId::Python | LanguageId::TypeScript) {
        return false;
    }
    let mut open = None;
    let mut ts_block_depth = 0usize;
    let mut tainted_locals: DetMap<String, (String, String, Option<FileSpan>)> = DetMap::new();
    let mut voff = 0usize;
    let body_script = if raw_script.trim_start().starts_with("#!")
        && let Some(pos) = raw_script.find('\n')
    {
        &raw_script[pos + 1..]
    } else {
        raw_script
    };

    let mut budget_exhausted = false;
    for line in body_script.split('\n') {
        if out_nodes.len() >= ctx.max_nodes && !line.trim().is_empty() {
            return true;
        }
        let trimmed = line.trim_start();
        let was_open = open.is_some();
        let tokens = polyglot_tokens(trimmed, ctx.lang, &mut open);
        if !tokens.is_empty() {
            let top_level = line == trimmed && ts_block_depth == 0;
            if ctx.lang == LanguageId::TypeScript {
                for token in &tokens {
                    match *token {
                        "{" => ts_block_depth += 1,
                        "}" => ts_block_depth = ts_block_depth.saturating_sub(1),
                        _ => {}
                    }
                }
            }
            // Track local variable bindings from tainted host env or prior tainted locals.
            if !was_open
                && open.is_none()
                && tokens
                    .first()
                    .is_some_and(|token| trimmed.starts_with(*token))
                && let Some((lhs, rhs)) = parse_simple_assignment_lhs(line, ctx.lang)
            {
                if ctx.lang == LanguageId::TypeScript
                    && lhs.starts_with('{')
                    && lhs.ends_with('}')
                    && matches!(rhs.trim_end_matches(';').trim(), "process.env")
                {
                    for part in lhs[1..lhs.len() - 1].split(',') {
                        let tok = part.trim();
                        let (env_key, local_name) = tok
                            .split_once(':')
                            .map_or((tok, tok), |(k, v)| (k.trim(), v.trim()));
                        let local_name = local_name.split('=').next().unwrap_or(local_name).trim();
                        if is_simple_identifier(local_name)
                            && let Some((reason, origin)) = tainted_env.get(env_key)
                        {
                            tainted_locals.insert(
                                local_name.to_string(),
                                (env_key.to_string(), reason.clone(), origin.clone()),
                            );
                        }
                    }
                } else if is_simple_identifier(lhs) {
                    let rhs = polyglot_tokens(rhs, ctx.lang, &mut None);
                    if let Some(hit) =
                        tainted_expression(&rhs, ctx.lang, tainted_env, &tainted_locals)
                    {
                        tainted_locals.insert(lhs.to_string(), hit);
                    } else if top_level
                        && let [value] | [value, ";"] = rhs.as_slice()
                        && (value.len() >= 2
                            && matches!(value.as_bytes()[0], b'\'' | b'"')
                            && value.as_bytes()[0] == value.as_bytes()[value.len() - 1])
                    {
                        tainted_locals.remove(lhs);
                    }
                }
            }

            // Inspect the command argument only and preserve the original source for its span.
            let hit = polyglot_sink_arguments(&tokens, ctx.lang, |args| {
                tainted_expression(args, ctx.lang, tainted_env, &tainted_locals)
            });
            budget_exhausted |= hit.is_err();
            if let Ok(Some((sink, (key, reason, origin)))) = hit {
                let lead = line.len() - trimmed.len();
                let vspan = SourceSpan::new((voff + lead) as u32, (voff + line.len()) as u32);
                let host_span = snippet.map_span(vspan);
                let lang_name = if ctx.lang == LanguageId::Python {
                    "Python"
                } else {
                    "JavaScript/TypeScript"
                };
                let mut attrs = DetMap::new();
                attrs.insert("issue".into(), "host_tainted_command".into());
                attrs.insert("variable".into(), key.clone());
                attrs.insert(
                    "reason".into(),
                    format!(
                        "Tainted host env `{key}` ({reason}) flows into {lang_name} sink `{sink}`"
                    ),
                );
                out_nodes.push(ResourceNode {
                    id: format!(
                        "shell:host_tainted_command:polyglot:{key}:{}",
                        host_span.start_byte
                    ),
                    kind: "ShellIssue".into(),
                    name: key,
                    namespace: None,
                    deployment_unit: Some(ctx.path.as_str().to_string()),
                    attributes: attrs,
                    attribute_origins: DetMap::new(),
                    labels: DetMap::new(),
                    edges: Vec::new(),
                    origin: Some(OriginSpan {
                        template_span: FileSpan {
                            path: ctx.path.clone(),
                            span: host_span,
                        },
                        value_origin: origin.map(Box::new),
                        helper_chain: Vec::new(),
                    }),
                });
            }
        }
        voff += line.len() + 1;
    }
    budget_exhausted
}

fn is_unpinned_gha_action(uses: &str) -> bool {
    let trimmed = uses.trim();
    if trimmed.is_empty() || trimmed.starts_with("./") {
        return false;
    }
    if let Some(image) = trimmed.strip_prefix("docker://") {
        return !image.rsplit_once("@sha256:").is_some_and(|(name, digest)| {
            !name.is_empty() && digest.len() == 64 && digest.bytes().all(|b| b.is_ascii_hexdigit())
        });
    }
    let Some((_, ref_str)) = trimmed.rsplit_once('@') else {
        return true;
    };
    !(ref_str.len() == 40 && ref_str.bytes().all(|b| b.is_ascii_hexdigit()))
}

pub fn is_github_actions_path(path: &RepoPath) -> bool {
    let s = path.as_str();
    let in_workflows = s.starts_with(".github/workflows/") || s.contains("/.github/workflows/");
    in_workflows
        && path
            .extension()
            .is_some_and(|e| e.eq_ignore_ascii_case("yml") || e.eq_ignore_ascii_case("yaml"))
}

pub fn is_gitlab_ci_path(path: &RepoPath) -> bool {
    matches!(path.file_name(), ".gitlab-ci.yml" | ".gitlab-ci.yaml")
}

fn parse_triggers(on_val: Option<&Value>) -> (Vec<String>, bool) {
    let mut triggers = Vec::new();
    match on_val {
        Some(Value::String(s)) => triggers.push(s.clone()),
        Some(Value::Array(arr)) => {
            for v in arr {
                if let Some(s) = v.as_str() {
                    triggers.push(s.to_string());
                }
            }
        }
        Some(Value::Object(map)) => {
            for k in map.keys() {
                triggers.push(k.clone());
            }
        }
        _ => {}
    }
    let untrusted = triggers
        .iter()
        .any(|t| t == "pull_request_target" || t == "workflow_run");
    (triggers, untrusted)
}

fn evaluate_permissions(val: Option<&Value>) -> (bool, bool) {
    match val {
        None => (false, false),
        Some(Value::String(s)) => (true, s == "write-all"),
        Some(_) => (true, false),
    }
}

fn resolve_repo_root_local(raw: &str) -> Option<RepoPath> {
    let cleaned = raw.trim().trim_start_matches("./").trim_start_matches('/');
    if cleaned.contains("..") {
        return None;
    }
    RepoPath::new(cleaned).ok()
}

/// Analyzes a GitHub Actions workflow YAML offline, modeling trigger trust,
/// permissions, reusable job `uses:` edges/boundaries, expression injection
/// in `run:`, deprecated workflow commands, and cache usage (`ADR-018`, `ADR-021`).
pub fn analyze_github_actions(
    path: &RepoPath,
    src: &str,
    workspace_files: &DetMap<RepoPath, String>,
    limits: FuelLimits,
) -> UnitFacts {
    analyze_github_actions_with_rules(path, src, workspace_files, limits, None)
}

pub fn analyze_github_actions_with_rules(
    path: &RepoPath,
    src: &str,
    workspace_files: &DetMap<RepoPath, String>,
    limits: FuelLimits,
    known_rule_ids: Option<&DetSet<String>>,
) -> UnitFacts {
    analyze_github_actions_with_snippets(path, src, workspace_files, limits, known_rule_ids).0
}

/// GitHub Actions analyzer returning both `UnitFacts` (including `ShellIssue` nodes with
/// cross-layer host env/taint origins) and embedded shell/polyglot `EmbeddedSnippet`s (`ADR-022`).
pub fn analyze_github_actions_with_snippets(
    path: &RepoPath,
    src: &str,
    workspace_files: &DetMap<RepoPath, String>,
    limits: FuelLimits,
    known_rule_ids: Option<&DetSet<String>>,
) -> (UnitFacts, Vec<EmbeddedSnippet>) {
    let mut facts = empty_ci_unit(path, src, known_rule_ids);
    let mut snippets = Vec::new();
    let Ok(doc) = serde_saphyr::from_str::<Value>(src) else {
        facts.boundary_notices.push((
            DiagnosticCode::InvalidKubernetesYaml.as_str().to_string(),
            "Cannot parse GitHub Actions workflow YAML".to_string(),
        ));
        return (facts, snippets);
    };

    let line_idx = YamlLineIndex::new(src);
    let mut scan_cursor = 0usize;
    let mut polyglot_budget_exhausted = false;

    // Note: YAML 1.1 parsers may parse `on:` as boolean key `"true"`.
    let on_val = doc.get("on").or_else(|| doc.get("true"));
    let (triggers, untrusted_trigger) = parse_triggers(on_val);
    let is_workflow_run = triggers.iter().any(|t| t == "workflow_run");
    let is_pr_or_untrusted = untrusted_trigger
        || triggers.iter().any(|t| {
            matches!(
                t.as_str(),
                "pull_request" | "pull_request_review" | "pull_request_review_comment"
            )
        });
    let (wf_perm_explicit, wf_write_all) = evaluate_permissions(doc.get("permissions"));
    let wf_env = collect_env_map(path, &line_idx, doc.get("env"));
    let (wf_env_keys, wf_tainted_env) = (wf_env.keys, wf_env.tainted);
    let wf_default_shell = doc
        .get("defaults")
        .and_then(|d| d.get("run"))
        .and_then(|r| r.get("shell"))
        .and_then(Value::as_str)
        .and_then(classify_interpreter_spec);

    let mut wf_attrs = DetMap::new();
    wf_attrs.insert("source_kind".to_string(), "github_actions".to_string());
    if !triggers.is_empty() {
        wf_attrs.insert("triggers".to_string(), triggers.join(","));
    }
    wf_attrs.insert(
        "untrusted_trigger".to_string(),
        untrusted_trigger.to_string(),
    );
    wf_attrs.insert(
        "permissions_explicit".to_string(),
        wf_perm_explicit.to_string(),
    );
    wf_attrs.insert(
        "write_all_permissions".to_string(),
        wf_write_all.to_string(),
    );

    // Pre-collect all job/step env declarations so out-of-scope cross-job references point to them.
    let mut all_declared_env: DetMap<String, (String, Option<FileSpan>)> = DetMap::new();
    if let Some(jobs) = doc.get("jobs").and_then(Value::as_object) {
        for (jid, jval) in jobs {
            let job_declared = collect_env_map(path, &line_idx, jval.get("env"));
            for k in job_declared.keys {
                all_declared_env.entry(k.clone()).or_insert_with(|| {
                    (
                        format!("env `{k}` is declared in job `{jid}` and out of scope here"),
                        job_declared.spans.get(&k).cloned().flatten(),
                    )
                });
            }
            if let Some(steps) = jval.get("steps").and_then(Value::as_array) {
                for step in steps {
                    let step_declared = collect_env_map(path, &line_idx, step.get("env"));
                    for k in step_declared.keys {
                        all_declared_env.entry(k.clone()).or_insert_with(|| {
                            (
                                format!("env `{k}` is declared in another step of job `{jid}` and out of scope here"),
                                step_declared.spans.get(&k).cloned().flatten(),
                            )
                        });
                    }
                }
            }
        }
    }

    let mut wf_edges = Vec::new();
    if let Some(jobs) = doc.get("jobs").and_then(Value::as_object) {
        for (job_id, job_val) in jobs {
            if facts.resources.len() >= limits.max_graph_nodes {
                facts.boundary_notices.push((
                    DiagnosticCode::ResourceBudgetExceeded.as_str().to_string(),
                    format!(
                        "GitHub Actions job limit exceeded ({})",
                        limits.max_graph_nodes
                    ),
                ));
                break;
            }
            let (job_perm_explicit, job_write_all) =
                evaluate_permissions(job_val.get("permissions"));
            let job_env = collect_env_map(path, &line_idx, job_val.get("env"));
            let (job_env_keys, job_tainted_env) = (job_env.keys, job_env.tainted);
            let job_default_shell = job_val
                .get("defaults")
                .and_then(|d| d.get("run"))
                .and_then(|r| r.get("shell"))
                .and_then(Value::as_str)
                .and_then(classify_interpreter_spec)
                .or_else(|| wf_default_shell.clone());
            let windows_runner = is_windows_runner(job_val.get("runs-on"));

            let mut job_attrs = DetMap::new();
            job_attrs.insert("source_kind".to_string(), "github_actions".to_string());
            job_attrs.insert(
                "untrusted_trigger".to_string(),
                untrusted_trigger.to_string(),
            );
            job_attrs.insert(
                "permissions_explicit".to_string(),
                (job_perm_explicit || wf_perm_explicit).to_string(),
            );
            job_attrs.insert(
                "write_all_permissions".to_string(),
                (job_write_all || (!job_perm_explicit && wf_write_all)).to_string(),
            );

            let mut job_edges = Vec::new();
            if let Some(uses) = job_val.get("uses").and_then(Value::as_str) {
                if uses.starts_with("./") {
                    if let Some(target_path) = resolve_repo_root_local(uses)
                        && target_path != *path
                        && workspace_files.contains_key(&target_path)
                    {
                        let edge = ResourceEdge {
                            target_kind: "GitHubWorkflow".to_string(),
                            target_name: target_path.as_str().to_string(),
                            target_namespace: None,
                            relation: "calls_workflow".to_string(),
                        };
                        wf_edges.push(edge.clone());
                        job_edges.push(edge);
                    } else if uses.trim_start_matches("./") == path.as_str() {
                        facts.boundary_notices.push((
                            DiagnosticCode::TerraformModuleCycle.as_str().to_string(),
                            format!("Self-recursive reusable workflow ignored: {uses}"),
                        ));
                    } else {
                        facts.boundary_notices.push((
                            DiagnosticCode::ExternalModuleUnresolved
                                .as_str()
                                .to_string(),
                            format!("Local reusable workflow not found: {uses}"),
                        ));
                    }
                } else {
                    job_attrs.insert("remote_reusable_workflow".to_string(), uses.to_string());
                    facts.boundary_notices.push((
                        DiagnosticCode::ExternalModuleUnresolved
                            .as_str()
                            .to_string(),
                        format!("Remote reusable workflow unresolved offline: {uses}"),
                    ));
                }
            }

            let mut untrusted_expr_in_run = false;
            let mut has_curl_pipe_shell = false;
            let mut has_unquoted_eval = false;
            let mut deprecated_syntax = false;
            let mut uses_cache = false;
            let mut downloads_artifact = false;
            let mut checks_out_pr_head = false;
            let mut runs_script_after_checkout = false;
            let mut has_unpinned_action = job_val
                .get("uses")
                .and_then(Value::as_str)
                .is_some_and(is_unpinned_gha_action);
            let mut job_github_env_exports: DetSet<String> = DetSet::new();
            let mut job_dynamic_github_env = false;

            if let Some(steps) = job_val.get("steps").and_then(Value::as_array) {
                for step in steps {
                    if let Some(uses) = step.get("uses").and_then(Value::as_str) {
                        if is_unpinned_gha_action(uses) {
                            has_unpinned_action = true;
                        }
                        if uses.contains("actions/cache") {
                            uses_cache = true;
                        }
                        if uses.contains("actions/download-artifact")
                            || uses.contains("action-download-artifact")
                        {
                            downloads_artifact = true;
                        }
                        if uses.contains("actions/checkout")
                            && let Some(ref_val) = step
                                .get("with")
                                .and_then(|w| w.get("ref"))
                                .and_then(Value::as_str)
                            && (ref_val.contains("github.event.pull_request.head")
                                || ref_val.contains("github.head_ref"))
                        {
                            checks_out_pr_head = true;
                        } else if checks_out_pr_head && uses.starts_with("./") {
                            runs_script_after_checkout = true;
                        }
                    }
                    if let Some(with_obj) = step.get("with").and_then(Value::as_object)
                        && with_obj.contains_key("cache")
                    {
                        uses_cache = true;
                    }
                    let Some(run_script) = step.get("run").and_then(Value::as_str) else {
                        continue;
                    };
                    if checks_out_pr_head {
                        runs_script_after_checkout = true;
                    }
                    if run_script.contains("::set-output") || run_script.contains("::save-state") {
                        deprecated_syntax = true;
                    }

                    let step_env = collect_env_map(path, &line_idx, step.get("env"));
                    let (step_env_keys, step_tainted_env) = (step_env.keys, step_env.tainted);
                    let mut defined_env: DetSet<String> =
                        GHA_BUILTIN_ENV.iter().map(|s| (*s).to_string()).collect();
                    defined_env.extend(wf_env_keys.iter().cloned());
                    defined_env.extend(job_env_keys.iter().cloned());
                    defined_env.extend(step_env_keys.iter().cloned());
                    defined_env.extend(job_github_env_exports.iter().cloned());

                    let mut tainted_env = wf_tainted_env.clone();
                    tainted_env.retain(|key, _| {
                        !job_env_keys.contains(key) && !step_env_keys.contains(key)
                    });
                    for (k, v) in &job_tainted_env {
                        if step_env_keys.contains(k) {
                            continue;
                        }
                        tainted_env.insert(k.clone(), v.clone());
                    }
                    for (k, v) in &step_tainted_env {
                        tainted_env.insert(k.clone(), v.clone());
                    }

                    let mut out_of_scope_vars = DetMap::new();
                    for (k, info) in &all_declared_env {
                        if !defined_env.contains(k) {
                            out_of_scope_vars.insert(k.clone(), info.clone());
                        }
                    }

                    let step_shell = step
                        .get("shell")
                        .and_then(Value::as_str)
                        .and_then(classify_interpreter_spec);
                    let target = step_shell
                        .or_else(|| job_default_shell.clone())
                        .or_else(|| classify_shebang(run_script).map(|(t, _)| t))
                        .unwrap_or_else(|| {
                            if windows_runner {
                                EmbeddedScriptTarget::Unsupported("pwsh".into())
                            } else {
                                EmbeddedScriptTarget::shell(ShellDialect::Bash, false, true)
                            }
                        });

                    let fallback = origin_for_needle(
                        path,
                        src,
                        run_script
                            .lines()
                            .find(|l| !l.trim().is_empty())
                            .unwrap_or("run:"),
                    )
                    .template_span
                    .span;
                    let located = locate_yaml_script_lines(&line_idx, run_script, &mut scan_cursor);

                    match target {
                        EmbeddedScriptTarget::Shell {
                            dialect,
                            explicit_dialect,
                            default_pipefail,
                        } => {
                            let snippet = if !located.is_empty() {
                                EmbeddedSnippet::from_host_lines(
                                    LanguageId::Shell,
                                    Some(dialect),
                                    &located,
                                    fallback,
                                    false,
                                )
                            } else {
                                EmbeddedSnippet {
                                    language: LanguageId::Shell,
                                    dialect: Some(dialect),
                                    virtual_source: run_script.to_string(),
                                    line_map: Vec::new(),
                                    fallback_host_span: fallback,
                                }
                            };
                            let host = HostScriptContext {
                                host_path: Some(path.clone()),
                                dialect: Some(dialect),
                                explicit_dialect,
                                default_pipefail,
                                closed_host_env: !job_dynamic_github_env,
                                defined_env,
                                allowed_env_prefixes: GHA_ALLOWED_ENV_PREFIXES
                                    .iter()
                                    .map(|s| (*s).to_string())
                                    .collect(),
                                out_of_scope_vars,
                                tainted_env,
                            };
                            let remaining =
                                limits.max_graph_nodes.saturating_sub(facts.resources.len());
                            let rep = analyze_shell_with_context(&snippet, &host, remaining);
                            untrusted_expr_in_run |= rep.has_untrusted_gha_expr;
                            has_curl_pipe_shell |= rep.has_curl_pipe_shell;
                            has_unquoted_eval |= rep.has_unquoted_eval;
                            job_github_env_exports.extend(rep.github_env_exports);
                            if rep.writes_dynamic_github_env {
                                job_dynamic_github_env = true;
                            }
                            facts.resources.extend(rep.issue_nodes);
                            snippets.push(snippet);
                        }
                        EmbeddedScriptTarget::Language(lang) => {
                            let body_lines: &[(&str, u32, u32)] = if located
                                .first()
                                .is_some_and(|(t, _, _)| t.trim_start().starts_with("#!"))
                            {
                                &located[1..]
                            } else {
                                &located
                            };
                            let snippet = if !body_lines.is_empty() {
                                EmbeddedSnippet::from_host_lines(
                                    lang, None, body_lines, fallback, true,
                                )
                            } else {
                                EmbeddedSnippet::from_host_lines(
                                    lang,
                                    None,
                                    &[(run_script, fallback.start_byte, fallback.end_byte)],
                                    fallback,
                                    true,
                                )
                            };
                            let remaining =
                                limits.max_graph_nodes.saturating_sub(facts.resources.len());
                            let before = facts.resources.len();
                            let expr_ctx = NonShellExprContext {
                                path,
                                lang,
                                defined_env: &defined_env,
                                out_of_scope_vars: &out_of_scope_vars,
                                closed_env: !job_dynamic_github_env,
                                max_nodes: before + remaining,
                            };
                            check_non_shell_gha_expressions(
                                &expr_ctx,
                                &snippet,
                                run_script,
                                &mut facts.resources,
                            );
                            polyglot_budget_exhausted |= check_polyglot_host_env_taint(
                                &expr_ctx,
                                &snippet,
                                run_script,
                                &tainted_env,
                                &mut facts.resources,
                            );
                            if facts.resources[before..].iter().any(|n| {
                                n.attributes.get("issue").map(String::as_str)
                                    == Some("host_tainted_command")
                            }) {
                                untrusted_expr_in_run = true;
                            }
                            snippets.push(snippet);
                        }
                        EmbeddedScriptTarget::Unsupported(_) => {}
                    }
                }
            }
            job_attrs.insert(
                "untrusted_expr_in_run".to_string(),
                untrusted_expr_in_run.to_string(),
            );
            job_attrs.insert(
                "checks_out_pr_head".to_string(),
                checks_out_pr_head.to_string(),
            );
            job_attrs.insert(
                "runs_script_after_checkout".to_string(),
                runs_script_after_checkout.to_string(),
            );
            job_attrs.insert(
                "has_unpinned_action".to_string(),
                has_unpinned_action.to_string(),
            );
            job_attrs.insert(
                "has_curl_pipe_shell".to_string(),
                has_curl_pipe_shell.to_string(),
            );
            job_attrs.insert(
                "has_unquoted_eval".to_string(),
                has_unquoted_eval.to_string(),
            );
            job_attrs.insert(
                "deprecated_syntax".to_string(),
                deprecated_syntax.to_string(),
            );
            job_attrs.insert("uses_cache".to_string(), uses_cache.to_string());
            if is_workflow_run && downloads_artifact {
                job_attrs.insert("workflow_run_downloads_artifact".into(), "true".into());
            }
            let high_timeout_risk = is_self_hosted_runner(job_val.get("runs-on"))
                || job_val
                    .get("services")
                    .and_then(Value::as_object)
                    .is_some_and(|m| !m.is_empty())
                || job_val.pointer("/strategy/matrix").is_some();
            if job_val.get("uses").is_none()
                && job_val.get("timeout-minutes").is_none()
                && high_timeout_risk
            {
                job_attrs.insert("missing_timeout_minutes".into(), "true".into());
            }
            if is_pr_or_untrusted && is_self_hosted_runner(job_val.get("runs-on")) {
                job_attrs.insert("untrusted_self_hosted_runner".into(), "true".into());
            }

            facts.resources.push(ResourceNode {
                id: format!("gha-job:{}:{job_id}", path.as_str()),
                kind: "GitHubWorkflowJob".to_string(),
                name: job_id.clone(),
                namespace: None,
                deployment_unit: Some(".github/workflows".to_string()),
                attributes: job_attrs,
                attribute_origins: DetMap::new(),
                labels: DetMap::new(),
                edges: job_edges,
                origin: Some(origin_for_needle(path, src, job_id)),
            });
        }
    }

    facts.resources.push(ResourceNode {
        id: format!("gha-wf:{}", path.as_str()),
        kind: "GitHubWorkflow".to_string(),
        name: path.file_name().to_string(),
        namespace: None,
        deployment_unit: Some(".github/workflows".to_string()),
        attributes: wf_attrs,
        attribute_origins: DetMap::new(),
        labels: DetMap::new(),
        edges: wf_edges,
        origin: Some(origin_for_needle(path, src, path.file_name())),
    });

    if polyglot_budget_exhausted {
        facts.boundary_notices.push((
            DiagnosticCode::ResourceBudgetExceeded.as_str().to_string(),
            "GitHub Actions embedded command taint analysis exceeded its budget".to_string(),
        ));
    }
    (facts, snippets)
}

fn extract_gitlab_image_name(val: Option<&Value>) -> Option<&str> {
    match val? {
        Value::String(s) => Some(s.trim()).filter(|s| !s.is_empty()),
        Value::Object(map) => map
            .get("name")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty()),
        _ => None,
    }
}

fn image_is_mutable_or_untagged(img: &str) -> bool {
    if img.is_empty() || img.contains("@sha256:") || img.contains('$') {
        return false;
    }
    let last_seg = img.rsplit('/').next().unwrap_or(img);
    img.ends_with(":latest") || !last_seg.contains(':')
}

fn variables_map_has_inline_secret(val: Option<&Value>) -> bool {
    let Some(map) = val.and_then(Value::as_object) else {
        return false;
    };
    const SENSITIVE_KEYS: &[&str] = &[
        "SECRET",
        "PASSWORD",
        "PASSWD",
        "TOKEN",
        "API_KEY",
        "APIKEY",
        "PRIVATE_KEY",
    ];
    for (k, v) in map {
        let ku = k.to_ascii_uppercase();
        if !SENSITIVE_KEYS.iter().any(|needle| ku.contains(needle)) {
            continue;
        }
        let (raw_val, masked) = match v {
            Value::String(s) => (s.trim(), false),
            Value::Object(obj) => (
                obj.get("value")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .unwrap_or(""),
                obj.get("masked").and_then(Value::as_bool) == Some(true),
            ),
            _ => ("", false),
        };
        if !masked && !raw_val.is_empty() && !raw_val.starts_with('$') {
            return true;
        }
    }
    false
}

fn is_self_hosted_runner(runs_on: Option<&Value>) -> bool {
    let is_sh = |s: &str| s.trim().eq_ignore_ascii_case("self-hosted");
    match runs_on {
        Some(Value::String(s)) => is_sh(s),
        Some(Value::Array(arr)) => arr.iter().filter_map(Value::as_str).any(is_sh),
        Some(Value::Object(map)) => {
            let group_hit = map.get("group").and_then(Value::as_str).is_some_and(is_sh);
            let label_hit = match map.get("labels") {
                Some(Value::String(s)) => is_sh(s),
                Some(Value::Array(arr)) => arr.iter().filter_map(Value::as_str).any(is_sh),
                _ => false,
            };
            group_hit || label_hit
        }
        _ => false,
    }
}

fn variables_disable_docker_tls(vars: Option<&Value>) -> bool {
    let Some(map) = vars.and_then(Value::as_object) else {
        return false;
    };
    match map.get("DOCKER_TLS_CERTDIR") {
        Some(Value::String(s)) => s.is_empty(),
        Some(Value::Object(obj)) => obj.get("value").and_then(Value::as_str) == Some(""),
        _ => false,
    }
}

fn is_security_gitlab_job(job_name: &str, job_obj: &serde_json::Map<String, Value>) -> bool {
    const TOKENS: &[&str] = &[
        "sast",
        "secret",
        "security",
        "audit",
        "dast",
        "dependency_scanning",
        "container_scanning",
    ];
    let name_l = job_name.to_ascii_lowercase();
    if TOKENS.iter().any(|t| name_l.contains(t)) {
        return true;
    }
    if job_obj
        .get("stage")
        .and_then(Value::as_str)
        .is_some_and(|st| {
            let st_l = st.to_ascii_lowercase();
            TOKENS.iter().any(|t| st_l.contains(t))
        })
    {
        return true;
    }
    job_obj
        .get("artifacts")
        .and_then(|a| a.get("reports"))
        .and_then(Value::as_object)
        .is_some_and(|reports| {
            reports.keys().any(|k| {
                matches!(
                    k.as_str(),
                    "sast"
                        | "secret_detection"
                        | "dependency_scanning"
                        | "container_scanning"
                        | "dast"
                )
            })
        })
}

fn is_hex_sha40(s: &str) -> bool {
    s.len() == 40 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn collect_gitlab_jobs(
    cur_path: &RepoPath,
    cur_src: &str,
    workspace_files: &DetMap<RepoPath, String>,
    visited: &mut DetSet<RepoPath>,
    limits: FuelLimits,
    facts: &mut UnitFacts,
    snippets: &mut Vec<EmbeddedSnippet>,
) {
    if !visited.insert(cur_path.clone()) {
        facts.boundary_notices.push((
            DiagnosticCode::TerraformModuleCycle.as_str().to_string(),
            format!("Cyclic GitLab CI include detected at {}", cur_path.as_str()),
        ));
        return;
    }

    let Ok(doc) = serde_saphyr::from_str::<Value>(cur_src) else {
        facts.boundary_notices.push((
            DiagnosticCode::InvalidKubernetesYaml.as_str().to_string(),
            format!("Cannot parse GitLab CI YAML: {}", cur_path.as_str()),
        ));
        return;
    };

    let mut include_edges = Vec::new();
    let mut has_unpinned_external_include = false;
    if let Some(inc) = doc.get("include") {
        let items: Vec<&Value> = match inc {
            Value::Array(arr) => arr.iter().collect(),
            other => vec![other],
        };
        for item in items {
            match item {
                Value::String(s) => {
                    if s.starts_with("http://") || s.starts_with("https://") {
                        has_unpinned_external_include = true;
                    }
                    if let Some(target) = resolve_repo_root_local(s)
                        && let Some(target_src) = workspace_files.get(&target)
                    {
                        include_edges.push(ResourceEdge {
                            target_kind: "GitLabCiFile".to_string(),
                            target_name: target.as_str().to_string(),
                            target_namespace: None,
                            relation: "includes_ci".to_string(),
                        });
                        collect_gitlab_jobs(
                            &target,
                            target_src,
                            workspace_files,
                            visited,
                            limits,
                            facts,
                            snippets,
                        );
                    } else {
                        facts.boundary_notices.push((
                            DiagnosticCode::ExternalModuleUnresolved
                                .as_str()
                                .to_string(),
                            format!("GitLab CI include unresolved: {s}"),
                        ));
                    }
                }
                Value::Object(map) => {
                    if let Some(local) = map.get("local").and_then(Value::as_str) {
                        if let Some(target) = resolve_repo_root_local(local)
                            && let Some(target_src) = workspace_files.get(&target)
                        {
                            include_edges.push(ResourceEdge {
                                target_kind: "GitLabCiFile".to_string(),
                                target_name: target.as_str().to_string(),
                                target_namespace: None,
                                relation: "includes_ci".to_string(),
                            });
                            collect_gitlab_jobs(
                                &target,
                                target_src,
                                workspace_files,
                                visited,
                                limits,
                                facts,
                                snippets,
                            );
                        } else {
                            facts.boundary_notices.push((
                                DiagnosticCode::ExternalModuleUnresolved
                                    .as_str()
                                    .to_string(),
                                format!("GitLab CI local include not found: {local}"),
                            ));
                        }
                    } else {
                        if map.get("remote").and_then(Value::as_str).is_some()
                            && map
                                .get("integrity")
                                .and_then(Value::as_str)
                                .is_none_or(|s| s.trim().is_empty())
                        {
                            has_unpinned_external_include = true;
                        }
                        if map.get("project").and_then(Value::as_str).is_some()
                            && !map
                                .get("ref")
                                .and_then(Value::as_str)
                                .is_some_and(is_hex_sha40)
                        {
                            has_unpinned_external_include = true;
                        }
                        for remote_key in ["remote", "project", "template"] {
                            if let Some(val) = map.get(remote_key).and_then(Value::as_str) {
                                facts.boundary_notices.push((
                                    DiagnosticCode::ExternalModuleUnresolved
                                        .as_str()
                                        .to_string(),
                                    format!(
                                        "GitLab CI {remote_key} include unresolved offline: {val}"
                                    ),
                                ));
                            }
                        }
                    }
                }
                _ => {}
            }
        }
    }

    let mut file_attrs = DetMap::new();
    file_attrs.insert("source_kind".to_string(), "gitlab_ci".to_string());
    let file_has_cache = doc.get("cache").is_some();
    file_attrs.insert("uses_cache".to_string(), file_has_cache.to_string());
    if variables_map_has_inline_secret(doc.get("variables")) {
        file_attrs.insert("declares_inline_secret_variable".into(), "true".into());
    }
    if variables_disable_docker_tls(doc.get("variables")) {
        file_attrs.insert("disables_docker_tls_certdir".into(), "true".into());
    }
    if has_unpinned_external_include {
        file_attrs.insert("has_unpinned_external_include".into(), "true".into());
    }
    let default_gitlab_image = extract_gitlab_image_name(doc.get("image"))
        .or_else(|| extract_gitlab_image_name(doc.pointer("/default/image")));
    let line_idx = YamlLineIndex::new(cur_src);
    let mut scan_cursor = 0usize;
    let top_vars = collect_env_map(cur_path, &line_idx, doc.get("variables")).keys;
    facts.resources.push(ResourceNode {
        id: format!("gitlab-file:{}", cur_path.as_str()),
        kind: "GitLabCiFile".to_string(),
        name: cur_path.as_str().to_string(),
        namespace: None,
        deployment_unit: Some("gitlab-ci".to_string()),
        attributes: file_attrs,
        attribute_origins: DetMap::new(),
        labels: DetMap::new(),
        edges: include_edges,
        origin: Some(origin_for_needle(cur_path, cur_src, cur_path.file_name())),
    });

    const RESERVED_KEYS: &[&str] = &[
        "stages",
        "variables",
        "include",
        "default",
        "workflow",
        "image",
        "services",
        "before_script",
        "after_script",
        "cache",
    ];
    let Some(map) = doc.as_object() else {
        return;
    };

    let mut all_job_vars: DetMap<String, (String, Option<FileSpan>)> = DetMap::new();
    for (jname, jval) in map {
        if jname.starts_with('.') || RESERVED_KEYS.contains(&jname.as_str()) {
            continue;
        }
        let Some(jobj) = jval.as_object() else {
            continue;
        };
        let job_declared = collect_env_map(cur_path, &line_idx, jobj.get("variables"));
        for k in job_declared.keys {
            all_job_vars.entry(k.clone()).or_insert_with(|| {
                (
                    format!("variable `{k}` is declared in job `{jname}` and out of scope here"),
                    job_declared.spans.get(&k).cloned().flatten(),
                )
            });
        }
    }

    for (job_name, job_val) in map {
        if job_name.starts_with('.') || RESERVED_KEYS.contains(&job_name.as_str()) {
            continue;
        }
        let Some(job_obj) = job_val.as_object() else {
            continue;
        };
        if facts.resources.len() >= limits.max_graph_nodes {
            facts.boundary_notices.push((
                DiagnosticCode::ResourceBudgetExceeded.as_str().to_string(),
                format!("GitLab CI job limit exceeded ({})", limits.max_graph_nodes),
            ));
            break;
        }
        let deprecated = job_obj.contains_key("only") || job_obj.contains_key("except");
        let uses_cache = file_has_cache || job_obj.contains_key("cache");
        let job_vars = collect_env_map(cur_path, &line_idx, job_obj.get("variables")).keys;
        let mut defined_env = top_vars.clone();
        defined_env.extend(job_vars);
        let mut out_of_scope_vars = DetMap::new();
        for (k, info) in &all_job_vars {
            if !defined_env.contains(k) {
                out_of_scope_vars.insert(k.clone(), info.clone());
            }
        }

        let mut has_curl_pipe_shell = false;
        let mut has_unquoted_eval = false;
        let mut threaded_defined_vars: DetSet<String> = DetSet::new();
        for key in ["before_script", "script", "after_script"] {
            if let Some(arr) = job_obj.get(key).and_then(Value::as_array) {
                for line in arr.iter().filter_map(Value::as_str) {
                    let fallback = origin_for_needle(
                        cur_path,
                        cur_src,
                        line.lines().find(|l| !l.trim().is_empty()).unwrap_or(key),
                    )
                    .template_span
                    .span;
                    let located = locate_yaml_script_lines(&line_idx, line, &mut scan_cursor);
                    let target = classify_shebang(line).map(|(t, _)| t).unwrap_or_else(|| {
                        EmbeddedScriptTarget::shell(ShellDialect::PosixSh, false, false)
                    });
                    match target {
                        EmbeddedScriptTarget::Shell {
                            dialect,
                            explicit_dialect,
                            default_pipefail,
                        } => {
                            let snippet = if !located.is_empty() {
                                EmbeddedSnippet::from_host_lines(
                                    LanguageId::Shell,
                                    Some(dialect),
                                    &located,
                                    fallback,
                                    false,
                                )
                            } else {
                                EmbeddedSnippet {
                                    language: LanguageId::Shell,
                                    dialect: Some(dialect),
                                    virtual_source: line.to_string(),
                                    line_map: Vec::new(),
                                    fallback_host_span: fallback,
                                }
                            };
                            let mut cur_env = defined_env.clone();
                            cur_env.extend(threaded_defined_vars.iter().cloned());
                            let host = HostScriptContext {
                                host_path: Some(cur_path.clone()),
                                dialect: Some(dialect),
                                explicit_dialect,
                                default_pipefail,
                                closed_host_env: true,
                                defined_env: cur_env,
                                allowed_env_prefixes: GITLAB_ALLOWED_ENV_PREFIXES
                                    .iter()
                                    .map(|s| (*s).to_string())
                                    .collect(),
                                out_of_scope_vars: out_of_scope_vars.clone(),
                                tainted_env: DetMap::new(),
                            };
                            let remaining =
                                limits.max_graph_nodes.saturating_sub(facts.resources.len());
                            let rep = analyze_shell_with_context(&snippet, &host, remaining);
                            has_curl_pipe_shell |= rep.has_curl_pipe_shell;
                            has_unquoted_eval |= rep.has_unquoted_eval;
                            threaded_defined_vars.extend(rep.defined_vars);
                            facts.resources.extend(rep.issue_nodes);
                            snippets.push(snippet);
                        }
                        EmbeddedScriptTarget::Language(lang) => {
                            let body_lines: &[(&str, u32, u32)] = if located
                                .first()
                                .is_some_and(|(t, _, _)| t.trim_start().starts_with("#!"))
                            {
                                &located[1..]
                            } else {
                                &located
                            };
                            if !body_lines.is_empty() {
                                snippets.push(EmbeddedSnippet::from_host_lines(
                                    lang, None, body_lines, fallback, false,
                                ));
                            }
                        }
                        EmbeddedScriptTarget::Unsupported(_) => {}
                    }
                }
            }
        }
        let mut attrs = DetMap::new();
        attrs.insert("source_kind".to_string(), "gitlab_ci".to_string());
        attrs.insert("deprecated_syntax".to_string(), deprecated.to_string());
        attrs.insert("uses_cache".to_string(), uses_cache.to_string());
        attrs.insert(
            "has_curl_pipe_shell".to_string(),
            has_curl_pipe_shell.to_string(),
        );
        attrs.insert(
            "has_unquoted_eval".to_string(),
            has_unquoted_eval.to_string(),
        );
        if let Some(stage) = job_obj.get("stage").and_then(Value::as_str) {
            attrs.insert("stage".to_string(), stage.to_string());
        }
        let effective_image =
            extract_gitlab_image_name(job_obj.get("image")).or(default_gitlab_image);
        if effective_image.is_some_and(image_is_mutable_or_untagged) {
            attrs.insert("uses_mutable_latest_image".into(), "true".into());
        }
        if variables_map_has_inline_secret(job_obj.get("variables")) {
            attrs.insert("declares_inline_secret_variable".into(), "true".into());
        }
        if variables_disable_docker_tls(job_obj.get("variables")) {
            attrs.insert("disables_docker_tls_certdir".into(), "true".into());
        }
        if is_security_gitlab_job(job_name, job_obj)
            && job_obj.get("allow_failure").and_then(Value::as_bool) == Some(true)
        {
            attrs.insert("security_job_allows_failure".into(), "true".into());
        }
        facts.resources.push(ResourceNode {
            id: format!("gitlab-job:{}:{job_name}", cur_path.as_str()),
            kind: "GitLabCiJob".to_string(),
            name: job_name.clone(),
            namespace: None,
            deployment_unit: Some("gitlab-ci".to_string()),
            attributes: attrs,
            attribute_origins: DetMap::new(),
            labels: DetMap::new(),
            edges: Vec::new(),
            origin: Some(origin_for_needle(cur_path, cur_src, job_name)),
        });
    }
}

/// Analyzes a GitLab CI configuration offline with cycle-guarded local `include:`
/// resolution and explicit boundary notices for remote/project/template includes.
pub fn analyze_gitlab_ci(
    path: &RepoPath,
    src: &str,
    workspace_files: &DetMap<RepoPath, String>,
    limits: FuelLimits,
) -> UnitFacts {
    analyze_gitlab_ci_with_rules(path, src, workspace_files, limits, None)
}

pub fn analyze_gitlab_ci_with_rules(
    path: &RepoPath,
    src: &str,
    workspace_files: &DetMap<RepoPath, String>,
    limits: FuelLimits,
    known_rule_ids: Option<&DetSet<String>>,
) -> UnitFacts {
    analyze_gitlab_ci_with_snippets(path, src, workspace_files, limits, known_rule_ids).0
}

pub fn analyze_gitlab_ci_with_snippets(
    path: &RepoPath,
    src: &str,
    workspace_files: &DetMap<RepoPath, String>,
    limits: FuelLimits,
    known_rule_ids: Option<&DetSet<String>>,
) -> (UnitFacts, Vec<EmbeddedSnippet>) {
    let mut facts = empty_ci_unit(path, src, known_rule_ids);
    let mut visited = DetSet::new();
    let mut snippets = Vec::new();
    collect_gitlab_jobs(
        path,
        src,
        workspace_files,
        &mut visited,
        limits,
        &mut facts,
        &mut snippets,
    );
    (facts, snippets)
}
