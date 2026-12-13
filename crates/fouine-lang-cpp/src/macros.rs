use tree_sitter::Node;

use fouine_core::{DetSet, RepoPath};
use fouine_ir::{LanguageId, LanguageTaintModels, SourceSpan, UnitFacts};

use crate::decl::{ModelHints, lower_cpp_body, pick_param_ident};
use crate::syntax::{
    C_TYPE_QUALIFIERS, clean_cpp_type, is_valid_c_ident, qualified_cpp_name, span_of,
};

pub(crate) type ParsedMacroFnHeader = (String, Vec<(String, Option<String>, String)>);

fn split_top_level_commas(s: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut depth = 0usize;
    let mut start = 0usize;
    for (i, ch) in s.char_indices() {
        match ch {
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                out.push(s[start..i].trim());
                start = i + 1;
            }
            _ => {}
        }
    }
    let tail = s[start..].trim();
    if !tail.is_empty() {
        out.push(tail);
    }
    out
}

fn strip_leading_storage_or_inline(mut s: &str) -> &str {
    loop {
        let trimmed = s.trim_start();
        let mut matched = false;
        for kw in ["static", "inline", "__inline", "__inline__", "extern"] {
            if let Some(rest) = trimmed.strip_prefix(kw)
                && rest.starts_with(char::is_whitespace)
            {
                s = rest;
                matched = true;
                break;
            }
        }
        if !matched {
            return trimmed;
        }
    }
}

fn parse_raw_c_param(
    part: &str,
    extra_qualifiers: &[String],
) -> Option<(String, Option<String>, String)> {
    let trimmed = part.trim();
    if trimmed.is_empty() {
        return None;
    }
    let mut tokens: Vec<(usize, usize, &str)> = Vec::new();
    let bytes = trimmed.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i].is_ascii_alphabetic() || bytes[i] == b'_' {
            let start = i;
            i += 1;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            tokens.push((start, i, &trimmed[start..i]));
        } else {
            i += 1;
        }
    }
    if tokens.len() < 2 {
        return None;
    }
    let cands: Vec<&str> = tokens
        .iter()
        .map(|(_, _, s)| *s)
        .filter(|s| !C_TYPE_QUALIFIERS.contains(s) && !extra_qualifiers.iter().any(|q| q == s))
        .collect();
    let name = pick_param_ident(&cands, extra_qualifiers)?;
    let (name_start, name_end, _) = tokens.iter().rev().find(|(_, _, s)| *s == name)?;
    let before = trimmed[..*name_start].trim();
    let after = trimmed[*name_end..].trim();
    let ty_raw = if after.is_empty() {
        before.to_string()
    } else {
        format!("{before} {after}")
    };
    let cleaned = clean_cpp_type(&ty_raw);
    let pty = (!cleaned.is_empty()).then_some(cleaned);
    Some((name.to_string(), pty, trimmed.to_string()))
}

/// Recognizes generic function-defining C/C++ macro headers (`NAME(fn)`, `NAME_N(fn, T1, p1, ...)`,
/// multi-identifier `TEST_F(Suite, Case)`, or `DEFINE(fn, T1 p1, ...)`), without hardcoding
/// framework or kernel macro names.
pub(crate) fn parse_macro_function_header(
    raw: &str,
    class_stack: &[String],
    extra_qualifiers: &[String],
) -> Option<ParsedMacroFnHeader> {
    let trimmed = strip_leading_storage_or_inline(raw).trim_end();
    if !trimmed.ends_with(')') || trimmed.contains(';') {
        return None;
    }
    let open_idx = trimmed.find('(')?;
    let macro_name = trimmed[..open_idx].trim();
    if !is_valid_c_ident(macro_name)
        || !macro_name.bytes().any(|b| b.is_ascii_uppercase())
        || matches!(
            macro_name,
            "if" | "for"
                | "while"
                | "switch"
                | "catch"
                | "sizeof"
                | "alignof"
                | "typeof"
                | "decltype"
        )
        || class_stack.last().map(String::as_str) == Some(macro_name)
    {
        return None;
    }
    // Verify the opening '(' balances to the very end of the header so adjacent calls
    // don't merge into a false header match.
    let mut depth = 0usize;
    for (rel_idx, ch) in trimmed[open_idx..].char_indices() {
        match ch {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 && open_idx + rel_idx + 1 != trimmed.len() {
                    return None;
                }
            }
            _ => {}
        }
    }
    if depth != 0 {
        return None;
    }

    let inner = &trimmed[open_idx + 1..trimmed.len() - 1];
    let parts = split_top_level_commas(inner);
    if parts.is_empty() {
        return None;
    }

    // 1. Single identifier argument: `SYSCALL_DEFINE0(getpid)`, `PHP_FUNCTION(exec_cmd)`.
    if parts.len() == 1 && is_valid_c_ident(parts[0]) {
        return Some((parts[0].to_string(), Vec::new()));
    }

    // 2. Alternating `(fn_name, type_1, param_1, ..., type_k, param_k)`.
    if parts.len() >= 3 && (parts.len() - 1) % 2 == 0 && is_valid_c_ident(parts[0]) {
        let pair_count = (parts.len() - 1) / 2;
        let all_param_idents = (0..pair_count).all(|i| is_valid_c_ident(parts[2 + 2 * i]));
        let trailing_arity_matches = macro_name
            .as_bytes()
            .last()
            .and_then(|b| b.is_ascii_digit().then_some(usize::from(*b - b'0')))
            == Some(pair_count);
        let any_rich_type = (0..pair_count).any(|i| {
            let t = parts[1 + 2 * i];
            t.contains('*') || t.contains('&') || t.split_whitespace().count() >= 2
        });
        if all_param_idents && (trailing_arity_matches || any_rich_type) {
            let mut params = Vec::with_capacity(pair_count);
            for i in 0..pair_count {
                let ty_raw = parts[1 + 2 * i].trim();
                let pname = parts[2 + 2 * i].trim();
                let cleaned = clean_cpp_type(ty_raw);
                let pty = (!cleaned.is_empty()).then_some(cleaned);
                params.push((pname.to_string(), pty, format!("{ty_raw} {pname}")));
            }
            return Some((parts[0].to_string(), params));
        }
    }

    // 3. Multi-identifier fixture/suite macros: `TEST(Suite, Case)`, `TEST_F(Fixture, Name)`.
    if parts.len() >= 2 && parts.iter().all(|p| is_valid_c_ident(p)) {
        return Some((parts.join("__"), Vec::new()));
    }

    // 4. Typed parameter list: `DEFINE_HANDLER(my_fn, int fd, const char *buf)`.
    if parts.len() >= 2 && is_valid_c_ident(parts[0]) {
        if parts.len() == 2 && parts[1].trim() == "void" {
            return Some((parts[0].to_string(), Vec::new()));
        }
        let parsed: Option<Vec<_>> = parts[1..]
            .iter()
            .map(|p| parse_raw_c_param(p, extra_qualifiers))
            .collect();
        if let Some(params) = parsed {
            return Some((parts[0].to_string(), params));
        }
    }

    None
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn try_extract_macro_define(
    header_text: &str,
    header_span: SourceSpan,
    body: Node<'_>,
    src: &str,
    path: &RepoPath,
    language: LanguageId,
    ns: &str,
    class_stack: &[String],
    file_static_fns: &DetSet<String>,
    models: &LanguageTaintModels,
    hints: ModelHints,
    facts: &mut UnitFacts,
) -> bool {
    let Some((fn_name, parsed_params)) =
        parse_macro_function_header(header_text, class_stack, &models.qualifier_macros)
    else {
        return false;
    };
    let qname = qualified_cpp_name(ns, class_stack, &fn_name);
    let params_info: Vec<(String, Option<String>, String, SourceSpan)> = parsed_params
        .into_iter()
        .map(|(n, ty, raw)| (n, ty, raw, header_span))
        .collect();
    lower_cpp_body(
        qname,
        fn_name,
        None,
        None,
        params_info,
        body,
        src,
        path,
        language,
        file_static_fns,
        models,
        hints,
        facts,
    );
    true
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn try_extract_macro_function_def(
    fn_node: Node<'_>,
    src: &str,
    path: &RepoPath,
    language: LanguageId,
    ns: &str,
    class_stack: &[String],
    file_static_fns: &DetSet<String>,
    models: &LanguageTaintModels,
    hints: ModelHints,
    facts: &mut UnitFacts,
) -> bool {
    if fn_node.child_by_field_name("type").is_some() {
        return false;
    }
    let Some(body) = fn_node.child_by_field_name("body") else {
        return false;
    };
    let header_end = body.start_byte();
    let Some(header_text) = src.get(fn_node.start_byte()..header_end) else {
        return false;
    };
    try_extract_macro_define(
        header_text,
        span_of(fn_node),
        body,
        src,
        path,
        language,
        ns,
        class_stack,
        file_static_fns,
        models,
        hints,
        facts,
    )
}
