#![forbid(unsafe_code)]

//! Single-pass `tree-sitter` structural CST pattern matcher (`ADR-007 §2.2`).
//!
//! Supports the declarative OpenGrep/Semgrep core:
//! - `$VAR`, `$_`, `$...ARGS`, `...` (balanced-delimiter ellipsis)
//! - Structural metavariable unification (re-bound `$X` must match equivalent tokens modulo trivia/parens)
//! - `patterns`, `pattern-either`, `pattern-not`, `pattern-inside`, `pattern-not-inside`
//! - `metavariable-regex` (linear `regex` DFA), `metavariable-comparison`, `focus-metavariable`

use serde::{Deserialize, Serialize};
use tree_sitter::{Node, Tree};

use fouine_core::{DetMap, DetSet, RuleId};
use fouine_ir::SourceSpan;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PatToken {
    Metavar(String),
    Wildcard,
    Ellipsis(Option<String>),
    Literal(String),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CmpOp {
    Lt,
    Le,
    Gt,
    Ge,
    Eq,
    Ne,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleClause {
    Pattern(Vec<PatToken>),
    PatternInside(Vec<PatToken>),
    PatternNot(Vec<PatToken>),
    PatternNotInside(Vec<PatToken>),
    PatternEither(Vec<RuleClause>),
    Patterns(Vec<RuleClause>),
    MetavariableRegex {
        metavariable: String,
        regex: String,
    },
    MetavariableComparison {
        metavariable: String,
        op: CmpOp,
        rhs: String,
    },
    FocusMetavariable(String),
}

/// Tokenizes an OpenGrep/Semgrep pattern snippet into `PatToken`s (normalizing typed
/// metavariables like `(HttpServletRequest $REQ)` -> `$REQ` per `ADR-007 §3`).
pub fn tokenize_pattern(snippet: &str) -> Vec<PatToken> {
    let bytes = snippet.as_bytes();
    let mut out = Vec::new();
    let mut i = 0usize;

    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        // Typed metavariable `(TypeName $VAR)` -> `Metavar("$VAR")`
        if b == b'('
            && let Some(close_rel) = snippet[i + 1..].find(')')
        {
            let inner = snippet[i + 1..i + 1 + close_rel].trim();
            let parts: Vec<&str> = inner.split_whitespace().collect();
            if parts.len() == 2
                && parts[1].starts_with('$')
                && parts[0]
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.' || c == ':')
            {
                out.push(PatToken::Metavar(parts[1].to_string()));
                i += close_rel + 2;
                continue;
            }
        }
        // Ellipsis `...`
        if bytes[i..].starts_with(b"...") {
            out.push(PatToken::Ellipsis(None));
            i += 3;
            continue;
        }
        // Variadic metavariable `$...ARGS` or standard metavariable `$VAR` / `$_`
        if b == b'$' {
            if bytes[i..].starts_with(b"$...") {
                let start = i + 4;
                let mut end = start;
                while end < bytes.len()
                    && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_')
                {
                    end += 1;
                }
                let name = snippet[start..end].to_string();
                out.push(PatToken::Ellipsis(if name.is_empty() {
                    None
                } else {
                    Some(format!("${name}"))
                }));
                i = end;
                continue;
            }
            let start = i;
            let mut end = i + 1;
            while end < bytes.len() && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_') {
                end += 1;
            }
            let name = &snippet[start..end];
            if name == "$_" {
                out.push(PatToken::Wildcard);
            } else if name.len() > 1 {
                out.push(PatToken::Metavar(name.to_string()));
            } else {
                out.push(PatToken::Literal("$".into()));
            }
            i = end;
            continue;
        }
        // Quoted string literal (UTF-8 char-boundary safe on escaped multibyte chars)
        if b == b'"' || b == b'\'' {
            let quote = char::from(b);
            let start = i;
            i += 1;
            let mut escaped = false;
            for ch in snippet[i..].chars() {
                i += ch.len_utf8();
                if escaped {
                    escaped = false;
                    continue;
                }
                if ch == '\\' {
                    escaped = true;
                    continue;
                }
                if ch == quote {
                    break;
                }
            }
            out.push(PatToken::Literal(snippet[start..i].to_string()));
            continue;
        }
        // Identifier or number (ASCII or Unicode alphanumeric)
        if let Some(first_ch) = snippet[i..].chars().next()
            && (first_ch.is_alphanumeric() || first_ch == '_')
        {
            let start = i;
            for ch in snippet[i..].chars() {
                if ch.is_alphanumeric() || ch == '_' {
                    i += ch.len_utf8();
                } else {
                    break;
                }
            }
            out.push(PatToken::Literal(snippet[start..i].to_string()));
            continue;
        }
        // Multi-char ASCII operators
        let two = bytes.get(i..i + 2);
        if matches!(
            two,
            Some(b"==" | b"!=" | b"<=" | b">=" | b"&&" | b"||" | b"::" | b"->" | b"=>" | b":=")
        ) {
            out.push(PatToken::Literal(snippet[i..i + 2].to_string()));
            i += 2;
            continue;
        }
        // Single punctuation / UTF-8 symbol (never slices mid-codepoint!)
        if let Some(ch) = snippet[i..].chars().next() {
            let len = ch.len_utf8();
            out.push(PatToken::Literal(snippet[i..i + len].to_string()));
            i += len;
        } else {
            break;
        }
    }

    out
}

/// Parses simple `metavariable-comparison` expressions like `$BITS < 2048` or `$N >= 10`.
pub fn parse_comparison_expr(expr: &str) -> Option<(String, CmpOp, String)> {
    let ops = [
        ("<=", CmpOp::Le),
        (">=", CmpOp::Ge),
        ("==", CmpOp::Eq),
        ("!=", CmpOp::Ne),
        ("<", CmpOp::Lt),
        (">", CmpOp::Gt),
    ];
    for (sym, op) in ops {
        if let Some((lhs, rhs)) = expr.split_once(sym) {
            let var = lhs.trim();
            let rhs_trim = rhs.trim();
            if var.starts_with('$') && rhs_trim.parse::<f64>().is_ok() {
                return Some((var.to_string(), op, rhs_trim.to_string()));
            }
        }
    }
    None
}

#[derive(Clone, Debug)]
struct SrcToken<'a> {
    text: &'a str,
    start: usize,
    end: usize,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CstMatch {
    pub rule_id: RuleId,
    pub span: SourceSpan,
    pub normalized_match: String,
    pub bindings: DetMap<String, String>,
}

/// Pre-extracts all non-comment leaf tokens from a parsed `tree-sitter::Tree` in O(N) once.
fn collect_leaf_tokens<'a>(tree: &'a Tree, src: &'a str) -> Vec<SrcToken<'a>> {
    let mut out = Vec::new();
    let mut stack = vec![tree.root_node()];
    while let Some(node) = stack.pop() {
        let kind = node.kind();
        if kind.contains("comment") {
            continue;
        }
        if node.child_count() == 0
            || matches!(
                kind,
                "string_literal" | "interpreted_string_literal" | "raw_string_literal" | "string"
            )
        {
            let s = node.start_byte();
            let e = node.end_byte();
            if let Some(txt) = src.get(s..e) {
                let trimmed = txt.trim();
                if !trimmed.is_empty() {
                    out.push(SrcToken {
                        text: trimmed,
                        start: s,
                        end: e,
                    });
                }
            }
        } else {
            let mut c = node.walk();
            let children: Vec<Node<'_>> = node.children(&mut c).collect();
            for ch in children.into_iter().rev() {
                stack.push(ch);
            }
        }
    }
    out
}

fn slice_tokens<'a>(
    tokens: &'a [SrcToken<'a>],
    start_byte: usize,
    end_byte: usize,
) -> &'a [SrcToken<'a>] {
    let lo = tokens.partition_point(|t| t.start < start_byte);
    let hi = tokens.partition_point(|t| t.end <= end_byte);
    if lo <= hi && hi <= tokens.len() {
        &tokens[lo..hi]
    } else {
        &[]
    }
}

/// Strips redundant outer parentheses `(expr)` for trivia/paren-invariant metavariable unification.
fn strip_outer_parens<'a>(mut slice: &'a [SrcToken<'a>]) -> &'a [SrcToken<'a>] {
    while slice.len() >= 2
        && slice.first().unwrap().text == "("
        && slice.last().unwrap().text == ")"
    {
        let mut depth = 0isize;
        let mut wraps_entire = true;
        for (i, tok) in slice.iter().enumerate() {
            if tok.text == "(" {
                depth += 1;
            } else if tok.text == ")" {
                depth -= 1;
                if depth == 0 && i + 1 < slice.len() {
                    wraps_entire = false;
                    break;
                }
            }
        }
        if wraps_entire {
            slice = &slice[1..slice.len() - 1];
        } else {
            break;
        }
    }
    slice
}

fn normalize_token_slice(slice: &[SrcToken<'_>]) -> String {
    strip_outer_parens(slice)
        .iter()
        .map(|t| t.text)
        .collect::<Vec<_>>()
        .join(" ")
}

#[derive(Clone, Debug, Default)]
struct MatchEnv {
    bindings: DetMap<String, (String, SourceSpan)>,
    focus_span: Option<SourceSpan>,
}

/// Matches a compiled `PatToken` sequence against a CST node's token slice, respecting
/// balanced delimiters for `$VAR` and `...` and enforcing metavariable unification!
fn match_tokens_exact(pat: &[PatToken], src: &[SrcToken<'_>], env: &mut MatchEnv) -> bool {
    let src = strip_outer_parens(src);
    match_tokens_rec(pat, src, 0, 0, env)
}

fn match_tokens_rec(
    pat: &[PatToken],
    src: &[SrcToken<'_>],
    pi: usize,
    si: usize,
    env: &mut MatchEnv,
) -> bool {
    if pi == pat.len() {
        return si == src.len();
    }

    match &pat[pi] {
        PatToken::Literal(lit) => {
            if si < src.len() && src[si].text == lit {
                match_tokens_rec(pat, src, pi + 1, si + 1, env)
            } else {
                false
            }
        }
        PatToken::Wildcard | PatToken::Metavar(_) => {
            // A metavariable matches a balanced expression sub-slice of length >= 1.
            let mut depth = 0isize;
            for end in (si + 1)..=src.len() {
                let tok = src[end - 1].text;
                match tok {
                    "(" | "[" | "{" => depth += 1,
                    ")" | "]" | "}" => {
                        depth -= 1;
                        if depth < 0 {
                            break;
                        }
                    }
                    "," | ";" if depth == 0 && end > si + 1 => {
                        // Don't swallow argument separators into a single `$VAR`.
                        break;
                    }
                    _ => {}
                }
                if depth == 0 {
                    let candidate = &src[si..end];
                    let norm = normalize_token_slice(candidate);
                    let span = SourceSpan::new(
                        candidate.first().unwrap().start as u32,
                        candidate.last().unwrap().end as u32,
                    );
                    let saved = env.clone();
                    if let PatToken::Metavar(name) = &pat[pi] {
                        if let Some((prev_norm, _)) = env.bindings.get(name) {
                            if prev_norm != &norm {
                                continue;
                            }
                        } else {
                            env.bindings.insert(name.clone(), (norm, span));
                        }
                    }
                    if match_tokens_rec(pat, src, pi + 1, end, env) {
                        return true;
                    }
                    *env = saved;
                }
            }
            false
        }
        PatToken::Ellipsis(opt_name) => {
            // Ellipsis matches 0 or more balanced tokens (respecting outer delimiter depth).
            let mut depth = 0isize;
            for end in si..=src.len() {
                if end > si {
                    match src[end - 1].text {
                        "(" | "[" | "{" => depth += 1,
                        ")" | "]" | "}" => {
                            depth -= 1;
                            if depth < 0 {
                                break;
                            }
                        }
                        _ => {}
                    }
                }
                if depth == 0 {
                    let saved = env.clone();
                    if let Some(name) = opt_name {
                        let candidate = &src[si..end];
                        let norm = normalize_token_slice(candidate);
                        let span = if candidate.is_empty() {
                            SourceSpan::new(0, 0)
                        } else {
                            SourceSpan::new(
                                candidate.first().unwrap().start as u32,
                                candidate.last().unwrap().end as u32,
                            )
                        };
                        env.bindings.insert(name.clone(), (norm, span));
                    }
                    if match_tokens_rec(pat, src, pi + 1, end, env) {
                        return true;
                    }
                    *env = saved;
                }
            }
            false
        }
    }
}

fn match_tokens_substring(pat: &[PatToken], src: &[SrcToken<'_>], env: &mut MatchEnv) -> bool {
    if pat.is_empty() {
        return true;
    }
    let mut wrapped = Vec::with_capacity(pat.len() + 2);
    wrapped.push(PatToken::Ellipsis(None));
    wrapped.extend_from_slice(pat);
    wrapped.push(PatToken::Ellipsis(None));
    match_tokens_rec(&wrapped, src, 0, 0, env)
}

fn eval_clause(
    clause: &RuleClause,
    node_tokens: &[SrcToken<'_>],
    ancestor_slices: &[&[SrcToken<'_>]],
    env: &mut MatchEnv,
) -> bool {
    match clause {
        RuleClause::Pattern(pat) => match_tokens_exact(pat, node_tokens, env),
        RuleClause::PatternNot(pat) => {
            let mut probe = env.clone();
            !match_tokens_exact(pat, node_tokens, &mut probe)
        }
        RuleClause::PatternInside(pat) => {
            for anc in ancestor_slices.iter().rev() {
                let mut probe = env.clone();
                if match_tokens_exact(pat, anc, &mut probe)
                    || match_tokens_substring(pat, anc, &mut probe)
                {
                    *env = probe;
                    return true;
                }
            }
            false
        }
        RuleClause::PatternNotInside(pat) => {
            for anc in ancestor_slices {
                let mut probe = env.clone();
                if match_tokens_exact(pat, anc, &mut probe)
                    || match_tokens_substring(pat, anc, &mut probe)
                {
                    return false;
                }
            }
            true
        }
        RuleClause::PatternEither(branches) => {
            for br in branches {
                let mut probe = env.clone();
                if eval_clause(br, node_tokens, ancestor_slices, &mut probe) {
                    *env = probe;
                    return true;
                }
            }
            false
        }
        RuleClause::Patterns(clauses) => {
            let mut cur = env.clone();
            // Positive `Pattern` / `PatternInside` clauses run first so metavariables bind
            // before `MetavariableRegex`, `MetavariableComparison`, `PatternNot`, or `FocusMetavariable`!
            let mut deferred = Vec::new();
            for c in clauses {
                match c {
                    RuleClause::Pattern(_)
                    | RuleClause::PatternInside(_)
                    | RuleClause::PatternEither(_)
                    | RuleClause::Patterns(_) => {
                        if !eval_clause(c, node_tokens, ancestor_slices, &mut cur) {
                            return false;
                        }
                    }
                    _ => deferred.push(c),
                }
            }
            for c in deferred {
                if !eval_clause(c, node_tokens, ancestor_slices, &mut cur) {
                    return false;
                }
            }
            *env = cur;
            true
        }
        RuleClause::MetavariableRegex {
            metavariable,
            regex,
        } => {
            let Some((val, _)) = env.bindings.get(metavariable) else {
                return false;
            };
            let stripped = val.trim().trim_matches('"').trim_matches('\'').trim();
            regex::Regex::new(regex).is_ok_and(|re| re.is_match(val) || re.is_match(stripped))
        }
        RuleClause::MetavariableComparison {
            metavariable,
            op,
            rhs,
        } => {
            let Some((val, _)) = env.bindings.get(metavariable) else {
                return false;
            };
            let (Ok(lhs), Ok(rhs_val)) = (val.trim().parse::<f64>(), rhs.trim().parse::<f64>())
            else {
                return false;
            };
            match op {
                CmpOp::Lt => lhs < rhs_val,
                CmpOp::Le => lhs <= rhs_val,
                CmpOp::Gt => lhs > rhs_val,
                CmpOp::Ge => lhs >= rhs_val,
                CmpOp::Eq => (lhs - rhs_val).abs() < f64::EPSILON,
                CmpOp::Ne => (lhs - rhs_val).abs() >= f64::EPSILON,
            }
        }
        RuleClause::FocusMetavariable(var) => {
            if let Some((_, span)) = env.bindings.get(var) {
                env.focus_span = Some(*span);
                true
            } else {
                false
            }
        }
    }
}

/// Runs a single pre-order CST pass over `tree` for the active rule clauses (pre-filtered by
/// `PrefilterIndex` unless bypassed for Gate 4).
pub fn match_cst_clauses(
    tree: &Tree,
    source: &str,
    active_rules: &[(RuleId, RuleClause)],
) -> Vec<CstMatch> {
    if active_rules.is_empty() {
        return Vec::new();
    }

    let tokens = collect_leaf_tokens(tree, source);
    let mut matches: Vec<CstMatch> = Vec::new();
    let mut seen_spans: DetSet<(String, u32, u32)> = DetSet::new();
    let mut ancestor_slices: Vec<&[SrcToken<'_>]> = Vec::new();

    walk_and_match(
        tree.root_node(),
        &tokens,
        active_rules,
        &mut ancestor_slices,
        &mut seen_spans,
        &mut matches,
    );

    matches.sort_by(|a, b| a.rule_id.cmp(&b.rule_id).then_with(|| a.span.cmp(&b.span)));
    matches
}

fn walk_and_match<'a>(
    node: Node<'a>,
    all_tokens: &'a [SrcToken<'a>],
    rules: &[(RuleId, RuleClause)],
    ancestors: &mut Vec<&'a [SrcToken<'a>]>,
    seen: &mut DetSet<(String, u32, u32)>,
    out: &mut Vec<CstMatch>,
) {
    if !node.is_named() {
        return;
    }
    let node_slice = slice_tokens(all_tokens, node.start_byte(), node.end_byte());
    if node_slice.is_empty() {
        return;
    }

    for (rule_id, clause) in rules {
        let mut env = MatchEnv::default();
        if eval_clause(clause, node_slice, ancestors, &mut env) {
            let stripped = strip_outer_parens(node_slice);
            let default_span =
                if let (Some(first), Some(last)) = (stripped.first(), stripped.last()) {
                    SourceSpan::new(first.start as u32, last.end as u32)
                } else {
                    SourceSpan::new(node.start_byte() as u32, node.end_byte() as u32)
                };
            let span = env.focus_span.unwrap_or(default_span);
            let key = (rule_id.as_str().to_string(), span.start_byte, span.end_byte);
            if seen.insert(key) {
                let norm = normalize_token_slice(node_slice);
                let bindings = env.bindings.into_iter().map(|(k, (v, _))| (k, v)).collect();
                out.push(CstMatch {
                    rule_id: rule_id.clone(),
                    span,
                    normalized_match: norm,
                    bindings,
                });
            }
        }
    }

    ancestors.push(node_slice);
    let mut c = node.walk();
    for ch in node.named_children(&mut c) {
        walk_and_match(ch, all_tokens, rules, ancestors, seen, out);
    }
    ancestors.pop();
}
