#![forbid(unsafe_code)]

//! Single-pass `tree-sitter` structural CST pattern matcher (`ADR-007 §2.2`).
//!
//! Supports the declarative OpenGrep/Semgrep core:
//! - `$VAR`, `$_`, `$...ARGS`, `...` (balanced-delimiter ellipsis + deterministic DP memoization)
//! - Structural metavariable unification (re-bound `$X` must match equivalent tokens modulo trivia/parens)
//! - `patterns`, `pattern-either`, `pattern-not`, `pattern-inside`, `pattern-not-inside`
//! - `metavariable-regex` (cached linear `regex` DFA), base-aware `metavariable-comparison`,
//!   `"=~/.../"` string-regex literals, Go grouped imports/receivers/returns, `focus-metavariable`

use std::cell::RefCell;

use serde::{Deserialize, Serialize};
use tree_sitter::{Node, Tree};

use fouine_core::{DetMap, DetSet, RuleId};
use fouine_ir::SourceSpan;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PatToken {
    Metavar(String),
    TypedMetavar {
        short_ty: String,
        name: String,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        pkg_tokens: Vec<String>,
    },
    Wildcard,
    Ellipsis(Option<String>),
    Literal(String),
    AnyString,
    StringMetavar(String),
    StringRegex(String),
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
        #[serde(default, skip_serializing_if = "Option::is_none")]
        base: Option<u32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        bitand_mask: Option<u64>,
    },
    PatternRegex(String),
    PatternNotRegex(String),
    MetavariablePattern {
        metavariable: String,
        clause: Box<RuleClause>,
    },
    FocusMetavariable(String),
}

thread_local! {
    static REGEX_CACHE: RefCell<DetMap<String, Option<regex::Regex>>> =
        const { RefCell::new(DetMap::new()) };
}

fn cached_regex_is_match(pattern: &str, hay1: &str, hay2: Option<&str>) -> bool {
    REGEX_CACHE.with(|cell| {
        let mut cache = cell.borrow_mut();
        let matches = |re: &regex::Regex| re.is_match(hay1) || hay2.is_some_and(|h| re.is_match(h));
        if let Some(entry) = cache.get(pattern) {
            return entry.as_ref().is_some_and(matches);
        }
        let re = regex::Regex::new(pattern).ok();
        let matched = re.as_ref().is_some_and(matches);
        cache.insert(pattern.to_owned(), re);
        matched
    })
}

fn parse_string_regex_literal(quoted: &str) -> Option<String> {
    let quote = quoted.chars().next()?;
    if !matches!(quote, '"' | '\'') || !quoted.ends_with(quote) || quoted.len() < 6 {
        return None;
    }
    let inner = &quoted[quote.len_utf8()..quoted.len() - quote.len_utf8()];
    let rest = inner.strip_prefix("=~/")?;
    let last_slash = rest.rfind('/')?;
    let raw_body = &rest[..last_slash];
    let flags = &rest[last_slash + 1..];
    if !flags
        .bytes()
        .all(|b| matches!(b, b'i' | b'm' | b's' | b'U' | b'x'))
    {
        return None;
    }

    let mut unescaped = String::with_capacity(raw_body.len());
    let mut chars = raw_body.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            if let Some(&next) = chars.peek() {
                if next == '/' || next == quote {
                    unescaped.push(next);
                    chars.next();
                    continue;
                }
                if next == '\\' {
                    unescaped.push('\\');
                    unescaped.push('\\');
                    chars.next();
                    continue;
                }
            }
            unescaped.push('\\');
        } else {
            unescaped.push(ch);
        }
    }

    if flags.is_empty() {
        Some(unescaped)
    } else {
        Some(format!("(?{flags}){unescaped}"))
    }
}

fn normalize_pat_tokens(raw: Vec<PatToken>) -> Vec<PatToken> {
    let mut cur = raw;
    loop {
        let mut next = Vec::with_capacity(cur.len());
        let mut changed = false;
        let mut i = 0usize;
        while i < cur.len() {
            // Collapse adjacent anonymous ellipses `... ...` -> `...`
            if cur[i] == PatToken::Ellipsis(None)
                && cur.get(i + 1) == Some(&PatToken::Ellipsis(None))
            {
                next.push(PatToken::Ellipsis(None));
                i += 2;
                changed = true;
                continue;
            }
            // Builder-chain normalization: `ResponseCookie.from(...). ...` (ending call or
            // immediately before `.`, `;`, `)`, `,`, `}`) matches zero or more chained `.method(...)` calls.
            if cur[i] == PatToken::Literal(".".into())
                && cur.get(i + 1) == Some(&PatToken::Ellipsis(None))
                && (i + 2 == cur.len()
                    || matches!(
                        cur.get(i + 2),
                        Some(PatToken::Literal(s)) if matches!(s.as_str(), "." | ";" | ")" | "," | "}")
                    ))
            {
                i += 1;
                changed = true;
                continue;
            }
            // OpenGrep list-separator comma or statement semicolon before anonymous ellipsis:
            // `..., X` -> `... X` and `$X = 1; ...` -> `$X = 1 ...` (Go/Python/Kotlin omit `;`).
            if cur[i] == PatToken::Ellipsis(None)
                && cur.get(i + 1) == Some(&PatToken::Literal(",".into()))
            {
                next.push(PatToken::Ellipsis(None));
                i += 2;
                changed = true;
                continue;
            }
            if cur[i] == PatToken::Literal(";".into())
                && (i + 1 == cur.len() || cur.get(i + 1) == Some(&PatToken::Ellipsis(None)))
            {
                i += 1;
                changed = true;
                continue;
            }
            // Qualified `[pkg1, ., ..., UpperType, $VAR]` and unqualified `[UpperType, $VAR]`
            // declarations normalize to `TypedMetavar { short_ty: UpperType, name }` so rules
            // written with `java.sql.Statement $S` or `Cookie $C` match both imported short types
            // (`Statement stmt`) and qualified declarations.
            if !matches!(
                next.last(),
                Some(PatToken::Literal(s)) if matches!(s.as_str(), "." | "::" | "->" | "@")
            ) && !matches!(
                next.last(),
                Some(PatToken::Metavar(_) | PatToken::TypedMetavar { .. })
            ) {
                let mut j = i;
                let mut pkg_tokens: Vec<String> = Vec::new();
                while j + 1 < cur.len() {
                    if let (PatToken::Literal(seg), PatToken::Literal(dot)) = (&cur[j], &cur[j + 1])
                        && dot == "."
                        && seg.bytes().next().is_some_and(|b| b.is_ascii_lowercase())
                        && seg.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
                    {
                        pkg_tokens.push(seg.clone());
                        j += 2;
                    } else {
                        break;
                    }
                }
                if pkg_tokens.iter().map(String::as_str).eq(["java", "lang"]) {
                    pkg_tokens.clear();
                }
                if let Some(PatToken::Literal(ty)) = cur.get(j)
                    && ty.len() >= 2
                    && ty.as_bytes()[0].is_ascii_uppercase()
                    && ty.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
                    && (!pkg_tokens.is_empty() || ty.chars().any(|c| c.is_ascii_lowercase()))
                {
                    match cur.get(j + 1) {
                        Some(PatToken::Metavar(name)) => {
                            next.push(PatToken::TypedMetavar {
                                short_ty: ty.clone(),
                                name: name.clone(),
                                pkg_tokens,
                            });
                            i = j + 2;
                            changed = true;
                            continue;
                        }
                        Some(PatToken::Wildcard) => {
                            next.push(PatToken::TypedMetavar {
                                short_ty: ty.clone(),
                                name: String::new(),
                                pkg_tokens,
                            });
                            i = j + 2;
                            changed = true;
                            continue;
                        }
                        _ => {}
                    }
                }
            }
            next.push(cur[i].clone());
            i += 1;
        }
        cur = next;
        if !changed {
            break;
        }
    }
    cur
}

/// Validates any embedded `PatToken::StringRegex` inside a tokenized pattern at compile time.
pub fn validate_pat_tokens(tokens: &[PatToken]) -> Result<(), String> {
    for tok in tokens {
        if let PatToken::StringRegex(re) = tok {
            regex::Regex::new(re).map_err(|e| format!("invalid string regex `{re}`: {e}"))?;
        }
    }
    Ok(())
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
        // Typed metavariable `(TypeName $VAR)` -> `TypedMetavar { short_ty, name }`
        if b == b'('
            && let Some(close_rel) = snippet[i + 1..].find(')')
        {
            let inner = snippet[i + 1..i + 1 + close_rel].trim();
            let parts: Vec<&str> = inner.split_whitespace().collect();
            if parts.len() == 2
                && parts[1].starts_with('$')
                && parts[0]
                    .chars()
                    .next()
                    .is_some_and(|c| c.is_ascii_alphabetic())
                && !parts[0].ends_with(',')
                && parts[0].chars().all(|c| {
                    c.is_ascii_alphanumeric()
                        || matches!(c, '_' | '.' | ':' | '[' | ']' | '<' | '>' | '$' | ',' | '*')
                })
            {
                let clean_ty = parts[0]
                    .split('<')
                    .next()
                    .unwrap_or(parts[0])
                    .trim_matches(|c: char| matches!(c, '[' | ']' | '*' | '&' | '?'));
                let segs: Vec<&str> = clean_ty
                    .split(['.', ':'])
                    .filter(|s| !s.is_empty())
                    .collect();
                let mut pkg_tokens: Vec<String> = segs[..segs.len().saturating_sub(1)]
                    .iter()
                    .filter(|s| s.bytes().next().is_some_and(|b| b.is_ascii_lowercase()))
                    .map(|s| (*s).to_string())
                    .collect();
                if pkg_tokens.iter().map(String::as_str).eq(["java", "lang"]) {
                    pkg_tokens.clear();
                }
                let base_ty = segs.last().copied().unwrap_or(parts[0]).to_string();
                if parts[1] == "$_" {
                    out.push(PatToken::TypedMetavar {
                        short_ty: base_ty,
                        name: String::new(),
                        pkg_tokens,
                    });
                } else {
                    out.push(PatToken::TypedMetavar {
                        short_ty: base_ty,
                        name: parts[1].to_string(),
                        pkg_tokens,
                    });
                }
                i += close_rel + 2;
                continue;
            }
        }
        // Deep-expression / metavariable ellipsis `<...` and `...>`
        if bytes[i..].starts_with(b"<...") || bytes[i..].starts_with(b"...>") {
            out.push(PatToken::Ellipsis(None));
            i += 4;
            continue;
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
        // Quoted string literal or `"=~/regex/[flags]"` string-regex (UTF-8 char-boundary safe)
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
            let raw_quoted = &snippet[start..i];
            let inner_unquoted = if raw_quoted.len() >= 2 && raw_quoted.ends_with(quote) {
                Some(&raw_quoted[1..raw_quoted.len() - 1])
            } else {
                None
            };
            if inner_unquoted == Some("...") {
                out.push(PatToken::AnyString);
            } else if let Some(inner) = inner_unquoted
                && inner.starts_with('$')
                && inner.len() > 1
                && inner != "$_"
                && inner[1..]
                    .bytes()
                    .all(|ch_b| ch_b.is_ascii_alphanumeric() || ch_b == b'_')
            {
                out.push(PatToken::StringMetavar(inner.to_string()));
            } else if let Some(re) = parse_string_regex_literal(raw_quoted) {
                out.push(PatToken::StringRegex(re));
            } else {
                out.push(PatToken::Literal(raw_quoted.to_string()));
            }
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

    normalize_pat_tokens(out)
}

fn strip_balanced_outer_parens(s: &str) -> Option<&str> {
    if !s.starts_with('(') || !s.ends_with(')') || s.len() < 2 {
        return None;
    }
    let mut depth = 0isize;
    for (idx, b) in s.bytes().enumerate() {
        match b {
            b'(' => depth += 1,
            b')' => {
                depth -= 1;
                if depth == 0 && idx + 1 < s.len() {
                    return None;
                }
            }
            _ => {}
        }
    }
    if depth == 0 {
        Some(s[1..s.len() - 1].trim())
    } else {
        None
    }
}

/// Parses decimal, `0o` / leading-zero octal, `0x` hex, `0b` binary, or explicit `base:` numeric literals.
pub fn parse_numeric_literal(raw: &str, default_base: Option<u32>) -> Option<f64> {
    let mut s = raw.trim();
    loop {
        s = s.trim();
        if let Some(inner) = strip_balanced_outer_parens(s) {
            s = inner;
            continue;
        }
        if s.ends_with(')')
            && let Some((prefix, _)) = s.split_once('(')
        {
            let pt = prefix.trim();
            if !pt.is_empty()
                && pt.chars().any(|c| c.is_ascii_alphabetic() || c == '_')
                && pt
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | ' ' | '\t'))
                && let Some(inner) = strip_balanced_outer_parens(&s[prefix.len()..])
            {
                s = inner;
                continue;
            }
        }
        break;
    }
    if s.is_empty() {
        return None;
    }
    let (sign, rest) = if let Some(r) = s.strip_prefix('-') {
        (-1.0_f64, r.trim_start())
    } else if let Some(r) = s.strip_prefix('+') {
        (1.0_f64, r.trim_start())
    } else {
        (1.0_f64, s)
    };
    let cleaned: String = rest.chars().filter(|&c| c != '_').collect();
    if cleaned.is_empty() {
        return None;
    }

    if let Some(hex) = cleaned
        .strip_prefix("0x")
        .or_else(|| cleaned.strip_prefix("0X"))
    {
        let hex = hex.trim_end_matches(['u', 'U', 'l', 'L']);
        return u128::from_str_radix(hex, 16)
            .ok()
            .map(|v| sign * (v as f64));
    }
    if let Some(oct) = cleaned
        .strip_prefix("0o")
        .or_else(|| cleaned.strip_prefix("0O"))
    {
        let oct = oct.trim_end_matches(['u', 'U', 'l', 'L']);
        return u128::from_str_radix(oct, 8).ok().map(|v| sign * (v as f64));
    }
    if let Some(bin) = cleaned
        .strip_prefix("0b")
        .or_else(|| cleaned.strip_prefix("0B"))
    {
        let bin = bin.trim_end_matches(['u', 'U', 'l', 'L']);
        return u128::from_str_radix(bin, 2).ok().map(|v| sign * (v as f64));
    }

    let int_trimmed = cleaned.trim_end_matches(['u', 'U', 'l', 'L']);
    if let Some(radix) = default_base
        && (2..=36).contains(&radix)
        && let Ok(v) = u128::from_str_radix(int_trimmed, radix)
    {
        return Some(sign * (v as f64));
    }

    // Standard C/Go/Java leading-zero octal literal (`0600`, `0755`, `0644`).
    if int_trimmed.len() > 1
        && int_trimmed.starts_with('0')
        && !int_trimmed.contains('.')
        && !int_trimmed.contains('e')
        && !int_trimmed.contains('E')
        && int_trimmed.bytes().all(|b| (b'0'..=b'7').contains(&b))
        && let Ok(v) = u128::from_str_radix(int_trimmed, 8)
    {
        return Some(sign * (v as f64));
    }

    cleaned
        .parse::<f64>()
        .ok()
        .or_else(|| int_trimmed.parse::<f64>().ok())
        .map(|v| sign * v)
}

fn flip_cmp_op(op: CmpOp) -> CmpOp {
    match op {
        CmpOp::Lt => CmpOp::Gt,
        CmpOp::Le => CmpOp::Ge,
        CmpOp::Gt => CmpOp::Lt,
        CmpOp::Ge => CmpOp::Le,
        CmpOp::Eq => CmpOp::Eq,
        CmpOp::Ne => CmpOp::Ne,
    }
}

fn parse_metavar_lhs(raw: &str, base: Option<u32>) -> Option<(String, Option<u64>)> {
    let mut s = raw.trim();
    while s.starts_with('(') && s.ends_with(')') && s.len() >= 2 {
        s = s[1..s.len() - 1].trim();
    }
    if let Some(inner) = s
        .strip_prefix("int(")
        .or_else(|| s.strip_prefix("float("))
        .and_then(|r| r.strip_suffix(')'))
    {
        s = inner.trim();
    }
    if let Some((l, r)) = s.split_once('&') {
        let l = l.trim();
        let r = r.trim();
        if l.starts_with('$')
            && l[1..]
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_')
        {
            let mask = parse_numeric_literal(r, base)? as u64;
            return Some((l.to_string(), Some(mask)));
        }
        if r.starts_with('$')
            && r[1..]
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_')
        {
            let mask = parse_numeric_literal(l, base)? as u64;
            return Some((r.to_string(), Some(mask)));
        }
    }
    if s.starts_with('$')
        && s.len() > 1
        && s[1..]
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        return Some((s.to_string(), None));
    }
    None
}

/// Parses `metavariable-comparison` expressions (`$BITS < 2048`, `$PERM > 0o600`, `($PERM & 0o002) != 0`).
pub fn parse_comparison_expr(
    expr: &str,
    base: Option<u32>,
) -> Option<(String, CmpOp, String, Option<u64>)> {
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
            let lhs_trim = lhs.trim();
            let rhs_trim = rhs.trim();
            if let Some((var, mask)) = parse_metavar_lhs(lhs_trim, base)
                && parse_numeric_literal(rhs_trim, base).is_some()
            {
                return Some((var, op, rhs_trim.to_string(), mask));
            }
            if let Some((var, mask)) = parse_metavar_lhs(rhs_trim, base)
                && parse_numeric_literal(lhs_trim, base).is_some()
            {
                return Some((var, flip_cmp_op(op), lhs_trim.to_string(), mask));
            }
        }
    }
    None
}

#[derive(Clone, Debug)]
pub(crate) struct SrcToken<'a> {
    pub(crate) text: &'a str,
    pub(crate) start: usize,
    pub(crate) end: usize,
    pub(crate) newline_before: bool,
}

/// Pre-tokenized CST leaf stream and exact token set shared across all CST and `dynamic_taint`
/// rules evaluated on a single parsed file (`ADR-007 §2.2`).
pub struct ParsedCstTokens<'a> {
    source: &'a str,
    pub(crate) tokens: Vec<SrcToken<'a>>,
    token_set: DetSet<&'a str>,
}

impl<'a> ParsedCstTokens<'a> {
    pub fn extract(tree: &'a Tree, src: &'a str) -> Self {
        let tokens = collect_leaf_tokens(tree, src);
        let token_set: DetSet<&'a str> = tokens.iter().map(|t| t.text).collect();
        Self {
            source: src,
            tokens,
            token_set,
        }
    }

    pub fn token_set(&self) -> &DetSet<&'a str> {
        &self.token_set
    }

    pub(crate) fn tokens_in_span(&self, start_byte: usize, end_byte: usize) -> Vec<&'a str> {
        let lo = self.tokens.partition_point(|t| t.start < start_byte);
        let hi = self.tokens.partition_point(|t| t.end <= end_byte);
        if lo <= hi && hi <= self.tokens.len() {
            self.tokens[lo..hi].iter().map(|t| t.text).collect()
        } else {
            Vec::new()
        }
    }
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
    let mut prev_end = 0usize;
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
                    let newline_before = !out.is_empty()
                        && src
                            .as_bytes()
                            .get(prev_end..s)
                            .is_some_and(|gap| gap.contains(&b'\n'));
                    prev_end = e;
                    out.push(SrcToken {
                        text: trimmed,
                        start: s,
                        end: e,
                        newline_before,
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

/// Strips trailing statement semicolons (`;`) so CST statements such as
/// `if (cond) return x;` match patterns whose trailing `;` was stripped at compile time.
fn strip_trailing_semis<'a>(mut slice: &'a [SrcToken<'a>]) -> &'a [SrcToken<'a>] {
    while slice.len() > 1 && slice.last().is_some_and(|t| t.text == ";") {
        slice = &slice[..slice.len() - 1];
    }
    slice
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

/// Deterministic bounded DP memoization table (`ADR-007 §2.2`):
/// caches failed `(pattern_idx, token_idx, fnv1a_bindings_hash)` triples per AST node so
/// multi-ellipsis patterns run in polynomial time with zero wall-clock timers.
const MAX_FAILED_STATES_PER_NODE: usize = 65_536;
const FNV1A_64_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
const FNV1A_64_PRIME: u64 = 0x0000_0100_0000_01b3;

fn hash_bindings_fnv1a(env: &MatchEnv) -> u64 {
    let mut h = FNV1A_64_OFFSET;
    for (k, (v, _)) in &env.bindings {
        for &b in k.as_bytes() {
            h ^= u64::from(b);
            h = h.wrapping_mul(FNV1A_64_PRIME);
        }
        h ^= 0xff;
        h = h.wrapping_mul(FNV1A_64_PRIME);
        for &b in v.as_bytes() {
            h ^= u64::from(b);
            h = h.wrapping_mul(FNV1A_64_PRIME);
        }
        h ^= 0xfe;
        h = h.wrapping_mul(FNV1A_64_PRIME);
    }
    h
}

#[derive(Default)]
struct MatchMemo {
    failed: DetSet<(usize, usize, u64)>,
    saturated: bool,
}

#[inline]
fn lit_matches_tok(pat_lit: &str, src_tok: &str) -> bool {
    pat_lit == src_tok || (matches!(pat_lit, "=" | ":=") && matches!(src_tok, "=" | ":="))
}

fn is_optional_annot_paren(pat: &[PatToken], idx: usize) -> bool {
    let is_open = pat.get(idx) == Some(&PatToken::Literal("(".into()))
        && idx >= 2
        && pat.get(idx - 2) == Some(&PatToken::Literal("@".into()))
        && pat.get(idx + 1) == Some(&PatToken::Ellipsis(None))
        && pat.get(idx + 2) == Some(&PatToken::Literal(")".into()));
    let is_close = pat.get(idx) == Some(&PatToken::Literal(")".into()))
        && idx >= 4
        && pat.get(idx - 4) == Some(&PatToken::Literal("@".into()))
        && pat.get(idx - 2) == Some(&PatToken::Literal("(".into()))
        && pat.get(idx - 1) == Some(&PatToken::Ellipsis(None));
    is_open || is_close
}

fn balanced_generic_angle_end(src: &[SrcToken<'_>], lt_idx: usize) -> Option<usize> {
    if lt_idx == 0
        || src.get(lt_idx)?.text != "<"
        || !src[lt_idx - 1]
            .text
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_uppercase())
    {
        return None;
    }
    let mut depth = 0isize;
    for (offset, tok) in src[lt_idx..].iter().enumerate() {
        match tok.text {
            "<" => depth += 1,
            ">" => {
                depth -= 1;
                if depth == 0 {
                    return Some(lt_idx + offset + 1);
                }
            }
            ">>" => {
                depth -= 2;
                if depth == 0 {
                    return Some(lt_idx + offset + 1);
                }
                if depth < 0 {
                    return None;
                }
            }
            "." | "," | "?" | "[" | "]" | "&" | "*" => {}
            t if is_ident_token(t) => {}
            _ => return None,
        }
    }
    None
}

fn is_optional_trailing_comma(pat: &[PatToken], idx: usize) -> bool {
    matches!(pat.get(idx), Some(PatToken::Literal(s)) if s == ",")
        && pat.get(idx + 1) == Some(&PatToken::Ellipsis(None))
        && matches!(
            pat.get(idx + 2),
            Some(PatToken::Literal(close)) if matches!(close.as_str(), ")" | "}" | "]")
        )
}

fn is_quoted_string_token(txt: &str) -> bool {
    txt.len() >= 2
        && ((txt.starts_with('"') && txt.ends_with('"'))
            || (txt.starts_with('\'') && txt.ends_with('\''))
            || (txt.starts_with('`') && txt.ends_with('`')))
}

fn unquote_string_token(txt: &str) -> Option<&str> {
    if is_quoted_string_token(txt) {
        Some(&txt[1..txt.len() - 1])
    } else {
        None
    }
}

fn literals_present_in_order(pat: &[PatToken], src: &[SrcToken<'_>]) -> bool {
    let mut pos = 0usize;
    for (idx, tok) in pat.iter().enumerate() {
        if let PatToken::Literal(lit) = tok {
            if is_optional_trailing_comma(pat, idx) || is_optional_annot_paren(pat, idx) {
                continue;
            }
            let Some(rel) = src[pos..].iter().position(|t| lit_matches_tok(lit, t.text)) else {
                return false;
            };
            pos += rel + 1;
        }
    }
    true
}

fn next_anchor_matches(
    pat: &[PatToken],
    next_pi: usize,
    src: &[SrcToken<'_>],
    end: usize,
    allow_prefix: bool,
) -> bool {
    match pat.get(next_pi) {
        None => allow_prefix || end == src.len(),
        Some(PatToken::Literal(lit)) => {
            if end < src.len() && lit_matches_tok(lit, src[end].text) {
                let mut k = 1usize;
                while k < 4 {
                    match pat.get(next_pi + k) {
                        Some(PatToken::Literal(next_l))
                            if !is_optional_trailing_comma(pat, next_pi + k)
                                && !(lit == ")" && next_l == "{") =>
                        {
                            if end + k >= src.len() || !lit_matches_tok(next_l, src[end + k].text) {
                                return false;
                            }
                            k += 1;
                        }
                        _ => break,
                    }
                }
                return true;
            }
            if is_optional_trailing_comma(pat, next_pi)
                && let Some(PatToken::Literal(close)) = pat.get(next_pi + 2)
            {
                return end < src.len() && src[end].text == close;
            }
            false
        }
        Some(PatToken::AnyString | PatToken::StringMetavar(_) | PatToken::StringRegex(_)) => {
            end < src.len() && is_quoted_string_token(src[end].text)
        }
        _ => true,
    }
}

fn ellipsis_max_end(
    pat: &[PatToken],
    after_pi: usize,
    src: &[SrcToken<'_>],
    si: usize,
) -> Option<usize> {
    let mut bound = src.len();
    let mut checked = 0usize;
    for (rel_idx, tok) in pat[after_pi..].iter().enumerate() {
        let abs_idx = after_pi + rel_idx;
        if let PatToken::Literal(lit) = tok
            && !is_optional_trailing_comma(pat, abs_idx)
        {
            let rel_last = src[si..]
                .iter()
                .rposition(|t| lit_matches_tok(lit, t.text))?;
            bound = bound.min(si + rel_last);
            checked += 1;
            if checked >= 2 {
                break;
            }
        }
    }
    Some(bound)
}

fn balanced_paren_end(src: &[SrcToken<'_>], open_idx: usize) -> Option<usize> {
    if src.get(open_idx)?.text != "(" {
        return None;
    }
    let mut depth = 0isize;
    for (offset, tok) in src[open_idx..].iter().enumerate() {
        match tok.text {
            "(" => depth += 1,
            ")" => {
                depth -= 1;
                if depth == 0 {
                    return Some(open_idx + offset + 1);
                }
            }
            _ => {}
        }
    }
    None
}

fn sig_to_block_brace_start(src: &[SrcToken<'_>], after_params_idx: usize) -> Option<usize> {
    let mut depth = 0isize;
    for (offset, tok) in src[after_params_idx..].iter().enumerate() {
        match tok.text {
            "(" | "[" => depth += 1,
            ")" | "]" => {
                depth -= 1;
                if depth < 0 {
                    return None;
                }
            }
            "{" if depth == 0 => {
                return if offset > 0 {
                    Some(after_params_idx + offset)
                } else {
                    None
                };
            }
            ";" | "}" | "=" if depth == 0 => return None,
            _ => {}
        }
    }
    None
}

fn is_decl_modifier_tok(tok: &str) -> bool {
    matches!(
        tok,
        "public"
            | "private"
            | "protected"
            | "static"
            | "final"
            | "abstract"
            | "synchronized"
            | "native"
            | "strictfp"
            | "default"
            | "transient"
            | "volatile"
            | "override"
            | "open"
            | "internal"
            | "suspend"
            | "inline"
    )
}

fn skip_single_annotation(src: &[SrcToken<'_>], i: usize) -> Option<usize> {
    if src.get(i)?.text != "@" {
        return None;
    }
    let mut j = i + 1;
    if j >= src.len() || !is_ident_token(src[j].text) {
        return None;
    }
    j += 1;
    while j + 1 < src.len() && src[j].text == "." && is_ident_token(src[j + 1].text) {
        j += 2;
    }
    if j < src.len()
        && src[j].text == "("
        && let Some(after_paren) = balanced_paren_end(src, j)
    {
        j = after_paren;
    }
    Some(j)
}

fn is_binary_op(tok: &str) -> bool {
    matches!(
        tok,
        "+" | "-"
            | "*"
            | "/"
            | "%"
            | "=="
            | "!="
            | "<"
            | "<="
            | ">"
            | ">="
            | "&&"
            | "||"
            | "^"
            | "<<"
            | ">>"
            | "&"
            | "|"
    )
}

fn is_stmt_or_ctrl_keyword(tok: &str) -> bool {
    matches!(
        tok,
        "return"
            | "throw"
            | "if"
            | "else"
            | "for"
            | "while"
            | "switch"
            | "try"
            | "catch"
            | "finally"
            | "do"
            | "case"
            | "defer"
            | "go"
            | "break"
            | "continue"
            | "package"
            | "import"
            | "func"
            | "class"
            | "interface"
    )
}

fn allows_newline_continuation_after(prev: &str) -> bool {
    is_binary_op(prev)
        || is_decl_modifier_tok(prev)
        || matches!(prev, "." | "," | "=" | ":=" | ":" | "?" | "->" | "::" | "@")
}

fn allows_newline_continuation_before(cur: &str) -> bool {
    matches!(cur, "." | "?" | ":" | "->" | "::" | "{")
}

fn is_typed_decl_lhs(candidate: &[SrcToken<'_>]) -> bool {
    if candidate.len() < 2 {
        return false;
    }
    let last = candidate[candidate.len() - 1].text;
    let prev = candidate[candidate.len() - 2].text;
    if !is_ident_token(last) {
        return false;
    }
    if candidate.len() >= 3 && matches!(candidate[0].text, "var" | "const") {
        return false;
    }
    if matches!(prev, "." | "::" | "->")
        || candidate.iter().any(|t| matches!(t.text, "," | "=" | ":"))
    {
        return false;
    }
    is_ident_token(prev)
        || prev == ">"
        || (prev == "]"
            && candidate[..candidate.len() - 2]
                .iter()
                .any(|t| t.text == "["))
}

fn is_ident_token(txt: &str) -> bool {
    !txt.is_empty()
        && txt
            .chars()
            .next()
            .is_some_and(|c| c.is_alphabetic() || c == '_' || c == '$')
        && txt
            .chars()
            .all(|c| c.is_alphanumeric() || c == '_' || c == '$')
}

/// Checks whether identifier `var_name` is declared with `short_ty` anywhere in `all_tokens`
/// across C/Java/C#/C++/PHP (`Type [<T>] [[]] var`), Go (`var [*] [pkg.]Type`), and TS/Kotlin/Rust (`var: Type`).
fn var_has_declared_type(all_tokens: &[SrcToken<'_>], var_name: &str, short_ty: &str) -> bool {
    let n = all_tokens.len();
    for i in 0..n {
        if all_tokens[i].text == short_ty {
            // 1. Java / C# / C++ / PHP: `short_ty [<...>] [[]] [*|&|...] var_name` (incl. `Type a, var_name`)
            let mut j = i + 1;
            if j < n && all_tokens[j].text == "<" {
                let mut depth = 0isize;
                while j < n {
                    if all_tokens[j].text == "<" {
                        depth += 1;
                    } else if all_tokens[j].text == ">" {
                        depth -= 1;
                        if depth == 0 {
                            j += 1;
                            break;
                        }
                    }
                    j += 1;
                }
            }
            while j < n && matches!(all_tokens[j].text, "[" | "]" | "*" | "&" | "?" | "...") {
                j += 1;
            }
            if j < n && all_tokens[j].text == var_name {
                return true;
            }
            // Multi-declarator `File a = ..., b = ...` or `File a, b;`
            while j < n && is_ident_token(all_tokens[j].text) {
                j += 1;
                if j < n && all_tokens[j].text == "=" {
                    j += 1;
                    let mut d = 0isize;
                    while j < n {
                        match all_tokens[j].text {
                            "(" | "[" | "{" => d += 1,
                            ")" | "]" | "}" => {
                                if d == 0 {
                                    break;
                                }
                                d -= 1;
                            }
                            "," | ";" if d == 0 => break,
                            _ => {}
                        }
                        j += 1;
                    }
                }
                if j + 1 < n && all_tokens[j].text == "," {
                    j += 1;
                    if all_tokens[j].text == var_name {
                        return true;
                    }
                } else {
                    break;
                }
            }
        }
        if all_tokens[i].text == var_name {
            // 2. Kotlin / TS / Rust / Python: `var_name : [&|mut|pkg.]* short_ty`
            if i + 2 < n && all_tokens[i + 1].text == ":" {
                let mut j = i + 2;
                while j < n
                    && (matches!(all_tokens[j].text, "&" | "mut" | "*" | "[" | "]" | ".")
                        || (j + 1 < n && all_tokens[j + 1].text == "."))
                {
                    j += 1;
                }
                if j < n && all_tokens[j].text == short_ty {
                    return true;
                }
            }
            // 3. Go parameter/var: `var_name [*|[]] [pkg .] short_ty`
            let mut j = i + 1;
            while j < n && matches!(all_tokens[j].text, "*" | "[" | "]") {
                j += 1;
            }
            if j + 2 < n && is_ident_token(all_tokens[j].text) && all_tokens[j + 1].text == "." {
                j += 2;
            }
            if j < n && all_tokens[j].text == short_ty {
                return true;
            }
        }
    }
    false
}

fn string_lit_contains_pkg_seg(lit: &str, pkg: &str) -> bool {
    unquote_string_token(lit).is_some_and(|inner| inner.split(['/', '.']).any(|seg| seg == pkg))
}

fn file_mentions_pkg_tokens(pkg_tokens: &[String], all_tokens: &[SrcToken<'_>]) -> bool {
    pkg_tokens.iter().all(|pkg| {
        all_tokens
            .iter()
            .any(|t| t.text == pkg.as_str() || string_lit_contains_pkg_seg(t.text, pkg))
    })
}

fn token_set_mentions_pkg_tokens(pkg_tokens: &[String], file_tokens: &DetSet<&str>) -> bool {
    pkg_tokens.iter().all(|pkg| {
        file_tokens.contains(pkg.as_str())
            || file_tokens
                .iter()
                .any(|t| is_quoted_string_token(t) && string_lit_contains_pkg_seg(t, pkg))
    })
}

/// Evaluates whether `candidate` slice satisfies `(short_ty $VAR)` at pattern index `pi`.
fn typed_metavar_candidate_matches<'a>(
    short_ty: &str,
    pkg_tokens: &[String],
    pi: usize,
    pat: &[PatToken],
    candidate: &'a [SrcToken<'a>],
    all_tokens: &[SrcToken<'_>],
) -> Option<(&'a str, SourceSpan, String)> {
    // 1. Typed variable declaration slice (`[final] [java.io.]File f` in `(java.io.File $F) = ...`):
    if candidate.len() >= 2
        && let Some(last_tok) = candidate.last()
        && is_ident_token(last_tok.text)
        && candidate[..candidate.len() - 1]
            .iter()
            .any(|t| t.text == short_ty)
    {
        if !pkg_tokens.is_empty() && !file_mentions_pkg_tokens(pkg_tokens, all_tokens) {
            return None;
        }
        let span = SourceSpan::new(last_tok.start as u32, last_tok.end as u32);
        return Some((last_tok.text, span, last_tok.text.to_string()));
    }

    // 2. Single variable identifier (`req`, `writer`, `f`) or receiver field (`this.jdbcTemplate`):
    //    must be declared with `short_ty` (and matching package tokens) in `all_tokens`!
    if candidate.len() == 1 && is_ident_token(candidate[0].text) {
        let v = candidate[0].text;
        if (pkg_tokens.is_empty() || file_mentions_pkg_tokens(pkg_tokens, all_tokens))
            && var_has_declared_type(all_tokens, v, short_ty)
        {
            let span = SourceSpan::new(candidate[0].start as u32, candidate[0].end as u32);
            return Some((v, span, v.to_string()));
        }
        return None;
    }
    if candidate.len() == 3
        && matches!(candidate[0].text, "this" | "self")
        && candidate[1].text == "."
        && is_ident_token(candidate[2].text)
    {
        let field = candidate[2].text;
        if (pkg_tokens.is_empty() || file_mentions_pkg_tokens(pkg_tokens, all_tokens))
            && var_has_declared_type(all_tokens, field, short_ty)
        {
            let norm = normalize_token_slice(candidate);
            let span = SourceSpan::new(candidate[0].start as u32, candidate[2].end as u32);
            return Some((field, span, norm));
        }
        return None;
    }

    // 3. Call expression passed as an argument (`pi > 0`, e.g., `renderRaw(fetchCurrentReq())` in Gate 7):
    //    return type of `fetchCurrentReq()` may be declared in another file, so allow call expressions
    //    when inside a call argument position (`( ... )` / `, ...`), while never misinterpreting
    //    `Type $VAR` declarations as method return signatures like `Type getFoo() {`.
    let in_call_arg_pos = pi > 0
        && matches!(
            pat.get(pi - 1),
            Some(PatToken::Literal(s)) if matches!(s.as_str(), "(" | ",")
        )
        && matches!(
            pat.get(pi + 1),
            Some(PatToken::Literal(s)) if matches!(s.as_str(), ")" | ",")
        );
    if in_call_arg_pos && pat.len() > 1 && candidate.iter().any(|t| t.text == "(") {
        let norm = normalize_token_slice(candidate);
        let span = SourceSpan::new(
            candidate.first().unwrap().start as u32,
            candidate.last().unwrap().end as u32,
        );
        return Some(("", span, norm));
    }

    None
}

/// Matches a compiled `PatToken` sequence against a CST node's stripped token slice, respecting
/// balanced delimiters for `$VAR` and `...` and enforcing metavariable unification!
fn match_tokens_exact_stripped(
    pat: &[PatToken],
    src: &[SrcToken<'_>],
    all_tokens: &[SrcToken<'_>],
    env: &mut MatchEnv,
) -> bool {
    if !literals_present_in_order(pat, src) {
        return false;
    }
    // Collect `0` plus boundaries after leading annotations/modifiers so patterns like
    // `class $C { ... }` or `public Object eval(...)` match `@Override public class Foo { ... }`.
    let mut start_offsets = [0usize; 12];
    let mut start_count = 1usize;
    let mut k = 0usize;
    while start_count < start_offsets.len() {
        if let Some(next_k) = skip_single_annotation(src, k) {
            k = next_k;
        } else if k < src.len() && is_decl_modifier_tok(src[k].text) {
            k += 1;
        } else {
            break;
        }
        if k < src.len() {
            start_offsets[start_count] = k;
            start_count += 1;
        } else {
            break;
        }
    }

    for &start_si in &start_offsets[..start_count] {
        if start_si > 0 && !next_anchor_matches(pat, 0, src, start_si, false) {
            continue;
        }
        if start_si == 0
            && let Some(PatToken::Literal(l)) = pat.first()
            && !src.first().is_some_and(|t| lit_matches_tok(l, t.text))
        {
            continue;
        }
        if let Some(PatToken::Literal(l)) = pat.last()
            && !src.last().is_some_and(|t| lit_matches_tok(l, t.text))
        {
            return false;
        }
        let mut probe = env.clone();
        let mut memo = MatchMemo::default();
        if match_tokens_rec(
            pat, src, all_tokens, 0, start_si, None, &mut probe, &mut memo,
        ) {
            *env = probe;
            return true;
        }
    }
    false
}

#[allow(clippy::too_many_arguments)]
fn match_tokens_rec(
    pat: &[PatToken],
    src: &[SrcToken<'_>],
    all_tokens: &[SrcToken<'_>],
    pi: usize,
    si: usize,
    mut prefix_out: Option<&mut Option<usize>>,
    env: &mut MatchEnv,
    memo: &mut MatchMemo,
) -> bool {
    if memo.saturated {
        return false;
    }
    if pi == pat.len() {
        if let Some(out) = prefix_out.as_deref_mut() {
            *out = Some(si);
            return true;
        }
        return si == src.len();
    }

    let state = (pi, si, hash_bindings_fnv1a(env));
    if memo.failed.contains(&state) {
        return false;
    }

    let matched = match &pat[pi] {
        PatToken::Literal(lit) => {
            let mut ok = false;
            if si < src.len() && lit_matches_tok(lit, src[si].text) {
                // Go method receiver normalization: `func (s *Srv) Handle(...)` matches `func $H(...)`
                // with `$H` bound to `Handle` (falling back to `si + 1` for `func(...)` literals).
                if pi == 0
                    && lit == "func"
                    && pat.get(1) != Some(&PatToken::Literal("(".into()))
                    && let Some(after_recv) = balanced_paren_end(src, si + 1)
                {
                    let saved = env.clone();
                    if match_tokens_rec(
                        pat,
                        src,
                        all_tokens,
                        1,
                        after_recv,
                        prefix_out.as_deref_mut(),
                        env,
                        memo,
                    ) {
                        ok = true;
                    } else {
                        *env = saved;
                    }
                }
                if !ok
                    && match_tokens_rec(
                        pat,
                        src,
                        all_tokens,
                        pi + 1,
                        si + 1,
                        prefix_out.as_deref_mut(),
                        env,
                        memo,
                    )
                {
                    ok = true;
                }
                // After matching `@Annot`, optionally skip `(...)` in source/pattern as well as
                // intermediate declaration modifiers (`public`, `static`, ...) before `$RET $M(...)`.
                if !ok && pi > 0 && pat.get(pi - 1) == Some(&PatToken::Literal("@".into())) {
                    let next_src_after_parens = if pat.get(pi + 1)
                        != Some(&PatToken::Literal("(".into()))
                        && src.get(si + 1).is_some_and(|t| t.text == "(")
                    {
                        balanced_paren_end(src, si + 1).unwrap_or(si + 1)
                    } else {
                        si + 1
                    };
                    if next_src_after_parens > si + 1 {
                        let saved = env.clone();
                        if match_tokens_rec(
                            pat,
                            src,
                            all_tokens,
                            pi + 1,
                            next_src_after_parens,
                            prefix_out.as_deref_mut(),
                            env,
                            memo,
                        ) {
                            ok = true;
                        } else {
                            *env = saved;
                        }
                    }
                    // Also handle `@Annot(...)` in pattern matching bare `@Annot` in source.
                    if !ok
                        && pat.get(pi + 1) == Some(&PatToken::Literal("(".into()))
                        && pat.get(pi + 2) == Some(&PatToken::Ellipsis(None))
                        && pat.get(pi + 3) == Some(&PatToken::Literal(")".into()))
                        && src.get(si + 1).is_none_or(|t| t.text != "(")
                    {
                        let mut mod_si = si + 1;
                        while mod_si < src.len() && is_decl_modifier_tok(src[mod_si].text) {
                            let saved = env.clone();
                            if match_tokens_rec(
                                pat,
                                src,
                                all_tokens,
                                pi + 4,
                                mod_si,
                                prefix_out.as_deref_mut(),
                                env,
                                memo,
                            ) {
                                ok = true;
                                break;
                            }
                            *env = saved;
                            mod_si += 1;
                        }
                        if !ok {
                            let saved = env.clone();
                            if match_tokens_rec(
                                pat,
                                src,
                                all_tokens,
                                pi + 4,
                                mod_si,
                                prefix_out.as_deref_mut(),
                                env,
                                memo,
                            ) {
                                ok = true;
                            } else {
                                *env = saved;
                            }
                        }
                    }
                    // Skip modifiers (`public`, `final`, ...) immediately after bare `@Annot`
                    if !ok {
                        let mut mod_si = next_src_after_parens;
                        while mod_si < src.len() && is_decl_modifier_tok(src[mod_si].text) {
                            mod_si += 1;
                        }
                        if mod_si > next_src_after_parens
                            && !matches!(pat.get(pi + 1), Some(PatToken::Literal(m)) if is_decl_modifier_tok(m))
                        {
                            let saved = env.clone();
                            if match_tokens_rec(
                                pat,
                                src,
                                all_tokens,
                                pi + 1,
                                mod_si,
                                prefix_out.as_deref_mut(),
                                env,
                                memo,
                            ) {
                                ok = true;
                            } else {
                                *env = saved;
                            }
                        }
                    }
                }
                // After `@Annot(...)` closes with `)`, also allow skipping intermediate modifiers (`public` etc.)
                if !ok
                    && lit == ")"
                    && pat.first() == Some(&PatToken::Literal("@".into()))
                    && !matches!(pat.get(pi + 1), Some(PatToken::Literal(m)) if is_decl_modifier_tok(m))
                {
                    let mut mod_si = si + 1;
                    while mod_si < src.len() && is_decl_modifier_tok(src[mod_si].text) {
                        mod_si += 1;
                    }
                    if mod_si > si + 1 {
                        let saved = env.clone();
                        if match_tokens_rec(
                            pat,
                            src,
                            all_tokens,
                            pi + 1,
                            mod_si,
                            prefix_out.as_deref_mut(),
                            env,
                            memo,
                        ) {
                            ok = true;
                        } else {
                            *env = saved;
                        }
                    }
                }
                // Signature return / Java `throws ...` normalization before `{`:
                // `func f(...) (int, error) {` and `public Object eval(...) throws ScriptException {`
                if !ok
                    && lit == ")"
                    && pat.get(pi + 1) == Some(&PatToken::Literal("{".into()))
                    && let Some(brace_idx) = sig_to_block_brace_start(src, si + 1)
                {
                    let saved = env.clone();
                    if match_tokens_rec(
                        pat,
                        src,
                        all_tokens,
                        pi + 1,
                        brace_idx,
                        prefix_out.as_deref_mut(),
                        env,
                        memo,
                    ) {
                        ok = true;
                    } else {
                        *env = saved;
                    }
                }
            } else if is_optional_trailing_comma(pat, pi)
                && let Some(PatToken::Literal(close)) = pat.get(pi + 2)
                && si < src.len()
                && src[si].text == close
            {
                // `, ... )` / `, ... }` / `, ... ]` matching 0 trailing items.
                ok = match_tokens_rec(
                    pat,
                    src,
                    all_tokens,
                    pi + 2,
                    si,
                    prefix_out.as_deref_mut(),
                    env,
                    memo,
                );
            }
            ok
        }
        PatToken::AnyString => {
            if si < src.len()
                && (is_quoted_string_token(src[si].text)
                    || (is_ident_token(src[si].text)
                        && resolve_single_const_rhs(all_tokens, src[si].text).is_some_and(|rhs| {
                            rhs.len() == 1 && is_quoted_string_token(rhs[0].text)
                        })))
            {
                match_tokens_rec(
                    pat,
                    src,
                    all_tokens,
                    pi + 1,
                    si + 1,
                    prefix_out.as_deref_mut(),
                    env,
                    memo,
                )
            } else {
                false
            }
        }
        PatToken::StringMetavar(name) => {
            if si < src.len()
                && let Some(unquoted) = unquote_string_token(src[si].text)
            {
                let norm = unquoted.to_string();
                let inner_start = (src[si].start + 1).min(src[si].end);
                let inner_end = src[si].end.saturating_sub(1).max(inner_start);
                let span = SourceSpan::new(inner_start as u32, inner_end as u32);
                if let Some((prev_norm, _)) = env.bindings.get(name) {
                    if prev_norm == &norm {
                        match_tokens_rec(
                            pat,
                            src,
                            all_tokens,
                            pi + 1,
                            si + 1,
                            prefix_out.as_deref_mut(),
                            env,
                            memo,
                        )
                    } else {
                        false
                    }
                } else {
                    let saved = env.clone();
                    env.bindings.insert(name.clone(), (norm, span));
                    if match_tokens_rec(
                        pat,
                        src,
                        all_tokens,
                        pi + 1,
                        si + 1,
                        prefix_out.as_deref_mut(),
                        env,
                        memo,
                    ) {
                        true
                    } else {
                        *env = saved;
                        false
                    }
                }
            } else {
                false
            }
        }
        PatToken::StringRegex(re) => {
            if si < src.len()
                && let Some(unquoted) = unquote_string_token(src[si].text)
                && cached_regex_is_match(re, unquoted, None)
            {
                match_tokens_rec(
                    pat,
                    src,
                    all_tokens,
                    pi + 1,
                    si + 1,
                    prefix_out.as_deref_mut(),
                    env,
                    memo,
                )
            } else {
                false
            }
        }
        PatToken::Wildcard | PatToken::Metavar(_) | PatToken::TypedMetavar { .. } => {
            let mut ok = false;
            let mut depth = 0isize;
            let allow_prefix = prefix_out.is_some();
            let class_hdr_brace_skip = pi > 0
                && matches!(
                    pat.get(pi - 1),
                    Some(PatToken::Literal(kw)) if matches!(kw.as_str(), "class" | "interface")
                )
                && pat.get(pi + 1) == Some(&PatToken::Literal("{".into()));
            let decl_lhs_mode = pi == 0
                && matches!(&pat[pi], PatToken::Metavar(_))
                && matches!(pat.get(1), Some(PatToken::Literal(eq)) if eq == "=");
            let forbid_unwrapped_assign = matches!(
                pat.get(pi + 1),
                Some(PatToken::Literal(s)) if matches!(s.as_str(), "." | "->" | "::" | "=" | ":=" | "(")
            );

            let mut end = si + 1;
            while end <= src.len() {
                let tok = src[end - 1].text;
                if depth == 0 && end == si + 1 && is_stmt_or_ctrl_keyword(tok) {
                    break;
                }
                if depth == 0
                    && tok == "<"
                    && end > si + 1
                    && let Some(after_gen) = balanced_generic_angle_end(src, end - 1)
                {
                    end = after_gen;
                } else {
                    match tok {
                        "(" | "[" | "{" => depth += 1,
                        ")" | "]" | "}" => {
                            depth -= 1;
                            if depth < 0 {
                                break;
                            }
                        }
                        "," if depth == 0 => {
                            break;
                        }
                        "=" | ":=" if depth == 0 && forbid_unwrapped_assign => {
                            break;
                        }
                        ";" if depth == 0 && end > si + 1 => {
                            break;
                        }
                        _ => {}
                    }
                }
                if depth == 0 && end > si + 1 {
                    let prev_tok = src[end - 2].text;
                    if (prev_tok == "}" && tok != "{") || is_stmt_or_ctrl_keyword(tok) {
                        break;
                    }
                    if src[end - 1].newline_before
                        && !allows_newline_continuation_after(prev_tok)
                        && !allows_newline_continuation_before(tok)
                    {
                        break;
                    }
                }
                if depth == 0 {
                    // Support `class $C { ... }` / `interface $C { ... }` matching
                    // `class Foo<T> extends Bar implements Baz { ... }`.
                    let mut class_brace_end = None;
                    if class_hdr_brace_skip
                        && end == si + 1
                        && is_ident_token(src[si].text)
                        && !next_anchor_matches(pat, pi + 1, src, end, allow_prefix)
                    {
                        let mut after_hdr = end;
                        if after_hdr < src.len() && src[after_hdr].text == "<" {
                            let mut gdepth = 0isize;
                            while after_hdr < src.len() {
                                if src[after_hdr].text == "<" {
                                    gdepth += 1;
                                } else if src[after_hdr].text == ">" {
                                    gdepth -= 1;
                                    if gdepth == 0 {
                                        after_hdr += 1;
                                        break;
                                    }
                                } else if matches!(src[after_hdr].text, "{" | ";") {
                                    break;
                                }
                                after_hdr += 1;
                            }
                        }
                        if after_hdr < src.len() && src[after_hdr].text == "{" {
                            class_brace_end = Some(after_hdr);
                        } else if after_hdr < src.len()
                            && matches!(src[after_hdr].text, "extends" | "implements" | ":")
                        {
                            class_brace_end = sig_to_block_brace_start(src, after_hdr);
                        }
                    }

                    let rec_end = if let Some(b_idx) = class_brace_end {
                        b_idx
                    } else if next_anchor_matches(pat, pi + 1, src, end, allow_prefix) {
                        end
                    } else {
                        end += 1;
                        continue;
                    };

                    let candidate = &src[si..end];
                    let saved = env.clone();
                    match &pat[pi] {
                        PatToken::Wildcard => {}
                        PatToken::Metavar(name) => {
                            let (norm, span) = if decl_lhs_mode && is_typed_decl_lhs(candidate) {
                                let last_tok = candidate.last().unwrap();
                                (
                                    last_tok.text.to_string(),
                                    SourceSpan::new(last_tok.start as u32, last_tok.end as u32),
                                )
                            } else {
                                (
                                    normalize_token_slice(candidate),
                                    SourceSpan::new(
                                        candidate.first().unwrap().start as u32,
                                        candidate.last().unwrap().end as u32,
                                    ),
                                )
                            };
                            if let Some((prev_norm, _)) = env.bindings.get(name) {
                                if prev_norm != &norm {
                                    end += 1;
                                    continue;
                                }
                            } else {
                                env.bindings.insert(name.clone(), (norm, span));
                            }
                        }
                        PatToken::TypedMetavar {
                            short_ty,
                            name,
                            pkg_tokens,
                        } => {
                            let Some((_, span, norm)) = typed_metavar_candidate_matches(
                                short_ty, pkg_tokens, pi, pat, candidate, all_tokens,
                            ) else {
                                end += 1;
                                continue;
                            };
                            if !name.is_empty() {
                                if let Some((prev_norm, _)) = env.bindings.get(name) {
                                    if prev_norm != &norm {
                                        end += 1;
                                        continue;
                                    }
                                } else {
                                    env.bindings.insert(name.clone(), (norm, span));
                                }
                            }
                        }
                        _ => unreachable!(),
                    }
                    if match_tokens_rec(
                        pat,
                        src,
                        all_tokens,
                        pi + 1,
                        rec_end,
                        prefix_out.as_deref_mut(),
                        env,
                        memo,
                    ) {
                        ok = true;
                        break;
                    }
                    *env = saved;
                }
                end += 1;
            }
            ok
        }
        PatToken::Ellipsis(opt_name) => {
            let allow_prefix = prefix_out.is_some();
            let Some(max_end) = ellipsis_max_end(pat, pi + 1, src, si) else {
                if memo.failed.len() < MAX_FAILED_STATES_PER_NODE {
                    memo.failed.insert(state);
                } else {
                    memo.saturated = true;
                }
                return false;
            };
            let stop_at_comma_semi = pi > 0
                && matches!(pat.get(pi - 1), Some(PatToken::Literal(op)) if is_binary_op(op))
                && (pat.get(pi + 1).is_none()
                    || matches!(
                        pat.get(pi + 1),
                        Some(PatToken::Literal(s)) if matches!(s.as_str(), ")" | "]" | "}" | "," | ";")
                    ));
            let forbid_mid_binary_op_start = pi > 0
                && !matches!(
                    pat.get(pi - 1),
                    Some(PatToken::Literal(s))
                        if is_binary_op(s)
                            || matches!(s.as_str(), "(" | "[" | "{" | "," | ";" | "=" | ":=")
                )
                && !matches!(
                    pat.get(pi + 1),
                    Some(PatToken::Literal(s)) if matches!(s.as_str(), ")" | "]" | "}" | "," | ";" | ".")
                )
                && pat.get(pi + 1).is_some();
            if forbid_mid_binary_op_start && si < src.len() && is_binary_op(src[si].text) {
                if memo.failed.len() < MAX_FAILED_STATES_PER_NODE {
                    memo.failed.insert(state);
                } else {
                    memo.saturated = true;
                }
                return false;
            }
            let mut ok = false;
            let in_method_body_block = !allow_prefix
                && opt_name.is_none()
                && src.len() <= 2048
                && !anc_starts_class_or_interface(src)
                && pat.len() >= 4
                && pat.get(pat.len() - 2) == Some(&PatToken::Ellipsis(None))
                && pat.last() == Some(&PatToken::Literal("}".into()))
                && {
                    let mut d = 0isize;
                    let mut saw_top_open_brace = false;
                    for tok in &pat[..pi] {
                        if let PatToken::Literal(s) = tok {
                            match s.as_str() {
                                "(" | "[" => d += 1,
                                ")" | "]" => d -= 1,
                                "{" if d == 0 => {
                                    saw_top_open_brace = true;
                                    break;
                                }
                                _ => {}
                            }
                        }
                    }
                    saw_top_open_brace
                };
            let deep_close_block = in_method_body_block
                && pi + 2 == pat.len()
                && src.last().is_some_and(|t| t.text == "}");
            let deep_open_block = in_method_body_block && !deep_close_block;

            let mut pb_depth = 0isize;
            let mut brace_depth = 0isize;
            for end in si..=max_end {
                if end > si {
                    let t = src[end - 1].text;
                    if stop_at_comma_semi
                        && pb_depth == 0
                        && brace_depth == 0
                        && matches!(t, "," | ";")
                    {
                        break;
                    }
                    match t {
                        "(" | "[" => pb_depth += 1,
                        ")" | "]" => {
                            pb_depth -= 1;
                            if pb_depth < 0 {
                                break;
                            }
                        }
                        "{" => brace_depth += 1,
                        "}" => {
                            brace_depth -= 1;
                            if brace_depth < 0 {
                                break;
                            }
                        }
                        _ => {}
                    }
                }
                let depth_ok = if deep_open_block {
                    pb_depth >= 0 && brace_depth >= 0
                } else {
                    pb_depth == 0 && brace_depth == 0
                };
                if depth_ok {
                    if !next_anchor_matches(pat, pi + 1, src, end, allow_prefix) {
                        continue;
                    }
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
                    if match_tokens_rec(
                        pat,
                        src,
                        all_tokens,
                        pi + 1,
                        end,
                        prefix_out.as_deref_mut(),
                        env,
                        memo,
                    ) {
                        ok = true;
                        break;
                    }
                    *env = saved;
                }
            }
            if !ok && deep_close_block && si < src.len() {
                let saved = env.clone();
                if match_tokens_rec(pat, src, all_tokens, pi + 1, src.len() - 1, None, env, memo) {
                    ok = true;
                } else {
                    *env = saved;
                }
            }
            ok
        }
    };

    if !matched {
        if memo.failed.len() < MAX_FAILED_STATES_PER_NODE {
            memo.failed.insert(state);
        } else {
            memo.saturated = true;
        }
    }
    matched
}

fn split_top_level_comma<'a>(tokens: &'a [SrcToken<'a>]) -> Vec<&'a [SrcToken<'a>]> {
    let mut parts = Vec::new();
    let mut depth = 0isize;
    let mut start = 0usize;
    for (idx, tok) in tokens.iter().enumerate() {
        match tok.text {
            "(" | "[" | "{" => depth += 1,
            ")" | "]" | "}" => depth -= 1,
            "," if depth == 0 => {
                parts.push(&tokens[start..idx]);
                start = idx + 1;
            }
            _ => {}
        }
    }
    if start <= tokens.len() {
        parts.push(&tokens[start..]);
    }
    parts
}

/// Matches single-variable assignment patterns like `$URL.Host = ...` against Go parallel
/// tuple assignments (`clone.URL, clone.Host = &target, target.Host`).
fn match_parallel_assignment(
    pat: &[PatToken],
    src: &[SrcToken<'_>],
    all_tokens: &[SrcToken<'_>],
    env: &mut MatchEnv,
) -> bool {
    let mut pat_depth = 0isize;
    let mut pat_eq = None;
    let mut has_lhs_comma = false;
    for (idx, tok) in pat.iter().enumerate() {
        if let PatToken::Literal(s) = tok {
            match s.as_str() {
                "(" | "[" | "{" => pat_depth += 1,
                ")" | "]" | "}" => pat_depth -= 1,
                "," if pat_depth == 0 && pat_eq.is_none() => has_lhs_comma = true,
                "=" | ":=" if pat_depth == 0 => {
                    if pat_eq.is_some() {
                        return false;
                    }
                    pat_eq = Some(idx);
                }
                _ => {}
            }
        }
    }
    if pat_eq.is_none_or(|i| i == 0) || has_lhs_comma {
        return false;
    }

    let mut depth = 0isize;
    let mut src_eq = None;
    for (idx, tok) in src.iter().enumerate() {
        match tok.text {
            "(" | "[" | "{" => depth += 1,
            ")" | "]" | "}" => depth -= 1,
            "=" | ":=" if depth == 0 => {
                if src_eq.is_some() {
                    return false;
                }
                src_eq = Some(idx);
            }
            _ => {}
        }
    }
    let Some(eq_idx) = src_eq else {
        return false;
    };
    if eq_idx == 0 || eq_idx + 1 >= src.len() {
        return false;
    }
    let lhs_all = &src[..eq_idx];
    let mut rhs_all = &src[eq_idx + 1..];
    if rhs_all.last().is_some_and(|t| t.text == ";") {
        rhs_all = &rhs_all[..rhs_all.len() - 1];
    }
    let lhs_items = split_top_level_comma(lhs_all);
    let rhs_items = split_top_level_comma(rhs_all);
    if lhs_items.len() < 2 || lhs_items.len() != rhs_items.len() {
        return false;
    }

    let eq_tok = src[eq_idx].clone();
    for (l_item, r_item) in lhs_items.iter().zip(rhs_items.iter()) {
        if l_item.is_empty() || r_item.is_empty() {
            continue;
        }
        let mut synthetic = Vec::with_capacity(l_item.len() + 1 + r_item.len());
        synthetic.extend_from_slice(l_item);
        synthetic.push(eq_tok.clone());
        synthetic.extend_from_slice(r_item);
        let mut probe = env.clone();
        if match_tokens_exact_stripped(pat, &synthetic, all_tokens, &mut probe) {
            *env = probe;
            return true;
        }
    }
    false
}

fn sequence_max_start(core_pat: &[PatToken], anc: &[SrcToken<'_>]) -> Option<usize> {
    let mut search_hi = anc.len();
    let mut found_any_lit = false;
    for (idx, tok) in core_pat.iter().enumerate().rev() {
        if let PatToken::Literal(lit) = tok {
            if is_optional_trailing_comma(core_pat, idx) || is_optional_annot_paren(core_pat, idx) {
                continue;
            }
            let pos = anc[..search_hi]
                .iter()
                .rposition(|t| lit_matches_tok(lit, t.text))?;
            search_hi = pos;
            found_any_lit = true;
        }
    }
    if found_any_lit {
        Some(search_hi)
    } else {
        Some(anc.len().saturating_sub(1))
    }
}

fn has_top_level_ellipsis(pat: &[PatToken]) -> bool {
    let mut depth = 0isize;
    for tok in pat {
        match tok {
            PatToken::Literal(s) => match s.as_str() {
                "(" | "[" | "{" => depth += 1,
                ")" | "]" | "}" => depth -= 1,
                _ => {}
            },
            PatToken::Ellipsis(_) if depth == 0 => return true,
            _ => {}
        }
    }
    false
}

fn is_const_or_final_binding(all_tokens: &[SrcToken<'_>], ident_idx: usize) -> bool {
    let mut k = ident_idx;
    let mut paren_depth = 0isize;
    let steps_limit = ident_idx.saturating_sub(48);
    while k > steps_limit {
        k -= 1;
        let t = all_tokens[k].text;
        match t {
            ")" | "]" => paren_depth += 1,
            "(" => {
                if paren_depth == 0 {
                    return k > 0 && all_tokens[k - 1].text == "const";
                }
                paren_depth -= 1;
            }
            "[" => {
                if paren_depth == 0 {
                    return false;
                }
                paren_depth -= 1;
            }
            "const" | "final" | "val" if paren_depth == 0 => return true,
            ";" | "{" | "}" if paren_depth == 0 => {
                // In Go grouped `const ( ... )`, `;` is omitted; keep walking out through `(`.
                if k < ident_idx.saturating_sub(12) {
                    return false;
                }
            }
            _ => {}
        }
    }
    false
}

fn resolve_single_const_rhs<'a>(
    all_tokens: &'a [SrcToken<'a>],
    ident: &str,
) -> Option<&'a [SrcToken<'a>]> {
    if !is_ident_token(ident) {
        return None;
    }
    let n = all_tokens.len();
    let mut found_rhs: Option<(usize, usize)> = None;
    for i in 0..n {
        if all_tokens[i].text != ident {
            continue;
        }
        if i > 0
            && (matches!(all_tokens[i - 1].text, "." | "::" | "->")
                || is_binary_op(all_tokens[i - 1].text))
        {
            continue;
        }
        let next_tok = all_tokens.get(i + 1);
        let next = next_tok.map(|t| t.text);
        if next_tok.is_some_and(|t| !t.newline_before)
            && matches!(next, Some("+=" | "-=" | "*=" | "/=" | "++" | "--" | ":="))
        {
            return None;
        }
        let rhs_start = if next == Some("=") {
            i + 2
        } else if next_tok
            .is_some_and(|t| !t.newline_before && t.text != "_" && is_ident_token(t.text))
            && all_tokens
                .get(i + 2)
                .is_some_and(|t| !t.newline_before && t.text == "=")
        {
            i + 3
        } else if next_tok
            .is_some_and(|t| !t.newline_before && t.text != "_" && is_ident_token(t.text))
            && all_tokens.get(i + 2).map(|t| t.text) == Some(".")
            && all_tokens
                .get(i + 3)
                .is_some_and(|t| !t.newline_before && is_ident_token(t.text))
            && all_tokens
                .get(i + 4)
                .is_some_and(|t| !t.newline_before && t.text == "=")
        {
            i + 5
        } else {
            continue;
        };
        if !is_const_or_final_binding(all_tokens, i) {
            return None;
        }
        if found_rhs.is_some() || rhs_start >= n {
            return None;
        }
        let mut pdepth = 0isize;
        let mut rhs_end = rhs_start;
        while rhs_end < n && rhs_end - rhs_start < 6 {
            let t = all_tokens[rhs_end].text;
            match t {
                "(" | "[" => {
                    pdepth += 1;
                    rhs_end += 1;
                }
                ")" | "]" => {
                    if pdepth == 0 {
                        break;
                    }
                    pdepth -= 1;
                    rhs_end += 1;
                    if pdepth == 0 {
                        break;
                    }
                }
                "," | ";" | "{" | "}" if pdepth == 0 => break,
                _ => {
                    rhs_end += 1;
                    if pdepth == 0 {
                        let nxt = all_tokens.get(rhs_end).map(|tok| tok.text);
                        if !matches!(nxt, Some("." | "(" | "[")) {
                            break;
                        }
                    }
                }
            }
        }
        if rhs_end > rhs_start {
            found_rhs = Some((rhs_start, rhs_end));
        } else {
            return None;
        }
    }
    found_rhs.map(|(s, e)| &all_tokens[s..e])
}

fn match_open_sequence_in_ancestor(
    pat: &[PatToken],
    anc: &[SrcToken<'_>],
    all_tokens: &[SrcToken<'_>],
    is_self: bool,
    node_start_byte: usize,
    node_end_byte: usize,
    env: &mut MatchEnv,
) -> bool {
    let has_leading_ellipsis = matches!(pat.first(), Some(PatToken::Ellipsis(_)));
    let has_trailing_ellipsis = matches!(pat.last(), Some(PatToken::Ellipsis(_)));

    let mut lo = 0usize;
    while lo < pat.len() && pat[lo] == PatToken::Ellipsis(None) {
        lo += 1;
    }
    let mut hi = pat.len();
    while hi > lo && pat[hi - 1] == PatToken::Ellipsis(None) {
        hi -= 1;
    }
    let core_pat = &pat[lo..hi];
    if core_pat.is_empty() {
        return !anc.is_empty();
    }
    let Some(max_si) = sequence_max_start(core_pat, anc) else {
        return false;
    };

    for si in 0..=max_si {
        if !is_self && node_end_byte > 0 && !has_leading_ellipsis && anc[si].start > node_start_byte
        {
            break;
        }
        if si > 0 && matches!(anc[si - 1].text, "." | "::" | "->") {
            continue;
        }
        match core_pat.first() {
            Some(PatToken::Literal(l)) if !lit_matches_tok(l, anc[si].text) => continue,
            Some(PatToken::AnyString | PatToken::StringMetavar(_) | PatToken::StringRegex(_))
                if !is_quoted_string_token(anc[si].text) =>
            {
                continue;
            }
            Some(PatToken::Metavar(_) | PatToken::TypedMetavar { .. } | PatToken::Wildcard) => {
                if let Some(PatToken::Literal(second_lit)) = core_pat.get(1) {
                    let mut found_near = false;
                    let mut d = 0isize;
                    for t in &anc[si + 1..(si + 12).min(anc.len())] {
                        if lit_matches_tok(second_lit, t.text) && d == 0 {
                            found_near = true;
                            break;
                        }
                        match t.text {
                            "(" | "[" | "{" => d += 1,
                            ")" | "]" | "}" => {
                                d -= 1;
                                if d < 0 {
                                    break;
                                }
                            }
                            ";" if d == 0 => break,
                            _ => {}
                        }
                    }
                    if !found_near {
                        continue;
                    }
                }
            }
            _ => {}
        }

        let mut probe = env.clone();
        let mut memo = MatchMemo::default();
        let mut end_out: Option<usize> = None;
        if !match_tokens_rec(
            core_pat,
            &anc[si..],
            all_tokens,
            0,
            0,
            Some(&mut end_out),
            &mut probe,
            &mut memo,
        ) {
            continue;
        }
        let rel_end = end_out.unwrap_or(0);
        if rel_end == 0 {
            continue;
        }
        let prefix_end = si + rel_end;
        let match_start = anc[si].start;
        let match_end = anc[prefix_end - 1].end;

        if is_self {
            *env = probe;
            return true;
        }
        if !has_leading_ellipsis && !has_trailing_ellipsis {
            if node_end_byte == 0 || (match_start <= node_start_byte && match_end >= node_end_byte)
            {
                *env = probe;
                return true;
            }
            continue;
        }
        if has_leading_ellipsis && !has_trailing_ellipsis {
            if node_end_byte == 0 || match_end >= node_end_byte {
                *env = probe;
                return true;
            }
            continue;
        }
        if !has_leading_ellipsis && node_end_byte > 0 && match_start > node_start_byte {
            continue;
        }
        // Trailing ellipsis: verify `anc[prefix_end..]` reaches `node` without leaving an enclosing `{}` block!
        let mut depth = 0isize;
        let mut scope_ok = true;
        for tok in &anc[prefix_end..] {
            if node_end_byte > 0 && tok.start >= node_end_byte {
                break;
            }
            match tok.text {
                "(" | "[" | "{" => depth += 1,
                ")" | "]" | "}" => {
                    depth -= 1;
                    if depth < 0 && (node_start_byte == 0 || tok.end <= node_start_byte) {
                        scope_ok = false;
                        break;
                    }
                }
                _ => {}
            }
        }
        if scope_ok {
            *env = probe;
            return true;
        }
    }
    false
}

/// Matches `pattern-inside` / `pattern` `import "pkg"` / `import "$IMPORT"` / `import $ALIAS "$MATH"`
/// against Go grouped `import ( ... )` blocks.
fn match_go_grouped_import(pat: &[PatToken], anc: &[SrcToken<'_>], env: &mut MatchEnv) -> bool {
    let trimmed = if pat.last() == Some(&PatToken::Ellipsis(None)) {
        &pat[..pat.len() - 1]
    } else {
        pat
    };
    let (opt_alias, pkg_tok) = match trimmed {
        [
            PatToken::Literal(imp),
            pkg @ (PatToken::Literal(_)
            | PatToken::AnyString
            | PatToken::StringMetavar(_)
            | PatToken::StringRegex(_)),
        ] if imp == "import" => (None, pkg),
        [
            PatToken::Literal(imp),
            alias @ (PatToken::Metavar(_) | PatToken::Wildcard),
            pkg @ (PatToken::Literal(_)
            | PatToken::AnyString
            | PatToken::StringMetavar(_)
            | PatToken::StringRegex(_)),
        ] if imp == "import" => (Some(alias), pkg),
        _ => return false,
    };
    if let PatToken::Literal(q) = pkg_tok
        && !is_quoted_string_token(q)
    {
        return false;
    }

    let mut i = 0usize;
    while i + 2 < anc.len() {
        if anc[i].text == "import"
            && anc[i + 1].text == "("
            && let Some(close_end) = balanced_paren_end(anc, i + 1)
        {
            let group = &anc[i + 2..close_end - 1];
            let mut j = 0usize;
            while j < group.len() {
                if group[j].text == ";" {
                    j += 1;
                    continue;
                }
                let (spec_alias, spec_pkg) = if is_quoted_string_token(group[j].text) {
                    (None, &group[j])
                } else if j + 1 < group.len() && is_quoted_string_token(group[j + 1].text) {
                    (Some(&group[j]), &group[j + 1])
                } else {
                    j += 1;
                    continue;
                };
                j += if spec_alias.is_some() { 2 } else { 1 };

                let Some(spec_unquoted) = unquote_string_token(spec_pkg.text) else {
                    continue;
                };
                let mut probe = env.clone();
                let pkg_matches = match pkg_tok {
                    PatToken::Literal(q) => Some(spec_unquoted) == unquote_string_token(q),
                    PatToken::AnyString => true,
                    PatToken::StringRegex(re) => cached_regex_is_match(re, spec_unquoted, None),
                    PatToken::StringMetavar(mv_name) => {
                        let inner_start = (spec_pkg.start + 1).min(spec_pkg.end);
                        let inner_end = spec_pkg.end.saturating_sub(1).max(inner_start);
                        let span = SourceSpan::new(inner_start as u32, inner_end as u32);
                        if let Some((prev, _)) = probe.bindings.get(mv_name) {
                            prev == spec_unquoted
                        } else {
                            probe
                                .bindings
                                .insert(mv_name.clone(), (spec_unquoted.to_string(), span));
                            true
                        }
                    }
                    _ => false,
                };
                if !pkg_matches {
                    continue;
                }

                match (opt_alias, spec_alias) {
                    (None, None) | (Some(PatToken::Wildcard), Some(_)) => {
                        *env = probe;
                        return true;
                    }
                    (Some(PatToken::Metavar(name)), Some(alias_tok)) => {
                        let norm = alias_tok.text.to_string();
                        let span = SourceSpan::new(alias_tok.start as u32, alias_tok.end as u32);
                        if let Some((prev, _)) = probe.bindings.get(name) {
                            if prev == &norm {
                                *env = probe;
                                return true;
                            }
                        } else {
                            probe.bindings.insert(name.clone(), (norm, span));
                            *env = probe;
                            return true;
                        }
                    }
                    _ => {}
                }
            }
            i = close_end;
        } else {
            i += 1;
        }
    }
    false
}

fn reorder_clause_fast(clause: &RuleClause) -> RuleClause {
    match clause {
        RuleClause::Patterns(clauses) => {
            let mut direct = Vec::new();
            let mut compound = Vec::new();
            let mut inside = Vec::new();
            let mut deferred = Vec::new();
            for c in clauses {
                let sub = reorder_clause_fast(c);
                match sub {
                    RuleClause::Pattern(_) => direct.push(sub),
                    RuleClause::PatternEither(_) | RuleClause::Patterns(_) => compound.push(sub),
                    RuleClause::PatternInside(_) => inside.push(sub),
                    other => deferred.push(other),
                }
            }
            direct.extend(compound);
            direct.extend(inside);
            direct.extend(deferred);
            RuleClause::Patterns(direct)
        }
        RuleClause::PatternEither(branches) => {
            RuleClause::PatternEither(branches.iter().map(reorder_clause_fast).collect())
        }
        other => other.clone(),
    }
}

fn is_file_header_pattern(pat: &[PatToken]) -> bool {
    matches!(
        pat.first(),
        Some(PatToken::Literal(s)) if matches!(s.as_str(), "import" | "package" | "using" | "from")
    )
}

/// Matches `pattern: import "$IMPORT"` / `import $RAND "$MATH"` directly on an individual Go
/// `import_spec` CST node (`"text/template"` or `r "math/rand"`) inside a grouped `import (...)`.
fn match_go_import_spec_node(
    pat: &[PatToken],
    stripped_node_tokens: &[SrcToken<'_>],
    ancestor_slices: &[&[SrcToken<'_>]],
    env: &mut MatchEnv,
) -> bool {
    if !matches!(pat.first(), Some(PatToken::Literal(s)) if s == "import") || pat.len() > 3 {
        return false;
    }
    if !matches!(stripped_node_tokens.len(), 1 | 2) {
        return false;
    }
    let in_import_group = ancestor_slices
        .iter()
        .rev()
        .take(3)
        .any(|anc| anc.len() >= 3 && anc[0].text == "import" && anc[1].text == "(");
    if !in_import_group {
        return false;
    }
    let mut synthetic = Vec::with_capacity(stripped_node_tokens.len() + 3);
    let dummy = SrcToken {
        text: "import",
        start: stripped_node_tokens[0].start,
        end: stripped_node_tokens[0].start,
        newline_before: false,
    };
    let open = SrcToken {
        text: "(",
        start: stripped_node_tokens[0].start,
        end: stripped_node_tokens[0].start,
        newline_before: false,
    };
    let close = SrcToken {
        text: ")",
        start: stripped_node_tokens.last().unwrap().end,
        end: stripped_node_tokens.last().unwrap().end,
        newline_before: false,
    };
    synthetic.push(dummy);
    synthetic.push(open);
    synthetic.extend_from_slice(stripped_node_tokens);
    synthetic.push(close);
    match_go_grouped_import(pat, &synthetic, env)
}

fn anc_starts_class_or_interface(anc: &[SrcToken<'_>]) -> bool {
    let mut k = 0usize;
    loop {
        if let Some(next_k) = skip_single_annotation(anc, k) {
            k = next_k;
        } else if k < anc.len() && is_decl_modifier_tok(anc[k].text) {
            k += 1;
        } else {
            break;
        }
    }
    anc.get(k)
        .is_some_and(|t| matches!(t.text, "class" | "interface"))
}

fn anc_is_class_level(anc: &[SrcToken<'_>], parent_anc: Option<&[SrcToken<'_>]>) -> bool {
    anc_starts_class_or_interface(anc)
        || (anc.first().is_some_and(|t| t.text == "{")
            && parent_anc.is_some_and(anc_starts_class_or_interface))
}

#[allow(clippy::too_many_arguments)]
fn eval_inside_on_ancestor(
    pat: &[PatToken],
    anc: &[SrcToken<'_>],
    parent_anc: Option<&[SrcToken<'_>]>,
    all_tokens: &[SrcToken<'_>],
    is_root_file_anc: bool,
    is_self: bool,
    node_start_byte: usize,
    node_end_byte: usize,
    env: &mut MatchEnv,
) -> bool {
    let anc_stripped = strip_outer_parens(strip_trailing_semis(anc));
    let mut probe = env.clone();
    if match_tokens_exact_stripped(pat, anc_stripped, all_tokens, &mut probe) {
        *env = probe;
        return true;
    }
    probe = env.clone();
    if match_go_grouped_import(pat, anc, &mut probe) {
        *env = probe;
        return true;
    }
    let leading_only_ellipsis = matches!(pat.first(), Some(PatToken::Ellipsis(_)))
        && !matches!(pat.last(), Some(PatToken::Ellipsis(_)));
    if is_root_file_anc && !is_file_header_pattern(pat) && !leading_only_ellipsis {
        return false;
    }
    if !is_self
        && anc_is_class_level(anc, parent_anc)
        && !matches!(pat.first(), Some(PatToken::Literal(s)) if matches!(s.as_str(), "class" | "interface"))
    {
        return false;
    }
    if !has_top_level_ellipsis(pat) && !(is_self && anc.len() <= 64) {
        return false;
    }
    probe = env.clone();
    if match_open_sequence_in_ancestor(
        pat,
        anc,
        all_tokens,
        is_self,
        node_start_byte,
        node_end_byte,
        &mut probe,
    ) {
        *env = probe;
        return true;
    }
    false
}

fn extract_method_param_names<'a>(tokens: &'a [SrcToken<'a>]) -> DetSet<&'a str> {
    let mut out = DetSet::new();
    if tokens.len() < 4
        || tokens.last().is_none_or(|t| t.text != "}")
        || anc_starts_class_or_interface(tokens)
    {
        return out;
    }
    let mut k = 0usize;
    loop {
        if let Some(next_k) = skip_single_annotation(tokens, k) {
            k = next_k;
        } else if k < tokens.len() && is_decl_modifier_tok(tokens[k].text) {
            k += 1;
        } else {
            break;
        }
    }
    if k >= tokens.len()
        || is_stmt_or_ctrl_keyword(tokens[k].text) && tokens[k].text != "func"
        || tokens[k].text == "new"
    {
        return out;
    }
    let is_go_fn = tokens[k].text == "func";
    let mut open_paren = None;
    let mut depth = 0isize;
    for (idx, tok) in tokens[k..].iter().enumerate() {
        match tok.text {
            "<" if !is_go_fn => depth += 1,
            ">" if !is_go_fn => {
                if depth > 0 {
                    depth -= 1;
                }
            }
            "(" if depth == 0 => {
                let abs = k + idx;
                if is_go_fn && abs == k + 1 {
                    // Skip Go receiver `(s *Srv)`
                    if let Some(after_recv) = balanced_paren_end(tokens, abs)
                        && let Some(rel) = tokens[after_recv..].iter().position(|t| t.text == "(")
                    {
                        open_paren = Some(after_recv + rel);
                    }
                    break;
                }
                open_paren = Some(abs);
                break;
            }
            "{" | ";" | "=" if depth == 0 => return out,
            _ => {}
        }
    }
    let Some(p_open) = open_paren else {
        return out;
    };
    let Some(p_close) = balanced_paren_end(tokens, p_open) else {
        return out;
    };
    if p_close <= p_open + 2
        || sig_to_block_brace_start(tokens, p_close).is_none()
            && tokens.get(p_close).map(|t| t.text) != Some("{")
    {
        return out;
    }
    let inner = &tokens[p_open + 1..p_close - 1];
    let mut p_depth = 0isize;
    let mut a_depth = 0isize;
    let mut seg_start = 0usize;
    let mut push_param = |seg: &[SrcToken<'a>]| {
        let mut s = 0usize;
        while s < seg.len() {
            if let Some(next_s) = skip_single_annotation(seg, s) {
                s = next_s;
            } else if is_decl_modifier_tok(seg[s].text) {
                s += 1;
            } else {
                break;
            }
        }
        let eq_pos = seg[s..]
            .iter()
            .position(|t| t.text == "=")
            .map_or(seg.len(), |r| s + r);
        let seg = &seg[s..eq_pos];
        if seg.is_empty() {
            return;
        }
        if let Some(col_pos) = seg.iter().position(|t| t.text == ":") {
            if col_pos > 0 && is_ident_token(seg[col_pos - 1].text) {
                out.insert(seg[col_pos - 1].text);
            }
        } else if is_go_fn {
            if is_ident_token(seg[0].text) {
                out.insert(seg[0].text);
            }
        } else if seg.len() >= 2
            && let Some(last) = seg.last()
            && is_ident_token(last.text)
        {
            out.insert(last.text);
        }
    };
    for (idx, tok) in inner.iter().enumerate() {
        match tok.text {
            "(" | "[" => p_depth += 1,
            ")" | "]" => p_depth -= 1,
            "<" if !is_go_fn => a_depth += 1,
            ">" if !is_go_fn => a_depth = (a_depth - 1).max(0),
            "," if p_depth == 0 && a_depth == 0 => {
                push_param(&inner[seg_start..idx]);
                seg_start = idx + 1;
            }
            _ => {}
        }
    }
    push_param(&inner[seg_start..]);
    out
}

fn collect_enclosing_method_params<'a>(
    stripped_node_tokens: &'a [SrcToken<'a>],
    ancestor_slices: &[&'a [SrcToken<'a>]],
    class_anc_idx: usize,
) -> DetSet<&'a str> {
    let mut params = extract_method_param_names(stripped_node_tokens);
    for anc in &ancestor_slices[class_anc_idx + 1..] {
        for p in extract_method_param_names(anc) {
            params.insert(p);
        }
    }
    params
}

fn pat_body_metavars(pat: &[PatToken]) -> Vec<&str> {
    let mut depth = 0isize;
    let mut body_start = None;
    for (idx, tok) in pat.iter().enumerate() {
        if let PatToken::Literal(s) = tok {
            match s.as_str() {
                "(" | "[" => depth += 1,
                ")" | "]" => depth -= 1,
                "{" if depth == 0 => {
                    body_start = Some(idx + 1);
                    break;
                }
                _ => {}
            }
        }
    }
    let Some(start) = body_start else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for tok in &pat[start..] {
        match tok {
            PatToken::Metavar(name) if !name.is_empty() => out.push(name.as_str()),
            PatToken::TypedMetavar { name, .. } if !name.is_empty() => out.push(name.as_str()),
            _ => {}
        }
    }
    out
}

fn eval_clause(
    source: &str,
    clause: &RuleClause,
    all_tokens: &[SrcToken<'_>],
    stripped_node_tokens: &[SrcToken<'_>],
    ancestor_slices: &[&[SrcToken<'_>]],
    env: &mut MatchEnv,
) -> bool {
    let node_start_byte = stripped_node_tokens.first().map_or(0, |t| t.start);
    let node_end_byte = stripped_node_tokens.last().map_or(0, |t| t.end);
    match clause {
        RuleClause::Pattern(pat) => {
            match_tokens_exact_stripped(pat, stripped_node_tokens, all_tokens, env)
                || match_parallel_assignment(pat, stripped_node_tokens, all_tokens, env)
                || match_go_import_spec_node(pat, stripped_node_tokens, ancestor_slices, env)
        }
        RuleClause::PatternNot(pat) => {
            let mut probe = env.clone();
            !match_tokens_exact_stripped(pat, stripped_node_tokens, all_tokens, &mut probe)
                && !{
                    let mut p2 = env.clone();
                    match_parallel_assignment(pat, stripped_node_tokens, all_tokens, &mut p2)
                }
        }
        RuleClause::PatternInside(pat) => {
            let total_anc = ancestor_slices.len();
            let body_mvs = pat_body_metavars(pat);
            for (rev_i, anc) in ancestor_slices.iter().rev().enumerate() {
                let anc_idx = total_anc - 1 - rev_i;
                let is_root = total_anc > 1 && anc_idx == 0;
                let parent_anc = anc_idx
                    .checked_sub(1)
                    .and_then(|pi| ancestor_slices.get(pi).copied());
                let mut probe = env.clone();
                if eval_inside_on_ancestor(
                    pat,
                    anc,
                    parent_anc,
                    all_tokens,
                    is_root,
                    false,
                    node_start_byte,
                    node_end_byte,
                    &mut probe,
                ) {
                    if !body_mvs.is_empty() && anc_is_class_level(anc, parent_anc) {
                        let params = collect_enclosing_method_params(
                            stripped_node_tokens,
                            ancestor_slices,
                            anc_idx,
                        );
                        if !params.is_empty()
                            && body_mvs.iter().any(|mv| {
                                probe.bindings.get(*mv).is_some_and(|(val, _)| {
                                    is_ident_token(val) && params.contains(val.as_str())
                                })
                            })
                        {
                            continue;
                        }
                    }
                    *env = probe;
                    return true;
                }
            }
            eval_inside_on_ancestor(
                pat,
                stripped_node_tokens,
                None,
                all_tokens,
                false,
                true,
                node_start_byte,
                node_end_byte,
                env,
            )
        }
        RuleClause::PatternNotInside(pat) => {
            let mut self_probe = env.clone();
            if eval_inside_on_ancestor(
                pat,
                stripped_node_tokens,
                None,
                all_tokens,
                false,
                true,
                node_start_byte,
                node_end_byte,
                &mut self_probe,
            ) {
                return false;
            }
            let total_anc = ancestor_slices.len();
            let body_mvs = pat_body_metavars(pat);
            for (anc_idx, anc) in ancestor_slices.iter().enumerate() {
                let is_root = total_anc > 1 && anc_idx == 0;
                let parent_anc = anc_idx
                    .checked_sub(1)
                    .and_then(|pi| ancestor_slices.get(pi).copied());
                let mut probe = env.clone();
                if eval_inside_on_ancestor(
                    pat,
                    anc,
                    parent_anc,
                    all_tokens,
                    is_root,
                    false,
                    node_start_byte,
                    node_end_byte,
                    &mut probe,
                ) {
                    if !body_mvs.is_empty() && anc_is_class_level(anc, parent_anc) {
                        let params = collect_enclosing_method_params(
                            stripped_node_tokens,
                            ancestor_slices,
                            anc_idx,
                        );
                        if !params.is_empty()
                            && body_mvs.iter().any(|mv| {
                                probe.bindings.get(*mv).is_some_and(|(val, _)| {
                                    is_ident_token(val) && params.contains(val.as_str())
                                })
                            })
                        {
                            continue;
                        }
                    }
                    return false;
                }
            }
            true
        }
        RuleClause::PatternEither(branches) => {
            for br in branches {
                let mut probe = env.clone();
                if eval_clause(
                    source,
                    br,
                    all_tokens,
                    stripped_node_tokens,
                    ancestor_slices,
                    &mut probe,
                ) {
                    *env = probe;
                    return true;
                }
            }
            false
        }
        RuleClause::Patterns(clauses) => {
            let mut cur = env.clone();
            for c in clauses {
                if !eval_clause(
                    source,
                    c,
                    all_tokens,
                    stripped_node_tokens,
                    ancestor_slices,
                    &mut cur,
                ) {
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
            let anchored = format!("\\A(?:{regex})");
            cached_regex_is_match(&anchored, val, Some(stripped))
        }
        RuleClause::PatternNotRegex(regex) => source
            .get(node_start_byte..node_end_byte)
            .is_some_and(|text| !cached_regex_is_match(regex, text, None)),
        RuleClause::PatternRegex(regex) => {
            let norm = normalize_token_slice(stripped_node_tokens);
            cached_regex_is_match(regex, &norm, None)
        }
        RuleClause::MetavariablePattern {
            metavariable,
            clause: sub_clause,
        } => {
            let Some((_, span)) = env.bindings.get(metavariable).cloned() else {
                return false;
            };
            let mv_slice = strip_outer_parens(strip_trailing_semis(slice_tokens(
                all_tokens,
                span.start_byte as usize,
                span.end_byte as usize,
            )));
            if mv_slice.is_empty() {
                return false;
            }
            let mut probe = env.clone();
            if eval_clause(
                source,
                sub_clause,
                all_tokens,
                mv_slice,
                &[mv_slice],
                &mut probe,
            ) {
                *env = probe;
                true
            } else {
                false
            }
        }
        RuleClause::MetavariableComparison {
            metavariable,
            op,
            rhs,
            base,
            bitand_mask,
        } => {
            let Some((val, _)) = env.bindings.get(metavariable) else {
                return false;
            };
            let lhs_parsed = parse_numeric_literal(val, *base).or_else(|| {
                let ident = val.trim();
                if is_ident_token(ident)
                    && let Some(rhs_toks) = resolve_single_const_rhs(all_tokens, ident)
                {
                    let joined = rhs_toks
                        .iter()
                        .map(|t| t.text)
                        .collect::<Vec<_>>()
                        .join(" ");
                    parse_numeric_literal(&joined, *base)
                } else {
                    None
                }
            });
            let (Some(mut lhs), Some(rhs_val)) = (lhs_parsed, parse_numeric_literal(rhs, *base))
            else {
                return false;
            };
            if let Some(mask) = bitand_mask {
                if lhs < 0.0 {
                    return false;
                }
                lhs = ((lhs as u64) & *mask) as f64;
            }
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

fn pat_can_match_file_tokens(pat: &[PatToken], file_tokens: &DetSet<&str>) -> bool {
    for (idx, tok) in pat.iter().enumerate() {
        match tok {
            PatToken::TypedMetavar {
                short_ty,
                pkg_tokens,
                ..
            } if idx == 0 && !short_ty.is_empty() => {
                if !file_tokens.contains(short_ty.as_str())
                    || !token_set_mentions_pkg_tokens(pkg_tokens, file_tokens)
                {
                    return false;
                }
            }
            PatToken::Literal(lit) => {
                if is_optional_trailing_comma(pat, idx) || is_optional_annot_paren(pat, idx) {
                    continue;
                }
                if !file_tokens.contains(lit.as_str()) {
                    if (lit == "=" && file_tokens.contains(":="))
                        || (lit == ":=" && file_tokens.contains("="))
                    {
                        continue;
                    }
                    // Go raw-string vs double-quoted import string (`"pkg"` vs `` `pkg` ``) fallback:
                    if is_quoted_string_token(lit) {
                        let target = unquote_string_token(lit);
                        if file_tokens
                            .iter()
                            .any(|t| is_quoted_string_token(t) && unquote_string_token(t) == target)
                        {
                            continue;
                        }
                    }
                    return false;
                }
            }
            _ => {}
        }
    }
    true
}

/// Sound exact leaf-token filter eliminating rules whose required CST tokens only matched
/// `AhoCorasick` inside comments or longer identifier substrings (`ADR-007 §2.2`).
pub fn clause_can_match_file_tokens(clause: &RuleClause, file_tokens: &DetSet<&str>) -> bool {
    match clause {
        RuleClause::Pattern(pat) | RuleClause::PatternInside(pat) => {
            pat_can_match_file_tokens(pat, file_tokens)
        }
        RuleClause::PatternEither(branches) => branches
            .iter()
            .any(|b| clause_can_match_file_tokens(b, file_tokens)),
        RuleClause::Patterns(clauses) => clauses
            .iter()
            .all(|c| clause_can_match_file_tokens(c, file_tokens)),
        RuleClause::PatternNot(_)
        | RuleClause::PatternNotInside(_)
        | RuleClause::MetavariableRegex { .. }
        | RuleClause::MetavariableComparison { .. }
        | RuleClause::PatternNotRegex(_)
        | RuleClause::PatternRegex(_)
        | RuleClause::MetavariablePattern { .. }
        | RuleClause::FocusMetavariable(_) => true,
    }
}

#[derive(Clone, Debug)]
enum BoundaryFilter<'a> {
    Any,
    Exact(&'a str),
    OneOf(Vec<&'a str>),
}

impl<'a> BoundaryFilter<'a> {
    fn matches(&self, tok: &str) -> bool {
        match self {
            Self::Any => true,
            Self::Exact(lit) => lit_matches_tok(lit, tok),
            Self::OneOf(list) => list.iter().any(|lit| lit_matches_tok(lit, tok)),
        }
    }

    fn intersect(self, other: Self) -> Self {
        match (self, other) {
            (Self::Any, x) | (x, Self::Any) => x,
            (Self::Exact(a), _) => Self::Exact(a),
            (_, Self::Exact(b)) => Self::Exact(b),
            (Self::OneOf(a), Self::OneOf(_)) => Self::OneOf(a),
        }
    }

    fn union(self, other: Self) -> Self {
        match (self, other) {
            (Self::Any, _) | (_, Self::Any) => Self::Any,
            (Self::Exact(a), Self::Exact(b)) => {
                if a == b {
                    Self::Exact(a)
                } else {
                    Self::OneOf(vec![a, b])
                }
            }
            (Self::Exact(a), Self::OneOf(mut list)) | (Self::OneOf(mut list), Self::Exact(a)) => {
                if !list.contains(&a) {
                    list.push(a);
                }
                if list.len() > 8 {
                    Self::Any
                } else {
                    Self::OneOf(list)
                }
            }
            (Self::OneOf(mut a), Self::OneOf(b)) => {
                for x in b {
                    if !a.contains(&x) {
                        a.push(x);
                    }
                }
                if a.len() > 8 {
                    Self::Any
                } else {
                    Self::OneOf(a)
                }
            }
        }
    }
}

#[derive(Clone, Debug)]
struct NodeFastFilter<'a> {
    min_tokens: usize,
    max_tokens: Option<usize>,
    head: BoundaryFilter<'a>,
    tail: BoundaryFilter<'a>,
    anchor_lit: Option<&'a str>,
}

fn intersect_max_tokens(a: Option<usize>, b: Option<usize>) -> Option<usize> {
    match (a, b) {
        (Some(x), Some(y)) => Some(x.min(y)),
        (Some(x), None) | (None, Some(x)) => Some(x),
        (None, None) => None,
    }
}

fn union_max_tokens(a: Option<usize>, b: Option<usize>) -> Option<usize> {
    match (a, b) {
        (Some(x), Some(y)) => Some(x.max(y)),
        _ => None,
    }
}

impl<'a> NodeFastFilter<'a> {
    fn any() -> Self {
        Self {
            min_tokens: 1,
            max_tokens: None,
            head: BoundaryFilter::Any,
            tail: BoundaryFilter::Any,
            anchor_lit: None,
        }
    }

    fn from_pattern(pat: &'a [PatToken]) -> Self {
        let mut min_tokens = 0usize;
        let mut best_anchor: Option<&'a str> = None;
        for (idx, tok) in pat.iter().enumerate() {
            match tok {
                PatToken::Ellipsis(_) => {}
                PatToken::Literal(lit) => {
                    if !is_optional_trailing_comma(pat, idx) && !is_optional_annot_paren(pat, idx) {
                        min_tokens += 1;
                        if idx > 0
                            && idx + 1 < pat.len()
                            && best_anchor.is_none_or(|cur| lit.len() > cur.len())
                        {
                            best_anchor = Some(lit.as_str());
                        }
                    }
                }
                PatToken::Metavar(_)
                | PatToken::TypedMetavar { .. }
                | PatToken::Wildcard
                | PatToken::AnyString
                | PatToken::StringMetavar(_)
                | PatToken::StringRegex(_) => {
                    min_tokens += 1;
                }
            }
        }
        // Go `import "$IMPORT"` can match individual 1-token `import_spec` nodes inside `import (...)`.
        if matches!(pat.first(), Some(PatToken::Literal(s)) if s == "import") && pat.len() <= 3 {
            return Self::any();
        }
        let head = match pat.first() {
            Some(PatToken::Literal(l)) => BoundaryFilter::Exact(l.as_str()),
            _ => BoundaryFilter::Any,
        };
        let tail = if pat.first() == Some(&PatToken::Literal("@".into())) && pat.len() <= 5 {
            BoundaryFilter::Any
        } else {
            match pat.last() {
                Some(PatToken::Literal(l)) => BoundaryFilter::Exact(l.as_str()),
                _ => BoundaryFilter::Any,
            }
        };
        Self {
            min_tokens: min_tokens.max(1),
            max_tokens: None,
            head,
            tail,
            anchor_lit: best_anchor,
        }
    }

    fn from_clause(clause: &'a RuleClause) -> Self {
        match clause {
            RuleClause::Pattern(pat) => Self::from_pattern(pat),
            RuleClause::Patterns(clauses) => {
                let mut acc = Self::any();
                for c in clauses {
                    if matches!(
                        c,
                        RuleClause::Pattern(_)
                            | RuleClause::Patterns(_)
                            | RuleClause::PatternEither(_)
                    ) {
                        let sub = Self::from_clause(c);
                        acc.min_tokens = acc.min_tokens.max(sub.min_tokens);
                        acc.max_tokens = intersect_max_tokens(acc.max_tokens, sub.max_tokens);
                        acc.head = acc.head.intersect(sub.head);
                        acc.tail = acc.tail.intersect(sub.tail);
                        if sub
                            .anchor_lit
                            .is_some_and(|s| acc.anchor_lit.is_none_or(|cur| s.len() > cur.len()))
                        {
                            acc.anchor_lit = sub.anchor_lit;
                        }
                    }
                }
                if clauses
                    .iter()
                    .any(|c| matches!(c, RuleClause::Pattern(pat) if pat.len() == 1 && matches!(&pat[0], PatToken::Metavar(_))))
                    && clauses
                        .iter()
                        .any(|c| matches!(c, RuleClause::PatternInside(_)))
                {
                    acc.max_tokens = intersect_max_tokens(acc.max_tokens, Some(1));
                }
                acc
            }
            RuleClause::PatternEither(branches) => {
                let Some((first, rest)) = branches.split_first() else {
                    return Self::any();
                };
                let mut acc = Self::from_clause(first);
                for br in rest {
                    let sub = Self::from_clause(br);
                    acc.min_tokens = acc.min_tokens.min(sub.min_tokens);
                    acc.max_tokens = union_max_tokens(acc.max_tokens, sub.max_tokens);
                    acc.head = acc.head.union(sub.head);
                    acc.tail = acc.tail.union(sub.tail);
                    if acc.anchor_lit != sub.anchor_lit {
                        acc.anchor_lit = None;
                    }
                }
                acc
            }
            _ => Self::any(),
        }
    }

    #[inline]
    fn matches(&self, stripped: &[SrcToken<'_>]) -> bool {
        if stripped.len() < self.min_tokens {
            return false;
        }
        if let Some(max) = self.max_tokens
            && stripped.len() > max
        {
            return false;
        }
        if !self.head.matches(stripped[0].text) {
            let mut k = 0usize;
            let mut matched_after_prefix = false;
            loop {
                if let Some(next_k) = skip_single_annotation(stripped, k) {
                    k = next_k;
                } else if k < stripped.len() && is_decl_modifier_tok(stripped[k].text) {
                    k += 1;
                } else {
                    break;
                }
                if k < stripped.len() && self.head.matches(stripped[k].text) {
                    matched_after_prefix = true;
                    break;
                }
            }
            if !matched_after_prefix {
                return false;
            }
        }
        if !self.tail.matches(stripped[stripped.len() - 1].text) {
            return false;
        }
        if let Some(anchor) = self.anchor_lit
            && !stripped.iter().any(|t| lit_matches_tok(anchor, t.text))
        {
            return false;
        }
        true
    }
}

struct PreparedRule<'a> {
    rule_id: &'a RuleId,
    clause: &'a RuleClause,
    filter: NodeFastFilter<'a>,
}

/// Runs a single pre-order CST pass over `tree` for the active rule clauses using pre-extracted
/// `ParsedCstTokens` (`ADR-007 §2.2`).
pub fn match_cst_clauses_with_tokens<'a>(
    tree: &'a Tree,
    parsed: &ParsedCstTokens<'a>,
    active_rules: &[(RuleId, RuleClause)],
) -> Vec<CstMatch> {
    if active_rules.is_empty() || parsed.tokens.is_empty() {
        return Vec::new();
    }

    let reordered: Vec<(RuleId, RuleClause)> = active_rules
        .iter()
        .filter(|(_, clause)| clause_can_match_file_tokens(clause, &parsed.token_set))
        .map(|(id, clause)| (id.clone(), reorder_clause_fast(clause)))
        .collect();
    if reordered.is_empty() {
        return Vec::new();
    }

    let prepared: Vec<PreparedRule<'_>> = reordered
        .iter()
        .map(|(id, clause)| PreparedRule {
            rule_id: id,
            clause,
            filter: NodeFastFilter::from_clause(clause),
        })
        .collect();

    let mut matches: Vec<CstMatch> = Vec::new();
    let mut seen_spans: DetSet<(String, u32, u32)> = DetSet::new();
    let mut ancestor_slices: Vec<&[SrcToken<'_>]> = Vec::new();

    walk_and_match(
        tree.root_node(),
        parsed,
        &prepared,
        &mut ancestor_slices,
        &mut seen_spans,
        &mut matches,
    );

    matches.sort_by(|a, b| a.rule_id.cmp(&b.rule_id).then_with(|| a.span.cmp(&b.span)));
    matches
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
    let parsed = ParsedCstTokens::extract(tree, source);
    match_cst_clauses_with_tokens(tree, &parsed, active_rules)
}

fn walk_and_match<'a>(
    node: Node<'a>,
    parsed: &'a ParsedCstTokens<'a>,
    rules: &[PreparedRule<'_>],
    ancestors: &mut Vec<&'a [SrcToken<'a>]>,
    seen: &mut DetSet<(String, u32, u32)>,
    out: &mut Vec<CstMatch>,
) {
    let all_tokens = &parsed.tokens;
    if !node.is_named() {
        return;
    }
    let node_slice = slice_tokens(all_tokens, node.start_byte(), node.end_byte());
    if node_slice.is_empty() {
        return;
    }
    let kind = node.kind();
    let is_container = matches!(
        kind,
        "source_file"
            | "program"
            | "compilation_unit"
            | "translation_unit"
            | "module"
            | "class_body"
            | "interface_body"
            | "enum_body"
            | "declaration_list"
    );
    let stripped = strip_outer_parens(strip_trailing_semis(node_slice));
    if !stripped.is_empty() {
        for prep in rules {
            if is_container
                && !(kind == "source_file"
                    && matches!(prep.filter.head, BoundaryFilter::Exact("package")))
            {
                continue;
            }
            if !prep.filter.matches(stripped) {
                continue;
            }
            let mut env = MatchEnv::default();
            if eval_clause(
                parsed.source,
                prep.clause,
                all_tokens,
                stripped,
                ancestors,
                &mut env,
            ) {
                let default_span =
                    if let (Some(first), Some(last)) = (stripped.first(), stripped.last()) {
                        SourceSpan::new(first.start as u32, last.end as u32)
                    } else {
                        SourceSpan::new(node.start_byte() as u32, node.end_byte() as u32)
                    };
                let span = env.focus_span.unwrap_or(default_span);
                let key = (
                    prep.rule_id.as_str().to_string(),
                    span.start_byte,
                    span.end_byte,
                );
                if seen.insert(key) {
                    let norm = stripped
                        .iter()
                        .map(|t| t.text)
                        .collect::<Vec<_>>()
                        .join(" ");
                    let bindings = env.bindings.into_iter().map(|(k, (v, _))| (k, v)).collect();
                    out.push(CstMatch {
                        rule_id: prep.rule_id.clone(),
                        span,
                        normalized_match: norm,
                        bindings,
                    });
                }
            }
        }
    }

    ancestors.push(node_slice);
    let mut c = node.walk();
    for ch in node.named_children(&mut c) {
        walk_and_match(ch, parsed, rules, ancestors, seen, out);
    }
    ancestors.pop();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ellipsis_and_dp_memoization_stay_fast_on_adversarial_multi_ellipsis() {
        let mut src_strs = vec![
            "func".to_string(),
            "big".to_string(),
            "(".to_string(),
            ")".to_string(),
            "{".to_string(),
        ];
        for i in 0..400 {
            src_strs.push(format!("v{i}"));
            src_strs.push(":=".to_string());
            src_strs.push("run".to_string());
            src_strs.push("(".to_string());
            src_strs.push(")".to_string());
            src_strs.push(";".to_string());
        }
        src_strs.push("}".to_string());
        let src_tokens: Vec<SrcToken<'_>> = src_strs
            .iter()
            .enumerate()
            .map(|(i, s)| SrcToken {
                text: s.as_str(),
                start: i * 4,
                end: i * 4 + s.len(),
                newline_before: false,
            })
            .collect();

        // Multi-ellipsis pattern where intermediate `run` matches 400 positions but final `never` fails:
        // naive backtracking is O(400^3) = 64,000,000 steps; DP memoization solves in O(400 * |pat|)!
        let pat =
            tokenize_pattern("func big() { ... run(...) ... run(...) ... run(...) ... never() }");
        let mut env = MatchEnv::default();
        assert!(!match_tokens_exact_stripped(
            &pat,
            &src_tokens,
            &src_tokens,
            &mut env
        ));
    }

    #[test]
    fn parses_octal_hex_and_bitmask_comparisons() {
        let (var, op, rhs, mask) =
            parse_comparison_expr("$PERM > 0o600", Some(8)).expect("octal parses");
        assert_eq!(var, "$PERM");
        assert_eq!(op, CmpOp::Gt);
        assert_eq!(mask, None);
        assert_eq!(parse_numeric_literal(&rhs, Some(8)), Some(384.0));
        assert_eq!(parse_numeric_literal("0600", None), Some(384.0));
        assert_eq!(parse_numeric_literal("0644", None), Some(420.0));
        assert_eq!(parse_numeric_literal("0x1ff", None), Some(511.0));

        let (var2, op2, _, mask2) =
            parse_comparison_expr("($PERM & 0o002) != 0", None).expect("bitmask parses");
        assert_eq!(var2, "$PERM");
        assert_eq!(op2, CmpOp::Ne);
        assert_eq!(mask2, Some(2));
    }

    #[test]
    fn matches_go_grouped_imports_method_receivers_returns_string_regex_and_struct_commas() {
        fn mk_tokens(parts: &[&'static str]) -> Vec<SrcToken<'static>> {
            parts
                .iter()
                .enumerate()
                .map(|(i, s)| SrcToken {
                    text: s,
                    start: i * 8,
                    end: i * 8 + s.len(),
                    newline_before: false,
                })
                .collect()
        }

        let file_anc = mk_tokens(&[
            "package",
            "demo",
            "import",
            "(",
            "\"fmt\"",
            "\"crypto/sha1\"",
            ")",
        ]);
        let func_anc = mk_tokens(&[
            "func",
            "(",
            "s",
            "*",
            "Server",
            ")",
            "Handle",
            "(",
            "w",
            "http",
            ".",
            "ResponseWriter",
            ",",
            "r",
            "*",
            "http",
            ".",
            "Request",
            ")",
            "(",
            "int",
            ",",
            "error",
            ")",
            "{",
            "return",
            "w",
            ".",
            "Write",
            "(",
            "buf",
            ")",
            "}",
        ]);

        // 1. Go grouped `import ( ... )`
        let sha1_call = mk_tokens(&["sha1", ".", "New", "(", ")"]);
        let sha1_clause = RuleClause::Patterns(vec![
            RuleClause::PatternInside(tokenize_pattern("import \"crypto/sha1\"\n...")),
            RuleClause::Pattern(tokenize_pattern("sha1.New()")),
        ]);
        assert!(eval_clause(
            "",
            &sha1_clause,
            &sha1_call,
            &sha1_call,
            &[file_anc.as_slice()],
            &mut MatchEnv::default()
        ));

        // 2. Struct ellipsis comma normalization (`tls.Config{..., MinVersion: ..., ...}`)
        let tls_safe = mk_tokens(&[
            "tls",
            ".",
            "Config",
            "{",
            "MinVersion",
            ":",
            "tls",
            ".",
            "VersionTLS12",
            "}",
        ]);
        let tls_clause = RuleClause::Patterns(vec![
            RuleClause::Pattern(tokenize_pattern("tls.Config{...}")),
            RuleClause::PatternNot(tokenize_pattern("tls.Config{..., MinVersion: ..., ...}")),
        ]);
        assert!(!eval_clause(
            "",
            &tls_clause,
            &tls_safe,
            &tls_safe,
            &[],
            &mut MatchEnv::default()
        ));

        // 3. String regex `"=~/.../"` matches quoted shell string, rejects non-shell string
        let exec_hit = mk_tokens(&["exec", ".", "Command", "(", "\"bash\"", ",", "arg", ")"]);
        let exec_safe = mk_tokens(&["exec", ".", "Command", "(", "\"git\"", ",", "arg", ")"]);
        let exec_clause =
            RuleClause::Pattern(tokenize_pattern("exec.Command(\"=~/(sh|bash|zsh)/\", ...)"));
        assert!(eval_clause(
            "",
            &exec_clause,
            &exec_hit,
            &exec_hit,
            &[],
            &mut MatchEnv::default()
        ));
        assert!(!eval_clause(
            "",
            &exec_clause,
            &exec_safe,
            &exec_safe,
            &[],
            &mut MatchEnv::default()
        ));

        // 4. Go method receiver + first-param ellipsis + tuple return signature
        let write_call = mk_tokens(&["w", ".", "Write", "(", "buf", ")"]);
        let rw_clause = RuleClause::Patterns(vec![
            RuleClause::PatternInside(tokenize_pattern(
                "func $HANDLER(..., $WRITER http.ResponseWriter, ...) { ... }",
            )),
            RuleClause::Pattern(tokenize_pattern("$WRITER.Write(...)")),
        ]);
        let mut env = MatchEnv::default();
        assert!(eval_clause(
            "",
            &rw_clause,
            &write_call,
            &write_call,
            &[func_anc.as_slice()],
            &mut env
        ));
        assert_eq!(
            env.bindings.get("$HANDLER").map(|(v, _)| v.as_str()),
            Some("Handle")
        );
        assert_eq!(
            env.bindings.get("$WRITER").map(|(v, _)| v.as_str()),
            Some("w")
        );

        // 5. Trailing semicolon stripping on single-line C `if (...) return ...;` statements
        let err_mismatch_stmt = mk_tokens(&[
            "if", "(", "IS_ERR", "(", "dev_a", ")", ")", "return", "PTR_ERR", "(", "dev_b", ")",
            ";",
        ]);
        let err_match_stmt = mk_tokens(&[
            "if", "(", "IS_ERR", "(", "dev_a", ")", ")", "return", "PTR_ERR", "(", "dev_a", ")",
            ";",
        ]);
        let is_err_clause = RuleClause::Patterns(vec![
            RuleClause::Pattern(tokenize_pattern("if (IS_ERR($X)) return PTR_ERR($Y);")),
            RuleClause::PatternNot(tokenize_pattern("if (IS_ERR($X)) return PTR_ERR($X);")),
        ]);
        let stripped_mismatch = strip_outer_parens(strip_trailing_semis(&err_mismatch_stmt));
        let stripped_match = strip_outer_parens(strip_trailing_semis(&err_match_stmt));
        assert!(eval_clause(
            "",
            &is_err_clause,
            &err_mismatch_stmt,
            stripped_mismatch,
            &[],
            &mut MatchEnv::default()
        ));
        assert!(!eval_clause(
            "",
            &is_err_clause,
            &err_match_stmt,
            stripped_match,
            &[],
            &mut MatchEnv::default()
        ));
    }
}
