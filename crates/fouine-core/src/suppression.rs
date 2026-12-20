#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};

use crate::{DetSet, RuleId};

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SuppressionPolicy {
    /// Default (`--require-justification=true`): missing reason does NOT suppress and emits `H-META-001`.
    RequireJustification,
    /// `--require-justification=warn`: suppresses with empty justification and emits `H-META-001` warning.
    WarnMissingJustification,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SuppressionKind {
    Nosec,
    FouineDisable,
    MigrationAlias,
}

/// A parsed, line-anchored in-source suppression directive (`ADR-010 §2`, `ADR-016 §5`).
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
pub struct SuppressionRecord {
    /// 1-based line number of the directive itself.
    pub directive_line: u32,
    /// 1-based target line that this directive applies to (same line for inline, next line for preceding comment).
    pub target_line: u32,
    pub kind: SuppressionKind,
    pub rule_ids: Vec<RuleId>,
    pub justification: String,
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
pub struct InvalidSuppressionNotice {
    pub line: u32,
    pub message: String,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct SuppressionParseOutcome {
    pub records: Vec<SuppressionRecord>,
    pub invalid_notices: Vec<InvalidSuppressionNotice>,
}

/// Multi-line string literal delimiter state carried across source lines so
/// suppression directives inside embedded test fixtures or raw strings never trigger `H-META-001`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum MultiLineString {
    None,
    DoubleQuote,
    RustRaw { hashes: usize },
    TripleDouble,
    TripleSingle,
    Backtick,
}

/// Fast byte-level pre-check deciding whether `text` may contain any native suppression or
/// migration-alias directive before invoking `extract_suppressions`.
pub fn contains_suppression_hint(text: &str) -> bool {
    text.contains("nosec")
        || text.contains("fouine:")
        || text.contains("noopengrep")
        || text.contains("nosemgrep")
        || text.contains("eslint-disable-next-line")
        || text.contains("kingfisher:ignore")
        || text.contains("gitleaks:allow")
        || text.contains("trivy:ignore")
}

/// Extract `#nosec`, `# nosec`, `fouine:disable`, `fouine:ignore`, and migration alias directives from normalized UTF-8 source.
///
/// Foreign scanner IDs (`G204`, `B602`, `SEC-123`, etc.) on shared `#nosec` lines are silently ignored,
/// while unknown `H-*`-prefixed typos, bare `#nosec`/`fouine:disable`/`fouine:ignore`, or missing `-- <reason>`
/// justifications emit `H-META-001` notices (`ADR-016 §5`).
pub fn extract_suppressions(
    source: &str,
    known_fouine_rules: Option<&DetSet<String>>,
    policy: SuppressionPolicy,
) -> SuppressionParseOutcome {
    let mut outcome = SuppressionParseOutcome::default();
    let mut ml_state = MultiLineString::None;

    for (idx, raw_line) in source.lines().enumerate() {
        let line_no = u32::try_from(idx + 1).unwrap_or(u32::MAX);
        let Some((is_inline, comment_body)) = extract_comment_with_state(raw_line, &mut ml_state)
        else {
            continue;
        };
        let target_line = if is_inline { line_no } else { line_no + 1 };

        if let Some(rest) = strip_directive_prefix(comment_body, SuppressionKind::FouineDisable) {
            parse_native_directive(
                line_no,
                target_line,
                SuppressionKind::FouineDisable,
                rest,
                known_fouine_rules,
                policy,
                &mut outcome,
            );
            continue;
        }

        if let Some(rest) = strip_directive_prefix(comment_body, SuppressionKind::Nosec) {
            parse_native_directive(
                line_no,
                target_line,
                SuppressionKind::Nosec,
                rest,
                known_fouine_rules,
                policy,
                &mut outcome,
            );
            continue;
        }

        if let Some((allow_wildcard, rest)) = strip_migration_alias_prefix(comment_body) {
            parse_migration_alias(line_no, target_line, allow_wildcard, rest, &mut outcome);
        }
    }

    outcome
}

fn match_rust_raw_open(bytes: &[u8], pos: usize) -> Option<(usize, usize)> {
    // Matches `r"`, `r#"`, `br#"`, `cr#"` when not preceded by an identifier character.
    let prefix_start = if pos > 0 && matches!(bytes[pos - 1], b'b' | b'c') {
        pos - 1
    } else {
        pos
    };
    if prefix_start > 0 {
        let prev = bytes[prefix_start - 1];
        if prev.is_ascii_alphanumeric() || prev == b'_' {
            return None;
        }
    }
    if bytes[pos] != b'r' {
        return None;
    }
    let mut j = pos + 1;
    while j < bytes.len() && bytes[j] == b'#' {
        j += 1;
    }
    if bytes.get(j) == Some(&b'"') {
        let hashes = j - (pos + 1);
        Some((hashes, j + 1))
    } else {
        None
    }
}

fn extract_comment_with_state<'a>(
    line: &'a str,
    ml_state: &mut MultiLineString,
) -> Option<(bool, &'a str)> {
    let bytes = line.as_bytes();
    let mut i = 0usize;
    let mut saw_code = false;

    while i < bytes.len() {
        match *ml_state {
            MultiLineString::DoubleQuote => {
                if bytes[i] == b'\\' {
                    i += 2;
                    continue;
                }
                if bytes[i] == b'"' {
                    *ml_state = MultiLineString::None;
                    saw_code = true;
                }
                i += 1;
            }
            MultiLineString::RustRaw { hashes } => {
                if bytes[i] == b'"'
                    && bytes
                        .get(i + 1..i + 1 + hashes)
                        .is_some_and(|s| s.iter().all(|&b| b == b'#'))
                {
                    *ml_state = MultiLineString::None;
                    saw_code = true;
                    i += 1 + hashes;
                } else {
                    i += 1;
                }
            }
            MultiLineString::TripleDouble => {
                if bytes.get(i..i + 3) == Some(b"\"\"\"") {
                    *ml_state = MultiLineString::None;
                    saw_code = true;
                    i += 3;
                } else {
                    i += 1;
                }
            }
            MultiLineString::TripleSingle => {
                if bytes.get(i..i + 3) == Some(b"'''") {
                    *ml_state = MultiLineString::None;
                    saw_code = true;
                    i += 3;
                } else {
                    i += 1;
                }
            }
            MultiLineString::Backtick => {
                if bytes[i] == b'`' {
                    *ml_state = MultiLineString::None;
                    saw_code = true;
                }
                i += 1;
            }
            MultiLineString::None => {
                let b = bytes[i];
                if b.is_ascii_whitespace() {
                    i += 1;
                    continue;
                }
                // Real comment starters outside any string literal.
                if b == b'/' && bytes.get(i + 1) == Some(&b'/') {
                    return Some((saw_code, line[i + 2..].trim()));
                }
                if b == b'#' {
                    return Some((saw_code, line[i + 1..].trim()));
                }
                if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
                    let rest = &line[i + 2..];
                    let body = rest.split("*/").next().unwrap_or(rest).trim();
                    return Some((saw_code, body));
                }
                if bytes.get(i..i + 4) == Some(b"<!--") {
                    let rest = &line[i + 4..];
                    let body = rest.split("-->").next().unwrap_or(rest).trim();
                    return Some((saw_code, body));
                }
                if b == b'-'
                    && bytes.get(i + 1) == Some(&b'-')
                    && (i == 0
                        || bytes[i - 1].is_ascii_whitespace()
                        || matches!(bytes[i - 1], b';' | b','))
                    && bytes
                        .get(i + 2)
                        .is_none_or(|next| next.is_ascii_whitespace() || *next == b'#')
                {
                    return Some((saw_code, line[i + 2..].trim()));
                }

                saw_code = true;
                if bytes.get(i..i + 3) == Some(b"\"\"\"") {
                    *ml_state = MultiLineString::TripleDouble;
                    i += 3;
                } else if bytes.get(i..i + 3) == Some(b"'''") {
                    *ml_state = MultiLineString::TripleSingle;
                    i += 3;
                } else if let Some((hashes, next_i)) = match_rust_raw_open(bytes, i) {
                    *ml_state = MultiLineString::RustRaw { hashes };
                    i = next_i;
                } else if b == b'"' {
                    *ml_state = MultiLineString::DoubleQuote;
                    i += 1;
                } else if b == b'`' {
                    *ml_state = MultiLineString::Backtick;
                    i += 1;
                } else if b == b'\'' {
                    // Advance past a closed single-quoted char/string literal on this line
                    // without misreading Rust lifetime tokens like `'a` as unclosed strings.
                    let mut j = i + 1;
                    let mut closed = None;
                    while j < bytes.len() {
                        if bytes[j] == b'\\' {
                            j += 2;
                            continue;
                        }
                        if bytes[j] == b'\'' {
                            closed = Some(j + 1);
                            break;
                        }
                        j += 1;
                    }
                    i = closed.unwrap_or(i + 1);
                } else {
                    i += 1;
                }
            }
        }
    }

    None
}

fn strip_directive_prefix(body: &str, kind: SuppressionKind) -> Option<&str> {
    let body = body.trim();
    match kind {
        SuppressionKind::FouineDisable => {
            for prefix in ["fouine:disable", "fouine:ignore"] {
                if let Some(rest) = body.strip_prefix(prefix)
                    && (rest.is_empty()
                        || rest.starts_with(char::is_whitespace)
                        || rest.starts_with(':'))
                {
                    return Some(rest.trim_start_matches(':').trim());
                }
            }
            None
        }
        SuppressionKind::Nosec => {
            let stripped = body.strip_prefix('#').map(str::trim_start).unwrap_or(body);
            let rest = stripped.strip_prefix("nosec")?;
            if rest.is_empty() || rest.starts_with(char::is_whitespace) || rest.starts_with(':') {
                Some(rest.trim_start_matches(':').trim())
            } else {
                None
            }
        }
        SuppressionKind::MigrationAlias => strip_migration_alias_prefix(body).map(|(_, rest)| rest),
    }
}

fn strip_migration_alias_prefix(body: &str) -> Option<(bool, &str)> {
    let body = body.trim();
    for (prefix, allow_wildcard) in [
        ("noopengrep:", false),
        ("nosemgrep:", false),
        ("eslint-disable-next-line", false),
        ("noopengrep", false),
        ("nosemgrep", false),
        ("kingfisher:ignore", true),
        ("gitleaks:allow", true),
        ("trivy:ignore:", false),
        ("trivy:ignore", false),
    ] {
        if let Some(rest) = body.strip_prefix(prefix)
            && (rest.is_empty() || rest.starts_with(char::is_whitespace) || rest.starts_with(':'))
        {
            return Some((allow_wildcard, rest.trim_start_matches(':').trim()));
        }
    }
    None
}

/// Returns an `H-META-001` notice message when a suppression justification is missing,
/// empty, too short (< 4 alphanumeric characters), or boilerplate placeholder text
/// (for example the literal `reason` inserted by an LSP quick-fix snippet).
fn is_placeholder_phrase(s: &str) -> bool {
    matches!(
        s,
        "reason"
            | "reasons"
            | "justification"
            | "why this is safe"
            | "explain"
            | "explain why"
            | "explanation"
            | "add reason"
            | "enter reason"
            | "insert reason"
            | "your reason"
            | "your reason here"
            | "reason here"
            | "put reason"
            | "put reason here"
            | "placeholder"
            | "todo"
            | "fixme"
            | "hack"
            | "none"
            | "null"
            | "ignore"
            | "ignored"
            | "suppress"
            | "suppressed"
            | "skip"
            | "skipped"
            | "false positive"
            | "safe"
            | "fine"
            | "trust me"
            | "asdf"
            | "asdfgh"
            | "qwerty"
            | "azerty"
            | "tbd"
            | "wip"
            | "blah"
            | "whatever"
            | "test"
            | "testing"
            | "foo"
            | "bar"
            | "foobar"
            | "xxx"
            | "lol"
    )
}

fn is_placeholder_or_stretched(norm: &str) -> bool {
    if is_placeholder_phrase(norm) {
        return true;
    }
    let mut rev = norm.char_indices().rev();
    let Some((_, last_ch)) = rev.next() else {
        return false;
    };
    let mut run_start = norm.len() - last_ch.len_utf8();
    let mut run_len = 1usize;
    for (idx, ch) in rev {
        if ch == last_ch {
            run_start = idx;
            run_len += 1;
        } else {
            break;
        }
    }
    if run_len >= 2 {
        let collapsed_end = run_start + last_ch.len_utf8();
        return is_placeholder_phrase(&norm[..run_start])
            || is_placeholder_phrase(&norm[..collapsed_end]);
    }
    false
}

pub fn invalid_justification_message(raw: &str) -> Option<&'static str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || !trimmed.chars().any(char::is_alphanumeric) {
        return Some(
            "H-META-001: suppression directive missing mandatory justification after '--'",
        );
    }

    let stripped = trimmed.trim_matches(|c: char| {
        c.is_whitespace()
            || matches!(
                c,
                '<' | '>'
                    | '['
                    | ']'
                    | '('
                    | ')'
                    | '{'
                    | '}'
                    | '"'
                    | '\''
                    | '.'
                    | '_'
                    | '-'
                    | '?'
                    | '!'
                    | ':'
                    | '*'
                    | '`'
            )
    });
    let alnum_count = stripped.chars().filter(|c| c.is_alphanumeric()).count();
    let mut distinct_alnum = Vec::with_capacity(3);
    for ch in stripped
        .chars()
        .filter(|c| c.is_alphanumeric())
        .flat_map(char::to_lowercase)
    {
        if !distinct_alnum.contains(&ch) {
            distinct_alnum.push(ch);
            if distinct_alnum.len() >= 3 {
                break;
            }
        }
    }
    let norm = stripped
        .split_whitespace()
        .map(str::to_ascii_lowercase)
        .collect::<Vec<_>>()
        .join(" ");

    if alnum_count < 4 || distinct_alnum.len() < 3 || is_placeholder_or_stretched(&norm) {
        return Some(
            "H-META-001: suppression directive requires a specific justification after '--', not a placeholder",
        );
    }
    None
}

fn parse_native_directive(
    line_no: u32,
    target_line: u32,
    kind: SuppressionKind,
    rest: &str,
    known_fouine_rules: Option<&DetSet<String>>,
    policy: SuppressionPolicy,
    outcome: &mut SuppressionParseOutcome,
) {
    let (ids_part, justification) = match rest.split_once("--") {
        Some((ids, reason)) => (ids.trim(), reason.trim()),
        None => (rest.trim(), ""),
    };

    let raw_tokens: Vec<&str> = ids_part
        .split(|c: char| c.is_whitespace() || c == ',')
        .filter(|tok| !tok.is_empty())
        .collect();

    if raw_tokens.is_empty() {
        outcome.invalid_notices.push(InvalidSuppressionNotice {
            line: line_no,
            message: "H-META-001: bare suppression directive without explicit rule ID(s)".into(),
        });
        return;
    }

    let mut fouine_ids = Vec::new();
    let mut foreign_only = true;

    for tok in raw_tokens {
        if tok.to_ascii_uppercase().starts_with("CWE-") {
            outcome.invalid_notices.push(InvalidSuppressionNotice {
                line: line_no,
                message: format!(
                    "H-META-001: CWE wildcard '{tok}' is not allowed in suppression directives; specify exact rule ID(s)"
                ),
            });
            foreign_only = false;
            continue;
        }

        let is_known_custom = known_fouine_rules.is_some_and(|k| k.contains(tok));
        if RuleId::is_hibou_official(tok) || tok.contains('/') || is_known_custom {
            foreign_only = false;
            if let Some(known) = known_fouine_rules
                && !known.contains(tok)
            {
                outcome.invalid_notices.push(InvalidSuppressionNotice {
                    line: line_no,
                    message: format!(
                        "H-META-001: unknown rule ID '{tok}' in suppression directive"
                    ),
                });
                continue;
            }
            fouine_ids.push(RuleId::new(tok));
        } else if RuleId::looks_like_hibou_typo(tok) {
            foreign_only = false;
            outcome.invalid_notices.push(InvalidSuppressionNotice {
                line: line_no,
                message: format!(
                    "H-META-001: malformed Hibou rule ID '{tok}' in suppression directive"
                ),
            });
        } else if kind == SuppressionKind::FouineDisable {
            // Explicit `fouine:disable` / `fouine:ignore` can also target external un-slashed OpenGrep IDs.
            foreign_only = false;
            fouine_ids.push(RuleId::new(tok));
        }
        // Otherwise foreign scanner ID (e.g. `G204`, `B602`, Jira `SEC-123`) — silently ignored!
    }

    if foreign_only || fouine_ids.is_empty() {
        return;
    }

    if let Some(msg) = invalid_justification_message(justification) {
        outcome.invalid_notices.push(InvalidSuppressionNotice {
            line: line_no,
            message: msg.into(),
        });
        if policy == SuppressionPolicy::RequireJustification {
            return;
        }
    }

    outcome.records.push(SuppressionRecord {
        directive_line: line_no,
        target_line,
        kind,
        rule_ids: fouine_ids,
        justification: justification.to_string(),
    });
}

fn parse_migration_alias(
    line_no: u32,
    target_line: u32,
    allow_wildcard: bool,
    rest: &str,
    outcome: &mut SuppressionParseOutcome,
) {
    let (ids_part, reason) = if let Some((l, r)) = rest.split_once("--") {
        (l.trim(), r.trim())
    } else if let Some((l, r)) = rest.split_once("//") {
        (l.trim(), r.trim())
    } else if let Some((l, r)) = rest.split_once('#') {
        (l.trim(), r.trim())
    } else {
        (rest.trim(), "")
    };

    let mut ids: Vec<RuleId> = ids_part
        .split(|c: char| c.is_whitespace() || c == ',')
        .filter(|tok| !tok.is_empty())
        .map(RuleId::new)
        .collect();

    if ids.is_empty() && allow_wildcard {
        ids.push(RuleId::new("*"));
    }

    if !ids.is_empty() {
        let justification = if reason.is_empty() && allow_wildcard {
            "Inline secret suppression".to_string()
        } else {
            reason.to_string()
        };
        outcome.records.push(SuppressionRecord {
            directive_line: line_no,
            target_line,
            kind: SuppressionKind::MigrationAlias,
            rule_ids: ids,
            justification,
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_gosec_style_and_fouine_disable_and_ignore_with_justification() {
        let src = "\
// #nosec H-JAVA-001 -- table name comes from compile-time enum
stmt.executeQuery(sql);
# nosec H-K8S-001 -- eBPF node agent DaemonSet requires CAP_BPF
privileged: true
// fouine:disable H-JAVA-001 H-JAVA-002 -- allowlisted legacy report
runQuery();
-- fouine:ignore H-SEC-001 -- seeded test fixture token
SELECT 'x';
<!-- #nosec H-JAVA-001 -- XML mapper fragment reviewed -->
<select/>
";
        let out = extract_suppressions(src, None, SuppressionPolicy::RequireJustification);
        assert!(out.invalid_notices.is_empty(), "{:?}", out.invalid_notices);
        assert_eq!(out.records.len(), 5);
        assert_eq!(out.records[0].target_line, 2);
        assert_eq!(out.records[0].rule_ids, vec![RuleId::new("H-JAVA-001")]);
        assert_eq!(
            out.records[0].justification,
            "table name comes from compile-time enum"
        );
        assert_eq!(out.records[1].target_line, 4);
        assert_eq!(out.records[1].rule_ids, vec![RuleId::new("H-K8S-001")]);
        assert_eq!(
            out.records[2].rule_ids,
            vec![RuleId::new("H-JAVA-001"), RuleId::new("H-JAVA-002")]
        );
        assert_eq!(out.records[3].target_line, 8);
        assert_eq!(out.records[3].rule_ids, vec![RuleId::new("H-SEC-001")]);
        assert_eq!(out.records[4].target_line, 10);
        assert_eq!(out.records[4].rule_ids, vec![RuleId::new("H-JAVA-001")]);
    }

    #[test]
    fn coexists_with_foreign_gosec_and_jira_ids_and_flags_missing_justification() {
        let src = "\
// #nosec G204 SEC-123 H-GO-002 -- fixed binary name
exec.Command(bin)
// #nosec G204
exec.Command(bin)
// #nosec H-JAVA-001
stmt.executeQuery(sql);
// #nosec
bad();
i--; // #nosec H-GO-002 -- decrement before inline comment
";
        let out = extract_suppressions(src, None, SuppressionPolicy::RequireJustification);
        assert_eq!(out.records.len(), 2);
        assert_eq!(out.records[0].rule_ids, vec![RuleId::new("H-GO-002")]);
        assert_eq!(out.records[1].rule_ids, vec![RuleId::new("H-GO-002")]);
        assert_eq!(out.records[1].target_line, 9);
        // Line 3 (G204 only) must produce zero errors and zero records.
        // Line 5 (H-JAVA-001 missing reason) and Line 7 (bare #nosec) both emit H-META-001.
        assert_eq!(out.invalid_notices.len(), 2);
        assert_eq!(out.invalid_notices[0].line, 5);
        assert!(out.invalid_notices[0].message.starts_with("H-META-001:"));
        assert_eq!(out.invalid_notices[1].line, 7);
    }

    #[test]
    fn flags_unknown_and_malformed_hibou_rule_id_typos() {
        let mut known = DetSet::new();
        known.insert("H-JAVA-001".into());
        let src = "\
// #nosec H-JAVA-999 -- unknown ordinal
stmt.executeQuery(sql);
// fouine:disable H-GO-1 -- unpadded typo
bad();
// #nosec H-GO-000 -- zero ordinal
bad2();
";
        let out = extract_suppressions(src, Some(&known), SuppressionPolicy::RequireJustification);
        assert!(out.records.is_empty());
        assert_eq!(out.invalid_notices.len(), 3);
        assert!(out.invalid_notices[0].message.contains("H-JAVA-999"));
        assert!(out.invalid_notices[1].message.contains("H-GO-1"));
        assert!(out.invalid_notices[2].message.contains("H-GO-000"));
    }

    #[test]
    fn ignores_directives_inside_multiline_strings_and_preserves_rust_lifetimes() {
        let src = r##"
let fixture = "
// #nosec H-JAVA-999
// #nosec
";
let raw = r#"
// #nosec H-JAVA-888
"#;
let py = """
# #nosec H-PY-999
""";
let backtick = `
// #nosec H-TS-999
`;
fn keep<'a>(x: &'a str) { // #nosec H-RUST-001 -- validated constant query
    run(x);
}
"##;
        let out = extract_suppressions(src, None, SuppressionPolicy::RequireJustification);
        assert!(
            out.invalid_notices.is_empty(),
            "directives inside string literals must not trigger H-META-001: {:?}",
            out.invalid_notices
        );
        assert_eq!(out.records.len(), 1);
        assert_eq!(out.records[0].rule_ids, vec![RuleId::new("H-RUST-001")]);
    }

    #[test]
    fn rejects_placeholder_and_boilerplate_justifications() {
        let bad = "\
// #nosec H-GO-003 -- reason
defer func() { _ = os.RemoveAll(slot) }()
// #nosec H-GO-003 -- <reason>
defer func() { _ = os.RemoveAll(slot) }()
// #nosec H-GO-003 -- [reason]
defer func() { _ = os.RemoveAll(slot) }()
// #nosec H-GO-003 -- justification
defer func() { _ = os.RemoveAll(slot) }()
// #nosec H-GO-003 -- why this is safe
defer func() { _ = os.RemoveAll(slot) }()
// #nosec H-GO-003 -- TODO
defer func() { _ = os.RemoveAll(slot) }()
// #nosec H-GO-003 -- FIXME
defer func() { _ = os.RemoveAll(slot) }()
// #nosec H-GO-003 -- n/a
defer func() { _ = os.RemoveAll(slot) }()
// #nosec H-GO-003 -- ok
defer func() { _ = os.RemoveAll(slot) }()
// #nosec H-GO-003 -- ...
defer func() { _ = os.RemoveAll(slot) }()
";
        let out_bad = extract_suppressions(bad, None, SuppressionPolicy::RequireJustification);
        assert!(
            out_bad.records.is_empty(),
            "placeholder justifications must never suppress: {:?}",
            out_bad.records
        );
        assert_eq!(out_bad.invalid_notices.len(), 10);
        assert!(
            out_bad
                .invalid_notices
                .iter()
                .all(|n| n.message.starts_with("H-META-001:"))
        );

        let good = "\
// #nosec H-GO-003 -- best-effort temp cleanup
defer func() { _ = os.RemoveAll(slot) }()
// #nosec H-GO-003 -- bad id
run()
// #nosec H-GO-003 -- cli arg
run2()
// #nosec H-GO-003 -- fixed binary
run3()
";
        let out_good = extract_suppressions(good, None, SuppressionPolicy::RequireJustification);
        assert!(
            out_good.invalid_notices.is_empty(),
            "real short justifications must pass: {:?}",
            out_good.invalid_notices
        );
        assert_eq!(out_good.records.len(), 4);
    }

    #[test]
    fn rejects_low_entropy_and_stretched_justifications() {
        let bad = [
            "ddddd",
            "aaaa aaaa",
            "1111",
            "abab",
            "asdf",
            "qwerty",
            "wip",
            "test",
            "reasoneee",
            "reasonnn",
            "todooo",
        ];
        let src_bad: String = bad
            .iter()
            .map(|r| format!("// #nosec H-GO-003 -- {r}\nrun();\n"))
            .collect();
        let out_bad = extract_suppressions(&src_bad, None, SuppressionPolicy::RequireJustification);
        assert!(
            out_bad.records.is_empty(),
            "low-entropy/stretched reasons must never suppress: {:?}",
            out_bad.records
        );
        assert_eq!(out_bad.invalid_notices.len(), bad.len());
        assert!(
            out_bad
                .invalid_notices
                .iter()
                .all(|n| n.message.starts_with("H-META-001:"))
        );

        let good = [
            "best-effort temp cleanup",
            "bad id",
            "cli arg",
            "sql via enum",
            "reasoned by threat model review",
        ];
        let src_good: String = good
            .iter()
            .map(|r| format!("// #nosec H-GO-003 -- {r}\nrun();\n"))
            .collect();
        let out_good =
            extract_suppressions(&src_good, None, SuppressionPolicy::RequireJustification);
        assert!(
            out_good.invalid_notices.is_empty(),
            "legitimate reasons must pass: {:?}",
            out_good.invalid_notices
        );
        assert_eq!(out_good.records.len(), good.len());
    }
}
