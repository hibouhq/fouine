#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};

use crate::{DetSet, RuleId};

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SuppressionPolicy {
    /// Default (`--require-justification=true`): missing reason does NOT suppress and emits `FM001`.
    RequireJustification,
    /// `--require-justification=warn`: suppresses with empty justification and emits `FM001` warning.
    WarnMissingJustification,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SuppressionKind {
    Nosec,
    FouineDisable,
    MigrationAlias,
}

/// A parsed, line-anchored in-source suppression directive (`ADR-010 §2`).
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

/// Extract `#nosec`, `# nosec`, `fouine:disable`, and migration alias directives from normalized UTF-8 source.
///
/// Foreign scanner IDs (`G204`, `B602`, etc.) on shared `#nosec` lines are silently ignored,
/// while unknown `F*`-prefixed typos, bare `#nosec`, or missing `-- <reason>` justifications emit `FM001` notices.
pub fn extract_suppressions(
    source: &str,
    known_fouine_rules: Option<&DetSet<String>>,
    policy: SuppressionPolicy,
) -> SuppressionParseOutcome {
    let mut outcome = SuppressionParseOutcome::default();

    for (idx, raw_line) in source.lines().enumerate() {
        let line_no = u32::try_from(idx + 1).unwrap_or(u32::MAX);
        let Some((is_inline, comment_body)) = extract_comment(raw_line) else {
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

        if let Some(rest) = strip_directive_prefix(comment_body, SuppressionKind::MigrationAlias) {
            parse_migration_alias(line_no, target_line, rest, &mut outcome);
        }
    }

    outcome
}

fn extract_comment(line: &str) -> Option<(bool, &str)> {
    let trimmed = line.trim_start();
    if let Some(body) = trimmed.strip_prefix("//") {
        return Some((false, body.trim()));
    }
    if let Some(body) = trimmed.strip_prefix('#') {
        return Some((false, body.trim()));
    }
    if let Some(body) = trimmed.strip_prefix("/*") {
        let body = body.strip_suffix("*/").unwrap_or(body);
        return Some((false, body.trim()));
    }

    // Inline comment detection outside double/single quotes.
    let bytes = line.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if escaped {
            escaped = false;
            i += 1;
            continue;
        }
        if b == b'\\' && (in_single || in_double) {
            escaped = true;
            i += 1;
            continue;
        }
        if b == b'\'' && !in_double {
            in_single = !in_single;
            i += 1;
            continue;
        }
        if b == b'"' && !in_single {
            in_double = !in_double;
            i += 1;
            continue;
        }
        if !in_single && !in_double {
            if b == b'/' && bytes.get(i + 1) == Some(&b'/') {
                return Some((true, line[i + 2..].trim()));
            }
            if b == b'#' {
                return Some((true, line[i + 1..].trim()));
            }
        }
        i += 1;
    }
    None
}

fn strip_directive_prefix(body: &str, kind: SuppressionKind) -> Option<&str> {
    let body = body.trim();
    match kind {
        SuppressionKind::FouineDisable => {
            let rest = body.strip_prefix("fouine:disable")?;
            if rest.is_empty() || rest.starts_with(char::is_whitespace) || rest.starts_with(':') {
                Some(rest.trim_start_matches(':').trim())
            } else {
                None
            }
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
        SuppressionKind::MigrationAlias => {
            for prefix in [
                "noopengrep:",
                "nosemgrep:",
                "eslint-disable-next-line",
                "noopengrep",
                "nosemgrep",
            ] {
                if let Some(rest) = body.strip_prefix(prefix)
                    && (rest.is_empty() || rest.starts_with(char::is_whitespace))
                {
                    return Some(rest.trim());
                }
            }
            None
        }
    }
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
            message: "FM001: bare suppression directive without explicit rule ID(s)".into(),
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
                    "FM001: CWE wildcard '{tok}' is not allowed in suppression directives; specify exact rule ID(s)"
                ),
            });
            foreign_only = false;
            continue;
        }

        let is_known_custom = known_fouine_rules.is_some_and(|k| k.contains(tok));
        if RuleId::is_fouine_prefixed(tok) || tok.contains('/') || is_known_custom {
            foreign_only = false;
            if let Some(known) = known_fouine_rules
                && !known.contains(tok)
            {
                outcome.invalid_notices.push(InvalidSuppressionNotice {
                    line: line_no,
                    message: format!(
                        "FM001: unknown fouine rule ID '{tok}' in suppression directive"
                    ),
                });
                continue;
            }
            fouine_ids.push(RuleId::new(tok));
        } else if kind == SuppressionKind::FouineDisable {
            // Explicit `fouine:disable` can also target external OpenGrep rule IDs (e.g., `java.lang.sqli`).
            foreign_only = false;
            fouine_ids.push(RuleId::new(tok));
        } else if tok.starts_with('F') && tok.len() >= 3 && tok.as_bytes()[1].is_ascii_uppercase() {
            // Likely typo of a fouine `F*` rule ID on a `#nosec` line.
            foreign_only = false;
            outcome.invalid_notices.push(InvalidSuppressionNotice {
                line: line_no,
                message: format!(
                    "FM001: malformed fouine rule ID '{tok}' in suppression directive"
                ),
            });
        }
        // Otherwise foreign scanner ID (e.g. `G204`, `B602`) — silently ignored!
    }

    if foreign_only || fouine_ids.is_empty() {
        return;
    }

    if justification.is_empty() {
        outcome.invalid_notices.push(InvalidSuppressionNotice {
            line: line_no,
            message: "FM001: suppression directive missing mandatory justification after '--'"
                .into(),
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

    let ids: Vec<RuleId> = ids_part
        .split(|c: char| c.is_whitespace() || c == ',')
        .filter(|tok| !tok.is_empty())
        .map(RuleId::new)
        .collect();

    if !ids.is_empty() {
        outcome.records.push(SuppressionRecord {
            directive_line: line_no,
            target_line,
            kind: SuppressionKind::MigrationAlias,
            rule_ids: ids,
            justification: reason.to_string(),
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_gosec_style_and_fouine_disable_with_justification() {
        let src = "\
// #nosec FJ089 -- table name comes from compile-time enum
stmt.executeQuery(sql);
# nosec FK001 -- eBPF node agent DaemonSet requires CAP_BPF
privileged: true
// fouine:disable FJ089 FJ090 -- allowlisted legacy report
runQuery();
";
        let out = extract_suppressions(src, None, SuppressionPolicy::RequireJustification);
        assert!(out.invalid_notices.is_empty());
        assert_eq!(out.records.len(), 3);
        assert_eq!(out.records[0].target_line, 2);
        assert_eq!(out.records[0].rule_ids, vec![RuleId::new("FJ089")]);
        assert_eq!(
            out.records[0].justification,
            "table name comes from compile-time enum"
        );
        assert_eq!(out.records[1].target_line, 4);
        assert_eq!(out.records[1].rule_ids, vec![RuleId::new("FK001")]);
        assert_eq!(
            out.records[2].rule_ids,
            vec![RuleId::new("FJ089"), RuleId::new("FJ090")]
        );
    }

    #[test]
    fn coexists_with_foreign_gosec_ids_and_flags_missing_justification() {
        let src = "\
// #nosec G204 FG004 -- fixed binary name
exec.Command(bin)
// #nosec G204
exec.Command(bin)
// #nosec FJ089
stmt.executeQuery(sql);
// #nosec
bad();
";
        let out = extract_suppressions(src, None, SuppressionPolicy::RequireJustification);
        assert_eq!(out.records.len(), 1);
        assert_eq!(out.records[0].rule_ids, vec![RuleId::new("FG004")]);
        // Line 3 (G204 only) must produce zero errors and zero records.
        // Line 5 (FJ089 missing reason) and Line 7 (bare #nosec) both emit FM001.
        assert_eq!(out.invalid_notices.len(), 2);
        assert_eq!(out.invalid_notices[0].line, 5);
        assert_eq!(out.invalid_notices[1].line, 7);
    }

    #[test]
    fn flags_unknown_fouine_rule_id_typos() {
        let mut known = DetSet::new();
        known.insert("FJ089".into());
        let src = "// #nosec FJ999 -- typo\nstmt.executeQuery(sql);\n";
        let out = extract_suppressions(src, Some(&known), SuppressionPolicy::RequireJustification);
        assert!(out.records.is_empty());
        assert_eq!(out.invalid_notices.len(), 1);
        assert!(out.invalid_notices[0].message.contains("FJ999"));
    }
}
