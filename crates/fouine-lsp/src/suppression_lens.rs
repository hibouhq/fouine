use fouine_core::{DetMap, DetSet, SuppressionKind, SuppressionRecord};
use fouine_rules::CompiledRulePack;
use fouine_taint::{Concern, Finding, FindingSeverity};

pub(crate) const MAX_INLAY_HINTS: usize = 500;
const MAX_REASON_CHARS: usize = 300;

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct DirectiveRuleRef {
    pub line_0: u32,
    pub start_byte: usize,
    pub end_byte: usize,
    pub rule_id: String,
    pub target_line: u32,
    pub justification: String,
    pub kind: SuppressionKind,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct RuleSummary<'a> {
    pub name: &'a str,
    pub concern: Concern,
    pub severity: FindingSeverity,
    pub message: &'a str,
    pub cwe_ids: &'a [u32],
}

fn is_id_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '-' || c == '_'
}

fn find_id_with_boundaries(line: &str, rule_id: &str) -> Option<(usize, usize)> {
    if rule_id.is_empty() {
        return None;
    }
    let mut search_from = 0usize;
    while let Some(rel) = line[search_from..].find(rule_id) {
        let start = search_from + rel;
        let end = start + rule_id.len();
        let prev_ok = line[..start]
            .chars()
            .next_back()
            .is_none_or(|c| !is_id_char(c));
        let next_ok = line[end..].chars().next().is_none_or(|c| !is_id_char(c));
        if prev_ok && next_ok {
            return Some((start, end));
        }
        search_from = start + line[start..].chars().next().map_or(1, char::len_utf8);
    }
    None
}

pub(crate) fn locate(src: &str, records: &[SuppressionRecord]) -> Vec<DirectiveRuleRef> {
    if records.is_empty() {
        return Vec::new();
    }
    let mut needed: DetSet<u32> = DetSet::new();
    for rec in records {
        if rec.directive_line > 0 {
            needed.insert(rec.directive_line - 1);
        }
    }
    let mut line_map: DetMap<u32, &str> = DetMap::new();
    for (idx, line) in src.lines().enumerate() {
        let Ok(line_0) = u32::try_from(idx) else {
            break;
        };
        if needed.contains(&line_0) {
            line_map.insert(line_0, line);
            if line_map.len() == needed.len() {
                break;
            }
        }
    }

    let mut out = Vec::new();
    for rec in records {
        let Some(line_0) = rec.directive_line.checked_sub(1) else {
            continue;
        };
        let Some(&line_text) = line_map.get(&line_0) else {
            continue;
        };
        for rule_id in &rec.rule_ids {
            let id_str = rule_id.as_str();
            let Some((start_byte, end_byte)) = find_id_with_boundaries(line_text, id_str) else {
                continue;
            };
            out.push(DirectiveRuleRef {
                line_0,
                start_byte,
                end_byte,
                rule_id: id_str.to_string(),
                target_line: rec.target_line,
                justification: rec.justification.clone(),
                kind: rec.kind,
            });
        }
    }
    out
}

pub(crate) fn summary<'a>(pack: &'a CompiledRulePack, id: &str) -> Option<RuleSummary<'a>> {
    if let Some(r) = pack.rule_by_id(id) {
        return Some(RuleSummary {
            name: r.name.as_str(),
            concern: r.concern,
            severity: r.severity,
            message: r.message.as_str(),
            cwe_ids: r.cwe_ids.as_slice(),
        });
    }
    let idx = pack
        .secret_rules
        .binary_search_by(|r| r.id.as_str().cmp(id))
        .ok()?;
    let sr = pack.secret_rules.get(idx)?;
    let cwe_ids = if sr.cwe_id == 0 {
        &[]
    } else {
        std::slice::from_ref(&sr.cwe_id)
    };
    Some(RuleSummary {
        name: sr.name.as_str(),
        concern: Concern::Security,
        severity: sr.severity,
        message: sr.message.as_str(),
        cwe_ids,
    })
}

pub(crate) fn concern_icon(concern: Concern) -> &'static str {
    match concern {
        Concern::Security => "🛡️",
        Concern::Reliability => "🔧",
        Concern::Performance => "⚡",
        Concern::Maintainability => "🧹",
        Concern::Unclassified => "•",
    }
}

pub(crate) fn severity_label(severity: FindingSeverity) -> &'static str {
    match severity {
        FindingSeverity::Error => "High",
        FindingSeverity::Warning => "Medium",
        FindingSeverity::Note => "Low",
    }
}

pub(crate) fn escape_md(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(MAX_REASON_CHARS));
    let mut count = 0usize;
    let mut truncated = false;
    let mut prev_ws_newline = false;
    for ch in raw.chars() {
        if count >= MAX_REASON_CHARS {
            truncated = true;
            break;
        }
        if ch == '\r' || ch == '\n' {
            if !prev_ws_newline {
                out.push(' ');
                count += 1;
                prev_ws_newline = true;
            }
            continue;
        }
        prev_ws_newline = false;
        if matches!(
            ch,
            '\\' | '`' | '*' | '_' | '[' | ']' | '<' | '>' | '#' | '|'
        ) {
            out.push('\\');
        }
        out.push(ch);
        count += 1;
    }
    if truncated {
        out.push('…');
    }
    out
}

pub(crate) fn directive_keyword_start(line: &str, first_ref_start: usize) -> usize {
    let end = first_ref_start.min(line.len());
    if !line.is_char_boundary(end) {
        return first_ref_start;
    }
    let lower = line[..end].to_ascii_lowercase();
    let nosec = lower.find("nosec");
    let fouine = lower.find("fouine:");
    match (nosec, fouine) {
        (Some(a), Some(b)) => a.min(b),
        (Some(a), None) => a,
        (None, Some(b)) => b,
        (None, None) => first_ref_start,
    }
}

pub(crate) fn build_suppressed_finding_card(
    pack: &CompiledRulePack,
    f: &Finding,
    directive_line: Option<u32>,
) -> String {
    let sev = severity_label(f.severity);
    let concern_part = summary(pack, f.rule_id.as_str())
        .map(|s| format!("*{}* · ", s.concern.label(true)))
        .unwrap_or_default();
    let header = if f.rule_name.is_empty() || f.rule_name == f.rule_id.as_str() {
        format!("🔕 **Suppressed** `{}` — {concern_part}*{sev}*", f.rule_id)
    } else {
        format!(
            "🔕 **Suppressed** `{}` **(`{}`)** — {concern_part}*{sev}*",
            f.rule_id, f.rule_name
        )
    };
    let mut block = header;
    if !f.message.is_empty() {
        block.push_str("\n\n");
        block.push_str(&escape_md(&f.message));
    }
    let justification = f
        .suppression
        .as_ref()
        .map(|s| s.justification.trim())
        .unwrap_or("");
    let reason = if justification.is_empty() {
        "*(none)*".to_string()
    } else {
        escape_md(justification)
    };
    block.push_str(&format!("\n\n**Reason:** {reason}"));
    if let Some(line_no) = directive_line {
        block.push_str(&format!("\n\n**Directive:** line {line_no}"));
    }
    if !f.cwe_ids.is_empty() {
        let cwes: Vec<String> = f
            .cwe_ids
            .iter()
            .map(|c| format!("[CWE-{c}](https://cwe.mitre.org/data/definitions/{c}.html)"))
            .collect();
        block.push_str(&format!("\n\n**Weaknesses:** {}", cwes.join(", ")));
    }
    block
}

pub(crate) fn build_inlay_label(
    pack: &CompiledRulePack,
    rule_id: &str,
    matched_count: usize,
    scan_complete: bool,
) -> Option<String> {
    if pack.excluded_rule_ids.contains(rule_id) {
        return Some("⊘ excluded".to_string());
    }
    let sum = summary(pack, rule_id)?;
    let icon = concern_icon(sum.concern);
    let mut label = if !sum.name.is_empty() && sum.name != rule_id {
        format!("{icon} {}", sum.name)
    } else {
        icon.to_string()
    };
    if matched_count > 1 {
        label.push_str(&format!(" ×{matched_count}"));
    } else if matched_count == 0 && scan_complete {
        label.push_str(" · no match");
    }
    Some(label)
}

pub(crate) fn build_hover_markdown(
    pack: &CompiledRulePack,
    dref: &DirectiveRuleRef,
    matched_count: usize,
    finding_message: Option<&str>,
    scan_complete: bool,
) -> Option<String> {
    let reason = if dref.justification.trim().is_empty() {
        "*(none)*".to_string()
    } else {
        escape_md(dref.justification.trim())
    };
    let target = if matched_count > 0 {
        let noun = if matched_count == 1 {
            "finding"
        } else {
            "findings"
        };
        format!(
            "line {} — suppresses {matched_count} {noun}",
            dref.target_line
        )
    } else if scan_complete {
        format!(
            "line {} — no current finding (directive may be stale)",
            dref.target_line
        )
    } else {
        format!("line {} — scan incomplete", dref.target_line)
    };

    if pack.excluded_rule_ids.contains(&dref.rule_id) {
        return Some(format!(
            "**Suppressed** `{}` — *excluded from this rulepack*\n\n**Reason:** {reason}\n\n**Target:** {target}",
            dref.rule_id
        ));
    }

    let sum = summary(pack, &dref.rule_id)?;
    let sev = severity_label(sum.severity);
    let concern = sum.concern.label(true);
    let header = if sum.name.is_empty() || sum.name == dref.rule_id {
        format!("**Suppressed** `{}` — *{concern}* · *{sev}*", dref.rule_id)
    } else {
        format!(
            "**Suppressed** `{}` **(`{}`)** — *{concern}* · *{sev}*",
            dref.rule_id, sum.name
        )
    };

    let mut block = header;
    let msg = finding_message
        .filter(|m| !m.is_empty())
        .unwrap_or(sum.message);
    if !msg.is_empty() {
        block.push_str("\n\n");
        block.push_str(msg);
    }
    block.push_str(&format!("\n\n**Reason:** {reason}\n\n**Target:** {target}"));
    if !sum.cwe_ids.is_empty() {
        let cwes: Vec<String> = sum
            .cwe_ids
            .iter()
            .map(|c| format!("[CWE-{c}](https://cwe.mitre.org/data/definitions/{c}.html)"))
            .collect();
        block.push_str(&format!("\n\n**Weaknesses:** {}", cwes.join(", ")));
    }
    Some(block)
}
