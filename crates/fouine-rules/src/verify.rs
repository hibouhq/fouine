#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};

use fouine_core::{DetMap, DetSet, RepoPath};

/// OpenGrep/Semgrep-compatible inline test annotations (`ADR-011 Gate 6`):
/// `// ruleid: FJ089`, `# ruleid: FK001`, `// ok: FJ089`, `# ok: FK001`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RuleAnnotation {
    pub target_line: u32,
    pub rule_id: String,
    pub expect_match: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RuleTestFailure {
    pub path: RepoPath,
    pub line: u32,
    pub rule_id: String,
    pub reason: String,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct RuleVerifyReport {
    pub rules_checked: usize,
    pub positive_assertions: usize,
    pub negative_assertions: usize,
    pub failures: Vec<RuleTestFailure>,
}

impl RuleVerifyReport {
    pub fn is_ok(&self) -> bool {
        self.failures.is_empty()
    }
}

pub fn parse_annotations(source: &str) -> Vec<RuleAnnotation> {
    let mut out = Vec::new();
    for (idx, line) in source.lines().enumerate() {
        let line_no = u32::try_from(idx + 1).unwrap_or(u32::MAX);
        let trimmed = line.trim();
        let comment = trimmed
            .strip_prefix("//")
            .or_else(|| trimmed.strip_prefix('#'))
            .map(str::trim);
        let Some(body) = comment else {
            continue;
        };

        if let Some(rest) = body.strip_prefix("ruleid:") {
            for id in rest
                .split(|c: char| c.is_whitespace() || c == ',')
                .filter(|s| !s.is_empty())
            {
                out.push(RuleAnnotation {
                    target_line: line_no + 1,
                    rule_id: id.to_string(),
                    expect_match: true,
                });
            }
        } else if let Some(rest) = body.strip_prefix("ok:") {
            for id in rest
                .split(|c: char| c.is_whitespace() || c == ',')
                .filter(|s| !s.is_empty())
            {
                out.push(RuleAnnotation {
                    target_line: line_no + 1,
                    rule_id: id.to_string(),
                    expect_match: false,
                });
            }
        }
    }
    out
}

/// Verifies annotated fixture files against actual reported `(RepoPath, rule_id, line)` hits.
pub fn evaluate_annotations(
    fixtures: &[(RepoPath, String)],
    actual_hits: &DetSet<(RepoPath, String, u32)>,
) -> RuleVerifyReport {
    let mut report = RuleVerifyReport::default();
    let mut rule_pos_counts: DetMap<String, usize> = DetMap::new();
    let mut rule_neg_counts: DetMap<String, usize> = DetMap::new();

    for (path, source) in fixtures {
        for ann in parse_annotations(source) {
            let matched =
                actual_hits.contains(&(path.clone(), ann.rule_id.clone(), ann.target_line));
            if ann.expect_match {
                report.positive_assertions += 1;
                *rule_pos_counts.entry(ann.rule_id.clone()).or_insert(0) += 1;
                if !matched {
                    report.failures.push(RuleTestFailure {
                        path: path.clone(),
                        line: ann.target_line,
                        rule_id: ann.rule_id,
                        reason: "expected rule match (`ruleid:`) but none reported".into(),
                    });
                }
            } else {
                report.negative_assertions += 1;
                *rule_neg_counts.entry(ann.rule_id.clone()).or_insert(0) += 1;
                if matched {
                    report.failures.push(RuleTestFailure {
                        path: path.clone(),
                        line: ann.target_line,
                        rule_id: ann.rule_id,
                        reason: "unexpected rule match on `ok:` line".into(),
                    });
                }
            }
        }
    }

    let mut all_rules = DetSet::new();
    all_rules.extend(rule_pos_counts.keys().cloned());
    all_rules.extend(rule_neg_counts.keys().cloned());
    report.rules_checked = all_rules.len();
    report
}
