#![forbid(unsafe_code)]

//! Offline two-level rulepack diffing (`ADR-014 §4.4`):
//! - Level 1: Semantic rule & model diff + unified YAML patch (`yaml_sources_zstd`)
//! - Level 2: Codebase finding delta (`+ introduced`, `- eliminated`, `~ metadata shifts`)

use fouine_core::{DetMap, RuleId};
use fouine_taint::{Finding, FindingSeverity};

use crate::{CompiledRule, CompiledRulePack, secrets::CompiledSecretRule};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RuleChangeKind {
    Added,
    Removed,
    LogicChanged,
    MetadataOnly,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RuleDiffEntry {
    pub id: RuleId,
    pub name: String,
    pub cwe_ids: Vec<u32>,
    pub severity: FindingSeverity,
    pub kind: RuleChangeKind,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PackDiff {
    pub from_version: String,
    pub to_version: String,
    pub taint_models_changed: bool,
    pub entries: Vec<RuleDiffEntry>,
    pub yaml_patches: Vec<(String, String)>,
}

impl PackDiff {
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty() && !self.taint_models_changed
    }

    pub fn render_summary(&self) -> String {
        let mut out = String::new();
        let cache_note = if self.taint_models_changed {
            "taint models: CHANGED (Stage 1 UnitPacks recomputed)"
        } else {
            "taint models: unchanged (Stage 1 cache preserved)"
        };
        out.push_str(&format!(
            "{} -> {} ({cache_note})\n",
            self.from_version, self.to_version
        ));
        if self.entries.is_empty() {
            out.push_str("  (no rule changes)\n");
            return out;
        }
        for e in &self.entries {
            let (sym, label) = match e.kind {
                RuleChangeKind::Added => ('+', "added"),
                RuleChangeKind::Removed => ('-', "removed"),
                RuleChangeKind::LogicChanged => ('~', "logic changed"),
                RuleChangeKind::MetadataOnly => ('~', "metadata only"),
            };
            let cwe = e
                .cwe_ids
                .first()
                .map(|c| format!("CWE-{c}"))
                .unwrap_or_else(|| "CWE-none".into());
            let sev = match e.severity {
                FindingSeverity::Error => "ERROR",
                FindingSeverity::Warning => "WARNING",
                FindingSeverity::Note => "NOTE",
            };
            out.push_str(&format!(
                "  {sym} {:<16} {:<30} [{cwe}] {:<7} ({label})\n",
                e.id.as_str(),
                e.name,
                sev
            ));
        }
        out
    }

    pub fn render_patch(&self) -> String {
        let mut out = self.render_summary();
        for (path, patch) in &self.yaml_patches {
            out.push_str(&format!("\n--- a/{path}\n+++ b/{path}\n{patch}"));
        }
        out
    }
}

/// Computes a deterministic semantic + YAML diff between two `.rpack` bundles offline.
pub fn diff_packs(from: &CompiledRulePack, to: &CompiledRulePack) -> PackDiff {
    let from_map: DetMap<&RuleId, &CompiledRule> = from.rules.iter().map(|r| (&r.id, r)).collect();
    let to_map: DetMap<&RuleId, &CompiledRule> = to.rules.iter().map(|r| (&r.id, r)).collect();

    let mut all_ids: Vec<&RuleId> = from_map.keys().chain(to_map.keys()).copied().collect();
    all_ids.sort();
    all_ids.dedup();

    let mut entries = Vec::new();
    for id in all_ids {
        match (from_map.get(id), to_map.get(id)) {
            (None, Some(r)) => entries.push(RuleDiffEntry {
                id: r.id.clone(),
                name: r.name.clone(),
                cwe_ids: r.cwe_ids.clone(),
                severity: r.severity,
                kind: RuleChangeKind::Added,
            }),
            (Some(r), None) => entries.push(RuleDiffEntry {
                id: r.id.clone(),
                name: r.name.clone(),
                cwe_ids: r.cwe_ids.clone(),
                severity: r.severity,
                kind: RuleChangeKind::Removed,
            }),
            (Some(old_r), Some(new_r)) if old_r != new_r => {
                let logic_same = old_r.mode == new_r.mode
                    && old_r.languages == new_r.languages
                    && old_r.pattern_expr == new_r.pattern_expr
                    && old_r.rule_clause == new_r.rule_clause
                    && old_r.dynamic_taint == new_r.dynamic_taint
                    && old_r.regex_pattern == new_r.regex_pattern;
                entries.push(RuleDiffEntry {
                    id: new_r.id.clone(),
                    name: new_r.name.clone(),
                    cwe_ids: new_r.cwe_ids.clone(),
                    severity: new_r.severity,
                    kind: if logic_same {
                        RuleChangeKind::MetadataOnly
                    } else {
                        RuleChangeKind::LogicChanged
                    },
                });
            }
            _ => {}
        }
    }

    let from_secrets: DetMap<&str, &CompiledSecretRule> = from
        .secret_rules
        .iter()
        .map(|r| (r.id.as_str(), r))
        .collect();
    let to_secrets: DetMap<&str, &CompiledSecretRule> =
        to.secret_rules.iter().map(|r| (r.id.as_str(), r)).collect();
    let mut all_secret_ids: Vec<&str> = from_secrets
        .keys()
        .chain(to_secrets.keys())
        .copied()
        .collect();
    all_secret_ids.sort_unstable();
    all_secret_ids.dedup();
    for id in all_secret_ids {
        match (from_secrets.get(id), to_secrets.get(id)) {
            (None, Some(r)) => entries.push(RuleDiffEntry {
                id: RuleId::new(&r.id),
                name: r.name.clone(),
                cwe_ids: vec![r.cwe_id],
                severity: r.severity,
                kind: RuleChangeKind::Added,
            }),
            (Some(r), None) => entries.push(RuleDiffEntry {
                id: RuleId::new(&r.id),
                name: r.name.clone(),
                cwe_ids: vec![r.cwe_id],
                severity: r.severity,
                kind: RuleChangeKind::Removed,
            }),
            (Some(old_r), Some(new_r)) if old_r != new_r => {
                let logic_same = old_r.pattern == new_r.pattern
                    && old_r.secret_group == new_r.secret_group
                    && old_r.path_pattern == new_r.path_pattern
                    && old_r.min_entropy_milli == new_r.min_entropy_milli
                    && old_r.min_digits == new_r.min_digits
                    && old_r.min_uppercase == new_r.min_uppercase
                    && old_r.min_lowercase == new_r.min_lowercase
                    && old_r.ignore_if_contains == new_r.ignore_if_contains
                    && old_r.keywords == new_r.keywords;
                entries.push(RuleDiffEntry {
                    id: RuleId::new(&new_r.id),
                    name: new_r.name.clone(),
                    cwe_ids: vec![new_r.cwe_id],
                    severity: new_r.severity,
                    kind: if logic_same {
                        RuleChangeKind::MetadataOnly
                    } else {
                        RuleChangeKind::LogicChanged
                    },
                });
            }
            _ => {}
        }
    }
    entries.sort_by(|a, b| a.id.cmp(&b.id));

    let from_src: DetMap<String, String> = from.yaml_sources().into_iter().collect();
    let to_src: DetMap<String, String> = to.yaml_sources().into_iter().collect();
    let mut all_paths: Vec<String> = from_src.keys().chain(to_src.keys()).cloned().collect();
    all_paths.sort();
    all_paths.dedup();

    let mut yaml_patches = Vec::new();
    for path in all_paths {
        let a = from_src.get(&path).map(String::as_str).unwrap_or("");
        let b = to_src.get(&path).map(String::as_str).unwrap_or("");
        if a != b {
            yaml_patches.push((path, unified_line_diff(a, b)));
        }
    }

    PackDiff {
        from_version: from.bundle_version.clone(),
        to_version: to.bundle_version.clone(),
        taint_models_changed: from.taint_model_pack_digest != to.taint_model_pack_digest,
        entries,
        yaml_patches,
    }
}

/// Simple deterministic LCS-based unified line diff for YAML sources.
fn unified_line_diff(a: &str, b: &str) -> String {
    let a_lines: Vec<&str> = a.lines().collect();
    let b_lines: Vec<&str> = b.lines().collect();
    let m = a_lines.len();
    let n = b_lines.len();

    let mut dp = vec![vec![0usize; n + 1]; m + 1];
    for i in (0..m).rev() {
        for j in (0..n).rev() {
            dp[i][j] = if a_lines[i] == b_lines[j] {
                dp[i + 1][j + 1] + 1
            } else {
                dp[i + 1][j].max(dp[i][j + 1])
            };
        }
    }

    let mut out = String::new();
    let (mut i, mut j) = (0, 0);
    while i < m || j < n {
        if i < m && j < n && a_lines[i] == b_lines[j] {
            out.push(' ');
            out.push_str(a_lines[i]);
            out.push('\n');
            i += 1;
            j += 1;
        } else if j < n && (i == m || dp[i][j + 1] >= dp[i + 1][j]) {
            out.push('+');
            out.push_str(b_lines[j]);
            out.push('\n');
            j += 1;
        } else {
            out.push('-');
            out.push_str(a_lines[i]);
            out.push('\n');
            i += 1;
        }
    }
    out
}

/// Level 2 Codebase Impact Diff (`fouine rules diff --impact <dir>`, `ADR-014 §4.4`).
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ImpactDiff {
    pub introduced: Vec<Finding>,
    pub eliminated: Vec<Finding>,
    pub shifted: Vec<(Finding, Finding)>,
}

impl ImpactDiff {
    pub fn render(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!(
            "Codebase impact: +{} introduced, -{} eliminated, ~{} metadata/severity shifts\n",
            self.introduced.len(),
            self.eliminated.len(),
            self.shifted.len()
        ));
        for f in &self.introduced {
            let cwe = f
                .cwe_ids
                .first()
                .map(|c| format!("CWE-{c}"))
                .unwrap_or_else(|| "CWE-none".into());
            out.push_str(&format!(
                "  + [{cwe}] {} {}:{} - {}\n",
                f.rule_id, f.path, f.region.start_line, f.message
            ));
        }
        for f in &self.eliminated {
            let cwe = f
                .cwe_ids
                .first()
                .map(|c| format!("CWE-{c}"))
                .unwrap_or_else(|| "CWE-none".into());
            out.push_str(&format!(
                "  - [{cwe}] {} {}:{} - {}\n",
                f.rule_id, f.path, f.region.start_line, f.message
            ));
        }
        for (old_f, new_f) in &self.shifted {
            out.push_str(&format!(
                "  ~ {} {}:{} severity {:?} -> {:?}, cwe {:?} -> {:?}\n",
                new_f.rule_id,
                new_f.path,
                new_f.region.start_line,
                old_f.severity,
                new_f.severity,
                old_f.cwe_ids,
                new_f.cwe_ids
            ));
        }
        out
    }
}

/// Diffs active (non-suppressed) findings between two rulepacks by `matchBasedId/v1`.
pub fn diff_findings(before: &[Finding], after: &[Finding]) -> ImpactDiff {
    let b_map: DetMap<&str, &Finding> = before
        .iter()
        .filter(|f| f.suppression.is_none())
        .map(|f| (f.match_based_id.as_str(), f))
        .collect();
    let a_map: DetMap<&str, &Finding> = after
        .iter()
        .filter(|f| f.suppression.is_none())
        .map(|f| (f.match_based_id.as_str(), f))
        .collect();

    let mut introduced = Vec::new();
    let mut eliminated = Vec::new();
    let mut shifted = Vec::new();

    for (fp, f) in &a_map {
        match b_map.get(fp) {
            None => introduced.push((*f).clone()),
            Some(old_f) if old_f.severity != f.severity || old_f.cwe_ids != f.cwe_ids => {
                shifted.push(((*old_f).clone(), (*f).clone()));
            }
            _ => {}
        }
    }
    for (fp, f) in &b_map {
        if !a_map.contains_key(fp) {
            eliminated.push((*f).clone());
        }
    }

    introduced.sort();
    eliminated.sort();
    shifted.sort();

    ImpactDiff {
        introduced,
        eliminated,
        shifted,
    }
}

/// Detects stale `ignore:` rule IDs in `.fouine.yaml` that no longer exist in `new_pack` (`ADR-014 §4.4`).
pub fn find_stale_ignore_ids(
    ignores: &[crate::config::IgnoreEntry],
    new_pack: &CompiledRulePack,
) -> Vec<String> {
    let known = new_pack.known_rule_ids();
    ignores
        .iter()
        .filter(|ig| !known.contains(&ig.id))
        .map(|ig| ig.id.clone())
        .collect()
}
