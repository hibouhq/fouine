#![forbid(unsafe_code)]

//! Strictly offline multi-scanner differential benchmarking (`ADR-012`).
//! Zero network imports (`fouine-cache` / `reqwest` are forbidden by `fouine-arch-test`).
//! Explicitly omits any `--anonymize` export per `ADR-012 §5`.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use fouine_core::{DetMap, DetSet, RepoPath};
use fouine_ir::UnitFacts;
use fouine_rules::normalize_cwe_string;

pub mod runner;
pub use runner::{BenchRunMetrics, RunnerSpec, execute_bench_run, render_bench_run_markdown};

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
pub struct NormalizedObservation {
    pub producer: String,
    pub rule_id: String,
    pub cwe_ids: Vec<u32>,
    pub cwe_family: String,
    pub path: RepoPath,
    pub line: u32,
    pub callable_hint: Option<String>,
    pub trace_files: Vec<RepoPath>,
    pub suppressed: bool,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum GapDiagnosis {
    NoRuleForCwe,
    UnmodeledSinkApi,
    UnmodeledSourceApi,
    BrokenCallOrDiEdge,
    SanitizedInFouine,
    DeadOrTestExcluded,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MatchTier {
    Tier1ExactSink,
    Tier2SameCallable,
    Tier3TraceEndpoint,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CorrelatedPair {
    pub tier: MatchTier,
    pub candidate: NormalizedObservation,
    pub baseline: NormalizedObservation,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct BaselineOnlyGap {
    pub baseline: NormalizedObservation,
    pub diagnosis: GapDiagnosis,
    pub explanation: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ComparisonReport {
    pub baseline_name: String,
    pub matched: Vec<CorrelatedPair>,
    pub candidate_only: Vec<NormalizedObservation>,
    pub baseline_only: Vec<BaselineOnlyGap>,
}

/// Canonical CWE weakness family mapping (`ADR-012 §3.1`, Hibou `ADR-037`).
pub fn cwe_family(cwes: &[u32]) -> String {
    let Some(&primary) = cwes.first() else {
        return "CWE-NONE".into();
    };
    match primary {
        89 | 564 | 943 => "FAMILY-SQLI".into(),
        22 | 23 | 36 | 73 => "FAMILY-PATH-TRAVERSAL".into(),
        79 | 80 | 83 => "FAMILY-XSS".into(),
        78 | 77 | 88 => "FAMILY-CMD-INJECTION".into(),
        327 | 328 | 916 => "FAMILY-WEAK-CRYPTO".into(),
        250 | 269 | 732 => "FAMILY-PRIVILEGE-IAC".into(),
        284 | 862 | 863 => "FAMILY-ACCESS-CONTROL".into(),
        502 => "FAMILY-DESERIALIZATION".into(),
        918 => "FAMILY-SSRF".into(),
        611 => "FAMILY-XXE".into(),
        other => format!("CWE-{other}"),
    }
}

/// Parses SARIF 2.1.0: rule metadata from `driver.rules` and `tool.extensions[]`,
/// zero-padded CWE tags, `codeFlows` and `suppressions`.
pub fn parse_sarif_observations(
    producer: &str,
    json_str: &str,
) -> Result<Vec<NormalizedObservation>, String> {
    let doc: Value =
        serde_json::from_str(json_str).map_err(|e| format!("invalid SARIF JSON: {e}"))?;
    let mut out = Vec::new();

    let Some(runs) = doc.get("runs").and_then(|r| r.as_array()) else {
        return Ok(out);
    };

    for run in runs {
        let mut rule_cwes: DetMap<String, Vec<u32>> = DetMap::new();
        // Read driver.rules AND tool.extensions[].rules (query packs shipped as extensions).
        let mut components = Vec::new();
        if let Some(driver) = run.get("tool").and_then(|t| t.get("driver")) {
            components.push(driver);
        }
        if let Some(exts) = run
            .get("tool")
            .and_then(|t| t.get("extensions"))
            .and_then(|e| e.as_array())
        {
            components.extend(exts.iter());
        }
        for comp in components {
            if let Some(rules) = comp.get("rules").and_then(|r| r.as_array()) {
                for rule in rules {
                    let Some(id) = rule.get("id").and_then(|v| v.as_str()) else {
                        continue;
                    };
                    let mut cwes = Vec::new();
                    if let Some(rels) = rule.get("relationships").and_then(|r| r.as_array()) {
                        for rel in rels {
                            if let Some(tid) = rel
                                .get("target")
                                .and_then(|t| t.get("id"))
                                .and_then(|v| v.as_str())
                                && let Some(c) = normalize_cwe_string(tid)
                            {
                                cwes.push(c);
                            }
                        }
                    }
                    if let Some(tags) = rule
                        .get("properties")
                        .and_then(|p| p.get("tags"))
                        .and_then(|t| t.as_array())
                    {
                        for tag in tags {
                            if let Some(ts) = tag.as_str()
                                && ts.to_ascii_lowercase().contains("cwe")
                                && let Some(c) = normalize_cwe_string(ts)
                            {
                                cwes.push(c);
                            }
                        }
                    }
                    cwes.sort_unstable();
                    cwes.dedup();
                    rule_cwes.insert(id.to_string(), cwes);
                }
            }
        }

        if let Some(results) = run.get("results").and_then(|r| r.as_array()) {
            for res in results {
                let rule_id = res
                    .get("ruleId")
                    .and_then(|v| v.as_str())
                    .unwrap_or("unknown")
                    .to_string();
                let loc = res
                    .get("locations")
                    .and_then(|l| l.as_array())
                    .and_then(|a| a.first())
                    .and_then(|l| l.get("physicalLocation"));
                let uri = loc
                    .and_then(|p| p.get("artifactLocation"))
                    .and_then(|a| a.get("uri"))
                    .and_then(|u| u.as_str())
                    .unwrap_or("unknown")
                    .trim_start_matches("file:///");
                let Ok(path) = RepoPath::new(uri) else {
                    continue;
                };
                let line = loc
                    .and_then(|p| p.get("region"))
                    .and_then(|r| r.get("startLine"))
                    .and_then(|n| n.as_u64())
                    .unwrap_or(1) as u32;

                let mut trace_files = Vec::new();
                if let Some(cfs) = res.get("codeFlows").and_then(|c| c.as_array()) {
                    for cf in cfs {
                        if let Some(tfs) = cf.get("threadFlows").and_then(|t| t.as_array()) {
                            for tf in tfs {
                                if let Some(locs) = tf.get("locations").and_then(|l| l.as_array()) {
                                    for tl in locs {
                                        if let Some(u) = tl
                                            .get("location")
                                            .and_then(|l| l.get("physicalLocation"))
                                            .and_then(|p| p.get("artifactLocation"))
                                            .and_then(|a| a.get("uri"))
                                            .and_then(|u| u.as_str())
                                            && let Ok(tp) = RepoPath::new(u)
                                            && !trace_files.contains(&tp)
                                        {
                                            trace_files.push(tp);
                                        }
                                    }
                                }
                            }
                        }
                    }
                }

                let suppressed = res
                    .get("suppressions")
                    .and_then(|s| s.as_array())
                    .is_some_and(|a| !a.is_empty());

                let cwes = rule_cwes.get(&rule_id).cloned().unwrap_or_default();
                let fam = cwe_family(&cwes);
                out.push(NormalizedObservation {
                    producer: producer.to_string(),
                    rule_id,
                    cwe_ids: cwes,
                    cwe_family: fam,
                    path,
                    line,
                    callable_hint: None,
                    trace_files,
                    suppressed,
                });
            }
        }
    }

    Ok(out)
}

/// Scanners whose licence permits running, comparing and publishing results
/// (`docs/LICENSING-NOTES.md` §3). Anything else is treated as not reviewed.
const OPEN_SOURCE_SCANNERS: &[&str] = &[
    "bandit",
    "betterleaks",
    "checkov",
    "cppcheck",
    "eslint",
    "findsecbugs",
    "flawfinder",
    "fouine",
    "gitleaks",
    "gosec",
    "govulncheck",
    "grype",
    "hadolint",
    "infer",
    "joern",
    "kics",
    "kingfisher",
    "opengrep",
    "osv-scanner",
    "pmd",
    "shellcheck",
    "sighthound",
    "spotbugs",
    "staticcheck",
    "tfsec",
    "trivy",
    "trufflehog",
];

/// True when `kind` names a scanner on the open-source allowlist. The CLI prints a
/// licensing notice for every other baseline or runner name; it grants and checks nothing.
pub fn is_reviewed_open_source_scanner(kind: &str) -> bool {
    let kind = kind.to_ascii_lowercase();
    OPEN_SOURCE_SCANNERS.contains(&kind.as_str())
}

/// Three-tier semantic correlation + automated root-cause gap classifier (`ADR-012 §3–§4`).
pub fn compare_observations(
    baseline_name: &str,
    candidate: &[NormalizedObservation],
    baseline: &[NormalizedObservation],
    fouine_units: &[UnitFacts],
    supported_cwes: &DetSet<u32>,
) -> ComparisonReport {
    let mut matched = Vec::new();
    let mut used_cand = vec![false; candidate.len()];
    let mut baseline_only = Vec::new();

    let units_by_path: DetMap<RepoPath, &UnitFacts> =
        fouine_units.iter().map(|u| (u.path.clone(), u)).collect();

    for base in baseline {
        if base.suppressed {
            continue;
        }
        let mut found: Option<(usize, MatchTier)> = None;

        for (ci, cand) in candidate.iter().enumerate() {
            if used_cand[ci] || cand.cwe_family != base.cwe_family {
                continue;
            }
            if cand.path == base.path && cand.line.abs_diff(base.line) <= 3 {
                found = Some((ci, MatchTier::Tier1ExactSink));
                break;
            }
            if cand.path == base.path
                && cand.callable_hint.is_some()
                && cand.callable_hint == base.callable_hint
            {
                found = Some((ci, MatchTier::Tier2SameCallable));
            } else if found.is_none()
                && (cand.trace_files.contains(&base.path) || base.trace_files.contains(&cand.path))
            {
                found = Some((ci, MatchTier::Tier3TraceEndpoint));
            }
        }

        if let Some((ci, tier)) = found {
            used_cand[ci] = true;
            matched.push(CorrelatedPair {
                tier,
                candidate: candidate[ci].clone(),
                baseline: base.clone(),
            });
        } else {
            let (diagnosis, explanation) = classify_gap(base, &units_by_path, supported_cwes);
            baseline_only.push(BaselineOnlyGap {
                baseline: base.clone(),
                diagnosis,
                explanation,
            });
        }
    }

    let candidate_only = candidate
        .iter()
        .enumerate()
        .filter(|(i, c)| !used_cand[*i] && !c.suppressed)
        .map(|(_, c)| c.clone())
        .collect();

    ComparisonReport {
        baseline_name: baseline_name.to_string(),
        matched,
        candidate_only,
        baseline_only,
    }
}

fn classify_gap(
    base: &NormalizedObservation,
    units_by_path: &DetMap<RepoPath, &UnitFacts>,
    supported_cwes: &DetSet<u32>,
) -> (GapDiagnosis, String) {
    if !base.cwe_ids.is_empty() && base.cwe_ids.iter().all(|c| !supported_cwes.contains(c)) {
        return (
            GapDiagnosis::NoRuleForCwe,
            format!(
                "Active fouine .rpack has no rule targeting CWE {:?} on {}",
                base.cwe_ids, base.path
            ),
        );
    }

    let Some(unit) = units_by_path.get(&base.path) else {
        return (
            GapDiagnosis::DeadOrTestExcluded,
            format!(
                "File `{}` was not present in fouine Stage 1 units",
                base.path
            ),
        );
    };

    let has_sink = unit.callables.values().any(|ir| {
        ir.blocks.iter().any(|b| {
            b.statements
                .iter()
                .any(|s| matches!(s, fouine_ir::FlowStmt::SinkAnchor { .. }))
        })
    });
    let has_sanitizer = unit.callables.values().any(|ir| {
        ir.blocks.iter().any(|b| {
            b.statements
                .iter()
                .any(|s| matches!(s, fouine_ir::FlowStmt::SanitizerAnchor { .. }))
        })
    });

    if has_sink && has_sanitizer {
        (
            GapDiagnosis::SanitizedInFouine,
            format!(
                "fouine found sink and active sanitizer in `{}`; likely baseline false positive",
                base.path
            ),
        )
    } else if !has_sink {
        (
            GapDiagnosis::UnmodeledSinkApi,
            format!(
                "No SinkAnchor in `{}` near line {}; add external sink API model",
                base.path, base.line
            ),
        )
    } else {
        (
            GapDiagnosis::BrokenCallOrDiEdge,
            format!(
                "SinkAnchor present in `{}`, but no unbroken taint path reached line {}",
                base.path, base.line
            ),
        )
    }
}

pub fn render_scorecard_markdown(reports: &[ComparisonReport]) -> String {
    let mut md = String::from("# fouine Offline Differential Scorecard\n\n");
    md.push_str("| Baseline | Matched | fouine-Only | Baseline-Only | Gap Breakdown |\n");
    md.push_str("|---|---:|---:|---:|---|\n");
    for rep in reports {
        let mut counts: DetMap<GapDiagnosis, usize> = DetMap::new();
        for g in &rep.baseline_only {
            *counts.entry(g.diagnosis).or_insert(0) += 1;
        }
        let breakdown = if counts.is_empty() {
            "none".into()
        } else {
            counts
                .into_iter()
                .map(|(k, v)| format!("{k:?}={v}"))
                .collect::<Vec<_>>()
                .join(", ")
        };
        md.push_str(&format!(
            "| {} | {} | {} | {} | {} |\n",
            rep.baseline_name,
            rep.matched.len(),
            rep.candidate_only.len(),
            rep.baseline_only.len(),
            breakdown
        ));
    }
    md
}
