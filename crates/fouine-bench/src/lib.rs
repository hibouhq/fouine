#![forbid(unsafe_code)]

//! Strictly offline multi-scanner differential benchmarking (`ADR-012`).
//! Zero network imports (`fouine-cache` / `reqwest` are forbidden by `fouine-arch-test`).
//! Explicitly omits any `--anonymize` export per `ADR-012 §5`.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use fouine_core::{ContentDigest, DetMap, DetSet, RepoPath};
use fouine_ir::UnitFacts;
use fouine_rules::normalize_cwe_string;

pub mod holdout;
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

/// Legal/licensing review classification for external comparison tools
/// (`docs/LICENSING-NOTES.md` §1–§4, `ADR-021 §2`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ScannerReviewStatus {
    /// First-party `fouine` binary.
    FirstParty,
    /// Open-source scanner whose engine license file has been reviewed; comparison
    /// remains subject to the stated ruleset, data-feed, corpus, and copyleft caveats.
    ConditionalOpenSource {
        engine_license: &'static str,
        caveat: &'static str,
    },
    /// Explicitly blocked or on hold pending legal/licensing review.
    Blocked { reason: &'static str },
    /// Not present in the review table; treated as not allowed per `LICENSING-NOTES.md` §1 Rule 3.
    Unreviewed,
}

/// Classifies a scanner name for offline benchmarking/comparison (`docs/LICENSING-NOTES.md`).
pub fn scanner_review_status(kind: &str) -> ScannerReviewStatus {
    match kind.to_ascii_lowercase().as_str() {
        "fouine" => ScannerReviewStatus::FirstParty,
        // Permissive tools with verified license files in LICENSING-NOTES.md §3.
        "bandit" => ScannerReviewStatus::ConditionalOpenSource {
            engine_license: "Apache-2.0",
            caveat: "verify pinned revision, ruleset, corpus and publication channel (LICENSING-NOTES.md §3, ADR-021 §2)",
        },
        "betterleaks" => ScannerReviewStatus::ConditionalOpenSource {
            engine_license: "MIT",
            caveat: "verify pinned revision, rules, corpus and attribution (LICENSING-NOTES.md §3, §4)",
        },
        "checkov" => ScannerReviewStatus::ConditionalOpenSource {
            engine_license: "Apache-2.0",
            caveat: "verify pinned revision, checks/plugins, corpus and publication channel (LICENSING-NOTES.md §3, ADR-021 §2)",
        },
        "eslint" => ScannerReviewStatus::ConditionalOpenSource {
            engine_license: "MIT",
            caveat: "verify plugins/rules separately from ESLint engine license (LICENSING-NOTES.md §3)",
        },
        "gitleaks" => ScannerReviewStatus::ConditionalOpenSource {
            engine_license: "MIT",
            caveat: "verify pinned revision, config rules and corpus (LICENSING-NOTES.md §3)",
        },
        "govulncheck" => ScannerReviewStatus::ConditionalOpenSource {
            engine_license: "BSD-3-Clause",
            caveat: "verify vulnerability database terms separately from engine license (LICENSING-NOTES.md §3, §5)",
        },
        "infer" => ScannerReviewStatus::ConditionalOpenSource {
            engine_license: "MIT",
            caveat: "verify pinned revision, corpus and publication channel (LICENSING-NOTES.md §3)",
        },
        "joern" => ScannerReviewStatus::ConditionalOpenSource {
            engine_license: "Apache-2.0",
            caveat: "verify pinned revision, queries and corpus (LICENSING-NOTES.md §3)",
        },
        "kics" => ScannerReviewStatus::ConditionalOpenSource {
            engine_license: "Apache-2.0",
            caveat: "verify pinned revision, queries, corpus and publication channel (LICENSING-NOTES.md §3, ADR-021 §2)",
        },
        "kingfisher" => ScannerReviewStatus::ConditionalOpenSource {
            engine_license: "Apache-2.0",
            caveat: "verify pinned revision, bundled rule licenses and attribution (LICENSING-NOTES.md §3, §4)",
        },
        "pmd" => ScannerReviewStatus::ConditionalOpenSource {
            engine_license: "BSD-style",
            caveat: "verify pinned revision, rulesets and corpus (LICENSING-NOTES.md §3)",
        },
        "sighthound" => ScannerReviewStatus::ConditionalOpenSource {
            engine_license: "MIT",
            caveat: "verify pinned revision, rules and corpus (LICENSING-NOTES.md §3, §4)",
        },
        "staticcheck" => ScannerReviewStatus::ConditionalOpenSource {
            engine_license: "MIT",
            caveat: "verify pinned revision, corpus and publication channel (LICENSING-NOTES.md §3)",
        },
        "tfsec" => ScannerReviewStatus::ConditionalOpenSource {
            engine_license: "MIT",
            caveat: "legacy migration reference only; verify pinned revision and corpus (LICENSING-NOTES.md §3, ADR-021 §1)",
        },
        "trivy" => ScannerReviewStatus::ConditionalOpenSource {
            engine_license: "Apache-2.0",
            caveat: "offline misconfig checks (MIT trivy-checks) only; vulnerability DB feeds have separate terms (LICENSING-NOTES.md §4–§5, ADR-021 §2)",
        },
        // Weak/strong copyleft tools: unmodified offline CLI comparison on cleared OSS corpora only.
        "opengrep" => ScannerReviewStatus::ConditionalOpenSource {
            engine_license: "LGPL-2.1",
            caveat: "engine is LGPL-2.1 only; never use semgrep-rules (proprietary); opengrep-rules carries Commons Clause 1.0 (LICENSING-NOTES.md §3–§4)",
        },
        "spotbugs" => ScannerReviewStatus::ConditionalOpenSource {
            engine_license: "LGPL-2.1",
            caveat: "LGPL-2.1 unmodified CLI comparison on cleared OSS corpora only; verify plugins separately (LICENSING-NOTES.md §3)",
        },
        "findsecbugs" => ScannerReviewStatus::ConditionalOpenSource {
            engine_license: "LGPL-3.0",
            caveat: "LGPL-3.0 unmodified plugin comparison only; never copy detectors into Apache-2.0 packs (LICENSING-NOTES.md §3–§4)",
        },
        "hadolint" => ScannerReviewStatus::ConditionalOpenSource {
            engine_license: "GPL-3.0",
            caveat: "GPL-3.0 unmodified CLI comparison on cleared OSS corpora only; never copy rules or messages into Apache-2.0 packs (LICENSING-NOTES.md §3, ADR-021 §2)",
        },
        "shellcheck" => ScannerReviewStatus::ConditionalOpenSource {
            engine_license: "GPL-3.0",
            caveat: "GPL-3.0 unmodified CLI comparison on cleared OSS corpora only; never copy rules or messages into Apache-2.0 packs (LICENSING-NOTES.md §3, ADR-021 §2)",
        },
        "cppcheck" => ScannerReviewStatus::ConditionalOpenSource {
            engine_license: "GPL-3.0",
            caveat: "GPL-3.0 unmodified CLI comparison on cleared OSS corpora only; never copy rules or messages into Apache-2.0 packs (LICENSING-NOTES.md §3)",
        },
        "trufflehog" => ScannerReviewStatus::ConditionalOpenSource {
            engine_license: "AGPL-3.0",
            caveat: "AGPL-3.0 unmodified CLI comparison on cleared OSS corpora only; never copy detectors or code into Apache-2.0 packs (LICENSING-NOTES.md §3)",
        },
        // Blocked / on hold tools.
        "tflint" => ScannerReviewStatus::Blocked {
            reason: "on hold: TFLint documents BUSL-1.1 files in its executable; excluded from automated comparisons pending rights review (ADR-021 §2)",
        },
        "gosec" | "flawfinder" => ScannerReviewStatus::Blocked {
            reason: "on hold: license text not yet verified from the repository license file (LICENSING-NOTES.md §3)",
        },
        "grype" | "osv-scanner" => ScannerReviewStatus::Blocked {
            reason: "on hold: vulnerability database feeds carry separate unverified/restricted terms and belong to the separate future artifact scanner (LICENSING-NOTES.md §5)",
        },
        "semgrep" | "semgrep-pro" | "snyk" | "sonarqube" | "sonar" | "checkmarx" | "veracode"
        | "mend" | "fortify" | "prisma" | "anchore-enterprise" | "blackduck" | "coverity"
        | "codacy" | "datadog" | "deepsource" | "endor" | "fossa" | "klocwork" | "sysdig"
        | "tenable" | "brakeman" | "bearer" | "codeql" => ScannerReviewStatus::Blocked {
            reason: "blocked: commercial, source-available, or restricted terms prohibit or limit competitive benchmarking (LICENSING-NOTES.md §2–§3)",
        },
        _ => ScannerReviewStatus::Unreviewed,
    }
}

/// Fail-closed gate for `fouine bench compare` and `fouine bench run`.
/// Returns `Ok(None)` for `fouine`, `Ok(Some(caveat))` for conditionally reviewed OSS tools,
/// and `Err(reason)` for blocked or unreviewed scanners (`ADR-021 §2`, `LICENSING-NOTES.md`).
pub fn validate_comparison_scanner(kind: &str) -> Result<Option<&'static str>, String> {
    match scanner_review_status(kind) {
        ScannerReviewStatus::FirstParty => Ok(None),
        ScannerReviewStatus::ConditionalOpenSource { caveat, .. } => Ok(Some(caveat)),
        ScannerReviewStatus::Blocked { reason } => {
            Err(format!("comparison with `{kind}` is disabled: {reason}"))
        }
        ScannerReviewStatus::Unreviewed => Err(format!(
            "comparison with `{kind}` is disabled: not on the reviewed open-source scanner list (LICENSING-NOTES.md §1 Rule 3)"
        )),
    }
}

/// True when `kind` is first-party or conditionally reviewed for offline OSS comparison.
/// Callers running comparisons must use [`validate_comparison_scanner`] to fail closed and
/// surface engine/ruleset/copyleft caveats.
pub fn is_reviewed_open_source_scanner(kind: &str) -> bool {
    matches!(
        scanner_review_status(kind),
        ScannerReviewStatus::FirstParty | ScannerReviewStatus::ConditionalOpenSource { .. }
    )
}

/// Provenance and legal approval record required before running optional OSS comparisons
/// (`ADR-021 §2`, `docs/LICENSING-NOTES.md`).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ComparisonApprovalRecord {
    pub tool: String,
    pub version: String,
    pub binary_sha256: String,
    pub engine_license: String,
    pub checks_or_rules_license: String,
    pub corpus_license: String,
    pub reviewer: String,
    pub permitted_channels: Vec<String>,
}

impl ComparisonApprovalRecord {
    pub fn validate(&self) -> Result<(), String> {
        validate_comparison_scanner(&self.tool)?;
        for (field, val) in [
            ("version", self.version.as_str()),
            ("engine_license", self.engine_license.as_str()),
            (
                "checks_or_rules_license",
                self.checks_or_rules_license.as_str(),
            ),
            ("corpus_license", self.corpus_license.as_str()),
            ("reviewer", self.reviewer.as_str()),
        ] {
            if val.trim().is_empty() {
                return Err(format!("comparison approval missing `{field}`"));
            }
        }
        let sha = self.binary_sha256.trim();
        if sha.len() != 64 || !sha.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(
                "comparison approval `binary_sha256` must be a 64-char hex SHA-256 digest".into(),
            );
        }
        if self.permitted_channels.is_empty()
            || self.permitted_channels.iter().any(|c| c.trim().is_empty())
        {
            return Err("comparison approval must declare non-empty `permitted_channels`".into());
        }
        let rules_lic = self.checks_or_rules_license.to_ascii_lowercase();
        let eng_lic = self.engine_license.to_ascii_lowercase();
        for forbidden in ["semgrep-rules", "busl-1.1", "ssalv1", "elv2", "elastic-2.0"] {
            if rules_lic.contains(forbidden) || eng_lic.contains(forbidden) {
                return Err(format!(
                    "comparison approval rejected restricted license `{forbidden}`"
                ));
            }
        }
        Ok(())
    }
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

/// Label assigned during frozen holdout validation (`ADR-021 §4.3`).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HoldoutLabel {
    Positive,
    Safe,
    Unknown,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct HoldoutCase {
    pub family: String,
    pub target: String,
    pub rule_id: String,
    pub label: HoldoutLabel,
    pub critical: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct HoldoutOutcome {
    pub detected: bool,
    pub skipped_or_timed_out: bool,
    pub duplicate_count: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub struct ConfidenceInterval {
    pub low: f64,
    pub high: f64,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct FamilyHoldoutMetrics {
    pub family: String,
    pub true_positives: usize,
    pub false_positives: usize,
    pub false_negatives: usize,
    pub true_negatives: usize,
    pub critical_misses: usize,
    pub skipped_or_timed_out: usize,
    pub unknowns: usize,
    pub duplicates: usize,
    pub precision: f64,
    pub recall: f64,
    pub fp_per_1000_safe: f64,
    pub recall_ci_95: ConfidenceInterval,
    pub precision_ci_95: ConfidenceInterval,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct HoldoutScorecard {
    pub families: Vec<FamilyHoldoutMetrics>,
    pub overall: FamilyHoldoutMetrics,
}

fn wilson_ci_95(successes: usize, total: usize) -> ConfidenceInterval {
    if total == 0 {
        return ConfidenceInterval {
            low: 0.0,
            high: 0.0,
        };
    }
    let z = 1.959_963_984_540_054_f64;
    let n = total as f64;
    let p = (successes as f64) / n;
    let z2 = z * z;
    let denom = 1.0 + z2 / n;
    let center = (p + z2 / (2.0 * n)) / denom;
    let half = (z * ((p * (1.0 - p) + z2 / (4.0 * n)) / n).sqrt()) / denom;
    ConfidenceInterval {
        low: (center - half).clamp(0.0, 1.0),
        high: (center + half).clamp(0.0, 1.0),
    }
}

#[derive(Default)]
struct HoldoutAcc {
    tp: usize,
    fp: usize,
    fn_count: usize,
    tn: usize,
    crit_miss: usize,
    skipped: usize,
    unknowns: usize,
    dups: usize,
}

fn finalize_metrics(family: String, a: HoldoutAcc) -> FamilyHoldoutMetrics {
    let prec_denom = a.tp + a.fp;
    let rec_denom = a.tp + a.fn_count;
    let safe_denom = a.fp + a.tn;
    FamilyHoldoutMetrics {
        family,
        true_positives: a.tp,
        false_positives: a.fp,
        false_negatives: a.fn_count,
        true_negatives: a.tn,
        critical_misses: a.crit_miss,
        skipped_or_timed_out: a.skipped,
        unknowns: a.unknowns,
        duplicates: a.dups,
        precision: if prec_denom == 0 {
            0.0
        } else {
            a.tp as f64 / prec_denom as f64
        },
        recall: if rec_denom == 0 {
            0.0
        } else {
            a.tp as f64 / rec_denom as f64
        },
        fp_per_1000_safe: if safe_denom == 0 {
            0.0
        } else {
            (a.fp as f64 * 1000.0) / safe_denom as f64
        },
        recall_ci_95: wilson_ci_95(a.tp, rec_denom),
        precision_ci_95: wilson_ci_95(a.tp, prec_denom),
    }
}

/// Evaluates frozen holdout labels per repository family (`ADR-021 §4.3`).
/// Counts missed labeled positives in end-to-end recall even when the input was skipped
/// or timed out, and tracks unknowns, skipped inputs, duplicates, and critical misses separately.
pub fn evaluate_holdout_suite(cases: &[(HoldoutCase, HoldoutOutcome)]) -> HoldoutScorecard {
    let mut by_fam: DetMap<String, HoldoutAcc> = DetMap::new();
    let mut tot = HoldoutAcc::default();
    for (c, o) in cases {
        let fam = by_fam.entry(c.family.clone()).or_default();
        fam.dups += o.duplicate_count;
        tot.dups += o.duplicate_count;
        if o.skipped_or_timed_out {
            fam.skipped += 1;
            tot.skipped += 1;
        }
        match c.label {
            HoldoutLabel::Positive => {
                if !o.skipped_or_timed_out && o.detected {
                    fam.tp += 1;
                    tot.tp += 1;
                } else {
                    // Missed positives count against end-to-end recall even on skipped inputs.
                    fam.fn_count += 1;
                    tot.fn_count += 1;
                    if c.critical {
                        fam.crit_miss += 1;
                        tot.crit_miss += 1;
                    }
                }
            }
            HoldoutLabel::Safe => {
                if !o.skipped_or_timed_out && o.detected {
                    fam.fp += 1;
                    tot.fp += 1;
                } else if !o.skipped_or_timed_out {
                    fam.tn += 1;
                    tot.tn += 1;
                }
            }
            HoldoutLabel::Unknown => {
                fam.unknowns += 1;
                tot.unknowns += 1;
            }
        }
    }
    let families = by_fam
        .into_iter()
        .map(|(name, a)| finalize_metrics(name, a))
        .collect();
    let overall = finalize_metrics("overall".into(), tot);
    HoldoutScorecard { families, overall }
}

/// Inputs for verifying identical runtime `.rpack` digests with vs without isolated test
/// fixtures and checking the 5% parity and 10% release p95/RSS regression budgets
/// (`ADR-019 §6`, `ADR-021 §4`).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RuntimeParityBudgetInput {
    pub runtime_digest_without_tests: ContentDigest,
    pub runtime_digest_with_tests: ContentDigest,
    pub median_ns_without_tests: u64,
    pub median_ns_with_tests: u64,
    pub baseline_p95_ns: Option<u64>,
    pub candidate_p95_ns: Option<u64>,
    pub baseline_peak_rss_bytes: Option<u64>,
    pub candidate_peak_rss_bytes: Option<u64>,
}

/// Result of [`evaluate_runtime_parity_and_budget`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RuntimeParityBudgetReport {
    pub digests_identical: bool,
    pub runtime_delta_pct: f64,
    pub p95_delta_pct: Option<f64>,
    pub rss_delta_pct: Option<f64>,
    pub within_parity_budget: bool,
    pub investigate_release_regression: bool,
    pub diagnostics: Vec<String>,
}

fn relative_regression_pct(baseline: u64, candidate: u64) -> f64 {
    let base = baseline.max(1) as f64;
    ((candidate as f64 - baseline as f64) / base) * 100.0
}

/// Compares runtime `.rpack` digests compiled/packaged with and without isolated test
/// fixtures against the 5% runtime parity regression budget and the 10% release p95/RSS
/// investigation threshold.
pub fn evaluate_runtime_parity_and_budget(
    input: &RuntimeParityBudgetInput,
) -> RuntimeParityBudgetReport {
    const PARITY_BUDGET_PCT: f64 = 5.0;
    const RELEASE_INVESTIGATION_PCT: f64 = 10.0;

    let digests_identical = input.runtime_digest_without_tests == input.runtime_digest_with_tests;
    let runtime_delta_pct =
        relative_regression_pct(input.median_ns_without_tests, input.median_ns_with_tests);
    let p95_delta_pct = input
        .baseline_p95_ns
        .zip(input.candidate_p95_ns)
        .map(|(b, c)| relative_regression_pct(b, c));
    let rss_delta_pct = input
        .baseline_peak_rss_bytes
        .zip(input.candidate_peak_rss_bytes)
        .map(|(b, c)| relative_regression_pct(b, c));

    let mut diagnostics = Vec::new();
    if !digests_identical {
        diagnostics.push(format!(
            "runtime digest mismatch: without_tests={} vs with_tests={}",
            input.runtime_digest_without_tests.to_hex(),
            input.runtime_digest_with_tests.to_hex()
        ));
    }
    let within_parity_budget = digests_identical && runtime_delta_pct <= PARITY_BUDGET_PCT;
    if runtime_delta_pct > PARITY_BUDGET_PCT {
        diagnostics.push(format!(
            "runtime parity delta {runtime_delta_pct:.2}% exceeds {PARITY_BUDGET_PCT:.1}% budget"
        ));
    }

    let mut investigate_release_regression = false;
    if let Some(p95) = p95_delta_pct
        && p95 > RELEASE_INVESTIGATION_PCT
    {
        investigate_release_regression = true;
        diagnostics.push(format!(
            "release p95 latency regression {p95:.2}% exceeds {RELEASE_INVESTIGATION_PCT:.1}% investigation threshold"
        ));
    }
    if let Some(rss) = rss_delta_pct
        && rss > RELEASE_INVESTIGATION_PCT
    {
        investigate_release_regression = true;
        diagnostics.push(format!(
            "release peak RSS regression {rss:.2}% exceeds {RELEASE_INVESTIGATION_PCT:.1}% investigation threshold"
        ));
    }

    RuntimeParityBudgetReport {
        digests_identical,
        runtime_delta_pct,
        p95_delta_pct,
        rss_delta_pct,
        within_parity_budget,
        investigate_release_regression,
        diagnostics,
    }
}

/// Per-rule provenance record audited under `ADR-013` / `ADR-021 §2`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RuleProvenanceRecord {
    pub rule_id: String,
    pub source_file: String,
    pub license: String,
    pub origin: String,
    pub attribution_ref: Option<String>,
}

/// Benchmark corpus provenance record audited under `ADR-021 §2`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CorpusProvenanceRecord {
    pub corpus_id: String,
    pub license: String,
    pub source_revision: String,
    pub archive_sha256: String,
    pub clean_room_or_redacted_secrets: bool,
}

/// Summary returned by [`audit_provenance_manifest`].
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ProvenanceAuditSummary {
    pub rules_audited: usize,
    pub corpora_audited: usize,
    pub tool_approvals_audited: usize,
}

fn is_valid_sha256_hex(raw: &str) -> bool {
    let trimmed = raw.trim();
    trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Audits per-rule, benchmark corpus, and comparison tool-version provenance records.
/// Fails closed on forbidden/copyleft rule origins, missing attribution/digests, or
/// unapproved/on-hold comparison tools (including `tflint`, `gosec`, and `flawfinder`).
pub fn audit_provenance_manifest(
    expected_rule_ids: &DetSet<String>,
    rules: &[RuleProvenanceRecord],
    corpora: &[CorpusProvenanceRecord],
    tools: &[ComparisonApprovalRecord],
) -> Result<ProvenanceAuditSummary, Vec<String>> {
    let mut errors = Vec::new();
    let mut seen_rules = DetSet::new();
    const FORBIDDEN_RULE_ORIGINS: &[&str] = &[
        "semgrep-rules",
        "opengrep-rules",
        "hadolint",
        "shellcheck",
        "cppcheck",
        "spotbugs",
        "findsecbugs",
        "trufflehog",
        "busl-1.1",
        "ssalv1",
        "commons-clause",
        "gpl-",
        "agpl-",
        "lgpl-",
    ];

    for rec in rules {
        if rec.rule_id.trim().is_empty() {
            errors.push("rule provenance record has empty rule_id".into());
            continue;
        }
        if !seen_rules.insert(rec.rule_id.clone()) {
            errors.push(format!(
                "duplicate rule provenance record `{}`",
                rec.rule_id
            ));
        }
        if rec.source_file.trim().is_empty() {
            errors.push(format!("rule `{}` missing source_file", rec.rule_id));
        }
        if rec.license.trim().is_empty() {
            errors.push(format!("rule `{}` missing license", rec.rule_id));
        }
        if rec.origin.trim().is_empty() {
            errors.push(format!("rule `{}` missing origin", rec.rule_id));
        }
        let lic_l = rec.license.to_ascii_lowercase();
        let origin_l = rec.origin.to_ascii_lowercase();
        for forbidden in FORBIDDEN_RULE_ORIGINS {
            if lic_l.contains(forbidden) || origin_l.contains(forbidden) {
                errors.push(format!(
                    "rule `{}` rejected restricted/copyleft provenance `{forbidden}`",
                    rec.rule_id
                ));
            }
        }
        if !origin_l.contains("first-party")
            && !origin_l.contains("clean-room")
            && rec
                .attribution_ref
                .as_deref()
                .is_none_or(|a| a.trim().is_empty())
        {
            errors.push(format!(
                "rule `{}` with external origin `{}` requires attribution_ref",
                rec.rule_id, rec.origin
            ));
        }
    }

    for expected in expected_rule_ids {
        if !seen_rules.contains(expected) {
            errors.push(format!("missing provenance record for rule `{expected}`"));
        }
    }
    for seen in &seen_rules {
        if !expected_rule_ids.contains(seen) {
            errors.push(format!(
                "unexpected provenance record for unknown rule `{seen}`"
            ));
        }
    }

    let mut seen_corpora = DetSet::new();
    for corp in corpora {
        if corp.corpus_id.trim().is_empty() {
            errors.push("corpus provenance record has empty corpus_id".into());
            continue;
        }
        if !seen_corpora.insert(corp.corpus_id.clone()) {
            errors.push(format!(
                "duplicate corpus provenance record `{}`",
                corp.corpus_id
            ));
        }
        if corp.license.trim().is_empty() {
            errors.push(format!("corpus `{}` missing license", corp.corpus_id));
        }
        if corp.source_revision.trim().is_empty() {
            errors.push(format!(
                "corpus `{}` missing source_revision",
                corp.corpus_id
            ));
        }
        if !is_valid_sha256_hex(&corp.archive_sha256) {
            errors.push(format!(
                "corpus `{}` archive_sha256 must be a 64-char hex SHA-256 digest",
                corp.corpus_id
            ));
        }
        if !corp.clean_room_or_redacted_secrets {
            errors.push(format!(
                "corpus `{}` must confirm clean_room_or_redacted_secrets",
                corp.corpus_id
            ));
        }
        let lic_l = corp.license.to_ascii_lowercase();
        for forbidden in ["busl-1.1", "ssalv1", "proprietary", "unknown"] {
            if lic_l.contains(forbidden) {
                errors.push(format!(
                    "corpus `{}` rejected restricted/unverified license `{forbidden}`",
                    corp.corpus_id
                ));
            }
        }
    }

    for tool in tools {
        if let Err(err) = tool.validate() {
            errors.push(format!("tool `{}`: {err}", tool.tool));
        }
    }

    if errors.is_empty() {
        Ok(ProvenanceAuditSummary {
            rules_audited: rules.len(),
            corpora_audited: corpora.len(),
            tool_approvals_audited: tools.len(),
        })
    } else {
        Err(errors)
    }
}
