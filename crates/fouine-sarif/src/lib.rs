#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};

use fouine_core::{ContentDigest, DetMap, DetSet, RepoPath, SkipReason};
use fouine_taint::{Concern, Finding, FindingDependencies};

const SARIF_SCHEMA: &str = "https://json.schemastore.org/sarif-2.1.0.json";

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SarifLog {
    #[serde(rename = "$schema")]
    pub schema: &'static str,
    pub version: &'static str,
    pub runs: Vec<Run>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Run {
    pub tool: Tool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub taxonomies: Vec<TaxonomyComponent>,
    pub results: Vec<ResultRecord>,
    pub invocations: Vec<Invocation>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub properties: Option<RunProperties>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RunProperties {
    pub hibou_coverage: HibouCoverage,
}

/// Machine-verifiable coverage manifest (`ADR-010 §4.2`, Hibou `ADR-036`).
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HibouCoverage {
    pub mode: String,
    pub effective_scope: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub base_commit_sha: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub base_manifest_digest: Option<String>,
    pub rulepack_digest: String,
    pub total_units: usize,
    pub recomputed_units: usize,
    pub recomputed_sccs: usize,
    pub early_cutoff_hits: usize,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub excluded_paths: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub target_paths: Vec<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RulepackProvenance {
    #[serde(rename = "ref")]
    pub pack_ref: String,
    pub version: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    pub blake3: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Tool {
    pub driver: Driver,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Driver {
    pub name: &'static str,
    pub semantic_version: String,
    pub rules: Vec<ReportingDescriptor>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub properties: Option<DriverProperties>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DriverProperties {
    pub engine_blake3: String,
    pub rulepack_blake3: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub rulepacks: Vec<RulepackProvenance>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TaxonomyComponent {
    pub name: &'static str,
    pub taxa: Vec<TaxonDescriptor>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TaxonDescriptor {
    pub id: String,
    pub name: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReportingDescriptor {
    pub id: String,
    pub name: String,
    pub short_description: Message,
    pub default_configuration: ReportingConfiguration,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub relationships: Vec<ReportingDescriptorRelationship>,
    pub properties: RuleProperties,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReportingConfiguration {
    pub level: &'static str,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReportingDescriptorRelationship {
    pub target: ReportingDescriptorReference,
    pub kinds: Vec<&'static str>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReportingDescriptorReference {
    pub id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tool_component: Option<ToolComponentReference>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ToolComponentReference {
    pub name: &'static str,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RuleProperties {
    pub tags: Vec<String>,
    pub fouine_concern: Concern,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fouine_tags: Vec<String>,
    #[serde(rename = "security-severity", skip_serializing_if = "Option::is_none")]
    pub security_severity: Option<&'static str>,
    pub precision: &'static str,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Invocation {
    pub execution_successful: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub tool_execution_notifications: Vec<Notification>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Notification {
    pub descriptor: ReportingDescriptorReference,
    pub level: &'static str,
    pub message: Message,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub locations: Vec<Location>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ResultProperties {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fouine_dependencies: Option<FindingDependencies>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ResultRecord {
    pub rule_id: String,
    pub rule_index: usize,
    pub level: &'static str,
    pub message: Message,
    pub locations: Vec<Location>,
    pub fingerprints: DetMap<String, String>,
    #[serde(skip_serializing_if = "DetMap::is_empty")]
    pub partial_fingerprints: DetMap<String, String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub code_flows: Vec<CodeFlow>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub suppressions: Vec<Suppression>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub properties: Option<ResultProperties>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Suppression {
    pub kind: &'static str,
    pub status: &'static str,
    pub justification: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CodeFlow {
    pub thread_flows: Vec<ThreadFlow>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ThreadFlow {
    pub locations: Vec<ThreadFlowLocation>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ThreadFlowLocation {
    pub location: ThreadFlowInnerLocation,
    pub nesting_level: u32,
    pub kinds: Vec<&'static str>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ThreadFlowInnerLocation {
    pub physical_location: PhysicalLocation,
    pub message: Message,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Location {
    pub physical_location: PhysicalLocation,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PhysicalLocation {
    pub artifact_location: ArtifactLocation,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub region: Option<Region>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ArtifactLocation {
    pub uri: String,
    pub uri_base_id: &'static str,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Region {
    pub start_line: u32,
    pub start_column: u32,
    pub end_line: u32,
    pub end_column: u32,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct Message {
    pub text: String,
}

/// Structured notification input for `SarifLog::from_scan`.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
pub enum ScanNotification {
    FileSkipped {
        path: RepoPath,
        reason: SkipReason,
        detail: String,
    },
    BoundaryUnresolved {
        descriptor_id: String,
        path: RepoPath,
        detail: String,
    },
    ConfigError {
        descriptor_id: String,
        detail: String,
    },
    /// Non-degrading informational notice (`level: "note"`, `ADR-010 §4.2`), e.g.
    /// `fouine.info.managed_config_ignored` or `fouine.info.rule_id_collision`.
    Info {
        descriptor_id: String,
        detail: String,
    },
}

pub struct SarifBuildInput<'a> {
    pub engine_version: &'a str,
    pub engine_digest: ContentDigest,
    pub rulepack_digest: ContentDigest,
    pub rulepacks: &'a [RulepackProvenance],
    pub findings: &'a [Finding],
    pub notifications: &'a [ScanNotification],
    pub coverage: HibouCoverage,
    pub execution_successful: bool,
}

impl SarifLog {
    pub fn empty(engine_version: impl Into<String>) -> Self {
        Self {
            schema: SARIF_SCHEMA,
            version: "2.1.0",
            runs: vec![Run {
                tool: Tool {
                    driver: Driver {
                        name: "fouine",
                        semantic_version: engine_version.into(),
                        rules: Vec::new(),
                        properties: None,
                    },
                },
                taxonomies: Vec::new(),
                results: Vec::new(),
                invocations: vec![Invocation {
                    execution_successful: true,
                    tool_execution_notifications: Vec::new(),
                }],
                properties: None,
            }],
        }
    }

    /// Builds a canonical, byte-deterministic `ADR-010` SARIF 2.1.0 document.
    /// Attaches optional author secondary tags (`properties.fouineTags`, `ADR-020 §1.1`)
    /// onto matching SARIF rule descriptors without mixing them into SARIF `tags`.
    pub fn attach_rule_tags(&mut self, tags_by_rule: &DetMap<String, Vec<String>>) {
        if tags_by_rule.is_empty() {
            return;
        }
        for run in &mut self.runs {
            for rule in &mut run.tool.driver.rules {
                if let Some(tags) = tags_by_rule.get(&rule.id) {
                    rule.properties.fouine_tags = tags.clone();
                }
            }
        }
    }

    pub fn from_scan(input: &SarifBuildInput<'_>) -> Self {
        let mut sorted_findings = input.findings.to_vec();
        sorted_findings.sort();

        // Collect unique rules and CWE taxa in deterministic order.
        let mut rule_map = DetMap::new();
        let mut all_cwes: DetSet<u32> = DetSet::new();
        for f in &sorted_findings {
            rule_map.entry(f.rule_id.as_str()).or_insert(f);
        }

        let mut rules: Vec<ReportingDescriptor> = Vec::with_capacity(rule_map.len());
        let mut rule_indices: DetMap<String, usize> = DetMap::new();

        for (idx, (key, f)) in rule_map.into_iter().enumerate() {
            let id = key.to_owned();
            let name = f.rule_name.clone();
            let sev = f.severity;
            let short_desc = f.message.clone();
            let security = f.concern == Concern::Security;
            let mut cwes = if security {
                f.cwe_ids.clone()
            } else {
                Vec::new()
            };
            all_cwes.extend(cwes.iter().copied());
            cwes.sort_unstable();
            cwes.dedup();
            rule_indices.insert(id.clone(), idx);

            let mut tags = vec![f.concern.as_str().to_string()];
            let mut relationships = Vec::with_capacity(cwes.len());
            for cwe in &cwes {
                tags.push(format!("external/cwe/cwe-{cwe}"));
                tags.push(format!("CWE-{cwe}"));
                relationships.push(ReportingDescriptorRelationship {
                    target: ReportingDescriptorReference {
                        id: cwe.to_string(),
                        tool_component: Some(ToolComponentReference { name: "CWE" }),
                    },
                    kinds: vec!["superset"],
                });
            }

            rules.push(ReportingDescriptor {
                id,
                name,
                short_description: Message { text: short_desc },
                default_configuration: ReportingConfiguration {
                    level: sev.sarif_level(),
                },
                relationships,
                properties: RuleProperties {
                    tags,
                    fouine_concern: f.concern,
                    fouine_tags: Vec::new(),
                    security_severity: security.then(|| sev.security_severity()),
                    precision: "high",
                },
            });
        }

        let taxonomies = if all_cwes.is_empty() {
            Vec::new()
        } else {
            vec![TaxonomyComponent {
                name: "CWE",
                taxa: all_cwes
                    .into_iter()
                    .map(|cwe| TaxonDescriptor {
                        id: cwe.to_string(),
                        name: format!("CWE-{cwe}"),
                    })
                    .collect(),
            }]
        };

        let mut results = Vec::with_capacity(sorted_findings.len());
        for f in &sorted_findings {
            let mut fingerprints = DetMap::new();
            fingerprints.insert("matchBasedId/v1".into(), f.match_based_id.clone());

            let mut partial_fingerprints = DetMap::new();
            if let Some(ref flow_hash) = f.flow_hash {
                partial_fingerprints.insert("hibou/flowHash/v1".into(), flow_hash.clone());
            }

            let code_flows = if f.code_flow.is_empty() {
                Vec::new()
            } else {
                vec![CodeFlow {
                    thread_flows: vec![ThreadFlow {
                        locations: f
                            .code_flow
                            .iter()
                            .map(|step| ThreadFlowLocation {
                                location: ThreadFlowInnerLocation {
                                    physical_location: PhysicalLocation {
                                        artifact_location: ArtifactLocation {
                                            uri: step.path.as_str().to_string(),
                                            uri_base_id: "%SRCROOT%",
                                        },
                                        region: Some(Region {
                                            start_line: step.region.start_line,
                                            start_column: step.region.start_column,
                                            end_line: step.region.end_line,
                                            end_column: step.region.end_column,
                                        }),
                                    },
                                    message: Message {
                                        text: step.message.clone(),
                                    },
                                },
                                nesting_level: step.nesting_level,
                                kinds: vec![step.kind.as_str()],
                            })
                            .collect(),
                    }],
                }]
            };

            let suppressions = match &f.suppression {
                Some(sup) => vec![Suppression {
                    kind: if sup.external { "external" } else { "inSource" },
                    status: "accepted",
                    justification: sup.justification.clone(),
                }],
                None => Vec::new(),
            };

            results.push(ResultRecord {
                rule_id: f.rule_id.as_str().to_string(),
                rule_index: rule_indices[f.rule_id.as_str()],
                level: f.severity.sarif_level(),
                message: Message {
                    text: f.message.clone(),
                },
                locations: vec![Location {
                    physical_location: PhysicalLocation {
                        artifact_location: ArtifactLocation {
                            uri: f.path.as_str().to_string(),
                            uri_base_id: "%SRCROOT%",
                        },
                        region: Some(Region {
                            start_line: f.region.start_line,
                            start_column: f.region.start_column,
                            end_line: f.region.end_line,
                            end_column: f.region.end_column,
                        }),
                    },
                }],
                fingerprints,
                partial_fingerprints,
                code_flows,
                suppressions,
                properties: f.dependencies.clone().map(|d| ResultProperties {
                    fouine_dependencies: Some(d),
                }),
            });
        }

        let mut sorted_notifs = input.notifications.to_vec();
        sorted_notifs.sort();
        sorted_notifs.dedup();

        let tool_execution_notifications = sorted_notifs
            .into_iter()
            .map(|n| match n {
                ScanNotification::FileSkipped {
                    path,
                    reason,
                    detail,
                } => Notification {
                    descriptor: ReportingDescriptorReference {
                        id: reason.sarif_descriptor_id().into(),
                        tool_component: None,
                    },
                    level: "warning",
                    message: Message { text: detail },
                    locations: vec![Location {
                        physical_location: PhysicalLocation {
                            artifact_location: ArtifactLocation {
                                uri: path.as_str().to_string(),
                                uri_base_id: "%SRCROOT%",
                            },
                            region: None,
                        },
                    }],
                },
                ScanNotification::BoundaryUnresolved {
                    descriptor_id,
                    path,
                    detail,
                } => Notification {
                    descriptor: ReportingDescriptorReference {
                        id: descriptor_id,
                        tool_component: None,
                    },
                    level: "note",
                    message: Message { text: detail },
                    locations: if path.as_str() == "<workspace>" {
                        Vec::new()
                    } else {
                        vec![Location {
                            physical_location: PhysicalLocation {
                                artifact_location: ArtifactLocation {
                                    uri: path.as_str().to_string(),
                                    uri_base_id: "%SRCROOT%",
                                },
                                region: None,
                            },
                        }]
                    },
                },
                ScanNotification::ConfigError {
                    descriptor_id,
                    detail,
                } => Notification {
                    descriptor: ReportingDescriptorReference {
                        id: descriptor_id,
                        tool_component: None,
                    },
                    level: "error",
                    message: Message { text: detail },
                    locations: Vec::new(),
                },
                ScanNotification::Info {
                    descriptor_id,
                    detail,
                } => Notification {
                    descriptor: ReportingDescriptorReference {
                        id: descriptor_id,
                        tool_component: None,
                    },
                    level: "note",
                    message: Message { text: detail },
                    locations: Vec::new(),
                },
            })
            .collect();

        Self {
            schema: SARIF_SCHEMA,
            version: "2.1.0",
            runs: vec![Run {
                tool: Tool {
                    driver: Driver {
                        name: "fouine",
                        semantic_version: input.engine_version.to_string(),
                        rules,
                        properties: Some(DriverProperties {
                            engine_blake3: format!("blake3:{}", input.engine_digest.to_hex()),
                            rulepack_blake3: format!("blake3:{}", input.rulepack_digest.to_hex()),
                            rulepacks: input.rulepacks.to_vec(),
                        }),
                    },
                },
                taxonomies,
                results,
                invocations: vec![Invocation {
                    execution_successful: input.execution_successful,
                    tool_execution_notifications,
                }],
                properties: Some(RunProperties {
                    hibou_coverage: input.coverage.clone(),
                }),
            }],
        }
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>, serde_json::Error> {
        serde_json::to_vec(self)
    }

    pub fn to_pretty_bytes(&self) -> Result<Vec<u8>, serde_json::Error> {
        serde_json::to_vec_pretty(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fouine_core::{RuleId, SpanRegion};
    use fouine_taint::{CodeFlowStep, CodeFlowStepKind, FindingSeverity, InSourceSuppression};

    #[test]
    fn emits_complete_adr_010_sarif_with_cwes_codeflows_and_suppressions() {
        let finding = Finding {
            rule_id: RuleId::new("H-JAVA-001"),
            rule_name: "jdbc-sqli-concat".into(),
            concern: Concern::Security,
            cwe_ids: vec![89],
            severity: FindingSeverity::Error,
            message: "Untrusted SQL query".into(),
            path: RepoPath::new("src/Dao.java").unwrap(),
            region: SpanRegion {
                start_line: 42,
                start_column: 9,
                end_line: 42,
                end_column: 35,
            },
            match_based_id: "abcd".into(),
            flow_hash: Some("ef01".into()),
            code_flow: vec![
                CodeFlowStep {
                    path: RepoPath::new("src/Controller.java").unwrap(),
                    region: SpanRegion {
                        start_line: 10,
                        start_column: 5,
                        end_line: 10,
                        end_column: 25,
                    },
                    message: "HTTP source".into(),
                    nesting_level: 0,
                    kind: CodeFlowStepKind::Source,
                },
                CodeFlowStep {
                    path: RepoPath::new("src/Dao.java").unwrap(),
                    region: SpanRegion {
                        start_line: 42,
                        start_column: 9,
                        end_line: 42,
                        end_column: 35,
                    },
                    message: "SQL sink".into(),
                    nesting_level: 1,
                    kind: CodeFlowStepKind::Sink,
                },
            ],
            suppression: Some(InSourceSuppression::in_source(
                "table name from compile-time enum",
            )),
            dependencies: None,
        };

        let log = SarifLog::from_scan(&SarifBuildInput {
            engine_version: "0.1.0",
            engine_digest: ContentDigest::zero(),
            rulepack_digest: ContentDigest::zero(),
            rulepacks: &[RulepackProvenance {
                pack_ref: "embedded".into(),
                version: "0.1.0".into(),
                sha256: None,
                blake3: format!("blake3:{}", ContentDigest::zero().to_hex()),
            }],
            findings: &[finding],
            notifications: &[
                ScanNotification::FileSkipped {
                    path: RepoPath::new("src/Huge.java").unwrap(),
                    reason: SkipReason::ResourceLimit,
                    detail: "memory/fuel limit reached".into(),
                },
                ScanNotification::Info {
                    descriptor_id: "fouine.info.managed_config_ignored".into(),
                    detail: "ignored repo .fouine.yaml policy under --managed".into(),
                },
            ],
            coverage: HibouCoverage {
                mode: "incremental-equivalent".into(),
                effective_scope: "full".into(),
                base_commit_sha: None,
                base_manifest_digest: None,
                rulepack_digest: format!("blake3:{}", ContentDigest::zero().to_hex()),
                total_units: 2,
                recomputed_units: 1,
                recomputed_sccs: 1,
                early_cutoff_hits: 1,
                excluded_paths: vec!["vendor/**".into()],
                target_paths: Vec::new(),
            },
            execution_successful: true,
        });

        let json: serde_json::Value = serde_json::from_slice(&log.to_bytes().unwrap()).unwrap();
        assert_eq!(json["runs"][0]["taxonomies"][0]["name"], "CWE");
        assert_eq!(json["runs"][0]["taxonomies"][0]["taxa"][0]["id"], "89");
        assert_eq!(
            json["runs"][0]["results"][0]["suppressions"][0]["justification"],
            "table name from compile-time enum"
        );
        assert_eq!(
            json["runs"][0]["results"][0]["fingerprints"]["matchBasedId/v1"],
            "abcd"
        );
        assert_eq!(
            json["runs"][0]["properties"]["hibouCoverage"]["effectiveScope"],
            "full"
        );
        assert_eq!(
            json["runs"][0]["properties"]["hibouCoverage"]["excludedPaths"][0],
            "vendor/**"
        );
        assert_eq!(
            json["runs"][0]["tool"]["driver"]["properties"]["rulepacks"][0]["ref"],
            "embedded"
        );
        assert_eq!(
            json["runs"][0]["invocations"][0]["toolExecutionNotifications"][1]["level"],
            "note"
        );
    }
}
