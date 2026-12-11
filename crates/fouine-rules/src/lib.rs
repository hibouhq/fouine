#![forbid(unsafe_code)]

use std::{fmt, sync::OnceLock};

use aho_corasick::AhoCorasick;
use serde::{Deserialize, Serialize};

use fouine_core::{
    ContentDigest, DetMap, DetSet, DiagnosticCode, RuleId, SinkModelId, SourceModelId,
};
use fouine_ir::{LabelBitSet, LanguageId, SanitizerBitSet, TaintModelSet, UnitFacts};
use fouine_taint::{FindingSeverity, TaintRuleSpec};

pub mod config;
pub mod cwe;
pub mod diff;
pub mod graph_rule;
pub mod matcher;
pub mod prefilter;
pub mod secrets;
pub mod taint_models;
pub mod verify;

pub use config::{
    DEFAULT_OCI_REGISTRY, DEFAULT_OCI_REPO, DefaultRulesSpec, IgnoreEntry, OciPackRef,
    PackConfigEntry, RepoConfig, RulesConfig, ScanSettings, SemVer, UpgradeLevel, UpgradeSelection,
    VersionCandidate, apply_repo_ignores, glob_matches, parse_retired_rules_yaml,
    rewrite_config_pins, select_upgrade_candidate, validate_pack_namespaces,
    validate_pack_namespaces_with_retired,
};
pub use cwe::{CweValidationError, normalize_cwe_string, validate_cwe_id};
pub use diff::{
    ImpactDiff, PackDiff, RuleChangeKind, RuleDiffEntry, diff_findings, diff_packs,
    find_stale_ignore_ids,
};
pub use graph_rule::{AttrOp, AttrPredicate, GraphJoinSpec, GraphRuleSpec, evaluate_graph_rules};
pub use matcher::{CmpOp, CstMatch, PatToken, RuleClause, match_cst_clauses, tokenize_pattern};
pub use prefilter::{LiteralFormula, PatternExpr, PrefilterIndex};
pub use secrets::{
    CompiledSecretRule, ImportReport, SecretFinding, SecretMatcher, SecretScanOutput,
    compile_fouine_secret_rules, compile_fouine_secret_rules_namespaced,
    compile_fouine_secret_rules_with_options, import_kingfisher_yaml,
    import_kingfisher_yaml_with_existing, load_existing_secret_slug_map, normalize_secret_slug,
};
pub use verify::{
    RuleAnnotation, RuleTestFailure, RuleVerifyReport, evaluate_annotations,
    evaluate_annotations_with_known, parse_annotations,
};

include!(concat!(env!("OUT_DIR"), "/embedded_rules_manifest.rs"));

const RPACK_MAGIC: &[u8; 4] = b"FRPK";

fn default_min_engine_version() -> String {
    "0.1.0".into()
}

fn max_engine_version(a: &str, b: &str) -> String {
    match (config::SemVer::parse(a), config::SemVer::parse(b)) {
        (Some(va), Some(vb)) => {
            if vb > va {
                b.to_string()
            } else {
                a.to_string()
            }
        }
        (None, Some(_)) => b.to_string(),
        _ => a.to_string(),
    }
}

fn default_bundle_version() -> String {
    fouine_core::ENGINE_VERSION.into()
}

/// Compiled binary `.rpack` bundle (`ADR-007 §1`, `ADR-014`).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CompiledRulePack {
    pub format_version: u32,
    #[serde(default = "default_min_engine_version")]
    pub min_engine_version: String,
    #[serde(default = "default_bundle_version")]
    pub bundle_version: String,
    #[serde(default)]
    pub bundle_epoch: u64,
    pub rules: Vec<CompiledRule>,
    #[serde(default)]
    pub secret_rules: Vec<CompiledSecretRule>,
    pub taint_specs: Vec<TaintRuleSpec>,
    #[serde(default)]
    pub taint_models: TaintModelSet,
    #[serde(default)]
    pub yaml_sources_zstd: Vec<u8>,
    pub rpack_digest: ContentDigest,
    pub taint_model_pack_digest: ContentDigest,
    #[serde(default, skip_serializing_if = "DetSet::is_empty")]
    pub excluded_rule_ids: DetSet<String>,
    #[serde(skip)]
    prefilters: OnceLock<DetMap<LanguageId, PrefilterIndex>>,
    #[serde(skip)]
    secret_matcher: OnceLock<SecretMatcher>,
    #[serde(skip)]
    known_ids_cache: OnceLock<DetSet<String>>,
}

impl PartialEq for CompiledRulePack {
    fn eq(&self, other: &Self) -> bool {
        self.format_version == other.format_version
            && self.min_engine_version == other.min_engine_version
            && self.bundle_version == other.bundle_version
            && self.rules == other.rules
            && self.secret_rules == other.secret_rules
            && self.taint_specs == other.taint_specs
            && self.taint_models == other.taint_models
            && self.rpack_digest == other.rpack_digest
            && self.taint_model_pack_digest == other.taint_model_pack_digest
    }
}

impl Eq for CompiledRulePack {}

static EMBEDDED_DEFAULT_PACK: OnceLock<CompiledRulePack> = OnceLock::new();

impl CompiledRulePack {
    pub fn compile_yaml_documents(docs: &[(&str, &str)]) -> Result<Self, RuleCompileError> {
        Self::compile_yaml_documents_with_options(docs, None, false)
    }

    pub fn compile_yaml_documents_with_options(
        docs: &[(&str, &str)],
        namespace: Option<&str>,
        repo_local_only: bool,
    ) -> Result<Self, RuleCompileError> {
        Self::compile_yaml_documents_internal(docs, namespace, repo_local_only, true)
    }

    fn compile_yaml_documents_internal(
        docs: &[(&str, &str)],
        namespace: Option<&str>,
        repo_local_only: bool,
        validate_secret_regex: bool,
    ) -> Result<Self, RuleCompileError> {
        let mut rules = Vec::new();
        let mut secret_rules = Vec::new();
        let mut taint_models = TaintModelSet::default();
        let mut canonical_sources: Vec<(String, String)> = Vec::new();

        for (file_label, yaml_src) in docs {
            canonical_sources.push(((*file_label).to_string(), (*yaml_src).to_string()));
            let value: serde_json::Value =
                serde_saphyr::from_str(yaml_src).map_err(|e| RuleCompileError {
                    code: DiagnosticCode::RuleUnsupportedOp,
                    source: (*file_label).to_string(),
                    message: format!("invalid YAML: {e}"),
                })?;

            if value.get("apiVersion").and_then(|v| v.as_str()) == Some("fouine.hibou.dev/v1") {
                let kind = value
                    .get("kind")
                    .and_then(|v| v.as_str())
                    .unwrap_or("SearchRule");
                if kind == "RetiredRules" {
                    // Metadata ledger validated via `parse_retired_rules_yaml` (`ADR-016 §1.3`).
                    continue;
                } else if kind == "TaintModelPack" {
                    let model_set = taint_models::compile_taint_model_pack_doc(
                        file_label,
                        &value,
                        repo_local_only,
                    )?;
                    taint_models.merge_from(&model_set);
                } else if kind == "SecretRulePack" || kind == "SecretRule" {
                    secret_rules.extend(secrets::compile_fouine_secret_rules_namespaced(
                        file_label,
                        &value,
                        namespace,
                        validate_secret_regex,
                    )?);
                } else if kind == "RuleSet" {
                    let list = value
                        .get("rules")
                        .and_then(|v| v.as_array())
                        .ok_or_else(|| RuleCompileError {
                            code: DiagnosticCode::RuleUnsupportedOp,
                            source: (*file_label).to_string(),
                            message: "RuleSet must contain `rules: [...]`".into(),
                        })?;
                    for item in list {
                        rules.push(compile_fouine_v1_rule(
                            file_label,
                            item,
                            namespace,
                            repo_local_only,
                        )?);
                    }
                } else {
                    rules.push(compile_fouine_v1_rule(
                        file_label,
                        &value,
                        namespace,
                        repo_local_only,
                    )?);
                }
            } else if let Some(list) = value.get("rules").and_then(|v| v.as_array()) {
                for raw_rule in list {
                    rules.push(compile_opengrep_rule(
                        file_label,
                        raw_rule,
                        namespace,
                        repo_local_only,
                        &mut taint_models,
                    )?);
                }
            } else {
                return Err(RuleCompileError {
                    code: DiagnosticCode::RuleUnsupportedOp,
                    source: (*file_label).to_string(),
                    message: "expected `apiVersion: fouine.hibou.dev/v1` or `rules: [...]`".into(),
                });
            }
        }

        canonical_sources.sort_by(|a, b| a.0.cmp(&b.0));
        let sources_json = serde_json::to_vec(&canonical_sources).unwrap_or_default();
        let yaml_sources_zstd = zstd::encode_all(&sources_json[..], 3).unwrap_or(sources_json);

        Ok(Self::from_parts_with_secrets(
            rules,
            secret_rules,
            taint_models,
            yaml_sources_zstd,
        ))
    }

    fn from_parts(
        rules: Vec<CompiledRule>,
        taint_models: TaintModelSet,
        yaml_sources_zstd: Vec<u8>,
    ) -> Self {
        Self::from_parts_with_secrets(rules, Vec::new(), taint_models, yaml_sources_zstd)
    }

    fn from_parts_with_secrets(
        mut rules: Vec<CompiledRule>,
        mut secret_rules: Vec<CompiledSecretRule>,
        taint_models: TaintModelSet,
        yaml_sources_zstd: Vec<u8>,
    ) -> Self {
        rules.sort_by(|a, b| a.id.cmp(&b.id));
        secret_rules.sort_by(|a, b| a.id.cmp(&b.id));
        let mut taint_specs: Vec<TaintRuleSpec> = rules
            .iter()
            .filter_map(CompiledRule::to_taint_spec)
            .collect();
        taint_specs.sort_by(|a, b| a.rule_id.cmp(&b.rule_id));

        let models_json = serde_json::to_vec(&taint_models).expect("TaintModelSet serializes");
        let rules_json = serde_json::to_vec(&rules).expect("CompiledRule serializes");
        let secret_json = serde_json::to_vec(&secret_rules).expect("CompiledSecretRule serializes");
        let taint_json = serde_json::to_vec(&taint_specs).expect("TaintRuleSpec serializes");

        let taint_model_pack_digest =
            ContentDigest::hash("fouine.taint-models.v1", &[&models_json]);
        let rpack_digest = ContentDigest::hash(
            "fouine.rpack.v1",
            &[&rules_json, &secret_json, &taint_json, &models_json],
        );

        let pack = Self {
            format_version: 1,
            min_engine_version: default_min_engine_version(),
            bundle_version: default_bundle_version(),
            bundle_epoch: 0,
            rules,
            secret_rules,
            taint_specs,
            taint_models,
            yaml_sources_zstd,
            rpack_digest,
            taint_model_pack_digest,
            excluded_rule_ids: DetSet::new(),
            prefilters: OnceLock::new(),
            secret_matcher: OnceLock::new(),
            known_ids_cache: OnceLock::new(),
        };
        let _ = pack.ensure_prefilters();
        let _ = pack.ensure_secret_matcher();
        pack
    }

    pub fn empty() -> Self {
        Self::from_parts(Vec::new(), TaintModelSet::default(), Vec::new())
    }

    pub fn with_bundle_version(mut self, version: impl Into<String>) -> Self {
        self.bundle_version = version.into();
        self
    }

    pub fn with_bundle_epoch(mut self, epoch: u64) -> Self {
        self.bundle_epoch = epoch;
        self
    }

    pub fn with_min_engine_version(mut self, min_ver: impl Into<String>) -> Self {
        self.min_engine_version = min_ver.into();
        self
    }

    /// Validates that this `.rpack`'s `min_engine_version` is supported by `engine_version`
    /// (`ADR-014 §4.1`, `ADR-015 §3.5`), failing closed instead of silently ignoring newer packs.
    pub fn check_engine_compatibility(&self, engine_version: &str) -> Result<(), RuleCompileError> {
        let Some(min_ver) = config::SemVer::parse(&self.min_engine_version) else {
            return Err(RuleCompileError {
                code: DiagnosticCode::RuleUnsupportedOp,
                source: self.bundle_version.clone(),
                message: format!(
                    "invalid `.rpack` min_engine_version `{}`",
                    self.min_engine_version
                ),
            });
        };
        if fouine_core::is_dev_engine_version(engine_version) {
            return Ok(());
        }
        let Some(cur_ver) = config::SemVer::parse(engine_version) else {
            return Ok(());
        };
        if min_ver > cur_ver {
            return Err(RuleCompileError {
                code: DiagnosticCode::RuleUnsupportedOp,
                source: self.bundle_version.clone(),
                message: format!(
                    "rulepack `{}` requires fouine engine >= {} (current engine is {})",
                    self.bundle_version, self.min_engine_version, engine_version
                ),
            });
        }
        Ok(())
    }

    /// Strict multi-pack merge (`ADR-014 §4.2`): merges taint models across packs and rejects
    /// duplicate `rule.id` collisions across distinct `.rpack` layers with `E_RULE_DUPLICATE_ID`.
    pub fn merge_packs_strict(&self, extra: &Self) -> Result<Self, RuleCompileError> {
        let mut existing: DetSet<String> = self
            .rules
            .iter()
            .map(|r| r.id.as_str().to_string())
            .chain(self.secret_rules.iter().map(|r| r.id.clone()))
            .collect();
        for id in extra
            .rules
            .iter()
            .map(|r| r.id.as_str())
            .chain(extra.secret_rules.iter().map(|r| r.id.as_str()))
        {
            if !existing.insert(id.to_string()) {
                return Err(RuleCompileError {
                    code: DiagnosticCode::RuleDuplicateId,
                    source: extra.bundle_version.clone(),
                    message: format!(
                        "duplicate rule ID `{id}` across stacked rulepacks (use distinct <owner>/ namespaces)"
                    ),
                });
            }
        }
        Ok(self.merge_rules(extra))
    }

    /// Excludes specific rule IDs from this pack (e.g. `--exclude-rule <ID>`), recomputing `rpack_digest`.
    pub fn exclude_rules(&self, excluded: &DetSet<String>) -> Self {
        if excluded.is_empty() {
            return self.clone();
        }
        let filtered: Vec<CompiledRule> = self
            .rules
            .iter()
            .filter(|r| !excluded.contains(r.id.as_str()))
            .cloned()
            .collect();
        let filtered_secrets: Vec<CompiledSecretRule> = self
            .secret_rules
            .iter()
            .filter(|r| !excluded.contains(r.id.as_str()))
            .cloned()
            .collect();
        let mut pack = Self::from_parts_with_secrets(
            filtered,
            filtered_secrets,
            self.taint_models.clone(),
            self.yaml_sources_zstd.clone(),
        );
        pack.bundle_version = self.bundle_version.clone();
        pack.min_engine_version =
            max_engine_version(&pack.min_engine_version, &self.min_engine_version);
        let prev_known = self.known_rule_ids_ref();
        let mut kept_excluded = self.excluded_rule_ids.clone();
        for id in excluded {
            if prev_known.contains(id) {
                kept_excluded.insert(id.clone());
            }
        }
        pack.excluded_rule_ids = kept_excluded;
        pack
    }

    /// Returns the embedded YAML source file or matching rule stanza for `rule_id` (`fouine rules show <ID>`).
    pub fn find_rule_yaml(&self, rule_id: &str) -> Option<(String, String)> {
        for (path, yaml) in self.yaml_sources() {
            if let Some(extracted) = extract_rule_stanza_from_yaml(&yaml, rule_id) {
                return Some((path, extracted));
            }
        }
        None
    }

    /// Returns the baseline first-party rulepack compiled from `rules/**/*.yaml` (`ADR-014 §3`, `ADR-016`).
    pub fn embedded_default() -> Self {
        EMBEDDED_DEFAULT_PACK
            .get_or_init(|| {
                let pack = Self::compile_yaml_documents_internal(
                    EMBEDDED_RULE_YAML_DOCS,
                    None,
                    false,
                    false,
                )
                .expect("first-party rules/**/*.yaml must compile cleanly");
                validate_pack_namespaces(&pack, None).expect(
                    "first-party rules/**/*.yaml must satisfy ADR-016 naming & domain invariants",
                );
                pack
            })
            .clone()
    }

    pub fn builtin_default() -> Self {
        Self::embedded_default()
    }

    /// Decompresses the canonical `(file_path, yaml_text)` sources embedded in this `.rpack`.
    pub fn yaml_sources(&self) -> Vec<(String, String)> {
        if self.yaml_sources_zstd.is_empty() {
            return Vec::new();
        }
        let raw = zstd::decode_all(&self.yaml_sources_zstd[..])
            .unwrap_or_else(|_| self.yaml_sources_zstd.clone());
        serde_json::from_slice(&raw).unwrap_or_default()
    }

    pub fn known_rule_ids(&self) -> DetSet<String> {
        self.known_rule_ids_ref().clone()
    }

    pub fn known_rule_ids_ref(&self) -> &DetSet<String> {
        self.known_ids_cache.get_or_init(|| {
            self.rules
                .iter()
                .map(|r| r.id.as_str().to_string())
                .chain(self.secret_rules.iter().map(|r| r.id.clone()))
                .chain(self.excluded_rule_ids.iter().cloned())
                .collect()
        })
    }

    pub fn is_secret_rule(&self, rule_id: &str) -> bool {
        self.secret_rules.iter().any(|r| r.id == rule_id)
    }

    fn ensure_secret_matcher(&self) -> &SecretMatcher {
        self.secret_matcher
            .get_or_init(|| SecretMatcher::compile(&self.secret_rules))
    }

    pub fn scan_secrets(&self, rel_path: &str, text: &str) -> Vec<SecretFinding> {
        self.ensure_secret_matcher().scan_text(rel_path, text)
    }

    pub fn scan_secrets_as_findings(
        &self,
        rel_path: &str,
        text: &str,
    ) -> Vec<fouine_taint::Finding> {
        let out = self.ensure_secret_matcher().scan_text_with_suppressions(
            rel_path,
            text,
            Some(self.known_rule_ids_ref()),
        );
        let mut findings: Vec<fouine_taint::Finding> = out
            .findings
            .into_iter()
            .map(SecretFinding::into_taint_finding)
            .collect();
        if !out.invalid_suppression_lines.is_empty()
            && let Ok(repo_path) = fouine_core::RepoPath::new(rel_path)
        {
            for (line, msg) in out.invalid_suppression_lines {
                let line = line.max(1);
                let fp = fouine_taint::compute_match_based_id(
                    &repo_path,
                    "H-META-001",
                    "<file>",
                    &msg,
                    line,
                );
                findings.push(fouine_taint::Finding {
                    rule_id: RuleId::new("H-META-001"),
                    rule_name: "invalid-suppression".into(),
                    cwe_ids: vec![710],
                    severity: FindingSeverity::Warning,
                    message: msg,
                    path: repo_path.clone(),
                    region: fouine_core::SpanRegion {
                        start_line: line,
                        start_column: 1,
                        end_line: line,
                        end_column: 1,
                    },
                    match_based_id: fp,
                    flow_hash: None,
                    code_flow: Vec::new(),
                    suppression: None,
                });
            }
        }
        findings
    }

    pub fn ast_rule_meta(&self) -> DetMap<String, (String, Vec<u32>, FindingSeverity)> {
        self.rules
            .iter()
            .map(|r| {
                (
                    r.id.as_str().to_string(),
                    (r.name.clone(), r.cwe_ids.clone(), r.severity),
                )
            })
            .collect()
    }

    /// Encodes this pack into a `zstd`-compressed `FRPK` binary `.rpack` artifact (`ADR-014 §4.1`).
    pub fn to_bytes(&self) -> Result<Vec<u8>, serde_json::Error> {
        let json = serde_json::to_vec(self)?;
        let compressed = zstd::encode_all(&json[..], 3).unwrap_or(json);
        let mut out = Vec::with_capacity(8 + compressed.len());
        out.extend_from_slice(RPACK_MAGIC);
        out.extend_from_slice(&self.format_version.to_be_bytes());
        out.extend_from_slice(&compressed);
        Ok(out)
    }

    /// Decodes a `FRPK` `.rpack` artifact (or uncompressed JSON fallback) and precomputes prefilters.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, serde_json::Error> {
        let payload = if bytes.len() >= 8 && &bytes[..4] == RPACK_MAGIC {
            zstd::decode_all(&bytes[8..]).unwrap_or_else(|_| bytes[8..].to_vec())
        } else {
            bytes.to_vec()
        };
        let pack: Self = serde_json::from_slice(&payload)?;
        let _ = pack.ensure_prefilters();
        let _ = pack.ensure_secret_matcher();
        Ok(pack)
    }

    /// Decodes a `FRPK` `.rpack` artifact and enforces `min_engine_version <= engine_version`.
    pub fn from_bytes_for_engine(
        bytes: &[u8],
        engine_version: &str,
    ) -> Result<Self, RuleCompileError> {
        let pack = Self::from_bytes(bytes).map_err(|e| RuleCompileError {
            code: DiagnosticCode::RuleUnsupportedOp,
            source: "<rpack>".into(),
            message: format!("invalid `.rpack` payload: {e}"),
        })?;
        pack.check_engine_compatibility(engine_version)?;
        Ok(pack)
    }

    fn ensure_prefilters(&self) -> &DetMap<LanguageId, PrefilterIndex> {
        self.prefilters.get_or_init(|| {
            let mut map = DetMap::new();
            for lang in [
                LanguageId::Java,
                LanguageId::Go,
                LanguageId::Rust,
                LanguageId::TypeScript,
                LanguageId::Python,
                LanguageId::CSharp,
                LanguageId::Kotlin,
                LanguageId::Php,
                LanguageId::Cpp,
                LanguageId::Ruby,
                LanguageId::Helm,
                LanguageId::Kubernetes,
                LanguageId::Terraform,
                LanguageId::Dockerfile,
            ] {
                let entries: Vec<(RuleId, PatternExpr)> = self
                    .rules
                    .iter()
                    .filter(|r| r.languages.contains(&lang))
                    .filter_map(|r| r.pattern_expr.clone().map(|expr| (r.id.clone(), expr)))
                    .collect();
                if !entries.is_empty() {
                    map.insert(lang, PrefilterIndex::compile(&entries));
                }
            }
            map
        })
    }

    pub fn build_prefilter_for_language(&self, lang: LanguageId) -> PrefilterIndex {
        self.ensure_prefilters()
            .get(&lang)
            .cloned()
            .unwrap_or_else(|| PrefilterIndex::compile(&[]))
    }

    /// Fast Aho-Corasick prefilter check so callers skip `tree-sitter` parsing completely
    /// when no CST or dynamic-taint rules can match `source` (`ADR-008 §3`).
    pub fn needs_cst_parse(&self, lang: LanguageId, source: &str, disable_prefilter: bool) -> bool {
        let has_dynamic_taint = self
            .rules
            .iter()
            .any(|r| r.dynamic_taint.is_some() && r.languages.contains(&lang));
        if has_dynamic_taint {
            return true;
        }
        let has_cst_rule = self
            .rules
            .iter()
            .any(|r| r.rule_clause.is_some() && r.languages.contains(&lang));
        if !has_cst_rule {
            return false;
        }
        if disable_prefilter {
            return true;
        }
        self.ensure_prefilters()
            .get(&lang)
            .is_some_and(|pf| !pf.candidate_rules(source.as_bytes()).is_empty())
    }

    /// Evaluates compiled structural CST rules on a parsed `tree-sitter::Tree` using the
    /// pack-cached monotonic `aho-corasick` prefilter (`ADR-007 §2.1`, `ADR-014 §2.1`).
    pub fn match_cst_rules(
        &self,
        tree: &tree_sitter::Tree,
        lang: LanguageId,
        source: &str,
        disable_prefilter: bool,
    ) -> Vec<CstMatch> {
        let candidates: DetSet<RuleId> = if disable_prefilter {
            self.rules
                .iter()
                .filter(|r| r.languages.contains(&lang))
                .map(|r| r.id.clone())
                .collect()
        } else if let Some(prefilter) = self.ensure_prefilters().get(&lang) {
            prefilter.candidate_rules(source.as_bytes())
        } else {
            DetSet::new()
        };

        let active: Vec<(RuleId, RuleClause)> = self
            .rules
            .iter()
            .filter(|r| r.languages.contains(&lang) && candidates.contains(&r.id))
            .filter_map(|r| r.rule_clause.clone().map(|c| (r.id.clone(), c)))
            .collect();

        match_cst_clauses(tree, source, &active)
    }

    /// Evaluates declarative IaC `GraphRule`s over `units` (`ADR-014 §2.3`).
    pub fn evaluate_iac_graph_rules(&self, units: &mut [UnitFacts]) {
        let specs: Vec<(RuleId, Vec<LanguageId>, String, &GraphRuleSpec)> = self
            .rules
            .iter()
            .filter_map(|r| match &r.mode {
                RuleMode::Graph(Some(spec)) => {
                    Some((r.id.clone(), r.languages.clone(), r.message.clone(), spec))
                }
                _ => None,
            })
            .collect();
        evaluate_graph_rules(units, &specs);
    }

    /// Evaluates user-authored OpenGrep `mode: taint` YAML rules (`pattern-sources`,
    /// `pattern-sanitizers`, `pattern-sinks`) on a parsed CST using dataflow identifier tracing!
    pub fn match_dynamic_taint_rules(
        &self,
        tree: &tree_sitter::Tree,
        lang: LanguageId,
        source: &str,
    ) -> Vec<CstMatch> {
        let mut out = Vec::new();
        for rule in &self.rules {
            if !rule.languages.contains(&lang) {
                continue;
            }
            let Some(ref dt) = rule.dynamic_taint else {
                continue;
            };
            let src_rules: Vec<(RuleId, RuleClause)> = dt
                .sources
                .iter()
                .enumerate()
                .map(|(i, c)| (RuleId::new(format!("src_{i}")), c.clone()))
                .collect();
            let san_rules: Vec<(RuleId, RuleClause)> = dt
                .sanitizers
                .iter()
                .enumerate()
                .map(|(i, c)| (RuleId::new(format!("san_{i}")), c.clone()))
                .collect();
            let sink_rules: Vec<(RuleId, RuleClause)> = dt
                .sinks
                .iter()
                .enumerate()
                .map(|(i, c)| (RuleId::new(format!("sink_{i}")), c.clone()))
                .collect();

            let src_matches = match_cst_clauses(tree, source, &src_rules);
            if src_matches.is_empty() {
                continue;
            }
            let san_matches = match_cst_clauses(tree, source, &san_rules);
            let sink_matches = match_cst_clauses(tree, source, &sink_rules);
            if sink_matches.is_empty() {
                continue;
            }

            // Collect tainted identifiers bound on source lines and cleared on sanitizer lines.
            let mut tainted_vars = DetSet::new();
            for sm in &src_matches {
                if let Some(var) = assigned_lhs_ident(source, sm.span.start_byte as usize) {
                    tainted_vars.insert(var);
                }
            }
            for sm in &san_matches {
                if let Some(var) = assigned_lhs_ident(source, sm.span.start_byte as usize) {
                    tainted_vars.remove(&var);
                }
                for val in sm.bindings.values() {
                    tainted_vars.remove(val.trim());
                }
            }

            for sink in sink_matches {
                let sink_src = source
                    .get(sink.span.start_byte as usize..sink.span.end_byte as usize)
                    .unwrap_or("");
                let direct_source = src_matches.iter().any(|s| {
                    s.span.start_byte >= sink.span.start_byte
                        && s.span.end_byte <= sink.span.end_byte
                });
                let via_tainted_var = tainted_vars.iter().any(|v| sink_src.contains(v.as_str()));
                if direct_source || via_tainted_var {
                    out.push(CstMatch {
                        rule_id: rule.id.clone(),
                        span: sink.span,
                        normalized_match: sink.normalized_match,
                        bindings: sink.bindings,
                    });
                }
            }
        }
        out
    }

    /// Merges extra custom/OpenGrep rules & taint models onto this pack (overriding matching rule IDs).
    pub fn merge_rules(&self, extra: &Self) -> Self {
        let mut by_id: DetMap<RuleId, CompiledRule> = self
            .rules
            .iter()
            .map(|r| (r.id.clone(), r.clone()))
            .collect();
        for r in &extra.rules {
            by_id.insert(r.id.clone(), r.clone());
        }
        let rules: Vec<CompiledRule> = by_id.into_values().collect();

        let mut merged_models = self.taint_models.clone();
        merged_models.merge_from(&extra.taint_models);

        let mut src_map: DetMap<String, String> = self.yaml_sources().into_iter().collect();
        for (k, v) in extra.yaml_sources() {
            src_map.insert(k, v);
        }
        let combined_sources: Vec<(String, String)> = src_map.into_iter().collect();
        let sources_json = serde_json::to_vec(&combined_sources).unwrap_or_default();
        let yaml_sources_zstd = zstd::encode_all(&sources_json[..], 3).unwrap_or(sources_json);

        let mut secrets_by_id: DetMap<String, CompiledSecretRule> = self
            .secret_rules
            .iter()
            .map(|r| (r.id.clone(), r.clone()))
            .collect();
        for r in &extra.secret_rules {
            secrets_by_id.insert(r.id.clone(), r.clone());
        }
        let secret_rules: Vec<CompiledSecretRule> = secrets_by_id.into_values().collect();

        let mut merged =
            Self::from_parts_with_secrets(rules, secret_rules, merged_models, yaml_sources_zstd);
        merged.min_engine_version = max_engine_version(
            &merged.min_engine_version,
            &max_engine_version(&self.min_engine_version, &extra.min_engine_version),
        );
        merged
    }

    /// Strictly additive merge for in-repo `.fouine/{models,rules}/` (`ADR-014 §4.6`):
    /// - Never overwrites or shadows any base rule!
    /// - Any colliding rule ID runs alongside the base rule under `local/<id>` and emits
    ///   a non-fatal `fouine.info.rule_id_collision` notice string (`level: "note"`).
    pub fn merge_repo_local_rules(&self, repo_local: &Self) -> (Self, Vec<String>) {
        let mut by_id: DetMap<RuleId, CompiledRule> = self
            .rules
            .iter()
            .map(|r| (r.id.clone(), r.clone()))
            .collect();
        let base_secret_ids: DetSet<String> =
            self.secret_rules.iter().map(|r| r.id.clone()).collect();
        let mut collision_notices = Vec::new();

        for r in &repo_local.rules {
            if by_id.contains_key(&r.id) || base_secret_ids.contains(r.id.as_str()) {
                let mut renamed = r.clone();
                let new_id = format!("local/{}", r.id.as_str());
                collision_notices.push(format!(
                    "in-repo rule `{}` collides with base pack `{}`; both ran (local evaluated as `{new_id}`) — remove or rename the local copy",
                    r.id.as_str(),
                    self.bundle_version
                ));
                renamed.id = RuleId::new(new_id);
                by_id.insert(renamed.id.clone(), renamed);
            } else {
                by_id.insert(r.id.clone(), r.clone());
            }
        }

        let rules: Vec<CompiledRule> = by_id.into_values().collect();
        let all_ast_ids: DetSet<String> = rules.iter().map(|r| r.id.as_str().to_string()).collect();
        let mut merged_models = self.taint_models.clone();
        merged_models.merge_from(&repo_local.taint_models);

        let mut src_map: DetMap<String, String> = self.yaml_sources().into_iter().collect();
        for (k, v) in repo_local.yaml_sources() {
            src_map.insert(format!(".fouine/{k}"), v);
        }
        let combined_sources: Vec<(String, String)> = src_map.into_iter().collect();
        let sources_json = serde_json::to_vec(&combined_sources).unwrap_or_default();
        let yaml_sources_zstd = zstd::encode_all(&sources_json[..], 3).unwrap_or(sources_json);

        let mut secrets_by_id: DetMap<String, CompiledSecretRule> = self
            .secret_rules
            .iter()
            .map(|r| (r.id.clone(), r.clone()))
            .collect();
        for r in &repo_local.secret_rules {
            if secrets_by_id.contains_key(&r.id) || all_ast_ids.contains(r.id.as_str()) {
                let mut renamed = r.clone();
                let new_id = format!("local/{}", r.id);
                collision_notices.push(format!(
                    "in-repo secret rule `{}` collides with base pack `{}`; both ran (local evaluated as `{new_id}`) — remove or rename the local copy",
                    r.id,
                    self.bundle_version
                ));
                renamed.id = new_id.clone();
                secrets_by_id.insert(new_id, renamed);
            } else {
                secrets_by_id.insert(r.id.clone(), r.clone());
            }
        }
        let secret_rules: Vec<CompiledSecretRule> = secrets_by_id.into_values().collect();

        let mut merged =
            Self::from_parts_with_secrets(rules, secret_rules, merged_models, yaml_sources_zstd);
        merged.bundle_version = self.bundle_version.clone();
        merged.min_engine_version = max_engine_version(
            &merged.min_engine_version,
            &max_engine_version(&self.min_engine_version, &repo_local.min_engine_version),
        );
        (merged, collision_notices)
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct DynamicTaintClauses {
    pub sources: Vec<RuleClause>,
    pub propagators: Vec<RuleClause>,
    pub sanitizers: Vec<RuleClause>,
    pub sinks: Vec<RuleClause>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CompiledRule {
    pub id: RuleId,
    pub name: String,
    pub languages: Vec<LanguageId>,
    pub cwe_ids: Vec<u32>,
    pub severity: FindingSeverity,
    pub message: String,
    pub mode: RuleMode,
    pub pattern_expr: Option<PatternExpr>,
    pub rule_clause: Option<RuleClause>,
    #[serde(default)]
    pub dynamic_taint: Option<DynamicTaintClauses>,
    pub regex_pattern: Option<String>,
    pub fix: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleMode {
    Search,
    Taint {
        source_models: Vec<SourceModelId>,
        sink_models: Vec<SinkModelId>,
        required_labels: u64,
        sanitizer_mask: u64,
    },
    Graph(Option<GraphRuleSpec>),
}

impl CompiledRule {
    pub fn to_taint_spec(&self) -> Option<TaintRuleSpec> {
        match &self.mode {
            RuleMode::Taint {
                source_models,
                sink_models,
                required_labels,
                sanitizer_mask,
            } => Some(TaintRuleSpec {
                rule_id: self.id.clone(),
                rule_name: self.name.clone(),
                languages: self.languages.clone(),
                cwe_ids: self.cwe_ids.clone(),
                severity: self.severity,
                message: self.message.clone(),
                source_models: source_models.iter().copied().collect(),
                sink_models: sink_models.iter().copied().collect(),
                required_labels: LabelBitSet(*required_labels),
                sanitizer_mask: SanitizerBitSet(*sanitizer_mask),
            }),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RuleCompileError {
    pub code: DiagnosticCode,
    pub source: String,
    pub message: String,
}

impl fmt::Display for RuleCompileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "[{}] {}: {}",
            self.code.as_str(),
            self.source,
            self.message
        )
    }
}

impl std::error::Error for RuleCompileError {}

fn apply_namespace(raw_id: &str, namespace: Option<&str>) -> String {
    match namespace {
        Some(ns) if !ns.is_empty() && !raw_id.contains('/') => format!("{ns}/{raw_id}"),
        _ => raw_id.to_string(),
    }
}

fn compile_fouine_v1_rule(
    file_label: &str,
    val: &serde_json::Value,
    namespace: Option<&str>,
    repo_local_only: bool,
) -> Result<CompiledRule, RuleCompileError> {
    let raw_id = val
        .get("id")
        .and_then(|v| v.as_str())
        .ok_or_else(|| RuleCompileError {
            code: DiagnosticCode::RuleUnsupportedOp,
            source: file_label.into(),
            message: "missing rule `id`".into(),
        })?;
    let id = apply_namespace(raw_id, namespace);
    if id.contains(':') {
        return Err(RuleCompileError {
            code: DiagnosticCode::RuleInvalidId,
            source: file_label.into(),
            message: format!("rule ID `{id}` must not contain `:` (ADR-016 §1.1)"),
        });
    }
    let name = val
        .get("name")
        .and_then(|v| v.as_str())
        .unwrap_or(&id)
        .to_string();
    let message = val
        .get("message")
        .and_then(|v| v.as_str())
        .unwrap_or(&name)
        .to_string();
    let severity = parse_severity(val.get("severity").and_then(|v| v.as_str()));
    let cwe_ids = extract_and_validate_cwes(file_label, &id, val.get("cwe"))?;
    let languages = extract_languages(
        val.get("languages"),
        val.get("kind").and_then(|v| v.as_str()),
    );

    let kind = val
        .get("kind")
        .and_then(|v| v.as_str())
        .unwrap_or("SearchRule");
    let mode = match kind {
        "TaintRule" => {
            let sources = extract_source_ids(val.get("sources"));
            let sinks = extract_sink_ids(val.get("sinks"));
            let sanitizers = extract_sanitizer_mask(val.get("sanitizers"), repo_local_only);
            RuleMode::Taint {
                source_models: sources,
                sink_models: sinks,
                required_labels: 1,
                sanitizer_mask: sanitizers,
            }
        }
        "GraphRule" => {
            let spec = graph_rule::compile_graph_rule_spec(file_label, &id, val.get("match"))?;
            RuleMode::Graph(spec)
        }
        _ => RuleMode::Search,
    };

    let pattern_expr = extract_pattern_expr(val)?;
    let rule_clause = compile_rule_clause(val)?;
    let regex_pattern = val
        .get("pattern-regex")
        .and_then(|v| v.as_str())
        .map(String::from);
    if let Some(ref pat) = regex_pattern {
        regex::Regex::new(pat).map_err(|e| RuleCompileError {
            code: DiagnosticCode::RuleUnsupportedOp,
            source: file_label.into(),
            message: format!("invalid regex in rule {id}: {e}"),
        })?;
    }

    Ok(CompiledRule {
        id: RuleId::new(id),
        name,
        languages,
        cwe_ids,
        severity,
        message,
        mode,
        pattern_expr,
        rule_clause,
        dynamic_taint: None,
        regex_pattern,
        fix: val.get("fix").and_then(|v| v.as_str()).map(String::from),
    })
}

fn compile_clause_list(
    val: Option<&serde_json::Value>,
) -> Result<Vec<RuleClause>, RuleCompileError> {
    let mut out = Vec::new();
    if let Some(seq) = val.and_then(|v| v.as_array()) {
        for item in seq {
            if let Some(c) = compile_rule_clause(item)? {
                out.push(c);
            }
        }
    }
    Ok(out)
}

fn compile_opengrep_rule(
    file_label: &str,
    val: &serde_json::Value,
    namespace: Option<&str>,
    repo_local_only: bool,
    taint_models_out: &mut TaintModelSet,
) -> Result<CompiledRule, RuleCompileError> {
    // Reject forbidden OpenGrep/Semgrep operations explicitly (`ADR-007 §3`).
    check_forbidden_keys(file_label, val)?;

    let raw_id = val
        .get("id")
        .and_then(|v| v.as_str())
        .ok_or_else(|| RuleCompileError {
            code: DiagnosticCode::RuleUnsupportedOp,
            source: file_label.into(),
            message: "missing rule `id`".into(),
        })?;
    let id = apply_namespace(raw_id, namespace);
    if id.contains(':') {
        return Err(RuleCompileError {
            code: DiagnosticCode::RuleInvalidId,
            source: file_label.into(),
            message: format!("rule ID `{id}` must not contain `:` (ADR-016 §1.1)"),
        });
    }
    let message = val
        .get("message")
        .and_then(|v| v.as_str())
        .unwrap_or(&id)
        .to_string();
    let severity = parse_severity(val.get("severity").and_then(|v| v.as_str()));
    let cwe_val = val.get("metadata").and_then(|m| m.get("cwe"));
    let cwe_ids = extract_and_validate_cwes(file_label, &id, cwe_val)?;
    let languages = extract_languages(val.get("languages"), None);

    let pattern_expr = extract_pattern_expr(val)?;
    let rule_clause = compile_rule_clause(val)?;
    let regex_pattern = val
        .get("pattern-regex")
        .and_then(|v| v.as_str())
        .map(String::from);
    if let Some(ref pat) = regex_pattern {
        regex::Regex::new(pat).map_err(|e| RuleCompileError {
            code: DiagnosticCode::RuleUnsupportedOp,
            source: file_label.into(),
            message: format!("invalid regex in rule {id}: {e}"),
        })?;
    }

    let (mode, dynamic_taint) = if val.get("mode").and_then(|v| v.as_str()) == Some("taint") {
        let sources = compile_clause_list(val.get("pattern-sources"))?;
        let propagators = compile_clause_list(val.get("pattern-propagators"))?;
        let sanitizers = compile_clause_list(val.get("pattern-sanitizers"))?;
        let sinks = compile_clause_list(val.get("pattern-sinks"))?;
        let before = taint_models_out.clone();
        let (src_id, sink_id, san_mask) = taint_models::lower_opengrep_taint_to_models(
            &id,
            &languages,
            &sources,
            &propagators,
            &sanitizers,
            &sinks,
            repo_local_only,
            taint_models_out,
        );
        let lowered_to_flow_ir = *taint_models_out != before;
        let fallback_dt = if !lowered_to_flow_ir && !sources.is_empty() && !sinks.is_empty() {
            Some(DynamicTaintClauses {
                sources,
                propagators,
                sanitizers,
                sinks,
            })
        } else {
            None
        };
        (
            RuleMode::Taint {
                source_models: vec![src_id],
                sink_models: vec![sink_id],
                required_labels: 1,
                sanitizer_mask: san_mask,
            },
            fallback_dt,
        )
    } else {
        (RuleMode::Search, None)
    };

    let name = val
        .get("name")
        .or_else(|| val.get("metadata").and_then(|m| m.get("name")))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&id)
        .to_string();

    Ok(CompiledRule {
        id: RuleId::new(&id),
        name,
        languages,
        cwe_ids,
        severity,
        message,
        mode,
        pattern_expr,
        rule_clause,
        dynamic_taint,
        regex_pattern,
        fix: val.get("fix").and_then(|v| v.as_str()).map(String::from),
    })
}

fn compile_rule_clause(val: &serde_json::Value) -> Result<Option<RuleClause>, RuleCompileError> {
    if let Some(p) = val.get("pattern").and_then(|v| v.as_str()) {
        return Ok(Some(RuleClause::Pattern(tokenize_pattern(p))));
    }
    if let Some(p) = val.get("pattern-inside").and_then(|v| v.as_str()) {
        return Ok(Some(RuleClause::PatternInside(tokenize_pattern(p))));
    }
    if let Some(p) = val.get("pattern-not").and_then(|v| v.as_str()) {
        return Ok(Some(RuleClause::PatternNot(tokenize_pattern(p))));
    }
    if let Some(p) = val.get("pattern-not-inside").and_then(|v| v.as_str()) {
        return Ok(Some(RuleClause::PatternNotInside(tokenize_pattern(p))));
    }
    if let Some(var) = val.get("focus-metavariable").and_then(|v| v.as_str()) {
        return Ok(Some(RuleClause::FocusMetavariable(var.trim().to_string())));
    }
    if let Some(mvr) = val.get("metavariable-regex")
        && let (Some(mv), Some(re)) = (
            mvr.get("metavariable").and_then(|v| v.as_str()),
            mvr.get("regex").and_then(|v| v.as_str()),
        )
    {
        regex::Regex::new(re).map_err(|e| RuleCompileError {
            code: DiagnosticCode::RuleUnsupportedOp,
            source: "metavariable-regex".into(),
            message: format!("invalid metavariable regex: {e}"),
        })?;
        return Ok(Some(RuleClause::MetavariableRegex {
            metavariable: mv.trim().to_string(),
            regex: re.to_string(),
        }));
    }
    if let Some(mvc) = val.get("metavariable-comparison")
        && let Some(comp) = mvc.get("comparison").and_then(|v| v.as_str())
        && let Some((mv, op, rhs)) = matcher::parse_comparison_expr(comp)
    {
        return Ok(Some(RuleClause::MetavariableComparison {
            metavariable: mv,
            op,
            rhs,
        }));
    }
    if let Some(seq) = val.get("patterns").and_then(|v| v.as_array()) {
        let mut out = Vec::new();
        for item in seq {
            if let Some(sub) = compile_rule_clause(item)? {
                out.push(sub);
            }
        }
        return Ok(Some(RuleClause::Patterns(out)));
    }
    if let Some(seq) = val.get("pattern-either").and_then(|v| v.as_array()) {
        let mut out = Vec::new();
        for item in seq {
            if let Some(sub) = compile_rule_clause(item)? {
                out.push(sub);
            }
        }
        return Ok(Some(RuleClause::PatternEither(out)));
    }
    Ok(None)
}

fn check_forbidden_keys(file_label: &str, val: &serde_json::Value) -> Result<(), RuleCompileError> {
    if let Some(map) = val.as_object() {
        for (ks, v) in map {
            if ks == "pattern-where-python" {
                return Err(RuleCompileError {
                    code: DiagnosticCode::RulePythonEval,
                    source: file_label.into(),
                    message: "pattern-where-python is refused (RCE hazard; removed in OpenGrep v2)"
                        .into(),
                });
            }
            if ks.starts_with("r2c-internal-") {
                return Err(RuleCompileError {
                    code: DiagnosticCode::RuleUnsupportedOp,
                    source: file_label.into(),
                    message: format!("proprietary directive `{ks}` is unsupported"),
                });
            }
            check_forbidden_keys(file_label, v)?;
        }
    } else if let Some(seq) = val.as_array() {
        for item in seq {
            check_forbidden_keys(file_label, item)?;
        }
    }
    Ok(())
}

fn extract_pattern_expr(val: &serde_json::Value) -> Result<Option<PatternExpr>, RuleCompileError> {
    if let Some(pat) = val.get("pattern").and_then(|v| v.as_str()) {
        return Ok(Some(PatternExpr::from_code_snippet(pat)));
    }
    if let Some(seq) = val.get("patterns").and_then(|v| v.as_array()) {
        let mut children = Vec::new();
        for item in seq {
            if let Some(p) = item.get("pattern").and_then(|v| v.as_str()) {
                children.push(PatternExpr::from_code_snippet(p));
            } else if let Some(p) = item.get("pattern-inside").and_then(|v| v.as_str()) {
                children.push(PatternExpr::from_code_snippet(p));
            } else if let Some(p) = item.get("pattern-not").and_then(|v| v.as_str()) {
                children.push(PatternExpr::Not(Box::new(PatternExpr::from_code_snippet(
                    p,
                ))));
            } else if let Some(p) = item.get("pattern-not-inside").and_then(|v| v.as_str()) {
                children.push(PatternExpr::Not(Box::new(PatternExpr::from_code_snippet(
                    p,
                ))));
            } else if let Some(either) = item.get("pattern-either")
                && let Some(sub) = extract_pattern_expr(item)?
            {
                let _ = either;
                children.push(sub);
            }
        }
        return Ok(Some(PatternExpr::And(children)));
    }
    if let Some(seq) = val.get("pattern-either").and_then(|v| v.as_array()) {
        let mut children = Vec::new();
        for item in seq {
            if let Some(sub) = extract_pattern_expr(item)? {
                children.push(sub);
            }
        }
        return Ok(Some(PatternExpr::Or(children)));
    }
    Ok(None)
}

fn extract_and_validate_cwes(
    file_label: &str,
    rule_id: &str,
    raw: Option<&serde_json::Value>,
) -> Result<Vec<u32>, RuleCompileError> {
    let Some(val) = raw else {
        return Err(RuleCompileError {
            code: DiagnosticCode::RuleInvalidCwe,
            source: file_label.into(),
            message: format!("rule `{rule_id}` is missing mandatory MITRE CWE mapping"),
        });
    };

    let mut out = Vec::new();
    let mut collect_one = |item: &serde_json::Value| -> Result<(), RuleCompileError> {
        let id = if let Some(n) = item.as_u64() {
            u32::try_from(n).unwrap_or(0)
        } else if let Some(s) = item.as_str() {
            normalize_cwe_string(s).ok_or_else(|| RuleCompileError {
                code: DiagnosticCode::RuleInvalidCwe,
                source: file_label.into(),
                message: format!("rule `{rule_id}` has invalid CWE value `{s}`"),
            })?
        } else {
            return Err(RuleCompileError {
                code: DiagnosticCode::RuleInvalidCwe,
                source: file_label.into(),
                message: format!("rule `{rule_id}` has non-string/non-integer CWE"),
            });
        };

        validate_cwe_id(id).map_err(|err| RuleCompileError {
            code: DiagnosticCode::RuleInvalidCwe,
            source: file_label.into(),
            message: format!("rule `{rule_id}`: {err}"),
        })?;
        if !out.contains(&id) {
            out.push(id);
        }
        Ok(())
    };

    if let Some(seq) = val.as_array() {
        for item in seq {
            collect_one(item)?;
        }
    } else {
        collect_one(val)?;
    }

    if out.is_empty() {
        return Err(RuleCompileError {
            code: DiagnosticCode::RuleInvalidCwe,
            source: file_label.into(),
            message: format!("rule `{rule_id}` must declare at least one concrete CWE"),
        });
    }
    out.sort_unstable();
    Ok(out)
}

fn extract_languages(val: Option<&serde_json::Value>, kind: Option<&str>) -> Vec<LanguageId> {
    let mut langs = Vec::new();
    if let Some(seq) = val.and_then(|v| v.as_array()) {
        for item in seq {
            if let Some(s) = item.as_str() {
                let l = match s.to_ascii_lowercase().as_str() {
                    "java" => LanguageId::Java,
                    "go" | "golang" => LanguageId::Go,
                    "rust" | "rs" => LanguageId::Rust,
                    "ts" | "tsx" | "js" | "jsx" | "typescript" | "javascript" => {
                        LanguageId::TypeScript
                    }
                    "py" | "python" => LanguageId::Python,
                    "cs" | "csharp" | "c#" => LanguageId::CSharp,
                    "kt" | "kts" | "kotlin" => LanguageId::Kotlin,
                    "php" => LanguageId::Php,
                    "c" | "cc" | "cpp" | "cxx" | "c++" => LanguageId::Cpp,
                    "rb" | "ruby" => LanguageId::Ruby,
                    "helm" => LanguageId::Helm,
                    "k8s" | "kubernetes" | "yaml" => LanguageId::Kubernetes,
                    "tf" | "terraform" | "hcl" => LanguageId::Terraform,
                    "docker" | "dockerfile" => LanguageId::Dockerfile,
                    _ => LanguageId::Unknown,
                };
                if !langs.contains(&l) {
                    langs.push(l);
                }
            }
        }
    }
    if langs.is_empty() && kind == Some("GraphRule") {
        langs.push(LanguageId::Kubernetes);
        langs.push(LanguageId::Helm);
    }
    langs
}

fn extract_source_ids(val: Option<&serde_json::Value>) -> Vec<SourceModelId> {
    val.and_then(|v| v.as_array())
        .map(|seq| {
            seq.iter()
                .filter_map(taint_models::resolve_source_id_val)
                .collect()
        })
        .unwrap_or_default()
}

fn extract_sink_ids(val: Option<&serde_json::Value>) -> Vec<SinkModelId> {
    val.and_then(|v| v.as_array())
        .map(|seq| {
            seq.iter()
                .filter_map(taint_models::resolve_sink_id_val)
                .collect()
        })
        .unwrap_or_default()
}

fn extract_sanitizer_mask(val: Option<&serde_json::Value>, repo_local_only: bool) -> u64 {
    val.and_then(|v| v.as_array())
        .map(|seq| {
            seq.iter()
                .filter_map(|item| taint_models::resolve_sanitizer_bit(item, repo_local_only))
                .fold(0u64, |acc, bit| acc | (1u64 << (bit & 63)))
        })
        .unwrap_or(0)
}

fn parse_severity(s: Option<&str>) -> FindingSeverity {
    match s.unwrap_or("WARNING").to_ascii_uppercase().as_str() {
        "ERROR" | "HIGH" | "CRITICAL" => FindingSeverity::Error,
        "INFO" | "LOW" | "NOTE" => FindingSeverity::Note,
        _ => FindingSeverity::Warning,
    }
}

fn assigned_lhs_ident(source: &str, expr_start: usize) -> Option<String> {
    let line_start = source[..expr_start.min(source.len())]
        .rfind('\n')
        .map(|i| i + 1)
        .unwrap_or(0);
    let prefix = source[line_start..expr_start.min(source.len())].trim();
    let before_eq = prefix
        .rsplit_once(":=")
        .or_else(|| prefix.rsplit_once('='))
        .map(|(l, _)| l.trim())?;
    let ident = before_eq
        .split_whitespace()
        .last()?
        .trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '_');
    if ident.is_empty() {
        None
    } else {
        Some(ident.to_string())
    }
}

/// Evaluates regex-based search rules against normalized source lines using `PrefilterIndex`
/// (or brute-force bypass when `disable_prefilter == true` for Gate 4).
pub fn run_search_rules(
    pack: &CompiledRulePack,
    prefilter: &PrefilterIndex,
    lang: LanguageId,
    source: &str,
    disable_prefilter: bool,
) -> Vec<(RuleId, usize, usize)> {
    let candidates: DetSet<RuleId> = if disable_prefilter {
        pack.rules
            .iter()
            .filter(|r| r.languages.contains(&lang))
            .map(|r| r.id.clone())
            .collect()
    } else {
        prefilter.candidate_rules(source.as_bytes())
    };

    let mut matches = Vec::new();
    for rule in &pack.rules {
        if !rule.languages.contains(&lang) || !candidates.contains(&rule.id) {
            continue;
        }
        if let Some(ref pat) = rule.regex_pattern
            && let Ok(re) = regex::Regex::new(pat)
        {
            for m in re.find_iter(source) {
                matches.push((rule.id.clone(), m.start(), m.end()));
            }
        } else if let Some(ref expr) = rule.pattern_expr
            && expr.matches_text(source)
        {
            matches.push((rule.id.clone(), 0, source.len().min(1)));
        }
    }
    let _ = AhoCorasick::new::<_, &str>([]);
    matches
}

fn line_matches_rule_id(line: &str, rule_id: &str) -> bool {
    let trimmed = line.trim();
    let rest = trimmed
        .strip_prefix("- ")
        .map(str::trim_start)
        .unwrap_or(trimmed);
    let Some(val) = rest.strip_prefix("id:") else {
        return false;
    };
    let val = val.trim();
    let unquoted = val
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .or_else(|| val.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')))
        .unwrap_or(val);
    unquoted == rule_id
}

fn extract_rule_stanza_from_yaml(yaml: &str, rule_id: &str) -> Option<String> {
    let lines: Vec<&str> = yaml.lines().collect();
    let match_idx = lines
        .iter()
        .position(|l| line_matches_rule_id(l, rule_id))?;

    let rules_hdr_idx = lines[..match_idx]
        .iter()
        .rposition(|l| l.trim() == "rules:");
    let Some(rules_idx) = rules_hdr_idx else {
        return Some(yaml.to_string());
    };

    // Determine indentation of items inside `rules:`.
    let item_prefix = lines[rules_idx + 1..].iter().find_map(|l| {
        let trimmed = l.trim_start();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            return None;
        }
        trimmed.starts_with("- ").then(|| {
            let indent_len = l.len() - trimmed.len();
            format!("{}- ", &l[..indent_len])
        })
    })?;

    let start_idx = (rules_idx + 1..=match_idx)
        .rev()
        .find(|&i| lines[i].starts_with(&item_prefix))
        .unwrap_or(match_idx);

    let mut end_idx = lines.len();
    for (i, line) in lines.iter().enumerate().skip(start_idx + 1) {
        if line.starts_with(&item_prefix) {
            end_idx = i;
            break;
        }
        if !line.trim().is_empty()
            && !line.starts_with('#')
            && !line.starts_with(char::is_whitespace)
        {
            end_idx = i;
            break;
        }
    }
    while end_idx > start_idx + 1 && lines[end_idx - 1].trim().is_empty() {
        end_idx -= 1;
    }

    let mut out = String::new();
    for line in &lines[..=rules_idx] {
        out.push_str(line);
        out.push('\n');
    }
    for line in &lines[start_idx..end_idx] {
        out.push_str(line);
        out.push('\n');
    }
    Some(out)
}
