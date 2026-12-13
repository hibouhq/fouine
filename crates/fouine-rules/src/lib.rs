#![forbid(unsafe_code)]

use std::{fmt, sync::OnceLock};

use aho_corasick::AhoCorasick;
use serde::{Deserialize, Serialize};

use fouine_core::{
    ContentDigest, DetMap, DetSet, DiagnosticCode, RuleId, SinkModelId, SourceModelId,
};
use fouine_ir::{LabelBitSet, LanguageId, SanitizerBitSet, SourceSpan, TaintModelSet, UnitFacts};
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
pub use matcher::{
    CmpOp, CstMatch, ParsedCstTokens, PatToken, RuleClause, clause_can_match_file_tokens,
    match_cst_clauses, match_cst_clauses_with_tokens, tokenize_pattern,
};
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

#[derive(Clone, Debug, Default)]
struct TopLevelRegexIndex {
    has_cst_or_dynamic_taint: bool,
    by_lang: DetMap<LanguageId, Vec<(usize, regex::Regex)>>,
    any_lang: Vec<(usize, regex::Regex)>,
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
    #[serde(skip)]
    top_level_regex_cache: OnceLock<TopLevelRegexIndex>,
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
            top_level_regex_cache: OnceLock::new(),
        };
        let _ = pack.ensure_prefilters();
        let _ = pack.ensure_secret_matcher();
        let _ = pack.ensure_top_level_regex_index();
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
        let _ = pack.ensure_top_level_regex_index();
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
                LanguageId::C,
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
                    .filter(|r| {
                        r.pattern_expr.is_some()
                            || r.rule_clause.is_some()
                            || r.dynamic_taint.is_some()
                    })
                    .map(|r| {
                        (
                            r.id.clone(),
                            r.pattern_expr.clone().unwrap_or(PatternExpr::Any),
                        )
                    })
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
    /// when no CST or dynamic-taint rules can match `source` (`ADR-007 §2.1`, `ADR-008 §3`).
    pub fn needs_cst_parse(&self, lang: LanguageId, source: &str, disable_prefilter: bool) -> bool {
        self.needs_cst_parse_for_path(lang, None, source, disable_prefilter)
    }

    /// Path- and Aho-Corasick-prefiltered check deciding whether `source` at `rel_path` requires
    /// `tree-sitter` CST parsing for any CST or `dynamic_taint` rule.
    pub fn needs_cst_parse_for_path(
        &self,
        lang: LanguageId,
        rel_path: Option<&str>,
        source: &str,
        disable_prefilter: bool,
    ) -> bool {
        let has_matching_rule = self.rules.iter().any(|r| {
            (r.rule_clause.is_some() || r.dynamic_taint.is_some())
                && LanguageId::rule_matches_unit(&r.languages, lang, rel_path)
                && rel_path.is_none_or(|p| r.matches_path(p))
        });
        if !has_matching_rule {
            return false;
        }
        if disable_prefilter {
            return true;
        }
        let cands = self.candidate_rule_set_for_path(lang, rel_path, source, false);
        if cands.is_empty() {
            return false;
        }
        self.rules.iter().any(|r| {
            (r.rule_clause.is_some() || r.dynamic_taint.is_some())
                && LanguageId::rule_matches_unit(&r.languages, lang, rel_path)
                && cands.contains(&r.id)
                && rel_path.is_none_or(|p| r.matches_path(p))
        })
    }

    fn candidate_rule_set_for_path(
        &self,
        lang: LanguageId,
        rel_path: Option<&str>,
        source: &str,
        disable_prefilter: bool,
    ) -> DetSet<RuleId> {
        if disable_prefilter {
            self.rules
                .iter()
                .filter(|r| LanguageId::rule_matches_unit(&r.languages, lang, rel_path))
                .map(|r| r.id.clone())
                .collect()
        } else {
            let pfs = self.ensure_prefilters();
            let mut out = pfs
                .get(&lang)
                .map(|pf| pf.candidate_rules(source.as_bytes()))
                .unwrap_or_default();
            if lang == LanguageId::C
                && LanguageId::is_c_header_path(rel_path)
                && let Some(cpp_pf) = pfs.get(&LanguageId::Cpp)
            {
                out.extend(cpp_pf.candidate_rules(source.as_bytes()));
            }
            out
        }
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
        let candidates = self.candidate_rule_set_for_path(lang, None, source, disable_prefilter);
        let active: Vec<(RuleId, RuleClause)> = self
            .rules
            .iter()
            .filter(|r| {
                LanguageId::rule_matches_unit(&r.languages, lang, None)
                    && candidates.contains(&r.id)
            })
            .filter_map(|r| r.rule_clause.clone().map(|c| (r.id.clone(), c)))
            .collect();

        match_cst_clauses(tree, source, &active)
    }

    /// Evaluates both structural CST rules and intra-file `dynamic_taint` rules in one pass,
    /// sharing a single `PrefilterIndex` scan and a single `ParsedCstTokens` extraction (`ADR-007 §2.2`).
    pub fn match_all_cst_and_dynamic_taint_rules(
        &self,
        tree: &tree_sitter::Tree,
        lang: LanguageId,
        rel_path: Option<&str>,
        source: &str,
        disable_prefilter: bool,
    ) -> Vec<CstMatch> {
        let candidates =
            self.candidate_rule_set_for_path(lang, rel_path, source, disable_prefilter);
        if candidates.is_empty() {
            return Vec::new();
        }

        let mut active_cst: Vec<(RuleId, RuleClause)> = Vec::new();
        let mut active_dt: Vec<&CompiledRule> = Vec::new();
        for r in &self.rules {
            if !LanguageId::rule_matches_unit(&r.languages, lang, rel_path)
                || !candidates.contains(&r.id)
                || !rel_path.is_none_or(|p| r.matches_path(p))
            {
                continue;
            }
            if let Some(ref c) = r.rule_clause {
                active_cst.push((r.id.clone(), c.clone()));
            }
            if r.dynamic_taint.is_some() {
                active_dt.push(r);
            }
        }
        if active_cst.is_empty() && active_dt.is_empty() {
            return Vec::new();
        }

        let parsed = ParsedCstTokens::extract(tree, source);
        let mut out = match_cst_clauses_with_tokens(tree, &parsed, &active_cst);
        for rule in active_dt {
            if let Some(ref dt) = rule.dynamic_taint {
                eval_dynamic_taint_on_tokens(&rule.id, dt, tree, &parsed, source, &mut out);
            }
        }
        out
    }

    fn ensure_top_level_regex_index(&self) -> &TopLevelRegexIndex {
        self.top_level_regex_cache.get_or_init(|| {
            let mut has_cst_or_dynamic_taint = false;
            let mut by_lang: DetMap<LanguageId, Vec<(usize, regex::Regex)>> = DetMap::new();
            let mut any_lang: Vec<(usize, regex::Regex)> = Vec::new();
            for (idx, r) in self.rules.iter().enumerate() {
                if r.rule_clause.is_some() || r.dynamic_taint.is_some() {
                    has_cst_or_dynamic_taint = true;
                    continue;
                }
                let Some(ref pat) = r.regex_pattern else {
                    continue;
                };
                let Ok(re) = regex::Regex::new(pat) else {
                    continue;
                };
                if r.languages.is_empty() {
                    any_lang.push((idx, re));
                } else {
                    for &lang in &r.languages {
                        by_lang.entry(lang).or_default().push((idx, re.clone()));
                    }
                }
            }
            TopLevelRegexIndex {
                has_cst_or_dynamic_taint,
                by_lang,
                any_lang,
            }
        })
    }

    #[inline]
    pub fn has_cst_or_dynamic_taint_rules(&self) -> bool {
        self.ensure_top_level_regex_index().has_cst_or_dynamic_taint
    }

    #[inline]
    pub fn has_top_level_regex_rules(&self) -> bool {
        let idx = self.ensure_top_level_regex_index();
        !idx.by_lang.is_empty() || !idx.any_lang.is_empty()
    }

    /// Evaluates standalone top-level `pattern-regex` rules (rules with `regex_pattern.is_some()`
    /// and no CST `rule_clause` / `dynamic_taint`) directly on `source` without `tree-sitter`.
    pub fn match_top_level_regex_rules(
        &self,
        lang: LanguageId,
        rel_path: Option<&str>,
        source: &str,
    ) -> Vec<CstMatch> {
        let idx = self.ensure_top_level_regex_index();
        if idx.by_lang.is_empty() && idx.any_lang.is_empty() {
            return Vec::new();
        }
        let mut out = Vec::new();
        let mut seen_rule_indices = DetSet::new();
        let mut eval_bucket = |bucket: &[(usize, regex::Regex)]| {
            for (rule_idx, re) in bucket {
                if !seen_rule_indices.insert(*rule_idx) {
                    continue;
                }
                let r = &self.rules[*rule_idx];
                if !rel_path.is_none_or(|p| r.matches_path(p)) {
                    continue;
                }
                for m in re.find_iter(source) {
                    out.push(CstMatch {
                        rule_id: r.id.clone(),
                        span: fouine_ir::SourceSpan::new(m.start() as u32, m.end() as u32),
                        normalized_match: m.as_str().trim().to_string(),
                        bindings: DetMap::new(),
                    });
                }
            }
        };
        if !idx.any_lang.is_empty() {
            eval_bucket(&idx.any_lang);
        }
        if let Some(bucket) = idx.by_lang.get(&lang) {
            eval_bucket(bucket);
        }
        if lang == LanguageId::C
            && LanguageId::is_c_header_path(rel_path)
            && let Some(bucket) = idx.by_lang.get(&LanguageId::Cpp)
        {
            eval_bucket(bucket);
        }
        out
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
        let candidates = self.candidate_rule_set_for_path(lang, None, source, false);
        let active_dt: Vec<&CompiledRule> = self
            .rules
            .iter()
            .filter(|r| {
                LanguageId::rule_matches_unit(&r.languages, lang, None)
                    && r.dynamic_taint.is_some()
                    && candidates.contains(&r.id)
            })
            .collect();
        if active_dt.is_empty() {
            return Vec::new();
        }
        let parsed = ParsedCstTokens::extract(tree, source);
        let mut out = Vec::new();
        for rule in active_dt {
            if let Some(ref dt) = rule.dynamic_taint {
                eval_dynamic_taint_on_tokens(&rule.id, dt, tree, &parsed, source, &mut out);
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

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DynamicTaintSource {
    pub clause: RuleClause,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requires: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub by_side_effect: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DynamicTaintSink {
    pub clause: RuleClause,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requires: Option<String>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct DynamicTaintClauses {
    pub sources: Vec<DynamicTaintSource>,
    pub propagators: Vec<RuleClause>,
    pub sanitizers: Vec<DynamicTaintSource>,
    pub sinks: Vec<DynamicTaintSink>,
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
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub path_includes: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub path_excludes: Vec<String>,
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
    pub fn matches_path(&self, rel_path: &str) -> bool {
        if self.path_includes.is_empty() && self.path_excludes.is_empty() {
            return true;
        }
        if !self.path_includes.is_empty()
            && !self
                .path_includes
                .iter()
                .any(|pat| opengrep_path_pattern_matches(pat, rel_path))
        {
            return false;
        }
        if self
            .path_excludes
            .iter()
            .any(|pat| opengrep_path_pattern_matches(pat, rel_path))
        {
            return false;
        }
        true
    }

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

    let (path_includes, path_excludes) = extract_rule_paths(val.get("paths"));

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
        path_includes,
        path_excludes,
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

fn compile_dynamic_source_list(
    val: Option<&serde_json::Value>,
) -> Result<Vec<DynamicTaintSource>, RuleCompileError> {
    let mut out = Vec::new();
    if let Some(seq) = val.and_then(|v| v.as_array()) {
        for item in seq {
            if let Some(clause) = compile_rule_clause(item)? {
                out.push(DynamicTaintSource {
                    clause,
                    label: item
                        .get("label")
                        .and_then(|v| v.as_str())
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(String::from),
                    requires: item
                        .get("requires")
                        .and_then(|v| v.as_str())
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(String::from),
                    by_side_effect: item
                        .get("by-side-effect")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false),
                });
            }
        }
    }
    Ok(out)
}

fn compile_dynamic_sink_list(
    val: Option<&serde_json::Value>,
) -> Result<Vec<DynamicTaintSink>, RuleCompileError> {
    let mut out = Vec::new();
    if let Some(seq) = val.and_then(|v| v.as_array()) {
        for item in seq {
            if let Some(clause) = compile_rule_clause(item)? {
                out.push(DynamicTaintSink {
                    clause,
                    requires: item
                        .get("requires")
                        .and_then(|v| v.as_str())
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(String::from),
                });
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

    let mut pattern_expr = extract_pattern_expr(val)?;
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
        let sources = compile_dynamic_source_list(val.get("pattern-sources"))?;
        let propagators = compile_clause_list(val.get("pattern-propagators"))?;
        let sanitizers = compile_dynamic_source_list(val.get("pattern-sanitizers"))?;
        let sinks = compile_dynamic_sink_list(val.get("pattern-sinks"))?;
        let uses_labels_or_side_effects = sources
            .iter()
            .any(|s| s.label.is_some() || s.requires.is_some() || s.by_side_effect)
            || sanitizers
                .iter()
                .any(|s| s.label.is_some() || s.requires.is_some() || s.by_side_effect)
            || sinks.iter().any(|s| s.requires.is_some());

        let (src_id, sink_id, san_mask, lowered_to_flow_ir) = if uses_labels_or_side_effects {
            (SourceModelId(0), SinkModelId(0), 0u64, false)
        } else {
            let src_clauses: Vec<RuleClause> = sources.iter().map(|s| s.clause.clone()).collect();
            let san_clauses: Vec<RuleClause> =
                sanitizers.iter().map(|s| s.clause.clone()).collect();
            let sink_clauses: Vec<RuleClause> = sinks.iter().map(|s| s.clause.clone()).collect();
            taint_models::lower_opengrep_taint_to_models(
                &id,
                &languages,
                &src_clauses,
                &propagators,
                &san_clauses,
                &sink_clauses,
                repo_local_only,
                taint_models_out,
            )
        };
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
        if !lowered_to_flow_ir && fallback_dt.is_some() {
            if pattern_expr.is_none() {
                pattern_expr = extract_taint_pattern_expr(val)?;
            }
            (RuleMode::Search, fallback_dt)
        } else {
            (
                RuleMode::Taint {
                    source_models: vec![src_id],
                    sink_models: vec![sink_id],
                    required_labels: 1,
                    sanitizer_mask: san_mask,
                },
                fallback_dt,
            )
        }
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
    let (path_includes, path_excludes) = extract_rule_paths(val.get("paths"));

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
        path_includes,
        path_excludes,
    })
}

fn tokenize_checked(snippet: &str) -> Result<Vec<PatToken>, RuleCompileError> {
    let toks = tokenize_pattern(snippet);
    matcher::validate_pat_tokens(&toks).map_err(|msg| RuleCompileError {
        code: DiagnosticCode::RuleUnsupportedOp,
        source: "pattern".into(),
        message: msg,
    })?;
    Ok(toks)
}

const DEFAULT_TAINT_LABEL: &str = "__DEFAULT__";

fn is_single_var_ident(tok: &str) -> bool {
    !tok.is_empty()
        && !matches!(tok, "true" | "false" | "null" | "nil" | "this" | "self")
        && tok
            .chars()
            .next()
            .is_some_and(|c| c.is_alphabetic() || c == '_' || c == '$')
        && tok
            .chars()
            .all(|c| c.is_alphanumeric() || c == '_' || c == '$')
}

fn contains_ident_word(haystack: &str, ident: &str) -> bool {
    if ident.is_empty() {
        return false;
    }
    let bytes = haystack.as_bytes();
    let mut search_from = 0usize;
    while let Some(rel) = haystack[search_from..].find(ident) {
        let start = search_from + rel;
        let end = start + ident.len();
        let left_ok = start == 0 || {
            let ch = haystack[..start].chars().next_back().unwrap();
            !(ch.is_alphanumeric() || ch == '_' || ch == '$')
        };
        let right_ok = end == bytes.len() || {
            let ch = haystack[end..].chars().next().unwrap();
            !(ch.is_alphanumeric() || ch == '_' || ch == '$')
        };
        if left_ok && right_ok {
            return true;
        }
        let step = haystack[start..].chars().next().map_or(1, char::len_utf8);
        search_from = start + step;
    }
    false
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum ReqTok<'a> {
    LParen,
    RParen,
    And,
    Or,
    Not,
    Label(&'a str),
}

fn tokenize_requires(expr: &str) -> Vec<ReqTok<'_>> {
    let mut out = Vec::new();
    let bytes = expr.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i].is_ascii_whitespace() {
            i += 1;
        } else if bytes[i] == b'(' {
            out.push(ReqTok::LParen);
            i += 1;
        } else if bytes[i] == b')' {
            out.push(ReqTok::RParen);
            i += 1;
        } else {
            let start = i;
            while i < bytes.len()
                && !bytes[i].is_ascii_whitespace()
                && bytes[i] != b'('
                && bytes[i] != b')'
            {
                i += 1;
            }
            let word = &expr[start..i];
            match word {
                "and" | "AND" => out.push(ReqTok::And),
                "or" | "OR" => out.push(ReqTok::Or),
                "not" | "NOT" => out.push(ReqTok::Not),
                _ => out.push(ReqTok::Label(word)),
            }
        }
    }
    out
}

fn eval_req_or(toks: &[ReqTok<'_>], pos: &mut usize, labels: &DetSet<String>) -> bool {
    let mut val = eval_req_and(toks, pos, labels);
    while toks.get(*pos) == Some(&ReqTok::Or) {
        *pos += 1;
        let rhs = eval_req_and(toks, pos, labels);
        val = val || rhs;
    }
    val
}

fn eval_req_and(toks: &[ReqTok<'_>], pos: &mut usize, labels: &DetSet<String>) -> bool {
    let mut val = eval_req_not(toks, pos, labels);
    while toks.get(*pos) == Some(&ReqTok::And) {
        *pos += 1;
        let rhs = eval_req_not(toks, pos, labels);
        val = val && rhs;
    }
    val
}

fn eval_req_not(toks: &[ReqTok<'_>], pos: &mut usize, labels: &DetSet<String>) -> bool {
    if toks.get(*pos) == Some(&ReqTok::Not) {
        *pos += 1;
        return !eval_req_not(toks, pos, labels);
    }
    match toks.get(*pos) {
        Some(ReqTok::LParen) => {
            *pos += 1;
            let inner = eval_req_or(toks, pos, labels);
            if toks.get(*pos) == Some(&ReqTok::RParen) {
                *pos += 1;
            }
            inner
        }
        Some(ReqTok::Label(lbl)) => {
            *pos += 1;
            labels.contains(*lbl)
        }
        _ => false,
    }
}

fn eval_requires_expr(expr: Option<&str>, labels: &DetSet<String>) -> bool {
    let Some(raw) = expr else {
        return !labels.is_empty();
    };
    let toks = tokenize_requires(raw);
    if toks.is_empty() {
        return !labels.is_empty();
    }
    let mut pos = 0usize;
    eval_req_or(&toks, &mut pos, labels)
}

fn clause_focus_metavar(clause: &RuleClause) -> Option<&str> {
    match clause {
        RuleClause::FocusMetavariable(mv) => Some(mv.as_str()),
        RuleClause::Patterns(list) | RuleClause::PatternEither(list) => {
            list.iter().find_map(clause_focus_metavar)
        }
        _ => None,
    }
}

fn extract_self_lhs_ident(text: &str) -> Option<String> {
    let mut depth = 0isize;
    let bytes = text.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth -= 1,
            b'=' if depth == 0
                && !bytes[i..].starts_with(b"==")
                && !(i > 0 && matches!(bytes[i - 1], b'!' | b'<' | b'>' | b'=')) =>
            {
                let lhs_end = if i > 0 && matches!(bytes[i - 1], b':' | b'+' | b'-' | b'*' | b'/') {
                    i - 1
                } else {
                    i
                };
                let ident = text[..lhs_end]
                    .split_whitespace()
                    .last()?
                    .trim_matches(|c: char| !c.is_alphanumeric() && c != '_' && c != '$');
                return is_single_var_ident(ident).then(|| ident.to_string());
            }
            _ => {}
        }
        i += 1;
    }
    None
}

fn extract_dynamic_lhs_ident(
    parsed: &ParsedCstTokens<'_>,
    source: &str,
    span: SourceSpan,
) -> Option<String> {
    let start = span.start_byte as usize;
    let end = (span.end_byte as usize).min(source.len());
    if let Some(self_txt) = source.get(start..end)
        && let Some(lhs) = extract_self_lhs_ident(self_txt)
    {
        return Some(lhs);
    }

    let tokens = &parsed.tokens;
    let expr_idx = tokens.partition_point(|t| t.start < start);
    if expr_idx > 0 {
        let mut i = expr_idx - 1;
        loop {
            let cur = &tokens[i];
            let next_start = if i + 1 < tokens.len() {
                tokens[i + 1].start
            } else {
                start
            };
            let gap = source
                .get(cur.end..next_start.min(source.len()))
                .unwrap_or("");
            if gap.contains('\n') && !matches!(cur.text, "=" | ":=" | "+=" | "+" | "(" | "," | ".")
            {
                break;
            }
            if matches!(cur.text, ";" | "{" | "}") {
                break;
            }
            if matches!(cur.text, "=" | ":=" | "+=") {
                if i > 0 {
                    let prev_txt = tokens[i - 1].text;
                    if is_single_var_ident(prev_txt) {
                        return Some(prev_txt.to_string());
                    }
                }
                break;
            }
            if i == 0 {
                break;
            }
            i -= 1;
        }
    }
    assigned_lhs_ident(source, start)
}

fn extract_side_effect_targets(
    clause: &RuleClause,
    m: &CstMatch,
    source: &str,
    parsed: &ParsedCstTokens<'_>,
    by_side_effect: bool,
) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(mv) = clause_focus_metavar(clause)
        && let Some(val) = m.bindings.get(mv)
        && is_single_var_ident(val.trim())
    {
        out.push(val.trim().to_string());
    }
    if let Some(lhs) = extract_dynamic_lhs_ident(parsed, source, m.span)
        && !out.contains(&lhs)
    {
        out.push(lhs);
    }
    if out.is_empty() {
        let snippet = source
            .get(m.span.start_byte as usize..m.span.end_byte as usize)
            .unwrap_or("")
            .trim();
        let recv = snippet
            .split(|c: char| !c.is_alphanumeric() && c != '_' && c != '$')
            .find(|s| !s.is_empty())
            .unwrap_or("");
        let rest = snippet.get(recv.len()..).unwrap_or("").trim_start();
        if is_single_var_ident(recv)
            && ((by_side_effect && rest.starts_with('.')) || rest.starts_with(".append("))
        {
            out.push(recv.to_string());
        } else if by_side_effect {
            for val in m.bindings.values() {
                let t = val.trim();
                if is_single_var_ident(t) && !out.contains(&t.to_string()) {
                    out.push(t.to_string());
                }
            }
        }
    }
    out
}

fn extract_typed_param_ident<'a>(
    parsed: &'a ParsedCstTokens<'a>,
    span: SourceSpan,
) -> Option<&'a str> {
    let start = span.start_byte as usize;
    let end = span.end_byte as usize;
    let toks = parsed.tokens_in_span(start, end);
    if toks.len() < 2 {
        return None;
    }
    let last = toks[toks.len() - 1];
    let prev = toks[toks.len() - 2];
    if !is_single_var_ident(last)
        || prev == "."
        || !(is_single_var_ident(prev) || matches!(prev, ">" | "]" | "*" | "&" | "?"))
    {
        return None;
    }
    let prefix_ok = toks[..toks.len() - 1].iter().all(|t| {
        is_single_var_ident(t)
            || matches!(
                *t,
                "@" | "." | "<" | ">" | "," | "[" | "]" | "*" | "&" | "?" | "..."
            )
    });
    prefix_ok.then_some(last)
}

fn collect_param_names_from_node(
    param_list: tree_sitter::Node<'_>,
    source: &str,
) -> DetSet<String> {
    let mut out = DetSet::new();
    let mut cursor = param_list.walk();
    for param in param_list.named_children(&mut cursor) {
        let mut fc = param.walk();
        let mut found_field = false;
        for field in ["name", "pattern"] {
            for n in param.children_by_field_name(field, &mut fc) {
                if let Some(txt) = source.get(n.start_byte()..n.end_byte()) {
                    let trimmed = txt.trim();
                    if is_single_var_ident(trimmed) {
                        out.insert(trimmed.to_string());
                        found_field = true;
                    }
                }
            }
        }
        if !found_field
            && matches!(param.kind(), "identifier" | "simple_identifier")
            && let Some(txt) = source.get(param.start_byte()..param.end_byte())
        {
            let trimmed = txt.trim();
            if is_single_var_ident(trimmed) {
                out.insert(trimmed.to_string());
            }
        }
    }
    out
}

fn collect_fn_scopes(tree: &tree_sitter::Tree, source: &str) -> Vec<(u32, u32, DetSet<String>)> {
    let mut scopes = Vec::new();
    let mut stack = vec![tree.root_node()];
    while let Some(node) = stack.pop() {
        let kind = node.kind();
        if matches!(
            kind,
            "method_declaration"
                | "constructor_declaration"
                | "compact_constructor_declaration"
                | "function_declaration"
                | "function_definition"
                | "method_definition"
                | "function_item"
        ) {
            let params_node = node.child_by_field_name("parameters").or_else(|| {
                let mut c = node.walk();
                node.named_children(&mut c).find(|ch| {
                    matches!(
                        ch.kind(),
                        "formal_parameters"
                            | "parameters"
                            | "parameter_list"
                            | "function_value_parameters"
                    )
                })
            });
            let params = params_node
                .map(|p| collect_param_names_from_node(p, source))
                .unwrap_or_default();
            scopes.push((node.start_byte() as u32, node.end_byte() as u32, params));
        } else {
            let mut c = node.walk();
            let children: Vec<_> = node.named_children(&mut c).collect();
            for ch in children.into_iter().rev() {
                stack.push(ch);
            }
        }
    }
    scopes.sort_by_key(|(s, e, _)| (*s, *e));
    scopes
}

#[derive(Clone, Copy)]
enum DynamicEvKind {
    Src,
    San,
    Sink,
}

#[derive(Clone, Copy)]
struct DynamicEv {
    kind: DynamicEvKind,
    idx: usize,
    m_idx: usize,
    end_byte: u32,
    start_byte: u32,
}

struct DynamicTaintCtx<'a> {
    rule_id: &'a RuleId,
    dt: &'a DynamicTaintClauses,
    src_matches: &'a [CstMatch],
    san_matches: &'a [CstMatch],
    sink_matches: &'a [CstMatch],
    parsed: &'a ParsedCstTokens<'a>,
    source: &'a str,
}

fn collect_active_dynamic_labels(
    source: &str,
    span: SourceSpan,
    directs: &[(SourceSpan, String)],
    vars: &DetMap<String, DetSet<String>>,
) -> DetSet<String> {
    let mut active = DetSet::new();
    for (ds_span, lbl) in directs {
        if ds_span.start_byte >= span.start_byte && ds_span.end_byte <= span.end_byte {
            active.insert(lbl.clone());
        }
    }
    let slice_src = source
        .get(span.start_byte as usize..span.end_byte as usize)
        .unwrap_or("");
    for (var, lbls) in vars {
        if contains_ident_word(slice_src, var) {
            for l in lbls {
                active.insert(l.clone());
            }
        }
    }
    active
}

fn run_dynamic_taint_events(
    events: &[DynamicEv],
    ctx: &DynamicTaintCtx<'_>,
    var_labels: &mut DetMap<String, DetSet<String>>,
    sanitized_vars: &mut DetSet<String>,
    direct_sources: &mut Vec<(SourceSpan, String)>,
    out: &mut Vec<CstMatch>,
) {
    for &ev in events {
        match ev.kind {
            DynamicEvKind::Src => {
                let spec = &ctx.dt.sources[ev.idx];
                let sm = &ctx.src_matches[ev.m_idx];
                if let Some(ref req) = spec.requires {
                    let active = collect_active_dynamic_labels(
                        ctx.source,
                        sm.span,
                        direct_sources,
                        var_labels,
                    );
                    if !eval_requires_expr(Some(req.as_str()), &active) {
                        continue;
                    }
                }
                let lbl = spec
                    .label
                    .as_deref()
                    .unwrap_or(DEFAULT_TAINT_LABEL)
                    .to_string();
                if let Some(lhs) = extract_dynamic_lhs_ident(ctx.parsed, ctx.source, sm.span) {
                    sanitized_vars.remove(&lhs);
                    direct_sources.push((sm.span, lbl.clone()));
                    var_labels.entry(lhs).or_default().insert(lbl);
                } else {
                    let self_txt = ctx
                        .source
                        .get(sm.span.start_byte as usize..sm.span.end_byte as usize)
                        .unwrap_or("")
                        .trim();
                    if is_single_var_ident(self_txt) && sanitized_vars.contains(self_txt) {
                        continue;
                    }
                    let mut targets = extract_side_effect_targets(
                        &spec.clause,
                        sm,
                        ctx.source,
                        ctx.parsed,
                        spec.by_side_effect,
                    );
                    if is_single_var_ident(self_txt) {
                        if !targets.contains(&self_txt.to_string()) {
                            targets.push(self_txt.to_string());
                        }
                    } else if let Some(param_ident) = extract_typed_param_ident(ctx.parsed, sm.span)
                        && !targets.contains(&param_ident.to_string())
                    {
                        targets.push(param_ident.to_string());
                    }
                    direct_sources.push((sm.span, lbl.clone()));
                    for v in targets {
                        if !sanitized_vars.contains(&v) {
                            var_labels.entry(v).or_default().insert(lbl.clone());
                        }
                    }
                }
            }
            DynamicEvKind::San => {
                let spec = &ctx.dt.sanitizers[ev.idx];
                let san_m = &ctx.san_matches[ev.m_idx];
                if let Some(ref req) = spec.requires {
                    let active = collect_active_dynamic_labels(
                        ctx.source,
                        san_m.span,
                        direct_sources,
                        var_labels,
                    );
                    if !eval_requires_expr(Some(req.as_str()), &active) {
                        continue;
                    }
                }
                if let Some(ref lbl) = spec.label {
                    direct_sources.retain(|(ds_span, ds_lbl)| {
                        !(ds_lbl == lbl
                            && ds_span.start_byte >= san_m.span.start_byte
                            && ds_span.end_byte <= san_m.span.end_byte)
                    });
                } else {
                    direct_sources.retain(|(ds_span, _)| {
                        !(ds_span.start_byte >= san_m.span.start_byte
                            && ds_span.end_byte <= san_m.span.end_byte)
                    });
                }
                let targets =
                    extract_side_effect_targets(&spec.clause, san_m, ctx.source, ctx.parsed, true);
                for var in targets {
                    if let Some(ref lbl) = spec.label {
                        if let Some(set) = var_labels.get_mut(&var) {
                            set.remove(lbl);
                            if set.is_empty() {
                                var_labels.remove(&var);
                            }
                        }
                    } else {
                        var_labels.remove(&var);
                        sanitized_vars.insert(var);
                    }
                }
            }
            DynamicEvKind::Sink => {
                let spec = &ctx.dt.sinks[ev.idx];
                let sink = &ctx.sink_matches[ev.m_idx];
                let active = collect_active_dynamic_labels(
                    ctx.source,
                    sink.span,
                    direct_sources,
                    var_labels,
                );
                if eval_requires_expr(spec.requires.as_deref(), &active) {
                    out.push(CstMatch {
                        rule_id: ctx.rule_id.clone(),
                        span: sink.span,
                        normalized_match: sink.normalized_match.clone(),
                        bindings: sink.bindings.clone(),
                    });
                }
            }
        }
    }
}

fn eval_dynamic_taint_on_tokens<'a>(
    rule_id: &RuleId,
    dt: &DynamicTaintClauses,
    tree: &'a tree_sitter::Tree,
    parsed: &ParsedCstTokens<'a>,
    source: &str,
    out: &mut Vec<CstMatch>,
) {
    let has_primary_src_spec = dt.sources.iter().any(|s| s.requires.is_none());
    let src_can_match = if has_primary_src_spec {
        dt.sources
            .iter()
            .filter(|s| s.requires.is_none())
            .any(|s| clause_can_match_file_tokens(&s.clause, parsed.token_set()))
    } else {
        dt.sources
            .iter()
            .any(|s| clause_can_match_file_tokens(&s.clause, parsed.token_set()))
    };
    if !src_can_match
        || !dt
            .sinks
            .iter()
            .any(|s| clause_can_match_file_tokens(&s.clause, parsed.token_set()))
    {
        return;
    }

    let src_rules: Vec<(RuleId, RuleClause)> = dt
        .sources
        .iter()
        .enumerate()
        .map(|(i, s)| (RuleId::new(format!("src_{i}")), s.clause.clone()))
        .collect();
    let src_matches = match_cst_clauses_with_tokens(tree, parsed, &src_rules);
    if src_matches.is_empty() {
        return;
    }

    let sink_rules: Vec<(RuleId, RuleClause)> = dt
        .sinks
        .iter()
        .enumerate()
        .map(|(i, s)| (RuleId::new(format!("sink_{i}")), s.clause.clone()))
        .collect();
    let sink_matches = match_cst_clauses_with_tokens(tree, parsed, &sink_rules);
    if sink_matches.is_empty() {
        return;
    }

    let san_matches = if dt.sanitizers.is_empty() {
        Vec::new()
    } else {
        let san_rules: Vec<(RuleId, RuleClause)> = dt
            .sanitizers
            .iter()
            .enumerate()
            .map(|(i, s)| (RuleId::new(format!("san_{i}")), s.clause.clone()))
            .collect();
        match_cst_clauses_with_tokens(tree, parsed, &san_rules)
    };

    let mut events = Vec::with_capacity(src_matches.len() + san_matches.len() + sink_matches.len());
    for (mi, m) in src_matches.iter().enumerate() {
        if let Some(idx) = m
            .rule_id
            .as_str()
            .strip_prefix("src_")
            .and_then(|s| s.parse().ok())
        {
            events.push(DynamicEv {
                kind: DynamicEvKind::Src,
                idx,
                m_idx: mi,
                end_byte: m.span.end_byte,
                start_byte: m.span.start_byte,
            });
        }
    }
    for (mi, m) in san_matches.iter().enumerate() {
        if let Some(idx) = m
            .rule_id
            .as_str()
            .strip_prefix("san_")
            .and_then(|s| s.parse().ok())
        {
            events.push(DynamicEv {
                kind: DynamicEvKind::San,
                idx,
                m_idx: mi,
                end_byte: m.span.end_byte,
                start_byte: m.span.start_byte,
            });
        }
    }
    for (mi, m) in sink_matches.iter().enumerate() {
        if let Some(idx) = m
            .rule_id
            .as_str()
            .strip_prefix("sink_")
            .and_then(|s| s.parse().ok())
        {
            events.push(DynamicEv {
                kind: DynamicEvKind::Sink,
                idx,
                m_idx: mi,
                end_byte: m.span.end_byte,
                start_byte: m.span.start_byte,
            });
        }
    }
    events.sort_by_key(|e| {
        let ord = match e.kind {
            DynamicEvKind::Src => 0u8,
            DynamicEvKind::San => 1u8,
            DynamicEvKind::Sink => 2u8,
        };
        (e.end_byte, e.start_byte, ord, e.idx)
    });

    let ctx = DynamicTaintCtx {
        rule_id,
        dt,
        src_matches: &src_matches,
        san_matches: &san_matches,
        sink_matches: &sink_matches,
        parsed,
        source,
    };

    let fn_scopes = collect_fn_scopes(tree, source);
    if fn_scopes.is_empty() {
        let mut var_labels = DetMap::new();
        let mut sanitized_vars = DetSet::new();
        let mut direct_sources = Vec::new();
        run_dynamic_taint_events(
            &events,
            &ctx,
            &mut var_labels,
            &mut sanitized_vars,
            &mut direct_sources,
            out,
        );
        return;
    }

    let mut top_events = Vec::new();
    let mut fn_events: Vec<Vec<DynamicEv>> = vec![Vec::new(); fn_scopes.len()];
    for ev in events {
        if let Some(fi) = fn_scopes
            .iter()
            .position(|(fs, fe, _)| ev.start_byte >= *fs && ev.end_byte <= *fe)
        {
            fn_events[fi].push(ev);
        } else {
            top_events.push(ev);
        }
    }

    let mut seed_var_labels = DetMap::new();
    let mut seed_sanitized_vars = DetSet::new();
    let mut seed_direct_sources = Vec::new();
    if !top_events.is_empty() {
        run_dynamic_taint_events(
            &top_events,
            &ctx,
            &mut seed_var_labels,
            &mut seed_sanitized_vars,
            &mut seed_direct_sources,
            out,
        );
    }

    for (fi, (_, _, fn_params)) in fn_scopes.iter().enumerate() {
        if !fn_events[fi]
            .iter()
            .any(|e| matches!(e.kind, DynamicEvKind::Sink))
        {
            continue;
        }
        let mut local_vars = seed_var_labels.clone();
        let mut local_sanitized = seed_sanitized_vars.clone();
        for p in fn_params {
            local_vars.remove(p);
            local_sanitized.remove(p);
        }
        let mut local_direct = seed_direct_sources.clone();
        run_dynamic_taint_events(
            &fn_events[fi],
            &ctx,
            &mut local_vars,
            &mut local_sanitized,
            &mut local_direct,
            out,
        );
    }
}

fn extract_rule_paths(paths_val: Option<&serde_json::Value>) -> (Vec<String>, Vec<String>) {
    let Some(obj) = paths_val.and_then(|v| v.as_object()) else {
        return (Vec::new(), Vec::new());
    };
    let read_list = |key: &str| -> Vec<String> {
        obj.get(key)
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|item| item.as_str().map(str::trim))
                    .filter(|s| !s.is_empty())
                    .map(String::from)
                    .collect()
            })
            .unwrap_or_default()
    };
    (read_list("include"), read_list("exclude"))
}

fn opengrep_path_pattern_matches(raw_pat: &str, rel_path: &str) -> bool {
    let norm_path = rel_path.trim_start_matches("./").replace('\\', "/");
    let pat_trimmed = raw_pat.trim().replace('\\', "/");
    let pat_trimmed = pat_trimmed.trim_start_matches("./");
    if pat_trimmed.is_empty() {
        return false;
    }
    let anchored = pat_trimmed.starts_with('/');
    let pat = pat_trimmed.trim_start_matches('/');
    if pat.is_empty() {
        return true;
    }
    if let Some(dir) = pat.strip_suffix('/') {
        return glob_matches(&format!("{dir}/**"), &norm_path)
            || (!anchored && glob_matches(&format!("**/{dir}/**"), &norm_path));
    }
    if !pat.contains('/') && !anchored {
        let base = norm_path.rsplit('/').next().unwrap_or(&norm_path);
        return glob_matches(pat, base)
            || norm_path.split('/').any(|seg| glob_matches(pat, seg))
            || glob_matches(pat, &norm_path);
    }
    glob_matches(pat, &norm_path)
        || (!anchored && glob_matches(&format!("**/{pat}"), &norm_path))
        || (!pat.contains('*')
            && !pat.contains('?')
            && (glob_matches(&format!("{pat}/**"), &norm_path)
                || (!anchored && glob_matches(&format!("**/{pat}/**"), &norm_path))))
}

fn compile_rule_clause(val: &serde_json::Value) -> Result<Option<RuleClause>, RuleCompileError> {
    let mut parts: Vec<RuleClause> = Vec::new();

    if let Some(p) = val.get("pattern").and_then(|v| v.as_str()) {
        parts.push(RuleClause::Pattern(tokenize_checked(p)?));
    }
    if let Some(p) = val.get("pattern-inside").and_then(|v| v.as_str()) {
        parts.push(RuleClause::PatternInside(tokenize_checked(p)?));
    }
    if let Some(p) = val.get("pattern-not").and_then(|v| v.as_str()) {
        parts.push(RuleClause::PatternNot(tokenize_checked(p)?));
    }
    if let Some(p) = val.get("pattern-not-inside").and_then(|v| v.as_str()) {
        parts.push(RuleClause::PatternNotInside(tokenize_checked(p)?));
    }
    if let Some(re) = val
        .get("pattern-regex")
        .and_then(|v| v.as_str())
        .filter(|_| val.get("id").is_none())
    {
        regex::Regex::new(re).map_err(|e| RuleCompileError {
            code: DiagnosticCode::RuleUnsupportedOp,
            source: "pattern-regex".into(),
            message: format!("invalid pattern-regex: {e}"),
        })?;
        parts.push(RuleClause::PatternRegex(re.to_string()));
    }
    if let Some(fmv) = val.get("focus-metavariable") {
        if let Some(var) = fmv.as_str() {
            parts.push(RuleClause::FocusMetavariable(var.trim().to_string()));
        } else if let Some(seq) = fmv.as_array() {
            let vars: Vec<RuleClause> = seq
                .iter()
                .filter_map(|v| v.as_str())
                .map(|s| RuleClause::FocusMetavariable(s.trim().to_string()))
                .collect();
            match vars.len() {
                0 => {}
                1 => parts.extend(vars),
                _ => parts.push(RuleClause::PatternEither(vars)),
            }
        }
    }
    if let Some(mvr) = val.get("metavariable-regex") {
        let (Some(mv), Some(re)) = (
            mvr.get("metavariable").and_then(|v| v.as_str()),
            mvr.get("regex").and_then(|v| v.as_str()),
        ) else {
            return Err(RuleCompileError {
                code: DiagnosticCode::RuleUnsupportedOp,
                source: "metavariable-regex".into(),
                message: "metavariable-regex requires string `metavariable` and `regex`".into(),
            });
        };
        regex::Regex::new(re).map_err(|e| RuleCompileError {
            code: DiagnosticCode::RuleUnsupportedOp,
            source: "metavariable-regex".into(),
            message: format!("invalid metavariable regex: {e}"),
        })?;
        parts.push(RuleClause::MetavariableRegex {
            metavariable: mv.trim().to_string(),
            regex: re.to_string(),
        });
    }
    if let Some(mvp) = val.get("metavariable-pattern") {
        if mvp.get("language").is_some() {
            return Err(RuleCompileError {
                code: DiagnosticCode::RuleUnsupportedOp,
                source: "metavariable-pattern".into(),
                message: "cross-language `metavariable-pattern.language` is unsupported".into(),
            });
        }
        let Some(mv) = mvp.get("metavariable").and_then(|v| v.as_str()) else {
            return Err(RuleCompileError {
                code: DiagnosticCode::RuleUnsupportedOp,
                source: "metavariable-pattern".into(),
                message: "metavariable-pattern requires `metavariable`".into(),
            });
        };
        let Some(sub) = compile_rule_clause(mvp)? else {
            return Err(RuleCompileError {
                code: DiagnosticCode::RuleUnsupportedOp,
                source: "metavariable-pattern".into(),
                message: "metavariable-pattern contains no supported inner pattern".into(),
            });
        };
        parts.push(RuleClause::MetavariablePattern {
            metavariable: mv.trim().to_string(),
            clause: Box::new(sub),
        });
    }
    if let Some(mvc) = val.get("metavariable-comparison") {
        let base = mvc
            .get("base")
            .and_then(|v| v.as_u64())
            .and_then(|n| u32::try_from(n).ok());
        let Some(comp) = mvc.get("comparison").and_then(|v| v.as_str()) else {
            return Err(RuleCompileError {
                code: DiagnosticCode::RuleUnsupportedOp,
                source: "metavariable-comparison".into(),
                message: "metavariable-comparison requires `comparison` string".into(),
            });
        };
        let Some((mv, op, rhs, bitand_mask)) = matcher::parse_comparison_expr(comp, base) else {
            return Err(RuleCompileError {
                code: DiagnosticCode::RuleUnsupportedOp,
                source: "metavariable-comparison".into(),
                message: format!("unsupported metavariable-comparison expression `{comp}`"),
            });
        };
        parts.push(RuleClause::MetavariableComparison {
            metavariable: mv,
            op,
            rhs,
            base,
            bitand_mask,
        });
    }
    if let Some(seq) = val.get("patterns").and_then(|v| v.as_array()) {
        let mut out = Vec::new();
        for item in seq {
            if let Some(sub) = compile_rule_clause(item)? {
                out.push(sub);
            }
        }
        parts.push(RuleClause::Patterns(out));
    }
    if let Some(seq) = val.get("pattern-either").and_then(|v| v.as_array()) {
        let mut out = Vec::new();
        for item in seq {
            if let Some(sub) = compile_rule_clause(item)? {
                out.push(sub);
            }
        }
        parts.push(RuleClause::PatternEither(out));
    }

    match parts.len() {
        0 => Ok(None),
        1 => Ok(parts.into_iter().next()),
        _ => Ok(Some(RuleClause::Patterns(parts))),
    }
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
    let mut parts: Vec<PatternExpr> = Vec::new();

    if let Some(pat) = val.get("pattern").and_then(|v| v.as_str()) {
        parts.push(PatternExpr::from_code_snippet(pat));
    }
    if let Some(pat) = val.get("pattern-inside").and_then(|v| v.as_str()) {
        parts.push(PatternExpr::from_code_snippet(pat));
    }
    if let Some(pat) = val.get("pattern-not").and_then(|v| v.as_str()) {
        parts.push(PatternExpr::Not(Box::new(PatternExpr::from_code_snippet(
            pat,
        ))));
    }
    if let Some(pat) = val.get("pattern-not-inside").and_then(|v| v.as_str()) {
        parts.push(PatternExpr::Not(Box::new(PatternExpr::from_code_snippet(
            pat,
        ))));
    }
    if let Some(seq) = val.get("patterns").and_then(|v| v.as_array()) {
        let mut children = Vec::new();
        for item in seq {
            if let Some(sub) = extract_pattern_expr(item)? {
                children.push(sub);
            }
        }
        if !children.is_empty() {
            parts.push(PatternExpr::And(children));
        }
    }
    if let Some(seq) = val.get("pattern-either").and_then(|v| v.as_array()) {
        let mut children = Vec::new();
        for item in seq {
            // Soundness: an unconstrained `None` branch in `OR` must become `PatternExpr::Any`
            // so `LiteralFormula` never drops a file that could match that branch (`ADR-007 §2.1`).
            children.push(extract_pattern_expr(item)?.unwrap_or(PatternExpr::Any));
        }
        if !children.is_empty() {
            parts.push(PatternExpr::Or(children));
        }
    }

    match parts.len() {
        0 => Ok(None),
        1 => Ok(parts.into_iter().next()),
        _ => Ok(Some(PatternExpr::And(parts))),
    }
}

fn extract_taint_clause_list_expr(
    val: Option<&serde_json::Value>,
    primary_only: bool,
) -> Result<PatternExpr, RuleCompileError> {
    let Some(seq) = val.and_then(|v| v.as_array()) else {
        return Ok(PatternExpr::Any);
    };
    if seq.is_empty() {
        return Ok(PatternExpr::Any);
    }
    let mut branches = Vec::with_capacity(seq.len());
    for item in seq {
        if primary_only && item.get("requires").is_some() {
            continue;
        }
        branches.push(extract_pattern_expr(item)?.unwrap_or(PatternExpr::Any));
    }
    if branches.is_empty() {
        return Ok(PatternExpr::Any);
    }
    Ok(PatternExpr::Or(branches))
}

fn extract_taint_pattern_expr(
    val: &serde_json::Value,
) -> Result<Option<PatternExpr>, RuleCompileError> {
    let src_expr = extract_taint_clause_list_expr(val.get("pattern-sources"), true)?;
    let sink_expr = extract_taint_clause_list_expr(val.get("pattern-sinks"), false)?;
    Ok(Some(PatternExpr::And(vec![src_expr, sink_expr])))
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
                    "c" => LanguageId::C,
                    "cc" | "cpp" | "cxx" | "c++" => LanguageId::Cpp,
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
            .filter(|r| LanguageId::rule_matches_unit(&r.languages, lang, None))
            .map(|r| r.id.clone())
            .collect()
    } else {
        prefilter.candidate_rules(source.as_bytes())
    };

    let mut matches = Vec::new();
    for rule in &pack.rules {
        if !LanguageId::rule_matches_unit(&rule.languages, lang, None)
            || !candidates.contains(&rule.id)
        {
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
