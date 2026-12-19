#![forbid(unsafe_code)]

use std::{fmt, sync::OnceLock};

use aho_corasick::AhoCorasick;
use serde::{Deserialize, Serialize};

use fouine_core::{
    ContentDigest, DetMap, DetSet, DiagnosticCode, RuleId, SinkModelId, SourceModelId,
};
use fouine_ir::{LabelBitSet, LanguageId, SanitizerBitSet, SourceSpan, TaintModelSet, UnitFacts};
use fouine_taint::{Concern, FindingSeverity, TaintRuleSpec};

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
    DEFAULT_OCI_REGISTRY, DEFAULT_OCI_REPO, DefaultRulesSpec, IgnoreAuditKind, IgnoreAuditNotice,
    IgnoreEntry, OciPackRef, PackConfigEntry, RepoConfig, RulesConfig, ScanSettings, SemVer,
    UpgradeLevel, UpgradeSelection, VersionCandidate, apply_repo_ignores,
    apply_repo_ignores_audited, glob_matches, parse_retired_rules_yaml, rewrite_config_pins,
    select_upgrade_candidate, validate_pack_namespaces, validate_pack_namespaces_with_retired,
};
pub use cwe::{CweValidationError, normalize_cwe_string, validate_cwe_id};
pub use diff::{
    ImpactDiff, PackDiff, RuleChangeKind, RuleDiffEntry, diff_findings, diff_packs,
    find_stale_ignore_ids,
};
pub use graph_rule::{
    AttrOp, AttrPredicate, GraphJoinSpec, GraphRuleSpec, evaluate_graph_rules,
    evaluate_graph_rules_with_limits,
};
pub use matcher::{
    CmpOp, CstMatch, ParsedCstTokens, PatToken, RuleClause, clause_can_match_file_tokens,
    match_cst_clauses, match_cst_clauses_with_models, match_cst_clauses_with_tokens,
    match_cst_clauses_with_tokens_and_models, tokenize_pattern,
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

const MAX_RPACK_JSON: usize = 128 * 1024 * 1024;
pub const RPACK_FORMAT: u32 = 2;
const RPACK_MAGIC: &[u8; 4] = b"FRPK";

// All currently supported v2 features share the initial engine floor.
// Authors may raise it, including to a prerelease of a later engine.
pub const FRPK_V2_ENGINE_FLOOR: &str = "0.1.0";
pub const TF_COMPANION_ENGINE_FLOOR: &str = "0.3.0";
pub const CST_ADVANCED_OPS_ENGINE_FLOOR: &str = "0.3.0";
pub const DYNAMIC_TAINT_ENGINE_FLOOR: &str = "0.3.0";
pub const CONFIG_FACTS_ENGINE_FLOOR: &str = "0.4.0";
pub const SHELL_ENGINE_FLOOR: &str = "0.4.0";

fn validate_engine_floor(raw: &str) -> Result<semver::Version, String> {
    let version = semver::Version::parse(raw)
        .map_err(|_| format!("invalid minimum engine version: {raw}"))?;
    if version
        .cmp_precedence(&semver::Version::parse(FRPK_V2_ENGINE_FLOOR).expect("v2 floor"))
        .is_lt()
    {
        return Err(format!(
            "FRPK v2 requires engine >= {FRPK_V2_ENGINE_FLOOR}, declared {raw}"
        ));
    }
    Ok(version)
}

fn max_engine_version(a: &str, b: &str) -> String {
    match (
        semver::Version::parse(a).ok(),
        semver::Version::parse(b).ok(),
    ) {
        (Some(va), Some(vb)) => {
            if vb.cmp_precedence(&va).is_gt() {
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
    by_lang: DetMap<LanguageId, RegexBucket>,
    any_lang: RegexBucket,
    compiled: Vec<OnceLock<regex::Regex>>,
    skip_dfa_cache: Vec<bool>,
}

#[derive(Clone, Debug, Default)]
struct RegexBucket {
    entries: Vec<usize>,
    gate: Option<RegexGate>,
}

#[derive(Clone, Debug)]
struct RegexGate {
    literals: prefilter::FlatAtomAutomaton,
    by_literal: Vec<Vec<usize>>,
    unconditional: Vec<usize>,
}

impl RegexBucket {
    fn build_gate(&mut self, rules: &[CompiledRule]) {
        if self.entries.len() < 64 {
            return;
        }
        let mut by_lit_map: DetMap<Vec<u8>, Vec<usize>> = DetMap::new();
        let mut unconditional = Vec::new();
        for &idx in &self.entries {
            let pattern = rules[idx].regex_pattern.as_deref().expect("regex index");
            if let Some(literal) = required_regex_literal(pattern)
                && !literal.is_empty()
            {
                by_lit_map.entry(literal).or_default().push(idx);
            } else {
                unconditional.push(idx);
            }
        }
        if !by_lit_map.is_empty() {
            let lit_refs: Vec<&[u8]> = by_lit_map.keys().map(Vec::as_slice).collect();
            if let Some(literals) = prefilter::FlatAtomAutomaton::from_sorted_atom_bytes(&lit_refs)
            {
                let by_literal: Vec<Vec<usize>> = by_lit_map.into_values().collect();
                self.gate = Some(RegexGate {
                    literals,
                    by_literal,
                    unconditional,
                });
            }
        }
    }

    fn candidates(&self, source: &str) -> std::borrow::Cow<'_, [usize]> {
        use std::borrow::Cow;
        let Some(gate) = &self.gate else {
            return Cow::Borrowed(&self.entries);
        };
        let hits = gate.literals.unique_hits(source.as_bytes());
        if hits.is_empty() {
            return Cow::Borrowed(&gate.unconditional);
        }
        let mut selected = gate.unconditional.clone();
        for id in hits {
            selected.extend_from_slice(&gate.by_literal[id]);
        }
        selected.sort_unstable();
        Cow::Owned(selected)
    }
}

// Only unconditional literal nodes are safe. In particular never descend
// through alternations, optional repetitions or case-folded classes.
fn required_regex_literal(pattern: &str) -> Option<Vec<u8>> {
    use regex_syntax::hir::HirKind;
    let hir = regex_syntax::parse(pattern).ok()?;
    let parts = match hir.kind() {
        HirKind::Concat(parts) => parts.as_slice(),
        _ => std::slice::from_ref(&hir),
    };
    parts
        .iter()
        .filter_map(|part| match part.kind() {
            HirKind::Literal(lit) if lit.0.len() >= 4 => Some(lit.0.as_ref()),
            _ => None,
        })
        .max_by_key(|lit| lit.len())
        .map(<[u8]>::to_vec)
}

/// Only executable inputs cross the wire. Derived indexes and identities are rebuilt.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RuntimePack {
    format_version: u32,
    min_engine_version: String,
    bundle_version: String,
    bundle_epoch: u64,
    rules: Vec<CompiledRule>,
    secret_rules: Vec<CompiledSecretRule>,
    taint_models: TaintModelSet,
    #[serde(default)]
    excluded_rule_ids: DetSet<String>,
}

type LangBucket = (Vec<usize>, OnceLock<prefilter::IndexedPrefilter>);
type LangBuckets = DetMap<LanguageId, LangBucket>;

#[derive(Clone, Debug, Serialize)]
pub struct CompiledRulePack {
    pub format_version: u32,
    pub min_engine_version: String,
    pub bundle_version: String,
    pub bundle_epoch: u64,
    pub rules: Vec<CompiledRule>,
    pub secret_rules: Vec<CompiledSecretRule>,
    pub taint_models: TaintModelSet,
    #[serde(default, skip_serializing_if = "DetSet::is_empty")]
    pub excluded_rule_ids: DetSet<String>,
    #[serde(skip)]
    pub taint_specs: Vec<TaintRuleSpec>,
    #[serde(skip)]
    pub rpack_digest: ContentDigest,
    #[serde(skip)]
    pub taint_model_pack_digest: ContentDigest,
    #[serde(skip)]
    prefilters: OnceLock<DetMap<LanguageId, PrefilterIndex>>,
    #[serde(skip)]
    lang_buckets: OnceLock<LangBuckets>,
    #[serde(skip)]
    secret_matcher: OnceLock<SecretMatcher>,
    #[serde(skip)]
    known_ids_cache: OnceLock<DetSet<String>>,
    #[serde(skip)]
    top_level_regex_cache: OnceLock<TopLevelRegexIndex>,
    #[serde(skip)]
    metadata: OnceLock<fouine_taint::RuleMetadata>,
}

impl PartialEq for CompiledRulePack {
    fn eq(&self, other: &Self) -> bool {
        self.format_version == other.format_version
            && self.min_engine_version == other.min_engine_version
            && self.bundle_version == other.bundle_version
            && self.bundle_epoch == other.bundle_epoch
            && self.excluded_rule_ids == other.excluded_rule_ids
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

        for (file_label, yaml_src) in docs {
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

        Ok(Self::from_parts_with_secrets(
            rules,
            secret_rules,
            taint_models,
        ))
    }

    fn from_parts_with_secrets(
        rules: Vec<CompiledRule>,
        secret_rules: Vec<CompiledSecretRule>,
        taint_models: TaintModelSet,
    ) -> Self {
        let mut pack = Self::from_parts_unchecked(rules, secret_rules, taint_models);
        let derived = pack
            .derive_min_engine_version()
            .unwrap_or_else(|_| FRPK_V2_ENGINE_FLOOR.into());
        pack.min_engine_version = derived;
        pack
    }

    fn from_parts_unchecked(
        mut rules: Vec<CompiledRule>,
        mut secret_rules: Vec<CompiledSecretRule>,
        taint_models: TaintModelSet,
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

        let taint_model_pack_digest =
            ContentDigest::hash("fouine.taint-models.v1", &[&models_json]);
        let rpack_digest = ContentDigest::hash(
            "fouine.rpack.v2",
            &[&rules_json, &secret_json, &models_json],
        );

        Self {
            format_version: RPACK_FORMAT,
            min_engine_version: FRPK_V2_ENGINE_FLOOR.into(),
            bundle_version: default_bundle_version(),
            bundle_epoch: 0,
            rules,
            secret_rules,
            taint_specs,
            taint_models,
            rpack_digest,
            taint_model_pack_digest,
            excluded_rule_ids: DetSet::new(),
            prefilters: OnceLock::new(),
            lang_buckets: OnceLock::new(),
            secret_matcher: OnceLock::new(),
            known_ids_cache: OnceLock::new(),
            top_level_regex_cache: OnceLock::new(),
            metadata: OnceLock::new(),
        }
    }

    pub fn empty() -> Self {
        Self::from_parts_with_secrets(Vec::new(), Vec::new(), TaintModelSet::default())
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

    /// Derives the minimum engine version required by the pack's encoded languages,
    /// graph fact predicates, operators, and regex patterns (`ADR-019`).
    pub fn derive_min_engine_version(&self) -> Result<String, RuleCompileError> {
        let mut floor = FRPK_V2_ENGINE_FLOOR.to_string();
        let check_predicates = |preds: &[AttrPredicate],
                                rule_id: &str,
                                floor: &mut String|
         -> Result<(), RuleCompileError> {
            for p in preds {
                if matches!(
                    p.attr.as_str(),
                    "public_acl_enabled"
                        | "unrestricted_ingress"
                        | "ebs_encryption_disabled"
                        | "rds_publicly_accessible"
                        | "rds_storage_encryption_disabled"
                        | "sqs_encryption_disabled"
                        | "iam_wildcard_privilege"
                        | "public_blob_access_allowed"
                        | "weak_minimum_tls_version"
                        | "nsg_unrestricted_admin_or_all_ingress"
                        | "sql_public_network_enabled"
                        | "certificate_validation_disabled"
                        | "shell_pipes_remote_script"
                        | "world_writable_mode"
                        | "package_signature_verification_disabled"
                        | "operation_allows_http"
                        | "operation_allows_anonymous_write"
                        | "declares_query_api_key"
                        | "has_unconstrained_server_url"
                        | "tls_verification_disabled"
                        | "untagged_image"
                        | "mutable_cached_pull_policy"
                        | "missing_memory_limit"
                        | "missing_health_probes"
                        | "uses_mutable_latest_image"
                        | "declares_inline_secret_variable"
                        | "untrusted_trigger"
                        | "checks_out_pr_head"
                        | "runs_script_after_checkout"
                        | "write_all_permissions"
                        | "has_unpinned_action"
                        | "deprecated_syntax"
                        | "uses_cache"
                        | "workflow_run_downloads_artifact"
                        | "missing_timeout_minutes"
                        | "untrusted_self_hosted_runner"
                        | "disables_docker_tls_certdir"
                        | "has_unpinned_external_include"
                        | "security_job_allows_failure"
                        | "copies_sensitive_source"
                        | "pip_install_without_no_cache"
                        | "apk_add_without_no_cache"
                        | "ingress_missing_tls"
                        | "service_account_automount_explicit"
                        | "has_host_aliases"
                        | "shareProcessNamespace"
                        | "sns_encryption_disabled"
                        | "dynamodb_encryption_disabled"
                        | "kms_rotation_disabled"
                        | "ecr_tag_mutability_mutable"
                        | "keyvault_purge_protection_disabled"
                        | "postgresql_ssl_disabled"
                        | "credential_task_missing_no_log"
                        | "declares_http_basic_auth"
                        | "oauth2_empty_scopes"
                ) {
                    *floor = max_engine_version(floor, CONFIG_FACTS_ENGINE_FLOOR);
                }
                if matches!(p.op, AttrOp::Regex | AttrOp::NotRegex) {
                    reject_backtracking_regex(&p.value).map_err(|msg| RuleCompileError {
                        code: DiagnosticCode::RuleUnsupportedOp,
                        source: rule_id.to_string(),
                        message: format!("unsupported regex in GraphRule `{rule_id}`: {msg}"),
                    })?;
                    regex_syntax::Parser::new()
                        .parse(&p.value)
                        .map_err(|e| RuleCompileError {
                            code: DiagnosticCode::RuleUnsupportedOp,
                            source: rule_id.to_string(),
                            message: format!("invalid regex in GraphRule `{rule_id}`: {e}"),
                        })?;
                }
                if matches!(
                    p.attr.as_str(),
                    "has_public_access_block" | "has_encryption_config" | "has_versioning"
                ) {
                    *floor = max_engine_version(floor, TF_COMPANION_ENGINE_FLOOR);
                }
            }
            Ok(())
        };

        fn validate_rule_clause(
            clause: &RuleClause,
            rule_id: &str,
            floor: &mut String,
        ) -> Result<(), RuleCompileError> {
            match clause {
                RuleClause::PatternRegex(pat) | RuleClause::PatternNotRegex(pat) => {
                    if matches!(clause, RuleClause::PatternNotRegex(_)) {
                        *floor = max_engine_version(floor, CST_ADVANCED_OPS_ENGINE_FLOOR);
                    }
                    reject_backtracking_regex(pat).map_err(|msg| RuleCompileError {
                        code: DiagnosticCode::RuleUnsupportedOp,
                        source: rule_id.to_string(),
                        message: format!("unsupported pattern-regex in rule `{rule_id}`: {msg}"),
                    })?;
                    regex_syntax::Parser::new()
                        .parse(pat)
                        .map_err(|e| RuleCompileError {
                            code: DiagnosticCode::RuleUnsupportedOp,
                            source: rule_id.to_string(),
                            message: format!("invalid pattern-regex in rule `{rule_id}`: {e}"),
                        })?;
                }
                RuleClause::MetavariableRegex { regex: pat, .. } => {
                    *floor = max_engine_version(floor, CST_ADVANCED_OPS_ENGINE_FLOOR);
                    reject_backtracking_regex(pat).map_err(|msg| RuleCompileError {
                        code: DiagnosticCode::RuleUnsupportedOp,
                        source: rule_id.to_string(),
                        message: format!(
                            "unsupported metavariable-regex in rule `{rule_id}`: {msg}"
                        ),
                    })?;
                    regex_syntax::Parser::new()
                        .parse(pat)
                        .map_err(|e| RuleCompileError {
                            code: DiagnosticCode::RuleUnsupportedOp,
                            source: rule_id.to_string(),
                            message: format!("invalid metavariable-regex in rule `{rule_id}`: {e}"),
                        })?;
                }
                RuleClause::PatternEither(items) | RuleClause::Patterns(items) => {
                    for item in items {
                        validate_rule_clause(item, rule_id, floor)?;
                    }
                }
                RuleClause::MetavariablePattern { clause: inner, .. } => {
                    *floor = max_engine_version(floor, CST_ADVANCED_OPS_ENGINE_FLOOR);
                    validate_rule_clause(inner, rule_id, floor)?;
                }
                RuleClause::MetavariableComparison { .. }
                | RuleClause::MetavariableType { .. }
                | RuleClause::FocusMetavariable(_) => {
                    *floor = max_engine_version(floor, CST_ADVANCED_OPS_ENGINE_FLOOR);
                }
                RuleClause::Pattern(_)
                | RuleClause::PatternInside(_)
                | RuleClause::PatternNot(_)
                | RuleClause::PatternNotInside(_) => {}
            }
            Ok(())
        }

        for rule in &self.rules {
            if rule.languages.contains(&LanguageId::Unknown) {
                return Err(RuleCompileError {
                    code: DiagnosticCode::RuleUnsupportedOp,
                    source: rule.id.as_str().to_string(),
                    message: format!("rule `{}` uses unsupported language `unknown`", rule.id),
                });
            }
            if rule.languages.contains(&LanguageId::Shell) {
                floor = max_engine_version(&floor, SHELL_ENGINE_FLOOR);
            }
            if RuleId::parse_hibou_official(rule.id.as_str())
                .is_some_and(|(d, _)| matches!(d, "CFN" | "ARM" | "ANS" | "OAS" | "GHA" | "GLCI"))
            {
                floor = max_engine_version(&floor, CONFIG_FACTS_ENGINE_FLOOR);
            }
            if let Some(ref pat) = rule.regex_pattern {
                reject_backtracking_regex(pat).map_err(|msg| RuleCompileError {
                    code: DiagnosticCode::RuleUnsupportedOp,
                    source: rule.id.as_str().to_string(),
                    message: format!("unsupported regex_pattern in rule `{}`: {msg}", rule.id),
                })?;
                regex_syntax::Parser::new()
                    .parse(pat)
                    .map_err(|e| RuleCompileError {
                        code: DiagnosticCode::RuleUnsupportedOp,
                        source: rule.id.as_str().to_string(),
                        message: format!("invalid regex_pattern in rule `{}`: {e}", rule.id),
                    })?;
            }
            if let Some(ref clause) = rule.rule_clause {
                validate_rule_clause(clause, rule.id.as_str(), &mut floor)?;
            }
            if let Some(ref dt) = rule.dynamic_taint {
                floor = max_engine_version(&floor, DYNAMIC_TAINT_ENGINE_FLOOR);
                for src in &dt.sources {
                    validate_rule_clause(&src.clause, rule.id.as_str(), &mut floor)?;
                }
                for prop in &dt.propagators {
                    validate_rule_clause(prop, rule.id.as_str(), &mut floor)?;
                }
                for san in &dt.sanitizers {
                    validate_rule_clause(&san.clause, rule.id.as_str(), &mut floor)?;
                }
                for sink in &dt.sinks {
                    validate_rule_clause(&sink.clause, rule.id.as_str(), &mut floor)?;
                }
            }
            if let RuleMode::Graph(Some(ref spec)) = rule.mode {
                if spec.kinds.iter().any(|k| {
                    matches!(
                        k.as_str(),
                        "GitHubWorkflowJob" | "GitLabCiJob" | "GitLabCiFile"
                    )
                }) {
                    floor = max_engine_version(&floor, CONFIG_FACTS_ENGINE_FLOOR);
                }
                check_predicates(&spec.where_clauses, rule.id.as_str(), &mut floor)?;
                check_predicates(&spec.where_any, rule.id.as_str(), &mut floor)?;
                if let Some(ref join) = spec.join {
                    if join.via_edge == "protects"
                        || join.subject_edge == "protects"
                        || join.target_edge == "protects"
                    {
                        floor = max_engine_version(&floor, TF_COMPANION_ENGINE_FLOOR);
                    }
                    check_predicates(&join.target_where, rule.id.as_str(), &mut floor)?;
                }
            }
        }
        if self
            .taint_models
            .by_language
            .contains_key(&LanguageId::Unknown)
        {
            return Err(RuleCompileError {
                code: DiagnosticCode::RuleUnsupportedOp,
                source: self.bundle_version.clone(),
                message: "taint models use unsupported language `unknown`".into(),
            });
        }
        if self
            .taint_models
            .by_language
            .contains_key(&LanguageId::Shell)
        {
            floor = max_engine_version(&floor, SHELL_ENGINE_FLOOR);
        }
        if self
            .taint_models
            .by_language
            .values()
            .any(|m| !m.return_types.is_empty())
        {
            floor = max_engine_version(&floor, CST_ADVANCED_OPS_ENGINE_FLOOR);
        }
        for sr in &self.secret_rules {
            reject_backtracking_regex(&sr.pattern).map_err(|msg| RuleCompileError {
                code: DiagnosticCode::RuleUnsupportedOp,
                source: sr.id.clone(),
                message: format!("unsupported regex in secret rule `{}`: {msg}", sr.id),
            })?;
            regex_syntax::Parser::new()
                .parse(&sr.pattern)
                .map_err(|e| RuleCompileError {
                    code: DiagnosticCode::RuleUnsupportedOp,
                    source: sr.id.clone(),
                    message: format!("invalid regex in secret rule `{}`: {e}", sr.id),
                })?;
            if let Some(ref pp) = sr.path_pattern {
                reject_backtracking_regex(pp).map_err(|msg| RuleCompileError {
                    code: DiagnosticCode::RuleUnsupportedOp,
                    source: sr.id.clone(),
                    message: format!("unsupported path_pattern in secret rule `{}`: {msg}", sr.id),
                })?;
                regex_syntax::Parser::new()
                    .parse(pp)
                    .map_err(|e| RuleCompileError {
                        code: DiagnosticCode::RuleUnsupportedOp,
                        source: sr.id.clone(),
                        message: format!("invalid path_pattern in secret rule `{}`: {e}", sr.id),
                    })?;
            }
        }
        Ok(floor)
    }

    fn check_declared_min_engine(&self, engine_version: &str) -> Result<(), RuleCompileError> {
        let min_ver = validate_engine_floor(&self.min_engine_version).map_err(|message| {
            RuleCompileError {
                code: DiagnosticCode::RuleUnsupportedOp,
                source: self.bundle_version.clone(),
                message,
            }
        })?;
        if fouine_core::is_dev_engine_version(engine_version) {
            return Ok(());
        }
        let Ok(cur_ver) = semver::Version::parse(engine_version) else {
            return Err(RuleCompileError {
                code: DiagnosticCode::RuleUnsupportedOp,
                source: self.bundle_version.clone(),
                message: format!("invalid engine version `{engine_version}`"),
            });
        };
        if min_ver.cmp_precedence(&cur_ver).is_gt() {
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

    /// Validates that this `.rpack`'s `min_engine_version` is supported by `engine_version`
    /// (`ADR-014 §4.1`, `ADR-015 §3.5`), failing closed instead of silently ignoring newer packs.
    pub fn check_engine_compatibility(&self, engine_version: &str) -> Result<(), RuleCompileError> {
        let derived_str = self.derive_min_engine_version()?;
        let derived_ver =
            validate_engine_floor(&derived_str).map_err(|message| RuleCompileError {
                code: DiagnosticCode::RuleUnsupportedOp,
                source: self.bundle_version.clone(),
                message,
            })?;
        let min_ver = validate_engine_floor(&self.min_engine_version).map_err(|message| {
            RuleCompileError {
                code: DiagnosticCode::RuleUnsupportedOp,
                source: self.bundle_version.clone(),
                message,
            }
        })?;
        if min_ver.cmp_precedence(&derived_ver).is_lt() {
            return Err(RuleCompileError {
                code: DiagnosticCode::RuleUnsupportedOp,
                source: self.bundle_version.clone(),
                message: format!(
                    "rulepack `{}` declares min_engine_version {} below feature floor {}",
                    self.bundle_version, self.min_engine_version, derived_str
                ),
            });
        }
        self.check_declared_min_engine(engine_version)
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
        let mut pack =
            Self::from_parts_with_secrets(filtered, filtered_secrets, self.taint_models.clone());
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

    /// Look up the executable definition without loading source files.
    pub fn rule_definition(&self, id: &str) -> Option<String> {
        if let Ok(i) = self.rules.binary_search_by(|r| r.id.as_str().cmp(id)) {
            return serde_json::to_string_pretty(&self.rules[i]).ok();
        }
        let i = self
            .secret_rules
            .binary_search_by(|r| r.id.as_str().cmp(id))
            .ok()?;
        serde_json::to_string_pretty(&self.secret_rules[i]).ok()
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

    pub fn contains_rule_id(&self, id: &str) -> bool {
        self.rules
            .binary_search_by(|r| r.id.as_str().cmp(id))
            .is_ok()
            || self
                .secret_rules
                .binary_search_by(|r| r.id.as_str().cmp(id))
                .is_ok()
            || self.excluded_rule_ids.contains(id)
    }

    pub fn rule_by_id(&self, id: &str) -> Option<&CompiledRule> {
        let idx = self
            .rules
            .binary_search_by(|r| r.id.as_str().cmp(id))
            .ok()?;
        self.rules.get(idx)
    }

    pub fn rule_message(&self, id: &str) -> Option<&str> {
        self.rule_by_id(id).map(|r| r.message.as_str())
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
                    concern: Concern::Unclassified,
                    cwe_ids: vec![],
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
                    dependencies: Some(fouine_ir::FindingDependencies {
                        scope: fouine_ir::FindingDependencyKind::File,
                        scope_path: None,
                        files: vec![repo_path.clone()],
                    }),
                });
            }
        }
        findings
    }

    pub fn ast_rule_meta(&self) -> &fouine_taint::RuleMetadata {
        self.metadata.get_or_init(|| {
            self.rules
                .iter()
                .map(|r| {
                    (
                        r.id.as_str().to_string(),
                        (r.name.clone(), r.cwe_ids.clone(), r.severity, r.concern),
                    )
                })
                .collect()
        })
    }

    /// Builds metadata only for the requested rule IDs via O(log N) binary search, avoiding a
    /// full 20k-rule `BTreeMap` clone when only a handful of findings were produced.
    pub fn ast_rule_meta_for_ids<'a>(
        &self,
        ids: impl IntoIterator<Item = &'a str>,
    ) -> fouine_taint::RuleMetadata {
        let mut out = fouine_taint::RuleMetadata::new();
        for id in ids {
            if out.contains_key(id) {
                continue;
            }
            if let Some(r) = self.rule_by_id(id) {
                out.insert(
                    r.id.as_str().to_string(),
                    (r.name.clone(), r.cwe_ids.clone(), r.severity, r.concern),
                );
            }
        }
        out
    }

    /// Returns secondary author tags for a compiled rule (`ADR-020 §1.1`).
    pub fn rule_tags(&self, rule_id: &str) -> &[String] {
        if let Ok(i) = self.rules.binary_search_by(|r| r.id.as_str().cmp(rule_id)) {
            return &self.rules[i].tags;
        }
        &[]
    }

    /// Returns a map of rule ID -> secondary author tags for rules that declare tags.
    pub fn rule_tags_map(&self) -> DetMap<String, Vec<String>> {
        self.rules
            .iter()
            .filter(|r| !r.tags.is_empty())
            .map(|r| (r.id.as_str().to_string(), r.tags.clone()))
            .collect()
    }

    /// FRPK v2 = magic, big-endian version and exactly one zstd frame.
    pub fn to_bytes(&self) -> Result<Vec<u8>, serde_json::Error> {
        use serde::ser::Error;
        if self.format_version != RPACK_FORMAT {
            return Err(serde_json::Error::custom("only FRPK v2 can be written"));
        }
        validate_engine_floor(&self.min_engine_version).map_err(serde_json::Error::custom)?;
        let derived_str = self
            .derive_min_engine_version()
            .map_err(|e| serde_json::Error::custom(e.message))?;
        let min_ver =
            semver::Version::parse(&self.min_engine_version).map_err(serde_json::Error::custom)?;
        let derived_ver =
            semver::Version::parse(&derived_str).map_err(serde_json::Error::custom)?;
        if min_ver.cmp_precedence(&derived_ver).is_lt() {
            return Err(serde_json::Error::custom(format!(
                "min_engine_version {} is below feature floor {}",
                self.min_engine_version, derived_str
            )));
        }
        let json = serde_json::to_vec(self)?;
        if json.len() > MAX_RPACK_JSON {
            return Err(serde_json::Error::custom(
                "compiled rulepack exceeds 128 MiB",
            ));
        }
        let mut out = Vec::from(*RPACK_MAGIC);
        out.extend_from_slice(&RPACK_FORMAT.to_be_bytes());
        let mut encoder = zstd::Encoder::new(out, 3).map_err(serde_json::Error::io)?;
        encoder
            .include_checksum(true)
            .map_err(serde_json::Error::io)?;
        std::io::Write::write_all(&mut encoder, &json).map_err(serde_json::Error::io)?;
        let out = encoder.finish().map_err(serde_json::Error::io)?;
        if out.len() > fouine_core::MAX_RPACK_BYTES {
            return Err(serde_json::Error::custom("encoded rulepack exceeds 16 MiB"));
        }
        Ok(out)
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, serde_json::Error> {
        use serde::de::Error;
        use std::io::Read;
        if bytes.len() > fouine_core::MAX_RPACK_BYTES {
            return Err(serde_json::Error::custom("encoded rulepack exceeds 16 MiB"));
        }
        let Some(data) = bytes
            .strip_prefix(RPACK_MAGIC)
            .and_then(|b| b.strip_prefix(&RPACK_FORMAT.to_be_bytes()))
        else {
            return Err(serde_json::Error::custom(
                "expected FRPK v2, rebuild from the original YAML with fouine rules compile",
            ));
        };
        if !data.starts_with(&[0x28, 0xb5, 0x2f, 0xfd])
            || zstd::zstd_safe::find_frame_compressed_size(data) != Ok(data.len())
        {
            return Err(serde_json::Error::custom(
                "expected one complete zstd frame",
            ));
        }
        let mut reader = zstd::Decoder::new(data).map_err(serde_json::Error::io)?;
        reader.window_log_max(23).map_err(serde_json::Error::io)?;
        let mut decoded = Vec::new();
        reader
            .take(MAX_RPACK_JSON as u64 + 1)
            .read_to_end(&mut decoded)
            .map_err(serde_json::Error::io)?;
        if decoded.len() > MAX_RPACK_JSON {
            return Err(serde_json::Error::custom(
                "compiled rulepack exceeds 128 MiB",
            ));
        }
        let wire: RuntimePack = serde_json::from_slice(&decoded)?;
        drop(decoded);
        validate_engine_floor(&wire.min_engine_version).map_err(serde_json::Error::custom)?;
        if wire.format_version != RPACK_FORMAT {
            return Err(serde_json::Error::custom(
                "invalid FRPK version or engine requirement",
            ));
        }
        // Validate untrusted patterns before activation. Limit concurrent regex
        // compilers and use the same chunk order for deterministic errors.
        let validate = |rules: &[CompiledRule]| -> Result<(), serde_json::Error> {
            for rule in rules {
                if let Some(pattern) = &rule.regex_pattern {
                    regex::Regex::new(pattern).map_err(serde_json::Error::custom)?;
                }
            }
            Ok(())
        };
        if wire
            .rules
            .iter()
            .filter(|r| r.regex_pattern.is_some())
            .nth(511)
            .is_some()
        {
            use rayon::prelude::*;
            let results: Vec<_> = wire
                .rules
                .par_chunks(wire.rules.len().div_ceil(4))
                .map(validate)
                .collect();
            for result in results {
                result?;
            }
        } else {
            validate(&wire.rules)?;
        }
        for rule in &wire.rules {
            if rule.concern == Concern::Unclassified
                || (rule.concern == Concern::Security) == rule.cwe_ids.is_empty()
                || rule.cwe_ids.iter().any(|&id| validate_cwe_id(id).is_err())
            {
                return Err(serde_json::Error::custom(
                    "inconsistent compiled concern and CWE",
                ));
            }
        }
        let mut ids: Vec<&str> = Vec::with_capacity(wire.rules.len() + wire.secret_rules.len());
        let has_excluded = !wire.excluded_rule_ids.is_empty();
        for id in wire
            .rules
            .iter()
            .map(|r| r.id.as_str())
            .chain(wire.secret_rules.iter().map(|r| r.id.as_str()))
        {
            if has_excluded && wire.excluded_rule_ids.contains(id) {
                return Err(serde_json::Error::custom(
                    "duplicate or excluded runtime rule ID",
                ));
            }
            ids.push(id);
        }
        ids.sort_unstable();
        if ids.windows(2).any(|w| w[0] == w[1]) {
            return Err(serde_json::Error::custom(
                "duplicate or excluded runtime rule ID",
            ));
        }
        drop(ids);
        let mut pack = Self::from_parts_unchecked(wire.rules, wire.secret_rules, wire.taint_models);
        let derived_str = pack
            .derive_min_engine_version()
            .map_err(|e| serde_json::Error::custom(e.message))?;
        let declared_ver =
            semver::Version::parse(&wire.min_engine_version).map_err(serde_json::Error::custom)?;
        let derived_ver =
            semver::Version::parse(&derived_str).map_err(serde_json::Error::custom)?;
        if declared_ver.cmp_precedence(&derived_ver).is_lt() {
            return Err(serde_json::Error::custom(format!(
                "rulepack declares min_engine_version {} below feature floor {}",
                wire.min_engine_version, derived_str
            )));
        }
        pack.bundle_epoch = wire.bundle_epoch;
        pack.bundle_version = wire.bundle_version;
        pack.min_engine_version = wire.min_engine_version;
        pack.excluded_rule_ids = wire.excluded_rule_ids;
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
        // `from_bytes` already verified `min_engine_version >= derive_min_engine_version()`.
        pack.check_declared_min_engine(engine_version)?;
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
                LanguageId::Shell,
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

    fn ensure_lang_buckets(&self) -> &LangBuckets {
        self.lang_buckets.get_or_init(|| {
            let mut map: LangBuckets = DetMap::new();
            for (idx, r) in self.rules.iter().enumerate() {
                if r.pattern_expr.is_none() && r.rule_clause.is_none() && r.dynamic_taint.is_none()
                {
                    continue;
                }
                for &lang in &r.languages {
                    map.entry(lang)
                        .or_insert_with(|| (Vec::new(), OnceLock::new()))
                        .0
                        .push(idx);
                }
            }
            map
        })
    }

    fn candidate_indices_for_path(
        &self,
        lang: LanguageId,
        rel_path: Option<&str>,
        source: &str,
        disable_prefilter: bool,
    ) -> Vec<usize> {
        let buckets = self.ensure_lang_buckets();
        if disable_prefilter {
            let mut out = buckets
                .get(&lang)
                .map(|(idxs, _)| idxs.clone())
                .unwrap_or_default();
            if lang == LanguageId::C
                && LanguageId::is_c_header_path(rel_path)
                && let Some((cpp_idxs, _)) = buckets.get(&LanguageId::Cpp)
            {
                out.extend_from_slice(cpp_idxs);
                out.sort_unstable();
                out.dedup();
            }
            return out;
        }
        let query_bucket = |target_lang: LanguageId| -> Vec<usize> {
            let Some((idxs, lock)) = buckets.get(&target_lang) else {
                return Vec::new();
            };
            let pf = lock.get_or_init(|| {
                prefilter::IndexedPrefilter::compile_borrowed(
                    idxs.iter()
                        .map(|&idx| (idx, self.rules[idx].pattern_expr.as_ref())),
                )
            });
            pf.candidate_indices(source.as_bytes())
        };
        let mut out = query_bucket(lang);
        if lang == LanguageId::C && LanguageId::is_c_header_path(rel_path) {
            let extra = query_bucket(LanguageId::Cpp);
            if !extra.is_empty() {
                out.extend(extra);
                out.sort_unstable();
                out.dedup();
            }
        }
        out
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
        if !self.has_cst_or_dynamic_taint_rules() {
            return false;
        }
        let applicable = |r: &CompiledRule| {
            (r.rule_clause.is_some() || r.dynamic_taint.is_some())
                && LanguageId::rule_matches_unit(&r.languages, lang, rel_path)
                && rel_path.is_none_or(|p| r.matches_path(p))
        };
        let cands = self.candidate_indices_for_path(lang, rel_path, source, disable_prefilter);
        cands.into_iter().any(|idx| applicable(&self.rules[idx]))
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

        let return_types = self
            .taint_models
            .by_language
            .get(&lang)
            .map_or(&[][..], |m| m.return_types.as_slice());
        match_cst_clauses_with_models(tree, source, &active, return_types)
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
        let candidates = self.candidate_indices_for_path(lang, rel_path, source, disable_prefilter);
        if candidates.is_empty() {
            return Vec::new();
        }

        let mut active_cst: Vec<(RuleId, RuleClause)> = Vec::new();
        let mut active_dt: Vec<&CompiledRule> = Vec::new();
        for idx in candidates {
            let r = &self.rules[idx];
            if !LanguageId::rule_matches_unit(&r.languages, lang, rel_path)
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

        let return_types = self
            .taint_models
            .by_language
            .get(&lang)
            .map_or(&[][..], |m| m.return_types.as_slice());
        let parsed = ParsedCstTokens::extract(tree, source);
        let mut out = matcher::match_cst_clauses_with_tokens_and_models(
            tree,
            &parsed,
            &active_cst,
            return_types,
        );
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
            let mut by_lang: DetMap<LanguageId, RegexBucket> = DetMap::new();
            let mut any_lang = RegexBucket::default();
            for (idx, r) in self.rules.iter().enumerate() {
                if r.rule_clause.is_some() || r.dynamic_taint.is_some() {
                    has_cst_or_dynamic_taint = true;
                    continue;
                }
                if r.regex_pattern.is_none() {
                    continue;
                }
                if r.languages.is_empty() {
                    any_lang.entries.push(idx);
                } else {
                    for &lang in &r.languages {
                        by_lang.entry(lang).or_default().entries.push(idx);
                    }
                }
            }
            any_lang.build_gate(&self.rules);
            for bucket in by_lang.values_mut() {
                bucket.build_gate(&self.rules);
            }
            let compiled = if by_lang.is_empty() && any_lang.entries.is_empty() {
                Vec::new()
            } else {
                vec![OnceLock::new(); self.rules.len()]
            };
            // Decide once per rule across languages, independent of scan order.
            // In large buckets, literal-gated patterns rarely run. Their lazy
            // DFA caches can cost hundreds of MiB after a broad scan. Keep
            // the default acceleration for patterns evaluated on every file.
            let mut skip_dfa_cache = vec![false; compiled.len()];
            for bucket in by_lang.values().chain([&any_lang]) {
                if bucket.entries.len() >= 512
                    && let Some(gate) = &bucket.gate
                {
                    for &idx in gate.by_literal.iter().flatten() {
                        skip_dfa_cache[idx] = true;
                    }
                }
            }
            TopLevelRegexIndex {
                skip_dfa_cache,
                compiled,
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
        !idx.by_lang.is_empty() || !idx.any_lang.entries.is_empty()
    }

    /// Number of lazily compiled top-level regex automata initialized so far.
    pub fn compiled_regex_count(&self) -> usize {
        self.top_level_regex_cache.get().map_or(0, |idx| {
            idx.compiled.iter().filter(|c| c.get().is_some()).count()
        })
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
        if idx.by_lang.is_empty() && idx.any_lang.entries.is_empty() {
            return Vec::new();
        }
        let mut out = Vec::new();
        let mut seen_rule_indices = DetSet::new();
        let mut eval_bucket = |bucket: &RegexBucket| {
            for &rule_idx in bucket.candidates(source).iter() {
                if !seen_rule_indices.insert(rule_idx) {
                    continue;
                }
                let r = &self.rules[rule_idx];
                if !rel_path.is_none_or(|p| r.matches_path(p)) {
                    continue;
                }
                // Compilation is validated at admission. Cache the matcher only
                // on first use and share it across all of this rule's languages.
                let re = idx.compiled[rule_idx].get_or_init(|| {
                    let mut builder =
                        regex::RegexBuilder::new(r.regex_pattern.as_deref().expect("regex index"));
                    if idx.skip_dfa_cache[rule_idx] {
                        builder.dfa_size_limit(0);
                    }
                    builder.build().expect("validated regex")
                });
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
        if !idx.any_lang.entries.is_empty() {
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
        self.evaluate_iac_graph_rules_with_limits(units, fouine_core::FuelLimits::default());
    }

    pub fn evaluate_iac_graph_rules_with_limits(
        &self,
        units: &mut [UnitFacts],
        limits: fouine_core::FuelLimits,
    ) {
        if units.is_empty() {
            return;
        }
        let specs: Vec<graph_rule::GraphRuleView<'_>> = self
            .rules
            .iter()
            .filter_map(|r| match &r.mode {
                RuleMode::Graph(Some(spec)) => {
                    Some((&r.id, r.languages.as_slice(), r.message.as_str(), spec))
                }
                _ => None,
            })
            .collect();
        evaluate_graph_rules_with_limits(units, &specs, limits);
    }

    pub fn has_graph_rules_for_lang(&self, lang: LanguageId) -> bool {
        self.rules.iter().any(|r| {
            matches!(r.mode, RuleMode::Graph(_))
                && (r.languages.is_empty() || r.languages.contains(&lang))
        })
    }

    /// Evaluates Shell-applicable `GraphRule`s in-place across standalone `Shell` units only,
    /// avoiding `UnitFacts` cloning and never re-evaluating `ShellIssue` nodes on IaC units.
    pub fn evaluate_standalone_shell_units(
        &self,
        units: &mut [UnitFacts],
        limits: fouine_core::FuelLimits,
    ) {
        if !units
            .iter()
            .any(|u| u.language == LanguageId::Shell && !u.resources.is_empty())
        {
            return;
        }
        let specs: Vec<graph_rule::GraphRuleView<'_>> = self
            .rules
            .iter()
            .filter_map(|r| match &r.mode {
                RuleMode::Graph(Some(spec))
                    if r.languages.is_empty() || r.languages.contains(&LanguageId::Shell) =>
                {
                    Some((&r.id, r.languages.as_slice(), r.message.as_str(), spec))
                }
                _ => None,
            })
            .collect();
        if specs.is_empty() {
            return;
        }
        evaluate_graph_rules_with_limits(units, &specs, limits);
        for u in units.iter_mut() {
            if u.language == LanguageId::Shell && u.ast_findings.len() > 1 {
                u.ast_findings.sort();
                u.ast_findings.dedup();
            }
        }
    }

    /// Evaluates embedded shell and polyglot script snippets extracted from host IaC/CI files
    /// (Dockerfile, GitHub Actions, GitLab CI), mapping CST, dynamic-taint, and intra-snippet
    /// FlowIR taint findings back to their exact host byte spans (`ADR-022`).
    pub fn evaluate_embedded_snippets(
        &self,
        units: &mut [UnitFacts],
        snippets_by_path: &DetMap<fouine_core::RepoPath, Vec<fouine_ir::EmbeddedSnippet>>,
        limits: fouine_core::FuelLimits,
        disable_prefilter: bool,
        ts_lang_for: impl Fn(LanguageId) -> Option<tree_sitter::Language>,
        extract_taint_fn: impl Fn(LanguageId, &fouine_core::RepoPath, &str) -> Option<UnitFacts>,
    ) {
        if snippets_by_path.is_empty() {
            return;
        }
        let has_cst = self.has_cst_or_dynamic_taint_rules();
        let has_taint = !self.taint_specs.is_empty();
        if !has_cst && !has_taint {
            return;
        }
        let line_col_to_byte = |text: &str, line_1: u32, col_1: u32| -> u32 {
            let target_line = line_1.saturating_sub(1) as usize;
            let mut line_start = 0usize;
            for (idx, chunk) in text.split_inclusive('\n').enumerate() {
                if idx == target_line {
                    let max_col = chunk.trim_end_matches(['\r', '\n']).len();
                    let col_off = col_1.saturating_sub(1) as usize;
                    return (line_start + col_off.min(max_col)) as u32;
                }
                line_start += chunk.len();
            }
            text.len() as u32
        };
        let taint_meta: std::sync::OnceLock<fouine_taint::RuleMetadata> =
            std::sync::OnceLock::new();
        for unit in units.iter_mut() {
            let Some(snips) = snippets_by_path.get(&unit.path) else {
                continue;
            };
            let mut added = false;
            for snip in snips {
                if snip.virtual_source.trim().is_empty() {
                    continue;
                }
                if has_cst
                    && self.needs_cst_parse_for_path(
                        snip.language,
                        None,
                        &snip.virtual_source,
                        disable_prefilter,
                    )
                    && let Some(ts_lang) = ts_lang_for(snip.language)
                {
                    let mut parser = tree_sitter::Parser::new();
                    if parser.set_language(&ts_lang).is_ok()
                        && let Some(tree) = parser.parse(&snip.virtual_source, None)
                    {
                        for m in self.match_all_cst_and_dynamic_taint_rules(
                            &tree,
                            snip.language,
                            None,
                            &snip.virtual_source,
                            disable_prefilter,
                        ) {
                            let host_span = snip.map_span(m.span);
                            let msg = self
                                .rule_message(m.rule_id.as_str())
                                .map(str::to_string)
                                .unwrap_or_else(|| format!("Pattern match for {}", m.rule_id));
                            unit.ast_findings.push(fouine_ir::AstFindingCandidate {
                                rule_id: m.rule_id.as_str().to_string(),
                                message: msg,
                                callable_qname: format!("<embedded:{}>", unit.path),
                                span: host_span,
                                normalized_match: fouine_ir::hash_normalized_match(
                                    &m.normalized_match,
                                ),
                                origin: Some(fouine_ir::OriginSpan {
                                    template_span: fouine_ir::FileSpan {
                                        path: unit.path.clone(),
                                        span: host_span,
                                    },
                                    value_origin: None,
                                    helper_chain: Vec::new(),
                                }),
                                dependencies: Some(fouine_ir::FindingDependencies {
                                    scope: fouine_ir::FindingDependencyKind::File,
                                    scope_path: None,
                                    files: vec![unit.path.clone()],
                                }),
                            });
                            added = true;
                        }
                    }
                }
                if has_taint
                    && self
                        .taint_specs
                        .iter()
                        .any(|s| s.languages.is_empty() || s.languages.contains(&snip.language))
                    && let Some(sub_unit) =
                        extract_taint_fn(snip.language, &unit.path, &snip.virtual_source)
                    && !sub_unit.callables.is_empty()
                {
                    let sub_units = [sub_unit];
                    let graph =
                        fouine_taint::SymbolGraph::build(&sub_units, limits.max_dispatch_targets);
                    let solved = fouine_taint::solve_taint_summaries(
                        &graph,
                        self.taint_model_pack_digest,
                        limits,
                        &fouine_taint::NoopSummaryCache,
                        None,
                    );
                    let mut src_map = DetMap::new();
                    src_map.insert(unit.path.clone(), snip.virtual_source.clone());
                    let meta = taint_meta.get_or_init(|| {
                        self.ast_rule_meta_for_ids(
                            self.taint_specs.iter().map(|s| s.rule_id.as_str()),
                        )
                    });
                    let found = fouine_taint::stitch_findings(
                        &sub_units,
                        &src_map,
                        &graph,
                        &solved,
                        &self.taint_specs,
                        meta,
                    );
                    for f in found {
                        let vs = line_col_to_byte(
                            &snip.virtual_source,
                            f.region.start_line,
                            f.region.start_column,
                        );
                        let ve = line_col_to_byte(
                            &snip.virtual_source,
                            f.region.end_line,
                            f.region.end_column,
                        );
                        let host_span = snip.map_span(fouine_ir::SourceSpan::new(vs, ve.max(vs)));
                        unit.ast_findings.push(fouine_ir::AstFindingCandidate {
                            rule_id: f.rule_id.as_str().to_string(),
                            message: f.message,
                            callable_qname: format!("<embedded:{}>", unit.path),
                            span: host_span,
                            normalized_match: f.match_based_id,
                            origin: Some(fouine_ir::OriginSpan {
                                template_span: fouine_ir::FileSpan {
                                    path: unit.path.clone(),
                                    span: host_span,
                                },
                                value_origin: None,
                                helper_chain: Vec::new(),
                            }),
                            dependencies: Some(fouine_ir::FindingDependencies {
                                scope: fouine_ir::FindingDependencyKind::File,
                                scope_path: None,
                                files: vec![unit.path.clone()],
                            }),
                        });
                        added = true;
                    }
                }
            }
            if added {
                unit.ast_findings.sort();
                unit.ast_findings.dedup();
            }
        }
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

        let mut secrets_by_id: DetMap<String, CompiledSecretRule> = self
            .secret_rules
            .iter()
            .map(|r| (r.id.clone(), r.clone()))
            .collect();
        for r in &extra.secret_rules {
            secrets_by_id.insert(r.id.clone(), r.clone());
        }
        let secret_rules: Vec<CompiledSecretRule> = secrets_by_id.into_values().collect();

        let mut merged = Self::from_parts_with_secrets(rules, secret_rules, merged_models);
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

        let mut merged = Self::from_parts_with_secrets(rules, secret_rules, merged_models);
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
#[serde(deny_unknown_fields)]
pub struct CompiledRule {
    pub id: RuleId,
    pub name: String,
    pub languages: Vec<LanguageId>,
    pub concern: Concern,
    pub cwe_ids: Vec<u32>,
    pub severity: FindingSeverity,
    pub message: String,
    pub mode: RuleMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pattern_expr: Option<PatternExpr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_clause: Option<RuleClause>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dynamic_taint: Option<DynamicTaintClauses>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub regex_pattern: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fix: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub path_includes: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub path_excludes: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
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
                concern: self.concern,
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
    let (concern, cwe_ids) = rule_classification(file_label, &id, val, val.get("cwe"))?;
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
        reject_backtracking_regex(pat).map_err(|msg| RuleCompileError {
            code: DiagnosticCode::RuleUnsupportedOp,
            source: file_label.into(),
            message: format!("unsupported regex in rule {id}: {msg}"),
        })?;
        regex::Regex::new(pat).map_err(|e| RuleCompileError {
            code: DiagnosticCode::RuleUnsupportedOp,
            source: file_label.into(),
            message: format!("invalid regex in rule {id}: {e}"),
        })?;
    }

    let (path_includes, path_excludes) = extract_rule_paths(val.get("paths"));
    let tags = extract_rule_tags(file_label, &id, val, concern)?;

    Ok(CompiledRule {
        id: RuleId::new(id),
        name,
        languages,
        concern,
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
        tags,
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
    let (concern, cwe_ids) = rule_classification(file_label, &id, val, cwe_val)?;
    let languages = extract_languages(val.get("languages"), None);

    let mut pattern_expr = extract_pattern_expr(val)?;
    let rule_clause = compile_rule_clause(val)?;
    let regex_pattern = val
        .get("pattern-regex")
        .and_then(|v| v.as_str())
        .map(String::from);
    if let Some(ref pat) = regex_pattern {
        reject_backtracking_regex(pat).map_err(|msg| RuleCompileError {
            code: DiagnosticCode::RuleUnsupportedOp,
            source: file_label.into(),
            message: format!("unsupported regex in rule {id}: {msg}"),
        })?;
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
    let tags = extract_rule_tags(file_label, &id, val, concern)?;

    Ok(CompiledRule {
        id: RuleId::new(&id),
        name,
        languages,
        concern,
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
        tags,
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
    if val.get("pattern-not-regex").is_some() {
        return Err(RuleCompileError {
            code: DiagnosticCode::RuleUnsupportedOp,
            source: "pattern-not-regex".into(),
            message: "pattern-not-regex requires a sibling structural pattern in patterns".into(),
        });
    }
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
        reject_backtracking_regex(re).map_err(|msg| RuleCompileError {
            code: DiagnosticCode::RuleUnsupportedOp,
            source: "pattern-regex".into(),
            message: format!("unsupported pattern-regex: {msg}"),
        })?;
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
        reject_backtracking_regex(re).map_err(|msg| RuleCompileError {
            code: DiagnosticCode::RuleUnsupportedOp,
            source: "metavariable-regex".into(),
            message: format!("unsupported metavariable regex: {msg}"),
        })?;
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
    if let Some(mvt) = val.get("metavariable-type") {
        if mvt.get("language").is_some() {
            return Err(RuleCompileError {
                code: DiagnosticCode::RuleUnsupportedOp,
                source: "metavariable-type".into(),
                message: "cross-language `metavariable-type.language` is unsupported".into(),
            });
        }
        let Some(mv) = mvt
            .get("metavariable")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| s.starts_with('$') && s.len() > 1)
        else {
            return Err(RuleCompileError {
                code: DiagnosticCode::RuleUnsupportedOp,
                source: "metavariable-type".into(),
                message: "metavariable-type requires `metavariable` starting with `$`".into(),
            });
        };
        let mut types = Vec::new();
        if let Some(t) = mvt
            .get("type")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            types.push(t.to_string());
        }
        if let Some(arr) = mvt.get("types").and_then(|v| v.as_array()) {
            for item in arr {
                if let Some(t) = item.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                    types.push(t.to_string());
                }
            }
        }
        if types.is_empty() {
            return Err(RuleCompileError {
                code: DiagnosticCode::RuleUnsupportedOp,
                source: "metavariable-type".into(),
                message: "metavariable-type requires non-empty `type` or `types`".into(),
            });
        }
        parts.push(RuleClause::MetavariableType {
            metavariable: mv.to_string(),
            types,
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
            if let Some(value) = item.get("pattern-not-regex") {
                let error = |message: String| RuleCompileError {
                    code: DiagnosticCode::RuleUnsupportedOp,
                    source: "pattern-not-regex".into(),
                    message,
                };
                if !seq
                    .iter()
                    .any(|entry| entry.get("pattern").is_some_and(|p| p.is_string()))
                    || item.as_object().is_none_or(|obj| obj.len() != 1)
                {
                    return Err(error(
                        "expected a separate negative filter alongside pattern".into(),
                    ));
                }
                let re = value
                    .as_str()
                    .ok_or_else(|| error("expected a regex string".into()))?;
                reject_backtracking_regex(re).map_err(error)?;
                regex::Regex::new(re).map_err(|e| error(e.to_string()))?;
                out.push(RuleClause::PatternNotRegex(re.into()));
                continue;
            }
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

fn rule_classification(
    file: &str,
    id: &str,
    rule: &serde_json::Value,
    cwe: Option<&serde_json::Value>,
) -> Result<(Concern, Vec<u32>), RuleCompileError> {
    let invalid = || RuleCompileError {
        code: DiagnosticCode::RuleUnsupportedOp,
        source: file.into(),
        message: format!(
            "rule `{id}` needs one top-level concern. Only security rules may declare CWE metadata"
        ),
    };
    let meta = rule.get("metadata");
    if meta.is_some_and(|m| m.get("concern").is_some()) || rule.get("concerns").is_some() {
        return Err(invalid());
    }
    let concern = match rule.get("concern") {
        None => Concern::Security,
        Some(value) => serde_json::from_value(value.clone()).map_err(|_| invalid())?,
    };
    if concern == Concern::Security {
        return Ok((concern, extract_and_validate_cwes(file, id, cwe)?));
    }
    if concern == Concern::Unclassified
        || rule.get("cwe").is_some()
        || meta.is_some_and(|m| m.get("cwe").is_some())
        || [rule.get("tags"), meta.and_then(|m| m.get("tags"))]
            .into_iter()
            .flatten()
            .any(|v| {
                let security = |tag: &serde_json::Value| {
                    tag.as_str()
                        .is_some_and(|t| t.eq_ignore_ascii_case("security"))
                };
                security(v) || v.as_array().is_some_and(|tags| tags.iter().any(security))
            })
    {
        return Err(invalid());
    }
    Ok((concern, Vec::new()))
}

/// Extracts and validates optional secondary author `tags:` (`ADR-020 §1.1`).
/// Tags must be lowercase ASCII slugs and may never use reserved engine classification markers.
fn extract_rule_tags(
    file: &str,
    id: &str,
    rule: &serde_json::Value,
    concern: Concern,
) -> Result<Vec<String>, RuleCompileError> {
    let Some(raw) = rule.get("tags") else {
        return Ok(Vec::new());
    };
    let arr = raw.as_array().ok_or_else(|| RuleCompileError {
        code: DiagnosticCode::RuleUnsupportedOp,
        source: file.into(),
        message: format!("rule `{id}` `tags` must be a list of lowercase ASCII slugs"),
    })?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let s = item.as_str().ok_or_else(|| RuleCompileError {
            code: DiagnosticCode::RuleUnsupportedOp,
            source: file.into(),
            message: format!("rule `{id}` `tags` entries must be strings"),
        })?;
        let slug = s.trim();
        let valid_slug = !slug.is_empty()
            && slug
                .bytes()
                .next()
                .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
            && slug
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_'));
        if !valid_slug {
            return Err(RuleCompileError {
                code: DiagnosticCode::RuleUnsupportedOp,
                source: file.into(),
                message: format!(
                    "rule `{id}` has invalid tag `{slug}` (expected lowercase ASCII slug)"
                ),
            });
        }
        if matches!(
            slug,
            "security" | "secret" | "secrets" | "vulnerability" | "cve" | "cwe"
        ) && !(concern == Concern::Security && slug == "security")
        {
            return Err(RuleCompileError {
                code: DiagnosticCode::RuleUnsupportedOp,
                source: file.into(),
                message: format!("rule `{id}` cannot declare reserved engine tag `{slug}`"),
            });
        }
        out.push(slug.to_string());
    }
    out.sort();
    out.dedup();
    Ok(out)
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
                    "sh" | "shell" | "bash" | "zsh" | "ksh" | "dash" | "ash" => LanguageId::Shell,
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

/// Explicitly rejects PCRE backtracking constructs (lookaround assertions and
/// numbered backreferences) because Fouine enforces linear-time non-backtracking
/// regex execution (`ADR-007`).
pub fn reject_backtracking_regex(pattern: &str) -> Result<(), String> {
    let bytes = pattern.as_bytes();
    let mut i = 0usize;
    let mut in_char_class = false;
    let mut char_class_start = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\\' {
            if !in_char_class && i + 1 < bytes.len() {
                let next = bytes[i + 1];
                if (b'1'..=b'9').contains(&next) {
                    return Err(format!(
                        "backreference '\\{}' is refused: Fouine enforces linear-time non-backtracking regexes (ADR-007)",
                        next as char
                    ));
                }
            }
            i += 2;
            continue;
        }
        if b == b'[' && !in_char_class {
            in_char_class = true;
            char_class_start = i;
            i += 1;
            continue;
        }
        if b == b']' && in_char_class {
            // Leading `]` right after `[` or `[^` is a literal character, not class terminator.
            let is_literal_first =
                i == char_class_start + 1 || (i == char_class_start + 2 && bytes[i - 1] == b'^');
            if !is_literal_first {
                in_char_class = false;
            }
            i += 1;
            continue;
        }
        if !in_char_class && b == b'(' && i + 2 < bytes.len() && bytes[i + 1] == b'?' {
            let third = bytes[i + 2];
            if third == b'=' || third == b'!' {
                return Err(format!(
                    "lookahead '(?{}' is refused: Fouine enforces linear-time non-backtracking regexes (ADR-007)",
                    third as char
                ));
            }
            if third == b'<'
                && i + 3 < bytes.len()
                && (bytes[i + 3] == b'=' || bytes[i + 3] == b'!')
            {
                return Err(format!(
                    "lookbehind '(?<{}' is refused: Fouine enforces linear-time non-backtracking regexes (ADR-007)",
                    bytes[i + 3] as char
                ));
            }
        }
        i += 1;
    }
    Ok(())
}

/// Configuration for the optional, isolated offline Rego policy hook (`ADR-017`).
/// Disabled by default with zero runtime overhead.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RegoPolicyConfig {
    pub enabled: bool,
    pub fuel_limit: u64,
}

impl Default for RegoPolicyConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            fuel_limit: 10_000,
        }
    }
}

/// Declarative offline policy entry evaluated through the bounded optional Rego
/// compatibility hook (`ADR-017`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RegoPolicyRule {
    pub rule_id: RuleId,
    pub concern: Concern,
    pub severity: FindingSeverity,
    pub package: String,
    pub resource_kind: String,
    pub required_attr: String,
    pub expected_value: String,
    pub message: String,
}

/// Evaluates optional offline Rego policy rules against `UnitFacts.resources`
/// with strict fuel accounting and normal ID/suppression/provenance reuse (`ADR-017`).
/// Returns immediately with zero allocations when `!config.enabled` or `policies.is_empty()`.
pub fn evaluate_optional_rego(
    config: &RegoPolicyConfig,
    policies: &[RegoPolicyRule],
    units: &[UnitFacts],
) -> Result<Vec<fouine_taint::Finding>, DiagnosticCode> {
    if !config.enabled || policies.is_empty() {
        return Ok(Vec::new());
    }
    let empty_sources = DetMap::new();
    evaluate_optional_rego_with_sources(config, policies, units, &empty_sources)
}

/// Evaluates optional offline Rego policy rules against `UnitFacts.resources`,
/// mapping `OriginSpan` byte ranges to exact 1-based line/column regions via
/// `LineIndex` whenever the corresponding source file is supplied in `sources`.
pub fn evaluate_optional_rego_with_sources(
    config: &RegoPolicyConfig,
    policies: &[RegoPolicyRule],
    units: &[UnitFacts],
    sources: &DetMap<fouine_core::RepoPath, String>,
) -> Result<Vec<fouine_taint::Finding>, DiagnosticCode> {
    if !config.enabled || policies.is_empty() {
        return Ok(Vec::new());
    }

    let mut fuel_used = 0u64;
    let mut findings = Vec::new();
    let mut line_indices: DetMap<fouine_core::RepoPath, fouine_core::LineIndex> = DetMap::new();

    for unit in units {
        for res in &unit.resources {
            for policy in policies {
                fuel_used = fuel_used.saturating_add(1);
                if fuel_used > config.fuel_limit {
                    return Err(DiagnosticCode::ResourceBudgetExceeded);
                }
                if res.kind != policy.resource_kind {
                    continue;
                }
                let actual = res.attributes.get(&policy.required_attr);
                if actual.map(String::as_str) == Some(policy.expected_value.as_str()) {
                    continue;
                }
                let mut finding_path = unit.path.clone();
                let mut has_exact_region = false;
                let region = res
                    .origin
                    .as_ref()
                    .and_then(|o| {
                        let span_path = if sources.contains_key(&o.template_span.path) {
                            &o.template_span.path
                        } else {
                            &unit.path
                        };
                        if let Some(src) = sources.get(span_path) {
                            let idx = line_indices
                                .entry(span_path.clone())
                                .or_insert_with(|| fouine_core::LineIndex::new(src.as_bytes()));
                            let reg = idx.region(
                                o.template_span.span.start_byte as usize,
                                o.template_span.span.end_byte as usize,
                            )?;
                            finding_path = span_path.clone();
                            has_exact_region = true;
                            Some(reg)
                        } else {
                            None
                        }
                    })
                    .unwrap_or(fouine_core::SpanRegion {
                        start_line: 1,
                        start_column: 1,
                        end_line: 1,
                        end_column: 1,
                    });
                let suppression = unit
                    .suppressions
                    .iter()
                    .find(|s| {
                        s.rule_ids.iter().any(|rid| rid == &policy.rule_id)
                            && (!has_exact_region
                                || s.target_line == 0
                                || (s.target_line >= region.start_line
                                    && s.target_line <= region.end_line)
                                || s.directive_line == region.start_line.saturating_sub(1))
                    })
                    .map(|s| fouine_taint::InSourceSuppression::in_source(s.justification.clone()));
                let fp = fouine_taint::compute_match_based_id(
                    &finding_path,
                    policy.rule_id.as_str(),
                    &res.id,
                    &policy.required_attr,
                    0,
                );
                findings.push(fouine_taint::Finding {
                    rule_id: policy.rule_id.clone(),
                    rule_name: format!("rego.{}.{}", policy.package, policy.resource_kind),
                    concern: policy.concern,
                    cwe_ids: Vec::new(),
                    severity: policy.severity,
                    message: policy.message.clone(),
                    path: finding_path,
                    region,
                    match_based_id: fp,
                    flow_hash: None,
                    code_flow: Vec::new(),
                    suppression,
                    dependencies: None,
                });
            }
        }
    }

    Ok(findings)
}
