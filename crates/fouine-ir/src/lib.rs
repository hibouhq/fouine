#![forbid(unsafe_code)]

use std::sync::OnceLock;

use aho_corasick::AhoCorasick;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

pub mod lowering;
pub mod script;
pub use lowering::{CfgBuilder, prune_unused_type_refs};
pub use script::{EmbeddedLineMap, EmbeddedScriptTarget, EmbeddedSnippet, ShellDialect};

use fouine_core::{
    AnchorOrdinal, BlockId, CallableId, ContentDigest, DetMap, DetSet, FileId, FuelLimits, LocalId,
    PropModelId, RepoPath, SanitizerModelId, SinkModelId, SourceModelId, SuppressionRecord,
    SymbolId,
};

mod detmap_as_entries {
    use super::*;

    pub fn serialize<K, V, S>(map: &DetMap<K, V>, serializer: S) -> Result<S::Ok, S::Error>
    where
        K: Serialize,
        V: Serialize,
        S: Serializer,
    {
        let entries: Vec<(&K, &V)> = map.iter().collect();
        entries.serialize(serializer)
    }

    pub fn deserialize<'de, K, V, D>(deserializer: D) -> Result<DetMap<K, V>, D::Error>
    where
        K: Ord + Deserialize<'de>,
        V: Deserialize<'de>,
        D: Deserializer<'de>,
    {
        let entries: Vec<(K, V)> = Vec::deserialize(deserializer)?;
        Ok(entries.into_iter().collect())
    }
}

pub const MAX_ACCESS_PATH_DEPTH: usize = 4;

fn default_label_bits() -> u64 {
    1
}

/// Stage 1 parameter taint source descriptor compiled from `.fouine-models.yaml` or `mode: taint`.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct ParamSourceModel {
    pub model_id: SourceModelId,
    #[serde(default = "default_label_bits")]
    pub label_bits: u64,
    #[serde(default)]
    pub endpoint_annotations: Vec<String>,
    #[serde(default)]
    pub param_annotations: Vec<String>,
    #[serde(default)]
    pub unannotated_types_on_endpoint: Vec<String>,
    #[serde(default)]
    pub param_raw_contains: Vec<String>,
}

/// Stage 1 call / member expression taint source descriptor.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct ExprSourceModel {
    pub model_id: SourceModelId,
    #[serde(default = "default_label_bits")]
    pub label_bits: u64,
    #[serde(default)]
    pub call_equals: Vec<String>,
    #[serde(default)]
    pub call_prefixes: Vec<String>,
    #[serde(default)]
    pub call_suffixes: Vec<String>,
    #[serde(default)]
    pub method_names: Vec<String>,
    #[serde(default)]
    pub receiver_suffixes: Vec<String>,
    #[serde(default)]
    pub receiver_prefixes: Vec<String>,
    #[serde(default)]
    pub member_prefixes: Vec<String>,
    /// If set, taints `args[slot]` in-place (for C out-parameters such as `read(fd, buf, n)` or `copy_from_user(dst, src, n)`).
    #[serde(default)]
    pub out_arg: Option<u8>,
    /// When `out_arg` is set, also taint the call's return value (e.g. `fgets(buf, n, fp)`).
    #[serde(default)]
    pub also_taint_return: bool,
}

/// Stage 1 sanitizer descriptor.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct SanitizerModel {
    pub model_id: SanitizerModelId,
    pub sanitizer_bits: u64,
    #[serde(default)]
    pub call_equals: Vec<String>,
    #[serde(default)]
    pub call_suffixes: Vec<String>,
    #[serde(default)]
    pub call_contains_all: Vec<Vec<String>>,
    #[serde(default)]
    pub method_names: Vec<String>,
    #[serde(default)]
    pub receiver_equals: Vec<String>,
    /// If set, reads/sanitizes `args[slot]` into `dst` (e.g. `min_t(type, val, bound)` with `arg_slot: 1`).
    #[serde(default)]
    pub arg_slot: Option<u8>,
    /// If set, sanitizes `args[slot]` in-place (for void validators such as `validateId(x)`).
    #[serde(default)]
    pub in_place_arg: Option<u8>,
    /// If true, sanitizes `receiver_place` in-place (for typestate/hardening calls such as `dbf.setFeature(...)`).
    #[serde(default)]
    pub sanitize_on_receiver: bool,
}

/// Stage 1 library/SDK taint propagator descriptor (`Arg/Recv -> Ret/Recv/Arg`).
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct PropagatorModel {
    pub model_id: PropModelId,
    #[serde(default)]
    pub call_equals: Vec<String>,
    #[serde(default)]
    pub call_suffixes: Vec<String>,
    #[serde(default)]
    pub method_names: Vec<String>,
    #[serde(default)]
    pub from_arg: Option<u8>,
    /// If true, propagates taint into `receiver_place` (`Arg -> Recv`, e.g., `buf.Write(x)`).
    #[serde(default)]
    pub to_receiver: bool,
    /// If set, propagates taint into `args[slot]` (`Arg -> Arg` / `Recv -> Arg`, e.g., `json.Unmarshal(data, &dst)`).
    #[serde(default)]
    pub to_arg: Option<u8>,
}

/// Stage 1 taint sink descriptor.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct SinkModel {
    pub model_id: SinkModelId,
    #[serde(default)]
    pub arg_slot: u8,
    #[serde(default)]
    pub scan_all_args: bool,
    #[serde(default)]
    pub sink_on_receiver: bool,
    #[serde(default)]
    pub call_equals: Vec<String>,
    #[serde(default)]
    pub call_suffixes: Vec<String>,
    #[serde(default)]
    pub method_names: Vec<String>,
    #[serde(default)]
    pub receiver_suffixes: Vec<String>,
    /// Receiver type suffixes checked in Stage 1 when known intra-file, or deferred to
    /// Stage 2 (`SymbolGraph`) via `SinkAnchor.receiver_local` for cross-file field/return types.
    #[serde(default)]
    pub receiver_types: Vec<String>,
    /// Optional import package/module suffixes required for this sink to activate.
    #[serde(default)]
    pub package_or_module: Vec<String>,
    #[serde(default)]
    pub constructor_type_suffixes: Vec<String>,
    #[serde(default)]
    pub assign_lhs_suffixes: Vec<String>,
    #[serde(default)]
    pub xml_mybatis_dollar_interpolation: bool,
    /// When true, the sink inspects only the expression place itself (and any ancestor deref
    /// prefix), not sibling sub-fields stored inside the struct pointed to by `place`.
    #[serde(default)]
    pub exact_place: bool,
}

/// Normalizes a type expression by stripping pointer/reference/slice prefixes and generic suffixes.
pub fn normalize_type_name(raw: &str) -> &str {
    let mut s = raw.trim();
    loop {
        if let Some(rest) = s.strip_prefix('*') {
            s = rest.trim_start();
        } else if let Some(rest) = s.strip_prefix("&mut ") {
            s = rest.trim_start();
        } else if let Some(rest) = s.strip_prefix('&') {
            s = rest.trim_start();
        } else if let Some(rest) = s.strip_prefix("[]") {
            s = rest.trim_start();
        } else {
            break;
        }
    }
    if let Some((base, _)) = s.split_once('<') {
        s = base.trim_end();
    }
    if let Some((base, _)) = s.split_once('[') {
        s = base.trim_end();
    }
    s
}

/// Returns true if `ty` matches the expected type suffix `suffix` on a type/package boundary.
pub fn type_matches_suffix(ty: &str, suffix: &str) -> bool {
    let raw_t = ty.trim();
    let raw_s = suffix.trim();
    if raw_t.is_empty() || raw_s.is_empty() {
        return false;
    }
    if raw_t == raw_s {
        return true;
    }
    let nt = normalize_type_name(raw_t);
    let ns = normalize_type_name(raw_s);
    if nt.is_empty() || ns.is_empty() {
        return false;
    }
    if nt == ns {
        return true;
    }
    if let Some(prefix) = nt.strip_suffix(ns) {
        return prefix.ends_with('.')
            || prefix.ends_with("::")
            || prefix.ends_with('/')
            || ns.starts_with('.');
    }
    false
}

/// Returns true if `ty` matches any of `expected_suffixes`.
pub fn type_matches_any_suffix(ty: &str, expected_suffixes: &[String]) -> bool {
    expected_suffixes
        .iter()
        .any(|suf| type_matches_suffix(ty, suf))
}

/// Returns true if `imports` contains at least one package/module matching `required`.
pub fn import_scope_matches(imports: &ImportScope, required: &[String]) -> bool {
    if required.is_empty() {
        return true;
    }
    let matches_pkg = |pkg: &str| {
        let p = pkg.trim().trim_matches('"').trim_matches('\'');
        required.iter().any(|req| {
            let r = req.trim();
            p == r || p.ends_with(&format!("/{r}")) || p.ends_with(&format!(".{r}"))
        })
    };
    if let Some(ref own) = imports.package_or_module
        && matches_pkg(own)
    {
        return true;
    }
    if imports.explicit_imports.values().any(|v| matches_pkg(v))
        || imports.explicit_imports.keys().any(|k| matches_pkg(k))
    {
        return true;
    }
    imports.wildcard_imports.iter().any(|w| matches_pkg(w))
}

struct PatternAc {
    ac: AhoCorasick,
    model_indices: Vec<usize>,
}

impl std::fmt::Debug for PatternAc {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PatternAc(..)")
    }
}

impl PatternAc {
    fn build(patterns: Vec<(String, usize)>) -> Option<Self> {
        if patterns.is_empty() {
            return None;
        }
        let mut pats = Vec::with_capacity(patterns.len());
        let mut model_indices = Vec::with_capacity(patterns.len());
        for (p, idx) in patterns {
            if !p.is_empty() {
                pats.push(p);
                model_indices.push(idx);
            }
        }
        if pats.is_empty() {
            return None;
        }
        let ac = AhoCorasick::new(&pats).ok()?;
        Some(Self { ac, model_indices })
    }

    fn push_matches(&self, text: &str, out: &mut Vec<usize>) {
        for m in self.ac.find_overlapping_iter(text) {
            out.push(self.model_indices[m.pattern().as_usize()]);
        }
    }
}

#[derive(Debug, Default)]
struct CallModelIndex {
    expr_sources_by_eq: DetMap<String, Vec<usize>>,
    expr_sources_by_method: DetMap<String, Vec<usize>>,
    expr_sources_ac: Option<PatternAc>,
    sanitizers_by_eq: DetMap<String, Vec<usize>>,
    sanitizers_by_method: DetMap<String, Vec<usize>>,
    sanitizers_ac: Option<PatternAc>,
    sanitizers_scan: Vec<usize>,
    propagators_by_eq: DetMap<String, Vec<usize>>,
    propagators_by_method: DetMap<String, Vec<usize>>,
    propagators_ac: Option<PatternAc>,
    sinks_by_eq: DetMap<String, Vec<usize>>,
    sinks_by_method: DetMap<String, Vec<usize>>,
    sinks_ac: Option<PatternAc>,
}

impl CallModelIndex {
    fn build(models: &LanguageTaintModels) -> Self {
        let mut idx = Self::default();
        let mut src_pats = Vec::new();
        for (i, m) in models.expr_sources.iter().enumerate() {
            for eq in &m.call_equals {
                idx.expr_sources_by_eq
                    .entry(eq.clone())
                    .or_default()
                    .push(i);
            }
            for mn in &m.method_names {
                idx.expr_sources_by_method
                    .entry(mn.clone())
                    .or_default()
                    .push(i);
            }
            for p in &m.call_prefixes {
                src_pats.push((p.clone(), i));
            }
            for s in &m.call_suffixes {
                src_pats.push((s.clone(), i));
            }
        }
        idx.expr_sources_ac = PatternAc::build(src_pats);

        let mut san_pats = Vec::new();
        for (i, m) in models.sanitizers.iter().enumerate() {
            for eq in &m.call_equals {
                idx.sanitizers_by_eq.entry(eq.clone()).or_default().push(i);
            }
            for mn in &m.method_names {
                idx.sanitizers_by_method
                    .entry(mn.clone())
                    .or_default()
                    .push(i);
            }
            for s in &m.call_suffixes {
                san_pats.push((s.clone(), i));
            }
            if !m.call_contains_all.is_empty() {
                idx.sanitizers_scan.push(i);
            }
        }
        idx.sanitizers_ac = PatternAc::build(san_pats);

        let mut prop_pats = Vec::new();
        for (i, m) in models.propagators.iter().enumerate() {
            for eq in &m.call_equals {
                idx.propagators_by_eq.entry(eq.clone()).or_default().push(i);
            }
            for mn in &m.method_names {
                idx.propagators_by_method
                    .entry(mn.clone())
                    .or_default()
                    .push(i);
            }
            for s in &m.call_suffixes {
                prop_pats.push((s.clone(), i));
            }
        }
        idx.propagators_ac = PatternAc::build(prop_pats);

        let mut sink_pats = Vec::new();
        for (i, m) in models.sinks.iter().enumerate() {
            for eq in &m.call_equals {
                idx.sinks_by_eq.entry(eq.clone()).or_default().push(i);
            }
            for mn in &m.method_names {
                idx.sinks_by_method.entry(mn.clone()).or_default().push(i);
            }
            for s in &m.call_suffixes {
                sink_pats.push((s.clone(), i));
            }
        }
        idx.sinks_ac = PatternAc::build(sink_pats);
        idx
    }

    fn for_each_candidate(
        by_eq: &DetMap<String, Vec<usize>>,
        by_method: &DetMap<String, Vec<usize>>,
        ac: Option<&PatternAc>,
        scan: &[usize],
        func_text: &str,
        method_name: &str,
        mut f: impl FnMut(usize),
    ) {
        let eq = by_eq.get(func_text);
        let meth = if !method_name.is_empty() {
            by_method.get(method_name)
        } else {
            None
        };
        let mut out = Vec::new();
        if let Some(v) = eq {
            out.extend_from_slice(v);
        }
        if let Some(v) = meth {
            out.extend_from_slice(v);
        }
        if let Some(automaton) = ac {
            automaton.push_matches(func_text, &mut out);
        }
        if out.is_empty() {
            for &i in scan {
                f(i);
            }
            return;
        }
        out.extend_from_slice(scan);
        out.sort_unstable();
        out.dedup();
        for i in out {
            f(i);
        }
    }
}

#[derive(Default)]
struct ModelIndexCache(OnceLock<CallModelIndex>);

impl Clone for ModelIndexCache {
    fn clone(&self) -> Self {
        Self(OnceLock::new())
    }
}

impl std::fmt::Debug for ModelIndexCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ModelIndexCache(..)")
    }
}

impl PartialEq for ModelIndexCache {
    fn eq(&self, _other: &Self) -> bool {
        true
    }
}

impl Eq for ModelIndexCache {}

/// Reserved sanitizer bit index for numeric bounds / integer-parsing sanitization (`int-parse`).
pub const SANITIZER_INT_PARSE_BIT: u32 = 5;

/// Reserved sanitizer bit index for explicit upper/range bounds checks (`bounds-check`),
/// kept distinct from `NON_CARRIER_SCALAR_SANITIZER_BITS` (`0..=5`) so integer types (`int`, `u32`, `long`)
/// do not auto-sanitize numeric allocation/length sinks (`CWE-789`, `CWE-120`).
pub const SANITIZER_BOUNDS_CHECK_BIT: u32 = 6;

/// Declarative external library return-type model enabling `metavariable-type` and typed
/// metavariables across call chains without full classpath compilation (`ADR-015`).
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct ReturnTypeModel {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub receiver_types: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub call_equals: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub method_names: Vec<String>,
    #[serde(default)]
    pub return_types: Vec<String>,
}

/// Per-language compiled taint models (`ADR-014 §1–§2`, `ADR-015 §1.2`).
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct LanguageTaintModels {
    #[serde(default)]
    pub param_sources: Vec<ParamSourceModel>,
    #[serde(default)]
    pub expr_sources: Vec<ExprSourceModel>,
    #[serde(default)]
    pub sanitizers: Vec<SanitizerModel>,
    #[serde(default)]
    pub propagators: Vec<PropagatorModel>,
    #[serde(default)]
    pub sinks: Vec<SinkModel>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub return_types: Vec<ReturnTypeModel>,
    /// Optional project-specific qualifier/annotation macros (e.g., SAL / vendor EXPORT tokens)
    /// skipped by declaration extractors on unpreprocessed C/C++ sources.
    #[serde(default)]
    pub qualifier_macros: Vec<String>,
    #[serde(skip)]
    index: ModelIndexCache,
}

impl LanguageTaintModels {
    pub const fn empty() -> Self {
        Self {
            param_sources: Vec::new(),
            expr_sources: Vec::new(),
            sanitizers: Vec::new(),
            propagators: Vec::new(),
            sinks: Vec::new(),
            return_types: Vec::new(),
            qualifier_macros: Vec::new(),
            index: ModelIndexCache(OnceLock::new()),
        }
    }

    fn index(&self) -> &CallModelIndex {
        self.index.0.get_or_init(|| CallModelIndex::build(self))
    }

    pub fn invalidate_index(&mut self) {
        self.index = ModelIndexCache::default();
    }

    pub fn merge_from(&mut self, other: &Self) {
        self.param_sources
            .extend(other.param_sources.iter().cloned());
        self.expr_sources.extend(other.expr_sources.iter().cloned());
        self.sanitizers.extend(other.sanitizers.iter().cloned());
        self.propagators.extend(other.propagators.iter().cloned());
        self.sinks.extend(other.sinks.iter().cloned());
        self.return_types.extend(other.return_types.iter().cloned());
        for q in &other.qualifier_macros {
            if !self.qualifier_macros.contains(q) {
                self.qualifier_macros.push(q.clone());
            }
        }
        self.invalidate_index();
    }

    pub fn match_param_sources(
        &self,
        scope_annotations: &[String],
        param_annotations: &[String],
        param_type: &str,
        raw_param: &str,
    ) -> Vec<(SourceModelId, u64)> {
        let mut out = Vec::new();
        for m in &self.param_sources {
            let endpoint_ok = m.endpoint_annotations.is_empty()
                || scope_annotations
                    .iter()
                    .any(|a| m.endpoint_annotations.iter().any(|ea| ea == a));
            if !endpoint_ok {
                continue;
            }
            let by_ann = !m.param_annotations.is_empty()
                && param_annotations
                    .iter()
                    .any(|a| m.param_annotations.iter().any(|pa| pa == a));
            let by_type = !m.unannotated_types_on_endpoint.is_empty()
                && !m.endpoint_annotations.is_empty()
                && m.unannotated_types_on_endpoint
                    .iter()
                    .any(|t| t == param_type);
            let by_raw = !m.param_raw_contains.is_empty()
                && m.param_raw_contains
                    .iter()
                    .any(|pat| raw_param.contains(pat));
            if by_ann || by_type || by_raw {
                out.push((m.model_id, m.label_bits));
            }
        }
        out
    }

    pub fn match_call_source_models<'a>(
        &'a self,
        func_text: &str,
        receiver_text: &str,
        method_name: &str,
    ) -> Vec<&'a ExprSourceModel> {
        let mut out = Vec::new();
        let is_chained_call = func_text.contains('(');
        let idx = self.index();
        CallModelIndex::for_each_candidate(
            &idx.expr_sources_by_eq,
            &idx.expr_sources_by_method,
            idx.expr_sources_ac.as_ref(),
            &[],
            func_text,
            method_name,
            |i| {
                let m = &self.expr_sources[i];
                let eq_match = m.call_equals.iter().any(|c| c == func_text);
                let pre_match = m
                    .call_prefixes
                    .iter()
                    .any(|p| (!is_chained_call || p.contains('(')) && func_text.starts_with(p));
                let suf_match = m.call_suffixes.iter().any(|s| func_text.ends_with(s));
                let meth_match = !m.method_names.is_empty()
                    && m.method_names.iter().any(|mn| mn == method_name)
                    && (m.receiver_suffixes.is_empty()
                        || m.receiver_suffixes
                            .iter()
                            .any(|rs| receiver_text.ends_with(rs) || func_text.starts_with(rs)))
                    && (m.receiver_prefixes.is_empty()
                        || (!is_chained_call
                            && m.receiver_prefixes.iter().any(|rp| {
                                receiver_text.starts_with(rp) || func_text.starts_with(rp)
                            })));
                if eq_match || pre_match || suf_match || meth_match {
                    out.push(m);
                }
            },
        );
        out
    }

    pub fn match_call_sources(
        &self,
        func_text: &str,
        receiver_text: &str,
        method_name: &str,
    ) -> Vec<(SourceModelId, u64)> {
        self.match_call_source_models(func_text, receiver_text, method_name)
            .into_iter()
            .map(|m| (m.model_id, m.label_bits))
            .collect()
    }

    pub fn match_member_sources(&self, member_text: &str) -> Vec<(SourceModelId, u64)> {
        let mut out = Vec::new();
        for m in &self.expr_sources {
            if m.member_prefixes.iter().any(|p| member_text.starts_with(p)) {
                out.push((m.model_id, m.label_bits));
            }
        }
        out
    }

    pub fn match_call_sanitizer_models<'a>(
        &'a self,
        func_text: &str,
        receiver_text: &str,
        method_name: &str,
    ) -> Vec<&'a SanitizerModel> {
        let mut out = Vec::new();
        let idx = self.index();
        CallModelIndex::for_each_candidate(
            &idx.sanitizers_by_eq,
            &idx.sanitizers_by_method,
            idx.sanitizers_ac.as_ref(),
            &idx.sanitizers_scan,
            func_text,
            method_name,
            |i| {
                let m = &self.sanitizers[i];
                let eq_match = m.call_equals.iter().any(|c| c == func_text);
                let suf_match = m.call_suffixes.iter().any(|s| func_text.ends_with(s));
                let all_match = m.call_contains_all.iter().any(|group| {
                    !group.is_empty() && group.iter().all(|tok| func_text.contains(tok))
                });
                let meth_match = !m.method_names.is_empty()
                    && m.method_names.iter().any(|mn| mn == method_name)
                    && (m.receiver_equals.is_empty()
                        || m.receiver_equals.iter().any(|r| r == receiver_text));
                if eq_match || suf_match || all_match || meth_match {
                    out.push(m);
                }
            },
        );
        out
    }

    pub fn match_call_sanitizers(
        &self,
        func_text: &str,
        receiver_text: &str,
        method_name: &str,
    ) -> Vec<(SanitizerModelId, u64)> {
        self.match_call_sanitizer_models(func_text, receiver_text, method_name)
            .into_iter()
            .map(|m| (m.model_id, m.sanitizer_bits))
            .collect()
    }

    pub fn match_call_propagator_models<'a>(
        &'a self,
        func_text: &str,
        method_name: &str,
    ) -> Vec<&'a PropagatorModel> {
        let mut out = Vec::new();
        let idx = self.index();
        CallModelIndex::for_each_candidate(
            &idx.propagators_by_eq,
            &idx.propagators_by_method,
            idx.propagators_ac.as_ref(),
            &[],
            func_text,
            method_name,
            |i| {
                let m = &self.propagators[i];
                let eq_match = m.call_equals.iter().any(|c| c == func_text);
                let suf_match = m.call_suffixes.iter().any(|s| func_text.ends_with(s));
                let meth_match =
                    !m.method_names.is_empty() && m.method_names.iter().any(|mn| mn == method_name);
                if eq_match || suf_match || meth_match {
                    out.push(m);
                }
            },
        );
        out
    }

    pub fn match_call_propagators(
        &self,
        func_text: &str,
        method_name: &str,
    ) -> Vec<(PropModelId, Option<u8>)> {
        self.match_call_propagator_models(func_text, method_name)
            .into_iter()
            .map(|m| (m.model_id, m.from_arg))
            .collect()
    }

    pub fn match_call_sinks<'a>(
        &'a self,
        func_text: &str,
        method_name: &str,
    ) -> Vec<&'a SinkModel> {
        self.match_call_sinks_with_receiver(func_text, "", method_name, None)
    }

    pub fn match_call_sinks_with_receiver<'a>(
        &'a self,
        func_text: &str,
        receiver_text: &str,
        method_name: &str,
        receiver_type_hint: Option<&str>,
    ) -> Vec<&'a SinkModel> {
        let clean_recv = receiver_text.trim_end_matches("()");
        let mut out = Vec::new();
        let idx = self.index();
        CallModelIndex::for_each_candidate(
            &idx.sinks_by_eq,
            &idx.sinks_by_method,
            idx.sinks_ac.as_ref(),
            &[],
            func_text,
            method_name,
            |i| {
                let m = &self.sinks[i];
                let eq_match = m.call_equals.iter().any(|c| c == func_text);
                let suf_match = m.call_suffixes.iter().any(|s| func_text.ends_with(s));
                let meth_match = !m.method_names.is_empty()
                    && m.method_names.iter().any(|mn| mn == method_name)
                    && (m.receiver_suffixes.is_empty()
                        || m.receiver_suffixes.iter().any(|rs| {
                            clean_recv.ends_with(rs)
                                || receiver_type_hint.is_some_and(|ty| type_matches_suffix(ty, rs))
                        }));
                if eq_match || suf_match || meth_match {
                    out.push(m);
                }
            },
        );
        out
    }

    pub fn match_constructor_sinks<'a>(&'a self, type_name: &str) -> Vec<&'a SinkModel> {
        self.sinks
            .iter()
            .filter(|m| {
                m.constructor_type_suffixes
                    .iter()
                    .any(|s| type_name.ends_with(s))
            })
            .collect()
    }

    pub fn match_assign_lhs_sinks<'a>(&'a self, lhs_text: &str) -> Vec<&'a SinkModel> {
        self.sinks
            .iter()
            .filter(|m| m.assign_lhs_suffixes.iter().any(|s| lhs_text.ends_with(s)))
            .collect()
    }

    pub fn mybatis_interpolation_sinks(&self) -> Vec<SinkModelId> {
        self.sinks
            .iter()
            .filter(|m| m.xml_mybatis_dollar_interpolation)
            .map(|m| m.model_id)
            .collect()
    }

    /// Evaluates source, sanitizer, propagator, and sink models for a lowered call site
    /// (`ADR-015 §1.1–§1.2`, `§3`, `§4`).
    ///
    /// Frontends MUST lower the receiver expression (ANF) and all argument expressions
    /// before invoking this helper so nested/chained calls always emit their own anchors.
    #[allow(clippy::too_many_arguments)]
    pub fn emit_call_models<F>(
        &self,
        func_text: &str,
        receiver_text: &str,
        method_name: &str,
        receiver_place: Option<&Place>,
        receiver_type_hint: Option<&str>,
        args: &[Operand],
        dst: LocalId,
        alloc_anchor: F,
    ) -> CallModelEmission
    where
        F: FnMut(String) -> AnchorOrdinal,
    {
        self.emit_call_models_with_imports(
            func_text,
            receiver_text,
            method_name,
            receiver_place,
            receiver_type_hint,
            None,
            args,
            dst,
            alloc_anchor,
        )
    }

    /// Same as `emit_call_models`, with optional file `ImportScope` for `package_or_module` filtering.
    #[allow(clippy::too_many_arguments)]
    pub fn emit_call_models_with_imports<F>(
        &self,
        func_text: &str,
        receiver_text: &str,
        method_name: &str,
        receiver_place: Option<&Place>,
        receiver_type_hint: Option<&str>,
        imports: Option<&ImportScope>,
        args: &[Operand],
        dst: LocalId,
        mut alloc_anchor: F,
    ) -> CallModelEmission
    where
        F: FnMut(String) -> AnchorOrdinal,
    {
        let mut out = CallModelEmission::default();
        let arg_place = |slot: usize| -> Option<&Place> {
            match args.get(slot) {
                Some(Operand::Place(p)) => Some(p),
                _ => None,
            }
        };

        // Value production into `dst` is mutually exclusive (Source > Sanitizer > Propagator)
        // so a generic propagator never joins raw unsanitized input over a sanitizer bit on `dst`.
        let matched_sources = self.match_call_source_models(func_text, receiver_text, method_name);
        if !matched_sources.is_empty() {
            for m in &matched_sources {
                if let Some(slot) = m.out_arg
                    && let Some(p) = arg_place(usize::from(slot))
                {
                    out.matched_source = true;
                    let anchor = alloc_anchor(func_text.to_string());
                    out.statements.push(FlowStmt::SourceAnchor {
                        place: Place::local(dst),
                        model_id: m.model_id,
                        label_bits: m.label_bits,
                        anchor,
                    });
                    out.statements.push(FlowStmt::PropagatorAnchor {
                        src: Place::local(dst),
                        dst: p.clone(),
                        model_id: PropModelId(0),
                        anchor,
                    });
                    out.statements.push(FlowStmt::Assign {
                        dst: Place::local(dst),
                        src: Operand::Constant(String::new()),
                    });
                }
            }
            for m in &matched_sources {
                if m.out_arg.is_none() || m.also_taint_return {
                    out.matched_source = true;
                    let anchor = alloc_anchor(func_text.to_string());
                    out.statements.push(FlowStmt::SourceAnchor {
                        place: Place::local(dst),
                        model_id: m.model_id,
                        label_bits: m.label_bits,
                        anchor,
                    });
                }
            }
        }
        if !out.matched_source {
            let matched_sans =
                self.match_call_sanitizer_models(func_text, receiver_text, method_name);
            if !matched_sans.is_empty() {
                let mut assigned_dst = false;
                for san in matched_sans {
                    if let Some(slot) = san.in_place_arg {
                        if let Some(p) = arg_place(usize::from(slot)) {
                            out.matched_sanitizer = true;
                            let anchor = alloc_anchor(func_text.to_string());
                            out.statements.push(FlowStmt::SanitizerAnchor {
                                place: p.clone(),
                                model_id: san.model_id,
                                sanitizer_bits: san.sanitizer_bits,
                                exact: false,
                                anchor,
                            });
                        }
                    } else if san.sanitize_on_receiver {
                        if let Some(rp) = receiver_place {
                            out.matched_sanitizer = true;
                            let anchor = alloc_anchor(func_text.to_string());
                            out.statements.push(FlowStmt::SanitizerAnchor {
                                place: rp.clone(),
                                model_id: san.model_id,
                                sanitizer_bits: san.sanitizer_bits,
                                exact: false,
                                anchor,
                            });
                        }
                    } else if let Some(p) = san
                        .arg_slot
                        .and_then(|slot| arg_place(usize::from(slot)))
                        .or_else(|| arg_place(0))
                        .or(receiver_place)
                    {
                        out.matched_sanitizer = true;
                        if !assigned_dst {
                            assigned_dst = true;
                            out.statements.push(FlowStmt::Assign {
                                dst: Place::local(dst),
                                src: Operand::Place(p.clone()),
                            });
                        }
                        let anchor = alloc_anchor(func_text.to_string());
                        out.statements.push(FlowStmt::SanitizerAnchor {
                            place: Place::local(dst),
                            model_id: san.model_id,
                            sanitizer_bits: san.sanitizer_bits,
                            exact: true,
                            anchor,
                        });
                    }
                }
            }
            if !out.matched_sanitizer {
                let matched_props = self.match_call_propagator_models(func_text, method_name);
                if !matched_props.is_empty() {
                    for prop in matched_props {
                        let src_place = match prop.from_arg {
                            Some(idx) => arg_place(usize::from(idx)),
                            None => receiver_place.or_else(|| arg_place(0)),
                        };
                        let dst_place = if prop.to_receiver {
                            receiver_place.cloned()
                        } else if let Some(dst_slot) = prop.to_arg {
                            arg_place(usize::from(dst_slot)).cloned()
                        } else {
                            Some(Place::local(dst))
                        };
                        if let (Some(sp), Some(dp)) = (src_place, dst_place) {
                            out.matched_propagator = true;
                            let anchor = alloc_anchor(func_text.to_string());
                            out.statements.push(FlowStmt::PropagatorAnchor {
                                src: sp.clone(),
                                dst: dp.clone(),
                                model_id: prop.model_id,
                                anchor,
                            });
                            if !prop.to_receiver
                                && prop.to_arg.is_none()
                                && prop.from_arg.is_some()
                                && let Some(rp) = receiver_place
                                && rp != sp
                            {
                                out.statements.push(FlowStmt::PropagatorAnchor {
                                    src: rp.clone(),
                                    dst: dp,
                                    model_id: prop.model_id,
                                    anchor,
                                });
                            }
                        }
                    }
                }
            }
        }

        // Sinks are observed independently (supports `sink_on_receiver`, `scan_all_args`,
        // `arg_slot`, `receiver_suffixes`, `receiver_types`, and `package_or_module`).
        let matched_sinks = self.match_call_sinks_with_receiver(
            func_text,
            receiver_text,
            method_name,
            receiver_type_hint,
        );
        if !matched_sinks.is_empty() {
            for sink in matched_sinks {
                if !sink.package_or_module.is_empty()
                    && let Some(imp) = imports
                    && !import_scope_matches(imp, &sink.package_or_module)
                {
                    continue;
                }
                let (deferred_recv_local, expected_receiver_types) =
                    if !sink.receiver_types.is_empty() {
                        if let Some(hint) = receiver_type_hint {
                            if !type_matches_any_suffix(hint, &sink.receiver_types) {
                                continue;
                            }
                            (None, Vec::new())
                        } else {
                            (receiver_place.map(|p| p.local), sink.receiver_types.clone())
                        }
                    } else {
                        (None, Vec::new())
                    };

                if sink.sink_on_receiver {
                    if let Some(rp) = receiver_place {
                        out.matched_sink = true;
                        let anchor = alloc_anchor(format!("{func_text}()"));
                        out.statements.push(FlowStmt::SinkAnchor {
                            place: rp.clone(),
                            model_id: sink.model_id,
                            arg_slot: 0,
                            anchor,
                            receiver_local: deferred_recv_local,
                            expected_receiver_types,
                            exact_place: sink.exact_place,
                        });
                    }
                } else if sink.scan_all_args {
                    for (slot, arg) in args.iter().enumerate() {
                        if let Operand::Place(p) = arg {
                            out.matched_sink = true;
                            let anchor = alloc_anchor(format!("{func_text}(arg{slot})"));
                            out.statements.push(FlowStmt::SinkAnchor {
                                place: p.clone(),
                                model_id: sink.model_id,
                                arg_slot: u8::try_from(slot).unwrap_or(u8::MAX),
                                anchor,
                                receiver_local: deferred_recv_local,
                                expected_receiver_types: expected_receiver_types.clone(),
                                exact_place: sink.exact_place,
                            });
                        }
                    }
                } else if let Some(p) = arg_place(usize::from(sink.arg_slot)) {
                    out.matched_sink = true;
                    let anchor = alloc_anchor(format!("{func_text}(arg{})", sink.arg_slot));
                    out.statements.push(FlowStmt::SinkAnchor {
                        place: p.clone(),
                        model_id: sink.model_id,
                        arg_slot: sink.arg_slot,
                        anchor,
                        receiver_local: deferred_recv_local,
                        expected_receiver_types,
                        exact_place: sink.exact_place,
                    });
                }
            }
        }

        out
    }
}

/// Result of evaluating data-driven `LanguageTaintModels` on a lowered call site (`ADR-015 §1.2`).
#[derive(Clone, Debug, Default)]
pub struct CallModelEmission {
    pub matched_source: bool,
    pub matched_sanitizer: bool,
    pub matched_propagator: bool,
    pub matched_sink: bool,
    pub statements: Vec<FlowStmt>,
}

impl CallModelEmission {
    pub fn matched_any(&self) -> bool {
        self.matched_source
            || self.matched_sanitizer
            || self.matched_propagator
            || self.matched_sink
    }
}

/// Language-indexed collection of compiled taint models carried inside a `CompiledRulePack`.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct TaintModelSet {
    #[serde(with = "detmap_as_entries")]
    pub by_language: DetMap<LanguageId, LanguageTaintModels>,
}

impl TaintModelSet {
    pub fn for_language(&self, lang: LanguageId) -> Option<&LanguageTaintModels> {
        self.by_language.get(&lang)
    }

    /// Returns compiled taint models for a specific unit, merging C++ models onto `.h` C headers
    /// when both C and C++ models are present (`TODO.md §7.1`).
    pub fn models_for_unit(
        &self,
        lang: LanguageId,
        path: &RepoPath,
    ) -> Option<std::borrow::Cow<'_, LanguageTaintModels>> {
        if lang == LanguageId::C && LanguageId::is_c_header_path(Some(path.as_str())) {
            match (
                self.by_language.get(&LanguageId::C),
                self.by_language.get(&LanguageId::Cpp),
            ) {
                (Some(c), Some(cpp)) if c != cpp => {
                    let mut merged = c.clone();
                    merged.merge_from(cpp);
                    return Some(std::borrow::Cow::Owned(merged));
                }
                (Some(c), _) => return Some(std::borrow::Cow::Borrowed(c)),
                (None, Some(cpp)) => return Some(std::borrow::Cow::Borrowed(cpp)),
                (None, None) => return None,
            }
        }
        self.by_language.get(&lang).map(std::borrow::Cow::Borrowed)
    }

    pub fn merge_from(&mut self, other: &Self) {
        for (lang, models) in &other.by_language {
            self.by_language
                .entry(*lang)
                .or_default()
                .merge_from(models);
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LanguageId {
    Java,
    Go,
    Rust,
    TypeScript,
    Python,
    CSharp,
    Kotlin,
    Php,
    C,
    Cpp,
    Ruby,
    Shell,
    Helm,
    Kubernetes,
    Terraform,
    Dockerfile,
    Toy,
    Unknown,
}

impl LanguageId {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Java => "java",
            Self::Go => "go",
            Self::Rust => "rust",
            Self::TypeScript => "typescript",
            Self::Python => "python",
            Self::CSharp => "csharp",
            Self::Kotlin => "kotlin",
            Self::Php => "php",
            Self::C => "c",
            Self::Cpp => "cpp",
            Self::Ruby => "ruby",
            Self::Shell => "shell",
            Self::Helm => "helm",
            Self::Kubernetes => "kubernetes",
            Self::Terraform => "terraform",
            Self::Dockerfile => "dockerfile",
            Self::Toy => "toy",
            Self::Unknown => "unknown",
        }
    }

    pub fn is_iac(self) -> bool {
        matches!(
            self,
            Self::Helm | Self::Kubernetes | Self::Terraform | Self::Dockerfile
        )
    }

    pub fn is_c_header_path(rel_path: Option<&str>) -> bool {
        rel_path.is_some_and(|p| p.ends_with(".h") || p.ends_with(".H"))
    }

    /// Matches a rule's `languages:` list against a parsed unit, giving `.h` headers dual C/C++
    /// compatibility while keeping `.c` vs. `.cpp`/`.hpp` strictly separated.
    pub fn rule_matches_unit(
        rule_langs: &[LanguageId],
        unit_lang: LanguageId,
        rel_path: Option<&str>,
    ) -> bool {
        rule_langs.is_empty()
            || rule_langs.contains(&unit_lang)
            || (unit_lang == Self::C
                && Self::is_c_header_path(rel_path)
                && rule_langs.contains(&Self::Cpp))
    }

    /// Maps C and C++ into a shared cross-file `SymbolGraph` linkage family while keeping
    /// every other language isolated (`TODO.md §7.1`).
    pub fn symbol_family(self) -> LanguageId {
        match self {
            Self::C => Self::Cpp,
            other => other,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
pub struct SourceSpan {
    pub start_byte: u32,
    pub end_byte: u32,
}

impl SourceSpan {
    pub fn new(start_byte: u32, end_byte: u32) -> Self {
        Self {
            start_byte,
            end_byte: end_byte.max(start_byte),
        }
    }

    pub fn is_valid(&self) -> bool {
        self.start_byte <= self.end_byte
    }
}

#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
pub struct FileSpan {
    pub path: RepoPath,
    pub span: SourceSpan,
}

/// Dual-location provenance span for Helm templates (`templates/*.yaml` <-> `values*.yaml`)
/// and cross-file IaC overlays (`ADR-008 §1`).
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
pub struct OriginSpan {
    pub template_span: FileSpan,
    pub value_origin: Option<Box<FileSpan>>,
    pub helper_chain: Vec<FileSpan>,
}

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
pub struct AnchorKey {
    pub callable: CallableId,
    pub ordinal: AnchorOrdinal,
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
pub struct SymbolDecl {
    pub id: SymbolId,
    pub qualified_name: String,
    pub simple_name: String,
    pub kind: SymbolKind,
    pub super_types: Vec<String>,
    pub annotations: Vec<String>,
    pub callable_id: Option<CallableId>,
    pub arity: Option<u16>,
    /// Declared field types for structs/classes (`field_name -> declared_type`, Stage 1 intra-file).
    #[serde(default, with = "detmap_as_entries")]
    pub field_types: DetMap<String, String>,
    /// Declared return type for functions/methods (Stage 1 intra-file).
    #[serde(default)]
    pub return_type: Option<String>,
    /// Declared method signatures `(method_name, arity)` for structural interfaces/traits (Go/TS).
    #[serde(default)]
    pub interface_methods: Vec<(String, u16)>,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SymbolKind {
    Class,
    Interface,
    Trait,
    Struct,
    Function,
    Method,
    Field,
    Module,
    Bean,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct ImportScope {
    pub package_or_module: Option<String>,
    pub explicit_imports: DetMap<String, String>,
    pub wildcard_imports: Vec<String>,
}

#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Projection {
    Field(String),
    IndexConst(String),
    IndexAny,
    Deref,
    Unwrap,
    WildcardTail,
}

/// Bounded access path (`k <= 4`, monotonic truncation to `WildcardTail`, `ADR-003 §2`).
#[derive(Clone, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
pub struct AccessPath(Vec<Projection>);

impl AccessPath {
    pub fn empty() -> Self {
        Self(Vec::new())
    }

    pub fn from_projections(projs: impl IntoIterator<Item = Projection>) -> Self {
        let mut out = Vec::new();
        for p in projs {
            if out.len() >= MAX_ACCESS_PATH_DEPTH {
                if out.last() != Some(&Projection::WildcardTail) {
                    out.push(Projection::WildcardTail);
                }
                break;
            }
            if p == Projection::WildcardTail {
                out.push(Projection::WildcardTail);
                break;
            }
            out.push(p);
        }
        Self(out)
    }

    pub fn push(&self, proj: Projection) -> Self {
        let mut next = self.0.clone();
        if next.last() == Some(&Projection::WildcardTail) {
            return Self(next);
        }
        if next.len() >= MAX_ACCESS_PATH_DEPTH {
            next.push(Projection::WildcardTail);
        } else {
            next.push(proj);
        }
        Self(next)
    }

    pub fn append(&self, suffix: &AccessPath) -> Self {
        if suffix.0.is_empty() || self.0.last() == Some(&Projection::WildcardTail) {
            return self.clone();
        }
        if self.0.is_empty() {
            return suffix.clone();
        }
        Self::from_projections(self.0.iter().chain(suffix.0.iter()).cloned())
    }

    pub fn strip_prefix(&self, prefix: &AccessPath) -> Option<AccessPath> {
        if self.0.len() < prefix.0.len() {
            return None;
        }
        if self.0[..prefix.0.len()] == prefix.0[..] {
            Some(Self(self.0[prefix.0.len()..].to_vec()))
        } else {
            None
        }
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn as_slice(&self) -> &[Projection] {
        &self.0
    }
}

#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
pub struct Place {
    pub local: LocalId,
    pub path: AccessPath,
}

impl Place {
    pub fn local(local: LocalId) -> Self {
        Self {
            local,
            path: AccessPath::empty(),
        }
    }

    pub fn with_projection(&self, proj: Projection) -> Self {
        Self {
            local: self.local,
            path: self.path.push(proj),
        }
    }

    pub fn with_path(&self, suffix: &AccessPath) -> Self {
        Self {
            local: self.local,
            path: self.path.append(suffix),
        }
    }
}

#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "kind", content = "value")]
pub enum Operand {
    Place(Place),
    Constant(String),
}

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GuardKind {
    NonNull,
    Allowlist,
    TypeCheck,
    ConstantComparison,
    Sanitized(SanitizerModelId),
    Unknown,
}

#[derive(
    Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum GuardPolarity {
    /// Condition holds on `true_block` (e.g., `if allowlist(x) { use(x) }`).
    #[default]
    Positive,
    /// Condition is negated (`!allowlist(x)`): safe branch is `false_block` (e.g., `if !allowlist(x) { return }; use(x)`).
    Negative,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "term")]
pub enum Terminator {
    Goto {
        target: BlockId,
    },
    Branch {
        place: Place,
        guard: GuardKind,
        #[serde(default)]
        polarity: GuardPolarity,
        true_block: BlockId,
        false_block: BlockId,
    },
    Return {
        value: Option<Place>,
    },
    /// Exception / panic unwind exit — never falsely taints normal return values (`ADR-003`).
    UnwindReturn,
    Unreachable,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct BasicBlock {
    pub id: BlockId,
    pub statements: Vec<FlowStmt>,
    pub terminator: Terminator,
}

/// The 15-instruction SSA-lite CFG vocabulary shared by all languages (`ADR-003 §2`).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "op")]
pub enum FlowStmt {
    Assign {
        dst: Place,
        src: Operand,
    },
    Phi {
        dst: LocalId,
        inputs: Vec<(BlockId, LocalId)>,
    },
    Project {
        dst: Place,
        base: Place,
        projection: Projection,
    },
    StoreField {
        base: Place,
        projection: Projection,
        src: Place,
    },
    Concat {
        dst: LocalId,
        parts: Vec<Operand>,
    },
    CallStatic {
        dst: Option<Place>,
        target: String,
        args: Vec<Operand>,
        anchor: AnchorOrdinal,
    },
    CallVirtual {
        dst: Option<Place>,
        receiver: Place,
        receiver_type_hint: Option<String>,
        method: String,
        arity: u16,
        args: Vec<Operand>,
        anchor: AnchorOrdinal,
    },
    ClosureMake {
        dst: LocalId,
        callee: CallableId,
        captures: Vec<(LocalId, Place)>,
        anchor: AnchorOrdinal,
    },
    TryUnwrap {
        dst: LocalId,
        src: Place,
        early_return_block: BlockId,
    },
    SourceAnchor {
        place: Place,
        model_id: SourceModelId,
        label_bits: u64,
        anchor: AnchorOrdinal,
    },
    PropagatorAnchor {
        src: Place,
        dst: Place,
        model_id: PropModelId,
        anchor: AnchorOrdinal,
    },
    SanitizerAnchor {
        place: Place,
        model_id: SanitizerModelId,
        sanitizer_bits: u64,
        exact: bool,
        anchor: AnchorOrdinal,
    },
    SinkAnchor {
        place: Place,
        model_id: SinkModelId,
        arg_slot: u8,
        anchor: AnchorOrdinal,
        /// Optional receiver local whose cross-file type is resolved in Stage 2 (`SymbolGraph`).
        #[serde(default)]
        receiver_local: Option<LocalId>,
        /// Optional expected receiver type suffixes enforced in Stage 2 when `receiver_local` resolves.
        #[serde(default)]
        expected_receiver_types: Vec<String>,
        /// Inspect only `place` (plus ancestor prefixes), excluding sibling sub-fields.
        #[serde(default)]
        exact_place: bool,
    },
    Return {
        value: Option<Place>,
    },
}

impl FlowStmt {
    pub fn anchor(&self) -> Option<AnchorOrdinal> {
        match self {
            Self::CallStatic { anchor, .. }
            | Self::CallVirtual { anchor, .. }
            | Self::ClosureMake { anchor, .. }
            | Self::SourceAnchor { anchor, .. }
            | Self::PropagatorAnchor { anchor, .. }
            | Self::SanitizerAnchor { anchor, .. }
            | Self::SinkAnchor { anchor, .. } => Some(*anchor),
            _ => None,
        }
    }
}

/// Symbolic Stage-1 type dependency resolved across files in Stage 2 (`SymbolGraph`, `ADR-015 §3.1`).
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "kind")]
pub enum LocalTypeRef {
    FieldOf { base_local: LocalId, field: String },
    ReturnOf { callee: String },
}

/// Intra-procedural CFG for a single callable. Contains ZERO absolute file byte offsets or line numbers!
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CallableIr {
    pub qualified_name: String,
    pub receiver_local: Option<LocalId>,
    pub params: Vec<LocalId>,
    /// Optional declared type hints for locals (enables Java/Rust/Go/TS virtual dispatch).
    #[serde(with = "detmap_as_entries")]
    pub local_types: DetMap<LocalId, String>,
    /// Symbolic intra-file type dependencies resolved across files in Stage 2 (`SymbolGraph`).
    #[serde(default, with = "detmap_as_entries")]
    pub local_type_refs: DetMap<LocalId, LocalTypeRef>,
    pub blocks: Vec<BasicBlock>,
}

impl CallableIr {
    pub fn semantic_digest(&self) -> ContentDigest {
        let canonical = rmp_serde::to_vec(self).expect("CallableIr serialization is infallible");
        ContentDigest::hash("fouine.callable-ir.v2", &[&canonical])
    }

    pub fn arity(&self) -> u16 {
        u16::try_from(self.params.len()).unwrap_or(u16::MAX)
    }
}

// ---------------------------------------------------------------------------
// Compositional Taint Summary Join-Semilattice (`ADR-004 §1`)
// ---------------------------------------------------------------------------

#[derive(
    Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize,
)]
#[serde(transparent)]
pub struct LabelBitSet(pub u64);

impl LabelBitSet {
    pub const ALL_DEFAULT: Self = Self(1);

    pub fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    pub fn is_empty(self) -> bool {
        self.0 == 0
    }

    pub fn intersects(self, mask: Self) -> bool {
        (self.0 & mask.0) != 0
    }
}

#[derive(
    Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize,
)]
#[serde(transparent)]
pub struct SanitizerBitSet(pub u64);

impl SanitizerBitSet {
    pub const NONE: Self = Self(0);

    pub fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Must-sanitize join: a sanitizer survives branch join ONLY if present on BOTH branches!
    pub fn intersect(self, other: Self) -> Self {
        Self(self.0 & other.0)
    }

    pub fn intersects(self, mask: Self) -> bool {
        (self.0 & mask.0) != 0
    }
}

#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SummaryOrigin {
    Param(u16, AccessPath),
    Receiver(AccessPath),
    /// Owning callable ID + anchor ordinal preserves exact source attribution across helper chains (`ADR-015 §2.1`).
    Source(SourceModelId, CallableId, AnchorOrdinal),
}

#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SummaryTarget {
    Return(AccessPath),
    ArgMut(u16, AccessPath),
    ReceiverMut(AccessPath),
    /// Owning callable ID + anchor ordinal prevents sibling helper `AnchorOrdinal(0)` collisions (`ADR-015 §2.1`).
    Sink(SinkModelId, u8, CallableId, AnchorOrdinal),
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
pub struct FlowCondition {
    pub labels: LabelBitSet,
    pub sanitized_by: SanitizerBitSet,
    pub hop_rank: u16,
    /// Callable-local ordinal of the call/anchor that realized the shortest edge (NEVER line numbers!).
    pub via_call: Option<AnchorOrdinal>,
    /// Resolved callee callable for multi-hop witness reconstruction (zero line info).
    pub via_callee: Option<CallableId>,
}

impl FlowCondition {
    /// Associative, commutative, idempotent join-semilattice operation (`c1 ⊔ c2`).
    pub fn join(&self, other: &Self) -> Self {
        let labels = self.labels.union(other.labels);
        let sanitized_by = self.sanitized_by.intersect(other.sanitized_by);
        let (hop_rank, via_call, via_callee) = if (self.hop_rank, self.via_call, self.via_callee)
            <= (other.hop_rank, other.via_call, other.via_callee)
        {
            (self.hop_rank, self.via_call, self.via_callee)
        } else {
            (other.hop_rank, other.via_call, other.via_callee)
        };
        Self {
            labels,
            sanitized_by,
            hop_rank,
            via_call,
            via_callee,
        }
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct CallableSummary {
    pub callable_id: Option<CallableId>,
    #[serde(with = "detmap_as_entries")]
    pub edges: DetMap<(SummaryOrigin, SummaryTarget), FlowCondition>,
    /// Set to true if fixpoint widened due to logical fuel exhaustion (`ADR-004 §3`).
    pub widened_by_fuel: bool,
}

impl CallableSummary {
    pub fn insert_edge(
        &mut self,
        origin: SummaryOrigin,
        target: SummaryTarget,
        cond: FlowCondition,
    ) -> bool {
        match self.edges.get_mut(&(origin.clone(), target.clone())) {
            Some(existing) => {
                let joined = existing.join(&cond);
                if joined != *existing {
                    *existing = joined;
                    true
                } else {
                    false
                }
            }
            None => {
                self.edges.insert((origin, target), cond);
                true
            }
        }
    }

    pub fn join_in_place(&mut self, other: &Self) -> bool {
        let mut changed = false;
        if other.widened_by_fuel && !self.widened_by_fuel {
            self.widened_by_fuel = true;
            changed = true;
        }
        for ((origin, target), cond) in &other.edges {
            if self.insert_edge(origin.clone(), target.clone(), cond.clone()) {
                changed = true;
            }
        }
        changed
    }

    /// Canonical content digest of this summary (strictly free of file line numbers!).
    pub fn semantic_digest(&self) -> ContentDigest {
        let canonical =
            rmp_serde::to_vec(self).expect("CallableSummary serialization is infallible");
        ContentDigest::hash("fouine.summary-val.v2", &[&canonical])
    }
}

// ---------------------------------------------------------------------------
// IaC ResourceGraph inside UnitFacts (`ADR-003 §4`, `ADR-008`)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
pub struct ResourceEdge {
    pub target_kind: String,
    pub target_name: String,
    pub target_namespace: Option<String>,
    pub relation: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ResourceNode {
    pub id: String,
    pub kind: String,
    pub name: String,
    pub namespace: Option<String>,
    pub deployment_unit: Option<String>,
    pub attributes: DetMap<String, String>,
    #[serde(default, with = "detmap_as_entries")]
    pub attribute_origins: DetMap<String, OriginSpan>,
    pub labels: DetMap<String, String>,
    pub edges: Vec<ResourceEdge>,
    pub origin: Option<OriginSpan>,
}

/// Separate SpanTable excluded from `CallableIr::semantic_digest` (`ADR-003 §1`).
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct SpanTable {
    #[serde(with = "detmap_as_entries")]
    pub anchors: DetMap<AnchorKey, SourceSpan>,
    /// Normalized token strings per anchor for move-resilient `matchBasedId/v1` (`ADR-010 §3`).
    #[serde(with = "detmap_as_entries")]
    pub normalized_tokens: DetMap<AnchorKey, String>,
}

impl SpanTable {
    pub fn insert(&mut self, callable: CallableId, ordinal: AnchorOrdinal, span: SourceSpan) {
        self.anchors.insert(AnchorKey { callable, ordinal }, span);
    }

    pub fn insert_with_token(
        &mut self,
        callable: CallableId,
        ordinal: AnchorOrdinal,
        span: SourceSpan,
        norm_token: impl Into<String>,
    ) {
        let key = AnchorKey { callable, ordinal };
        self.anchors.insert(key, span);
        self.normalized_tokens.insert(key, norm_token.into());
    }

    pub fn get(&self, callable: CallableId, ordinal: AnchorOrdinal) -> Option<SourceSpan> {
        self.anchors.get(&AnchorKey { callable, ordinal }).copied()
    }

    pub fn token(&self, callable: CallableId, ordinal: AnchorOrdinal) -> &str {
        self.normalized_tokens
            .get(&AnchorKey { callable, ordinal })
            .map(String::as_str)
            .unwrap_or("")
    }
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FindingDependencyKind {
    File,
    Directory,
    Workspace,
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FindingDependencies {
    pub scope: FindingDependencyKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope_path: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub files: Vec<RepoPath>,
}

/// Stage 1 direct AST/pattern match emitted alongside `FlowIR` anchors.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
pub struct AstFindingCandidate {
    pub rule_id: String,
    pub message: String,
    pub callable_qname: String,
    pub span: SourceSpan,
    pub normalized_match: String,
    pub origin: Option<OriginSpan>,
    #[serde(default)]
    pub dependencies: Option<FindingDependencies>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct UnitFacts {
    pub file_id: FileId,
    pub path: RepoPath,
    pub language: LanguageId,
    pub content_digest: ContentDigest,
    pub declarations: Vec<SymbolDecl>,
    pub imports: ImportScope,
    #[serde(with = "detmap_as_entries")]
    pub callables: DetMap<CallableId, CallableIr>,
    pub resources: Vec<ResourceNode>,
    pub suppressions: Vec<SuppressionRecord>,
    pub invalid_suppression_lines: Vec<(u32, String)>,
    pub ast_findings: Vec<AstFindingCandidate>,
    pub spans: SpanTable,
    pub skipped: Option<fouine_core::SkipReason>,
    pub boundary_notices: Vec<(String, String)>,
}

/// Domain-hashes a CST/regex `normalized_match` string so `matchBasedId/v1` fingerprints
/// match identically across CLI, SARIF, and IDE without persisting raw source/secret text.
pub fn hash_normalized_match(raw: &str) -> String {
    ContentDigest::hash("fouine.norm-match.v1", &[raw.as_bytes()]).to_hex()
}

impl UnitFacts {
    /// Clears raw `Operand::Constant` string payloads and domain-hashes
    /// `Projection::IndexConst` keys from every callable IR block so hardcoded literals
    /// and secrets never persist into `LocalCas` or remote caches while preserving
    /// field/key-sensitive taint distinctness.
    pub fn redact_literals(&mut self) {
        let clear_op = |op: &mut Operand| {
            if let Operand::Constant(s) = op {
                s.clear();
            }
        };
        let hash_proj = |proj: &mut Projection| {
            if let Projection::IndexConst(s) = proj
                && !s.is_empty()
            {
                *s = ContentDigest::hash("fouine.index-const.v1", &[s.as_bytes()]).to_hex();
            }
        };
        for callable in self.callables.values_mut() {
            for block in &mut callable.blocks {
                for stmt in &mut block.statements {
                    match stmt {
                        FlowStmt::Assign { src, .. } => clear_op(src),
                        FlowStmt::Project { projection, .. }
                        | FlowStmt::StoreField { projection, .. } => hash_proj(projection),
                        FlowStmt::Concat { parts, .. } => {
                            for part in parts {
                                clear_op(part);
                            }
                        }
                        FlowStmt::CallStatic { args, .. } | FlowStmt::CallVirtual { args, .. } => {
                            for arg in args {
                                clear_op(arg);
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
    }

    pub fn unit_cache_key(
        engine_ir_ver: &str,
        grammar_ver: &str,
        taint_model_digest: ContentDigest,
        normalized_bytes: &[u8],
    ) -> ContentDigest {
        ContentDigest::hash(
            "fouine.unit.v1",
            &[
                engine_ir_ver.as_bytes(),
                grammar_ver.as_bytes(),
                taint_model_digest.as_bytes(),
                normalized_bytes,
            ],
        )
    }

    pub fn validate(&self) -> Result<(), UnitFactsError> {
        for (key, span) in &self.spans.anchors {
            if !span.is_valid() {
                return Err(UnitFactsError::InvalidSpan(*key));
            }
            if !self.callables.contains_key(&key.callable) {
                return Err(UnitFactsError::UnknownCallable(key.callable));
            }
        }

        for (callable_id, callable) in &self.callables {
            for block in &callable.blocks {
                for statement in &block.statements {
                    if let Some(ordinal) = statement.anchor() {
                        let key = AnchorKey {
                            callable: *callable_id,
                            ordinal,
                        };
                        if !self.spans.anchors.contains_key(&key) {
                            return Err(UnitFactsError::MissingAnchorSpan(key));
                        }
                    }
                }
            }
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UnitFactsError {
    InvalidSpan(AnchorKey),
    UnknownCallable(CallableId),
    MissingAnchorSpan(AnchorKey),
}

// ---------------------------------------------------------------------------
// Pluggable `LanguageFrontend` extension contract (`ADR-002 §2`)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct ExtractionInput<'a> {
    pub path: &'a RepoPath,
    pub normalized_source: &'a str,
    pub limits: FuelLimits,
    pub known_rule_ids: Option<&'a DetSet<String>>,
    pub taint_models: Option<&'a LanguageTaintModels>,
}

pub trait LanguageFrontend: Send + Sync + 'static {
    fn language_id(&self) -> LanguageId;
    fn grammar_version(&self) -> &'static str;
    fn extensions(&self) -> &'static [&'static str];
    fn cost_weight(&self) -> u64 {
        1
    }

    /// Stage 1: pure, deterministic extraction of `UnitFacts` independent of any other file.
    fn extract_unit_facts(&self, input: &ExtractionInput<'_>) -> UnitFacts;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_callable() -> CallableIr {
        CallableIr {
            qualified_name: "com.acme.Svc.handle".into(),
            receiver_local: None,
            params: vec![LocalId(0)],
            local_types: DetMap::new(),
            local_type_refs: DetMap::new(),
            blocks: vec![BasicBlock {
                id: BlockId(0),
                statements: vec![FlowStmt::SourceAnchor {
                    place: Place::local(LocalId(0)),
                    model_id: SourceModelId(1),
                    label_bits: 1,
                    anchor: AnchorOrdinal(0),
                }],
                terminator: Terminator::Return {
                    value: Some(Place::local(LocalId(0))),
                },
            }],
        }
    }

    #[test]
    fn semantic_digest_excludes_file_span_offsets() {
        let c1 = sample_callable();
        let c2 = sample_callable();
        assert_eq!(c1.semantic_digest(), c2.semantic_digest());
    }

    #[test]
    fn access_path_truncates_monotonically_at_depth_4() {
        let mut place = Place::local(LocalId(0));
        for field in ["a", "b", "c", "d", "e", "f"] {
            place = place.with_projection(Projection::Field(field.into()));
        }
        assert_eq!(
            place.path.as_slice(),
            &[
                Projection::Field("a".into()),
                Projection::Field("b".into()),
                Projection::Field("c".into()),
                Projection::Field("d".into()),
                Projection::WildcardTail,
            ]
        );
    }

    #[test]
    fn flow_condition_join_is_commutative_associative_and_must_sanitize() {
        let a = FlowCondition {
            labels: LabelBitSet(0b01),
            sanitized_by: SanitizerBitSet(0b11),
            hop_rank: 2,
            via_call: Some(AnchorOrdinal(3)),
            via_callee: None,
        };
        let b = FlowCondition {
            labels: LabelBitSet(0b10),
            sanitized_by: SanitizerBitSet(0b10),
            hop_rank: 1,
            via_call: Some(AnchorOrdinal(1)),
            via_callee: None,
        };
        let ab = a.join(&b);
        let ba = b.join(&a);
        assert_eq!(ab, ba);
        assert_eq!(ab.labels, LabelBitSet(0b11));
        // Must-sanitize: bit 0 was sanitized only on branch `a`, so after join only bit 1 remains!
        assert_eq!(ab.sanitized_by, SanitizerBitSet(0b10));
        assert_eq!(ab.hop_rank, 1);
        assert_eq!(ab.via_call, Some(AnchorOrdinal(1)));
        assert_eq!(ab.join(&ab), ab);
    }

    #[test]
    fn unit_facts_requires_spans_for_semantic_anchors() {
        let path = RepoPath::new("src/main.rs").unwrap();
        let cid = CallableId::new(&path, "example", 1);
        let facts = UnitFacts {
            file_id: FileId::from_path(&path),
            path,
            language: LanguageId::Rust,
            content_digest: ContentDigest::zero(),
            declarations: Vec::new(),
            imports: ImportScope::default(),
            callables: [(cid, sample_callable())].into(),
            resources: Vec::new(),
            suppressions: Vec::new(),
            invalid_suppression_lines: Vec::new(),
            ast_findings: Vec::new(),
            spans: SpanTable::default(),
            skipped: None,
            boundary_notices: Vec::new(),
        };
        assert_eq!(
            facts.validate(),
            Err(UnitFactsError::MissingAnchorSpan(AnchorKey {
                callable: cid,
                ordinal: AnchorOrdinal(0),
            }))
        );
    }
}
