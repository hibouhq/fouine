#![forbid(unsafe_code)]

//! YAML `.fouine-models.yaml` (`kind: TaintModelPack`) & OpenGrep `mode: taint` Stage 1
//! `TaintModelSet` compiler (`ADR-007 §2.3`, `ADR-014 §1–§2`, `ADR-014 §4.6`).

use fouine_core::{
    ContentDigest, DiagnosticCode, PropModelId, SanitizerModelId, SinkModelId, SourceModelId,
};
use fouine_ir::{
    ExprSourceModel, LanguageId, ParamSourceModel, PropagatorModel, ReturnTypeModel,
    SanitizerModel, SinkModel, TaintModelSet,
};

use crate::{RuleClause, RuleCompileError, extract_languages};

/// Resolves a symbolic or numeric taint source category to a deterministic `SourceModelId`.
pub fn resolve_source_id_val(val: &serde_json::Value) -> Option<SourceModelId> {
    if let Some(n) = val.as_u64() {
        return Some(SourceModelId(n as u32));
    }
    val.as_str().map(resolve_source_name)
}

pub fn resolve_source_name(name: &str) -> SourceModelId {
    match name.trim() {
        "http-input" | "1" => SourceModelId(1),
        "env-or-cli" | "2" => SourceModelId(2),
        other => {
            if let Ok(n) = other.parse::<u32>() {
                SourceModelId(n)
            } else {
                SourceModelId(100 + (stable_u32("fouine.src-id.v1", other) % 1_000_000))
            }
        }
    }
}

/// Resolves a symbolic or numeric taint sink category to a deterministic `SinkModelId`.
pub fn resolve_sink_id_val(val: &serde_json::Value) -> Option<SinkModelId> {
    if let Some(n) = val.as_u64() {
        return Some(SinkModelId(n as u32));
    }
    val.as_str().map(resolve_sink_name)
}

pub fn resolve_sink_name(name: &str) -> SinkModelId {
    match name.trim() {
        "sql-exec" | "1" => SinkModelId(1),
        "cmd-exec" | "2" => SinkModelId(2),
        "path-traversal" | "3" => SinkModelId(3),
        "xss-html" | "4" => SinkModelId(4),
        "ssrf-http" | "5" => SinkModelId(5),
        "deserialization" | "6" => SinkModelId(6),
        other => {
            if let Ok(n) = other.parse::<u32>() {
                SinkModelId(n)
            } else {
                SinkModelId(100 + (stable_u32("fouine.sink-id.v1", other) % 1_000_000))
            }
        }
    }
}

/// Resolves a symbolic or numeric sanitizer category to its bit index (`0..31` for trusted
/// `.rpack` packs, `32..63` for repo-local `.fouine/models/` per `ADR-014 §4.6` so in-repo
/// sanitizers can never silence base/org `.rpack` rules!).
pub fn resolve_sanitizer_bit(val: &serde_json::Value, repo_local_only: bool) -> Option<u32> {
    if repo_local_only {
        let key = match val {
            serde_json::Value::String(s) => s.as_str(),
            serde_json::Value::Number(n) => {
                let s = n.to_string();
                return Some(32 + (stable_u32("fouine.local-san.v1", &s) % 32));
            }
            _ => return None,
        };
        return Some(32 + (stable_u32("fouine.local-san.v1", key) % 32));
    }

    if let Some(n) = val.as_u64() {
        return Some((n as u32) & 31);
    }
    let name = val.as_str()?.trim();
    Some(match name {
        "sql-param" | "0" => 0,
        "cmd-allowlist" | "1" => 1,
        "path-clean" | "2" => 2,
        "html-escape" | "3" => 3,
        "url-allowlist" | "4" => 4,
        "int-parse" | "5" => fouine_ir::SANITIZER_INT_PARSE_BIT,
        "bounds-check" | "6" => fouine_ir::SANITIZER_BOUNDS_CHECK_BIT,
        other => {
            if let Ok(n) = other.parse::<u32>() {
                n & 31
            } else {
                7 + (stable_u32("fouine.san-bit.v1", other) % 25)
            }
        }
    })
}

fn stable_u32(domain: &str, text: &str) -> u32 {
    let d = ContentDigest::hash(domain, &[text.as_bytes()]);
    let b = d.as_bytes();
    u32::from_be_bytes([b[0], b[1], b[2], b[3]])
}

fn str_vec(val: Option<&serde_json::Value>) -> Vec<String> {
    match val {
        Some(serde_json::Value::String(s)) => vec![s.clone()],
        Some(serde_json::Value::Array(arr)) => arr
            .iter()
            .filter_map(|v| v.as_str().map(String::from))
            .collect(),
        _ => Vec::new(),
    }
}

fn validate_allowed_keys(
    file_label: &str,
    section: &str,
    val: &serde_json::Value,
    allowed: &[&str],
) -> Result<(), RuleCompileError> {
    let Some(obj) = val.as_object() else {
        return Err(RuleCompileError {
            code: DiagnosticCode::RuleUnsupportedOp,
            source: file_label.into(),
            message: format!("TaintModelPack `{section}` entry must be a YAML mapping"),
        });
    };
    for key in obj.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(RuleCompileError {
                code: DiagnosticCode::RuleUnsupportedOp,
                source: file_label.into(),
                message: format!(
                    "Unknown key `{key}` in TaintModelPack `{section}` (allowed: {})",
                    allowed.join(", ")
                ),
            });
        }
    }
    Ok(())
}

/// Compiles a `kind: TaintModelPack` (`apiVersion: fouine.hibou.dev/v1`) YAML document.
pub fn compile_taint_model_pack_doc(
    file_label: &str,
    val: &serde_json::Value,
    repo_local_only: bool,
) -> Result<TaintModelSet, RuleCompileError> {
    validate_allowed_keys(
        file_label,
        "root",
        val,
        &[
            "apiVersion",
            "kind",
            "name",
            "description",
            "languages",
            "qualifier_macros",
            "param_sources",
            "sources",
            "sanitizers",
            "propagators",
            "sinks",
            "return_types",
        ],
    )?;

    let languages = extract_languages(val.get("languages"), None);
    if languages.is_empty() {
        return Err(RuleCompileError {
            code: DiagnosticCode::RuleUnsupportedOp,
            source: file_label.into(),
            message: "TaintModelPack must declare non-empty `languages`".into(),
        });
    }

    let qualifier_macros = str_vec(val.get("qualifier_macros"));
    let mut set = TaintModelSet::default();
    for lang in languages {
        let entry = set.by_language.entry(lang).or_default();
        for q in &qualifier_macros {
            if !entry.qualifier_macros.contains(q) {
                entry.qualifier_macros.push(q.clone());
            }
        }

        if let Some(arr) = val.get("param_sources").and_then(|v| v.as_array()) {
            for item in arr {
                validate_allowed_keys(
                    file_label,
                    "param_sources",
                    item,
                    &[
                        "category",
                        "id",
                        "label_bits",
                        "endpoint_annotations",
                        "param_annotations",
                        "unannotated_types_on_endpoint",
                        "param_raw_contains",
                        "notes",
                    ],
                )?;
                let model_id = item
                    .get("category")
                    .or_else(|| item.get("id"))
                    .and_then(resolve_source_id_val)
                    .unwrap_or(SourceModelId(1));
                entry.param_sources.push(ParamSourceModel {
                    model_id,
                    label_bits: item.get("label_bits").and_then(|v| v.as_u64()).unwrap_or(1),
                    endpoint_annotations: str_vec(item.get("endpoint_annotations")),
                    param_annotations: str_vec(item.get("param_annotations")),
                    unannotated_types_on_endpoint: str_vec(
                        item.get("unannotated_types_on_endpoint"),
                    ),
                    param_raw_contains: str_vec(item.get("param_raw_contains")),
                });
            }
        }

        if let Some(arr) = val.get("sources").and_then(|v| v.as_array()) {
            for item in arr {
                validate_allowed_keys(
                    file_label,
                    "sources",
                    item,
                    &[
                        "category",
                        "id",
                        "label_bits",
                        "call_equals",
                        "call_prefixes",
                        "call_suffixes",
                        "method_names",
                        "receiver_suffixes",
                        "receiver_prefixes",
                        "member_prefixes",
                        "out_arg",
                        "also_taint_return",
                        "notes",
                    ],
                )?;
                let model_id = item
                    .get("category")
                    .or_else(|| item.get("id"))
                    .and_then(resolve_source_id_val)
                    .unwrap_or(SourceModelId(1));
                entry.expr_sources.push(ExprSourceModel {
                    model_id,
                    label_bits: item.get("label_bits").and_then(|v| v.as_u64()).unwrap_or(1),
                    call_equals: str_vec(item.get("call_equals")),
                    call_prefixes: str_vec(item.get("call_prefixes")),
                    call_suffixes: str_vec(item.get("call_suffixes")),
                    method_names: str_vec(item.get("method_names")),
                    receiver_suffixes: str_vec(item.get("receiver_suffixes")),
                    receiver_prefixes: str_vec(item.get("receiver_prefixes")),
                    member_prefixes: str_vec(item.get("member_prefixes")),
                    out_arg: item
                        .get("out_arg")
                        .and_then(|v| v.as_u64())
                        .and_then(|n| u8::try_from(n).ok()),
                    also_taint_return: item
                        .get("also_taint_return")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false),
                });
            }
        }

        if let Some(arr) = val.get("sanitizers").and_then(|v| v.as_array()) {
            for item in arr {
                validate_allowed_keys(
                    file_label,
                    "sanitizers",
                    item,
                    &[
                        "category",
                        "id",
                        "call_equals",
                        "call_suffixes",
                        "call_contains_all",
                        "method_names",
                        "receiver_equals",
                        "arg_slot",
                        "in_place_arg",
                        "sanitize_on_receiver",
                        "notes",
                    ],
                )?;
                let bit = item
                    .get("category")
                    .or_else(|| item.get("id"))
                    .and_then(|v| resolve_sanitizer_bit(v, repo_local_only))
                    .unwrap_or(if repo_local_only { 32 } else { 0 });
                let call_contains_all = item
                    .get("call_contains_all")
                    .and_then(|v| v.as_array())
                    .map(|groups| {
                        groups
                            .iter()
                            .map(|g| str_vec(Some(g)))
                            .filter(|g| !g.is_empty())
                            .collect()
                    })
                    .unwrap_or_default();
                entry.sanitizers.push(SanitizerModel {
                    model_id: SanitizerModelId(bit),
                    sanitizer_bits: 1u64 << bit,
                    call_equals: str_vec(item.get("call_equals")),
                    call_suffixes: str_vec(item.get("call_suffixes")),
                    call_contains_all,
                    method_names: str_vec(item.get("method_names")),
                    receiver_equals: str_vec(item.get("receiver_equals")),
                    arg_slot: item
                        .get("arg_slot")
                        .and_then(|v| v.as_u64())
                        .and_then(|n| u8::try_from(n).ok()),
                    in_place_arg: item
                        .get("in_place_arg")
                        .and_then(|v| v.as_u64())
                        .map(|n| n as u8),
                    sanitize_on_receiver: item
                        .get("sanitize_on_receiver")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false),
                });
            }
        }

        if let Some(arr) = val.get("propagators").and_then(|v| v.as_array()) {
            for (idx, item) in arr.iter().enumerate() {
                validate_allowed_keys(
                    file_label,
                    "propagators",
                    item,
                    &[
                        "id",
                        "call_equals",
                        "call_suffixes",
                        "method_names",
                        "from_arg",
                        "to_receiver",
                        "to_arg",
                        "notes",
                    ],
                )?;
                let prop_id = PropModelId(
                    item.get("id")
                        .and_then(|v| v.as_u64())
                        .map(|n| n as u32)
                        .unwrap_or((idx + 1) as u32),
                );
                entry.propagators.push(PropagatorModel {
                    model_id: prop_id,
                    call_equals: str_vec(item.get("call_equals")),
                    call_suffixes: str_vec(item.get("call_suffixes")),
                    method_names: str_vec(item.get("method_names")),
                    from_arg: item
                        .get("from_arg")
                        .and_then(|v| v.as_u64())
                        .map(|n| n as u8),
                    to_receiver: item
                        .get("to_receiver")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false),
                    to_arg: item.get("to_arg").and_then(|v| v.as_u64()).map(|n| n as u8),
                });
            }
        }

        if let Some(arr) = val.get("sinks").and_then(|v| v.as_array()) {
            for item in arr {
                validate_allowed_keys(
                    file_label,
                    "sinks",
                    item,
                    &[
                        "category",
                        "id",
                        "arg_slot",
                        "scan_all_args",
                        "sink_on_receiver",
                        "call_equals",
                        "call_suffixes",
                        "method_names",
                        "receiver_suffixes",
                        "receiver_types",
                        "package_or_module",
                        "constructor_type_suffixes",
                        "assign_lhs_suffixes",
                        "xml_mybatis_dollar_interpolation",
                        "exact_place",
                        "notes",
                    ],
                )?;
                let model_id = item
                    .get("category")
                    .or_else(|| item.get("id"))
                    .and_then(resolve_sink_id_val)
                    .unwrap_or(SinkModelId(1));
                entry.sinks.push(SinkModel {
                    model_id,
                    arg_slot: item.get("arg_slot").and_then(|v| v.as_u64()).unwrap_or(0) as u8,
                    scan_all_args: item
                        .get("scan_all_args")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false),
                    sink_on_receiver: item
                        .get("sink_on_receiver")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false),
                    call_equals: str_vec(item.get("call_equals")),
                    call_suffixes: str_vec(item.get("call_suffixes")),
                    method_names: str_vec(item.get("method_names")),
                    receiver_suffixes: str_vec(item.get("receiver_suffixes")),
                    receiver_types: str_vec(item.get("receiver_types")),
                    package_or_module: str_vec(item.get("package_or_module")),
                    constructor_type_suffixes: str_vec(item.get("constructor_type_suffixes")),
                    assign_lhs_suffixes: str_vec(item.get("assign_lhs_suffixes")),
                    xml_mybatis_dollar_interpolation: item
                        .get("xml_mybatis_dollar_interpolation")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false),
                    exact_place: item
                        .get("exact_place")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false),
                });
            }
        }

        if let Some(arr) = val.get("return_types").and_then(|v| v.as_array()) {
            for item in arr {
                validate_allowed_keys(
                    file_label,
                    "return_types",
                    item,
                    &[
                        "receiver_types",
                        "call_equals",
                        "method_names",
                        "return_types",
                        "return_type",
                        "notes",
                    ],
                )?;
                let mut return_types = str_vec(item.get("return_types"));
                return_types.extend(str_vec(item.get("return_type")));
                let call_equals = str_vec(item.get("call_equals"));
                let method_names = str_vec(item.get("method_names"));
                if return_types.is_empty() {
                    return Err(RuleCompileError {
                        code: DiagnosticCode::RuleUnsupportedOp,
                        source: file_label.into(),
                        message: "TaintModelPack `return_types` entry requires non-empty `return_types` or `return_type`".into(),
                    });
                }
                if call_equals.is_empty() && method_names.is_empty() {
                    return Err(RuleCompileError {
                        code: DiagnosticCode::RuleUnsupportedOp,
                        source: file_label.into(),
                        message: "TaintModelPack `return_types` entry requires `call_equals` or `method_names`".into(),
                    });
                }
                entry.return_types.push(ReturnTypeModel {
                    receiver_types: str_vec(item.get("receiver_types")),
                    call_equals,
                    method_names,
                    return_types,
                });
            }
        }
    }

    Ok(set)
}

/// Lowers OpenGrep `mode: taint` clauses (`pattern-sources`, `pattern-propagators`,
/// `pattern-sanitizers`, `pattern-sinks`) directly into Stage 1 `TaintModelSet` entries
/// so user-authored OpenGrep taint rules get full cross-file Stage 2 summaries & CAS caching!
#[allow(clippy::too_many_arguments)]
pub fn lower_opengrep_taint_to_models(
    rule_id: &str,
    languages: &[LanguageId],
    sources: &[RuleClause],
    propagators: &[RuleClause],
    sanitizers: &[RuleClause],
    sinks: &[RuleClause],
    repo_local_only: bool,
    out_models: &mut TaintModelSet,
) -> (SourceModelId, SinkModelId, u64, bool) {
    let src_id = resolve_source_name(&format!("opengrep:src:{rule_id}"));
    let sink_id = resolve_sink_name(&format!("opengrep:sink:{rule_id}"));
    let san_bit = resolve_sanitizer_bit(
        &serde_json::Value::String(format!("opengrep:san:{rule_id}")),
        repo_local_only,
    )
    .unwrap_or(if repo_local_only { 32 } else { 6 });
    let san_mask = if sanitizers.is_empty() {
        0
    } else {
        1u64 << san_bit
    };

    if languages.is_empty()
        || sources.iter().any(clause_has_cst_only_guards)
        || sanitizers.iter().any(clause_has_cst_only_guards)
        || sinks.iter().any(clause_has_cst_only_guards)
    {
        return (src_id, sink_id, san_mask, false);
    }

    let mut src_token_seqs = Vec::new();
    for c in sources {
        collect_clause_tokens(c, &mut src_token_seqs);
    }
    let mut prop_token_seqs = Vec::new();
    for c in propagators {
        collect_clause_tokens(c, &mut prop_token_seqs);
    }
    let mut san_token_seqs = Vec::new();
    for c in sanitizers {
        collect_clause_tokens(c, &mut san_token_seqs);
    }
    let mut sink_token_seqs = Vec::new();
    for c in sinks {
        collect_clause_tokens(c, &mut sink_token_seqs);
    }

    if src_token_seqs.is_empty()
        || sink_token_seqs.is_empty()
        || src_token_seqs
            .iter()
            .any(|t| classify_pattern_tokens(t).is_none())
        || sink_token_seqs
            .iter()
            .any(|t| classify_pattern_tokens(t).is_none())
    {
        return (src_id, sink_id, san_mask, false);
    }

    for &lang in languages {
        let entry = out_models.by_language.entry(lang).or_default();

        for toks in &src_token_seqs {
            match classify_pattern_tokens(toks) {
                Some(PatternTarget::Call(callee)) => {
                    if let Some((_, meth)) = callee.rsplit_once('.') {
                        entry.expr_sources.push(ExprSourceModel {
                            model_id: src_id,
                            label_bits: 1,
                            call_suffixes: vec![format!(".{meth}")],
                            method_names: vec![meth.to_string()],
                            ..Default::default()
                        });
                    } else {
                        entry.expr_sources.push(ExprSourceModel {
                            model_id: src_id,
                            label_bits: 1,
                            call_equals: vec![callee.clone()],
                            method_names: vec![callee],
                            ..Default::default()
                        });
                    }
                }
                Some(PatternTarget::Method(meth)) => {
                    entry.expr_sources.push(ExprSourceModel {
                        model_id: src_id,
                        label_bits: 1,
                        call_suffixes: vec![format!(".{meth}")],
                        method_names: vec![meth],
                        ..Default::default()
                    });
                }
                _ => {}
            }
        }

        for toks in &prop_token_seqs {
            match classify_pattern_tokens(toks) {
                Some(PatternTarget::Call(callee)) => {
                    let meth = callee.rsplit('.').next().unwrap_or(&callee).to_string();
                    entry.propagators.push(PropagatorModel {
                        model_id: PropModelId(stable_u32("fouine.prop.v1", rule_id)),
                        call_equals: vec![callee],
                        method_names: vec![meth],
                        from_arg: Some(0),
                        ..Default::default()
                    });
                }
                Some(PatternTarget::Method(meth)) => {
                    entry.propagators.push(PropagatorModel {
                        model_id: PropModelId(stable_u32("fouine.prop.v1", rule_id)),
                        call_suffixes: vec![format!(".{meth}")],
                        method_names: vec![meth],
                        from_arg: Some(0),
                        ..Default::default()
                    });
                }
                _ => {}
            }
        }

        for toks in &san_token_seqs {
            match classify_pattern_tokens(toks) {
                Some(PatternTarget::Call(callee)) => {
                    let meth = callee.rsplit('.').next().unwrap_or(&callee).to_string();
                    entry.sanitizers.push(SanitizerModel {
                        model_id: SanitizerModelId(san_bit),
                        sanitizer_bits: 1u64 << san_bit,
                        call_equals: vec![callee],
                        method_names: vec![meth],
                        ..Default::default()
                    });
                }
                Some(PatternTarget::Method(meth)) => {
                    entry.sanitizers.push(SanitizerModel {
                        model_id: SanitizerModelId(san_bit),
                        sanitizer_bits: 1u64 << san_bit,
                        call_suffixes: vec![format!(".{meth}")],
                        method_names: vec![meth],
                        ..Default::default()
                    });
                }
                _ => {}
            }
        }

        for toks in &sink_token_seqs {
            match classify_pattern_tokens(toks) {
                Some(PatternTarget::Constructor(ty)) => {
                    entry.sinks.push(SinkModel {
                        model_id: sink_id,
                        constructor_type_suffixes: vec![ty],
                        ..Default::default()
                    });
                }
                Some(PatternTarget::Call(callee)) => {
                    if let Some((_, meth)) = callee.rsplit_once('.') {
                        entry.sinks.push(SinkModel {
                            model_id: sink_id,
                            call_suffixes: vec![format!(".{meth}")],
                            method_names: vec![meth.to_string()],
                            ..Default::default()
                        });
                    } else {
                        entry.sinks.push(SinkModel {
                            model_id: sink_id,
                            call_equals: vec![callee.clone()],
                            method_names: vec![callee],
                            ..Default::default()
                        });
                    }
                }
                Some(PatternTarget::Method(meth)) => {
                    entry.sinks.push(SinkModel {
                        model_id: sink_id,
                        call_suffixes: vec![format!(".{meth}")],
                        method_names: vec![meth],
                        ..Default::default()
                    });
                }
                None => {}
            }
        }
    }

    (src_id, sink_id, san_mask, true)
}

fn clause_has_cst_only_guards(clause: &RuleClause) -> bool {
    match clause {
        RuleClause::Pattern(toks) => {
            matches!(toks.first(), Some(crate::PatToken::TypedMetavar { .. }))
                || toks.iter().any(|t| {
                    matches!(
                        t,
                        crate::PatToken::AnyString
                            | crate::PatToken::StringMetavar(_)
                            | crate::PatToken::StringRegex(_)
                    )
                })
        }
        RuleClause::Patterns(subs) | RuleClause::PatternEither(subs) => {
            subs.iter().any(clause_has_cst_only_guards)
        }
        RuleClause::FocusMetavariable(_) => false,
        RuleClause::PatternInside(_)
        | RuleClause::PatternNot(_)
        | RuleClause::PatternNotInside(_)
        | RuleClause::MetavariableRegex { .. }
        | RuleClause::MetavariableComparison { .. }
        | RuleClause::PatternNotRegex(_)
        | RuleClause::PatternRegex(_)
        | RuleClause::MetavariablePattern { .. }
        | RuleClause::MetavariableType { .. } => true,
    }
}

enum PatternTarget {
    Call(String),
    Method(String),
    Constructor(String),
}

fn collect_clause_tokens<'a>(clause: &'a RuleClause, out: &mut Vec<&'a [crate::PatToken]>) {
    match clause {
        RuleClause::Pattern(toks) => out.push(toks.as_slice()),
        RuleClause::Patterns(subs) | RuleClause::PatternEither(subs) => {
            for s in subs {
                collect_clause_tokens(s, out);
            }
        }
        _ => {}
    }
}

fn classify_pattern_tokens(tokens: &[crate::PatToken]) -> Option<PatternTarget> {
    use crate::PatToken;
    let open_idx = tokens
        .iter()
        .position(|t| matches!(t, PatToken::Literal(s) if s == "("))?;
    let head = &tokens[..open_idx];
    if head.is_empty() {
        return None;
    }
    // Strip optional `$LHS = ` prefix
    let start = head
        .iter()
        .rposition(|t| matches!(t, PatToken::Literal(s) if s == "=" || s == ":="))
        .map(|i| i + 1)
        .unwrap_or(0);
    let callee_toks = &head[start..];
    if callee_toks.is_empty() {
        return None;
    }
    if matches!(&callee_toks[0], PatToken::Literal(s) if s == "new") {
        let mut ty = String::new();
        for tok in &callee_toks[1..] {
            if let PatToken::Literal(s) = tok {
                ty.push_str(s);
            }
        }
        if !ty.is_empty() {
            return Some(PatternTarget::Constructor(ty));
        }
    }
    // `$OBJ . method`
    if callee_toks.len() >= 3
        && matches!(&callee_toks[0], PatToken::Metavar(_) | PatToken::Wildcard)
        && let Some(PatToken::Literal(last)) = callee_toks.last()
    {
        return Some(PatternTarget::Method(last.clone()));
    }
    let mut joined = String::new();
    for tok in callee_toks {
        match tok {
            PatToken::Literal(s) => joined.push_str(s),
            _ => return None,
        }
    }
    if joined.is_empty() {
        None
    } else {
        Some(PatternTarget::Call(joined))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn taint_model_pack_rejects_unknown_keys_fail_closed_and_parses_p2_fields() {
        let bad = serde_json::json!({
            "apiVersion": "fouine.hibou.dev/v1",
            "kind": "TaintModelPack",
            "languages": ["go"],
            "sinks": [
                {
                    "category": "sql-exec",
                    "call_suffixes": [".Query"],
                    "typo_key": true
                }
            ]
        });
        let err = compile_taint_model_pack_doc("bad.yaml", &bad, false).unwrap_err();
        assert!(
            err.message.contains("typo_key"),
            "expected unknown key diagnostic, got: {}",
            err.message
        );

        let good = serde_json::json!({
            "apiVersion": "fouine.hibou.dev/v1",
            "kind": "TaintModelPack",
            "languages": ["go"],
            "sanitizers": [
                {
                    "category": "sql-param",
                    "call_equals": ["validateSQL"],
                    "in_place_arg": 0
                },
                {
                    "category": "html-escape",
                    "method_names": ["setFeature"],
                    "sanitize_on_receiver": true
                }
            ],
            "propagators": [
                {
                    "call_equals": ["json.Unmarshal"],
                    "from_arg": 0,
                    "to_arg": 1
                },
                {
                    "method_names": ["Write"],
                    "from_arg": 0,
                    "to_receiver": true
                }
            ],
            "sinks": [
                {
                    "category": "sql-exec",
                    "call_suffixes": [".Query"],
                    "receiver_types": ["sql.DB"],
                    "package_or_module": ["database/sql"]
                }
            ]
        });
        let compiled = compile_taint_model_pack_doc("good.yaml", &good, false).unwrap();
        let go = compiled.for_language(LanguageId::Go).unwrap();
        assert_eq!(go.sanitizers[0].in_place_arg, Some(0));
        assert!(go.sanitizers[1].sanitize_on_receiver);
        assert_eq!(go.propagators[0].to_arg, Some(1));
        assert!(go.propagators[1].to_receiver);
        assert_eq!(go.sinks[0].receiver_types, vec!["sql.DB"]);
        assert_eq!(go.sinks[0].package_or_module, vec!["database/sql"]);
    }
}
