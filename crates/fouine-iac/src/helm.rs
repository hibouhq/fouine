#![forbid(unsafe_code)]

use std::ops::Range;

use serde_json::{Map, Value};

use fouine_core::{
    ContentDigest, DetMap, DetSet, DiagnosticCode, FileId, FuelCounter, FuelLimits, RepoPath,
    SkipReason, SuppressionPolicy, extract_suppressions,
};
use fouine_ir::{FileSpan, ImportScope, LanguageId, OriginSpan, SourceSpan, SpanTable, UnitFacts};

use crate::k8s;

/// Rendered Helm template output with non-overlapping byte-range provenance (`ADR-008 §1`).
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ProvenancedString {
    pub rendered: String,
    pub runs: Vec<(Range<u32>, OriginSpan)>,
}

impl ProvenancedString {
    fn push_bounded(
        &mut self,
        max_bytes: usize,
        text: &str,
        origin: OriginSpan,
    ) -> Result<(), SkipReason> {
        if text.len() > max_bytes.saturating_sub(self.rendered.len()) {
            return Err(SkipReason::ResourceLimit);
        }
        self.push_str(text, origin);
        Ok(())
    }

    pub fn push_str(&mut self, text: &str, origin: OriginSpan) {
        if text.is_empty() {
            return;
        }
        let start = u32::try_from(self.rendered.len()).unwrap_or(u32::MAX);
        self.rendered.push_str(text);
        let end = u32::try_from(self.rendered.len()).unwrap_or(u32::MAX);
        self.runs.push((start..end, origin));
    }

    pub fn lookup(&self, rendered_byte: u32) -> Option<&OriginSpan> {
        self.runs
            .iter()
            .find(|(range, _)| range.start <= rendered_byte && rendered_byte < range.end)
            .map(|(_, origin)| origin)
            .or_else(|| self.runs.last().map(|(_, o)| o))
    }

    /// Looks up the richest `OriginSpan` overlapping `start..end`, preferring runs that carry
    /// a `value_origin` (so `privileged: {{ .Values.security.privileged }}` links directly to
    /// `values-prod.yaml`!).
    pub fn lookup_range(&self, start: u32, end: u32) -> Option<&OriginSpan> {
        let mut fallback = None;
        for (range, origin) in &self.runs {
            if range.end > start && range.start < end {
                if origin.value_origin.is_some() {
                    return Some(origin);
                }
                if fallback.is_none() {
                    fallback = Some(origin);
                }
            }
        }
        fallback.or_else(|| self.lookup(start))
    }
}

#[derive(Clone, Debug)]
pub struct HelmChartInput<'a> {
    pub chart_name: String,
    pub values_path: RepoPath,
    pub values_source: &'a str,
    pub helpers: Vec<(RepoPath, &'a str)>,
    pub templates: Vec<(RepoPath, &'a str)>,
}

#[derive(Clone, Debug)]
struct DefinedTemplate {
    path: RepoPath,
    span: SourceSpan,
    body: String,
}

/// Discovers and renders a Helm chart (`values.yaml` + any `values-*.yaml` overlays) into
/// `UnitFacts` with dual-location `OriginSpan`s (`values*.yaml -> _helpers.tpl -> templates/*.yaml`).
pub fn analyze_helm_chart_root(
    root: &str,
    files: &DetMap<RepoPath, String>,
    limits: FuelLimits,
    known_rule_ids: Option<&DetSet<String>>,
    handled_files: &mut DetSet<RepoPath>,
) -> Vec<UnitFacts> {
    let prefix = if root.is_empty() {
        String::new()
    } else {
        format!("{root}/")
    };
    let tpl_prefix = format!("{prefix}templates/");

    let mut helpers: Vec<(RepoPath, &str)> = Vec::new();
    let mut templates: Vec<(RepoPath, &str)> = Vec::new();
    let mut values_files: Vec<(RepoPath, &str)> = Vec::new();
    let mut chart_name = root.rsplit('/').next().unwrap_or("chart").to_string();
    let mut missing_subchart_notices: Vec<(RepoPath, String, String)> = Vec::new();

    for (path, src) in files {
        let ps = path.as_str();
        if !prefix.is_empty() && !ps.starts_with(&prefix) {
            continue;
        }
        let rel = ps.strip_prefix(&prefix).unwrap_or(ps);
        if rel == "Chart.yaml" {
            handled_files.insert(path.clone());
            if let Ok(val) = serde_saphyr::from_str::<Value>(src) {
                if let Some(n) = val.get("name").and_then(|v| v.as_str()) {
                    chart_name = n.to_string();
                }
                if let Some(deps) = val.get("dependencies").and_then(|v| v.as_array()) {
                    for dep in deps {
                        if let Some(dname) = dep.get("name").and_then(|v| v.as_str()) {
                            let expected = format!("{prefix}charts/{dname}/Chart.yaml");
                            let present = files.keys().any(|p| p.as_str() == expected);
                            if !present {
                                missing_subchart_notices.push((
                                    path.clone(),
                                    fouine_core::DiagnosticCode::SubchartMissing
                                        .as_str()
                                        .to_string(),
                                    format!(
                                        "Helm Chart.yaml dependency `{dname}` is not unpacked under `charts/{dname}`"
                                    ),
                                ));
                            }
                        }
                    }
                }
            }
        } else if rel == "values.yaml" || (rel.starts_with("values-") && rel.ends_with(".yaml")) {
            handled_files.insert(path.clone());
            values_files.push((path.clone(), src.as_str()));
        } else if ps.starts_with(&tpl_prefix) {
            handled_files.insert(path.clone());
            if ps.ends_with(".tpl") {
                helpers.push((path.clone(), src.as_str()));
            } else if ps.ends_with(".yaml") || ps.ends_with(".yml") {
                templates.push((path.clone(), src.as_str()));
            }
        }
    }

    if templates.is_empty() {
        return Vec::new();
    }

    // Order base `values.yaml` first, then each `values-*.yaml` overlay merged over base.
    values_files.sort_by(|a, b| a.0.cmp(&b.0));
    let base_values = values_files
        .iter()
        .find(|(p, _)| p.file_name() == "values.yaml")
        .cloned();

    let mut overlays: Vec<(RepoPath, String)> = Vec::new();
    let mut overlay_notices: Vec<(String, String)> = Vec::new();
    let variant_limit = limits.max_iac_variants.max(1);
    if let Some((bp, bsrc)) = base_values {
        overlays.push((bp.clone(), bsrc.to_string()));
        for (op, osrc) in &values_files {
            if *op != bp {
                if overlays.len() >= variant_limit {
                    overlay_notices.push((
                        DiagnosticCode::IacVariantLimit.as_str().to_string(),
                        format!(
                            "Helm chart `{chart_name}` overlay count exceeded max_iac_variants ({variant_limit})"
                        ),
                    ));
                    break;
                }
                match merge_yaml_text(bsrc, osrc, limits.max_expr_depth) {
                    Ok(merged) => overlays.push((op.clone(), merged)),
                    Err(_) => overlay_notices.push((
                        DiagnosticCode::ResourceBudgetExceeded.as_str().to_string(),
                        format!(
                            "Helm values overlay `{}` exceeded max_expr_depth ({})",
                            op.as_str(),
                            limits.max_expr_depth
                        ),
                    )),
                }
            }
        }
    } else if let Some((p, s)) = values_files.first() {
        overlays.push((p.clone(), (*s).to_string()));
    } else {
        let synthetic_path = RepoPath::new(format!("{prefix}values.yaml"))
            .unwrap_or_else(|_| RepoPath::new("values.yaml").unwrap());
        overlays.push((synthetic_path, String::new()));
    }

    let mut all_units: Vec<UnitFacts> = Vec::new();

    for (val_path, val_src) in &overlays {
        let chart_input = HelmChartInput {
            chart_name: chart_name.clone(),
            values_path: val_path.clone(),
            values_source: val_src.as_str(),
            helpers: helpers.clone(),
            templates: templates.clone(),
        };
        let rendered_docs = render_helm_chart(&chart_input, limits);
        let mut overlay_units = Vec::new();

        for (tpl_path, res) in rendered_docs {
            match res {
                Ok(prov) => {
                    let orig_tpl_src = files.get(&tpl_path).map(String::as_str).unwrap_or("");
                    let mut unit = k8s::analyze_k8s_documents(
                        &tpl_path,
                        &prov.rendered,
                        Some(&prov),
                        Some(format!("helm:{chart_name}:{}", val_path.file_name())),
                        known_rule_ids,
                    );
                    // Preserve suppressions authored directly in the Helm template file.
                    let tpl_sup = extract_suppressions(
                        orig_tpl_src,
                        known_rule_ids,
                        SuppressionPolicy::RequireJustification,
                    );
                    unit.suppressions = tpl_sup.records;
                    unit.language = LanguageId::Helm;
                    overlay_units.push(unit);
                }
                Err(reason) => {
                    overlay_units.push(UnitFacts {
                        file_id: FileId::from_path(&tpl_path),
                        path: tpl_path,
                        language: LanguageId::Helm,
                        content_digest: ContentDigest::zero(),
                        declarations: Vec::new(),
                        imports: ImportScope::default(),
                        callables: DetMap::new(),
                        resources: Vec::new(),
                        suppressions: Vec::new(),
                        invalid_suppression_lines: Vec::new(),
                        ast_findings: Vec::new(),
                        spans: SpanTable::default(),
                        skipped: Some(reason),
                        boundary_notices: Vec::new(),
                    });
                }
            }
        }
        k8s::annotate_k8s_cross_resource_facts(&mut overlay_units);
        if !missing_subchart_notices.is_empty() || !overlay_notices.is_empty() {
            k8s::invalidate_policy_absence(&mut overlay_units);
        }
        all_units.append(&mut overlay_units);
    }

    // Deduplicate units by path (merging findings/resources from base + overlays deterministically).
    let mut merged: DetMap<RepoPath, UnitFacts> = DetMap::new();
    for unit in all_units {
        match merged.get_mut(&unit.path) {
            Some(existing) => {
                existing.boundary_notices.extend(unit.boundary_notices);
                existing.boundary_notices.sort();
                existing.boundary_notices.dedup();
                existing.resources.extend(unit.resources);
                existing.ast_findings.extend(unit.ast_findings);
                existing.ast_findings.sort();
                existing.ast_findings.dedup();
                if existing.skipped.is_none() {
                    existing.skipped = unit.skipped;
                }
            }
            None => {
                merged.insert(unit.path.clone(), unit);
            }
        }
    }
    let mut out_units: Vec<UnitFacts> = merged.into_values().collect();
    if out_units.is_empty()
        && let Some((path, _, _)) = missing_subchart_notices.first()
    {
        out_units.push(k8s::analyze_k8s_documents(
            path,
            "",
            None,
            None,
            known_rule_ids,
        ));
    }
    if let Some(first) = out_units.first_mut() {
        for (_p, desc_id, detail) in missing_subchart_notices {
            first.boundary_notices.push((desc_id, detail));
        }
        first.boundary_notices.extend(overlay_notices);
        first.boundary_notices.sort();
        first.boundary_notices.dedup();
    }
    out_units
}

fn merge_yaml_text(base: &str, overlay: &str, max_depth: usize) -> Result<String, SkipReason> {
    let base_val: Value = serde_saphyr::from_str(base).unwrap_or(Value::Object(Map::new()));
    let ov_val: Value = serde_saphyr::from_str(overlay).unwrap_or(Value::Object(Map::new()));
    let merged = deep_merge_yaml(base_val, ov_val, max_depth)?;
    Ok(serde_saphyr::to_string(&merged).unwrap_or_else(|_| overlay.to_string()))
}

fn deep_merge_yaml(
    base: Value,
    overlay: Value,
    remaining_depth: usize,
) -> Result<Value, SkipReason> {
    if remaining_depth == 0 {
        return Err(SkipReason::ResourceLimit);
    }
    match (base, overlay) {
        (Value::Object(mut bmap), Value::Object(omap)) => {
            for (k, v) in omap {
                // Standard Helm semantics: setting a key to `null` deletes it from the base map.
                if v.is_null() {
                    bmap.remove(&k);
                } else if let Some(existing) = bmap.remove(&k) {
                    bmap.insert(k, deep_merge_yaml(existing, v, remaining_depth - 1)?);
                } else {
                    bmap.insert(k, v);
                }
            }
            Ok(Value::Object(bmap))
        }
        // Arrays and scalars replace the base value.
        (_, ov) => Ok(ov),
    }
}

fn parse_set_scalar(raw: &str) -> Value {
    match raw {
        "null" | "~" => Value::Null,
        "true" => Value::Bool(true),
        "false" => Value::Bool(false),
        other => {
            if let Ok(n) = other.parse::<i64>() {
                Value::Number(n.into())
            } else if let Ok(f) = other.parse::<f64>()
                && let Some(num) = serde_json::Number::from_f64(f)
            {
                Value::Number(num)
            } else {
                Value::String(other.to_string())
            }
        }
    }
}

/// Applies ordered Helm `--set` dotted overrides (e.g. `security.privileged=true`, `key=null` to delete).
pub fn apply_set_overrides(
    root: &mut Value,
    overrides: &[(String, String)],
    max_depth: usize,
) -> Result<(), SkipReason> {
    for (dotted_key, raw_val) in overrides {
        let segs: Vec<&str> = dotted_key.split('.').filter(|s| !s.is_empty()).collect();
        if segs.is_empty() {
            continue;
        }
        if segs.len() > max_depth.max(1) {
            return Err(SkipReason::ResourceLimit);
        }
        if !root.is_object() {
            *root = Value::Object(Map::new());
        }
        let val = parse_set_scalar(raw_val);
        let mut cur = &mut *root;
        for seg in &segs[..segs.len() - 1] {
            let map = cur.as_object_mut().ok_or(SkipReason::ResourceLimit)?;
            cur = map
                .entry((*seg).to_string())
                .or_insert_with(|| Value::Object(Map::new()));
            if !cur.is_object() {
                *cur = Value::Object(Map::new());
            }
        }
        let leaf = segs[segs.len() - 1];
        if let Some(map) = cur.as_object_mut() {
            if val.is_null() {
                map.remove(leaf);
            } else {
                map.insert(leaf.to_string(), val);
            }
        }
    }
    Ok(())
}

/// Renders an independent Helm release from an ordered list of values files and `--set`
/// overrides, scoping every resource to `deployment_unit = helm:<chart>:<release>` (`ADR-018`).
pub fn analyze_helm_release_with_overrides(
    root: &str,
    files: &DetMap<RepoPath, String>,
    release_name: &str,
    ordered_value_files: &[RepoPath],
    set_overrides: &[(String, String)],
    limits: FuelLimits,
    known_rule_ids: Option<&DetSet<String>>,
) -> Vec<UnitFacts> {
    let prefix = if root.is_empty() {
        String::new()
    } else {
        format!("{root}/")
    };
    let tpl_prefix = format!("{prefix}templates/");
    let mut helpers: Vec<(RepoPath, &str)> = Vec::new();
    let mut templates: Vec<(RepoPath, &str)> = Vec::new();
    let mut chart_name = root.rsplit('/').next().unwrap_or("chart").to_string();

    for (path, src) in files {
        let ps = path.as_str();
        if !prefix.is_empty() && !ps.starts_with(&prefix) {
            continue;
        }
        let rel = ps.strip_prefix(&prefix).unwrap_or(ps);
        if rel == "Chart.yaml" {
            if let Ok(val) = serde_saphyr::from_str::<Value>(src)
                && let Some(n) = val.get("name").and_then(|v| v.as_str())
            {
                chart_name = n.to_string();
            }
        } else if ps.starts_with(&tpl_prefix) {
            if ps.ends_with(".tpl") {
                helpers.push((path.clone(), src.as_str()));
            } else if ps.ends_with(".yaml") || ps.ends_with(".yml") {
                templates.push((path.clone(), src.as_str()));
            }
        }
    }
    if templates.is_empty() {
        return Vec::new();
    }

    let mut merged = Value::Object(Map::new());
    let mut winning_path = RepoPath::new(format!("{prefix}values.yaml"))
        .unwrap_or_else(|_| RepoPath::new("values.yaml").unwrap());
    let mut base_path = if let Some(bp) = files
        .keys()
        .find(|p| p.as_str() == format!("{prefix}values.yaml"))
    {
        if let Ok(v) = serde_saphyr::from_str::<Value>(&files[bp]) {
            merged = deep_merge_yaml(merged.clone(), v, limits.max_expr_depth).unwrap_or(merged);
        }
        winning_path = bp.clone();
        Some(bp.clone())
    } else {
        None
    };

    for vp in ordered_value_files {
        if base_path.as_ref() == Some(vp) {
            continue;
        }
        if let Some(src) = files.get(vp) {
            if let Ok(v) = serde_saphyr::from_str::<Value>(src)
                && let Ok(next) = deep_merge_yaml(merged.clone(), v, limits.max_expr_depth)
            {
                merged = next;
                winning_path = vp.clone();
            }
            if base_path.is_none() {
                base_path = Some(vp.clone());
            }
        }
    }
    let _ = apply_set_overrides(&mut merged, set_overrides, limits.max_expr_depth);
    let merged_yaml = serde_saphyr::to_string(&merged).unwrap_or_default();

    let input = HelmChartInput {
        chart_name: chart_name.clone(),
        values_path: winning_path,
        values_source: &merged_yaml,
        helpers,
        templates,
    };
    let rendered_docs = render_helm_chart(&input, limits);
    let dep_unit = format!("helm:{chart_name}:{release_name}");
    let mut out = Vec::new();
    for (tpl_path, res) in rendered_docs {
        if let Ok(prov) = res {
            let orig_tpl_src = files.get(&tpl_path).map(String::as_str).unwrap_or("");
            let mut unit = k8s::analyze_k8s_documents(
                &tpl_path,
                &prov.rendered,
                Some(&prov),
                Some(dep_unit.clone()),
                known_rule_ids,
            );
            unit.suppressions = extract_suppressions(
                orig_tpl_src,
                known_rule_ids,
                SuppressionPolicy::RequireJustification,
            )
            .records;
            unit.language = LanguageId::Helm;
            out.push(unit);
        }
    }
    k8s::annotate_k8s_cross_resource_facts(&mut out);
    out
}

/// Discovers GitOps Flux `HelmRelease` and Argo CD `Application` manifests referencing local
/// charts and renders each release independently with source attribution back to the GitOps file.
pub fn analyze_gitops_helm_releases(
    files: &DetMap<RepoPath, String>,
    limits: FuelLimits,
    known_rule_ids: Option<&DetSet<String>>,
) -> Vec<UnitFacts> {
    let mut out = Vec::new();
    let variant_limit = limits.max_iac_variants.max(1);
    let mut count = 0usize;

    for (path, src) in files {
        if !(path.extension().is_some_and(|e| e == "yaml" || e == "yml")) {
            continue;
        }
        if !src.contains("kind: HelmRelease") && !src.contains("kind: Application") {
            continue;
        }
        for raw_doc in src.split("\n---") {
            let Ok(doc) = serde_saphyr::from_str::<Value>(raw_doc.trim()) else {
                continue;
            };
            let kind = doc.get("kind").and_then(Value::as_str).unwrap_or("");
            let name = doc
                .pointer("/metadata/name")
                .and_then(Value::as_str)
                .unwrap_or("release");
            if count >= variant_limit {
                break;
            }
            if kind == "HelmRelease" {
                let Some(chart_rel) = doc
                    .pointer("/spec/chart/spec/chart")
                    .and_then(Value::as_str)
                else {
                    continue;
                };
                let chart_root = chart_rel
                    .trim()
                    .trim_start_matches("./")
                    .trim_end_matches('/');
                if !files
                    .keys()
                    .any(|p| p.as_str() == format!("{chart_root}/Chart.yaml"))
                {
                    continue;
                }
                count += 1;
                let mut overrides = Vec::new();
                if let Some(inline_vals) = doc.pointer("/spec/values")
                    && !inline_vals.is_null()
                {
                    flatten_inline_values("", inline_vals, &mut overrides);
                }
                let mut units = analyze_helm_release_with_overrides(
                    chart_root,
                    files,
                    &format!("flux:{name}"),
                    &[],
                    &overrides,
                    limits,
                    known_rule_ids,
                );
                for u in &mut units {
                    for r in &mut u.resources {
                        r.attributes
                            .insert("gitops_source".into(), path.as_str().to_string());
                        r.attributes
                            .insert("gitops_kind".into(), "HelmRelease".into());
                    }
                }
                out.append(&mut units);
            } else if kind == "Application" {
                let Some(chart_rel) = doc.pointer("/spec/source/path").and_then(Value::as_str)
                else {
                    continue;
                };
                let chart_root = chart_rel
                    .trim()
                    .trim_start_matches("./")
                    .trim_end_matches('/');
                if !files
                    .keys()
                    .any(|p| p.as_str() == format!("{chart_root}/Chart.yaml"))
                {
                    continue;
                }
                count += 1;
                let mut val_paths = Vec::new();
                if let Some(vfs) = doc
                    .pointer("/spec/source/helm/valueFiles")
                    .and_then(Value::as_array)
                {
                    for vf in vfs.iter().filter_map(Value::as_str) {
                        let full = format!("{chart_root}/{}", vf.trim_start_matches("./"));
                        if let Ok(rp) = RepoPath::new(&full) {
                            val_paths.push(rp);
                        }
                    }
                }
                let mut set_overrides = Vec::new();
                if let Some(inline_vals) = doc
                    .pointer("/spec/source/helm/values")
                    .and_then(Value::as_str)
                    .and_then(|s| serde_saphyr::from_str::<Value>(s).ok())
                {
                    flatten_inline_values("", &inline_vals, &mut set_overrides);
                }
                if let Some(params) = doc
                    .pointer("/spec/source/helm/parameters")
                    .and_then(Value::as_array)
                {
                    for p in params {
                        if let (Some(k), Some(v)) = (
                            p.get("name").and_then(Value::as_str),
                            p.get("value").and_then(Value::as_str),
                        ) {
                            set_overrides.push((k.to_string(), v.to_string()));
                        }
                    }
                }
                let mut units = analyze_helm_release_with_overrides(
                    chart_root,
                    files,
                    &format!("argocd:{name}"),
                    &val_paths,
                    &set_overrides,
                    limits,
                    known_rule_ids,
                );
                for u in &mut units {
                    for r in &mut u.resources {
                        r.attributes
                            .insert("gitops_source".into(), path.as_str().to_string());
                        r.attributes
                            .insert("gitops_kind".into(), "Application".into());
                    }
                }
                out.append(&mut units);
            }
        }
    }
    out
}

fn flatten_inline_values(prefix: &str, val: &Value, out: &mut Vec<(String, String)>) {
    if let Value::Object(map) = val {
        for (k, v) in map {
            let next = if prefix.is_empty() {
                k.clone()
            } else {
                format!("{prefix}.{k}")
            };
            if v.is_object() {
                flatten_inline_values(&next, v, out);
            } else if v.is_null() {
                out.push((next, "null".into()));
            } else if let Some(s) = v.as_str() {
                out.push((next, s.to_string()));
            } else {
                out.push((next, v.to_string()));
            }
        }
    }
}

/// Renders all templates in a Helm chart with bounded fuel and full `OriginSpan` tracking.
pub fn render_helm_chart(
    chart: &HelmChartInput<'_>,
    limits: FuelLimits,
) -> Vec<(RepoPath, Result<ProvenancedString, SkipReason>)> {
    let values_root: Value =
        serde_saphyr::from_str(chart.values_source).unwrap_or(Value::Object(Map::new()));
    let value_spans = index_yaml_key_spans(chart.values_source);

    let mut defines: DetMap<String, DefinedTemplate> = DetMap::new();
    for (hpath, hsrc) in &chart.helpers {
        extract_defines(hpath, hsrc, &mut defines);
    }
    for (tpath, tsrc) in &chart.templates {
        extract_defines(tpath, tsrc, &mut defines);
    }

    let mut root_ctx = Map::new();
    root_ctx.insert("Values".into(), values_root);
    let mut release = Map::new();
    release.insert("Name".into(), Value::String(chart.chart_name.clone()));
    release.insert("Namespace".into(), Value::String("default".into()));
    release.insert("Service".into(), Value::String("Helm".into()));
    root_ctx.insert("Release".into(), Value::Object(release));
    let mut chart_meta = Map::new();
    chart_meta.insert("Name".into(), Value::String(chart.chart_name.clone()));
    chart_meta.insert("Version".into(), Value::String("0.1.0".into()));
    chart_meta.insert("AppVersion".into(), Value::String("1.0.0".into()));
    root_ctx.insert("Chart".into(), Value::Object(chart_meta));
    let root_val = Value::Object(root_ctx);

    let mut out = Vec::with_capacity(chart.templates.len());
    for (tpath, tsrc) in &chart.templates {
        let mut engine = HelmEval {
            root: &root_val,
            values_path: &chart.values_path,
            value_spans: &value_spans,
            defines: &defines,
            limits,
            expansions: FuelCounter::new(limits.max_helm_tpl_expansions as u64),
            expr_steps: FuelCounter::new(limits.max_expr_steps as u64),
        };
        let mut prov = ProvenancedString::default();
        let mut vars = DetMap::new();
        let res = engine
            .eval_template(tpath, tsrc, 0, &root_val, &mut vars, &[], 0, &mut prov)
            .map(|()| prov);
        out.push((tpath.clone(), res));
    }
    out
}

/// Indexes approximate byte spans for dotted YAML keys in `values*.yaml` for dual-location spans.
fn index_yaml_key_spans(src: &str) -> DetMap<String, SourceSpan> {
    let mut spans = DetMap::new();
    let mut stack: Vec<(usize, String)> = Vec::new();
    let mut byte_offset = 0usize;

    for line in src.split_inclusive('\n') {
        let line_len = line.len();
        let trimmed = line.trim();
        if !trimmed.is_empty() && !trimmed.starts_with('#') && !trimmed.starts_with("---") {
            let indent = line.len() - line.trim_start_matches(' ').len();
            if let Some((raw_key, _)) = trimmed.split_once(':') {
                let key = raw_key
                    .trim_start_matches('-')
                    .trim()
                    .trim_matches('"')
                    .trim_matches('\'');
                if !key.is_empty() && !key.contains(' ') {
                    while let Some(&(top_indent, _)) = stack.last() {
                        if top_indent >= indent {
                            stack.pop();
                        } else {
                            break;
                        }
                    }
                    stack.push((indent, key.to_string()));
                    let dotted: String = stack
                        .iter()
                        .map(|(_, k)| k.as_str())
                        .collect::<Vec<_>>()
                        .join(".");
                    spans.insert(
                        dotted,
                        SourceSpan::new(
                            byte_offset as u32,
                            (byte_offset + line_len.saturating_sub(1)) as u32,
                        ),
                    );
                }
            }
        }
        byte_offset += line_len;
    }
    spans
}

fn extract_defines(path: &RepoPath, src: &str, out: &mut DetMap<String, DefinedTemplate>) {
    let mut pos = 0usize;
    while let Some(rel) = src[pos..].find("define \"") {
        let start = pos + rel;
        let name_start = start + "define \"".len();
        let Some(name_end_rel) = src[name_start..].find('"') else {
            break;
        };
        let name = &src[name_start..name_start + name_end_rel];
        let Some(action_end_rel) = src[name_start + name_end_rel..].find("}}") else {
            break;
        };
        let body_start = name_start + name_end_rel + action_end_rel + 2;
        // Find matching `end` accounting for nested blocks.
        let mut cursor = body_start;
        let mut depth = 1usize;
        let mut body_end = src.len();
        while let Some(open_rel) = src[cursor..].find("{{") {
            let act_start = cursor + open_rel;
            let Some(close_rel) = src[act_start + 2..].find("}}") else {
                break;
            };
            let inner = src[act_start + 2..act_start + 2 + close_rel]
                .trim_start_matches('-')
                .trim_end_matches('-')
                .trim();
            if inner.starts_with("if ")
                || inner.starts_with("range ")
                || inner.starts_with("with ")
                || inner.starts_with("define ")
            {
                depth += 1;
            } else if inner == "end" {
                depth -= 1;
                if depth == 0 {
                    body_end = act_start;
                    cursor = act_start + 2 + close_rel + 2;
                    break;
                }
            }
            cursor = act_start + 2 + close_rel + 2;
        }
        out.insert(
            name.to_string(),
            DefinedTemplate {
                path: path.clone(),
                span: SourceSpan::new(start as u32, body_end as u32),
                body: src[body_start..body_end].to_string(),
            },
        );
        pos = cursor;
    }
}

struct HelmEval<'a> {
    root: &'a Value,
    values_path: &'a RepoPath,
    value_spans: &'a DetMap<String, SourceSpan>,
    defines: &'a DetMap<String, DefinedTemplate>,
    limits: FuelLimits,
    expansions: FuelCounter,
    expr_steps: FuelCounter,
}

#[derive(Clone, Debug)]
struct EvalVal {
    val: Value,
    value_origin: Option<FileSpan>,
}

impl<'a> HelmEval<'a> {
    #[allow(clippy::too_many_arguments)]
    fn eval_template(
        &mut self,
        tpl_path: &RepoPath,
        src: &str,
        base_offset: usize,
        dot: &Value,
        vars: &mut DetMap<String, EvalVal>,
        helper_chain: &[FileSpan],
        depth: usize,
        out: &mut ProvenancedString,
    ) -> Result<(), SkipReason> {
        if depth > self.limits.max_helm_tpl_depth {
            return Err(SkipReason::ResourceLimit);
        }

        let mut pos = 0usize;
        let mut chomp_next_leading = false;

        while pos < src.len() {
            let Some(open_rel) = src[pos..].find("{{") else {
                let mut literal = &src[pos..];
                if chomp_next_leading {
                    literal = literal.trim_start();
                }
                out.push_bounded(
                    self.limits.max_helm_rendered_bytes,
                    literal,
                    OriginSpan {
                        template_span: FileSpan {
                            path: tpl_path.clone(),
                            span: SourceSpan::new(
                                (base_offset + pos) as u32,
                                (base_offset + src.len()) as u32,
                            ),
                        },
                        value_origin: None,
                        helper_chain: helper_chain.to_vec(),
                    },
                )?;
                break;
            };

            let act_start = pos + open_rel;
            let Some(close_rel) = src[act_start + 2..].find("}}") else {
                break;
            };
            let act_end = act_start + 2 + close_rel + 2;
            let raw_inner = &src[act_start + 2..act_start + 2 + close_rel];
            let chomp_left = raw_inner.starts_with('-');
            let chomp_right = raw_inner.ends_with('-');
            let inner = raw_inner
                .trim_start_matches('-')
                .trim_end_matches('-')
                .trim();

            let mut lit = &src[pos..act_start];
            if chomp_next_leading {
                lit = lit.trim_start();
            }
            if chomp_left {
                lit = lit.trim_end();
            }
            if !lit.is_empty() {
                out.push_bounded(
                    self.limits.max_helm_rendered_bytes,
                    lit,
                    OriginSpan {
                        template_span: FileSpan {
                            path: tpl_path.clone(),
                            span: SourceSpan::new(
                                (base_offset + pos) as u32,
                                (base_offset + act_start) as u32,
                            ),
                        },
                        value_origin: None,
                        helper_chain: helper_chain.to_vec(),
                    },
                )?;
            }
            chomp_next_leading = chomp_right;

            self.expansions.consume(1)?;

            // Skip comments `/* ... */` and `define` blocks inline.
            if inner.starts_with("/*") {
                pos = act_end;
                continue;
            }
            if inner.starts_with("define ") {
                let (_, next_pos) = find_block_split(src, act_end);
                pos = next_pos;
                continue;
            }

            if let Some(cond_expr) = inner.strip_prefix("if ") {
                let (branches, after_end) = split_if_chain(src, act_end);
                let ev = self.eval_pipeline(cond_expr, dot, vars, helper_chain, depth)?;
                if is_truthy(&ev.val) {
                    if let Some((_, b_start, b_body)) = branches.first() {
                        self.eval_template(
                            tpl_path,
                            b_body,
                            base_offset + b_start,
                            dot,
                            vars,
                            helper_chain,
                            depth + 1,
                            out,
                        )?;
                    }
                } else {
                    for (cond_opt, b_start, b_body) in branches.iter().skip(1) {
                        let matched = match cond_opt {
                            Some(expr) => is_truthy(
                                &self
                                    .eval_pipeline(expr, dot, vars, helper_chain, depth)?
                                    .val,
                            ),
                            None => true,
                        };
                        if matched {
                            self.eval_template(
                                tpl_path,
                                b_body,
                                base_offset + b_start,
                                dot,
                                vars,
                                helper_chain,
                                depth + 1,
                                out,
                            )?;
                            break;
                        }
                    }
                }
                pos = after_end;
                continue;
            }

            if let Some(with_expr) = inner.strip_prefix("with ") {
                let (body, after_end) = find_block_split(src, act_end);
                let ev = self.eval_pipeline(with_expr, dot, vars, helper_chain, depth)?;
                if is_truthy(&ev.val) {
                    self.eval_template(
                        tpl_path,
                        body,
                        base_offset + act_end,
                        &ev.val,
                        vars,
                        helper_chain,
                        depth + 1,
                        out,
                    )?;
                }
                pos = after_end;
                continue;
            }

            if let Some(range_expr) = inner.strip_prefix("range ") {
                let (body, after_end) = find_block_split(src, act_end);
                let (kvar, vvar, expr_part) = parse_range_header(range_expr);
                let ev = self.eval_pipeline(expr_part, dot, vars, helper_chain, depth)?;
                match ev.val {
                    Value::Array(items) => {
                        for (idx, item) in items.into_iter().take(128).enumerate() {
                            self.expr_steps.consume(1)?;
                            if let Some(k) = kvar {
                                vars.insert(
                                    k.to_string(),
                                    EvalVal {
                                        val: Value::Number(idx.into()),
                                        value_origin: ev.value_origin.clone(),
                                    },
                                );
                            }
                            if let Some(v) = vvar {
                                vars.insert(
                                    v.to_string(),
                                    EvalVal {
                                        val: item.clone(),
                                        value_origin: ev.value_origin.clone(),
                                    },
                                );
                            }
                            self.eval_template(
                                tpl_path,
                                body,
                                base_offset + act_end,
                                &item,
                                vars,
                                helper_chain,
                                depth + 1,
                                out,
                            )?;
                        }
                    }
                    Value::Object(map) => {
                        for (k, v) in map.into_iter().take(128) {
                            self.expr_steps.consume(1)?;
                            if let Some(kn) = kvar {
                                vars.insert(
                                    kn.to_string(),
                                    EvalVal {
                                        val: Value::String(k.clone()),
                                        value_origin: ev.value_origin.clone(),
                                    },
                                );
                            }
                            if let Some(vn) = vvar {
                                vars.insert(
                                    vn.to_string(),
                                    EvalVal {
                                        val: v.clone(),
                                        value_origin: ev.value_origin.clone(),
                                    },
                                );
                            }
                            self.eval_template(
                                tpl_path,
                                body,
                                base_offset + act_end,
                                &v,
                                vars,
                                helper_chain,
                                depth + 1,
                                out,
                            )?;
                        }
                    }
                    _ => {}
                }
                pos = after_end;
                continue;
            }

            // Variable binding `$x := expr` or `$x = expr`
            if inner.starts_with('$')
                && let Some((lhs, rhs)) = inner.split_once(":=").or_else(|| inner.split_once('='))
            {
                let vname = lhs.trim();
                let ev = self.eval_pipeline(rhs.trim(), dot, vars, helper_chain, depth)?;
                vars.insert(vname.to_string(), ev);
                pos = act_end;
                continue;
            }

            // Standard expression output
            let ev = self.eval_pipeline(inner, dot, vars, helper_chain, depth)?;
            let rendered_str = value_to_rendered_string(&ev.val);
            if !rendered_str.is_empty() {
                out.push_bounded(
                    self.limits.max_helm_rendered_bytes,
                    &rendered_str,
                    OriginSpan {
                        template_span: FileSpan {
                            path: tpl_path.clone(),
                            span: SourceSpan::new(
                                (base_offset + act_start) as u32,
                                (base_offset + act_end) as u32,
                            ),
                        },
                        value_origin: ev.value_origin.map(Box::new),
                        helper_chain: helper_chain.to_vec(),
                    },
                )?;
            }
            pos = act_end;
        }

        Ok(())
    }

    fn eval_pipeline(
        &mut self,
        expr: &str,
        dot: &Value,
        vars: &mut DetMap<String, EvalVal>,
        helper_chain: &[FileSpan],
        depth: usize,
    ) -> Result<EvalVal, SkipReason> {
        self.expr_steps.consume(1)?;
        let stages = split_pipeline_stages(expr);
        let mut piped: Option<EvalVal> = None;

        for stage in stages {
            self.expr_steps.consume(1)?;
            let trimmed = stage.trim();
            if trimmed.is_empty() {
                continue;
            }
            piped = Some(self.eval_command(trimmed, piped, dot, vars, helper_chain, depth)?);
        }

        Ok(piped.unwrap_or(EvalVal {
            val: Value::Null,
            value_origin: None,
        }))
    }

    fn eval_command(
        &mut self,
        cmd: &str,
        piped: Option<EvalVal>,
        dot: &Value,
        vars: &mut DetMap<String, EvalVal>,
        helper_chain: &[FileSpan],
        depth: usize,
    ) -> Result<EvalVal, SkipReason> {
        let tokens = tokenize_command(cmd);
        if tokens.is_empty() {
            return Ok(EvalVal {
                val: Value::Null,
                value_origin: None,
            });
        }

        let head = tokens[0].as_str();
        let raw_args = &tokens[1..];

        // Evaluate arguments
        let mut args: Vec<EvalVal> = Vec::with_capacity(raw_args.len() + 1);
        for tok in raw_args {
            args.push(self.eval_atom(tok, dot, vars, helper_chain, depth)?);
        }
        if let Some(p) = piped {
            args.push(p);
        }

        let inherited_origin = args.iter().find_map(|a| a.value_origin.clone());

        // Builtin deterministic Sprig / Helm functions (`ADR-008 §1.2`).
        let res_val = match head {
            "include" => {
                self.expr_steps.consume(1)?;
                let name = args
                    .first()
                    .map(|a| value_to_rendered_string(&a.val))
                    .unwrap_or_default();
                let ctx = args.get(1).map(|a| &a.val).unwrap_or(dot);
                if let Some(def) = self.defines.get(&name) {
                    let mut next_chain = helper_chain.to_vec();
                    next_chain.push(FileSpan {
                        path: def.path.clone(),
                        span: def.span,
                    });
                    let mut sub_out = ProvenancedString::default();
                    let mut sub_vars = DetMap::new();
                    self.eval_template(
                        &def.path,
                        &def.body,
                        def.span.start_byte as usize,
                        ctx,
                        &mut sub_vars,
                        &next_chain,
                        depth + 1,
                        &mut sub_out,
                    )?;
                    let origin = sub_out
                        .runs
                        .iter()
                        .find_map(|(_, o)| o.value_origin.as_deref().cloned())
                        .or(inherited_origin);
                    return Ok(EvalVal {
                        val: Value::String(sub_out.rendered),
                        value_origin: origin,
                    });
                }
                Value::String(String::new())
            }
            "tpl" => {
                self.expr_steps.consume(1)?;
                let body = args
                    .first()
                    .map(|a| value_to_rendered_string(&a.val))
                    .unwrap_or_default();
                let ctx = args.get(1).map(|a| &a.val).unwrap_or(dot);
                let mut sub_out = ProvenancedString::default();
                let mut sub_vars = DetMap::new();
                self.eval_template(
                    self.values_path,
                    &body,
                    0,
                    ctx,
                    &mut sub_vars,
                    helper_chain,
                    depth + 1,
                    &mut sub_out,
                )?;
                Value::String(sub_out.rendered)
            }
            "toYaml" => {
                let v = args.last().map(|a| &a.val).unwrap_or(&Value::Null);
                let yaml = serde_saphyr::to_string(v).unwrap_or_default();
                Value::String(yaml.trim_end().to_string())
            }
            "fromYaml" => {
                let s = args
                    .last()
                    .map(|a| value_to_rendered_string(&a.val))
                    .unwrap_or_default();
                serde_saphyr::from_str(&s).unwrap_or(Value::Null)
            }
            "toJson" => {
                let v = args.last().map(|a| &a.val).unwrap_or(&Value::Null);
                Value::String(serde_json::to_string(v).unwrap_or_default())
            }
            "indent" | "nindent" => {
                let spaces = args
                    .first()
                    .and_then(|a| a.val.as_u64())
                    .unwrap_or(0)
                    .min(64) as usize;
                let text = args
                    .last()
                    .map(|a| value_to_rendered_string(&a.val))
                    .unwrap_or_default();
                let pad = " ".repeat(spaces);
                let indented: String = text
                    .lines()
                    .map(|l| format!("{pad}{l}"))
                    .collect::<Vec<_>>()
                    .join("\n");
                if head == "nindent" {
                    Value::String(format!("\n{indented}"))
                } else {
                    Value::String(indented)
                }
            }
            "quote" => {
                let s = args
                    .last()
                    .map(|a| value_to_rendered_string(&a.val))
                    .unwrap_or_default();
                Value::String(format!("\"{}\"", s.replace('"', "\\\"")))
            }
            "squote" => {
                let s = args
                    .last()
                    .map(|a| value_to_rendered_string(&a.val))
                    .unwrap_or_default();
                Value::String(format!("'{s}'"))
            }
            "default" => {
                let default_v = args.first().cloned().unwrap_or(EvalVal {
                    val: Value::Null,
                    value_origin: None,
                });
                let given_v = args.get(1).cloned().unwrap_or(EvalVal {
                    val: Value::Null,
                    value_origin: None,
                });
                return Ok(if is_truthy(&given_v.val) {
                    given_v
                } else {
                    default_v
                });
            }
            "coalesce" => {
                for a in args {
                    if is_truthy(&a.val) {
                        return Ok(a);
                    }
                }
                Value::Null
            }
            "required" => {
                // Treated symbolically when unset so base values.yaml renders cleanly (`ADR-008 §1.2`).
                if let Some(given) = args.get(1)
                    && is_truthy(&given.val)
                {
                    return Ok(given.clone());
                }
                Value::String("fouine-required-placeholder".into())
            }
            "ternary" => {
                let t_val = args.first().cloned();
                let f_val = args.get(1).cloned();
                let cond = args.get(2).is_some_and(|c| is_truthy(&c.val));
                return Ok(if cond { t_val } else { f_val }.unwrap_or(EvalVal {
                    val: Value::Null,
                    value_origin: None,
                }));
            }
            "empty" => Value::Bool(args.last().is_none_or(|a| !is_truthy(&a.val))),
            "not" => Value::Bool(args.last().is_none_or(|a| !is_truthy(&a.val))),
            "and" => Value::Bool(args.iter().all(|a| is_truthy(&a.val))),
            "or" => Value::Bool(args.iter().any(|a| is_truthy(&a.val))),
            "eq" => Value::Bool(args.len() >= 2 && args[0].val == args[1].val),
            "ne" => Value::Bool(args.len() >= 2 && args[0].val != args[1].val),
            "lower" => Value::String(
                args.last()
                    .map(|a| value_to_rendered_string(&a.val).to_ascii_lowercase())
                    .unwrap_or_default(),
            ),
            "upper" => Value::String(
                args.last()
                    .map(|a| value_to_rendered_string(&a.val).to_ascii_uppercase())
                    .unwrap_or_default(),
            ),
            "trim" => Value::String(
                args.last()
                    .map(|a| value_to_rendered_string(&a.val).trim().to_string())
                    .unwrap_or_default(),
            ),
            "trimSuffix" => {
                let suf = args
                    .first()
                    .map(|a| value_to_rendered_string(&a.val))
                    .unwrap_or_default();
                let s = args
                    .last()
                    .map(|a| value_to_rendered_string(&a.val))
                    .unwrap_or_default();
                Value::String(s.strip_suffix(&suf).unwrap_or(&s).to_string())
            }
            "trimPrefix" => {
                let pre = args
                    .first()
                    .map(|a| value_to_rendered_string(&a.val))
                    .unwrap_or_default();
                let s = args
                    .last()
                    .map(|a| value_to_rendered_string(&a.val))
                    .unwrap_or_default();
                Value::String(s.strip_prefix(&pre).unwrap_or(&s).to_string())
            }
            "replace" => {
                let old = args
                    .first()
                    .map(|a| value_to_rendered_string(&a.val))
                    .unwrap_or_default();
                let new = args
                    .get(1)
                    .map(|a| value_to_rendered_string(&a.val))
                    .unwrap_or_default();
                let s = args
                    .last()
                    .map(|a| value_to_rendered_string(&a.val))
                    .unwrap_or_default();
                Value::String(s.replace(&old, &new))
            }
            "trunc" => {
                let n = args.first().and_then(|a| a.val.as_i64()).unwrap_or(63);
                let s = args
                    .last()
                    .map(|a| value_to_rendered_string(&a.val))
                    .unwrap_or_default();
                if n >= 0 {
                    Value::String(s.chars().take(n as usize).collect())
                } else {
                    Value::String(s)
                }
            }
            "printf" => {
                let fmt_str = args
                    .first()
                    .map(|a| value_to_rendered_string(&a.val))
                    .unwrap_or_default();
                let mut res = fmt_str;
                for arg in args.iter().skip(1) {
                    let rep = value_to_rendered_string(&arg.val);
                    if let Some(idx) = res
                        .find("%s")
                        .or_else(|| res.find("%v"))
                        .or_else(|| res.find("%d"))
                    {
                        res.replace_range(idx..idx + 2, &rep);
                    }
                }
                Value::String(res)
            }
            "list" => Value::Array(args.into_iter().map(|a| a.val).collect()),
            "dict" => {
                let mut map = Map::new();
                for pair in args.chunks_exact(2) {
                    map.insert(value_to_rendered_string(&pair[0].val), pair[1].val.clone());
                }
                Value::Object(map)
            }
            "hasKey" => {
                let found = matches!(
                    (args.first().map(|a| &a.val), args.get(1).map(|a| &a.val)),
                    (Some(Value::Object(m)), Some(k))
                        if m.contains_key(&value_to_rendered_string(k))
                );
                Value::Bool(found)
            }
            "get" => {
                if let (Some(Value::Object(m)), Some(k)) =
                    (args.first().map(|a| &a.val), args.get(1).map(|a| &a.val))
                {
                    m.get(&value_to_rendered_string(k))
                        .cloned()
                        .unwrap_or(Value::Null)
                } else {
                    Value::Null
                }
            }
            "merge" | "mustMergeOverwrite" => {
                let mut acc = Value::Object(Map::new());
                for a in args {
                    acc = deep_merge_yaml(acc, a.val, self.limits.max_expr_depth)?;
                }
                acc
            }
            "sha256sum" => {
                let s = args
                    .last()
                    .map(|a| value_to_rendered_string(&a.val))
                    .unwrap_or_default();
                Value::String(ContentDigest::hash("helm.sha256sum", &[s.as_bytes()]).to_hex())
            }
            // Offline deterministic stubs (`ADR-008 §1.2`)
            "lookup" => Value::Object(Map::new()),
            "randAlphaNum" => Value::String("fouineDeterministicRand000".into()),
            "uuidv4" => Value::String("00000000-0000-4000-8000-000000000000".into()),
            "now" => Value::String("2026-01-01T00:00:00Z".into()),
            "b64enc" => {
                let s = args
                    .last()
                    .map(|a| value_to_rendered_string(&a.val))
                    .unwrap_or_default();
                Value::String(simple_base64(s.as_bytes()))
            }
            _ => {
                return self.eval_atom(head, dot, vars, helper_chain, depth);
            }
        };

        Ok(EvalVal {
            val: res_val,
            value_origin: inherited_origin,
        })
    }

    fn eval_atom(
        &mut self,
        tok: &str,
        dot: &Value,
        vars: &mut DetMap<String, EvalVal>,
        helper_chain: &[FileSpan],
        depth: usize,
    ) -> Result<EvalVal, SkipReason> {
        let tok = tok.trim();
        if tok.starts_with('(') && tok.ends_with(')') {
            return self.eval_pipeline(&tok[1..tok.len() - 1], dot, vars, helper_chain, depth);
        }
        if (tok.starts_with('"') && tok.ends_with('"') && tok.len() >= 2)
            || (tok.starts_with('\'') && tok.ends_with('\'') && tok.len() >= 2)
        {
            return Ok(EvalVal {
                val: Value::String(tok[1..tok.len() - 1].to_string()),
                value_origin: None,
            });
        }
        if tok == "true" {
            return Ok(EvalVal {
                val: Value::Bool(true),
                value_origin: None,
            });
        }
        if tok == "false" {
            return Ok(EvalVal {
                val: Value::Bool(false),
                value_origin: None,
            });
        }
        if let Ok(n) = tok.parse::<i64>() {
            return Ok(EvalVal {
                val: Value::Number(n.into()),
                value_origin: None,
            });
        }
        if tok == "." {
            return Ok(EvalVal {
                val: dot.clone(),
                value_origin: None,
            });
        }
        if tok == "$" {
            return Ok(EvalVal {
                val: self.root.clone(),
                value_origin: None,
            });
        }
        if let Some(rest) = tok.strip_prefix("$.") {
            return Ok(self.lookup_path(self.root, rest));
        }
        if tok.starts_with('$') {
            if let Some((vname, rest)) = tok.split_once('.') {
                if let Some(ev) = vars.get(vname) {
                    let mut out = self.lookup_path(&ev.val, rest);
                    if out.value_origin.is_none() {
                        out.value_origin = ev.value_origin.clone();
                    }
                    return Ok(out);
                }
            } else if let Some(ev) = vars.get(tok) {
                return Ok(ev.clone());
            }
            return Ok(EvalVal {
                val: Value::Null,
                value_origin: None,
            });
        }
        if let Some(rest) = tok.strip_prefix('.') {
            return Ok(self.lookup_path(dot, rest));
        }

        Ok(EvalVal {
            val: Value::String(tok.to_string()),
            value_origin: None,
        })
    }

    fn lookup_path(&self, base: &Value, dotted: &str) -> EvalVal {
        let mut cur = base;
        for seg in dotted.split('.') {
            match cur {
                Value::Object(map) => {
                    if let Some(next) = map.get(seg) {
                        cur = next;
                    } else {
                        return EvalVal {
                            val: Value::Null,
                            value_origin: None,
                        };
                    }
                }
                _ => {
                    return EvalVal {
                        val: Value::Null,
                        value_origin: None,
                    };
                }
            }
        }
        let value_origin = dotted
            .strip_prefix("Values.")
            .and_then(|vpath| self.value_spans.get(vpath).copied())
            .map(|span| FileSpan {
                path: self.values_path.clone(),
                span,
            });
        EvalVal {
            val: cur.clone(),
            value_origin,
        }
    }
}

fn is_truthy(val: &Value) -> bool {
    match val {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_f64().is_some_and(|f| f != 0.0),
        Value::String(s) => !s.is_empty(),
        Value::Array(seq) => !seq.is_empty(),
        Value::Object(map) => !map.is_empty(),
    }
}

fn value_to_rendered_string(val: &Value) -> String {
    match val {
        Value::Null => String::new(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => n.to_string(),
        Value::String(s) => s.clone(),
        other => serde_saphyr::to_string(other)
            .unwrap_or_default()
            .trim_end()
            .to_string(),
    }
}

fn find_block_split(src: &str, start: usize) -> (&str, usize) {
    let mut cursor = start;
    let mut depth = 1usize;
    while let Some(open_rel) = src[cursor..].find("{{") {
        let act_start = cursor + open_rel;
        let Some(close_rel) = src[act_start + 2..].find("}}") else {
            break;
        };
        let act_end = act_start + 2 + close_rel + 2;
        let inner = src[act_start + 2..act_start + 2 + close_rel]
            .trim_start_matches('-')
            .trim_end_matches('-')
            .trim();
        if inner.starts_with("if ")
            || inner.starts_with("range ")
            || inner.starts_with("with ")
            || inner.starts_with("define ")
        {
            depth += 1;
        } else if inner == "end" {
            depth -= 1;
            if depth == 0 {
                return (&src[start..act_start], act_end);
            }
        }
        cursor = act_end;
    }
    (&src[start..], src.len())
}

#[allow(clippy::type_complexity)]
fn split_if_chain(src: &str, start: usize) -> (Vec<(Option<String>, usize, &str)>, usize) {
    let mut branches: Vec<(Option<String>, usize, &str)> = Vec::new();
    let mut cur_cond: Option<String> = None;
    let mut seg_start = start;
    let mut cursor = start;
    let mut depth = 1usize;

    while let Some(open_rel) = src[cursor..].find("{{") {
        let act_start = cursor + open_rel;
        let Some(close_rel) = src[act_start + 2..].find("}}") else {
            break;
        };
        let act_end = act_start + 2 + close_rel + 2;
        let inner = src[act_start + 2..act_start + 2 + close_rel]
            .trim_start_matches('-')
            .trim_end_matches('-')
            .trim();

        if inner.starts_with("if ")
            || inner.starts_with("range ")
            || inner.starts_with("with ")
            || inner.starts_with("define ")
        {
            depth += 1;
        } else if depth == 1 && inner == "else" {
            branches.push((cur_cond.take(), seg_start, &src[seg_start..act_start]));
            seg_start = act_end;
        } else if depth == 1
            && let Some(elif) = inner.strip_prefix("else if ")
        {
            branches.push((cur_cond.take(), seg_start, &src[seg_start..act_start]));
            cur_cond = Some(elif.trim().to_string());
            seg_start = act_end;
        } else if inner == "end" {
            depth -= 1;
            if depth == 0 {
                branches.push((cur_cond.take(), seg_start, &src[seg_start..act_start]));
                return (branches, act_end);
            }
        }
        cursor = act_end;
    }

    branches.push((cur_cond, seg_start, &src[seg_start..]));
    (branches, src.len())
}

fn parse_range_header(header: &str) -> (Option<&str>, Option<&str>, &str) {
    if let Some((lhs, rhs)) = header.split_once(":=") {
        let parts: Vec<&str> = lhs.split(',').map(str::trim).collect();
        if parts.len() == 2 {
            return (Some(parts[0]), Some(parts[1]), rhs.trim());
        }
        return (None, Some(parts[0]), rhs.trim());
    }
    (None, None, header.trim())
}

fn split_pipeline_stages(expr: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut start = 0usize;
    let mut depth = 0usize;
    let mut in_quote: Option<u8> = None;
    let mut escaped = false;
    let bytes = expr.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        if escaped {
            escaped = false;
            continue;
        }
        if let Some(q) = in_quote {
            if b == b'\\' {
                escaped = true;
            } else if b == q {
                in_quote = None;
            }
            continue;
        }
        match b {
            b'"' | b'\'' => in_quote = Some(b),
            b'(' => depth += 1,
            b')' => depth = depth.saturating_sub(1),
            b'|' if depth == 0 => {
                out.push(&expr[start..i]);
                start = i + 1;
            }
            _ => {}
        }
    }
    out.push(&expr[start..]);
    out
}

fn tokenize_command(cmd: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut depth = 0usize;
    let mut in_quote: Option<char> = None;
    let mut escaped = false;
    for ch in cmd.chars() {
        if escaped {
            escaped = false;
            cur.push(ch);
            continue;
        }
        if let Some(q) = in_quote {
            if ch == '\\' {
                escaped = true;
                cur.push(ch);
            } else {
                cur.push(ch);
                if ch == q {
                    in_quote = None;
                }
            }
            continue;
        }
        match ch {
            '"' | '\'' => {
                in_quote = Some(ch);
                cur.push(ch);
            }
            '(' => {
                depth += 1;
                cur.push(ch);
            }
            ')' => {
                depth = depth.saturating_sub(1);
                cur.push(ch);
            }
            c if c.is_whitespace() && depth == 0 => {
                if !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                }
            }
            _ => cur.push(ch),
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

fn simple_base64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in input.chunks(3) {
        let b0 = chunk[0];
        let b1 = *chunk.get(1).unwrap_or(&0);
        let b2 = *chunk.get(2).unwrap_or(&0);
        out.push(TABLE[(b0 >> 2) as usize] as char);
        out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(b2 & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}
