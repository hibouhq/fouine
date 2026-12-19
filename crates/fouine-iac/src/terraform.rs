#![forbid(unsafe_code)]

use fouine_core::{
    ContentDigest, DetMap, DetSet, DiagnosticCode, FileId, FuelCounter, FuelLimits, RepoPath,
    SuppressionPolicy, extract_suppressions,
};
use fouine_ir::{
    FileSpan, ImportScope, LanguageId, OriginSpan, ResourceEdge, ResourceNode, SourceSpan,
    SpanTable, UnitFacts,
};

/// Parses a `.tfvars` file into `var_name -> (value, SourceSpan)`.
/// Strips trailing HCL `#` or `//` inline comments outside double-quoted strings.
fn strip_hcl_inline_comment(s: &str) -> &str {
    let bytes = s.as_bytes();
    let mut quoted = false;
    let mut escaped = false;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if escaped {
            escaped = false;
            i += 1;
            continue;
        }
        if b == b'"' {
            quoted = !quoted;
            i += 1;
            continue;
        }
        if quoted {
            escaped = b == b'\\';
            i += 1;
            continue;
        }
        if b == b'#' || (b == b'/' && bytes.get(i + 1) == Some(&b'/')) {
            return &s[..i];
        }
        i += 1;
    }
    s
}

pub fn parse_tfvars(src: &str) -> DetMap<String, (String, SourceSpan)> {
    let mut out = DetMap::new();
    let mut offset = 0usize;
    for line in src.split_inclusive('\n') {
        let trimmed = strip_hcl_inline_comment(line).trim();
        if let Some((lhs, rhs)) = trimmed.split_once('=') {
            let key = lhs.trim().to_string();
            let val = rhs.trim().trim_matches('"').to_string();
            if !key.is_empty() {
                out.insert(
                    key,
                    (
                        val,
                        SourceSpan::new(
                            offset as u32,
                            (offset + line.len().saturating_sub(1)) as u32,
                        ),
                    ),
                );
            }
        }
        offset += line.len();
    }
    out
}

#[derive(Clone, Debug)]
struct TfModuleCall {
    caller_path: RepoPath,
    caller_dir: String,
    module_name: String,
    source: String,
    args: DetMap<String, (String, SourceSpan)>,
}

#[derive(Clone, Debug)]
struct TfModuleInfo {
    var_defaults: DetMap<String, (String, RepoPath, SourceSpan)>,
    locals: DetMap<String, (String, RepoPath, SourceSpan)>,
    outputs: DetMap<String, (String, RepoPath, SourceSpan)>,
    module_calls: Vec<TfModuleCall>,
    tf_files: Vec<RepoPath>,
}

/// Compositional Terraform / OpenTofu cross-module analyzer (`ADR-008 §3`).
/// Resolves local relative modules (`./modules/vpc`, `../vpc`) bottom-up and emits
/// `fouine.boundary.external_module_unresolved` for unvendored remote modules without
/// marking the calling `.tf` file skipped!
type TfVarMap = DetMap<String, (String, SourceSpan)>;
type TfVarsByDir = DetMap<String, Vec<(RepoPath, TfVarMap)>>;

pub fn analyze_terraform_workspace(
    files: &DetMap<RepoPath, String>,
    limits: FuelLimits,
    known_rule_ids: Option<&DetSet<String>>,
) -> Vec<UnitFacts> {
    let mut modules: DetMap<String, TfModuleInfo> = DetMap::new();
    let mut tfvars_by_dir: TfVarsByDir = DetMap::new();

    for (path, src) in files {
        let dir = path.parent().unwrap_or("").to_string();
        match path.extension() {
            Some("tf") => {
                let info = modules.entry(dir.clone()).or_insert_with(|| TfModuleInfo {
                    var_defaults: DetMap::new(),
                    locals: DetMap::new(),
                    outputs: DetMap::new(),
                    module_calls: Vec::new(),
                    tf_files: Vec::new(),
                });
                info.tf_files.push(path.clone());
                parse_tf_declarations(path, &dir, src, info);
            }
            Some("tfvars") => {
                tfvars_by_dir
                    .entry(dir)
                    .or_default()
                    .push((path.clone(), parse_tfvars(src)));
            }
            _ => {}
        }
    }

    if modules.is_empty() {
        return Vec::new();
    }

    // Build effective variable environments per module directory:
    // defaults + sibling `.tfvars` + caller `module` block arguments!
    let mut effective_vars: DetMap<String, DetMap<String, (String, FileSpan)>> = DetMap::new();
    for (dir, info) in &modules {
        let env = effective_vars.entry(dir.clone()).or_default();
        for (k, (v, p, s)) in &info.var_defaults {
            env.insert(
                k.clone(),
                (
                    v.clone(),
                    FileSpan {
                        path: p.clone(),
                        span: *s,
                    },
                ),
            );
        }
        for (k, (v, p, s)) in &info.locals {
            env.insert(
                format!("local.{k}"),
                (
                    v.clone(),
                    FileSpan {
                        path: p.clone(),
                        span: *s,
                    },
                ),
            );
        }
        if let Some(tfvars_list) = tfvars_by_dir.get(dir) {
            for (tv_path, tv_map) in tfvars_list {
                for (k, (v, s)) in tv_map {
                    env.insert(
                        k.clone(),
                        (
                            v.clone(),
                            FileSpan {
                                path: tv_path.clone(),
                                span: *s,
                            },
                        ),
                    );
                }
            }
        }
    }

    // Propagate caller `module` arguments into local relative child modules (`ADR-008 §3`)
    // with cycle detection, depth bound, and step budget.
    let mut boundary_notices_by_file: DetMap<RepoPath, Vec<(String, String)>> = DetMap::new();
    let mut step_fuel = FuelCounter::new(limits.max_expr_steps as u64);
    let snapshot_vars = effective_vars.clone();
    let module_dirs: Vec<String> = modules.keys().cloned().collect();
    for dir in &module_dirs {
        let mut visited = Vec::new();
        visited.push(dir.clone());
        propagate_module_args(
            dir,
            &modules,
            &snapshot_vars,
            &mut effective_vars,
            &mut boundary_notices_by_file,
            &mut visited,
            limits.max_expr_depth,
            &mut step_fuel,
        );
    }

    // Propagate child module outputs (`module.<name>.<out>`) back to callers.
    let mut output_updates: Vec<(String, String, (String, FileSpan))> = Vec::new();
    for (dir, info) in &modules {
        for call in &info.module_calls {
            if (call.source.starts_with("./") || call.source.starts_with("../"))
                && let Some(child_dir) = resolve_relative_dir(dir, &call.source)
                && let Some(child_info) = modules.get(&child_dir)
            {
                for (oname, (oval, opath, ospan)) in &child_info.outputs {
                    let key = format!("module.{}.{oname}", call.module_name);
                    output_updates.push((
                        dir.clone(),
                        key,
                        (
                            oval.clone(),
                            FileSpan {
                                path: opath.clone(),
                                span: *ospan,
                            },
                        ),
                    ));
                }
            }
        }
    }
    for (dir, key, val) in output_updates {
        effective_vars.entry(dir).or_default().insert(key, val);
    }

    // Evaluate resources in every `.tf` file with its resolved module variable environment.
    let mut out_units = Vec::new();
    let mut total_nodes = 0usize;
    for (dir, info) in &modules {
        let env = effective_vars.get(dir);
        for path in &info.tf_files {
            let src = files.get(path).map(String::as_str).unwrap_or("");
            let sup =
                extract_suppressions(src, known_rule_ids, SuppressionPolicy::RequireJustification);
            let mut unit = UnitFacts {
                file_id: FileId::from_path(path),
                path: path.clone(),
                language: LanguageId::Terraform,
                content_digest: ContentDigest::hash("fouine.src.v1", &[src.as_bytes()]),
                declarations: Vec::new(),
                imports: ImportScope::default(),
                callables: DetMap::new(),
                resources: Vec::new(),
                suppressions: sup.records,
                invalid_suppression_lines: sup
                    .invalid_notices
                    .into_iter()
                    .map(|n| (n.line, n.message))
                    .collect(),
                ast_findings: Vec::new(),
                spans: SpanTable::default(),
                skipped: None,
                boundary_notices: boundary_notices_by_file
                    .get(path)
                    .cloned()
                    .unwrap_or_default(),
            };

            let remaining_nodes = limits.max_graph_nodes.saturating_sub(total_nodes);
            evaluate_tf_resources(
                path,
                src,
                env,
                remaining_nodes,
                limits.max_expr_depth,
                &mut step_fuel,
                &mut unit,
            );
            total_nodes += unit.resources.len();
            unit.boundary_notices.sort();
            unit.boundary_notices.dedup();
            out_units.push(unit);
        }
    }

    annotate_terraform_companion_facts(&mut out_units);
    annotate_terraform_sg_attachments(&mut out_units);
    out_units
}

const TF_ABSENCE_ATTRS: &[&str] = &[
    "has_public_access_block",
    "has_encryption_config",
    "has_versioning",
];

fn is_tf_dynamic_expr(v: &str) -> bool {
    v.contains("${")
        || v.contains("var.")
        || v.contains("local.")
        || v.contains("module.")
        || v.contains("each.")
        || v.contains("count.")
        || v.contains("data.")
        || v.contains('[')
}

fn tf_literal_string(v: &str, resolved_from_var: bool) -> Option<&str> {
    let trimmed = v.trim();
    if trimmed.is_empty() || is_tf_dynamic_expr(trimmed) {
        return None;
    }
    if resolved_from_var {
        if trimmed.starts_with("aws_s3_bucket.") || trimmed == "null" {
            return None;
        }
        return Some(trimmed);
    }
    // In raw HCL, only double-quoted strings are string literals; unquoted identifiers
    // (e.g. `random_pet.b.id`, `aws_s3_bucket.app.arn`, `null`) are expressions/references.
    let unquoted = trimmed
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))?;
    (!unquoted.is_empty()).then_some(unquoted)
}

fn tf_bucket_ref_name(v: &str) -> Option<&str> {
    let trimmed = v.trim();
    let unquoted = trimmed
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .unwrap_or(trimmed);
    let inner = unquoted
        .strip_prefix("${")
        .and_then(|s| s.strip_suffix('}'))
        .unwrap_or(unquoted)
        .trim();
    let rest = inner.strip_prefix("aws_s3_bucket.")?;
    let (rname, attr) = rest.split_once('.')?;
    if !matches!(attr, "id" | "bucket")
        || rname.is_empty()
        || rname.contains('[')
        || rname.contains('*')
    {
        return None;
    }
    Some(rname)
}

fn is_tf_incompleteness_notice(id: &str) -> bool {
    id == DiagnosticCode::IncompleteTerraformBlock.as_str()
        || id == DiagnosticCode::ExternalModuleUnresolved.as_str()
        || id == DiagnosticCode::TerraformModuleCycle.as_str()
        || id == DiagnosticCode::ResourceBudgetExceeded.as_str()
        || id == DiagnosticCode::IncompletePolicyScope.as_str()
}

fn companion_kind_index(kind: &str) -> Option<usize> {
    match kind {
        "aws_s3_bucket_public_access_block" => Some(0),
        "aws_s3_bucket_server_side_encryption_configuration" => Some(1),
        "aws_s3_bucket_versioning" => Some(2),
        _ => None,
    }
}

fn companion_is_effective(kind_idx: usize, attrs: &DetMap<String, String>) -> bool {
    match kind_idx {
        0 => [
            "block_public_acls",
            "block_public_policy",
            "ignore_public_acls",
            "restrict_public_buckets",
        ]
        .iter()
        .all(|k| {
            attrs
                .get(*k)
                .is_some_and(|v| v.trim().trim_matches('"') == "true")
        }),
        1 => {
            let attr_ok = attrs
                .get("sse_algorithm")
                .is_some_and(|v| !v.trim().trim_matches('"').is_empty());
            let body_ok = attrs
                .get("raw_body")
                .is_some_and(|b| b.contains("sse_algorithm"));
            attr_ok || body_ok
        }
        2 => {
            let status_ok = attrs.get("status").is_some_and(|s| {
                s.contains("Enabled") && !s.contains("Disabled") && !s.contains("Suspended")
            });
            let body_ok = attrs.get("raw_body").is_some_and(|b| {
                b.contains("Enabled") && !b.contains("Disabled") && !b.contains("Suspended")
            });
            status_ok || body_ok
        }
        _ => false,
    }
}

/// Annotates Terraform `aws_s3_bucket` nodes with scoped companion presence/absence facts
/// (`has_public_access_block`, `has_encryption_config`, `has_versioning`) per module directory,
/// recording explicit `protects` edges on resolved companions while withholding negative absence
/// on incomplete modules, ambiguous identities, or dynamic bucket references.
pub fn annotate_terraform_companion_facts(units: &mut [UnitFacts]) {
    struct BucketInfo {
        unit_idx: usize,
        res_idx: usize,
        rname: String,
        literal_bucket: Option<String>,
        has_iter: bool,
        has_dynamic_bucket: bool,
    }

    struct CompanionInfo {
        unit_idx: usize,
        res_idx: usize,
        kind_idx: usize,
        raw_bucket: Option<String>,
        resolved_from_var: bool,
        effective: bool,
        pab_flags: [Option<bool>; 4],
    }

    let mut incomplete_modules: DetSet<String> = DetSet::new();
    let mut buckets_by_mod: DetMap<String, Vec<BucketInfo>> = DetMap::new();
    let mut companions_by_mod: DetMap<String, Vec<CompanionInfo>> = DetMap::new();

    for (u_idx, unit) in units.iter().enumerate() {
        if unit.language != LanguageId::Terraform {
            continue;
        }
        let mod_dir = unit.path.parent().unwrap_or("root").to_string();
        if unit.skipped.is_some()
            || unit
                .boundary_notices
                .iter()
                .any(|(id, _)| is_tf_incompleteness_notice(id))
        {
            incomplete_modules.insert(mod_dir.clone());
        }
        for (r_idx, res) in unit.resources.iter().enumerate() {
            let dep = res
                .deployment_unit
                .clone()
                .unwrap_or_else(|| mod_dir.clone());
            if res.kind == "aws_s3_bucket" {
                let raw_bucket = res.attributes.get("bucket").map(String::as_str);
                let resolved_from_var = res.attribute_origins.contains_key("bucket");
                let has_iter =
                    res.attributes.contains_key("count") || res.attributes.contains_key("for_each");
                let has_dynamic_bucket = raw_bucket.is_some_and(|v| {
                    is_tf_dynamic_expr(v) || tf_literal_string(v, resolved_from_var).is_none()
                });
                let literal_bucket = raw_bucket
                    .and_then(|v| tf_literal_string(v, resolved_from_var))
                    .map(String::from);
                buckets_by_mod.entry(dep).or_default().push(BucketInfo {
                    unit_idx: u_idx,
                    res_idx: r_idx,
                    rname: res.name.clone(),
                    literal_bucket,
                    has_iter,
                    has_dynamic_bucket,
                });
            } else if let Some(kind_idx) = companion_kind_index(&res.kind) {
                let raw_bucket = res.attributes.get("bucket").cloned();
                let resolved_from_var = res.attribute_origins.contains_key("bucket");
                let effective = companion_is_effective(kind_idx, &res.attributes);
                let pab_flags = if kind_idx == 0 {
                    [
                        res.attributes
                            .get("block_public_acls")
                            .map(|v| v.trim().trim_matches('"') == "true"),
                        res.attributes
                            .get("block_public_policy")
                            .map(|v| v.trim().trim_matches('"') == "true"),
                        res.attributes
                            .get("ignore_public_acls")
                            .map(|v| v.trim().trim_matches('"') == "true"),
                        res.attributes
                            .get("restrict_public_buckets")
                            .map(|v| v.trim().trim_matches('"') == "true"),
                    ]
                } else {
                    [None; 4]
                };
                companions_by_mod
                    .entry(dep)
                    .or_default()
                    .push(CompanionInfo {
                        unit_idx: u_idx,
                        res_idx: r_idx,
                        kind_idx,
                        raw_bucket,
                        resolved_from_var,
                        effective,
                        pab_flags,
                    });
            }
        }
    }

    let mut edges_to_add: Vec<(usize, usize, ResourceEdge)> = Vec::new();
    let mut dynamic_notice_units: DetSet<usize> = DetSet::new();

    for (mod_dir, buckets) in &buckets_by_mod {
        let mut by_rname: DetMap<&str, Vec<usize>> = DetMap::new();
        let mut by_literal: DetMap<&str, Vec<usize>> = DetMap::new();
        for (bi, b) in buckets.iter().enumerate() {
            by_rname.entry(b.rname.as_str()).or_default().push(bi);
            if let Some(ref lit) = b.literal_bucket {
                by_literal.entry(lit.as_str()).or_default().push(bi);
            }
        }
        let mut matched = vec![[false; 3]; buckets.len()];
        let mut matched_pab: Vec<Option<[Option<bool>; 4]>> = vec![None; buckets.len()];
        let mut ambiguous_buckets = vec![false; buckets.len()];
        for indices in by_literal.values() {
            if indices.len() > 1 {
                for &bi in indices {
                    ambiguous_buckets[bi] = true;
                }
            }
        }
        let mut dynamic_unresolved = [false; 3];

        if let Some(companions) = companions_by_mod.get(mod_dir) {
            for &CompanionInfo {
                unit_idx: u_idx,
                res_idx: r_idx,
                kind_idx,
                ref raw_bucket,
                resolved_from_var,
                effective,
                pab_flags,
            } in companions
            {
                let Some(raw) = raw_bucket.as_deref() else {
                    dynamic_unresolved[kind_idx] = true;
                    dynamic_notice_units.insert(u_idx);
                    continue;
                };
                if let Some(rname) = tf_bucket_ref_name(raw) {
                    if let Some(indices) = by_rname.get(rname)
                        && indices.len() == 1
                        && !buckets[indices[0]].has_iter
                    {
                        let bi = indices[0];
                        if effective {
                            matched[bi][kind_idx] = true;
                        }
                        if kind_idx == 0 {
                            matched_pab[bi] = Some(pab_flags);
                        }
                        edges_to_add.push((
                            u_idx,
                            r_idx,
                            ResourceEdge {
                                target_kind: "aws_s3_bucket".into(),
                                target_name: rname.to_string(),
                                target_namespace: None,
                                relation: "protects".into(),
                            },
                        ));
                    } else {
                        dynamic_unresolved[kind_idx] = true;
                        dynamic_notice_units.insert(u_idx);
                    }
                    continue;
                }
                if is_tf_dynamic_expr(raw) {
                    dynamic_unresolved[kind_idx] = true;
                    dynamic_notice_units.insert(u_idx);
                    continue;
                }
                if let Some(lit) = tf_literal_string(raw, resolved_from_var) {
                    if let Some(indices) = by_literal.get(lit) {
                        if indices.len() == 1 && !buckets[indices[0]].has_iter {
                            let bi = indices[0];
                            if effective {
                                matched[bi][kind_idx] = true;
                            }
                            edges_to_add.push((
                                u_idx,
                                r_idx,
                                ResourceEdge {
                                    target_kind: "aws_s3_bucket".into(),
                                    target_name: buckets[bi].rname.clone(),
                                    target_namespace: None,
                                    relation: "protects".into(),
                                },
                            ));
                        } else {
                            for &bi in indices {
                                ambiguous_buckets[bi] = true;
                            }
                        }
                    }
                } else {
                    dynamic_unresolved[kind_idx] = true;
                    dynamic_notice_units.insert(u_idx);
                }
            }
        }

        let mod_incomplete = incomplete_modules.contains(mod_dir);
        for (bi, b) in buckets.iter().enumerate() {
            let res = &mut units[b.unit_idx].resources[b.res_idx];
            if let Some(flags) = matched_pab[bi] {
                for (name, flag) in [
                    ("s3_block_public_acls", flags[0]),
                    ("s3_block_public_policy", flags[1]),
                    ("s3_ignore_public_acls", flags[2]),
                    ("s3_restrict_public_buckets", flags[3]),
                ] {
                    if let Some(v) = flag {
                        res.attributes.insert(name.into(), v.to_string());
                    }
                }
            }
            for (kind_idx, attr) in TF_ABSENCE_ATTRS.iter().enumerate() {
                if matched[bi][kind_idx] {
                    res.attributes.insert((*attr).into(), "true".into());
                } else if mod_incomplete
                    || dynamic_unresolved[kind_idx]
                    || ambiguous_buckets[bi]
                    || b.has_iter
                    || b.has_dynamic_bucket
                {
                    res.attributes.remove(*attr);
                } else {
                    res.attributes.insert((*attr).into(), "false".into());
                }
            }
        }
    }

    for (u_idx, r_idx, edge) in edges_to_add {
        let edges = &mut units[u_idx].resources[r_idx].edges;
        if !edges.contains(&edge) {
            edges.push(edge);
        }
    }
    for u_idx in dynamic_notice_units {
        units[u_idx].boundary_notices.push((
            DiagnosticCode::IncompletePolicyScope.as_str().into(),
            "Cannot establish Terraform companion absence with dynamic bucket reference".into(),
        ));
        units[u_idx].boundary_notices.sort();
        units[u_idx].boundary_notices.dedup();
    }
}

/// Links standalone Terraform security group rules (`aws_security_group_rule`,
/// `aws_vpc_security_group_ingress_rule`, `aws_vpc_security_group_egress_rule`) to
/// `aws_security_group` nodes within the same module directory (`ADR-021`).
pub fn annotate_terraform_sg_attachments(units: &mut [UnitFacts]) {
    let mut sg_index: DetMap<(String, String), (usize, usize)> = DetMap::new();
    for (u_idx, unit) in units.iter().enumerate() {
        if unit.language != LanguageId::Terraform {
            continue;
        }
        let mod_dir = unit.path.parent().unwrap_or("root").to_string();
        for (r_idx, res) in unit.resources.iter().enumerate() {
            if res.kind == "aws_security_group" {
                let dep = res
                    .deployment_unit
                    .clone()
                    .unwrap_or_else(|| mod_dir.clone());
                sg_index.insert((dep, res.name.clone()), (u_idx, r_idx));
            }
        }
    }

    let mut edges_to_add: Vec<(usize, usize, ResourceEdge)> = Vec::new();
    let mut open_sgs: DetSet<(usize, usize)> = DetSet::new();
    for (u_idx, unit) in units.iter().enumerate() {
        if unit.language != LanguageId::Terraform {
            continue;
        }
        let mod_dir = unit.path.parent().unwrap_or("root").to_string();
        for (r_idx, res) in unit.resources.iter().enumerate() {
            if !matches!(
                res.kind.as_str(),
                "aws_security_group_rule"
                    | "aws_vpc_security_group_ingress_rule"
                    | "aws_vpc_security_group_egress_rule"
            ) {
                continue;
            }
            let Some(sg_ref) = res.attributes.get("security_group_id") else {
                continue;
            };
            let trimmed = sg_ref.trim().trim_matches('"');
            let inner = trimmed
                .strip_prefix("${")
                .and_then(|s| s.strip_suffix('}'))
                .unwrap_or(trimmed);
            let Some(rest) = inner.strip_prefix("aws_security_group.") else {
                continue;
            };
            let Some((sg_name, attr)) = rest.split_once('.') else {
                continue;
            };
            if attr != "id" {
                continue;
            }
            let dep = res
                .deployment_unit
                .clone()
                .unwrap_or_else(|| mod_dir.clone());
            if let Some(&(sg_u, sg_r)) = sg_index.get(&(dep, sg_name.to_string())) {
                edges_to_add.push((
                    u_idx,
                    r_idx,
                    ResourceEdge {
                        target_kind: "aws_security_group".into(),
                        target_name: sg_name.to_string(),
                        target_namespace: None,
                        relation: "attaches_to_sg".into(),
                    },
                ));
                let is_ingress = res.kind == "aws_vpc_security_group_ingress_rule"
                    || res
                        .attributes
                        .get("type")
                        .is_some_and(|t| t.trim().trim_matches('"') == "ingress");
                let is_open_cidr = res
                    .attributes
                    .get("effective_cidr")
                    .or_else(|| res.attributes.get("cidr_ipv6"))
                    .is_some_and(|c| c.contains("0.0.0.0/0") || c.contains("::/0"));
                if is_ingress && is_open_cidr {
                    open_sgs.insert((sg_u, sg_r));
                }
            }
        }
    }
    for (u_idx, r_idx, edge) in edges_to_add {
        let edges = &mut units[u_idx].resources[r_idx].edges;
        if !edges.contains(&edge) {
            edges.push(edge);
        }
    }
    for (sg_u, sg_r) in open_sgs {
        units[sg_u].resources[sg_r]
            .attributes
            .insert("has_open_sg_attachment".into(), "true".into());
    }
}

/// Returns true if `src` looks like a `terraform show -json` / `tofu show -json` plan document.
pub fn looks_like_terraform_plan_json(src: &str) -> bool {
    src.contains("\"format_version\"") && src.contains("\"planned_values\"")
}

fn collect_sensitive_or_unknown_keys(
    val: &serde_json::Value,
    prefix: &str,
    out: &mut DetSet<String>,
) {
    match val {
        serde_json::Value::Bool(true) => {
            if prefix.is_empty() {
                out.insert("*".to_string());
            } else {
                out.insert(prefix.to_string());
            }
        }
        serde_json::Value::Object(map) => {
            for (k, v) in map {
                let next = if prefix.is_empty() {
                    k.clone()
                } else {
                    format!("{prefix}.{k}")
                };
                collect_sensitive_or_unknown_keys(v, &next, out);
            }
        }
        serde_json::Value::Array(arr) => {
            let next = if prefix.is_empty() {
                "*".to_string()
            } else {
                format!("{prefix}[]")
            };
            for item in arr {
                collect_sensitive_or_unknown_keys(item, &next, out);
            }
        }
        _ => {}
    }
}

/// Offline Terraform / OpenTofu Plan JSON scorer (`ADR-021`, Hibou `ADR-070`).
/// Keeps plan nodes distinct from HCL source (`source_kind = "terraform_plan_json"`),
/// redacts every key marked sensitive in `after_sensitive`, and omits keys marked unknown
/// in `after_unknown` while listing them in `unknown_attributes`.
pub fn analyze_terraform_plan_json(path: &RepoPath, src: &str, limits: FuelLimits) -> UnitFacts {
    let mut unit = UnitFacts {
        file_id: FileId::from_path(path),
        path: path.clone(),
        language: LanguageId::Terraform,
        content_digest: ContentDigest::hash("fouine.src.v1", &[src.as_bytes()]),
        declarations: Vec::new(),
        imports: ImportScope::default(),
        callables: DetMap::new(),
        resources: Vec::new(),
        suppressions: Vec::new(),
        invalid_suppression_lines: Vec::new(),
        ast_findings: Vec::new(),
        spans: SpanTable::default(),
        skipped: None,
        boundary_notices: Vec::new(),
    };

    let Ok(doc) = serde_json::from_str::<serde_json::Value>(src) else {
        unit.boundary_notices.push((
            DiagnosticCode::IncompleteTerraformBlock.as_str().into(),
            "Cannot parse Terraform plan JSON document".into(),
        ));
        return unit;
    };

    let mut sensitive_by_addr: DetMap<String, DetSet<String>> = DetMap::new();
    let mut unknown_by_addr: DetMap<String, DetSet<String>> = DetMap::new();
    if let Some(changes) = doc.get("resource_changes").and_then(|v| v.as_array()) {
        for ch in changes {
            let Some(addr) = ch.get("address").and_then(|v| v.as_str()) else {
                continue;
            };
            if let Some(sens) = ch.pointer("/change/after_sensitive") {
                let set = sensitive_by_addr.entry(addr.to_string()).or_default();
                collect_sensitive_or_unknown_keys(sens, "", set);
            }
            if let Some(unk) = ch.pointer("/change/after_unknown") {
                let set = unknown_by_addr.entry(addr.to_string()).or_default();
                collect_sensitive_or_unknown_keys(unk, "", set);
            }
        }
    }

    let dep_unit = format!("tfplan:{}", path.as_str());
    struct PlanWalkCtx<'a> {
        max_depth: usize,
        max_nodes: usize,
        dep_unit: &'a str,
        sens_map: &'a DetMap<String, DetSet<String>>,
        unk_map: &'a DetMap<String, DetSet<String>>,
    }
    fn walk_module(
        module: &serde_json::Value,
        depth: usize,
        ctx: &PlanWalkCtx<'_>,
        out: &mut UnitFacts,
    ) {
        if depth > ctx.max_depth {
            out.boundary_notices.push((
                DiagnosticCode::ResourceBudgetExceeded.as_str().into(),
                "Terraform plan JSON module depth exceeded max_expr_depth".into(),
            ));
            return;
        }
        if let Some(resources) = module.get("resources").and_then(|v| v.as_array()) {
            for r in resources {
                if out.resources.len() >= ctx.max_nodes {
                    out.boundary_notices.push((
                        DiagnosticCode::ResourceBudgetExceeded.as_str().into(),
                        "Terraform plan JSON node limit exceeded".into(),
                    ));
                    return;
                }
                let addr = r
                    .get("address")
                    .and_then(|v| v.as_str())
                    .unwrap_or("unknown");
                let rtype = r.get("type").and_then(|v| v.as_str()).unwrap_or("unknown");
                let rname = r.get("name").and_then(|v| v.as_str()).unwrap_or("unknown");
                let provider = r
                    .get("provider_name")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let sens = ctx.sens_map.get(addr);
                let unk = ctx.unk_map.get(addr);
                let mut attrs = DetMap::new();
                attrs.insert("source_kind".into(), "terraform_plan_json".into());
                if !provider.is_empty() {
                    attrs.insert("provider".into(), provider.to_string());
                }
                let mut redacted_any = false;
                let root_sensitive = sens.is_some_and(|s| s.contains("*"));
                let root_unknown = unk.is_some_and(|u| u.contains("*"));
                if let Some(values) = r.get("values").and_then(|v| v.as_object()) {
                    for (k, v) in values {
                        let dot_prefix = format!("{k}.");
                        let arr_prefix = format!("{k}[");
                        let is_sens = root_sensitive
                            || sens.is_some_and(|s| {
                                s.contains(k)
                                    || s.iter().any(|sk| {
                                        sk.starts_with(&dot_prefix) || sk.starts_with(&arr_prefix)
                                    })
                            });
                        if is_sens {
                            redacted_any = true;
                            continue;
                        }
                        if root_unknown
                            || unk.is_some_and(|u| {
                                u.contains(k)
                                    || u.iter().any(|uk| {
                                        uk.starts_with(&dot_prefix) || uk.starts_with(&arr_prefix)
                                    })
                            })
                        {
                            continue;
                        }
                        let rendered = match v {
                            serde_json::Value::String(s) => s.clone(),
                            serde_json::Value::Bool(b) => b.to_string(),
                            serde_json::Value::Number(n) => n.to_string(),
                            serde_json::Value::Null => continue,
                            other => other.to_string(),
                        };
                        attrs.insert(k.clone(), rendered);
                    }
                }
                if redacted_any {
                    attrs.insert("sensitive_redacted".into(), "true".into());
                }
                if let Some(u) = unk
                    && !u.is_empty()
                {
                    let list: Vec<&str> = u.iter().map(String::as_str).collect();
                    attrs.insert("unknown_attributes".into(), list.join(","));
                }
                if !root_unknown && !root_sensitive {
                    let key_unknown_or_sens = |k: &str| {
                        unk.is_some_and(|u| u.contains(k)) || sens.is_some_and(|s| s.contains(k))
                    };
                    match rtype {
                        "aws_sns_topic"
                            if !key_unknown_or_sens("kms_master_key_id")
                                && attrs
                                    .get("kms_master_key_id")
                                    .is_none_or(|v| v.trim().is_empty()) =>
                        {
                            attrs.insert("sns_encryption_disabled".into(), "true".into());
                        }
                        "aws_dynamodb_table"
                            if r.pointer("/values/server_side_encryption")
                                .and_then(serde_json::Value::as_array)
                                .is_some_and(|arr| {
                                    arr.iter().any(|item| {
                                        item.get("enabled").and_then(serde_json::Value::as_bool)
                                            == Some(false)
                                    })
                                }) =>
                        {
                            attrs.insert("dynamodb_encryption_disabled".into(), "true".into());
                        }
                        "google_kms_crypto_key"
                            if !key_unknown_or_sens("rotation_period")
                                && !matches!(
                                    attrs.get("purpose").map(String::as_str),
                                    Some("ASYMMETRIC_SIGN" | "ASYMMETRIC_DECRYPT" | "MAC")
                                )
                                && attrs
                                    .get("rotation_period")
                                    .is_none_or(|v| v.trim().is_empty()) =>
                        {
                            attrs.insert("kms_rotation_disabled".into(), "true".into());
                        }
                        _ => {}
                    }
                }
                out.resources.push(ResourceNode {
                    id: addr.to_string(),
                    kind: rtype.to_string(),
                    name: rname.to_string(),
                    namespace: None,
                    deployment_unit: Some(ctx.dep_unit.to_string()),
                    attributes: attrs,
                    attribute_origins: DetMap::new(),
                    labels: DetMap::new(),
                    edges: Vec::new(),
                    origin: None,
                });
            }
        }
        if let Some(children) = module.get("child_modules").and_then(|v| v.as_array()) {
            for child in children {
                walk_module(child, depth + 1, ctx, out);
            }
        }
    }

    if let Some(root_mod) = doc.pointer("/planned_values/root_module") {
        let ctx = PlanWalkCtx {
            max_depth: limits.max_expr_depth,
            max_nodes: limits.max_graph_nodes,
            dep_unit: &dep_unit,
            sens_map: &sensitive_by_addr,
            unk_map: &unknown_by_addr,
        };
        walk_module(root_mod, 0, &ctx, &mut unit);
    }
    unit.boundary_notices.sort();
    unit.boundary_notices.dedup();
    unit
}

/// Conservatively removes negative Terraform companion absence facts only for module
/// directories that could be affected by `skipped_paths` or `excluded_paths`, or globally
/// when `global_incomplete` is true.
pub fn invalidate_terraform_absence_for_inputs(
    units: &mut [UnitFacts],
    global_incomplete: bool,
    skipped_paths: &[&RepoPath],
    excluded_paths: &[String],
) {
    if global_incomplete {
        for unit in units.iter_mut() {
            if unit.language != LanguageId::Terraform {
                continue;
            }
            let mut had_false = false;
            for res in &mut unit.resources {
                for attr in TF_ABSENCE_ATTRS {
                    if res.attributes.get(*attr).is_some_and(|v| v == "false") {
                        had_false = true;
                    }
                    res.attributes.remove(*attr);
                }
            }
            if had_false {
                unit.boundary_notices.push((
                    DiagnosticCode::IncompletePolicyScope.as_str().into(),
                    "Cannot establish Terraform companion absence with restricted inputs".into(),
                ));
                unit.boundary_notices.sort();
                unit.boundary_notices.dedup();
            }
        }
        return;
    }

    let relevant_skips: Vec<&RepoPath> = skipped_paths
        .iter()
        .copied()
        .filter(|p| crate::is_terraform_path(p))
        .collect();
    if relevant_skips.is_empty() && excluded_paths.is_empty() {
        return;
    }

    for unit in units.iter_mut() {
        if unit.language != LanguageId::Terraform {
            continue;
        }
        for res in &mut unit.resources {
            let dep = res
                .deployment_unit
                .as_deref()
                .unwrap_or_else(|| unit.path.parent().unwrap_or("root"));
            let dir = if dep == "root" { "" } else { dep };
            let affected = relevant_skips
                .iter()
                .any(|p| p.parent().unwrap_or("root") == dep)
                || excluded_paths.iter().any(|g| {
                    fouine_core::glob_may_match_extensions_in_dir(
                        g,
                        dir,
                        false,
                        crate::TERRAFORM_EXTENSIONS,
                    )
                });
            if affected {
                for attr in TF_ABSENCE_ATTRS {
                    res.attributes.remove(*attr);
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn propagate_module_args(
    dir: &str,
    modules: &DetMap<String, TfModuleInfo>,
    snapshot_vars: &DetMap<String, DetMap<String, (String, FileSpan)>>,
    effective_vars: &mut DetMap<String, DetMap<String, (String, FileSpan)>>,
    notices: &mut DetMap<RepoPath, Vec<(String, String)>>,
    visited: &mut Vec<String>,
    max_depth: usize,
    step_fuel: &mut FuelCounter,
) {
    let Some(info) = modules.get(dir) else {
        return;
    };
    for call in &info.module_calls {
        if step_fuel.consume(1).is_err() {
            notices.entry(call.caller_path.clone()).or_default().push((
                DiagnosticCode::ResourceBudgetExceeded.as_str().to_string(),
                "Terraform expression step limit exceeded during module propagation".into(),
            ));
            return;
        }
        if call.source.starts_with("./") || call.source.starts_with("../") {
            let Some(child_dir) = resolve_relative_dir(&call.caller_dir, &call.source)
                .filter(|child| modules.contains_key(child))
            else {
                notices.entry(call.caller_path.clone()).or_default().push((
                    DiagnosticCode::ExternalModuleUnresolved.as_str().into(),
                    "Local Terraform module is outside the workspace or missing".into(),
                ));
                continue;
            };
            if visited.iter().any(|v| v == &child_dir) {
                notices.entry(call.caller_path.clone()).or_default().push((
                    DiagnosticCode::TerraformModuleCycle.as_str().to_string(),
                    format!(
                        "Cyclic local Terraform module reference `{}` -> `{child_dir}`",
                        call.module_name
                    ),
                ));
                continue;
            }
            if visited.len() > max_depth {
                notices.entry(call.caller_path.clone()).or_default().push((
                    DiagnosticCode::ResourceBudgetExceeded.as_str().to_string(),
                    format!(
                        "Terraform module depth exceeded max_expr_depth ({max_depth}) at `{}`",
                        call.module_name
                    ),
                ));
                continue;
            }
            let caller_env = effective_vars
                .get(&call.caller_dir)
                .or_else(|| snapshot_vars.get(&call.caller_dir))
                .cloned();
            let mut updates: Vec<(String, (String, FileSpan))> = Vec::new();
            for (arg_k, (raw_val, arg_span)) in &call.args {
                match resolve_tf_expr_bounded(raw_val, caller_env.as_ref(), max_depth, step_fuel) {
                    Ok(Some((resolved_val, origin_span))) => {
                        updates.push((arg_k.clone(), (resolved_val, origin_span)));
                    }
                    Ok(None) => {
                        updates.push((
                            arg_k.clone(),
                            (
                                raw_val.clone(),
                                FileSpan {
                                    path: call.caller_path.clone(),
                                    span: *arg_span,
                                },
                            ),
                        ));
                    }
                    Err(msg) => {
                        notices.entry(call.caller_path.clone()).or_default().push((
                            DiagnosticCode::ResourceBudgetExceeded.as_str().to_string(),
                            msg,
                        ));
                        updates.push((
                            arg_k.clone(),
                            (
                                raw_val.clone(),
                                FileSpan {
                                    path: call.caller_path.clone(),
                                    span: *arg_span,
                                },
                            ),
                        ));
                    }
                }
            }
            let child_env = effective_vars.entry(child_dir.clone()).or_default();
            for (k, v) in updates {
                child_env.insert(k, v);
            }
            visited.push(child_dir.clone());
            propagate_module_args(
                &child_dir,
                modules,
                snapshot_vars,
                effective_vars,
                notices,
                visited,
                max_depth,
                step_fuel,
            );
            visited.pop();
        } else {
            // Unvendored remote module: NEVER fetch over network; record structured boundary notice!
            notices
                .entry(call.caller_path.clone())
                .or_default()
                .push((
                    DiagnosticCode::ExternalModuleUnresolved.as_str().to_string(),
                    format!(
                        "Unvendored remote Terraform module `{}` cannot be inspected offline without .terraform/modules",
                        call.module_name
                    ),
                ));
        }
    }
}

fn resolve_relative_dir(base_dir: &str, rel: &str) -> Option<String> {
    let mut parts: Vec<&str> = if base_dir.is_empty() {
        Vec::new()
    } else {
        base_dir.split('/').collect()
    };
    for seg in rel.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            other => parts.push(other),
        }
    }
    Some(parts.join("/"))
}

fn resolve_tf_expr_bounded(
    raw: &str,
    env: Option<&DetMap<String, (String, FileSpan)>>,
    max_depth: usize,
    step_fuel: &mut FuelCounter,
) -> Result<Option<(String, FileSpan)>, String> {
    let Some(map) = env else {
        return Ok(None);
    };
    let mut cur = raw
        .trim()
        .trim_matches(|c| c == '[' || c == ']' || c == '"')
        .to_string();
    let mut seen: DetSet<String> = DetSet::new();
    let mut resolved: Option<(String, FileSpan)> = None;
    for _ in 0..max_depth.max(1) {
        if step_fuel.consume(1).is_err() {
            return Err("Terraform expression step limit exceeded".into());
        }
        let lookup_key = if let Some(vname) = cur.strip_prefix("var.") {
            vname.trim().to_string()
        } else if cur.starts_with("local.") || cur.starts_with("module.") {
            cur.clone()
        } else {
            return Ok(resolved);
        };
        if !seen.insert(lookup_key.clone()) {
            return Err(format!(
                "Cyclic Terraform expression reference involving `{lookup_key}`"
            ));
        }
        let Some((next_val, origin)) = map.get(&lookup_key) else {
            return Ok(resolved);
        };
        let next_trimmed = next_val
            .trim()
            .trim_matches(|c| c == '[' || c == ']' || c == '"')
            .to_string();
        resolved = Some((next_val.clone(), origin.clone()));
        if next_trimmed.starts_with("var.") || next_trimmed.starts_with("local.") {
            cur = next_trimmed;
        } else {
            return Ok(resolved);
        }
    }
    Err(format!(
        "Terraform expression depth exceeded max_expr_depth ({max_depth})"
    ))
}

fn parse_tf_declarations(path: &RepoPath, dir: &str, src: &str, info: &mut TfModuleInfo) {
    for HclBlock {
        block_kind,
        labels,
        body,
        span,
        closed,
    } in scan_hcl_blocks(src)
    {
        if !closed {
            continue;
        }
        if block_kind == "locals" {
            for line in body.lines() {
                if let Some((lhs, rhs)) = strip_hcl_inline_comment(line).trim().split_once('=') {
                    let k = lhs.trim();
                    let v = rhs.trim().trim_matches('"').to_string();
                    if !k.is_empty() {
                        info.locals.insert(k.to_string(), (v, path.clone(), span));
                    }
                }
            }
        } else if block_kind == "variable"
            && let Some(vname) = labels.first()
        {
            for line in body.lines() {
                if let Some((lhs, rhs)) = strip_hcl_inline_comment(line).trim().split_once('=')
                    && lhs.trim() == "default"
                {
                    let val = rhs.trim().trim_matches('"').to_string();
                    info.var_defaults
                        .insert(vname.clone(), (val, path.clone(), span));
                }
            }
        } else if block_kind == "output"
            && let Some(oname) = labels.first()
        {
            for line in body.lines() {
                if let Some((lhs, rhs)) = strip_hcl_inline_comment(line).trim().split_once('=')
                    && lhs.trim() == "value"
                {
                    let val = rhs.trim().trim_matches('"').to_string();
                    info.outputs
                        .insert(oname.clone(), (val, path.clone(), span));
                }
            }
        } else if block_kind == "module"
            && let Some(mname) = labels.first()
        {
            let mut source = String::new();
            let mut args = DetMap::new();
            let mut local_off = span.start_byte as usize;
            for line in body.split_inclusive('\n') {
                if let Some((lhs, rhs)) = strip_hcl_inline_comment(line).trim().split_once('=') {
                    let k = lhs.trim();
                    let v = rhs.trim().trim_matches('"').to_string();
                    if k == "source" {
                        source = v;
                    } else if !k.is_empty() {
                        args.insert(
                            k.to_string(),
                            (
                                v,
                                SourceSpan::new(
                                    local_off as u32,
                                    (local_off + line.len().saturating_sub(1)) as u32,
                                ),
                            ),
                        );
                    }
                }
                local_off += line.len();
            }
            if !source.is_empty() {
                info.module_calls.push(TfModuleCall {
                    caller_path: path.clone(),
                    caller_dir: dir.to_string(),
                    module_name: mname.clone(),
                    source,
                    args,
                });
            }
        }
    }
}

// Keep only simple, top-level declaration facts. Never store defaults, module
// inputs or the source URL in a finding. A nested object key is not a meta-argument.
fn declaration_facts(
    path: &RepoPath,
    kind: &str,
    label: &str,
    body: &str,
    span: SourceSpan,
) -> ResourceNode {
    let (kind, prefix) = match kind {
        "variable" => ("TerraformVariable", "var"),
        "module" => ("TerraformModule", "module"),
        _ => ("TerraformOutput", "output"),
    };
    let origin = |span| OriginSpan {
        template_span: FileSpan {
            path: path.clone(),
            span,
        },
        value_origin: None,
        helper_chain: Vec::new(),
    };
    let mut attributes = DetMap::new();
    let mut attribute_origins = DetMap::new();
    let mut offset = span.end_byte as usize - body.len() - 1;
    let mut depth = 0usize;
    for line in body.split_inclusive('\n') {
        let start = offset;
        offset += line.len();
        let mut quoted = false;
        let mut escaped = false;
        let mut end = line.len();
        let outer = depth == 0;
        for (i, b) in line.bytes().enumerate() {
            if escaped {
                escaped = false;
                continue;
            }
            if b == b'"' {
                quoted = !quoted;
                continue;
            }
            if quoted {
                escaped = b == b'\\';
                continue;
            }
            let rest = &line.as_bytes()[i..];
            if b == b'#' || rest.starts_with(b"//") {
                end = i;
                break;
            }
            if rest.starts_with(b"/*") || rest.starts_with(b"<<") {
                break;
            }
            match b {
                b'{' | b'[' | b'(' => depth += 1,
                b'}' | b']' | b')' => depth = depth.saturating_sub(1),
                _ => {}
            }
        }
        let text = &line[..end];
        if text.contains("/*") || text.contains("<<") {
            break;
        }
        if !outer || quoted {
            continue;
        }
        let Some((key, value)) = text.split_once('=') else {
            continue;
        };
        let (key, value) = (key.trim(), value.trim());
        if value.is_empty() || value.starts_with('=') {
            continue;
        }
        let fact = match (kind, key) {
            ("TerraformVariable", "type") => value,
            ("TerraformOutput", "value") if value.starts_with("\"${") && value.ends_with("}\"") => {
                value
            }
            ("TerraformModule", "count" | "for_each") => "present",
            _ => continue,
        };
        let pos = start + text.len() - text.trim_start().len();
        let attr_span = SourceSpan::new(pos as u32, (start + text.trim_end().len()) as u32);
        attributes.insert(key.to_owned(), fact.to_owned());
        attribute_origins.insert(key.to_owned(), origin(attr_span));
    }
    ResourceNode {
        id: format!("{prefix}.{label}"),
        kind: kind.into(),
        name: label.into(),
        namespace: None,
        deployment_unit: path.parent().map(str::to_string),
        attributes,
        attribute_origins,
        labels: DetMap::new(),
        edges: Vec::new(),
        origin: Some(origin(span)),
    }
}

fn evaluate_tf_resources(
    path: &RepoPath,
    src: &str,
    env: Option<&DetMap<String, (String, FileSpan)>>,
    remaining_nodes: usize,
    max_depth: usize,
    step_fuel: &mut FuelCounter,
    unit: &mut UnitFacts,
) {
    let mut emitted = 0usize;
    for HclBlock {
        block_kind,
        labels,
        body,
        span,
        closed,
    } in scan_hcl_blocks(src)
    {
        if !closed {
            unit.boundary_notices.push((
                DiagnosticCode::IncompleteTerraformBlock.as_str().into(),
                format!("Unclosed Terraform block at byte {}", span.start_byte),
            ));
            continue;
        }
        if matches!(block_kind, "module" | "variable" | "output") && labels.len() == 1 {
            if emitted >= remaining_nodes {
                unit.boundary_notices.push((
                    DiagnosticCode::ResourceBudgetExceeded.as_str().into(),
                    "Terraform graph node limit exceeded".into(),
                ));
                break;
            }
            unit.resources
                .push(declaration_facts(path, block_kind, &labels[0], body, span));
            emitted += 1;
            continue;
        }
        if block_kind != "resource" || labels.len() < 2 {
            continue;
        }
        if emitted >= remaining_nodes {
            unit.boundary_notices.push((
                DiagnosticCode::ResourceBudgetExceeded.as_str().into(),
                "Terraform graph node limit exceeded".into(),
            ));
            break;
        }
        let rtype = &labels[0];
        let rname = &labels[1];
        let mut attrs = DetMap::new();
        let mut attr_origins = DetMap::new();

        for line in body.lines() {
            if let Some((lhs, rhs)) = strip_hcl_inline_comment(line).trim().split_once('=') {
                let k = lhs.trim().to_string();
                let raw_v = rhs.trim().to_string();
                match resolve_tf_expr_bounded(&raw_v, env, max_depth, step_fuel) {
                    Ok(Some((resolved_v, orig_span))) => {
                        attrs.insert(k.clone(), resolved_v);
                        attr_origins.insert(
                            k,
                            OriginSpan {
                                template_span: FileSpan {
                                    path: path.clone(),
                                    span,
                                },
                                value_origin: Some(Box::new(orig_span)),
                                helper_chain: Vec::new(),
                            },
                        );
                    }
                    Ok(None) => {
                        attrs.insert(k, raw_v);
                    }
                    Err(msg) => {
                        unit.boundary_notices
                            .push((DiagnosticCode::ResourceBudgetExceeded.as_str().into(), msg));
                        attrs.insert(k, raw_v);
                    }
                }
            }
        }

        // Normalize multi-name CIDR attributes (`cidr_blocks` / `cidr_ipv4`) into `effective_cidr`
        // while preserving exact caller/tfvars/locals `OriginSpan` provenance.
        for cidr_key in ["cidr_blocks", "cidr_ipv4"] {
            if let Some(v) = attrs.get(cidr_key).cloned() {
                attrs.insert("effective_cidr".into(), v);
                if let Some(orig) = attr_origins.get(cidr_key).cloned() {
                    attr_origins.insert("effective_cidr".into(), orig);
                }
            }
        }
        if let Some(prov) = attrs.get("provider").cloned() {
            attrs.insert("provider_alias".into(), prov.trim_matches('"').to_string());
        }
        let instance_mode = if attrs.contains_key("for_each") {
            "for_each"
        } else if attrs.contains_key("count") {
            "count"
        } else {
            "single"
        };
        attrs.insert("instance_mode".into(), instance_mode.into());
        match rtype.as_str() {
            "aws_sns_topic"
                if attrs
                    .get("kms_master_key_id")
                    .is_none_or(|v| v.trim().trim_matches('"').is_empty()) =>
            {
                attrs.insert("sns_encryption_disabled".into(), "true".into());
            }
            "aws_dynamodb_table"
                if hcl_nested_block_bool(body, "server_side_encryption", "enabled")
                    == Some(false) =>
            {
                attrs.insert("dynamodb_encryption_disabled".into(), "true".into());
            }
            "google_kms_crypto_key" => {
                let purpose = attrs
                    .get("purpose")
                    .map(|s| s.trim().trim_matches('"'))
                    .unwrap_or("ENCRYPT_DECRYPT");
                if !matches!(purpose, "ASYMMETRIC_SIGN" | "ASYMMETRIC_DECRYPT" | "MAC")
                    && attrs
                        .get("rotation_period")
                        .is_none_or(|v| v.trim().trim_matches('"').is_empty())
                {
                    attrs.insert("kms_rotation_disabled".into(), "true".into());
                }
            }
            _ => {}
        }

        attrs.insert("raw_body".into(), body.to_string());

        unit.resources.push(ResourceNode {
            id: format!("{rtype}.{rname}"),
            kind: rtype.clone(),
            name: rname.clone(),
            namespace: None,
            deployment_unit: Some(path.parent().unwrap_or("root").to_string()),
            attributes: attrs,
            attribute_origins: attr_origins,
            labels: DetMap::new(),
            edges: Vec::<ResourceEdge>::new(),
            origin: Some(OriginSpan {
                template_span: FileSpan {
                    path: path.clone(),
                    span,
                },
                value_origin: None,
                helper_chain: Vec::new(),
            }),
        });
        emitted += 1;
    }
}

struct HclBlock<'a> {
    block_kind: &'a str,
    labels: Vec<String>,
    body: &'a str,
    span: SourceSpan,
    closed: bool,
}

/// Lightweight deterministic HCL2 top-level block scanner.
fn scan_hcl_blocks(src: &str) -> Vec<HclBlock<'_>> {
    let mut blocks = Vec::new();
    let bytes = src.as_bytes();
    let mut pos = 0usize;

    while pos < bytes.len() {
        // Find next line starting a top-level block keyword.
        let line_start = pos;
        let line_end = src[pos..]
            .find('\n')
            .map(|i| pos + i + 1)
            .unwrap_or(bytes.len());
        let line = src[line_start..line_end].trim();

        let matched_kw = [
            "resource ",
            "variable ",
            "module ",
            "data ",
            "output ",
            "locals ",
            "locals{",
        ]
        .into_iter()
        .find(|kw| line.starts_with(kw));

        if let Some(kw) = matched_kw
            && let Some(brace_rel) = src[line_start..line_end].find('{')
        {
            let block_kind = kw.trim_end_matches('{').trim();
            let header = &src[line_start..line_start + brace_rel];
            let labels = extract_quoted_strings(header);
            let body_start = line_start + brace_rel + 1;

            let mut depth = 1usize;
            let mut i = body_start;
            let mut in_str = false;
            let mut escaped = false;
            while i < bytes.len() && depth > 0 {
                let b = bytes[i];
                if escaped {
                    escaped = false;
                    i += 1;
                    continue;
                }
                if !in_str && (b == b'#' || bytes[i..].starts_with(b"//")) {
                    i += src[i..].find('\n').unwrap_or(bytes.len() - i);
                    continue;
                }
                if !in_str && bytes[i..].starts_with(b"/*") {
                    i = src[i + 2..].find("*/").map_or(bytes.len(), |n| i + n + 4);
                    continue;
                }
                match b {
                    b'\\' if in_str => escaped = true,
                    b'"' => in_str = !in_str,
                    b'{' if !in_str => depth += 1,
                    b'}' if !in_str => depth -= 1,
                    _ => {}
                }
                i += 1;
            }
            // Only strip the closing `}` (1 ASCII byte) if it actually matched (`depth == 0`);
            // otherwise keep `bytes.len()` so unclosed blocks ending in multibyte UTF-8 never panic!
            let body_end = if depth == 0 {
                i.saturating_sub(1)
            } else {
                bytes.len()
            };
            blocks.push(HclBlock {
                block_kind,
                labels,
                body: &src[body_start..body_end],
                span: SourceSpan::new(line_start as u32, i as u32),
                closed: depth == 0,
            });
            pos = i;
            continue;
        }
        pos = line_end;
    }

    blocks
}

/// Scans `body` for a top-level nested `<block_name> { ... }` block and extracts a boolean field.
fn hcl_nested_block_bool(body: &str, block_name: &str, field: &str) -> Option<bool> {
    let mut in_target = false;
    let mut depth = 0usize;
    for raw in body.lines() {
        let line = strip_hcl_inline_comment(raw).trim();
        if !in_target {
            if let Some(rest) = line.strip_prefix(block_name)
                && rest.trim_start().starts_with('{')
            {
                in_target = true;
                depth = rest
                    .matches('{')
                    .count()
                    .saturating_sub(rest.matches('}').count());
                if depth == 0 {
                    // Single-line block: e.g. `server_side_encryption { enabled = false }`
                    if let Some(inner) = rest
                        .trim_start()
                        .strip_prefix('{')
                        .and_then(|s| s.strip_suffix('}'))
                        && let Some((lhs, rhs)) = inner.split_once('=')
                        && lhs.trim() == field
                    {
                        return match rhs.trim() {
                            "true" => Some(true),
                            "false" => Some(false),
                            _ => None,
                        };
                    }
                    in_target = false;
                }
            }
            continue;
        }
        if depth == 1
            && let Some((lhs, rhs)) = line.split_once('=')
            && lhs.trim() == field
        {
            return match rhs.trim() {
                "true" => Some(true),
                "false" => Some(false),
                _ => None,
            };
        }
        depth = depth
            .saturating_add(line.matches('{').count())
            .saturating_sub(line.matches('}').count());
        if depth == 0 {
            in_target = false;
        }
    }
    None
}

fn extract_quoted_strings(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = s;
    while let Some(start) = rest.find('"') {
        rest = &rest[start + 1..];
        let Some(end) = rest.find('"') else { break };
        out.push(rest[..end].to_string());
        rest = &rest[end + 1..];
    }
    out
}
