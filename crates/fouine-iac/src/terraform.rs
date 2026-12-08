#![forbid(unsafe_code)]

use fouine_core::{
    ContentDigest, DetMap, DetSet, DiagnosticCode, FileId, FuelLimits, RepoPath, SuppressionPolicy,
    extract_suppressions,
};
use fouine_ir::{
    AstFindingCandidate, FileSpan, ImportScope, LanguageId, OriginSpan, ResourceEdge, ResourceNode,
    SourceSpan, SpanTable, UnitFacts,
};

/// Parses a `.tfvars` file into `var_name -> (value, SourceSpan)`.
pub fn parse_tfvars(src: &str) -> DetMap<String, (String, SourceSpan)> {
    let mut out = DetMap::new();
    let mut offset = 0usize;
    for line in src.split_inclusive('\n') {
        let trimmed = line.trim();
        if !trimmed.starts_with('#')
            && !trimmed.starts_with("//")
            && let Some((lhs, rhs)) = trimmed.split_once('=')
        {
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
    _limits: FuelLimits,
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

    // Propagate caller `module` arguments into local relative child modules (`ADR-008 §3`).
    let mut boundary_notices_by_file: DetMap<RepoPath, Vec<(String, String)>> = DetMap::new();
    let snapshot_vars = effective_vars.clone();
    for info in modules.values() {
        for call in &info.module_calls {
            if call.source.starts_with("./") || call.source.starts_with("../") {
                if let Some(child_dir) = resolve_relative_dir(&call.caller_dir, &call.source)
                    && modules.contains_key(&child_dir)
                {
                    let child_env = effective_vars.entry(child_dir).or_default();
                    for (arg_k, (raw_val, arg_span)) in &call.args {
                        let (resolved_val, origin_span) =
                            resolve_tf_expr(raw_val, snapshot_vars.get(&call.caller_dir))
                                .unwrap_or_else(|| {
                                    (
                                        raw_val.clone(),
                                        FileSpan {
                                            path: call.caller_path.clone(),
                                            span: *arg_span,
                                        },
                                    )
                                });
                        child_env.insert(arg_k.clone(), (resolved_val, origin_span));
                    }
                }
            } else {
                // Unvendored remote module: NEVER fetch over network; record structured boundary notice!
                boundary_notices_by_file
                    .entry(call.caller_path.clone())
                    .or_default()
                    .push((
                        DiagnosticCode::ExternalModuleUnresolved.as_str().to_string(),
                        format!(
                            "Unvendored remote Terraform module `{}` (source `{}`) cannot be inspected offline without .terraform/modules",
                            call.module_name, call.source
                        ),
                    ));
            }
        }
    }

    // Evaluate resources in every `.tf` file with its resolved module variable environment.
    let mut out_units = Vec::new();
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

            evaluate_tf_resources(path, src, env, &mut unit);
            out_units.push(unit);
        }
    }

    out_units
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

fn resolve_tf_expr(
    raw: &str,
    env: Option<&DetMap<String, (String, FileSpan)>>,
) -> Option<(String, FileSpan)> {
    let trimmed = raw
        .trim()
        .trim_matches(|c| c == '[' || c == ']' || c == '"');
    let map = env?;
    if let Some(vname) = trimmed.strip_prefix("var.")
        && let Some(found) = map.get(vname.trim())
    {
        return Some(found.clone());
    }
    if trimmed.starts_with("local.")
        && let Some(found) = map.get(trimmed)
    {
        return Some(found.clone());
    }
    None
}

fn parse_tf_declarations(path: &RepoPath, dir: &str, src: &str, info: &mut TfModuleInfo) {
    for (block_kind, labels, body, span) in scan_hcl_blocks(src) {
        if block_kind == "locals" {
            for line in body.lines() {
                if let Some((lhs, rhs)) = line.trim().split_once('=') {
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
                if let Some((lhs, rhs)) = line.trim().split_once('=')
                    && lhs.trim() == "default"
                {
                    let val = rhs.trim().trim_matches('"').to_string();
                    info.var_defaults
                        .insert(vname.clone(), (val, path.clone(), span));
                }
            }
        } else if block_kind == "module"
            && let Some(mname) = labels.first()
        {
            let mut source = String::new();
            let mut args = DetMap::new();
            let mut local_off = span.start_byte as usize;
            for line in body.split_inclusive('\n') {
                if let Some((lhs, rhs)) = line.trim().split_once('=') {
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

fn evaluate_tf_resources(
    path: &RepoPath,
    src: &str,
    env: Option<&DetMap<String, (String, FileSpan)>>,
    unit: &mut UnitFacts,
) {
    for (block_kind, labels, body, span) in scan_hcl_blocks(src) {
        if block_kind != "resource" || labels.len() < 2 {
            continue;
        }
        let rtype = &labels[0];
        let rname = &labels[1];
        let mut attrs = DetMap::new();

        for line in body.lines() {
            if let Some((lhs, rhs)) = line.trim().split_once('=') {
                attrs.insert(lhs.trim().to_string(), rhs.trim().to_string());
            }
        }

        unit.resources.push(ResourceNode {
            id: format!("{rtype}.{rname}"),
            kind: rtype.clone(),
            name: rname.clone(),
            namespace: None,
            deployment_unit: Some(path.parent().unwrap_or("root").to_string()),
            attributes: attrs.clone(),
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

        // FH001: open security group ingress `0.0.0.0/0` (direct or via `var.*` from caller module!)
        if matches!(
            rtype.as_str(),
            "aws_security_group"
                | "aws_security_group_rule"
                | "aws_vpc_security_group_ingress_rule"
        ) {
            for (k, raw_v) in &attrs {
                if k == "cidr_blocks" || k == "cidr_ipv4" {
                    let resolved = resolve_tf_expr(raw_v, env);
                    let (effective, val_origin) = match resolved {
                        Some((v, orig)) => (v, Some(Box::new(orig))),
                        None => (raw_v.clone(), None),
                    };
                    if effective.contains("0.0.0.0/0") {
                        unit.ast_findings.push(AstFindingCandidate {
                            rule_id: "FH001".into(),
                            message: format!(
                                "Terraform resource `{rtype}.{rname}` allows unrestricted 0.0.0.0/0 ingress (CWE-284)."
                            ),
                            callable_qname: format!("{rtype}.{rname}"),
                            span,
                            normalized_match: format!("tf:sg:0.0.0.0/0:{rtype}:{rname}"),
                            origin: Some(OriginSpan {
                                template_span: FileSpan {
                                    path: path.clone(),
                                    span,
                                },
                                value_origin: val_origin,
                                helper_chain: Vec::new(),
                            }),
                        });
                    }
                }
            }
        }

        // FH002: public S3 bucket ACL
        if matches!(rtype.as_str(), "aws_s3_bucket" | "aws_s3_bucket_acl")
            && let Some(raw_acl) = attrs.get("acl")
        {
            let resolved = resolve_tf_expr(raw_acl, env);
            let (effective, val_origin) = match resolved {
                Some((v, orig)) => (v, Some(Box::new(orig))),
                None => (raw_acl.clone(), None),
            };
            if effective.contains("public-read") || effective.contains("public-read-write") {
                unit.ast_findings.push(AstFindingCandidate {
                    rule_id: "FH002".into(),
                    message: format!(
                        "Terraform S3 resource `{rtype}.{rname}` uses public ACL `{effective}` (CWE-732)."
                    ),
                    callable_qname: format!("{rtype}.{rname}"),
                    span,
                    normalized_match: format!("tf:s3:public:{rtype}:{rname}"),
                    origin: Some(OriginSpan {
                        template_span: FileSpan {
                            path: path.clone(),
                            span,
                        },
                        value_origin: val_origin,
                        helper_chain: Vec::new(),
                    }),
                });
            }
        }

        // FH003: wildcard IAM policy
        if matches!(
            rtype.as_str(),
            "aws_iam_policy" | "aws_iam_role_policy" | "aws_iam_user_policy"
        ) && body.contains("\"*\"")
            && (body.contains("Action") || body.contains("actions"))
        {
            unit.ast_findings.push(AstFindingCandidate {
                rule_id: "FH003".into(),
                message: format!(
                    "Terraform IAM policy `{rtype}.{rname}` grants wildcard '*' permissions (CWE-269)."
                ),
                callable_qname: format!("{rtype}.{rname}"),
                span,
                normalized_match: format!("tf:iam:wildcard:{rtype}:{rname}"),
                origin: Some(OriginSpan {
                    template_span: FileSpan {
                        path: path.clone(),
                        span,
                    },
                    value_origin: None,
                    helper_chain: Vec::new(),
                }),
            });
        }
    }
}

/// Lightweight deterministic HCL2 top-level block scanner.
fn scan_hcl_blocks(src: &str) -> Vec<(String, Vec<String>, String, SourceSpan)> {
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
            && let Some(brace_rel) = src[line_start..].find('{')
        {
            let block_kind = kw.trim_end_matches('{').trim().to_string();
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
            blocks.push((
                block_kind,
                labels,
                src[body_start..body_end].to_string(),
                SourceSpan::new(line_start as u32, i as u32),
            ));
            pos = i;
            continue;
        }
        pos = line_end;
    }

    blocks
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
