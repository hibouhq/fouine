#![forbid(unsafe_code)]

use serde_json::Value;

use fouine_core::{
    ContentDigest, DetMap, DetSet, DiagnosticCode, FileId, FuelLimits, RepoPath, SuppressionPolicy,
    extract_suppressions,
};
use fouine_ir::{
    FileSpan, ImportScope, LanguageId, OriginSpan, ResourceEdge, ResourceNode, SourceSpan,
    SpanTable, UnitFacts,
};

fn empty_iac_unit(
    path: &RepoPath,
    src: &str,
    language: LanguageId,
    known_rule_ids: Option<&DetSet<String>>,
) -> UnitFacts {
    let sup = extract_suppressions(src, known_rule_ids, SuppressionPolicy::RequireJustification);
    UnitFacts {
        file_id: FileId::from_path(path),
        path: path.clone(),
        language,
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
        boundary_notices: Vec::new(),
    }
}

fn origin_for_needle(path: &RepoPath, src: &str, needle: &str) -> OriginSpan {
    let start = src.find(needle).unwrap_or(0) as u32;
    let end = start + needle.len() as u32;
    OriginSpan {
        template_span: FileSpan {
            path: path.clone(),
            span: SourceSpan::new(start, end),
        },
        value_origin: None,
        helper_chain: Vec::new(),
    }
}

fn origin_for_cfn_logical_id(path: &RepoPath, src: &str, logical_id: &str) -> OriginSpan {
    let yaml_pat = format!("\n  {logical_id}:");
    let json_pat = format!("\"{logical_id}\"");
    let start = src
        .find(&yaml_pat)
        .map(|i| i + 3)
        .or_else(|| src.find(&json_pat).map(|i| i + 1))
        .or_else(|| src.find(logical_id))
        .unwrap_or(0) as u32;
    let end = start + logical_id.len() as u32;
    OriginSpan {
        template_span: FileSpan {
            path: path.clone(),
            span: SourceSpan::new(start, end),
        },
        value_origin: None,
        helper_chain: Vec::new(),
    }
}

fn compute_line_starts(src: &str) -> Vec<usize> {
    let mut line_starts = vec![0usize];
    for (idx, b) in src.bytes().enumerate() {
        if b == b'\n' {
            line_starts.push(idx + 1);
        }
    }
    line_starts
}

fn line_byte_span(
    line_starts: &[usize],
    src_len: usize,
    start_line_1: usize,
    end_line_1: usize,
) -> SourceSpan {
    let start = line_starts
        .get(start_line_1.saturating_sub(1))
        .copied()
        .unwrap_or(0);
    let end = if end_line_1 < line_starts.len() {
        line_starts[end_line_1].saturating_sub(1).max(start)
    } else {
        src_len
    };
    SourceSpan::new(start as u32, end as u32)
}

fn escape_cfn_dq(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

/// Detects AWS CloudFormation / SAM templates without misclassifying Kubernetes manifests.
pub fn looks_like_cloudformation(src: &str) -> bool {
    if src.contains("apiVersion:") && src.contains("kind:") {
        return false;
    }
    if src.contains("AWSTemplateFormatVersion")
        || src.contains("AWS::Serverless-2016-10-31")
        || src.contains("AWS::Serverless::")
    {
        return true;
    }
    (src.contains("Resources:") || src.contains("\"Resources\""))
        && (src.contains("AWS::") || src.contains("Type: Custom::"))
}

/// Normalizes CloudFormation short YAML tags (`!Ref`, `!Sub`, `!GetAtt`, `!Equals`, `!Not`, `!And`, `!Or`)
/// into their canonical JSON intrinsic forms (`{"Ref": ...}`, `{"Fn::Sub": ...}`, etc.) so `serde_saphyr`
/// preserves them as inspectable values.
fn is_yaml_block_scalar_header(raw_rhs: &str) -> bool {
    let trimmed = raw_rhs.trim();
    // Strip trailing YAML comment only when separated by whitespace (`| # note`, `|-2 # comment`).
    let header = match trimmed.find('#') {
        Some(idx) if idx > 0 && trimmed.as_bytes()[idx - 1].is_ascii_whitespace() => {
            trimmed[..idx].trim_end()
        }
        Some(0) => return false,
        _ => trimmed,
    };
    let mut chars = header.chars();
    let Some(style) = chars.next() else {
        return false;
    };
    if style != '|' && style != '>' {
        return false;
    }
    let mut seen_chomp = false;
    let mut seen_indent = false;
    for ch in chars {
        match ch {
            '+' | '-' if !seen_chomp => seen_chomp = true,
            '1'..='9' if !seen_indent => seen_indent = true,
            _ => return false,
        }
    }
    true
}

fn normalize_cfn_yaml_tags(src: &str) -> String {
    let mut out = String::with_capacity(src.len() + 64);
    let mut block_scalar_indent: Option<usize> = None;
    for line in src.lines() {
        let trimmed = line.trim_start();
        let indent = line.len() - trimmed.len();
        if let Some(hdr_indent) = block_scalar_indent {
            if trimmed.is_empty() || indent > hdr_indent {
                out.push_str(line);
                out.push('\n');
                continue;
            }
            block_scalar_indent = None;
        }
        if trimmed.starts_with('#') {
            out.push_str(line);
            out.push('\n');
            continue;
        }
        if let Some((lhs, rhs)) = line.split_once(':') {
            let rhs_trim = rhs.trim();
            if is_yaml_block_scalar_header(rhs_trim) {
                block_scalar_indent = Some(indent);
                out.push_str(line);
                out.push('\n');
                continue;
            }
            if let Some(rest) = rhs_trim.strip_prefix("!Ref ") {
                let target = escape_cfn_dq(rest.trim().trim_matches('"').trim_matches('\''));
                out.push_str(&format!("{lhs}: {{ Ref: \"{target}\" }}\n"));
                continue;
            }
            if let Some(rest) = rhs_trim.strip_prefix("!Sub ") {
                let target = rest.trim().trim_matches('"').trim_matches('\'');
                let escaped = escape_cfn_dq(target);
                out.push_str(&format!("{lhs}: {{ \"Fn::Sub\": \"{escaped}\" }}\n"));
                continue;
            }
            if let Some(rest) = rhs_trim.strip_prefix("!GetAtt ") {
                let target = rest.trim().trim_matches('"').trim_matches('\'');
                if let Some((res, attr)) = target.split_once('.') {
                    let res_esc = escape_cfn_dq(res);
                    let attr_esc = escape_cfn_dq(attr);
                    out.push_str(&format!(
                        "{lhs}: {{ \"Fn::GetAtt\": [\"{res_esc}\", \"{attr_esc}\"] }}\n"
                    ));
                    continue;
                }
            }
            if let Some(rest) = rhs_trim.strip_prefix("!Equals ") {
                let normalized_rest = rewrite_inline_cfn_refs(rest);
                out.push_str(&format!("{lhs}: {{ \"Fn::Equals\": {normalized_rest} }}\n"));
                continue;
            }
            if let Some(rest) = rhs_trim.strip_prefix("!Not ") {
                let normalized_rest = rewrite_inline_cfn_refs(rest);
                out.push_str(&format!("{lhs}: {{ \"Fn::Not\": {normalized_rest} }}\n"));
                continue;
            }
            if let Some(rest) = rhs_trim.strip_prefix("!And ") {
                let normalized_rest = rewrite_inline_cfn_refs(rest);
                out.push_str(&format!("{lhs}: {{ \"Fn::And\": {normalized_rest} }}\n"));
                continue;
            }
            if let Some(rest) = rhs_trim.strip_prefix("!Or ") {
                let normalized_rest = rewrite_inline_cfn_refs(rest);
                out.push_str(&format!("{lhs}: {{ \"Fn::Or\": {normalized_rest} }}\n"));
                continue;
            }
        }
        if let Some(rest) = trimmed.strip_prefix("- !Ref ") {
            let indent = &line[..line.len() - trimmed.len()];
            let target = escape_cfn_dq(rest.trim().trim_matches('"').trim_matches('\''));
            out.push_str(&format!("{indent}- {{ Ref: \"{target}\" }}\n"));
            continue;
        }
        out.push_str(line);
        out.push('\n');
    }
    out
}

fn rewrite_inline_cfn_refs(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 16);
    let mut rest = s;
    while let Some(pos) = rest.find("!Ref ") {
        out.push_str(&rest[..pos]);
        let after = &rest[pos + "!Ref ".len()..];
        let end = after
            .find([',', ']', '}', ' ', '\t'])
            .unwrap_or(after.len());
        let ident = escape_cfn_dq(after[..end].trim_matches('"').trim_matches('\''));
        out.push_str(&format!("{{ Ref: \"{ident}\" }}"));
        rest = &after[end..];
    }
    out.push_str(rest);
    out
}

fn eval_cfn_value(
    val: &Value,
    params: &DetMap<String, String>,
    unknowns: &mut Vec<String>,
    field_path: &str,
) -> Option<String> {
    match val {
        Value::String(s) => Some(s.clone()),
        Value::Bool(b) => Some(b.to_string()),
        Value::Number(n) => Some(n.to_string()),
        Value::Object(map) => {
            if let Some(r) = map.get("Ref").and_then(Value::as_str) {
                if let Some(def) = params.get(r) {
                    return Some(def.clone());
                }
                unknowns.push(format!("{field_path}:Ref({r})"));
                return None;
            }
            if let Some(sub) = map.get("Fn::Sub") {
                if let Some(tpl) = sub.as_str() {
                    const MAX_SUB_STEPS: usize = 64;
                    const MAX_SUB_BYTES: usize = 64 * 1024;
                    let mut rendered = tpl.to_string();
                    let mut unresolved = false;
                    let mut cursor = 0usize;
                    let mut steps = 0usize;
                    while let Some(rel) = rendered[cursor..].find("${") {
                        steps += 1;
                        if steps > MAX_SUB_STEPS || rendered.len() > MAX_SUB_BYTES {
                            unresolved = true;
                            unknowns.push(format!("{field_path}:Fn::Sub(limit)"));
                            break;
                        }
                        let start = cursor + rel;
                        let Some(end_rel) = rendered[start + 2..].find('}') else {
                            break;
                        };
                        let end = start + 2 + end_rel;
                        let key = rendered[start + 2..end].to_string();
                        if let Some(def) = params.get(&key) {
                            if rendered.len().saturating_add(def.len()) > MAX_SUB_BYTES {
                                unresolved = true;
                                unknowns.push(format!("{field_path}:Fn::Sub(size_limit)"));
                                break;
                            }
                            rendered.replace_range(start..=end, def);
                            cursor = start + def.len();
                        } else {
                            unresolved = true;
                            unknowns.push(format!("{field_path}:Fn::Sub({key})"));
                            cursor = end + 1;
                        }
                    }
                    if unresolved {
                        return None;
                    }
                    return Some(rendered);
                }
                unknowns.push(format!("{field_path}:Fn::Sub"));
                return None;
            }
            if let Some(get_att) = map.get("Fn::GetAtt") {
                if let Some(arr) = get_att.as_array()
                    && arr.len() == 2
                    && let (Some(res), Some(attr)) = (arr[0].as_str(), arr[1].as_str())
                {
                    return Some(format!("getatt:{res}.{attr}"));
                }
                unknowns.push(format!("{field_path}:Fn::GetAtt"));
                return None;
            }
            unknowns.push(field_path.to_string());
            None
        }
        _ => None,
    }
}

fn eval_cfn_condition(
    val: &Value,
    params: &DetMap<String, String>,
    depth: usize,
    max_depth: usize,
) -> Option<bool> {
    if depth > max_depth {
        return None;
    }
    let obj = val.as_object()?;
    if let Some(eq) = obj.get("Fn::Equals").and_then(Value::as_array) {
        if eq.len() != 2 {
            return None;
        }
        let mut dummy = Vec::new();
        let a = eval_cfn_value(&eq[0], params, &mut dummy, "cond")?;
        let b = eval_cfn_value(&eq[1], params, &mut dummy, "cond")?;
        return Some(a == b);
    }
    if let Some(n) = obj.get("Fn::Not").and_then(Value::as_array) {
        return n
            .first()
            .and_then(|item| eval_cfn_condition(item, params, depth + 1, max_depth))
            .map(|b| !b);
    }
    if let Some(arr) = obj.get("Fn::And").and_then(Value::as_array) {
        let mut acc = true;
        for item in arr {
            acc &= eval_cfn_condition(item, params, depth + 1, max_depth)?;
        }
        return Some(acc);
    }
    if let Some(arr) = obj.get("Fn::Or").and_then(Value::as_array) {
        let mut acc = false;
        for item in arr {
            acc |= eval_cfn_condition(item, params, depth + 1, max_depth)?;
        }
        return Some(acc);
    }
    None
}

fn flatten_cfn_properties(
    prefix: &str,
    val: &Value,
    params: &DetMap<String, String>,
    attrs: &mut DetMap<String, String>,
    unknowns: &mut Vec<String>,
    depth: usize,
    max_depth: usize,
) {
    if depth > max_depth {
        unknowns.push(format!("{prefix}:depth_limit"));
        return;
    }
    match val {
        Value::Object(map) => {
            if map.contains_key("Ref")
                || map.contains_key("Fn::Sub")
                || map.contains_key("Fn::GetAtt")
            {
                if let Some(resolved) = eval_cfn_value(val, params, unknowns, prefix) {
                    attrs.insert(prefix.to_string(), resolved);
                }
                return;
            }
            for (k, v) in map {
                let key = if prefix.is_empty() {
                    k.clone()
                } else {
                    format!("{prefix}.{k}")
                };
                flatten_cfn_properties(&key, v, params, attrs, unknowns, depth + 1, max_depth);
            }
        }
        Value::String(s) => {
            attrs.insert(prefix.to_string(), s.clone());
        }
        Value::Bool(b) => {
            attrs.insert(prefix.to_string(), b.to_string());
        }
        Value::Number(n) => {
            attrs.insert(prefix.to_string(), n.to_string());
        }
        Value::Array(arr) => {
            let mut items = Vec::new();
            for (idx, item) in arr.iter().enumerate() {
                let item_key = format!("{prefix}[{idx}]");
                if let Some(s) = eval_cfn_value(item, params, unknowns, &item_key) {
                    items.push(s);
                } else if item.is_object() {
                    flatten_cfn_properties(
                        &item_key,
                        item,
                        params,
                        attrs,
                        unknowns,
                        depth + 1,
                        max_depth,
                    );
                }
            }
            if !items.is_empty() {
                attrs.insert(prefix.to_string(), items.join(","));
            }
        }
        Value::Null => {}
    }
}

fn resolve_relative_repo_path(base: &RepoPath, rel: &str) -> Option<RepoPath> {
    let cleaned = rel.trim().trim_start_matches("./");
    let mut parts: Vec<&str> = match base.parent() {
        Some(p) if !p.is_empty() => p.split('/').filter(|s| !s.is_empty()).collect(),
        _ => Vec::new(),
    };
    for seg in cleaned.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            other => parts.push(other),
        }
    }
    RepoPath::new(parts.join("/")).ok()
}

fn policy_doc_grants_wildcard(doc: &Value) -> bool {
    let is_star = |val: Option<&Value>| match val {
        Some(Value::String(s)) => s == "*",
        Some(Value::Array(arr)) => arr.iter().any(|item| item.as_str() == Some("*")),
        _ => false,
    };
    let check_stmt = |stmt: &Value| {
        stmt.get("Effect")
            .and_then(Value::as_str)
            .is_some_and(|e| e.eq_ignore_ascii_case("Allow"))
            && is_star(stmt.get("Action"))
            && is_star(stmt.get("Resource"))
    };
    match doc.get("Statement") {
        Some(Value::Array(arr)) => arr.iter().any(check_stmt),
        Some(stmt @ Value::Object(_)) => check_stmt(stmt),
        _ => false,
    }
}

fn add_cfn_security_facts(kind: &str, props: &Value, attrs: &mut DetMap<String, String>) {
    for flag in [
        "public_acl_enabled",
        "unrestricted_ingress",
        "ebs_encryption_disabled",
        "rds_publicly_accessible",
        "rds_storage_encryption_disabled",
        "sqs_encryption_disabled",
        "iam_wildcard_privilege",
        "ecr_tag_mutability_mutable",
        "sns_encryption_disabled",
    ] {
        attrs.remove(flag);
    }
    if attrs
        .get("condition_active")
        .is_some_and(|s| s == "false" || s == "unknown")
    {
        return;
    }
    let internet_wide = |rule: &Value| {
        let all_protocols = rule
            .get("IpProtocol")
            .is_some_and(|value| value.as_i64() == Some(-1) || value.as_str() == Some("-1"));
        all_protocols
            && (rule.get("CidrIp").and_then(Value::as_str) == Some("0.0.0.0/0")
                || rule.get("CidrIpv6").and_then(Value::as_str) == Some("::/0"))
    };
    match kind {
        "AWS::S3::Bucket"
            if matches!(
                props.get("AccessControl").and_then(Value::as_str),
                Some("PublicRead" | "PublicReadWrite")
            ) && props
                .pointer("/PublicAccessBlockConfiguration/BlockPublicAcls")
                .and_then(Value::as_bool)
                == Some(false)
                && props
                    .pointer("/PublicAccessBlockConfiguration/IgnorePublicAcls")
                    .and_then(Value::as_bool)
                    == Some(false)
                && props
                    .pointer("/OwnershipControls/Rules")
                    .and_then(Value::as_array)
                    .is_some_and(|rules| {
                        rules.len() == 1
                            && matches!(
                                rules[0].get("ObjectOwnership").and_then(Value::as_str),
                                Some("BucketOwnerPreferred" | "ObjectWriter")
                            )
                    }) =>
        {
            attrs.insert("public_acl_enabled".into(), "true".into());
        }
        "AWS::EC2::SecurityGroupIngress" if internet_wide(props) => {
            attrs.insert("unrestricted_ingress".into(), "true".into());
        }
        "AWS::EC2::SecurityGroup"
            if props
                .get("SecurityGroupIngress")
                .and_then(Value::as_array)
                .is_some_and(|rules| rules.iter().any(internet_wide)) =>
        {
            attrs.insert("unrestricted_ingress".into(), "true".into());
        }
        "AWS::EC2::Volume" if props.get("Encrypted").and_then(Value::as_bool) == Some(false) => {
            attrs.insert("ebs_encryption_disabled".into(), "true".into());
        }
        "AWS::RDS::DBInstance" => {
            if attrs.get("PubliclyAccessible").is_some_and(|v| v == "true") {
                attrs.insert("rds_publicly_accessible".into(), "true".into());
            }
            if attrs.get("StorageEncrypted").is_some_and(|v| v == "false") {
                attrs.insert("rds_storage_encryption_disabled".into(), "true".into());
            }
        }
        "AWS::RDS::DBCluster" => {
            if attrs.get("StorageEncrypted").is_some_and(|v| v == "false") {
                attrs.insert("rds_storage_encryption_disabled".into(), "true".into());
            }
        }
        "AWS::SQS::Queue"
            if attrs
                .get("SqsManagedSseEnabled")
                .is_some_and(|v| v == "false")
                && !props
                    .as_object()
                    .is_some_and(|m| m.contains_key("KmsMasterKeyId")) =>
        {
            attrs.insert("sqs_encryption_disabled".into(), "true".into());
        }
        "AWS::ECR::Repository"
            if attrs
                .get("ImageTagMutability")
                .is_some_and(|v| v.eq_ignore_ascii_case("MUTABLE")) =>
        {
            attrs.insert("ecr_tag_mutability_mutable".into(), "true".into());
        }
        "AWS::SNS::Topic"
            if !props.as_object().is_some_and(|m| {
                m.get("KmsMasterKeyId")
                    .is_some_and(|v| !v.is_null() && v.as_str() != Some(""))
            }) =>
        {
            attrs.insert("sns_encryption_disabled".into(), "true".into());
        }
        "AWS::IAM::Policy" | "AWS::IAM::ManagedPolicy" | "AWS::IAM::Role" => {
            let direct = props
                .get("PolicyDocument")
                .is_some_and(policy_doc_grants_wildcard);
            let inline = props
                .get("Policies")
                .and_then(Value::as_array)
                .is_some_and(|policies| {
                    policies.iter().any(|p| {
                        p.get("PolicyDocument")
                            .is_some_and(policy_doc_grants_wildcard)
                    })
                });
            if direct || inline {
                attrs.insert("iam_wildcard_privilege".into(), "true".into());
            }
        }
        _ => {}
    }
}

fn canonical_azure_kind(res_type: &str) -> &str {
    for canonical in [
        "Microsoft.Storage/storageAccounts",
        "Microsoft.Network/networkSecurityGroups",
        "Microsoft.Network/networkSecurityGroups/securityRules",
        "Microsoft.Sql/servers",
        "Microsoft.KeyVault/vaults",
        "Microsoft.DBforPostgreSQL/servers",
    ] {
        if res_type.eq_ignore_ascii_case(canonical) {
            return canonical;
        }
    }
    res_type
}

fn is_open_nsg_source(val: &str) -> bool {
    let v = val.trim();
    matches!(v, "*" | "0.0.0.0/0" | "::/0") || v.eq_ignore_ascii_case("Internet")
}

fn is_sensitive_nsg_port(val: &str) -> bool {
    matches!(val.trim(), "*" | "22" | "3389" | "0-65535")
}

fn arm_nsg_rule_is_open(rule_props: &Value) -> bool {
    let access_allow = rule_props
        .get("access")
        .and_then(Value::as_str)
        .is_some_and(|s| s.eq_ignore_ascii_case("Allow"));
    let inbound = rule_props
        .get("direction")
        .and_then(Value::as_str)
        .is_some_and(|s| s.eq_ignore_ascii_case("Inbound"));
    if !access_allow || !inbound {
        return false;
    }
    let open_src = rule_props
        .get("sourceAddressPrefix")
        .and_then(Value::as_str)
        .is_some_and(is_open_nsg_source)
        || rule_props
            .get("sourceAddressPrefixes")
            .and_then(Value::as_array)
            .is_some_and(|arr| arr.iter().filter_map(Value::as_str).any(is_open_nsg_source));
    let sensitive_port = rule_props
        .get("destinationPortRange")
        .and_then(Value::as_str)
        .is_some_and(is_sensitive_nsg_port)
        || rule_props
            .get("destinationPortRanges")
            .and_then(Value::as_array)
            .is_some_and(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .any(is_sensitive_nsg_port)
            });
    open_src && sensitive_port
}

fn clear_azure_security_facts(attrs: &mut DetMap<String, String>) {
    for flag in [
        "public_blob_access_allowed",
        "weak_minimum_tls_version",
        "nsg_unrestricted_admin_or_all_ingress",
        "sql_public_network_enabled",
        "keyvault_purge_protection_disabled",
        "postgresql_ssl_disabled",
    ] {
        attrs.remove(flag);
    }
}

fn is_weak_azure_tls(val: &str) -> bool {
    let v = val.trim();
    v.eq_ignore_ascii_case("TLS1_0") || v.eq_ignore_ascii_case("TLS1_1")
}

fn is_unresolved_arm_expr(val: &str) -> bool {
    let t = val.trim();
    t.starts_with('[') && t.ends_with(']')
}

/// Analyzes an AWS CloudFormation or SAM template offline with parameter default
/// propagation, condition evaluation, intrinsic substitution, and nested stack edges.
pub fn analyze_cloudformation(
    path: &RepoPath,
    src: &str,
    workspace_files: &DetMap<RepoPath, String>,
    limits: FuelLimits,
) -> UnitFacts {
    analyze_cloudformation_with_rules(path, src, workspace_files, limits, None)
}

pub fn analyze_cloudformation_with_rules(
    path: &RepoPath,
    src: &str,
    workspace_files: &DetMap<RepoPath, String>,
    limits: FuelLimits,
    known_rule_ids: Option<&DetSet<String>>,
) -> UnitFacts {
    let mut facts = empty_iac_unit(path, src, LanguageId::Terraform, known_rule_ids);
    let doc: Value = if src.trim_start().starts_with('{') {
        match serde_json::from_str(src) {
            Ok(v) => v,
            Err(_) => {
                facts.boundary_notices.push((
                    DiagnosticCode::ExternalModuleUnresolved
                        .as_str()
                        .to_string(),
                    "Cannot parse CloudFormation JSON template".to_string(),
                ));
                return facts;
            }
        }
    } else {
        let normalized = normalize_cfn_yaml_tags(src);
        match serde_saphyr::from_str(&normalized) {
            Ok(v) => v,
            Err(_) => {
                facts.boundary_notices.push((
                    DiagnosticCode::ExternalModuleUnresolved
                        .as_str()
                        .to_string(),
                    "Cannot parse CloudFormation YAML template".to_string(),
                ));
                return facts;
            }
        }
    };

    let mut params = DetMap::new();
    if let Some(p_map) = doc.get("Parameters").and_then(Value::as_object) {
        for (name, spec) in p_map {
            if let Some(def) = spec.get("Default") {
                let s = match def {
                    Value::String(v) => v.clone(),
                    Value::Bool(b) => b.to_string(),
                    Value::Number(n) => n.to_string(),
                    _ => continue,
                };
                params.insert(name.clone(), s);
            }
        }
    }

    let mut conditions = DetMap::new();
    if let Some(c_map) = doc.get("Conditions").and_then(Value::as_object) {
        for (name, expr) in c_map {
            if let Some(res) = eval_cfn_condition(expr, &params, 0, limits.max_expr_depth) {
                conditions.insert(name.clone(), res);
            }
        }
    }

    let transform_is_sam = doc
        .get("Transform")
        .map(|t| match t {
            Value::String(s) => s.contains("AWS::Serverless"),
            Value::Array(arr) => arr
                .iter()
                .filter_map(Value::as_str)
                .any(|s| s.contains("AWS::Serverless")),
            _ => false,
        })
        .unwrap_or(false);

    let Some(resources) = doc.get("Resources").and_then(Value::as_object) else {
        return facts;
    };

    for (logical_id, res) in resources {
        if facts.resources.len() >= limits.max_graph_nodes {
            facts.boundary_notices.push((
                DiagnosticCode::ResourceBudgetExceeded.as_str().to_string(),
                format!(
                    "CloudFormation resource limit exceeded ({})",
                    limits.max_graph_nodes
                ),
            ));
            break;
        }
        let Some(cfn_type) = res.get("Type").and_then(Value::as_str) else {
            continue;
        };
        let is_sam = transform_is_sam || cfn_type.starts_with("AWS::Serverless::");
        let mut attrs = DetMap::new();
        attrs.insert(
            "source_kind".to_string(),
            if is_sam { "sam" } else { "cloudformation" }.to_string(),
        );
        attrs.insert("cfn_type".to_string(), cfn_type.to_string());

        let mut unknowns = Vec::new();
        let mut edges = Vec::new();
        if let Some(props) = res.get("Properties") {
            flatten_cfn_properties(
                "",
                props,
                &params,
                &mut attrs,
                &mut unknowns,
                0,
                limits.max_expr_depth,
            );
            if cfn_type == "AWS::CloudFormation::Stack"
                && let Some(tpl_url) = attrs.get("TemplateURL").cloned()
            {
                if tpl_url.starts_with("s3://")
                    || tpl_url.starts_with("https://")
                    || tpl_url.starts_with("http://")
                {
                    facts.boundary_notices.push((
                        DiagnosticCode::ExternalModuleUnresolved
                            .as_str()
                            .to_string(),
                        format!("Remote CloudFormation nested stack unresolved: {tpl_url}"),
                    ));
                } else if let Some(target_path) = resolve_relative_repo_path(path, &tpl_url)
                    && workspace_files.contains_key(&target_path)
                {
                    edges.push(ResourceEdge {
                        target_kind: "CloudFormationStack".to_string(),
                        target_name: target_path.as_str().to_string(),
                        target_namespace: None,
                        relation: "nests_stack".to_string(),
                    });
                } else {
                    facts.boundary_notices.push((
                        DiagnosticCode::ExternalModuleUnresolved
                            .as_str()
                            .to_string(),
                        format!("Local CloudFormation nested stack not found: {tpl_url}"),
                    ));
                }
            }
        }
        if let Some(cond_name) = res.get("Condition").and_then(Value::as_str) {
            attrs.insert("condition_name".to_string(), cond_name.to_string());
            match conditions.get(cond_name) {
                Some(active) => {
                    attrs.insert("condition_active".to_string(), active.to_string());
                }
                None => {
                    attrs.insert("condition_active".to_string(), "unknown".to_string());
                }
            }
        }

        if let Some(props) = res.get("Properties") {
            add_cfn_security_facts(cfn_type, props, &mut attrs);
        }
        if !unknowns.is_empty() {
            unknowns.sort();
            unknowns.dedup();
            attrs.insert("unknown_attributes".to_string(), unknowns.join(","));
        }

        facts.resources.push(ResourceNode {
            id: format!("cfn:{}:{logical_id}", path.as_str()),
            kind: cfn_type.to_string(),
            name: logical_id.clone(),
            namespace: None,
            deployment_unit: path.parent().map(ToString::to_string),
            attributes: attrs,
            attribute_origins: DetMap::new(),
            labels: DetMap::new(),
            edges,
            origin: Some(origin_for_cfn_logical_id(path, src, logical_id)),
        });
    }

    facts
}

/// Detects Azure Resource Manager (ARM) deployment templates.
pub fn looks_like_arm_template(src: &str) -> bool {
    let trimmed = src.trim_start();
    trimmed.starts_with('{')
        && src.contains("deploymentTemplate.json")
        && src.contains("\"resources\"")
}

fn resolve_arm_value(
    val: &str,
    params: &DetMap<String, String>,
    unknowns: &mut Vec<String>,
    field: &str,
) -> (String, bool) {
    let trimmed = val.trim();
    if !(trimmed.starts_with('[') && trimmed.ends_with(']')) {
        return (val.to_string(), false);
    }
    let inner = trimmed[1..trimmed.len() - 1].trim();
    if let Some(rest) = inner.strip_prefix("parameters(")
        && let Some(arg) = rest.strip_suffix(')')
    {
        let name = arg.trim().trim_matches('\'').trim_matches('"');
        if let Some(def) = params.get(name) {
            return (def.clone(), true);
        }
    }
    unknowns.push(format!("{field}:{inner}"));
    (val.to_string(), true)
}

struct ArmWalkCtx<'a> {
    params: &'a DetMap<String, String>,
    max_depth: usize,
    attrs: DetMap<String, String>,
    unknowns: Vec<String>,
    saw_expr: bool,
}

fn flatten_arm_props(prefix: &str, val: &Value, depth: usize, ctx: &mut ArmWalkCtx<'_>) {
    if depth > ctx.max_depth {
        ctx.unknowns.push(format!("{prefix}:depth_limit"));
        return;
    }
    match val {
        Value::Object(map) => {
            for (k, v) in map {
                let key = if prefix.is_empty() {
                    k.clone()
                } else {
                    format!("{prefix}.{k}")
                };
                flatten_arm_props(&key, v, depth + 1, ctx);
            }
        }
        Value::String(s) => {
            let (resolved, is_expr) = resolve_arm_value(s, ctx.params, &mut ctx.unknowns, prefix);
            if is_expr {
                ctx.saw_expr = true;
            }
            ctx.attrs.insert(prefix.to_string(), resolved);
        }
        Value::Bool(b) => {
            ctx.attrs.insert(prefix.to_string(), b.to_string());
        }
        Value::Number(n) => {
            ctx.attrs.insert(prefix.to_string(), n.to_string());
        }
        _ => {}
    }
}

/// Analyzes an Azure ARM JSON template, resolving literal parameter defaults and
/// preserving unresolved bracket expressions as explicit unknowns.
pub fn analyze_arm_template(path: &RepoPath, src: &str, limits: FuelLimits) -> UnitFacts {
    analyze_arm_template_with_rules(path, src, limits, None)
}

pub fn analyze_arm_template_with_rules(
    path: &RepoPath,
    src: &str,
    limits: FuelLimits,
    known_rule_ids: Option<&DetSet<String>>,
) -> UnitFacts {
    let mut facts = empty_iac_unit(path, src, LanguageId::Terraform, known_rule_ids);
    let Ok(doc) = serde_json::from_str::<Value>(src) else {
        facts.boundary_notices.push((
            DiagnosticCode::ExternalModuleUnresolved
                .as_str()
                .to_string(),
            "Cannot parse Azure ARM template JSON".to_string(),
        ));
        return facts;
    };

    let mut params = DetMap::new();
    if let Some(p_map) = doc.get("parameters").and_then(Value::as_object) {
        for (name, spec) in p_map {
            if let Some(def) = spec.get("defaultValue") {
                let s = match def {
                    Value::String(v) => v.clone(),
                    Value::Bool(b) => b.to_string(),
                    Value::Number(n) => n.to_string(),
                    _ => continue,
                };
                params.insert(name.clone(), s);
            }
        }
    }

    let Some(resources) = doc.get("resources").and_then(Value::as_array) else {
        return facts;
    };

    for (idx, res) in resources.iter().enumerate() {
        if facts.resources.len() >= limits.max_graph_nodes {
            facts.boundary_notices.push((
                DiagnosticCode::ResourceBudgetExceeded.as_str().to_string(),
                format!("ARM resource limit exceeded ({})", limits.max_graph_nodes),
            ));
            break;
        }
        let Some(res_type) = res.get("type").and_then(Value::as_str) else {
            continue;
        };
        let raw_name = res.get("name").and_then(Value::as_str).unwrap_or("unnamed");
        let mut attrs = DetMap::new();
        let mut unknowns = Vec::new();
        let mut saw_expr = false;

        let (resolved_name, name_expr) =
            resolve_arm_value(raw_name, &params, &mut unknowns, "name");
        if name_expr {
            saw_expr = true;
        }

        attrs.insert("source_kind".to_string(), "arm".to_string());
        attrs.insert("arm_type".to_string(), res_type.to_string());
        if let Some(api_v) = res.get("apiVersion").and_then(Value::as_str) {
            attrs.insert("api_version".to_string(), api_v.to_string());
        }
        let mut walk_ctx = ArmWalkCtx {
            params: &params,
            max_depth: limits.max_expr_depth,
            attrs,
            unknowns,
            saw_expr,
        };
        let kind = canonical_azure_kind(res_type);
        if let Some(props) = res.get("properties") {
            flatten_arm_props("", props, 0, &mut walk_ctx);
            clear_azure_security_facts(&mut walk_ctx.attrs);
            let condition_ok = match res.get("condition") {
                None | Some(Value::Bool(true)) => true,
                Some(Value::Bool(false)) => false,
                Some(_) => {
                    if matches!(
                        kind,
                        "Microsoft.Storage/storageAccounts"
                            | "Microsoft.Network/networkSecurityGroups"
                            | "Microsoft.Network/networkSecurityGroups/securityRules"
                            | "Microsoft.Sql/servers"
                    ) && !facts
                        .boundary_notices
                        .iter()
                        .any(|(code, _)| code == "fouine.boundary.arm_condition")
                    {
                        facts.boundary_notices.push((
                            "fouine.boundary.arm_condition".into(),
                            "Cannot resolve deployment condition for an ARM resource".into(),
                        ));
                    }
                    false
                }
            };
            if condition_ok {
                match kind {
                    "Microsoft.Storage/storageAccounts" => {
                        if walk_ctx
                            .attrs
                            .get("allowBlobPublicAccess")
                            .is_some_and(|v| v == "true")
                        {
                            walk_ctx
                                .attrs
                                .insert("public_blob_access_allowed".into(), "true".into());
                        }
                        if walk_ctx
                            .attrs
                            .get("minimumTlsVersion")
                            .is_some_and(|v| !is_unresolved_arm_expr(v) && is_weak_azure_tls(v))
                        {
                            walk_ctx
                                .attrs
                                .insert("weak_minimum_tls_version".into(), "true".into());
                        }
                    }
                    "Microsoft.Network/networkSecurityGroups" => {
                        let open = props
                            .get("securityRules")
                            .and_then(Value::as_array)
                            .is_some_and(|rules| {
                                rules.iter().any(|rule| {
                                    rule.get("properties").is_some_and(arm_nsg_rule_is_open)
                                })
                            });
                        if open {
                            walk_ctx.attrs.insert(
                                "nsg_unrestricted_admin_or_all_ingress".into(),
                                "true".into(),
                            );
                        }
                    }
                    "Microsoft.Network/networkSecurityGroups/securityRules" => {
                        if arm_nsg_rule_is_open(props) {
                            walk_ctx.attrs.insert(
                                "nsg_unrestricted_admin_or_all_ingress".into(),
                                "true".into(),
                            );
                        }
                    }
                    "Microsoft.Sql/servers"
                        if walk_ctx.attrs.get("publicNetworkAccess").is_some_and(|v| {
                            !is_unresolved_arm_expr(v) && v.eq_ignore_ascii_case("Enabled")
                        }) =>
                    {
                        walk_ctx
                            .attrs
                            .insert("sql_public_network_enabled".into(), "true".into());
                    }
                    "Microsoft.KeyVault/vaults"
                        if walk_ctx
                            .attrs
                            .get("enablePurgeProtection")
                            .is_some_and(|v| v == "false") =>
                    {
                        walk_ctx
                            .attrs
                            .insert("keyvault_purge_protection_disabled".into(), "true".into());
                    }
                    "Microsoft.DBforPostgreSQL/servers"
                        if walk_ctx.attrs.get("sslEnforcement").is_some_and(|v| {
                            !is_unresolved_arm_expr(v) && v.eq_ignore_ascii_case("Disabled")
                        }) =>
                    {
                        walk_ctx
                            .attrs
                            .insert("postgresql_ssl_disabled".into(), "true".into());
                    }
                    _ => {}
                }
            }
        }
        let mut attrs = walk_ctx.attrs;
        let mut unknowns = walk_ctx.unknowns;
        let saw_expr = walk_ctx.saw_expr;
        if saw_expr {
            attrs.insert("has_arm_expression".to_string(), "true".to_string());
        }
        if !unknowns.is_empty() {
            unknowns.sort();
            unknowns.dedup();
            attrs.insert("unknown_attributes".to_string(), unknowns.join(","));
        }

        facts.resources.push(ResourceNode {
            id: format!("arm:{}:{idx}:{res_type}", path.as_str()),
            kind: kind.to_string(),
            name: resolved_name,
            namespace: None,
            deployment_unit: path.parent().map(ToString::to_string),
            attributes: attrs,
            attribute_origins: DetMap::new(),
            labels: DetMap::new(),
            edges: Vec::new(),
            origin: Some(origin_for_needle(path, src, res_type)),
        });
    }

    facts
}

pub fn is_bicep_path(path: &RepoPath) -> bool {
    path.extension()
        .is_some_and(|e| e.eq_ignore_ascii_case("bicep"))
}

/// Analyzes Azure Bicep files with exact line-accurate `OriginSpan` source mapping.
pub fn analyze_bicep(path: &RepoPath, src: &str, limits: FuelLimits) -> UnitFacts {
    analyze_bicep_with_rules(path, src, limits, None)
}

pub fn analyze_bicep_with_rules(
    path: &RepoPath,
    src: &str,
    limits: FuelLimits,
    known_rule_ids: Option<&DetSet<String>>,
) -> UnitFacts {
    let mut facts = empty_iac_unit(path, src, LanguageId::Terraform, known_rule_ids);
    let line_starts = compute_line_starts(src);
    let mut params = DetMap::new();
    let lines: Vec<&str> = src.lines().collect();
    let mut idx = 0usize;

    while idx < lines.len() {
        let line = lines[idx].trim();
        if line.starts_with("param ")
            && let Some((lhs, rhs)) = line.split_once('=')
        {
            let parts: Vec<&str> = lhs.split_whitespace().collect();
            if parts.len() >= 2 {
                let pname = parts[1].to_string();
                let pval = rhs.trim().trim_matches('\'').trim_matches('"').to_string();
                params.insert(pname, pval);
            }
            idx += 1;
            continue;
        }
        if line.starts_with("resource ")
            && let Some(quote_start) = line.find('\'')
            && let Some(quote_end_rel) = line[quote_start + 1..].find('\'')
        {
            if facts.resources.len() >= limits.max_graph_nodes {
                facts.boundary_notices.push((
                    DiagnosticCode::ResourceBudgetExceeded.as_str().to_string(),
                    format!("Bicep resource limit exceeded ({})", limits.max_graph_nodes),
                ));
                break;
            }
            let sym_name = line
                .split_whitespace()
                .nth(1)
                .unwrap_or("resource")
                .to_string();
            let type_and_api = &line[quote_start + 1..quote_start + 1 + quote_end_rel];
            let (bicep_type, api_version) = type_and_api
                .split_once('@')
                .map(|(t, a)| (t.to_string(), a.to_string()))
                .unwrap_or_else(|| (type_and_api.to_string(), String::new()));

            let start_line_1 = idx + 1;
            let mut brace_depth: i32 = 0;
            let mut saw_open = false;
            let mut attrs = DetMap::new();
            attrs.insert("source_kind".to_string(), "bicep".to_string());
            attrs.insert("bicep_type".to_string(), bicep_type.clone());
            if !api_version.is_empty() {
                attrs.insert("bicep_api_version".to_string(), api_version);
            }

            let mut end_idx = idx;
            let mut prefix_stack: Vec<String> = Vec::new();
            while end_idx < lines.len() {
                let cur = lines[end_idx].trim();
                if cur.contains('{') {
                    saw_open = true;
                    brace_depth += cur.matches('{').count() as i32;
                    if let Some((k, _)) = cur.split_once(':')
                        && !k.trim().starts_with("resource ")
                    {
                        prefix_stack.push(k.trim().to_string());
                    }
                }
                if !cur.starts_with("resource ")
                    && !cur.ends_with('{')
                    && let Some((k, v)) = cur.split_once(':')
                {
                    let key_name = k.trim();
                    let raw_v = v.trim().trim_matches('\'').trim_matches('"');
                    let resolved_v = params
                        .get(raw_v)
                        .cloned()
                        .unwrap_or_else(|| raw_v.to_string());
                    let full_key = if prefix_stack.is_empty() {
                        key_name.to_string()
                    } else {
                        format!("{}.{}", prefix_stack.join("."), key_name)
                    };
                    attrs.insert(full_key, resolved_v);
                }
                if cur.contains('}') {
                    let closes = cur.matches('}').count() as i32;
                    brace_depth -= closes;
                    for _ in 0..closes {
                        prefix_stack.pop();
                    }
                    if saw_open && brace_depth <= 0 {
                        break;
                    }
                }
                end_idx += 1;
            }
            let end_line_1 = (end_idx + 1).min(lines.len().max(1));
            let span = line_byte_span(&line_starts, src.len(), start_line_1, end_line_1);
            let kind = canonical_azure_kind(&bicep_type).to_string();
            clear_azure_security_facts(&mut attrs);
            match kind.as_str() {
                "Microsoft.Storage/storageAccounts" => {
                    if attrs
                        .get("properties.allowBlobPublicAccess")
                        .is_some_and(|v| v == "true")
                    {
                        attrs.insert("public_blob_access_allowed".into(), "true".into());
                    }
                    if attrs
                        .get("properties.minimumTlsVersion")
                        .is_some_and(|v| is_weak_azure_tls(v))
                    {
                        attrs.insert("weak_minimum_tls_version".into(), "true".into());
                    }
                }
                "Microsoft.Network/networkSecurityGroups/securityRules" => {
                    let access_allow = attrs
                        .get("properties.access")
                        .is_some_and(|s| s.eq_ignore_ascii_case("Allow"));
                    let inbound = attrs
                        .get("properties.direction")
                        .is_some_and(|s| s.eq_ignore_ascii_case("Inbound"));
                    let open_src = attrs
                        .get("properties.sourceAddressPrefix")
                        .is_some_and(|s| is_open_nsg_source(s));
                    let sensitive_port = attrs
                        .get("properties.destinationPortRange")
                        .is_some_and(|s| is_sensitive_nsg_port(s));
                    if access_allow && inbound && open_src && sensitive_port {
                        attrs.insert(
                            "nsg_unrestricted_admin_or_all_ingress".into(),
                            "true".into(),
                        );
                    }
                }
                "Microsoft.Sql/servers"
                    if attrs
                        .get("properties.publicNetworkAccess")
                        .is_some_and(|v| v.eq_ignore_ascii_case("Enabled")) =>
                {
                    attrs.insert("sql_public_network_enabled".into(), "true".into());
                }
                "Microsoft.KeyVault/vaults"
                    if attrs
                        .get("properties.enablePurgeProtection")
                        .is_some_and(|v| v == "false") =>
                {
                    attrs.insert("keyvault_purge_protection_disabled".into(), "true".into());
                }
                "Microsoft.DBforPostgreSQL/servers"
                    if attrs
                        .get("properties.sslEnforcement")
                        .is_some_and(|v| v.eq_ignore_ascii_case("Disabled")) =>
                {
                    attrs.insert("postgresql_ssl_disabled".into(), "true".into());
                }
                _ => {}
            }
            facts.resources.push(ResourceNode {
                id: format!("bicep:{}:{sym_name}", path.as_str()),
                kind,
                name: sym_name,
                namespace: None,
                deployment_unit: path.parent().map(ToString::to_string),
                attributes: attrs,
                attribute_origins: DetMap::new(),
                labels: DetMap::new(),
                edges: Vec::new(),
                origin: Some(OriginSpan {
                    template_span: FileSpan {
                        path: path.clone(),
                        span,
                    },
                    value_origin: None,
                    helper_chain: Vec::new(),
                }),
            });
            idx = end_idx + 1;
            continue;
        }
        idx += 1;
    }

    facts
}

#[cfg(test)]
mod arm_storage_tests {
    use super::*;

    #[test]
    fn arm_storage_normalizes_kind_and_respects_deployment_condition() {
        let path = RepoPath::new("storage.json").unwrap();
        for (condition, allowed, unresolved) in [
            ("", true, false),
            (r#""condition":true,"#, true, false),
            (r#""condition":false,"#, false, false),
            (r#""condition":"[parameters('deploy')]", "#, false, true),
        ] {
            let src = format!(
                r#"{{"resources":[{{{condition}"name":"example","type":"microsoft.storage/StorageAccounts","properties":{{"allowBlobPublicAccess":true}}}}]}}"#
            );
            let facts = analyze_arm_template(&path, &src, FuelLimits::default());
            assert_eq!(facts.resources[0].kind, "Microsoft.Storage/storageAccounts");
            assert_eq!(
                facts.resources[0]
                    .attributes
                    .contains_key("public_blob_access_allowed"),
                allowed
            );
            assert_eq!(!facts.boundary_notices.is_empty(), unresolved);
        }
    }
}
