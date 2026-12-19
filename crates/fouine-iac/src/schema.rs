#![forbid(unsafe_code)]

use serde_json::Value;

use fouine_core::{ContentDigest, DetMap, DetSet, DiagnosticCode, FileId, FuelLimits, RepoPath};
use fouine_ir::{
    FileSpan, ImportScope, LanguageId, OriginSpan, ResourceNode, SourceSpan, SpanTable, UnitFacts,
};

fn empty_schema_unit(path: &RepoPath, src: &str) -> UnitFacts {
    UnitFacts {
        file_id: FileId::from_path(path),
        path: path.clone(),
        language: LanguageId::Kubernetes,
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

/// Versioned local CRD schema index mapping `(apiVersion, kind)` to required `spec` fields.
#[derive(Clone, Debug, Default)]
pub struct CrdSchemaIndex {
    required_spec_fields: DetMap<(String, String), Vec<String>>,
}

impl CrdSchemaIndex {
    /// Registers any `CustomResourceDefinition` YAML documents found in `src`.
    pub fn index_crd_yaml(&mut self, src: &str) {
        if !src.contains("CustomResourceDefinition") {
            return;
        }
        for raw_doc in src.split("\n---") {
            let trimmed = raw_doc.trim();
            if trimmed.is_empty() {
                continue;
            }
            let Ok(val) = serde_saphyr::from_str::<Value>(trimmed) else {
                continue;
            };
            if val.get("kind").and_then(Value::as_str) != Some("CustomResourceDefinition") {
                continue;
            }
            let Some(group) = val.pointer("/spec/group").and_then(Value::as_str) else {
                continue;
            };
            let Some(kind) = val.pointer("/spec/names/kind").and_then(Value::as_str) else {
                continue;
            };
            if let Some(versions) = val.pointer("/spec/versions").and_then(Value::as_array) {
                for ver in versions {
                    let Some(ver_name) = ver.get("name").and_then(Value::as_str) else {
                        continue;
                    };
                    let required: Vec<String> = ver
                        .pointer("/schema/openAPIV3Schema/properties/spec/required")
                        .and_then(Value::as_array)
                        .map(|arr| {
                            arr.iter()
                                .filter_map(Value::as_str)
                                .map(ToString::to_string)
                                .collect()
                        })
                        .unwrap_or_default();
                    let api_version = format!("{group}/{ver_name}");
                    self.required_spec_fields
                        .insert((api_version, kind.to_string()), required);
                }
            }
        }
    }

    pub fn is_empty(&self) -> bool {
        self.required_spec_fields.is_empty()
    }

    pub fn required_for(&self, api_version: &str, kind: &str) -> Option<&[String]> {
        self.required_spec_fields
            .get(&(api_version.to_string(), kind.to_string()))
            .map(Vec::as_slice)
    }
}

/// Validates custom resource nodes in `units` against local CRDs indexed from
/// `workspace_files`, recording `crd_schema_matched`, `crd_schema_valid`, and
/// `crd_missing_required`.
pub fn validate_local_crds(units: &mut [UnitFacts], workspace_files: &DetMap<RepoPath, String>) {
    let mut index = CrdSchemaIndex::default();
    for (path, src) in workspace_files {
        if crate::is_k8s_manifest_path(path) {
            index.index_crd_yaml(src);
        }
    }
    if index.is_empty() {
        return;
    }

    for unit in units.iter_mut() {
        let has_matching_cr = unit.resources.iter().any(|res| {
            res.attributes
                .get("api_version")
                .is_some_and(|av| index.required_for(av, &res.kind).is_some())
        });
        if !has_matching_cr {
            continue;
        }
        let Some(raw_src) = workspace_files.get(&unit.path) else {
            continue;
        };
        let mut cr_specs: DetMap<(String, String, String), Value> = DetMap::new();
        for raw_doc in raw_src.split("\n---") {
            let trimmed = raw_doc.trim();
            if trimmed.is_empty() {
                continue;
            }
            let Ok(val) = serde_saphyr::from_str::<Value>(trimmed) else {
                continue;
            };
            if let (Some(api_v), Some(kind), Some(name)) = (
                val.get("apiVersion").and_then(Value::as_str),
                val.get("kind").and_then(Value::as_str),
                val.pointer("/metadata/name").and_then(Value::as_str),
            ) {
                let spec = val
                    .get("spec")
                    .cloned()
                    .unwrap_or_else(|| Value::Object(Default::default()));
                cr_specs.insert(
                    (api_v.to_string(), kind.to_string(), name.to_string()),
                    spec,
                );
            }
        }

        for res in &mut unit.resources {
            let Some(api_v) = res.attributes.get("api_version").cloned() else {
                continue;
            };
            let Some(required) = index.required_for(&api_v, &res.kind) else {
                continue;
            };
            res.attributes
                .insert("crd_schema_matched".to_string(), "true".to_string());
            let spec_obj = cr_specs
                .get(&(api_v, res.kind.clone(), res.name.clone()))
                .and_then(Value::as_object);
            let mut missing = Vec::new();
            for req_field in required {
                let present = spec_obj.is_some_and(|m| m.contains_key(req_field));
                if !present {
                    missing.push(req_field.clone());
                }
            }
            if missing.is_empty() {
                res.attributes
                    .insert("crd_schema_valid".to_string(), "true".to_string());
            } else {
                missing.sort();
                res.attributes
                    .insert("crd_schema_valid".to_string(), "false".to_string());
                res.attributes
                    .insert("crd_missing_required".to_string(), missing.join(","));
            }
        }
    }
}

fn is_yaml_block_scalar_header(raw_rhs: &str) -> bool {
    let trimmed = raw_rhs.trim();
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

/// Detects YAML 1.1 ambiguous unquoted booleans (`yes`, `no`, `on`, `off`, `y`, `n`)
/// and duplicate mapping keys within the same indentation scope, skipping lines
/// inside multiline block scalars (`|`, `>`, `|-`, `>-`, `|2-`, `>-2`, trailing `# comments`).
pub fn detect_yaml_ambiguities(src: &str) -> Vec<(u32, String)> {
    let mut issues = Vec::new();
    let mut scope_keys: Vec<(usize, DetMap<String, u32>)> = Vec::new();
    let mut block_scalar_indent: Option<usize> = None;

    for (idx, line) in src.lines().enumerate() {
        let line_no = (idx + 1) as u32;
        let trimmed = line.trim();
        let indent = line.len() - line.trim_start().len();
        if let Some(hdr_indent) = block_scalar_indent {
            if trimmed.is_empty() || indent > hdr_indent {
                continue;
            }
            block_scalar_indent = None;
        }
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if trimmed == "---" {
            scope_keys.clear();
            continue;
        }
        let (effective_indent, effective_text) =
            if let Some(after_dash) = trimmed.strip_prefix("- ") {
                // New sequence item resets nested mapping keys at deeper indentation,
                // while still checking inline `key: val` entries on the same line.
                while let Some((top_indent, _)) = scope_keys.last() {
                    if *top_indent > indent {
                        scope_keys.pop();
                    } else {
                        break;
                    }
                }
                scope_keys.push((indent + 2, DetMap::new()));
                let inner = after_dash.trim();
                if inner.contains(':') {
                    (indent + 2, inner)
                } else {
                    continue;
                }
            } else {
                (indent, trimmed)
            };
        let Some((raw_key, raw_val)) = effective_text.split_once(':') else {
            continue;
        };
        let key = raw_key.trim();
        if key.is_empty() || key.contains(' ') {
            continue;
        }

        while let Some((top_indent, _)) = scope_keys.last() {
            if *top_indent > effective_indent {
                scope_keys.pop();
            } else {
                break;
            }
        }
        if scope_keys.last().is_none_or(|(i, _)| *i < effective_indent) {
            scope_keys.push((effective_indent, DetMap::new()));
        }
        if let Some((_, keys)) = scope_keys.last_mut() {
            if let Some(prev_line) = keys.get(key) {
                issues.push((
                    line_no,
                    format!("Duplicate YAML mapping key '{key}' (first seen at line {prev_line})"),
                ));
            } else {
                keys.insert(key.to_string(), line_no);
            }
        }

        if is_yaml_block_scalar_header(raw_val) {
            block_scalar_indent = Some(effective_indent);
            continue;
        }
        let val = raw_val.split('#').next().unwrap_or("").trim();
        if matches!(
            val.to_ascii_lowercase().as_str(),
            "yes" | "no" | "on" | "off" | "y" | "n"
        ) {
            issues.push((
                line_no,
                format!("Ambiguous unquoted YAML 1.1 boolean '{val}' for key '{key}'"),
            ));
        }
    }

    issues
}

pub fn is_ansible_path(path: &RepoPath) -> bool {
    let s = path.as_str();
    let is_yaml = path
        .extension()
        .is_some_and(|e| e.eq_ignore_ascii_case("yml") || e.eq_ignore_ascii_case("yaml"));
    if !is_yaml {
        return false;
    }
    (s.contains("roles/") && s.contains("/tasks/"))
        || s.starts_with("playbooks/")
        || s.contains("/playbooks/")
        || path.file_name().starts_with("ansible")
}

fn load_ansible_role_defaults(
    task_path: &RepoPath,
    workspace_files: &DetMap<RepoPath, String>,
) -> DetMap<String, (String, String)> {
    let mut defaults = DetMap::new();
    let s = task_path.as_str();
    let Some(idx) = s.find("/tasks/") else {
        return defaults;
    };
    let role_root = &s[..idx];
    for ext in ["yml", "yaml"] {
        let candidate = format!("{role_root}/defaults/main.{ext}");
        let Ok(def_path) = RepoPath::new(&candidate) else {
            continue;
        };
        let Some(def_src) = workspace_files.get(&def_path) else {
            continue;
        };
        let Ok(Value::Object(map)) = serde_saphyr::from_str::<Value>(def_src) else {
            continue;
        };
        for (k, v) in map {
            let val_s = match v {
                Value::String(s) => s,
                Value::Bool(b) => b.to_string(),
                Value::Number(n) => n.to_string(),
                _ => continue,
            };
            defaults.insert(k, (val_s, candidate.clone()));
        }
    }
    defaults
}

fn substitute_jinja_defaults(
    raw: &str,
    defaults: &DetMap<String, (String, String)>,
    used_sources: &mut Vec<String>,
) -> String {
    let mut out = raw.to_string();
    for (k, (v, origin)) in defaults {
        let pat_tight = format!("{{{{{k}}}}}");
        let pat_spaced = format!("{{{{ {k} }}}}");
        if out.contains(&pat_tight) || out.contains(&pat_spaced) {
            out = out.replace(&pat_tight, v).replace(&pat_spaced, v);
            used_sources.push(format!("{k}@{origin}"));
        }
    }
    out
}

fn disables_ansible_cert_validation(task: &serde_json::Map<String, Value>) -> bool {
    [
        "uri",
        "get_url",
        "ansible.builtin.uri",
        "ansible.builtin.get_url",
        "ansible.legacy.uri",
        "ansible.legacy.get_url",
    ]
    .iter()
    .any(|module| {
        let Some(value) = task.get(*module).filter(|v| v.is_object() || v.is_null()) else {
            return false;
        };
        let inline = value.get("validate_certs");
        let args = task.get("args").and_then(|v| v.get("validate_certs"));
        match (inline, args) {
            (Some(a), Some(b)) => a.as_bool() == Some(false) && b.as_bool() == Some(false),
            (Some(v), None) | (None, Some(v)) => v.as_bool() == Some(false),
            _ => false,
        }
    })
}

fn ansible_shell_pipes_remote_script(
    task: &serde_json::Map<String, Value>,
    defaults: &DetMap<String, (String, String)>,
) -> bool {
    for module in [
        "shell",
        "ansible.builtin.shell",
        "ansible.legacy.shell",
        "raw",
        "ansible.builtin.raw",
        "ansible.legacy.raw",
    ] {
        let Some(raw) = task
            .get(module)
            .and_then(|v| v.as_str().or_else(|| v.get("cmd").and_then(Value::as_str)))
        else {
            continue;
        };
        let mut prov = Vec::new();
        let cmd = substitute_jinja_defaults(raw, defaults, &mut prov);
        let mut stages = cmd.split('|');
        let Some(first) = stages.next() else {
            continue;
        };
        let mut prev_has_dl = command_mentions_downloader(first);
        for next in stages {
            if prev_has_dl && stage_starts_interpreter(next) {
                return true;
            }
            prev_has_dl = command_mentions_downloader(next);
        }
    }
    false
}

fn command_mentions_downloader(segment: &str) -> bool {
    segment
        .split(|c: char| c.is_whitespace() || matches!(c, ';' | '&' | '(' | ')'))
        .any(|tok| {
            let base = tok.rsplit('/').next().unwrap_or(tok);
            base.eq_ignore_ascii_case("curl") || base.eq_ignore_ascii_case("wget")
        })
}

fn stage_starts_interpreter(segment: &str) -> bool {
    let mut parts = segment.split_whitespace();
    let Some(mut first) = parts.next() else {
        return false;
    };
    if first == "sudo" {
        let Some(second) = parts.next() else {
            return false;
        };
        first = second;
    }
    let base = first.rsplit('/').next().unwrap_or(first);
    matches!(
        base,
        "sh" | "bash" | "dash" | "zsh" | "ksh" | "python" | "python3"
    )
}

fn mode_value_is_world_writable(val: &Value) -> bool {
    match val {
        Value::Number(n) => n.as_u64() == Some(0o777),
        Value::String(s) => {
            let t = s.trim();
            matches!(t, "0777" | "777" | "0o777" | "0O777")
                || t.split(',').any(|clause| {
                    matches!(
                        clause.trim(),
                        "a+rwx"
                            | "a=rwx"
                            | "ugo+rwx"
                            | "ugo=rwx"
                            | "o+w"
                            | "o=w"
                            | "o+rw"
                            | "o+rwx"
                    )
                })
        }
        _ => false,
    }
}

fn ansible_sets_world_writable_mode(task: &serde_json::Map<String, Value>) -> bool {
    let args_mode = task.get("args").and_then(|a| a.get("mode"));
    for module in [
        "file",
        "copy",
        "template",
        "unarchive",
        "get_url",
        "assemble",
        "lineinfile",
    ] {
        for key in [
            module.to_string(),
            format!("ansible.builtin.{module}"),
            format!("ansible.legacy.{module}"),
        ] {
            let Some(val) = task.get(&key).filter(|v| v.is_object() || v.is_null()) else {
                continue;
            };
            if let Some(mode) = val.get("mode").or(args_mode)
                && mode_value_is_world_writable(mode)
            {
                return true;
            }
        }
    }
    false
}

fn yaml_bool_false_or_zero(v: &Value) -> bool {
    match v {
        Value::Bool(b) => !*b,
        Value::Number(n) => n.as_u64() == Some(0),
        Value::String(s) => {
            let t = s.trim();
            t.eq_ignore_ascii_case("false") || t.eq_ignore_ascii_case("no") || t == "0"
        }
        _ => false,
    }
}

fn ansible_disables_pkg_signature_check(task: &serde_json::Map<String, Value>) -> bool {
    for prefix in ["", "ansible.builtin.", "ansible.legacy."] {
        let apt_key = format!("{prefix}apt");
        if let Some(val) = task.get(&apt_key).filter(|v| v.is_object() || v.is_null()) {
            let allow_unauth = val.get("allow_unauthenticated").or_else(|| {
                task.get("args")
                    .and_then(|a| a.get("allow_unauthenticated"))
            });
            let force = val
                .get("force")
                .or_else(|| task.get("args").and_then(|a| a.get("force")));
            if allow_unauth.and_then(Value::as_bool) == Some(true)
                || force.and_then(Value::as_bool) == Some(true)
            {
                return true;
            }
        }
        for pkg_mod in ["yum", "dnf", "yum_repository", "zypper"] {
            let key = format!("{prefix}{pkg_mod}");
            let Some(val) = task.get(&key).filter(|v| v.is_object() || v.is_null()) else {
                continue;
            };
            let disable_gpg = val
                .get("disable_gpg_check")
                .or_else(|| task.get("args").and_then(|a| a.get("disable_gpg_check")));
            if disable_gpg.and_then(Value::as_bool) == Some(true) {
                return true;
            }
            let gpgcheck = val
                .get("gpgcheck")
                .or_else(|| task.get("args").and_then(|a| a.get("gpgcheck")));
            if gpgcheck.is_some_and(yaml_bool_false_or_zero) {
                return true;
            }
        }
    }
    false
}

type Spanned<T> = serde_saphyr::Spanned<T>;

fn located_origin(
    path: &RepoPath,
    src: &str,
    location: serde_saphyr::Location,
) -> Option<OriginSpan> {
    let span = location.span();
    let mut start = usize::try_from(span.byte_offset()?).ok()?;
    if start >= src.len() {
        return None;
    }
    let len = span
        .byte_len()
        .and_then(|l| usize::try_from(l).ok())
        .unwrap_or(0);
    let mut end = start.saturating_add(len).min(src.len());
    if src.get(start..end).is_none_or(|s| s.trim().is_empty()) {
        while start < src.len() && matches!(src.as_bytes()[start], b' ' | b'\t') {
            start += 1;
        }
        if src
            .as_bytes()
            .get(start)
            .is_some_and(|b| matches!(b, b'\r' | b'\n'))
        {
            while start < src.len() && src.as_bytes()[start].is_ascii_whitespace() {
                start += 1;
            }
        }
        if start >= src.len() {
            return None;
        }
        end = src[start..]
            .find(['\r', '\n'])
            .map_or(src.len(), |rel| start + rel);
        while end > start && matches!(src.as_bytes()[end - 1], b' ' | b'\t') {
            end -= 1;
        }
        if src.get(start..end).is_none_or(|s| s.trim().is_empty()) {
            return None;
        }
    }
    Some(OriginSpan {
        template_span: FileSpan {
            path: path.clone(),
            span: SourceSpan::new(u32::try_from(start).ok()?, u32::try_from(end).ok()?),
        },
        value_origin: None,
        helper_chain: Vec::new(),
    })
}

const ANSIBLE_TASK_LISTS: [&str; 7] = [
    "pre_tasks",
    "tasks",
    "post_tasks",
    "handlers",
    "block",
    "rescue",
    "always",
];

#[derive(Default, serde::Deserialize)]
#[serde(default)]
struct AnsibleLocations {
    name: Option<Spanned<String>>,
    pre_tasks: Vec<Spanned<Self>>,
    tasks: Vec<Spanned<Self>>,
    post_tasks: Vec<Spanned<Self>>,
    handlers: Vec<Spanned<Self>>,
    block: Vec<Spanned<Self>>,
    rescue: Vec<Spanned<Self>>,
    always: Vec<Spanned<Self>>,
}

impl AnsibleLocations {
    fn children(&self, key: &str) -> &[Spanned<Self>] {
        match key {
            "pre_tasks" => &self.pre_tasks,
            "tasks" => &self.tasks,
            "post_tasks" => &self.post_tasks,
            "handlers" => &self.handlers,
            "block" => &self.block,
            "rescue" => &self.rescue,
            "always" => &self.always,
            _ => &[],
        }
    }
}

/// Analyzes Ansible task/playbook YAML files with role `defaults/main.yml` provenance.
pub fn analyze_ansible(
    path: &RepoPath,
    src: &str,
    workspace_files: &DetMap<RepoPath, String>,
    limits: FuelLimits,
) -> UnitFacts {
    let mut facts = empty_schema_unit(path, src);
    let defaults = load_ansible_role_defaults(path, workspace_files);
    let Ok(doc) = serde_saphyr::from_str::<Value>(src) else {
        facts.boundary_notices.push((
            DiagnosticCode::InvalidKubernetesYaml.as_str().to_string(),
            "Cannot parse Ansible YAML".to_string(),
        ));
        return facts;
    };

    let Some(items) = doc.as_array() else {
        return facts;
    };

    let locations = serde_saphyr::from_str::<Vec<Spanned<AnsibleLocations>>>(src).ok();
    let mut pending = vec![(
        items.iter().enumerate(),
        locations.as_deref().unwrap_or(&[]),
        0,
    )];
    while let Some((iter, locations, depth)) = pending.last_mut() {
        let Some((index, item)) = iter.next() else {
            pending.pop();
            continue;
        };
        let depth = *depth;
        let location = locations.get(index);
        let idx = facts.resources.len();
        let Some(obj) = item.as_object() else {
            continue;
        };
        if facts.resources.len() >= limits.max_graph_nodes {
            facts.boundary_notices.push((
                DiagnosticCode::ResourceBudgetExceeded.as_str().to_string(),
                format!("Ansible task limit exceeded ({})", limits.max_graph_nodes),
            ));
            break;
        }
        let name = obj
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("unnamed-task")
            .to_string();
        let mut attrs = DetMap::new();
        attrs.insert("source_kind".to_string(), "ansible".to_string());
        for key in ANSIBLE_TASK_LISTS.into_iter().rev() {
            if let Some(tasks) = obj
                .get(key)
                .and_then(Value::as_array)
                .filter(|a| !a.is_empty())
            {
                if depth < limits.max_expr_depth {
                    let children = location.map_or(&[][..], |at| at.value.children(key));
                    pending.push((tasks.iter().enumerate(), children, depth + 1));
                } else if !facts
                    .boundary_notices
                    .iter()
                    .any(|(code, _)| code == "fouine.boundary.ansible_depth")
                {
                    facts.boundary_notices.push((
                        "fouine.boundary.ansible_depth".into(),
                        "Ansible task nesting limit exceeded".into(),
                    ));
                }
            }
        }
        let certs_disabled = disables_ansible_cert_validation(obj);
        if certs_disabled {
            attrs.insert("certificate_validation_disabled".into(), "true".into());
        }
        if ansible_shell_pipes_remote_script(obj, &defaults) {
            attrs.insert("shell_pipes_remote_script".into(), "true".into());
        }
        if ansible_sets_world_writable_mode(obj) {
            attrs.insert("world_writable_mode".into(), "true".into());
        }
        if ansible_disables_pkg_signature_check(obj) {
            attrs.insert(
                "package_signature_verification_disabled".into(),
                "true".into(),
            );
        }
        if ansible_credential_task_missing_no_log(obj) {
            attrs.insert("credential_task_missing_no_log".into(), "true".into());
        }
        let mut prov = Vec::new();
        if let Some(become_val) = obj.get("become") {
            let s = match become_val {
                Value::Bool(b) => b.to_string(),
                Value::String(s) => substitute_jinja_defaults(s, &defaults, &mut prov),
                _ => String::new(),
            };
            attrs.insert("become".to_string(), s);
        }
        for mod_key in [
            "shell",
            "command",
            "ansible.builtin.shell",
            "ansible.builtin.command",
        ] {
            if let Some(cmd) = obj.get(mod_key).and_then(Value::as_str) {
                let resolved = substitute_jinja_defaults(cmd, &defaults, &mut prov);
                attrs.insert("module".to_string(), mod_key.to_string());
                attrs.insert("command".to_string(), resolved);
            }
        }
        if !prov.is_empty() {
            prov.sort();
            prov.dedup();
            attrs.insert("default_provenance".to_string(), prov.join(","));
        }

        facts.resources.push(ResourceNode {
            id: format!("ansible:{}:{idx}:{name}", path.as_str()),
            kind: "AnsibleTask".to_string(),
            name: name.clone(),
            namespace: None,
            deployment_unit: path.parent().map(ToString::to_string),
            attributes: attrs,
            attribute_origins: DetMap::new(),
            labels: DetMap::new(),
            edges: Vec::new(),
            origin: location
                .and_then(|at| {
                    let location = at
                        .value
                        .name
                        .as_ref()
                        .map_or(at.referenced, |n| n.referenced);
                    located_origin(path, src, location)
                })
                .or_else(|| {
                    Some(origin_for_needle(
                        path,
                        src,
                        if name == "unnamed-task" {
                            "tasks"
                        } else {
                            &name
                        },
                    ))
                }),
        });
    }

    facts
}

fn ansible_credential_task_missing_no_log(obj: &serde_json::Map<String, Value>) -> bool {
    let no_log_enabled = match obj.get("no_log") {
        Some(Value::Bool(true)) => true,
        Some(Value::String(s)) => {
            s.trim().eq_ignore_ascii_case("true") || s.trim().eq_ignore_ascii_case("yes")
        }
        _ => false,
    };
    if no_log_enabled {
        return false;
    }
    const META_KEYS: &[&str] = &[
        "name",
        "when",
        "register",
        "tags",
        "notify",
        "become",
        "become_user",
        "no_log",
        "environment",
        "vars",
        "block",
        "rescue",
        "always",
        "ignore_errors",
        "changed_when",
        "failed_when",
        "loop",
        "with_items",
    ];
    const SECRET_KEYS: &[&str] = &[
        "password",
        "passwd",
        "api_key",
        "secret",
        "secret_key",
        "access_token",
        "auth_token",
        "private_key_content",
        "url_password",
        "login_password",
    ];
    for (k, v) in obj {
        if META_KEYS.contains(&k.as_str()) {
            continue;
        }
        match v {
            Value::Object(map) => {
                if map.iter().any(|(mk, mv)| {
                    let ml = mk.to_ascii_lowercase();
                    SECRET_KEYS.iter().any(|sk| ml == *sk)
                        && !mv.is_null()
                        && mv.as_str().is_none_or(|s| !s.trim().is_empty())
                }) {
                    return true;
                }
            }
            Value::String(s) => {
                let sl = s.to_ascii_lowercase();
                if ["password=", "passwd=", "api_key=", "secret=", "token="]
                    .iter()
                    .any(|needle| {
                        sl.match_indices(needle).any(|(idx, _)| {
                            idx == 0 || sl.as_bytes()[idx - 1].is_ascii_whitespace()
                        })
                    })
                {
                    return true;
                }
            }
            _ => {}
        }
    }
    false
}

/// Detects OpenAPI 3.x or Swagger 2.0 API schema documents (YAML or JSON).
pub fn looks_like_openapi(src: &str) -> bool {
    if !src.contains("openapi") && !src.contains("swagger") {
        return false;
    }
    let marker = |line: &str| {
        let Some((key, raw_version)) = line.split_once(':') else {
            return false;
        };
        let version = raw_version.trim_start().trim_start_matches(['\'', '"']);
        match key.trim().trim_matches(['\'', '"']) {
            "openapi" => version.starts_with("3."),
            "swagger" => version.starts_with("2.0"),
            _ => false,
        }
    };
    if src.trim_start().starts_with('{') {
        // Parse plausible JSON documents to distinguish root keys from nested schemas.
        return serde_json::from_str::<Value>(src).ok().map_or_else(
            || {
                src.match_indices('"').any(|(offset, _)| {
                    let tail = &src[offset..];
                    (tail.starts_with("\"openapi\"") || tail.starts_with("\"swagger\""))
                        && marker(tail)
                })
            },
            |document| openapi_version(&document).is_some(),
        );
    }
    src.lines()
        .any(|line| line.trim_start() == line && marker(line))
}

fn openapi_version(doc: &Value) -> Option<&str> {
    let version = doc
        .get("openapi")
        .or_else(|| doc.get("swagger"))?
        .as_str()?;
    (version == "2.0" || version.starts_with("3.")).then_some(version)
}

fn has_http_scheme(schemes: &Value) -> bool {
    schemes
        .as_array()
        .is_some_and(|values| values.iter().any(|v| v.as_str() == Some("http")))
}

fn declares_plain_http(servers: &Value) -> bool {
    servers.as_array().is_some_and(|servers| {
        servers.iter().any(|entry| {
            entry.get("url").and_then(Value::as_str).is_some_and(|url| {
                url.get(..7)
                    .is_some_and(|prefix| prefix.eq_ignore_ascii_case("http://"))
            })
        })
    })
}

fn allows_anonymous_access(security: Option<&Value>) -> bool {
    match security {
        None => true,
        Some(value) => value.as_array().is_some_and(|requirements| {
            requirements.is_empty()
                || requirements
                    .iter()
                    .any(|req| req.as_object().is_some_and(serde_json::Map::is_empty))
        }),
    }
}

fn openapi_declares_http_basic_auth(doc: &Value, is_swagger: bool) -> bool {
    let schemes = if is_swagger {
        doc.get("securityDefinitions")
    } else {
        doc.pointer("/components/securitySchemes")
    };
    schemes.and_then(Value::as_object).is_some_and(|map| {
        map.values().any(|scheme| {
            let ty = scheme.get("type").and_then(Value::as_str).unwrap_or("");
            if is_swagger {
                ty.eq_ignore_ascii_case("basic")
            } else {
                ty.eq_ignore_ascii_case("http")
                    && scheme
                        .get("scheme")
                        .and_then(Value::as_str)
                        .is_some_and(|s| s.eq_ignore_ascii_case("basic"))
            }
        })
    })
}

fn openapi_oauth2_schemes(doc: &Value, is_swagger: bool) -> DetSet<String> {
    let mut out = DetSet::new();
    let schemes = if is_swagger {
        doc.get("securityDefinitions")
    } else {
        doc.pointer("/components/securitySchemes")
    };
    if let Some(map) = schemes.and_then(Value::as_object) {
        for (name, scheme) in map {
            if scheme
                .get("type")
                .and_then(Value::as_str)
                .is_some_and(|t| t.eq_ignore_ascii_case("oauth2"))
            {
                out.insert(name.clone());
            }
        }
    }
    out
}

fn openapi_declares_query_api_key(doc: &Value, is_swagger: bool) -> bool {
    let schemes = if is_swagger {
        doc.get("securityDefinitions")
    } else {
        doc.pointer("/components/securitySchemes")
    };
    schemes.and_then(Value::as_object).is_some_and(|map| {
        map.values().any(|scheme| {
            scheme
                .get("type")
                .and_then(Value::as_str)
                .is_some_and(|t| t.eq_ignore_ascii_case("apiKey"))
                && scheme
                    .get("in")
                    .and_then(Value::as_str)
                    .is_some_and(|loc| loc.eq_ignore_ascii_case("query"))
        })
    })
}

fn server_url_has_unconstrained_var(server: &Value) -> bool {
    let Some(url) = server.get("url").and_then(Value::as_str) else {
        return false;
    };
    let trimmed = url.trim();
    let authority_start = if trimmed.starts_with('{') {
        trimmed
    } else if let Some(idx) = trimmed.find("://") {
        let after = &trimmed[idx + 3..];
        if !after.starts_with('{') {
            return false;
        }
        after
    } else {
        return false;
    };
    let Some(close) = authority_start.find('}') else {
        return false;
    };
    let var_name = &authority_start[1..close];
    if var_name.is_empty() {
        return false;
    }
    let has_enum = server
        .get("variables")
        .and_then(|v| v.get(var_name))
        .and_then(|spec| spec.get("enum"))
        .and_then(Value::as_array)
        .is_some_and(|arr| !arr.is_empty());
    !has_enum
}

fn openapi_has_unconstrained_server_url(doc: &Value) -> bool {
    let list_unconstrained = |val: Option<&Value>| {
        val.and_then(Value::as_array)
            .is_some_and(|servers| servers.iter().any(server_url_has_unconstrained_var))
    };
    if list_unconstrained(doc.get("servers")) {
        return true;
    }
    if let Some(paths) = doc.get("paths").and_then(Value::as_object) {
        for methods_val in paths.values() {
            let Some(methods) = methods_val.as_object() else {
                continue;
            };
            if list_unconstrained(methods.get("servers")) {
                return true;
            }
            for (method, op) in methods {
                if matches!(
                    method.to_ascii_lowercase().as_str(),
                    "get" | "post" | "put" | "patch" | "delete" | "options" | "head"
                ) && list_unconstrained(op.get("servers"))
                {
                    return true;
                }
            }
        }
    }
    false
}

/// Analyzes OpenAPI 3.x / Swagger 2.0 documents for global security defaults,
/// unauthenticated operations, and insecure HTTP server schemes.
pub fn analyze_openapi_schema(path: &RepoPath, src: &str, limits: FuelLimits) -> UnitFacts {
    let mut facts = empty_schema_unit(path, src);
    let parsed = if src.trim_start().starts_with('{') {
        serde_json::from_str(src).ok()
    } else {
        serde_saphyr::from_str(src).ok()
    };
    let Some(doc): Option<Value> = parsed else {
        facts.boundary_notices.push((
            DiagnosticCode::InvalidKubernetesYaml.as_str().into(),
            "Cannot parse OpenAPI document".into(),
        ));
        return facts;
    };
    let Some(version) = openapi_version(&doc) else {
        return facts;
    };
    let is_swagger = version == "2.0";
    let version = version.to_owned();
    #[derive(serde::Deserialize)]
    struct OperationLocations {
        paths: DetMap<String, DetMap<String, Spanned<serde::de::IgnoredAny>>>,
    }
    let locations = serde_saphyr::from_str::<OperationLocations>(src).ok();
    let spec_http = if is_swagger {
        doc.get("schemes").is_some_and(has_http_scheme)
    } else {
        doc.get("servers").is_some_and(declares_plain_http)
    };
    let has_global_security = doc
        .get("security")
        .and_then(Value::as_array)
        .is_some_and(|arr| !arr.is_empty());
    let server_scheme = doc
        .get("servers")
        .and_then(Value::as_array)
        .and_then(|arr| arr.first())
        .and_then(|s| s.get("url"))
        .and_then(Value::as_str)
        .map(|u| {
            if u.starts_with("https://") {
                "https"
            } else if u.starts_with("http://") {
                "http"
            } else {
                "relative"
            }
        })
        .unwrap_or("unknown")
        .to_string();

    let mut spec_attrs = DetMap::new();
    spec_attrs.insert("source_kind".to_string(), "openapi".to_string());
    spec_attrs.insert("openapi_version".to_string(), version);
    spec_attrs.insert(
        "has_global_security".to_string(),
        has_global_security.to_string(),
    );
    spec_attrs.insert("http_server_scheme".to_string(), server_scheme.clone());
    if openapi_declares_query_api_key(&doc, is_swagger) {
        spec_attrs.insert("declares_query_api_key".into(), "true".into());
    }
    if openapi_has_unconstrained_server_url(&doc) {
        spec_attrs.insert("has_unconstrained_server_url".into(), "true".into());
    }
    if openapi_declares_http_basic_auth(&doc, is_swagger) {
        spec_attrs.insert("declares_http_basic_auth".into(), "true".into());
    }
    let oauth2_schemes = openapi_oauth2_schemes(&doc, is_swagger);
    let spec_needle = [
        "securitySchemes",
        "securityDefinitions",
        "servers",
        "paths",
        "openapi",
        "swagger",
    ]
    .into_iter()
    .find(|needle| src.contains(needle))
    .unwrap_or("openapi");
    facts.resources.push(ResourceNode {
        id: format!("openapi-spec:{}", path.as_str()),
        kind: "OpenApiSpec".to_string(),
        name: path.file_name().to_string(),
        namespace: None,
        deployment_unit: path.parent().map(ToString::to_string),
        attributes: spec_attrs,
        attribute_origins: DetMap::new(),
        labels: DetMap::new(),
        edges: Vec::new(),
        origin: Some(origin_for_needle(path, src, spec_needle)),
    });

    if let Some(paths) = doc.get("paths").and_then(Value::as_object) {
        for (route, methods_val) in paths {
            let Some(methods) = methods_val.as_object() else {
                continue;
            };
            let path_http = methods
                .get("servers")
                .map_or(spec_http, declares_plain_http);
            for (method, op) in methods {
                if !matches!(
                    method.to_ascii_lowercase().as_str(),
                    "get" | "post" | "put" | "patch" | "delete" | "options" | "head"
                ) {
                    continue;
                }
                if facts.resources.len() >= limits.max_graph_nodes {
                    facts.boundary_notices.push((
                        DiagnosticCode::ResourceBudgetExceeded.as_str().to_string(),
                        format!(
                            "OpenAPI operation limit exceeded ({})",
                            limits.max_graph_nodes
                        ),
                    ));
                    return facts;
                }
                if !op.is_object() || op.get("$ref").is_some() {
                    continue;
                }
                let authenticated = match op.get("security").and_then(Value::as_array) {
                    Some(arr) => !arr.is_empty(),
                    None => has_global_security,
                };
                let mut op_attrs = DetMap::new();
                op_attrs.insert("source_kind".to_string(), "openapi".to_string());
                let http = if is_swagger {
                    op.get("schemes").map_or(spec_http, has_http_scheme)
                } else {
                    op.get("servers").map_or(path_http, declares_plain_http)
                };
                if http {
                    op_attrs.insert("operation_allows_http".into(), "true".into());
                }
                if matches!(method.as_str(), "post" | "put" | "patch" | "delete")
                    && allows_anonymous_access(op.get("security").or_else(|| doc.get("security")))
                {
                    op_attrs.insert("operation_allows_anonymous_write".into(), "true".into());
                }
                if !oauth2_schemes.is_empty()
                    && op
                        .get("security")
                        .or_else(|| doc.get("security"))
                        .and_then(Value::as_array)
                        .is_some_and(|reqs| {
                            reqs.iter().any(|req| {
                                req.as_object().is_some_and(|map| {
                                    map.iter().any(|(name, scopes)| {
                                        oauth2_schemes.contains(name)
                                            && scopes.as_array().is_some_and(Vec::is_empty)
                                    })
                                })
                            })
                        })
                {
                    op_attrs.insert("oauth2_empty_scopes".into(), "true".into());
                }
                op_attrs.insert("route".to_string(), route.clone());
                op_attrs.insert("method".to_string(), method.to_ascii_uppercase());
                op_attrs.insert(
                    "operation_authenticated".to_string(),
                    authenticated.to_string(),
                );
                op_attrs.insert("http_server_scheme".to_string(), server_scheme.clone());
                let op_name = format!("{} {route}", method.to_ascii_uppercase());
                facts.resources.push(ResourceNode {
                    id: format!("openapi-op:{}:{method}:{route}", path.as_str()),
                    kind: "OpenApiOperation".to_string(),
                    name: op_name,
                    namespace: None,
                    deployment_unit: path.parent().map(ToString::to_string),
                    attributes: op_attrs,
                    attribute_origins: DetMap::new(),
                    labels: DetMap::new(),
                    edges: Vec::new(),
                    origin: locations
                        .as_ref()
                        .and_then(|index| index.paths.get(route)?.get(method))
                        .and_then(|op| located_origin(path, src, op.referenced))
                        .or_else(|| Some(origin_for_needle(path, src, route))),
                });
            }
        }
    }

    facts
}

#[cfg(test)]
mod location_tests {
    use super::*;

    fn origin_line(src: &str, resource: &ResourceNode) -> usize {
        let start = resource
            .origin
            .as_ref()
            .unwrap()
            .template_span
            .span
            .start_byte as usize;
        src[..start].bytes().filter(|&b| b == b'\n').count() + 1
    }

    #[test]
    fn ansible_repeated_task_names_get_distinct_locations() {
        let src = "- hosts: localhost\n  tasks:\n    - name: Fetch\n      uri: {validate_certs: true}\n    - name: Fetch\n      uri: {validate_certs: false}\n";
        let path = RepoPath::new("playbooks/example.yml").unwrap();
        let facts = analyze_ansible(&path, src, &DetMap::new(), FuelLimits::default());
        let tasks: Vec<_> = facts
            .resources
            .iter()
            .filter(|task| task.name == "Fetch")
            .collect();
        assert_eq!(tasks.len(), 2);
        assert_eq!(origin_line(src, tasks[0]), 3);
        assert_eq!(origin_line(src, tasks[1]), 5);
    }

    #[test]
    fn openapi_identifies_versions_and_locates_operations() {
        let src = "openapi: '3.0.3'\npaths:\n  /catalog:\n    get: {responses: {}}\n    post: {responses: {}}\ncomponents:\n  schemas:\n    Item:\n      properties:\n        apiVersion: {type: string}\n        kind: {type: string}\n";
        assert!(looks_like_openapi(src));
        assert!(looks_like_openapi(r#"{"swagger":"2.0","paths":{}}"#));
        assert!(!looks_like_openapi(r#"{"schema":{"swagger":"2.0"}}"#));
        let path = RepoPath::new("openapi.yaml").unwrap();
        let facts = analyze_openapi_schema(&path, src, FuelLimits::default());
        for (name, line) in [("GET /catalog", 4), ("POST /catalog", 5)] {
            let resource = facts.resources.iter().find(|r| r.name == name).unwrap();
            assert_eq!(origin_line(src, resource), line);
            let span = resource.origin.as_ref().unwrap().template_span.span;
            assert!(
                src.get(span.start_byte as usize..span.end_byte as usize)
                    .is_some_and(|s| !s.trim().is_empty()),
                "empty span for {name}: {span:?}"
            );
        }
        let json_src = r#"{"openapi":"3.0.3","paths":{"/catalog":{"post":{"responses":{}}}}}"#;
        let json_path = RepoPath::new("openapi.json").unwrap();
        let json_facts = analyze_openapi_schema(&json_path, json_src, FuelLimits::default());
        let json_op = json_facts
            .resources
            .iter()
            .find(|r| r.name == "POST /catalog")
            .unwrap();
        let json_span = json_op.origin.as_ref().unwrap().template_span.span;
        assert!(
            json_src
                .get(json_span.start_byte as usize..json_span.end_byte as usize)
                .is_some_and(|s| !s.trim().is_empty()),
            "empty span for JSON OpenAPI op: {json_span:?}"
        );
        let ansible_src = "- hosts: localhost\n  tasks:\n    - uri: {validate_certs: false}\n";
        let ansible_path = RepoPath::new("playbooks/unnamed.yml").unwrap();
        let ansible_facts = analyze_ansible(
            &ansible_path,
            ansible_src,
            &DetMap::new(),
            FuelLimits::default(),
        );
        let task = ansible_facts
            .resources
            .iter()
            .find(|r| r.name == "unnamed-task")
            .unwrap();
        let task_span = task.origin.as_ref().unwrap().template_span.span;
        assert!(
            ansible_src
                .get(task_span.start_byte as usize..task_span.end_byte as usize)
                .is_some_and(|s| !s.trim().is_empty()),
            "empty span for unnamed Ansible task: {task_span:?}"
        );
        let invalid = "openapi: '3.0.3'\npaths: [";
        assert!(looks_like_openapi(invalid));
        assert!(
            !analyze_openapi_schema(&path, invalid, FuelLimits::default())
                .boundary_notices
                .is_empty()
        );
    }
}
