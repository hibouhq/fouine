#![forbid(unsafe_code)]

use serde_json::Value;

use fouine_core::{
    ContentDigest, DetMap, DetSet, DiagnosticCode, FileId, FuelLimits, RepoPath, SkipReason,
    SuppressionPolicy, extract_suppressions,
};
use fouine_ir::{
    FileSpan, ImportScope, LanguageId, OriginSpan, ResourceEdge, ResourceNode, SourceSpan,
    SpanTable, UnitFacts,
};

use crate::helm::ProvenancedString;

pub fn looks_like_k8s_manifest(src: &str) -> bool {
    src.contains("apiVersion:") && src.contains("kind:")
}

/// Parses one or more YAML documents (raw K8s or Helm-rendered with `ProvenancedString`)
/// into `UnitFacts` with typed `ResourceNode`s, edges, and `OriginSpan` provenance (`ADR-008`, `ADR-014`).
pub fn analyze_k8s_documents(
    path: &RepoPath,
    yaml_src: &str,
    provenance: Option<&ProvenancedString>,
    deployment_unit: Option<String>,
    known_rule_ids: Option<&DetSet<String>>,
) -> UnitFacts {
    let sup = extract_suppressions(
        yaml_src,
        known_rule_ids,
        SuppressionPolicy::RequireJustification,
    );
    let mut facts = UnitFacts {
        file_id: FileId::from_path(path),
        path: path.clone(),
        language: LanguageId::Kubernetes,
        content_digest: ContentDigest::hash("fouine.src.v1", &[yaml_src.as_bytes()]),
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
    };

    let mut doc_byte_offset = 0usize;
    for raw_doc in yaml_src.split("\n---") {
        let trimmed = raw_doc.trim();
        if !trimmed.is_empty() {
            match serde_saphyr::from_str::<Value>(trimmed) {
                Ok(val) => extract_k8s_resource(
                    path,
                    raw_doc,
                    doc_byte_offset,
                    &val,
                    provenance,
                    &deployment_unit,
                    &mut facts,
                ),
                // The parser error may include sensitive manifest content.
                Err(_) => facts.boundary_notices.push((
                    DiagnosticCode::InvalidKubernetesYaml.as_str().into(),
                    format!("Cannot parse Kubernetes YAML document at byte {doc_byte_offset}"),
                )),
            }
        }
        doc_byte_offset += raw_doc.len() + 4;
    }

    facts
}

fn find_key_span(
    path: &RepoPath,
    doc_src: &str,
    doc_offset: usize,
    needle: &str,
    provenance: Option<&ProvenancedString>,
) -> (SourceSpan, Option<OriginSpan>) {
    let rel = doc_src.find(needle).unwrap_or(0);
    let rendered_start = (doc_offset + rel) as u32;
    let rendered_end = (doc_offset + rel + needle.len()) as u32;
    if let Some(prov) = provenance
        && let Some(origin) = prov.lookup_range(rendered_start, rendered_end)
    {
        return (origin.template_span.span, Some(origin.clone()));
    }
    let span = SourceSpan::new(rendered_start, rendered_end);
    (
        span,
        Some(OriginSpan {
            template_span: FileSpan {
                path: path.clone(),
                span,
            },
            value_origin: None,
            helper_chain: Vec::new(),
        }),
    )
}

fn extract_k8s_resource(
    path: &RepoPath,
    doc_src: &str,
    doc_offset: usize,
    val: &Value,
    provenance: Option<&ProvenancedString>,
    deployment_unit: &Option<String>,
    facts: &mut UnitFacts,
) {
    let Some(kind) = val.get("kind").and_then(|v| v.as_str()) else {
        return;
    };
    let name = val
        .get("metadata")
        .and_then(|m| m.get("name"))
        .and_then(|n| n.as_str())
        .unwrap_or("unnamed")
        .to_string();
    let namespace = val
        .get("metadata")
        .and_then(|m| m.get("namespace"))
        .and_then(|n| n.as_str())
        .map(String::from);

    let mut attributes = DetMap::new();
    if let Some(api_v) = val.get("apiVersion").and_then(|v| v.as_str()) {
        attributes.insert("api_version".to_string(), api_v.to_string());
    }
    let mut labels = DetMap::new();
    let mut edges = Vec::new();

    if let Some(lbls) = val
        .get("metadata")
        .and_then(|m| m.get("labels"))
        .and_then(|l| l.as_object())
    {
        for (ks, v) in lbls {
            if let Some(vs) = v.as_str() {
                labels.insert(ks.clone(), vs.to_string());
            }
        }
    }

    let is_workload = matches!(
        kind,
        "Deployment" | "StatefulSet" | "DaemonSet" | "Job" | "CronJob" | "Pod"
    );

    if is_workload {
        let pod_spec = if kind == "Pod" {
            val.get("spec")
        } else if kind == "CronJob" {
            val.get("spec")
                .and_then(|s| s.get("jobTemplate"))
                .and_then(|j| j.get("spec"))
                .and_then(|s| s.get("template"))
                .and_then(|t| t.get("spec"))
        } else {
            val.get("spec")
                .and_then(|s| s.get("template"))
                .and_then(|t| t.get("spec"))
        };

        // Pod template labels for NetworkPolicy matching (`ADR-008 §2`).
        if kind != "Pod" {
            // Only pod-template labels participate in podSelector matching.
            labels.clear();
        }
        let workload = if kind == "CronJob" {
            val.pointer("/spec/jobTemplate").unwrap_or(&Value::Null)
        } else {
            val
        };
        if let Some(pod_lbls) = workload
            .get("spec")
            .and_then(|s| s.get("template"))
            .and_then(|t| t.get("metadata"))
            .and_then(|m| m.get("labels"))
            .and_then(|l| l.as_object())
        {
            for (ks, v) in pod_lbls {
                if let Some(vs) = v.as_str() {
                    labels.insert(ks.clone(), vs.to_string());
                }
            }
        }

        if let Some(ps) = pod_spec {
            let sa = ps
                .get("serviceAccountName")
                .or_else(|| ps.get("serviceAccount"))
                .and_then(|v| v.as_str())
                .unwrap_or("default");
            edges.push(ResourceEdge {
                target_kind: "ServiceAccount".into(),
                target_name: sa.to_string(),
                target_namespace: namespace.clone(),
                relation: "uses_service_account".into(),
            });
            let explicit_automount = ps
                .get("automountServiceAccountToken")
                .and_then(|v| v.as_bool());
            let automount = explicit_automount.unwrap_or(true);
            attributes.insert("automountServiceAccountToken".into(), automount.to_string());
            if explicit_automount == Some(true) {
                attributes.insert(
                    "automountServiceAccountToken_explicit".into(),
                    "true".into(),
                );
            }

            let host_network = ps
                .get("hostNetwork")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let host_pid = ps.get("hostPID").and_then(|v| v.as_bool()).unwrap_or(false);
            let host_ipc = ps.get("hostIPC").and_then(|v| v.as_bool()).unwrap_or(false);
            let volume_types: Vec<String> = ps
                .get("volumes")
                .and_then(|v| v.as_array())
                .map(|vols| {
                    vols.iter()
                        .filter_map(|vol| vol.as_object())
                        .flat_map(|obj| obj.keys().filter(|k| k.as_str() != "name").cloned())
                        .collect()
                })
                .unwrap_or_default();
            attributes.insert("hostNetwork".into(), host_network.to_string());
            attributes.insert("hostPID".into(), host_pid.to_string());
            attributes.insert("hostIPC".into(), host_ipc.to_string());
            attributes.insert("volume_types".into(), volume_types.join(","));
            if ps
                .get("hostAliases")
                .and_then(Value::as_array)
                .is_some_and(|a| !a.is_empty())
            {
                attributes.insert("has_host_aliases".into(), "true".into());
            }
            if ps.get("shareProcessNamespace").and_then(Value::as_bool) == Some(true) {
                attributes.insert("shareProcessNamespace".into(), "true".into());
            }

            let pod_run_as_non_root = ps
                .get("securityContext")
                .and_then(|sc| sc.get("runAsNonRoot"))
                .and_then(|v| v.as_bool());

            let pod_uid = ps
                .get("securityContext")
                .and_then(|sc| sc.get("runAsUser"))
                .and_then(Value::as_u64);
            let pod_gid = ps
                .get("securityContext")
                .and_then(|sc| sc.get("runAsGroup"))
                .and_then(Value::as_u64);
            let pod_seccomp = ps
                .get("securityContext")
                .and_then(|sc| sc.get("seccompProfile"))
                .and_then(|sp| sp.get("type"))
                .and_then(Value::as_str);
            let pod_os = ps
                .get("os")
                .and_then(|o| o.get("name"))
                .and_then(Value::as_str);
            if let Some(os_name) = pod_os {
                attributes.insert("pod_os".into(), os_name.to_string());
            }
            let has_host_path = volume_types.iter().any(|vt| vt == "hostPath");
            for container_list_key in ["containers", "initContainers", "ephemeralContainers"] {
                let role = match container_list_key {
                    "initContainers" => "init",
                    "ephemeralContainers" => "ephemeral",
                    _ => "app",
                };
                if let Some(containers) = ps.get(container_list_key).and_then(|c| c.as_array()) {
                    for container in containers {
                        let cname = container
                            .get("name")
                            .and_then(|v| v.as_str())
                            .unwrap_or("container");
                        let sc = container.get("securityContext");
                        let mut c_attrs = DetMap::new();
                        let mut c_origins = DetMap::new();
                        c_attrs.insert("workload_kind".into(), kind.to_string());
                        c_attrs.insert("workload_name".into(), name.clone());
                        c_attrs.insert("container_role".into(), role.to_string());
                        if let Some(os_name) = pod_os {
                            c_attrs.insert("pod_os".into(), os_name.to_string());
                        }

                        let is_priv = sc
                            .and_then(|s| s.get("privileged"))
                            .and_then(|v| v.as_bool())
                            == Some(true);
                        c_attrs.insert("privileged".into(), is_priv.to_string());
                        if is_priv
                            && let (_, Some(orig)) = find_key_span(
                                path,
                                doc_src,
                                doc_offset,
                                "privileged: true",
                                provenance,
                            )
                        {
                            c_origins.insert("privileged".into(), orig);
                        }

                        let c_non_root = sc
                            .and_then(|s| s.get("runAsNonRoot"))
                            .and_then(|v| v.as_bool())
                            .or(pod_run_as_non_root);
                        if let Some(nr) = c_non_root {
                            c_attrs.insert("runAsNonRoot".into(), nr.to_string());
                            if !nr
                                && let (_, Some(orig)) = find_key_span(
                                    path,
                                    doc_src,
                                    doc_offset,
                                    "runAsNonRoot: false",
                                    provenance,
                                )
                            {
                                c_origins.insert("runAsNonRoot".into(), orig);
                            }
                        }
                        if let Some(uid) = sc
                            .and_then(|s| s.get("runAsUser"))
                            .and_then(Value::as_u64)
                            .or(pod_uid)
                        {
                            c_attrs.insert("runAsUser".into(), uid.to_string());
                            if uid == 0
                                && let (_, Some(orig)) = find_key_span(
                                    path,
                                    doc_src,
                                    doc_offset,
                                    "runAsUser: 0",
                                    provenance,
                                )
                            {
                                c_origins.insert("runAsUser".into(), orig);
                            }
                        }

                        if let Some(img) = container.get("image").and_then(|v| v.as_str()) {
                            c_attrs.insert("image".into(), img.to_string());
                            let image_unpinned = !img.is_empty()
                                && !img.contains("@sha256:")
                                && !img.contains("{{")
                                && !img.contains('$');
                            let last_seg = img.rsplit('/').next().unwrap_or(img);
                            let tag = last_seg.split_once(':').map(|(_, t)| t);
                            if image_unpinned && tag.is_none() {
                                c_attrs.insert("untagged_image".into(), "true".into());
                            }
                            if let Some(pull_policy) =
                                container.get("imagePullPolicy").and_then(Value::as_str)
                            {
                                c_attrs.insert("imagePullPolicy".into(), pull_policy.to_string());
                                let mutable_tag = tag.is_none()
                                    || matches!(
                                        tag,
                                        Some(
                                            "latest"
                                                | "dev"
                                                | "nightly"
                                                | "canary"
                                                | "main"
                                                | "master"
                                        )
                                    );
                                if pull_policy == "Never"
                                    || (pull_policy == "IfNotPresent"
                                        && image_unpinned
                                        && mutable_tag)
                                {
                                    c_attrs
                                        .insert("mutable_cached_pull_policy".into(), "true".into());
                                }
                            }
                            if let (_, Some(orig)) =
                                find_key_span(path, doc_src, doc_offset, img, provenance)
                            {
                                c_origins.insert("image".into(), orig);
                            }
                        }
                        if matches!(kind, "Deployment" | "StatefulSet" | "DaemonSet")
                            && role == "app"
                        {
                            if container.pointer("/resources/limits/memory").is_none() {
                                c_attrs.insert("missing_memory_limit".into(), "true".into());
                            }
                            let exposes_ports = container
                                .get("ports")
                                .and_then(Value::as_array)
                                .is_some_and(|p| !p.is_empty());
                            if exposes_ports
                                && container.get("readinessProbe").is_none()
                                && container.get("livenessProbe").is_none()
                            {
                                c_attrs.insert("missing_health_probes".into(), "true".into());
                            }
                        }

                        if let Some(ape) = sc
                            .and_then(|s| s.get("allowPrivilegeEscalation"))
                            .and_then(|v| v.as_bool())
                        {
                            c_attrs.insert("allowPrivilegeEscalation".into(), ape.to_string());
                        }

                        if let Some(ro) = sc
                            .and_then(|s| s.get("readOnlyRootFilesystem"))
                            .and_then(|v| v.as_bool())
                        {
                            c_attrs.insert("readOnlyRootFilesystem".into(), ro.to_string());
                        }

                        let caps_add: Vec<String> = sc
                            .and_then(|s| s.get("capabilities"))
                            .and_then(|c| c.get("add"))
                            .and_then(|a| a.as_array())
                            .map(|arr| {
                                arr.iter()
                                    .filter_map(|v| v.as_str().map(str::to_ascii_uppercase))
                                    .collect()
                            })
                            .unwrap_or_default();
                        if !caps_add.is_empty() {
                            c_attrs.insert("capabilities_add".into(), caps_add.join(","));
                        }

                        let caps_drop: Vec<String> = sc
                            .and_then(|s| s.get("capabilities"))
                            .and_then(|c| c.get("drop"))
                            .and_then(|a| a.as_array())
                            .map(|arr| {
                                arr.iter()
                                    .filter_map(|v| v.as_str().map(str::to_ascii_uppercase))
                                    .collect()
                            })
                            .unwrap_or_default();
                        if !caps_drop.is_empty() {
                            c_attrs.insert("capabilities_drop".into(), caps_drop.join(","));
                        }

                        if let Some(gid) = sc
                            .and_then(|s| s.get("runAsGroup"))
                            .and_then(Value::as_u64)
                            .or(pod_gid)
                        {
                            c_attrs.insert("runAsGroup".into(), gid.to_string());
                        }
                        let seccomp_type = sc
                            .and_then(|s| s.get("seccompProfile"))
                            .and_then(|sp| sp.get("type"))
                            .and_then(Value::as_str)
                            .or(pod_seccomp);
                        if let Some(st) = seccomp_type {
                            c_attrs.insert("seccompProfile".into(), st.to_string());
                        }
                        let has_host_port = container
                            .get("ports")
                            .and_then(Value::as_array)
                            .is_some_and(|ports| {
                                ports.iter().any(|p| {
                                    p.get("hostPort")
                                        .and_then(Value::as_u64)
                                        .is_some_and(|n| n > 0)
                                })
                            });
                        c_attrs.insert("has_host_port".into(), has_host_port.to_string());
                        // Pod Security Standards baseline & restricted evaluation (`ADR-021`).
                        let is_windows = pod_os.is_some_and(|o| o.eq_ignore_ascii_case("windows"));
                        let baseline_cap_bad = caps_add.iter().any(|c| {
                            !matches!(
                                c.as_str(),
                                "AUDIT_WRITE"
                                    | "CHOWN"
                                    | "DAC_OVERRIDE"
                                    | "FOWNER"
                                    | "FSETID"
                                    | "KILL"
                                    | "MKNOD"
                                    | "NET_BIND_SERVICE"
                                    | "SETFCAP"
                                    | "SETGID"
                                    | "SETPCAP"
                                    | "SETUID"
                                    | "SYS_CHROOT"
                            )
                        });
                        let pss_baseline_viol = is_priv
                            || host_network
                            || host_pid
                            || host_ipc
                            || has_host_path
                            || baseline_cap_bad;
                        let ape_val = sc
                            .and_then(|s| s.get("allowPrivilegeEscalation"))
                            .and_then(Value::as_bool);
                        let uid_val = sc
                            .and_then(|s| s.get("runAsUser"))
                            .and_then(Value::as_u64)
                            .or(pod_uid);
                        let seccomp_ok = is_windows
                            || matches!(seccomp_type, Some("RuntimeDefault" | "Localhost"));
                        let cap_drop_all = caps_drop.iter().any(|c| c == "ALL");
                        let cap_add_ok = caps_add.iter().all(|c| c == "NET_BIND_SERVICE");
                        let pss_restricted_viol = pss_baseline_viol
                            || (!is_windows && ape_val != Some(false))
                            || c_non_root != Some(true)
                            || uid_val == Some(0)
                            || (!is_windows && (!cap_drop_all || !cap_add_ok))
                            || !seccomp_ok;
                        c_attrs.insert(
                            "pss_baseline_violation".into(),
                            pss_baseline_viol.to_string(),
                        );
                        c_attrs.insert(
                            "pss_restricted_violation".into(),
                            pss_restricted_viol.to_string(),
                        );

                        let (_, c_origin) =
                            find_key_span(path, doc_src, doc_offset, cname, provenance);
                        facts.resources.push(ResourceNode {
                            id: format!("{kind}/{name}/{cname}"),
                            kind: "K8sContainer".into(),
                            name: cname.to_string(),
                            namespace: namespace.clone(),
                            deployment_unit: deployment_unit.clone(),
                            attributes: c_attrs,
                            attribute_origins: c_origins,
                            labels: labels.clone(),
                            edges: Vec::new(),
                            origin: c_origin,
                        });
                    }
                }
            }
        }
    } else if kind == "Role" || kind == "ClusterRole" {
        let mut rule_entries = Vec::new();
        if let Some(rules) = val.get("rules").and_then(|r| r.as_array()) {
            for rule in rules {
                let res: Vec<&str> = rule
                    .get("resources")
                    .and_then(|r| r.as_array())
                    .map(|rs| rs.iter().filter_map(|v| v.as_str()).collect())
                    .unwrap_or_default();
                let verbs: Vec<&str> = rule
                    .get("verbs")
                    .and_then(|v| v.as_array())
                    .map(|vs| vs.iter().filter_map(|v| v.as_str()).collect())
                    .unwrap_or_default();
                if !res.is_empty() || !verbs.is_empty() {
                    rule_entries.push(format!("{}|{}", res.join(","), verbs.join(",")));
                }
            }
        }
        attributes.insert("rbac_rules".into(), rule_entries.join(";"));
    } else if kind == "RoleBinding" || kind == "ClusterRoleBinding" {
        if let Some(role_ref) = val.get("roleRef") {
            let rk = role_ref
                .get("kind")
                .and_then(|v| v.as_str())
                .unwrap_or("Role");
            let rn = role_ref.get("name").and_then(|v| v.as_str()).unwrap_or("");
            edges.push(ResourceEdge {
                target_kind: rk.to_string(),
                target_name: rn.to_string(),
                target_namespace: if rk == "ClusterRole" {
                    None
                } else {
                    namespace.clone()
                },
                relation: "role_ref".into(),
            });
        }
        if let Some(subjects) = val.get("subjects").and_then(|s| s.as_array()) {
            for subj in subjects {
                let sk = subj.get("kind").and_then(|v| v.as_str()).unwrap_or("");
                let sn = subj.get("name").and_then(|v| v.as_str()).unwrap_or("");
                if sk == "ServiceAccount" && !sn.is_empty() {
                    edges.push(ResourceEdge {
                        target_kind: "ServiceAccount".into(),
                        target_name: sn.to_string(),
                        target_namespace: subj
                            .get("namespace")
                            .and_then(|v| v.as_str())
                            .map(String::from)
                            .or_else(|| namespace.clone()),
                        relation: "binds_subject".into(),
                    });
                }
            }
        }
    } else if kind == "NetworkPolicy" {
        // Policy metadata labels do not restrict the selected pods.
        labels.clear();
        let selector = val.pointer("/spec/podSelector").and_then(Value::as_object);
        let known = selector.is_some_and(|sel| {
            sel.iter().all(|(key, value)| match key.as_str() {
                "matchLabels" => value
                    .as_object()
                    .is_some_and(|map| map.values().all(Value::is_string)),
                "matchExpressions" => value.as_array().is_some_and(Vec::is_empty),
                _ => false,
            })
        });
        if !known {
            // An unsupported expression is not an empty (select-all) selector.
            attributes.insert("selector_unknown".into(), "true".into());
            facts.boundary_notices.push((
                DiagnosticCode::UnresolvedPodSelector.as_str().into(),
                "Cannot fully evaluate NetworkPolicy podSelector".into(),
            ));
        } else if let Some(map) = val
            .pointer("/spec/podSelector/matchLabels")
            .and_then(Value::as_object)
        {
            for (key, value) in map {
                if let Some(label) = value.as_str() {
                    labels.insert(key.clone(), label.to_string());
                }
            }
        }
        // Additive policyTypes semantics: K8s defaults to Ingress unless policyTypes omits it;
        // Egress applies when policyTypes contains "Egress" or spec.egress is present.
        let ptypes: Vec<&str> = val
            .pointer("/spec/policyTypes")
            .and_then(Value::as_array)
            .map(|a| a.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default();
        let covers_ingress = ptypes.is_empty() || ptypes.contains(&"Ingress");
        let covers_egress = ptypes.contains(&"Egress")
            || (ptypes.is_empty() && val.pointer("/spec/egress").is_some());
        attributes.insert("covers_ingress".into(), covers_ingress.to_string());
        attributes.insert("covers_egress".into(), covers_egress.to_string());
    } else if kind == "Service" {
        labels.clear();
        if let Some(sel) = val.pointer("/spec/selector").and_then(Value::as_object) {
            for (k, v) in sel {
                if let Some(vs) = v.as_str() {
                    labels.insert(k.clone(), vs.to_string());
                }
            }
        }
    } else if kind == "Ingress" {
        if val
            .pointer("/spec/rules")
            .and_then(Value::as_array)
            .is_some_and(|r| !r.is_empty())
            && !val
                .pointer("/spec/tls")
                .and_then(Value::as_array)
                .is_some_and(|t| !t.is_empty())
        {
            attributes.insert("ingress_missing_tls".into(), "true".into());
        }
        if let Some(rules) = val.pointer("/spec/rules").and_then(Value::as_array) {
            for rule in rules {
                if let Some(paths) = rule.pointer("/http/paths").and_then(Value::as_array) {
                    for p in paths {
                        if let Some(svc_name) = p
                            .pointer("/backend/service/name")
                            .or_else(|| p.pointer("/backend/serviceName"))
                            .and_then(Value::as_str)
                        {
                            edges.push(ResourceEdge {
                                target_kind: "Service".into(),
                                target_name: svc_name.to_string(),
                                target_namespace: namespace.clone(),
                                relation: "routes_to_service".into(),
                            });
                        }
                    }
                }
            }
        }
    } else if kind == "ServiceAccount" {
        if val
            .get("automountServiceAccountToken")
            .and_then(Value::as_bool)
            == Some(true)
        {
            attributes.insert("service_account_automount_explicit".into(), "true".into());
        }
    } else if kind == "Route"
        && val.pointer("/spec/to/kind").and_then(Value::as_str) == Some("Service")
        && let Some(svc_name) = val.pointer("/spec/to/name").and_then(Value::as_str)
    {
        edges.push(ResourceEdge {
            target_kind: "Service".into(),
            target_name: svc_name.to_string(),
            target_namespace: namespace.clone(),
            relation: "routes_to_service".into(),
        });
    }

    let (_, origin) = find_key_span(path, doc_src, doc_offset, "kind:", provenance);
    facts.resources.push(ResourceNode {
        id: format!(
            "{}/{}/{}",
            namespace.as_deref().unwrap_or("cluster"),
            kind,
            name
        ),
        kind: kind.to_string(),
        name,
        namespace,
        deployment_unit: deployment_unit.clone(),
        attributes,
        attribute_origins: DetMap::new(),
        labels,
        edges,
        origin,
    });
}

/// Missing input can invalidate a negative join while a known selector
/// still proves that a workload is selected.
pub fn invalidate_policy_absence(units: &mut [UnitFacts]) {
    for res in units.iter_mut().flat_map(|u| &mut u.resources) {
        if res
            .attributes
            .get("has_network_policy")
            .is_some_and(|v| v == "false")
        {
            res.attributes.remove("has_network_policy");
            res.attributes.remove("missing_network_policy");
        }
        if res
            .attributes
            .get("has_ingress_network_policy")
            .is_some_and(|v| v == "false")
        {
            res.attributes.remove("has_ingress_network_policy");
        }
        if res
            .attributes
            .get("has_egress_network_policy")
            .is_some_and(|v| v == "false")
        {
            res.attributes.remove("has_egress_network_policy");
        }
    }
}

fn helm_chart_root_for_path(path: &RepoPath) -> Option<&str> {
    let s = path.as_str();
    if let Some((prefix, _)) = s.split_once("/templates/") {
        Some(prefix)
    } else if s.starts_with("templates/") {
        Some("")
    } else {
        None
    }
}

fn path_is_under_dir(path: &str, dir: &str) -> bool {
    if dir.is_empty() {
        return true;
    }
    path == dir
        || path
            .strip_prefix(dir)
            .is_some_and(|rest| rest.starts_with('/'))
}

/// Conservatively invalidates negative NetworkPolicy absence facts only for deployment units
/// that could be affected by `skipped_paths`, or globally when `global_incomplete` is true.
pub fn invalidate_policy_absence_for_paths(
    units: &mut [UnitFacts],
    global_incomplete: bool,
    skipped_paths: &[&RepoPath],
) {
    invalidate_policy_absence_for_inputs(units, global_incomplete, skipped_paths, &[]);
}

/// Conservatively invalidates negative NetworkPolicy absence facts only for deployment units
/// that could be affected by `skipped_paths` or `excluded_paths`, or globally when
/// `global_incomplete` is true.
pub fn invalidate_policy_absence_for_inputs(
    units: &mut [UnitFacts],
    global_incomplete: bool,
    skipped_paths: &[&RepoPath],
    excluded_paths: &[String],
) {
    if global_incomplete {
        // A selected directory may still have unevaluated absence checks.
        // Tell consumers that those results cannot be closed by this scan.
        for unit in units.iter_mut() {
            if unit.resources.iter().any(|res| {
                res.attributes
                    .get("has_network_policy")
                    .is_some_and(|v| v == "false")
            }) {
                unit.boundary_notices.push((
                    DiagnosticCode::IncompletePolicyScope.as_str().into(),
                    "Cannot establish NetworkPolicy absence with restricted inputs".into(),
                ));
            }
        }
        invalidate_policy_absence(units);
        return;
    }
    let relevant_skips: Vec<&RepoPath> = skipped_paths
        .iter()
        .copied()
        .filter(|p| crate::is_helm_input_path(p) || crate::is_kustomize_input_path(p))
        .collect();
    if relevant_skips.is_empty() && excluded_paths.is_empty() {
        return;
    }
    for unit in units.iter_mut() {
        let chart_root = helm_chart_root_for_path(&unit.path);
        for res in &mut unit.resources {
            if !res
                .attributes
                .get("has_network_policy")
                .is_some_and(|v| v == "false")
            {
                continue;
            }
            let affected = match res.deployment_unit.as_deref() {
                Some(dep) if dep.starts_with("kustomize:") => {
                    relevant_skips
                        .iter()
                        .any(|p| crate::is_kustomize_input_path(p))
                        || excluded_paths.iter().any(|g| {
                            fouine_core::glob_may_match_extensions_in_dir(
                                g,
                                "",
                                true,
                                crate::KUSTOMIZE_INPUT_EXTENSIONS,
                            )
                        })
                }
                Some(dep) if dep.starts_with("helm:") => {
                    let root_dir = chart_root.unwrap_or("");
                    relevant_skips.iter().any(|p| {
                        crate::is_helm_input_path(p) && path_is_under_dir(p.as_str(), root_dir)
                    }) || excluded_paths.iter().any(|g| {
                        fouine_core::glob_may_match_extensions_in_dir(
                            g,
                            root_dir,
                            true,
                            crate::HELM_INPUT_EXTENSIONS,
                        )
                    })
                }
                Some(dep) => {
                    let dir = if dep == "root" { "" } else { dep };
                    relevant_skips.iter().any(|p| {
                        crate::is_k8s_manifest_path(p) && p.parent().unwrap_or("root") == dep
                    }) || excluded_paths.iter().any(|g| {
                        fouine_core::glob_may_match_extensions_in_dir(
                            g,
                            dir,
                            false,
                            crate::K8S_MANIFEST_EXTENSIONS,
                        )
                    })
                }
                None => true,
            };
            if affected {
                res.attributes.remove("has_network_policy");
                res.attributes.remove("missing_network_policy");
            }
        }
    }
}

/// Enriches Kubernetes workload `ResourceNode`s with cross-resource `has_network_policy`
/// facts within each deployment unit (`ADR-008 §2`), with zero hardcoded rule IDs in Rust.
pub fn annotate_k8s_cross_resource_facts(units: &mut [UnitFacts]) {
    let mut incomplete_units: DetSet<String> = DetSet::new();
    let mut any_unknown_dep_incomplete = false;
    for u in units.iter() {
        let is_inc = u.skipped.is_some()
            || u.boundary_notices.iter().any(|(id, _)| {
                id == DiagnosticCode::InvalidKubernetesYaml.as_str()
                    || id == DiagnosticCode::InvalidKustomization.as_str()
                    || id == DiagnosticCode::IacVariantLimit.as_str()
                    || id == DiagnosticCode::ResourceBudgetExceeded.as_str()
            });
        if !is_inc {
            continue;
        }
        if u.resources.is_empty() {
            if matches!(
                u.path.file_name(),
                "kustomization.yaml" | "kustomization.yml"
            ) {
                incomplete_units.insert(format!("kustomize:{}", u.path.parent().unwrap_or("")));
            } else {
                incomplete_units.insert(u.path.parent().unwrap_or("root").to_string());
            }
        } else {
            for r in &u.resources {
                if let Some(ref dep) = r.deployment_unit {
                    incomplete_units.insert(dep.clone());
                } else {
                    any_unknown_dep_incomplete = true;
                }
            }
        }
    }
    type ScopeKey = (Option<String>, Option<String>);
    type WorkloadEntry = (String, String, DetMap<String, String>);
    struct NetPolEntry {
        labels: Option<DetMap<String, String>>,
        ingress: bool,
        egress: bool,
    }
    let mut selectors: DetMap<ScopeKey, Vec<NetPolEntry>> = DetMap::new();
    for res in units.iter().flat_map(|u| &u.resources) {
        if res.kind == "NetworkPolicy" {
            let ingress = res
                .attributes
                .get("covers_ingress")
                .is_none_or(|v| v == "true");
            let egress = res
                .attributes
                .get("covers_egress")
                .is_some_and(|v| v == "true");
            selectors
                .entry((res.deployment_unit.clone(), res.namespace.clone()))
                .or_default()
                .push(NetPolEntry {
                    labels: (!res.attributes.contains_key("selector_unknown"))
                        .then(|| res.labels.clone()),
                    ingress,
                    egress,
                });
        }
    }

    // Collect workload names + labels per (deployment_unit, namespace) for Service selector edges.
    let mut workloads_by_scope: DetMap<ScopeKey, Vec<WorkloadEntry>> = DetMap::new();
    for res in units.iter().flat_map(|u| &u.resources) {
        if matches!(
            res.kind.as_str(),
            "Deployment" | "StatefulSet" | "DaemonSet" | "Job" | "CronJob" | "Pod"
        ) {
            workloads_by_scope
                .entry((res.deployment_unit.clone(), res.namespace.clone()))
                .or_default()
                .push((res.kind.clone(), res.name.clone(), res.labels.clone()));
        }
    }

    for unit in units.iter_mut() {
        for res in &mut unit.resources {
            if res.kind == "Service" && !res.labels.is_empty() {
                let scope = (res.deployment_unit.clone(), res.namespace.clone());
                if let Some(wls) = workloads_by_scope.get(&scope) {
                    for (wk, wn, wlabels) in wls {
                        if res.labels.iter().all(|(k, v)| wlabels.get(k) == Some(v)) {
                            let edge = ResourceEdge {
                                target_kind: wk.clone(),
                                target_name: wn.clone(),
                                target_namespace: res.namespace.clone(),
                                relation: "selects_workload".into(),
                            };
                            if !res.edges.contains(&edge) {
                                res.edges.push(edge);
                            }
                        }
                    }
                }
                continue;
            }
            let is_workload = matches!(
                res.kind.as_str(),
                "Deployment" | "StatefulSet" | "DaemonSet" | "Job" | "CronJob" | "Pod"
            );
            if !is_workload {
                continue;
            }
            let unit_incomplete = any_unknown_dep_incomplete
                || res
                    .deployment_unit
                    .as_deref()
                    .is_some_and(|d| incomplete_units.contains(d));
            let policies = selectors.get(&(res.deployment_unit.clone(), res.namespace.clone()));
            let has_unknown_sel =
                policies.is_some_and(|list| list.iter().any(|p| p.labels.is_none()));
            let matches_sel = |sel: &Option<DetMap<String, String>>| {
                sel.as_ref()
                    .is_some_and(|s| s.iter().all(|(k, v)| res.labels.get(k) == Some(v)))
            };
            let covered = policies.is_some_and(|list| list.iter().any(|p| matches_sel(&p.labels)));
            let covered_ingress = policies
                .is_some_and(|list| list.iter().any(|p| p.ingress && matches_sel(&p.labels)));
            let covered_egress = policies
                .is_some_and(|list| list.iter().any(|p| p.egress && matches_sel(&p.labels)));
            if !covered && (unit_incomplete || has_unknown_sel) {
                res.attributes.remove("has_network_policy");
                res.attributes.remove("missing_network_policy");
                res.attributes.remove("has_ingress_network_policy");
                res.attributes.remove("has_egress_network_policy");
                continue;
            }
            res.attributes
                .insert("has_network_policy".into(), covered.to_string());
            res.attributes.insert(
                "missing_network_policy".into(),
                (policies.is_some() && !covered).to_string(),
            );
            if covered_ingress || !(unit_incomplete || has_unknown_sel) {
                res.attributes.insert(
                    "has_ingress_network_policy".into(),
                    covered_ingress.to_string(),
                );
            } else {
                res.attributes.remove("has_ingress_network_policy");
            }
            if covered_egress || !(unit_incomplete || has_unknown_sel) {
                res.attributes.insert(
                    "has_egress_network_policy".into(),
                    covered_egress.to_string(),
                );
            } else {
                res.attributes.remove("has_egress_network_policy");
            }
        }
    }
}

/// Resolves Kustomize `kustomization.yaml` overlays (`resources:` + strategic-merge `patches:` /
/// `patchesStrategicMerge:`), merging patches onto referenced base manifests with `OriginSpan`
/// provenance (`ADR-008 §2`).
pub fn analyze_kustomize_overlays(
    files: &DetMap<RepoPath, String>,
    skip_paths: &DetSet<RepoPath>,
    limits: FuelLimits,
    known_rule_ids: Option<&DetSet<String>>,
) -> Vec<UnitFacts> {
    let mut out = Vec::new();
    let variant_limit = limits.max_iac_variants.max(1);
    let mut processed_variants = 0usize;
    let mut total_nodes = 0usize;

    let empty_unit = |path: &RepoPath, src: &str, desc: DiagnosticCode, detail: String| {
        let mut unit = UnitFacts {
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
            boundary_notices: vec![(desc.as_str().to_string(), detail)],
        };
        unit.boundary_notices.sort();
        unit.boundary_notices.dedup();
        unit
    };

    for (kpath, ksrc) in files {
        if skip_paths.contains(kpath) {
            continue;
        }
        let fname = kpath.file_name();
        if fname != "kustomization.yaml" && fname != "kustomization.yml" {
            continue;
        }
        if processed_variants >= variant_limit {
            out.push(empty_unit(
                kpath,
                ksrc,
                DiagnosticCode::IacVariantLimit,
                format!("Kustomize overlay count exceeded max_iac_variants ({variant_limit})"),
            ));
            break;
        }
        processed_variants += 1;

        let Ok(kdoc) = serde_saphyr::from_str::<Value>(ksrc) else {
            out.push(empty_unit(
                kpath,
                ksrc,
                DiagnosticCode::InvalidKustomization,
                "Cannot parse Kustomization manifest".into(),
            ));
            continue;
        };
        let kdir = kpath.parent().unwrap_or("");
        let mut patch_docs: Vec<(RepoPath, Value)> = Vec::new();
        let mut notices: Vec<(String, String)> = Vec::new();

        for patch_key in ["patchesStrategicMerge", "patches"] {
            if let Some(seq) = kdoc.get(patch_key).and_then(|v| v.as_array()) {
                for item in seq {
                    let rel = item
                        .as_str()
                        .or_else(|| item.get("path").and_then(|p| p.as_str()));
                    if let Some(r) = rel {
                        match resolve_rel_path(kdir, r) {
                            Some(resolved) => match files.get(&resolved) {
                                Some(psrc) => match serde_saphyr::from_str::<Value>(psrc) {
                                    Ok(pval) => patch_docs.push((resolved, pval)),
                                    Err(_) => notices.push((
                                        DiagnosticCode::InvalidKustomization.as_str().to_string(),
                                        "Cannot parse Kustomize patch".into(),
                                    )),
                                },
                                None => notices.push((
                                    DiagnosticCode::InvalidKustomization.as_str().to_string(),
                                    "Missing Kustomize patch".into(),
                                )),
                            },
                            None => notices.push((
                                DiagnosticCode::InvalidKustomization.as_str().to_string(),
                                "Kustomize patch path escapes workspace".into(),
                            )),
                        }
                    }
                }
            }
        }

        if let Some(resources) = kdoc.get("resources").and_then(|v| v.as_array()) {
            for res_item in resources {
                if total_nodes >= limits.max_graph_nodes {
                    notices.push((
                        DiagnosticCode::ResourceBudgetExceeded.as_str().to_string(),
                        format!(
                            "Kustomize graph node limit exceeded ({})",
                            limits.max_graph_nodes
                        ),
                    ));
                    break;
                }
                let Some(rel) = res_item.as_str() else {
                    continue;
                };
                let Some(res_path) = resolve_rel_path(kdir, rel) else {
                    notices.push((
                        DiagnosticCode::InvalidKustomization.as_str().to_string(),
                        "Kustomize resource path escapes workspace".into(),
                    ));
                    continue;
                };
                let Some(base_src) = files.get(&res_path) else {
                    notices.push((
                        DiagnosticCode::InvalidKustomization.as_str().to_string(),
                        "Missing Kustomize resource".into(),
                    ));
                    continue;
                };
                let Ok(mut base_val) = serde_saphyr::from_str::<Value>(base_src) else {
                    notices.push((
                        DiagnosticCode::InvalidKustomization.as_str().to_string(),
                        "Cannot parse Kustomize resource".into(),
                    ));
                    continue;
                };
                if patch_docs.is_empty() {
                    continue;
                }
                let base_kind = base_val
                    .get("kind")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let base_name = base_val
                    .get("metadata")
                    .and_then(|m| m.get("name"))
                    .and_then(|n| n.as_str())
                    .unwrap_or("")
                    .to_string();

                let mut applied_patch_path = None;
                let mut merge_failed = false;
                for (ppath, pval) in &patch_docs {
                    let pk = pval.get("kind").and_then(|v| v.as_str()).unwrap_or("");
                    let pn = pval
                        .get("metadata")
                        .and_then(|m| m.get("name"))
                        .and_then(|n| n.as_str())
                        .unwrap_or("");
                    if pk == base_kind && pn == base_name {
                        match strategic_merge_yaml(
                            base_val.clone(),
                            pval.clone(),
                            limits.max_expr_depth,
                        ) {
                            Ok(merged) => {
                                base_val = merged;
                                applied_patch_path = Some(ppath.clone());
                            }
                            Err(_) => {
                                notices.push((
                                    DiagnosticCode::ResourceBudgetExceeded.as_str().to_string(),
                                    format!(
                                        "Kustomize strategic merge exceeded max_expr_depth ({}) for `{}`",
                                        limits.max_expr_depth,
                                        ppath.as_str()
                                    ),
                                ));
                                merge_failed = true;
                                break;
                            }
                        }
                    }
                }
                if merge_failed {
                    continue;
                }

                if let Some(ppath) = applied_patch_path
                    && let Ok(merged_yaml) = serde_saphyr::to_string(&base_val)
                {
                    let mut unit = analyze_k8s_documents(
                        &ppath,
                        &merged_yaml,
                        None,
                        Some(format!("kustomize:{kdir}")),
                        known_rule_ids,
                    );
                    if total_nodes + unit.resources.len() > limits.max_graph_nodes {
                        let keep = limits.max_graph_nodes.saturating_sub(total_nodes);
                        unit.resources.truncate(keep);
                        unit.boundary_notices.push((
                            DiagnosticCode::ResourceBudgetExceeded.as_str().to_string(),
                            format!(
                                "Kustomize graph node limit exceeded ({})",
                                limits.max_graph_nodes
                            ),
                        ));
                    }
                    total_nodes += unit.resources.len();
                    for f in &mut unit.ast_findings {
                        f.origin = Some(OriginSpan {
                            template_span: FileSpan {
                                path: res_path.clone(),
                                span: SourceSpan::new(0, 1),
                            },
                            value_origin: Some(Box::new(FileSpan {
                                path: ppath.clone(),
                                span: SourceSpan::new(0, 1),
                            })),
                            helper_chain: Vec::new(),
                        });
                    }
                    out.push(unit);
                }
            }
        }

        if !notices.is_empty() {
            notices.sort();
            notices.dedup();
            let mut u = UnitFacts {
                file_id: FileId::from_path(kpath),
                path: kpath.clone(),
                language: LanguageId::Kubernetes,
                content_digest: ContentDigest::hash("fouine.src.v1", &[ksrc.as_bytes()]),
                declarations: Vec::new(),
                imports: ImportScope::default(),
                callables: DetMap::new(),
                resources: Vec::new(),
                suppressions: Vec::new(),
                invalid_suppression_lines: Vec::new(),
                ast_findings: Vec::new(),
                spans: SpanTable::default(),
                skipped: None,
                boundary_notices: notices,
            };
            u.boundary_notices.sort();
            u.boundary_notices.dedup();
            out.push(u);
        }
    }
    out
}

fn resolve_rel_path(base_dir: &str, rel: &str) -> Option<RepoPath> {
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
    RepoPath::new(parts.join("/")).ok()
}

fn strategic_merge_yaml(
    base: Value,
    patch: Value,
    remaining_depth: usize,
) -> Result<Value, SkipReason> {
    if remaining_depth == 0 {
        return Err(SkipReason::ResourceLimit);
    }
    match (base, patch) {
        (Value::Object(mut bm), Value::Object(pm)) => {
            for (k, pv) in pm {
                if let Some(bv) = bm.remove(&k) {
                    bm.insert(k, strategic_merge_yaml(bv, pv, remaining_depth - 1)?);
                } else {
                    bm.insert(k, pv);
                }
            }
            Ok(Value::Object(bm))
        }
        (Value::Array(mut bs), Value::Array(ps)) => {
            // Merge Kubernetes container lists by `name` key when present!
            for p_item in ps {
                if let Some(pname) = p_item.get("name").and_then(|v| v.as_str())
                    && let Some(pos) = bs
                        .iter()
                        .position(|b| b.get("name").and_then(|v| v.as_str()) == Some(pname))
                {
                    let existing = bs.remove(pos);
                    bs.insert(
                        pos,
                        strategic_merge_yaml(existing, p_item, remaining_depth - 1)?,
                    );
                    continue;
                }
                bs.push(p_item);
            }
            Ok(Value::Array(bs))
        }
        (_, pv) => Ok(pv),
    }
}
