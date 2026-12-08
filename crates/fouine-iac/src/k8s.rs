#![forbid(unsafe_code)]

use serde_json::Value;

use fouine_core::{
    ContentDigest, DetMap, DetSet, FileId, RepoPath, SuppressionPolicy, extract_suppressions,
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
        if !trimmed.is_empty()
            && let Ok(val) = serde_saphyr::from_str::<Value>(trimmed)
        {
            extract_k8s_resource(
                path,
                raw_doc,
                doc_byte_offset,
                &val,
                provenance,
                &deployment_unit,
                &mut facts,
            );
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
        if let Some(pod_lbls) = val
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
            let automount = ps
                .get("automountServiceAccountToken")
                .and_then(|v| v.as_bool())
                .unwrap_or(true);
            attributes.insert("automountServiceAccountToken".into(), automount.to_string());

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

            let pod_run_as_non_root = ps
                .get("securityContext")
                .and_then(|sc| sc.get("runAsNonRoot"))
                .and_then(|v| v.as_bool());

            for container_list_key in ["containers", "initContainers"] {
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
                        if let Some(uid) =
                            sc.and_then(|s| s.get("runAsUser")).and_then(|v| v.as_u64())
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
                            if let (_, Some(orig)) =
                                find_key_span(path, doc_src, doc_offset, img, provenance)
                            {
                                c_origins.insert("image".into(), orig);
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
                target_namespace: namespace.clone(),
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
        if let Some(match_labels) = val
            .get("spec")
            .and_then(|s| s.get("podSelector"))
            .and_then(|p| p.get("matchLabels"))
            .and_then(|m| m.as_object())
        {
            for (ks, v) in match_labels {
                if let Some(vs) = v.as_str() {
                    labels.insert(ks.clone(), vs.to_string());
                }
            }
        }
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

/// Enriches Kubernetes workload `ResourceNode`s with cross-resource `has_network_policy`
/// facts within each deployment unit (`ADR-008 §2`), with zero hardcoded rule IDs in Rust.
pub fn annotate_k8s_cross_resource_facts(units: &mut [UnitFacts]) {
    let mut netpol_selectors: Vec<(Option<String>, DetMap<String, String>)> = Vec::new();
    for unit in units.iter() {
        for res in &unit.resources {
            if res.kind == "NetworkPolicy" {
                netpol_selectors.push((res.deployment_unit.clone(), res.labels.clone()));
            }
        }
    }

    for unit in units.iter_mut() {
        for res in &mut unit.resources {
            let is_workload = matches!(
                res.kind.as_str(),
                "Deployment" | "StatefulSet" | "DaemonSet" | "Job" | "CronJob" | "Pod"
            );
            if !is_workload {
                continue;
            }
            let unit_has_any_netpol = netpol_selectors
                .iter()
                .any(|(du, _)| du == &res.deployment_unit);
            let covered = netpol_selectors.iter().any(|(du, sel)| {
                du == &res.deployment_unit
                    && (sel.is_empty() || sel.iter().all(|(k, v)| res.labels.get(k) == Some(v)))
            });
            res.attributes
                .insert("has_network_policy".into(), covered.to_string());
            res.attributes.insert(
                "missing_network_policy".into(),
                (unit_has_any_netpol && !covered).to_string(),
            );
        }
    }
}

/// Resolves Kustomize `kustomization.yaml` overlays (`resources:` + strategic-merge `patches:` /
/// `patchesStrategicMerge:`), merging patches onto referenced base manifests with `OriginSpan`
/// provenance (`ADR-008 §2`).
pub fn analyze_kustomize_overlays(
    files: &DetMap<RepoPath, String>,
    skip_paths: &DetSet<RepoPath>,
    known_rule_ids: Option<&DetSet<String>>,
) -> Vec<UnitFacts> {
    let mut out = Vec::new();
    for (kpath, ksrc) in files {
        if skip_paths.contains(kpath) {
            continue;
        }
        let fname = kpath.file_name();
        if fname != "kustomization.yaml" && fname != "kustomization.yml" {
            continue;
        }
        let Ok(kdoc) = serde_saphyr::from_str::<Value>(ksrc) else {
            continue;
        };
        let kdir = kpath.parent().unwrap_or("");
        let mut patch_docs: Vec<(RepoPath, Value)> = Vec::new();

        for patch_key in ["patchesStrategicMerge", "patches"] {
            if let Some(seq) = kdoc.get(patch_key).and_then(|v| v.as_array()) {
                for item in seq {
                    let rel = item
                        .as_str()
                        .or_else(|| item.get("path").and_then(|p| p.as_str()));
                    if let Some(r) = rel
                        && let Some(resolved) = resolve_rel_path(kdir, r)
                        && let Some(psrc) = files.get(&resolved)
                        && let Ok(pval) = serde_saphyr::from_str::<Value>(psrc)
                    {
                        patch_docs.push((resolved, pval));
                    }
                }
            }
        }

        if patch_docs.is_empty() {
            continue;
        }

        if let Some(resources) = kdoc.get("resources").and_then(|v| v.as_array()) {
            for res_item in resources {
                let Some(rel) = res_item.as_str() else {
                    continue;
                };
                let Some(res_path) = resolve_rel_path(kdir, rel) else {
                    continue;
                };
                let Some(base_src) = files.get(&res_path) else {
                    continue;
                };
                let Ok(mut base_val) = serde_saphyr::from_str::<Value>(base_src) else {
                    continue;
                };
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
                for (ppath, pval) in &patch_docs {
                    let pk = pval.get("kind").and_then(|v| v.as_str()).unwrap_or("");
                    let pn = pval
                        .get("metadata")
                        .and_then(|m| m.get("name"))
                        .and_then(|n| n.as_str())
                        .unwrap_or("");
                    if pk == base_kind && pn == base_name {
                        base_val = strategic_merge_yaml(base_val, pval.clone());
                        applied_patch_path = Some(ppath.clone());
                    }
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

fn strategic_merge_yaml(base: Value, patch: Value) -> Value {
    match (base, patch) {
        (Value::Object(mut bm), Value::Object(pm)) => {
            for (k, pv) in pm {
                if let Some(bv) = bm.remove(&k) {
                    bm.insert(k, strategic_merge_yaml(bv, pv));
                } else {
                    bm.insert(k, pv);
                }
            }
            Value::Object(bm)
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
                    bs.insert(pos, strategic_merge_yaml(existing, p_item));
                    continue;
                }
                bs.push(p_item);
            }
            Value::Array(bs)
        }
        (_, pv) => pv,
    }
}
