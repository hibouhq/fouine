//! Resolve only explicit local build contexts. COPY edges never inherit a user.
use super::docker::{BuildInputs, analyze_dockerfile_for_target};
use fouine_core::{DetMap, DetSet, FuelLimits, RepoPath};
use fouine_ir::{FileSpan, ResourceNode, SourceSpan, UnitFacts};

type BuildCacheKey = (RepoPath, Option<String>, Vec<(String, String)>);
type StageSigKey = (usize, String, Vec<(String, String)>);

struct Build {
    file: usize,
    stage: ResourceNode,
    parent: Option<(RepoPath, String)>,
    declaration: FileSpan,
    reachable: DetSet<String>,
}

fn incomplete(unit: &mut UnitFacts) {
    let code = "fouine.boundary.unresolved_build";
    if !unit.boundary_notices.iter().any(|(c, _)| c == code) {
        unit.boundary_notices.push((
            code.into(),
            "Build target is missing, ambiguous, cyclic or outside analysis limits".into(),
        ));
    }
}

pub(super) fn resolve(
    units: &mut [UnitFacts],
    files: &DetMap<RepoPath, String>,
    mut inputs: BuildInputs,
    limits: FuelLimits,
) {
    if inputs.is_empty() {
        return;
    }
    let dockerfiles: DetMap<_, _> = units
        .iter()
        .enumerate()
        .filter(|(_, u)| super::is_dockerfile_path(&u.path))
        .map(|(i, u)| (u.path.clone(), i))
        .collect();
    let mut builds = DetMap::new();
    let mut parsed_cache: DetMap<BuildCacheKey, UnitFacts> = DetMap::new();
    let mut remaining = limits.max_workspace_bytes;
    let mut steps = limits.max_graph_join_steps;
    let mut targeted = DetSet::new();
    for unit in units
        .iter_mut()
        .filter(|u| super::is_docker_bake_path(&u.path) || super::is_compose_path(&u.path))
    {
        let mut partial = false;
        let mut descriptors = DetSet::new();
        for res in &unit.resources {
            let Some(edge) = res.edges.iter().find(|e| e.relation == "builds_dockerfile") else {
                continue;
            };
            let key = (unit.path.clone(), res.name.clone());
            if !descriptors.insert(key.clone()) {
                builds.remove(&key);
                partial = true;
                continue;
            }
            let Some(args) = inputs.remove(&key) else {
                continue;
            };
            let Some(path) = RepoPath::new(&edge.target_name)
                .ok()
                .filter(|path| dockerfiles.contains_key(path))
            else {
                partial = true;
                continue;
            };
            let file = dockerfiles[&path];
            let src = &files[&path];
            if builds.len() >= limits.max_iac_variants {
                partial = true;
                break;
            }
            let mut sorted_args: Vec<(String, String)> =
                args.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
            sorted_args.sort();
            let cache_key = (path.clone(), edge.target_namespace.clone(), sorted_args);
            let parsed = if let Some(hit) = parsed_cache.get(&cache_key) {
                hit.clone()
            } else {
                if src.len() > remaining {
                    partial = true;
                    continue;
                }
                remaining -= src.len();
                let unit_parsed = analyze_dockerfile_for_target(
                    &path,
                    src,
                    edge.target_namespace.as_deref(),
                    &args,
                    None,
                    limits,
                    None,
                );
                parsed_cache.insert(cache_key, unit_parsed.clone());
                unit_parsed
            };
            if !parsed.boundary_notices.is_empty() {
                partial = true;
                continue;
            }
            let Some(mut stage) = parsed
                .resources
                .iter()
                .find(|r| r.kind == "DockerStage" && r.attributes["is_selected_stage"] == "true")
                .cloned()
            else {
                partial = true;
                continue;
            };
            // Trace local FROM aliases back to the external context used by this stage.
            let mut base = &stage;
            let mut by_name = DetMap::new();
            for node in parsed.resources.iter().filter(|r| r.kind == "DockerStage") {
                by_name.insert(node.name.as_str(), node);
            }
            let mut reachable = DetSet::from([base.name.clone()]);
            let mut stage_cyclic = false;
            while let Some(parent) = base.edges.iter().find(|e| e.relation == "inherits_from") {
                if steps == 0 {
                    break;
                }
                steps -= 1;
                let Some(next) = by_name.get(parent.target_name.as_str()) else {
                    break;
                };
                if !reachable.insert(next.name.clone()) {
                    stage_cyclic = true;
                    break;
                }
                base = next;
            }
            if stage_cyclic || steps == 0 {
                partial = true;
                continue;
            }
            let parent = res
                .edges
                .iter()
                .find(|e| {
                    e.relation == "uses_context"
                        && e.target_namespace.as_ref() == base.attributes.get("base_image")
                        && matches!(
                            e.target_kind.as_str(),
                            "DockerBakeTarget" | "ComposeService"
                        )
                })
                .map(|e| (unit.path.clone(), e.target_name.clone()));
            let declaration = res
                .origin
                .as_ref()
                .map(|o| o.template_span.clone())
                .unwrap_or_else(|| FileSpan {
                    path: unit.path.clone(),
                    span: SourceSpan::new(0, 1),
                });
            stage.id = format!("build:{}:{}:{}", unit.path.as_str(), res.name, stage.id);
            stage.deployment_unit = Some(unit.path.as_str().into());
            if let Some(origin) = stage.origin.as_mut() {
                origin.helper_chain.push(declaration.clone());
            }
            builds.insert(
                key,
                Build {
                    file,
                    stage,
                    parent,
                    declaration,
                    reachable,
                },
            );
        }
        if partial {
            incomplete(unit);
        }
    }

    let mut replaced = DetSet::new();
    let mut emitted_stage_keys: DetMap<StageSigKey, usize> = DetMap::new();
    for build in builds.values() {
        let unit = &mut units[build.file];
        if targeted.insert(build.file) {
            for stage in unit
                .resources
                .iter_mut()
                .filter(|r| r.kind == "DockerStage")
            {
                stage
                    .attributes
                    .insert("is_selected_stage".into(), "false".into());
            }
        }
        let mut stage = build.stage.clone();
        let mut cursor = build;
        let mut visited = DetSet::new();
        let mut chain = Vec::new();
        let mut source = None;
        while let Some(key) = &cursor.parent {
            if steps == 0 || !visited.insert(key) || visited.len() > limits.max_expr_depth {
                incomplete(unit);
                break;
            }
            steps -= 1;
            let Some(upstream) = builds.get(key) else {
                incomplete(unit);
                break;
            };
            chain.push(cursor.declaration.clone());
            if source.is_none() && upstream.stage.attribute_origins.contains_key("user") {
                source = Some((&upstream.stage, chain.len()));
            }
            cursor = upstream;
        }
        // Preserve explicit local evidence even if an upstream build is incomplete.
        if cursor.parent.is_some() {
            source = None;
        }
        for resource in &mut unit.resources {
            if resource.kind == "DockerInstruction"
                && resource
                    .attributes
                    .get("stage")
                    .is_some_and(|s| build.reachable.contains(s))
                && matches!(
                    resource.attributes.get("instruction").map(String::as_str),
                    Some("ARG" | "ENV")
                )
                && let Some(origin) = resource.origin.as_mut()
                && origin.helper_chain.is_empty()
            {
                origin.helper_chain.push(build.declaration.clone());
            }
        }
        if !stage.attribute_origins.contains_key("user")
            && let Some((parent, n)) = source
        {
            for attr in ["user", "user_known"] {
                stage
                    .attributes
                    .insert(attr.into(), parent.attributes[attr].clone());
            }
            if let Some(mut origin) = stage.origin.clone() {
                origin.value_origin = parent
                    .attribute_origins
                    .get("user")
                    .and_then(|o| o.value_origin.clone())
                    .or_else(|| {
                        parent
                            .origin
                            .as_ref()
                            .map(|o| Box::new(o.template_span.clone()))
                    });
                origin.helper_chain = chain.into_iter().take(n).rev().collect();
                stage.attribute_origins.insert("user".into(), origin);
            }
        } else if let Some(origin) = stage.attribute_origins.get_mut("user") {
            origin.helper_chain.push(build.declaration.clone());
        }
        let sig_key = (
            build.file,
            stage.name.clone(),
            stage
                .attributes
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect::<Vec<_>>(),
        );
        if replaced.insert((build.file, stage.name.clone()))
            && let Some(pos) = unit
                .resources
                .iter()
                .position(|r| r.kind == "DockerStage" && r.name == stage.name)
        {
            stage.id = unit.resources[pos].id.clone();
            unit.resources[pos] = stage;
            emitted_stage_keys.insert(sig_key, pos);
        } else if let Some(&existing_pos) = emitted_stage_keys.get(&sig_key) {
            // Merge contributing declaration path into helper_chain so cache invalidation tracks all variants.
            if let Some(origin) = unit.resources[existing_pos].origin.as_mut()
                && !origin.helper_chain.contains(&build.declaration)
            {
                origin.helper_chain.push(build.declaration.clone());
            }
        } else {
            let pos = unit.resources.len();
            unit.resources.push(stage);
            emitted_stage_keys.insert(sig_key, pos);
        }
    }
}
