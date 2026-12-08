#![forbid(unsafe_code)]

use fouine_core::{CallableId, DetMap, DetSet, RepoPath};
use fouine_ir::{CallableIr, FlowStmt, SymbolKind, UnitFacts};

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DispatchResolution {
    Targets(Vec<CallableId>),
    Megamorphic,
    Unresolved,
}

/// Project-wide deterministic symbol, type hierarchy, DI, and call graph (`ADR-004 §2`).
#[derive(Clone, Debug, Default)]
pub struct SymbolGraph {
    pub callables: DetMap<CallableId, (RepoPath, CallableIr)>,
    pub by_qualified_name: DetMap<String, DetSet<CallableId>>,
    pub by_simple_name_arity: DetMap<(String, u16), DetSet<CallableId>>,
    pub methods_by_type: DetMap<(String, String, u16), DetSet<CallableId>>,
    pub subtypes: DetMap<String, DetSet<String>>,
    pub di_beans: DetSet<String>,
    pub primary_beans: DetSet<String>,
    pub scip_overrides: DetMap<(RepoPath, u32), CallableId>,
    pub call_edges: DetMap<CallableId, DetSet<CallableId>>,
}

impl SymbolGraph {
    pub fn build(units: &[UnitFacts], max_dispatch_targets: usize) -> Self {
        Self::build_with_scip(units, max_dispatch_targets, DetMap::new())
    }

    pub fn build_with_scip(
        units: &[UnitFacts],
        max_dispatch_targets: usize,
        scip_overrides: DetMap<(RepoPath, u32), CallableId>,
    ) -> Self {
        let mut graph = Self {
            scip_overrides,
            ..Default::default()
        };

        let mut direct_subtypes: DetMap<String, DetSet<String>> = DetMap::new();

        for unit in units {
            for decl in &unit.declarations {
                if matches!(
                    decl.kind,
                    SymbolKind::Class
                        | SymbolKind::Interface
                        | SymbolKind::Trait
                        | SymbolKind::Struct
                        | SymbolKind::Bean
                ) {
                    for super_ty in &decl.super_types {
                        direct_subtypes
                            .entry(super_ty.clone())
                            .or_default()
                            .insert(decl.qualified_name.clone());
                        if let Some(simple_super) = super_ty.rsplit('.').next() {
                            direct_subtypes
                                .entry(simple_super.to_string())
                                .or_default()
                                .insert(decl.qualified_name.clone());
                        }
                    }
                    if decl.kind == SymbolKind::Bean
                        || decl.annotations.iter().any(|a| {
                            matches!(
                                a.as_str(),
                                "Service"
                                    | "Component"
                                    | "Repository"
                                    | "Controller"
                                    | "RestController"
                                    | "Bean"
                                    | "Primary"
                            )
                        })
                    {
                        graph.di_beans.insert(decl.qualified_name.clone());
                        if decl.annotations.iter().any(|a| a == "Primary") {
                            graph.primary_beans.insert(decl.qualified_name.clone());
                        }
                    }
                }
            }

            for (&cid, ir) in &unit.callables {
                graph.callables.insert(cid, (unit.path.clone(), ir.clone()));
                graph
                    .by_qualified_name
                    .entry(ir.qualified_name.clone())
                    .or_default()
                    .insert(cid);

                let arity = ir.arity();
                if let Some((owner, method)) = split_owner_method(&ir.qualified_name) {
                    graph
                        .by_simple_name_arity
                        .entry((method.to_string(), arity))
                        .or_default()
                        .insert(cid);
                    graph
                        .methods_by_type
                        .entry((owner.to_string(), method.to_string(), arity))
                        .or_default()
                        .insert(cid);
                    if let Some(simple_owner) = owner.rsplit('.').next() {
                        graph
                            .methods_by_type
                            .entry((simple_owner.to_string(), method.to_string(), arity))
                            .or_default()
                            .insert(cid);
                    }
                } else {
                    graph
                        .by_simple_name_arity
                        .entry((ir.qualified_name.clone(), arity))
                        .or_default()
                        .insert(cid);
                }
            }
        }

        for base in direct_subtypes.keys() {
            let mut visited = DetSet::new();
            let mut stack: Vec<String> = direct_subtypes
                .get(base)
                .map(|s| s.iter().cloned().collect())
                .unwrap_or_default();
            while let Some(sub) = stack.pop() {
                if visited.insert(sub.clone())
                    && let Some(children) = direct_subtypes.get(&sub)
                {
                    for child in children {
                        if !visited.contains(child) {
                            stack.push(child.clone());
                        }
                    }
                }
            }
            graph.subtypes.insert(base.clone(), visited);
        }

        let all_ids: Vec<CallableId> = graph.callables.keys().copied().collect();
        for cid in all_ids {
            let Some((path, ir)) = graph.callables.get(&cid).cloned() else {
                continue;
            };
            let mut edges = DetSet::new();
            for block in &ir.blocks {
                for stmt in &block.statements {
                    match stmt {
                        FlowStmt::CallStatic { target, args, .. } => {
                            if let DispatchResolution::Targets(targets) = graph.resolve_static_call(
                                target,
                                u16::try_from(args.len()).unwrap_or(u16::MAX),
                                max_dispatch_targets,
                            ) {
                                edges.extend(targets);
                            }
                        }
                        FlowStmt::CallVirtual {
                            receiver,
                            receiver_type_hint,
                            method,
                            arity,
                            ..
                        } => {
                            let hint = receiver_type_hint.as_deref().or_else(|| {
                                ir.local_types.get(&receiver.local).map(String::as_str)
                            });
                            if let DispatchResolution::Targets(targets) = graph
                                .resolve_virtual_call(hint, method, *arity, max_dispatch_targets)
                            {
                                edges.extend(targets);
                            }
                        }
                        FlowStmt::ClosureMake { callee, .. }
                            if graph.callables.contains_key(callee) =>
                        {
                            edges.insert(*callee);
                        }
                        _ => {}
                    }
                }
            }
            for ((scip_path, _), target_cid) in &graph.scip_overrides {
                if scip_path == &path && graph.callables.contains_key(target_cid) {
                    edges.insert(*target_cid);
                }
            }
            graph.call_edges.insert(cid, edges);
        }

        graph
    }

    pub fn resolve_static_call(
        &self,
        target: &str,
        arity: u16,
        max_dispatch_targets: usize,
    ) -> DispatchResolution {
        if let Some(exact) = self.by_qualified_name.get(target) {
            return bound_targets(exact, max_dispatch_targets);
        }

        let simple = target
            .rsplit("::")
            .next()
            .and_then(|s| s.rsplit('.').next())
            .unwrap_or(target);
        if let Some(candidates) = self.by_simple_name_arity.get(&(simple.to_string(), arity)) {
            return bound_targets(candidates, max_dispatch_targets);
        }

        DispatchResolution::Unresolved
    }

    pub fn resolve_virtual_call(
        &self,
        receiver_type_hint: Option<&str>,
        method: &str,
        arity: u16,
        max_dispatch_targets: usize,
    ) -> DispatchResolution {
        let mut resolved = DetSet::new();

        if let Some(ty) = receiver_type_hint {
            if let Some(direct) =
                self.methods_by_type
                    .get(&(ty.to_string(), method.to_string(), arity))
            {
                resolved.extend(direct.iter().copied());
            }
            if let Some(subs) = self.subtypes.get(ty) {
                let primary_subs: Vec<&String> = subs
                    .iter()
                    .filter(|s| self.primary_beans.contains(*s))
                    .collect();
                let bean_subs: Vec<&String> =
                    subs.iter().filter(|s| self.di_beans.contains(*s)).collect();
                let candidates: Vec<&String> = if primary_subs.len() == 1 {
                    primary_subs
                } else if !bean_subs.is_empty() {
                    bean_subs
                } else {
                    subs.iter().collect()
                };
                for sub in candidates {
                    if let Some(m) =
                        self.methods_by_type
                            .get(&(sub.clone(), method.to_string(), arity))
                    {
                        resolved.extend(m.iter().copied());
                    }
                }
            }
        }

        if resolved.is_empty()
            && let Some(by_name) = self.by_simple_name_arity.get(&(method.to_string(), arity))
        {
            resolved.extend(by_name.iter().copied());
        }

        if resolved.is_empty() {
            DispatchResolution::Unresolved
        } else {
            bound_targets(&resolved, max_dispatch_targets)
        }
    }
}

fn bound_targets(targets: &DetSet<CallableId>, max_dispatch_targets: usize) -> DispatchResolution {
    if targets.is_empty() {
        DispatchResolution::Unresolved
    } else if targets.len() > max_dispatch_targets {
        DispatchResolution::Megamorphic
    } else {
        DispatchResolution::Targets(targets.iter().copied().collect())
    }
}

fn split_owner_method(qname: &str) -> Option<(&str, &str)> {
    if let Some((owner, method)) = qname.rsplit_once("::") {
        return Some((owner, method));
    }
    qname.rsplit_once('.')
}
