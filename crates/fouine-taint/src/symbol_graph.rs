#![forbid(unsafe_code)]

use fouine_core::{CallableId, DetMap, DetSet, LocalId, RepoPath};
use fouine_ir::{
    CallableIr, FlowStmt, LanguageId, LocalTypeRef, SymbolKind, UnitFacts, normalize_type_name,
};
use rayon::prelude::*;

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DispatchResolution {
    Targets(Vec<CallableId>),
    Megamorphic,
    Unresolved,
}

/// Project-wide deterministic symbol, type hierarchy, DI, and call graph (`ADR-004 §2`, `ADR-015 §3`).
#[derive(Clone, Debug, Default)]
pub struct SymbolGraph {
    pub callables: DetMap<CallableId, (RepoPath, CallableIr)>,
    pub callable_languages: DetMap<CallableId, LanguageId>,
    pub by_qualified_name: DetMap<(LanguageId, String), DetSet<CallableId>>,
    pub by_qualified_name_arity: DetMap<(LanguageId, String, u16), DetSet<CallableId>>,
    pub by_simple_name_arity: DetMap<(LanguageId, String, u16), DetSet<CallableId>>,
    pub methods_by_type: DetMap<(LanguageId, String, String, u16), DetSet<CallableId>>,
    pub subtypes: DetMap<(LanguageId, String), DetSet<String>>,
    /// Upward inheritance table `(lang, child_type) -> ancestor_types` for inherited methods.
    pub supertypes: DetMap<(LanguageId, String), DetSet<String>>,
    /// Interfaces whose structural method-set match exceeded `max_dispatch_targets` (`ADR-015 §3.1`).
    pub megamorphic_interfaces: DetSet<(LanguageId, String)>,
    /// Struct/class field types indexed by `(lang, owner_type, field_name) -> field_type`.
    pub field_types: DetMap<(LanguageId, String, String), String>,
    /// Function/method return types indexed by `(lang, qualified_or_simple_name) -> return_type`.
    pub return_types: DetMap<(LanguageId, String), String>,
    /// Cross-file resolved local types per callable (merged from `ir.local_types` + `ir.local_type_refs`).
    pub resolved_local_types: DetMap<CallableId, DetMap<LocalId, String>>,
    pub di_beans: DetSet<(LanguageId, String)>,
    pub primary_beans: DetSet<(LanguageId, String)>,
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
        Self::build_internal(units, None, max_dispatch_targets, scip_overrides)
    }

    /// Consumes `unit.callables` directly instead of cloning every `CallableIr` so large
    /// repositories (e.g., Linux kernel) avoid holding two full copies of every CFG in memory.
    pub fn build_taking_callables_with_scip(
        units: &mut [UnitFacts],
        max_dispatch_targets: usize,
        scip_overrides: DetMap<(RepoPath, u32), CallableId>,
    ) -> Self {
        let taken: Vec<DetMap<CallableId, CallableIr>> = units
            .iter_mut()
            .map(|u| std::mem::take(&mut u.callables))
            .collect();
        Self::build_internal(units, Some(taken), max_dispatch_targets, scip_overrides)
    }

    fn build_internal(
        units: &[UnitFacts],
        mut taken_callables: Option<Vec<DetMap<CallableId, CallableIr>>>,
        max_dispatch_targets: usize,
        scip_overrides: DetMap<(RepoPath, u32), CallableId>,
    ) -> Self {
        let mut graph = Self {
            scip_overrides,
            ..Default::default()
        };

        type StructuralInterfaceDecl = (LanguageId, String, String, Vec<(String, u16)>);

        let mut direct_subtypes: DetMap<(LanguageId, String), DetSet<String>> = DetMap::new();
        let mut direct_supertypes: DetMap<(LanguageId, String), DetSet<String>> = DetMap::new();
        let mut types_by_method_arity: DetMap<(LanguageId, String, u16), DetSet<String>> =
            DetMap::new();
        let mut structural_interfaces: Vec<StructuralInterfaceDecl> = Vec::new();
        let mut return_type_candidates: DetMap<(LanguageId, String), DetSet<String>> =
            DetMap::new();

        for (unit_idx, unit) in units.iter().enumerate() {
            let lang = unit.language.symbol_family();
            for decl in &unit.declarations {
                if let Some(ref ret_ty) = decl.return_type
                    && !ret_ty.trim().is_empty()
                {
                    graph
                        .return_types
                        .insert((lang, decl.qualified_name.clone()), ret_ty.clone());
                    return_type_candidates
                        .entry((lang, decl.simple_name.clone()))
                        .or_default()
                        .insert(ret_ty.clone());
                }

                if matches!(
                    decl.kind,
                    SymbolKind::Class
                        | SymbolKind::Interface
                        | SymbolKind::Trait
                        | SymbolKind::Struct
                        | SymbolKind::Bean
                ) {
                    if !decl.field_types.is_empty() {
                        let norm_qname = normalize_type_name(&decl.qualified_name).to_string();
                        let norm_simple = normalize_type_name(&decl.simple_name).to_string();
                        for (field_name, field_ty) in &decl.field_types {
                            graph.field_types.insert(
                                (lang, norm_qname.clone(), field_name.clone()),
                                field_ty.clone(),
                            );
                            graph
                                .field_types
                                .entry((lang, norm_simple.clone(), field_name.clone()))
                                .or_insert_with(|| field_ty.clone());
                        }
                    }

                    if matches!(decl.kind, SymbolKind::Interface | SymbolKind::Trait)
                        && !decl.interface_methods.is_empty()
                    {
                        structural_interfaces.push((
                            lang,
                            decl.qualified_name.clone(),
                            decl.simple_name.clone(),
                            decl.interface_methods.clone(),
                        ));
                    }

                    for super_ty in &decl.super_types {
                        let norm_q = normalize_type_name(&decl.qualified_name).to_string();
                        let norm_s = normalize_type_name(&decl.simple_name).to_string();
                        let norm_sup = normalize_type_name(super_ty).to_string();
                        direct_supertypes
                            .entry((lang, norm_q.clone()))
                            .or_default()
                            .insert(norm_sup.clone());
                        direct_supertypes
                            .entry((lang, norm_s))
                            .or_default()
                            .insert(norm_sup.clone());
                        direct_subtypes
                            .entry((lang, super_ty.clone()))
                            .or_default()
                            .insert(decl.qualified_name.clone());
                        let simple_super = simple_type_name(super_ty);
                        if simple_super != super_ty {
                            direct_subtypes
                                .entry((lang, simple_super.to_string()))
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
                        graph.di_beans.insert((lang, decl.qualified_name.clone()));
                        if decl.annotations.iter().any(|a| a == "Primary") {
                            graph
                                .primary_beans
                                .insert((lang, decl.qualified_name.clone()));
                        }
                    }
                }
            }

            let owned_callables: Option<DetMap<CallableId, CallableIr>> = taken_callables
                .as_mut()
                .map(|vec| std::mem::take(&mut vec[unit_idx]));
            let mut register_callable = |cid: CallableId, ir: CallableIr| {
                let arity = ir.arity();
                let qname = ir.qualified_name.clone();
                graph.callables.insert(cid, (unit.path.clone(), ir));
                graph.callable_languages.insert(cid, lang);
                graph
                    .by_qualified_name
                    .entry((lang, qname.clone()))
                    .or_default()
                    .insert(cid);
                graph
                    .by_qualified_name_arity
                    .entry((lang, qname.clone(), arity))
                    .or_default()
                    .insert(cid);

                if let Some((owner, method)) = split_owner_method(&qname) {
                    let norm_owner = normalize_type_name(owner);
                    graph
                        .by_simple_name_arity
                        .entry((lang, method.to_string(), arity))
                        .or_default()
                        .insert(cid);
                    graph
                        .methods_by_type
                        .entry((lang, norm_owner.to_string(), method.to_string(), arity))
                        .or_default()
                        .insert(cid);
                    types_by_method_arity
                        .entry((lang, method.to_string(), arity))
                        .or_default()
                        .insert(norm_owner.to_string());
                    let simple_owner = simple_type_name(norm_owner);
                    if simple_owner != norm_owner {
                        graph
                            .methods_by_type
                            .entry((lang, simple_owner.to_string(), method.to_string(), arity))
                            .or_default()
                            .insert(cid);
                    }
                } else {
                    graph
                        .by_simple_name_arity
                        .entry((lang, qname, arity))
                        .or_default()
                        .insert(cid);
                }
            };
            if let Some(callables) = owned_callables {
                for (cid, ir) in callables {
                    register_callable(cid, ir);
                }
            } else {
                for (&cid, ir) in &unit.callables {
                    register_callable(cid, ir.clone());
                }
            }
        }

        // Populate unambiguous simple-name return types for cross-file `ReturnOf` lookups.
        for ((lang, simple), tys) in return_type_candidates {
            if tys.len() == 1
                && let Some(only) = tys.into_iter().next()
            {
                graph.return_types.entry((lang, simple)).or_insert(only);
            }
        }

        // O(N) structural interface matching via inverted rarest-method posting lists (`ADR-015 §3.1`).
        // Excludes 0-method interfaces (`any`/`interface{}`), intersects starting from the smallest
        // posting list, and marks >`max_dispatch_targets` as `Megamorphic`.
        for (lang, iface_qname, iface_simple, methods) in structural_interfaces {
            let mut posting_lists: Vec<&DetSet<String>> = Vec::with_capacity(methods.len());
            let mut impossible = false;
            for (mname, marity) in &methods {
                if let Some(list) = types_by_method_arity.get(&(lang, mname.clone(), *marity)) {
                    posting_lists.push(list);
                } else {
                    impossible = true;
                    break;
                }
            }
            if impossible || posting_lists.is_empty() {
                continue;
            }
            posting_lists.sort_by_key(|list| list.len());
            let mut matched: DetSet<String> = posting_lists[0].clone();
            for list in &posting_lists[1..] {
                matched.retain(|ty| list.contains(ty));
                if matched.is_empty() {
                    break;
                }
            }
            // Never treat an interface as a subtype of itself.
            let norm_iq = normalize_type_name(&iface_qname);
            let norm_is = normalize_type_name(&iface_simple);
            matched.remove(norm_iq);
            matched.remove(norm_is);

            if matched.len() > max_dispatch_targets {
                graph
                    .megamorphic_interfaces
                    .insert((lang, norm_iq.to_string()));
                graph
                    .megamorphic_interfaces
                    .insert((lang, norm_is.to_string()));
            } else if !matched.is_empty() {
                let q_entry = direct_subtypes
                    .entry((lang, norm_iq.to_string()))
                    .or_default();
                for ty in &matched {
                    q_entry.insert(ty.clone());
                }
                let s_entry = direct_subtypes
                    .entry((lang, norm_is.to_string()))
                    .or_default();
                for ty in &matched {
                    s_entry.insert(ty.clone());
                }
            }
        }

        for (lang, base) in direct_subtypes.keys() {
            let mut visited = DetSet::new();
            let mut stack: Vec<String> = direct_subtypes
                .get(&(*lang, base.clone()))
                .map(|s| s.iter().cloned().collect())
                .unwrap_or_default();
            while let Some(sub) = stack.pop() {
                if visited.insert(sub.clone())
                    && let Some(children) = direct_subtypes.get(&(*lang, sub))
                {
                    for child in children {
                        if !visited.contains(child) {
                            stack.push(child.clone());
                        }
                    }
                }
            }
            graph.subtypes.insert((*lang, base.clone()), visited);
        }

        for (lang, child) in direct_supertypes.keys() {
            let mut visited = DetSet::new();
            let mut stack: Vec<String> = direct_supertypes
                .get(&(*lang, child.clone()))
                .map(|s| s.iter().cloned().collect())
                .unwrap_or_default();
            while let Some(sup) = stack.pop() {
                if visited.insert(sup.clone())
                    && let Some(parents) = direct_supertypes.get(&(*lang, sup))
                {
                    for parent in parents {
                        if !visited.contains(parent) {
                            stack.push(parent.clone());
                        }
                    }
                }
            }
            graph.supertypes.insert((*lang, child.clone()), visited);
        }

        // Stage 2 cross-file local type resolution (bounded 4-hop fixpoint over `local_type_refs`).
        let all_ids: Vec<CallableId> = graph.callables.keys().copied().collect();
        let resolve_one = |&cid: &CallableId| -> Option<(CallableId, DetMap<LocalId, String>)> {
            let (_, ir) = graph.callables.get(&cid)?;
            let &lang = graph.callable_languages.get(&cid)?;
            graph
                .compute_resolved_local_types(lang, ir)
                .map(|m| (cid, m))
        };
        let resolved_entries: Vec<(CallableId, DetMap<LocalId, String>)> = if all_ids.len() > 256 {
            all_ids.par_iter().filter_map(resolve_one).collect()
        } else {
            all_ids.iter().filter_map(resolve_one).collect()
        };
        for (cid, resolved) in resolved_entries {
            graph.resolved_local_types.insert(cid, resolved);
        }

        let compute_edges = |&cid: &CallableId| -> Option<(CallableId, DetSet<CallableId>)> {
            let (path, ir) = graph.callables.get(&cid)?;
            let &lang = graph.callable_languages.get(&cid)?;
            let resolved_locals = graph.resolved_local_types.get(&cid);
            let mut edges = DetSet::new();
            for block in &ir.blocks {
                for stmt in &block.statements {
                    match stmt {
                        FlowStmt::CallStatic { target, args, .. } => {
                            if let DispatchResolution::Targets(targets) = graph
                                .resolve_static_call_from(
                                    Some(path),
                                    lang,
                                    target,
                                    u16::try_from(args.len()).unwrap_or(u16::MAX),
                                    max_dispatch_targets,
                                )
                            {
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
                            let hint = receiver_type_hint
                                .as_deref()
                                .or_else(|| {
                                    resolved_locals
                                        .and_then(|m| m.get(&receiver.local))
                                        .map(String::as_str)
                                })
                                .or_else(|| {
                                    ir.local_types.get(&receiver.local).map(String::as_str)
                                });
                            if let DispatchResolution::Targets(targets) = graph
                                .resolve_virtual_call(
                                    lang,
                                    hint,
                                    method,
                                    *arity,
                                    max_dispatch_targets,
                                )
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
                if scip_path == path
                    && graph.callables.contains_key(target_cid)
                    && graph.callable_languages.get(target_cid) == Some(&lang)
                {
                    edges.insert(*target_cid);
                }
            }
            Some((cid, edges))
        };
        let edge_entries: Vec<(CallableId, DetSet<CallableId>)> = if all_ids.len() > 256 {
            all_ids.par_iter().filter_map(compute_edges).collect()
        } else {
            all_ids.iter().filter_map(compute_edges).collect()
        };
        for (cid, edges) in edge_entries {
            graph.call_edges.insert(cid, edges);
        }

        graph
    }

    /// Resolves `ir.local_types` plus symbolic cross-file `ir.local_type_refs` (bounded to 4 hops).
    /// Returns `None` when no cross-file refs resolved, avoiding cloning `ir.local_types`.
    fn compute_resolved_local_types(
        &self,
        lang: LanguageId,
        ir: &CallableIr,
    ) -> Option<DetMap<LocalId, String>> {
        if ir.local_type_refs.is_empty() {
            return None;
        }
        let mut resolved = ir.local_types.clone();
        let mut any_cross_file = false;
        for _ in 0..4 {
            let mut changed = false;
            for (local_id, type_ref) in &ir.local_type_refs {
                if resolved.contains_key(local_id) {
                    continue;
                }
                let found = match type_ref {
                    LocalTypeRef::FieldOf { base_local, field } => {
                        resolved.get(base_local).and_then(|base_ty| {
                            let norm = normalize_type_name(base_ty);
                            self.field_types
                                .get(&(lang, norm.to_string(), field.clone()))
                                .or_else(|| {
                                    let simple = simple_type_name(norm);
                                    self.field_types
                                        .get(&(lang, simple.to_string(), field.clone()))
                                })
                                .cloned()
                        })
                    }
                    LocalTypeRef::ReturnOf { callee } => self
                        .return_types
                        .get(&(lang, callee.clone()))
                        .or_else(|| {
                            callee
                                .rsplit("::")
                                .next()
                                .and_then(|s| s.rsplit('.').next())
                                .and_then(|simple| {
                                    self.return_types.get(&(lang, simple.to_string()))
                                })
                        })
                        .cloned(),
                };
                if let Some(ty) = found {
                    resolved.insert(*local_id, ty);
                    changed = true;
                    any_cross_file = true;
                }
            }
            if !changed {
                break;
            }
        }
        if any_cross_file { Some(resolved) } else { None }
    }

    pub fn resolved_local_types_for(&self, cid: CallableId) -> Option<&DetMap<LocalId, String>> {
        self.resolved_local_types.get(&cid)
    }

    pub fn callable_language(&self, cid: CallableId) -> Option<LanguageId> {
        self.callable_languages.get(&cid).copied()
    }

    pub fn resolve_static_call(
        &self,
        lang: LanguageId,
        target: &str,
        arity: u16,
        max_dispatch_targets: usize,
    ) -> DispatchResolution {
        self.resolve_static_call_from(None, lang, target, arity, max_dispatch_targets)
    }

    /// Resolves a static call with optional caller path context so colliding bare global names
    /// in large C codebases prefer same-directory / header declarations over unrelated subsystems.
    pub fn resolve_static_call_from(
        &self,
        caller_path: Option<&RepoPath>,
        lang: LanguageId,
        target: &str,
        arity: u16,
        max_dispatch_targets: usize,
    ) -> DispatchResolution {
        let lang = lang.symbol_family();
        if let Some(exact_arity) =
            self.by_qualified_name_arity
                .get(&(lang, target.to_string(), arity))
        {
            return self.bound_static_targets(
                caller_path,
                target,
                exact_arity,
                max_dispatch_targets,
            );
        }

        if let Some(exact) = self.by_qualified_name.get(&(lang, target.to_string())) {
            return self.bound_static_targets(caller_path, target, exact, max_dispatch_targets);
        }

        let simple = target
            .rsplit("::")
            .next()
            .and_then(|s| s.rsplit('.').next())
            .unwrap_or(target);
        if let Some(candidates) = self
            .by_simple_name_arity
            .get(&(lang, simple.to_string(), arity))
        {
            return self.bound_static_targets(
                caller_path,
                target,
                candidates,
                max_dispatch_targets,
            );
        }

        DispatchResolution::Unresolved
    }

    fn bound_static_targets(
        &self,
        caller_path: Option<&RepoPath>,
        target: &str,
        candidates: &DetSet<CallableId>,
        max_dispatch_targets: usize,
    ) -> DispatchResolution {
        if candidates.is_empty() {
            return DispatchResolution::Unresolved;
        }
        if candidates.len() == 1 {
            return DispatchResolution::Targets(candidates.iter().copied().collect());
        }
        if !target.contains("::") && !target.contains('.') {
            if candidates.len() > 64 {
                return DispatchResolution::Megamorphic;
            }
            if let Some(cpath) = caller_path {
                let caller_dir = cpath.as_str().rsplit_once('/').map_or("", |(d, _)| d);
                let mut same_dir = Vec::new();
                let mut header_scope = Vec::new();
                for &cid in candidates {
                    if let Some((tpath, _)) = self.callables.get(&cid) {
                        let ts = tpath.as_str();
                        let tdir = ts.rsplit_once('/').map_or("", |(d, _)| d);
                        if tdir == caller_dir {
                            same_dir.push(cid);
                        } else if is_c_header_like(ts) {
                            header_scope.push(cid);
                        }
                    }
                }
                if !same_dir.is_empty() && same_dir.len() <= max_dispatch_targets {
                    return DispatchResolution::Targets(same_dir);
                }
                if !header_scope.is_empty() && header_scope.len() <= max_dispatch_targets {
                    return DispatchResolution::Targets(header_scope);
                }
            }
            if candidates.len() > max_dispatch_targets {
                return DispatchResolution::Megamorphic;
            }
            let dir_limit = max_dispatch_targets.max(1);
            let mut dirs = DetSet::new();
            for cid in candidates {
                if let Some((tpath, _)) = self.callables.get(cid) {
                    let tdir = tpath.as_str().rsplit_once('/').map_or("", |(d, _)| d);
                    dirs.insert(tdir);
                    if dirs.len() > dir_limit {
                        return DispatchResolution::Megamorphic;
                    }
                }
            }
        }
        bound_targets(candidates, max_dispatch_targets)
    }

    pub fn resolve_virtual_call(
        &self,
        lang: LanguageId,
        receiver_type_hint: Option<&str>,
        method: &str,
        arity: u16,
        max_dispatch_targets: usize,
    ) -> DispatchResolution {
        let lang = lang.symbol_family();
        let mut resolved = DetSet::new();

        if let Some(raw_ty) = receiver_type_hint {
            let ty = normalize_type_name(raw_ty);
            if matches!(ty, "any" | "interface{}" | "unknown")
                || self
                    .megamorphic_interfaces
                    .contains(&(lang, ty.to_string()))
            {
                return DispatchResolution::Megamorphic;
            }
            let simple_ty = simple_type_name(ty);
            if self
                .megamorphic_interfaces
                .contains(&(lang, simple_ty.to_string()))
            {
                return DispatchResolution::Megamorphic;
            }

            if let Some(direct) =
                self.methods_by_type
                    .get(&(lang, ty.to_string(), method.to_string(), arity))
            {
                resolved.extend(direct.iter().copied());
            }
            if resolved.is_empty()
                && simple_ty != ty
                && let Some(direct) = self.methods_by_type.get(&(
                    lang,
                    simple_ty.to_string(),
                    method.to_string(),
                    arity,
                ))
            {
                resolved.extend(direct.iter().copied());
            }

            let subs_opt = self
                .subtypes
                .get(&(lang, ty.to_string()))
                .or_else(|| self.subtypes.get(&(lang, simple_ty.to_string())));
            if let Some(subs) = subs_opt {
                let primary_subs: Vec<&String> = subs
                    .iter()
                    .filter(|s| self.primary_beans.contains(&(lang, (*s).clone())))
                    .collect();
                let bean_subs: Vec<&String> = subs
                    .iter()
                    .filter(|s| self.di_beans.contains(&(lang, (*s).clone())))
                    .collect();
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
                            .get(&(lang, sub.clone(), method.to_string(), arity))
                    {
                        resolved.extend(m.iter().copied());
                    }
                }
            }

            if resolved.is_empty() {
                let sups_opt = self
                    .supertypes
                    .get(&(lang, ty.to_string()))
                    .or_else(|| self.supertypes.get(&(lang, simple_ty.to_string())));
                if let Some(sups) = sups_opt {
                    for sup in sups {
                        if let Some(m) = self.methods_by_type.get(&(
                            lang,
                            sup.clone(),
                            method.to_string(),
                            arity,
                        )) {
                            resolved.extend(m.iter().copied());
                        }
                    }
                }
            }

            // When the receiver's type IS known (e.g., `*testing.T`, `*sql.DB`, `context.Context`),
            // never fall back to global `by_simple_name_arity` across unrelated workspace types.
            return if resolved.is_empty() {
                DispatchResolution::Unresolved
            } else {
                bound_targets(&resolved, max_dispatch_targets)
            };
        }

        if resolved.is_empty()
            && let Some(by_name) = self
                .by_simple_name_arity
                .get(&(lang, method.to_string(), arity))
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

#[inline]
fn is_c_header_like(path: &str) -> bool {
    matches!(
        path.rsplit('.').next(),
        Some("h" | "H" | "hpp" | "hh" | "hxx")
    )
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

fn simple_type_name(s: &str) -> &str {
    s.rsplit("::")
        .next()
        .and_then(|t| t.rsplit('.').next())
        .unwrap_or(s)
}

fn split_owner_method(qname: &str) -> Option<(&str, &str)> {
    if let Some((owner, method)) = qname.rsplit_once("::") {
        return Some((owner, method));
    }
    qname.rsplit_once('.')
}
