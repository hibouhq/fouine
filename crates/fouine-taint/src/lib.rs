#![forbid(unsafe_code)]

use rayon::prelude::*;
use serde::{Deserialize, Serialize};

use fouine_core::{
    AnchorOrdinal, BlockId, CallableId, ContentDigest, DetMap, DetSet, FuelLimits, LocalId,
    RepoPath, SkipReason,
};
use fouine_ir::{
    AccessPath, BasicBlock, CallableIr, CallableSummary, FlowCondition, FlowStmt, GuardKind,
    GuardPolarity, LabelBitSet, Operand, Place, Projection, SanitizerBitSet, SummaryOrigin,
    SummaryTarget, Terminator, type_matches_any_suffix,
};

pub mod scc;
pub mod symbol_graph;
pub mod witness;

pub use scc::{SccGroup, condense_scc_dag};
pub use symbol_graph::{DispatchResolution, SymbolGraph};
pub use witness::{
    CodeFlowStep, CodeFlowStepKind, Finding, FindingSeverity, InSourceSuppression, TaintRuleSpec,
    compute_flow_hash, compute_match_based_id, match_suppression, stitch_findings,
};

/// Abstract cache interface used by Stage 2 so cold scans, local CAS, remote CAS, and
/// `proptest` incremental verification all run through the exact same summary engine.
pub trait SummaryCache: Send + Sync {
    fn get_summary(&self, key: &ContentDigest) -> Option<CallableSummary>;
    fn put_summary(&self, key: ContentDigest, summary: &CallableSummary);
}

#[derive(Default)]
pub struct NoopSummaryCache;

impl SummaryCache for NoopSummaryCache {
    fn get_summary(&self, _key: &ContentDigest) -> Option<CallableSummary> {
        None
    }
    fn put_summary(&self, _key: ContentDigest, _summary: &CallableSummary) {}
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct SummarySolveStats {
    pub total_sccs: usize,
    pub recomputed_sccs: usize,
    pub cache_hits: usize,
    pub early_cutoff_hits: usize,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct TaintSolveOutput {
    pub summaries: DetMap<CallableId, CallableSummary>,
    pub summary_keys: DetMap<CallableId, ContentDigest>,
    pub stats: SummarySolveStats,
    pub skipped_files: Vec<(RepoPath, SkipReason, String)>,
}

/// Built-in injection sanitizer bits (`0..=5`: sql-param, cmd-allowlist, path-clean,
/// html-escape, url-allowlist, int-parse) conferred by strict non-carrier scalar types (`ADR-015 §3.1`).
const NON_CARRIER_SCALAR_SANITIZER_BITS: u64 = 0b11_1111;

/// Returns true ONLY for strict non-carrier primitive/scalar types that cannot carry arbitrary
/// injection payloads (`bool`, integers, floats, `UUID`, `Duration`). Never returns true for
/// `error`, `Exception`, `String`, `[]byte`, `any`, or user structs (`ADR-015 §3.1`).
pub fn is_strict_non_carrier_type(raw_ty: &str) -> bool {
    let mut s = raw_ty.trim();
    loop {
        if let Some(rest) = s.strip_prefix('*') {
            s = rest.trim_start();
        } else if let Some(rest) = s.strip_prefix("&mut ") {
            s = rest.trim_start();
        } else if let Some(rest) = s.strip_prefix('&') {
            s = rest.trim_start();
        } else {
            break;
        }
    }
    matches!(
        s,
        "bool"
            | "boolean"
            | "Boolean"
            | "int"
            | "int8"
            | "int16"
            | "int32"
            | "int64"
            | "uint"
            | "uint8"
            | "uint16"
            | "uint32"
            | "uint64"
            | "uintptr"
            | "float"
            | "float32"
            | "float64"
            | "Float"
            | "double"
            | "Double"
            | "short"
            | "Short"
            | "long"
            | "Long"
            | "Integer"
            | "number"
            | "bigint"
            | "i8"
            | "i16"
            | "i32"
            | "i64"
            | "i128"
            | "isize"
            | "u8"
            | "u16"
            | "u32"
            | "u64"
            | "u128"
            | "usize"
            | "f32"
            | "f64"
            | "UUID"
            | "uuid.UUID"
            | "java.util.UUID"
            | "Uuid"
            | "uuid::Uuid"
            | "Duration"
            | "time.Duration"
            | "std::time::Duration"
    )
}

/// Computes the canonical `ADR-004 §3.3` + `ADR-015 §3.1` summary cache key for an SCC:
/// hashes `taint_model_pack_digest`, sorted SCC callable IR digests, Stage-2 resolved cross-file
/// local types for SCC members, and sorted resolved callee **summary digests** (never callee file hashes!).
pub fn compute_scc_summary_key(
    taint_model_pack_digest: ContentDigest,
    scc: &SccGroup,
    graph: &SymbolGraph,
    callee_summaries: &DetMap<CallableId, CallableSummary>,
    previous_summary_digests: &DetMap<CallableId, ContentDigest>,
) -> ContentDigest {
    compute_scc_summary_key_with_digests(
        taint_model_pack_digest,
        scc,
        graph,
        callee_summaries,
        None,
        previous_summary_digests,
    )
}

fn compute_scc_summary_key_with_digests(
    taint_model_pack_digest: ContentDigest,
    scc: &SccGroup,
    graph: &SymbolGraph,
    callee_summaries: &DetMap<CallableId, CallableSummary>,
    callee_digests: Option<&DetMap<CallableId, ContentDigest>>,
    previous_summary_digests: &DetMap<CallableId, ContentDigest>,
) -> ContentDigest {
    let mut h = ContentDigest::hasher("fouine.summary.v2");
    h.update_part(taint_model_pack_digest.as_bytes());

    for cid in &scc.members {
        h.update_part(cid.0.as_bytes());
        if let Some((_, ir)) = graph.callables.get(cid) {
            h.update_part(ir.semantic_digest().as_bytes());
        }
        if let Some(resolved_types) = graph.resolved_local_types.get(cid) {
            for (local_id, ty) in resolved_types {
                h.update_part(&local_id.0.to_be_bytes());
                h.update_part(ty.as_bytes());
            }
        }
    }

    let mut external_callees = DetSet::new();
    for cid in &scc.members {
        if let Some(callees) = graph.call_edges.get(cid) {
            for callee in callees {
                if !scc.members.contains(callee) {
                    external_callees.insert(*callee);
                }
            }
        }
    }

    for callee in external_callees {
        h.update_part(callee.0.as_bytes());
        if let Some(digest) = callee_digests.and_then(|m| m.get(&callee)) {
            h.update_part(digest.as_bytes());
        } else if let Some(summary) = callee_summaries.get(&callee) {
            h.update_part(summary.semantic_digest().as_bytes());
        } else if let Some(prev_digest) = previous_summary_digests.get(&callee) {
            h.update_part(prev_digest.as_bytes());
        }
    }

    h.finalize()
}

/// Bottom-up compositional summary solver over the entire `SymbolGraph`.
pub fn solve_taint_summaries(
    graph: &SymbolGraph,
    taint_model_pack_digest: ContentDigest,
    limits: FuelLimits,
    cache: &dyn SummaryCache,
    previous_summaries: Option<&DetMap<CallableId, ContentDigest>>,
) -> TaintSolveOutput {
    solve_taint_summaries_with_jobs(
        graph,
        taint_model_pack_digest,
        limits,
        cache,
        previous_summaries,
        1,
    )
}

/// Level-synchronous parallel bottom-up summary solver (`ADR-004 §3`, `ADR-005 §1`):
/// every SCC at topological level `L_k` depends only on `L_0..L_{k-1}`, so all SCCs in `L_k`
/// evaluate concurrently on `jobs` rayon threads and merge canonically in sorted `CallableId` order.
pub fn solve_taint_summaries_with_jobs(
    graph: &SymbolGraph,
    taint_model_pack_digest: ContentDigest,
    limits: FuelLimits,
    cache: &dyn SummaryCache,
    previous_summaries: Option<&DetMap<CallableId, ContentDigest>>,
    jobs: usize,
) -> TaintSolveOutput {
    let sccs = condense_scc_dag(graph);
    let mut out = TaintSolveOutput {
        stats: SummarySolveStats {
            total_sccs: sccs.len(),
            ..Default::default()
        },
        ..Default::default()
    };

    let empty_prev = DetMap::new();
    let prev_map = previous_summaries.unwrap_or(&empty_prev);

    let mut by_level: DetMap<usize, Vec<&SccGroup>> = DetMap::new();
    for scc in &sccs {
        by_level.entry(scc.level).or_default().push(scc);
    }

    let pool = if jobs > 1 {
        rayon::ThreadPoolBuilder::new()
            .num_threads(jobs)
            .build()
            .ok()
    } else {
        None
    };

    struct LevelEvalResult {
        was_cache_hit: bool,
        produced: Vec<(
            CallableId,
            ContentDigest,
            ContentDigest,
            CallableSummary,
            bool,
        )>,
        skipped: Vec<(RepoPath, SkipReason, String)>,
    }

    let mut computed_digests: DetMap<CallableId, ContentDigest> = DetMap::new();

    for (_level, level_sccs) in by_level {
        let lower_snapshot = &out.summaries;
        let digest_snapshot = &computed_digests;

        let eval_one = |scc: &&SccGroup| -> LevelEvalResult {
            let key = compute_scc_summary_key_with_digests(
                taint_model_pack_digest,
                scc,
                graph,
                lower_snapshot,
                Some(digest_snapshot),
                prev_map,
            );

            if scc.members.len() == 1 {
                let cid = scc.members[0];
                if let Some(cached) = cache.get_summary(&key) {
                    let sdigest = cached.semantic_digest();
                    let cutoff = prev_map.get(&cid) == Some(&sdigest);
                    return LevelEvalResult {
                        was_cache_hit: true,
                        produced: vec![(cid, key, sdigest, cached, cutoff)],
                        skipped: Vec::new(),
                    };
                }
            } else {
                let mut all_cached = true;
                let mut loaded = Vec::with_capacity(scc.members.len());
                for cid in &scc.members {
                    let member_key = ContentDigest::hash(
                        "fouine.scc-member.v1",
                        &[key.as_bytes(), cid.0.as_bytes()],
                    );
                    if let Some(cached) = cache.get_summary(&member_key) {
                        let sdigest = cached.semantic_digest();
                        let cutoff = prev_map.get(cid) == Some(&sdigest);
                        loaded.push((*cid, member_key, sdigest, cached, cutoff));
                    } else {
                        all_cached = false;
                        break;
                    }
                }
                if all_cached {
                    return LevelEvalResult {
                        was_cache_hit: true,
                        produced: loaded,
                        skipped: Vec::new(),
                    };
                }
            }

            let mut local_skipped = Vec::new();
            let solved = solve_scc(scc, graph, lower_snapshot, limits, &mut local_skipped);
            let mut produced = Vec::with_capacity(solved.len());
            for (cid, summary) in solved {
                let entry_key = if scc.members.len() == 1 {
                    key
                } else {
                    ContentDigest::hash("fouine.scc-member.v1", &[key.as_bytes(), cid.0.as_bytes()])
                };
                let sdigest = summary.semantic_digest();
                let cutoff = prev_map.get(&cid) == Some(&sdigest);
                cache.put_summary(entry_key, &summary);
                produced.push((cid, entry_key, sdigest, summary, cutoff));
            }
            LevelEvalResult {
                was_cache_hit: false,
                produced,
                skipped: local_skipped,
            }
        };

        let level_results = if let Some(ref p) = pool
            && level_sccs.len() > 1
        {
            p.install(|| level_sccs.par_iter().map(eval_one).collect::<Vec<_>>())
        } else {
            level_sccs.iter().map(eval_one).collect::<Vec<_>>()
        };

        for mut res in level_results {
            if res.was_cache_hit {
                out.stats.cache_hits += 1;
            } else {
                out.stats.recomputed_sccs += 1;
            }
            out.skipped_files.append(&mut res.skipped);
            for (cid, entry_key, sdigest, summary, cutoff) in res.produced {
                if cutoff {
                    out.stats.early_cutoff_hits += 1;
                }
                computed_digests.insert(cid, sdigest);
                out.summary_keys.insert(cid, entry_key);
                out.summaries.insert(cid, summary);
            }
        }
    }

    out.skipped_files.sort();
    out.skipped_files.dedup();
    out
}

/// Solves a single SCC (1 callable or mutually recursive cycle) to its unique least fixpoint.
pub fn solve_scc(
    scc: &SccGroup,
    graph: &SymbolGraph,
    lower_summaries: &DetMap<CallableId, CallableSummary>,
    limits: FuelLimits,
    skipped_files: &mut Vec<(RepoPath, SkipReason, String)>,
) -> DetMap<CallableId, CallableSummary> {
    let mut local_summaries: DetMap<CallableId, CallableSummary> = DetMap::new();
    for cid in &scc.members {
        local_summaries.insert(
            *cid,
            CallableSummary {
                callable_id: Some(*cid),
                edges: DetMap::new(),
                widened_by_fuel: false,
            },
        );
    }

    let max_iters = if scc.members.len() == 1 && !scc.has_self_loop {
        1
    } else {
        limits.max_scc_fixpoint_iterations.max(1)
    };

    let mut converged = false;
    for _iter in 0..max_iters {
        let mut any_changed = false;
        for cid in &scc.members {
            let Some((path, ir)) = graph.callables.get(cid) else {
                continue;
            };
            let next_summary = eval_callable_cfg(
                *cid,
                path,
                ir,
                graph,
                lower_summaries,
                &local_summaries,
                limits,
                skipped_files,
            );
            if let Some(current) = local_summaries.get_mut(cid)
                && current.join_in_place(&next_summary)
            {
                any_changed = true;
            }
        }
        if !any_changed {
            converged = true;
            break;
        }
    }

    if !converged && (scc.members.len() > 1 || scc.has_self_loop) {
        for cid in &scc.members {
            if let Some(summary) = local_summaries.get_mut(cid) {
                summary.widened_by_fuel = true;
            }
            if let Some((path, ir)) = graph.callables.get(cid) {
                skipped_files.push((
                    path.clone(),
                    SkipReason::ResourceLimit,
                    format!(
                        "SCC fixpoint exceeded {} iterations on {}",
                        limits.max_scc_fixpoint_iterations, ir.qualified_name
                    ),
                ));
            }
        }
    }

    local_summaries
}

type PlaceState = DetMap<SummaryOrigin, FlowCondition>;
type Env = DetMap<LocalId, DetMap<AccessPath, PlaceState>>;

fn compute_live_across_blocks(ir: &CallableIr) -> DetSet<LocalId> {
    let mut first_block: DetMap<LocalId, BlockId> = DetMap::new();
    let mut live = DetSet::new();
    for &p in &ir.params {
        live.insert(p);
    }
    if let Some(r) = ir.receiver_local {
        live.insert(r);
    }

    let mut touch = |loc: LocalId, bid: BlockId| {
        if live.contains(&loc) {
            return;
        }
        match first_block.get(&loc) {
            Some(&prev) if prev != bid => {
                live.insert(loc);
            }
            None => {
                first_block.insert(loc, bid);
            }
            _ => {}
        }
    };

    for block in &ir.blocks {
        let bid = block.id;
        for stmt in &block.statements {
            match stmt {
                FlowStmt::Assign { dst, src } => {
                    touch(dst.local, bid);
                    if let Operand::Place(p) = src {
                        touch(p.local, bid);
                    }
                }
                FlowStmt::Phi { dst, inputs } => {
                    touch(*dst, BlockId(u32::MAX));
                    for (_, loc) in inputs {
                        touch(*loc, BlockId(u32::MAX));
                    }
                }
                FlowStmt::Project { dst, base, .. } => {
                    touch(dst.local, bid);
                    touch(base.local, bid);
                }
                FlowStmt::StoreField { base, src, .. } => {
                    touch(base.local, bid);
                    touch(src.local, bid);
                }
                FlowStmt::Concat { dst, parts } => {
                    touch(*dst, bid);
                    for p in parts {
                        if let Operand::Place(pl) = p {
                            touch(pl.local, bid);
                        }
                    }
                }
                FlowStmt::CallStatic { dst, args, .. } => {
                    if let Some(d) = dst {
                        touch(d.local, bid);
                    }
                    for a in args {
                        if let Operand::Place(pl) = a {
                            touch(pl.local, bid);
                        }
                    }
                }
                FlowStmt::CallVirtual {
                    dst,
                    receiver,
                    args,
                    ..
                } => {
                    if let Some(d) = dst {
                        touch(d.local, bid);
                    }
                    touch(receiver.local, bid);
                    for a in args {
                        if let Operand::Place(pl) = a {
                            touch(pl.local, bid);
                        }
                    }
                }
                FlowStmt::ClosureMake { dst, captures, .. } => {
                    touch(*dst, bid);
                    for (_, p) in captures {
                        touch(p.local, bid);
                    }
                }
                FlowStmt::TryUnwrap { dst, src, .. } => {
                    touch(*dst, bid);
                    touch(src.local, bid);
                }
                FlowStmt::SourceAnchor { place, .. } | FlowStmt::SanitizerAnchor { place, .. } => {
                    touch(place.local, bid);
                }
                FlowStmt::PropagatorAnchor { src, dst, .. } => {
                    touch(src.local, bid);
                    touch(dst.local, bid);
                }
                FlowStmt::SinkAnchor {
                    place,
                    receiver_local,
                    ..
                } => {
                    touch(place.local, bid);
                    if let Some(rl) = receiver_local {
                        touch(*rl, bid);
                    }
                }
                FlowStmt::Return { value } => {
                    if let Some(p) = value {
                        touch(p.local, bid);
                    }
                }
            }
        }
        match &block.terminator {
            Terminator::Branch { place, .. } => touch(place.local, bid),
            Terminator::Return { value: Some(p) } => touch(p.local, bid),
            _ => {}
        }
    }
    live
}

/// Monotone widening cap on a single `PlaceState` so pathological giant methods cannot blow up
/// distinct `Param`/`Receiver` field-path combinations. Collapses field-specific symbolic origins
/// to `AccessPath::empty()` (strictly sound over-approximation in the join-semilattice).
fn widen_place_state_if_huge(state: &mut PlaceState) {
    const MAX_ORIGINS_PER_PLACE: usize = 32;
    if state.len() <= MAX_ORIGINS_PER_PLACE {
        return;
    }
    let old = std::mem::take(state);
    for (origin, cond) in old {
        let collapsed = match origin {
            SummaryOrigin::Param(idx, _) => SummaryOrigin::Param(idx, AccessPath::empty()),
            SummaryOrigin::Receiver(_) => SummaryOrigin::Receiver(AccessPath::empty()),
            other => other,
        };
        match state.get_mut(&collapsed) {
            Some(existing) => *existing = existing.join(&cond),
            None => {
                state.insert(collapsed, cond);
            }
        }
    }
}

fn join_place_state(dst: &mut PlaceState, src: &PlaceState) -> bool {
    let mut changed = false;
    for (origin, cond) in src {
        match dst.get_mut(origin) {
            Some(existing) => {
                let joined = existing.join(cond);
                if joined != *existing {
                    *existing = joined;
                    changed = true;
                }
            }
            None => {
                dst.insert(origin.clone(), cond.clone());
                changed = true;
            }
        }
    }
    if dst.len() > 32 {
        let before_len = dst.len();
        widen_place_state_if_huge(dst);
        if dst.len() != before_len {
            changed = true;
        }
    }
    changed
}

fn join_env(dst: &mut Env, src: &Env) -> bool {
    let mut changed = false;
    for (&local, src_paths) in src {
        let dst_paths = dst.entry(local).or_default();
        for (path, state) in src_paths {
            let entry = dst_paths.entry(path.clone()).or_default();
            if join_place_state(entry, state) {
                changed = true;
            }
        }
    }
    changed
}

/// Projects a symbolic `Param`/`Receiver` origin along `rel`, ignoring transparent
/// `Deref`/`Unwrap` steps so pointer/Option wrappers don't break field path matching.
fn project_origin(origin: &SummaryOrigin, rel: &AccessPath) -> SummaryOrigin {
    let mut meaningful = Vec::new();
    for p in rel.as_slice() {
        if !matches!(p, Projection::Deref | Projection::Unwrap) {
            meaningful.push(p.clone());
        }
    }
    if meaningful.is_empty() {
        return origin.clone();
    }
    let suffix = AccessPath::from_projections(meaningful);
    match origin {
        SummaryOrigin::Param(idx, p) => SummaryOrigin::Param(*idx, p.append(&suffix)),
        SummaryOrigin::Receiver(p) => SummaryOrigin::Receiver(p.append(&suffix)),
        SummaryOrigin::Source(..) => origin.clone(),
    }
}

fn lookup_place(env: &Env, place: &Place) -> PlaceState {
    let Some(paths) = env.get(&place.local) else {
        return PlaceState::new();
    };
    if place.path.is_empty()
        && paths.len() == 1
        && let Some(st) = paths.get(&AccessPath::empty())
    {
        return st.clone();
    }
    let mut result = PlaceState::new();
    for (path, state) in paths {
        if path == &place.path || path.as_slice().starts_with(place.path.as_slice()) {
            join_place_state(&mut result, state);
        } else if let Some(rel) = place.path.strip_prefix(path) {
            for (origin, cond) in state {
                let projected_origin = project_origin(origin, &rel);
                let mut single = PlaceState::new();
                single.insert(projected_origin, cond.clone());
                join_place_state(&mut result, &single);
            }
        }
    }
    result
}

fn eval_operand(env: &Env, operand: &Operand) -> PlaceState {
    match operand {
        Operand::Place(place) => lookup_place(env, place),
        Operand::Constant(_) => PlaceState::new(),
    }
}

fn clear_place_subtree(env: &mut Env, place: &Place) {
    if place.path.is_empty() {
        env.remove(&place.local);
        return;
    }
    if let Some(paths) = env.get_mut(&place.local) {
        paths.retain(|path, _| !path.as_slice().starts_with(place.path.as_slice()));
        if paths.is_empty() {
            env.remove(&place.local);
        }
    }
}

fn set_place(env: &mut Env, place: &Place, state: PlaceState) {
    clear_place_subtree(env, place);
    if !state.is_empty() {
        env.entry(place.local)
            .or_default()
            .insert(place.path.clone(), state);
    }
}

fn join_into_place(env: &mut Env, place: &Place, state: &PlaceState) {
    if state.is_empty() {
        return;
    }
    let entry = env
        .entry(place.local)
        .or_default()
        .entry(place.path.clone())
        .or_default();
    join_place_state(entry, state);
}

fn copy_place_subtree(env: &mut Env, src: &Place, dst: &Place) {
    if src == dst {
        return;
    }
    if src.path.is_empty() && dst.path.is_empty() {
        if let Some(cloned) = env.get(&src.local).cloned() {
            env.insert(dst.local, cloned);
        } else {
            env.remove(&dst.local);
        }
        return;
    }
    let mut collected: Vec<(AccessPath, PlaceState)> = Vec::new();
    if let Some(paths) = env.get(&src.local) {
        for (path, state) in paths {
            if let Some(rel) = path.strip_prefix(&src.path) {
                collected.push((rel, state.clone()));
            } else if let Some(rel) = src.path.strip_prefix(path) {
                let mut projected = PlaceState::new();
                for (origin, cond) in state {
                    let mut single = PlaceState::new();
                    single.insert(project_origin(origin, &rel), cond.clone());
                    join_place_state(&mut projected, &single);
                }
                collected.push((AccessPath::empty(), projected));
            }
        }
    }
    clear_place_subtree(env, dst);
    if !collected.is_empty() {
        let dst_paths = env.entry(dst.local).or_default();
        for (rel, st) in collected {
            if !st.is_empty() {
                let target_path = dst.path.append(&rel);
                let entry = dst_paths.entry(target_path).or_default();
                join_place_state(entry, &st);
            }
        }
    }
}

fn apply_scalar_sanitization_if_needed(
    env: &mut Env,
    place: &Place,
    resolved_types: &DetMap<LocalId, String>,
) {
    if place.path.is_empty()
        && let Some(ty) = resolved_types.get(&place.local)
        && is_strict_non_carrier_type(ty)
    {
        apply_sanitizer_bits(
            env,
            place,
            SanitizerBitSet(NON_CARRIER_SCALAR_SANITIZER_BITS),
            None,
        );
    }
}

fn is_higher_order_combinator(method: &str) -> bool {
    matches!(
        method,
        "then"
            | "map"
            | "forEach"
            | "for_each"
            | "filter"
            | "flatMap"
            | "flat_map"
            | "and_then"
            | "inspect"
            | "tap"
            | "catch"
            | "each"
    )
}

#[allow(clippy::too_many_arguments)]
fn eval_callable_cfg(
    cid: CallableId,
    path: &RepoPath,
    ir: &CallableIr,
    graph: &SymbolGraph,
    lower_summaries: &DetMap<CallableId, CallableSummary>,
    scc_summaries: &DetMap<CallableId, CallableSummary>,
    limits: FuelLimits,
    skipped_files: &mut Vec<(RepoPath, SkipReason, String)>,
) -> CallableSummary {
    let mut summary = CallableSummary {
        callable_id: Some(cid),
        edges: DetMap::new(),
        widened_by_fuel: false,
    };

    if ir.blocks.is_empty() {
        return summary;
    }

    if ir.blocks.len() > limits.max_cfg_blocks_per_callable {
        summary.widened_by_fuel = true;
        skipped_files.push((
            path.clone(),
            SkipReason::ResourceLimit,
            format!(
                "callable {} has {} CFG blocks (limit {})",
                ir.qualified_name,
                ir.blocks.len(),
                limits.max_cfg_blocks_per_callable
            ),
        ));
        return summary;
    }

    let resolved_types: &DetMap<LocalId, String> = graph
        .resolved_local_types_for(cid)
        .unwrap_or(&ir.local_types);

    let block_map: DetMap<BlockId, &BasicBlock> = ir.blocks.iter().map(|b| (b.id, b)).collect();
    let entry_id = ir.blocks[0].id;

    let mut entry_env = Env::new();
    for (idx, param_local) in ir.params.iter().enumerate() {
        let initial_san = if resolved_types
            .get(param_local)
            .is_some_and(|ty| is_strict_non_carrier_type(ty))
        {
            SanitizerBitSet(NON_CARRIER_SCALAR_SANITIZER_BITS)
        } else {
            SanitizerBitSet::NONE
        };
        let mut st = PlaceState::new();
        st.insert(
            SummaryOrigin::Param(u16::try_from(idx).unwrap_or(u16::MAX), AccessPath::empty()),
            FlowCondition {
                labels: LabelBitSet::ALL_DEFAULT,
                sanitized_by: initial_san,
                hop_rank: 0,
                via_call: None,
                via_callee: None,
            },
        );
        entry_env
            .entry(*param_local)
            .or_default()
            .insert(AccessPath::empty(), st);
    }
    if let Some(recv) = ir.receiver_local {
        let mut st = PlaceState::new();
        st.insert(
            SummaryOrigin::Receiver(AccessPath::empty()),
            FlowCondition {
                labels: LabelBitSet::ALL_DEFAULT,
                sanitized_by: SanitizerBitSet::NONE,
                hop_rank: 0,
                via_call: None,
                via_callee: None,
            },
        );
        entry_env
            .entry(recv)
            .or_default()
            .insert(AccessPath::empty(), st);
    }

    let mut block_in: DetMap<BlockId, Env> = DetMap::new();
    block_in.insert(entry_id, entry_env);

    let has_phi = ir.blocks.iter().any(|b| {
        b.statements
            .iter()
            .any(|s| matches!(s, FlowStmt::Phi { .. }))
    });
    let live_across_blocks = if ir.blocks.len() > 1 {
        Some(compute_live_across_blocks(ir))
    } else {
        None
    };
    let mut block_out: DetMap<BlockId, Env> = DetMap::new();
    let mut closure_locals: DetMap<LocalId, (CallableId, AnchorOrdinal, bool)> = DetMap::new();
    let mut aliases: DetMap<LocalId, Place> = DetMap::new();
    // Ascending `BlockId` order (`DetSet::pop_first`) evaluates `entry < then < else < join`
    // in topological order, avoiding exponential LIFO re-traversal on long `if` chains.
    let mut worklist: DetSet<BlockId> = DetSet::new();
    worklist.insert(entry_id);
    let mut iterations: u32 = 0;
    let max_block_steps = limits
        .max_scc_fixpoint_iterations
        .saturating_mul(u32::try_from(ir.blocks.len().max(1)).unwrap_or(1));

    while let Some(bid) = worklist.pop_first() {
        iterations = iterations.saturating_add(1);
        if iterations > max_block_steps {
            summary.widened_by_fuel = true;
            break;
        }

        let Some(block) = block_map.get(&bid) else {
            continue;
        };
        let mut env = block_in.get(&bid).cloned().unwrap_or_default();

        for stmt in &block.statements {
            apply_stmt(
                cid,
                stmt,
                ir,
                resolved_types,
                graph,
                lower_summaries,
                scc_summaries,
                limits,
                &mut env,
                &mut closure_locals,
                &mut aliases,
                &mut summary,
                &block_out,
            );
        }

        let mut enqueue = |succ_id: BlockId, succ_env: &Env| {
            let entry = block_in.entry(succ_id).or_default();
            let was_empty = entry.is_empty();
            let changed = join_env(entry, succ_env);
            if changed || was_empty {
                worklist.insert(succ_id);
            }
        };

        // Prune dead intra-block temporaries before propagating to successors (exact, zero approximation).
        let is_branch_or_goto = matches!(
            block.terminator,
            Terminator::Goto { .. } | Terminator::Branch { .. }
        );
        if is_branch_or_goto
            && !has_phi
            && let Some(ref live) = live_across_blocks
        {
            env.retain(|loc, _| live.contains(loc));
        }

        match &block.terminator {
            Terminator::Goto { target } => {
                enqueue(*target, &env);
            }
            Terminator::Branch {
                place,
                guard,
                polarity,
                true_block,
                false_block,
            } => {
                if let GuardKind::Allowlist | GuardKind::Sanitized(_) = guard {
                    let san_bit = match guard {
                        GuardKind::Sanitized(id) => 1u64.wrapping_shl(id.0 & 63),
                        GuardKind::Allowlist => u64::MAX,
                        _ => 0,
                    };
                    match polarity {
                        GuardPolarity::Positive => {
                            let mut true_env = env.clone();
                            apply_sanitizer_bits(
                                &mut true_env,
                                place,
                                SanitizerBitSet(san_bit),
                                Some(&aliases),
                            );
                            enqueue(*true_block, &true_env);
                            enqueue(*false_block, &env);
                        }
                        GuardPolarity::Negative => {
                            let mut false_env = env.clone();
                            apply_sanitizer_bits(
                                &mut false_env,
                                place,
                                SanitizerBitSet(san_bit),
                                Some(&aliases),
                            );
                            enqueue(*true_block, &env);
                            enqueue(*false_block, &false_env);
                        }
                    }
                } else {
                    enqueue(*true_block, &env);
                    enqueue(*false_block, &env);
                }
            }
            Terminator::Return { value } => {
                record_return_and_mutations(ir, &env, value.as_ref(), &mut summary);
            }
            Terminator::UnwindReturn | Terminator::Unreachable => {}
        }

        if has_phi {
            block_out.insert(bid, env);
        }
    }

    summary
}

fn apply_sanitizer_bits(
    env: &mut Env,
    place: &Place,
    bits: SanitizerBitSet,
    aliases: Option<&DetMap<LocalId, Place>>,
) {
    let apply_one = |env: &mut Env, target: &Place| {
        if let Some(paths) = env.get_mut(&target.local) {
            for (path, state) in paths.iter_mut() {
                if path.as_slice().starts_with(target.path.as_slice()) {
                    for cond in state.values_mut() {
                        cond.sanitized_by = cond.sanitized_by.union(bits);
                    }
                }
            }
        }
    };
    apply_one(env, place);
    if let Some(alias_map) = aliases {
        let mut cur = place.clone();
        for _ in 0..2 {
            let Some(base) = alias_map.get(&cur.local) else {
                break;
            };
            let aliased = base.with_path(&cur.path);
            if aliased == cur {
                break;
            }
            apply_one(env, &aliased);
            cur = aliased;
        }
    }
}

fn mirror_mutation_to_aliases(
    env: &mut Env,
    target_place: &Place,
    st: &PlaceState,
    aliases: &DetMap<LocalId, Place>,
) {
    let mut cur = target_place.clone();
    for _ in 0..2 {
        let Some(base) = aliases.get(&cur.local) else {
            break;
        };
        let aliased = base.with_path(&cur.path);
        if aliased == cur {
            break;
        }
        join_into_place(env, &aliased, st);
        cur = aliased;
    }
}

#[allow(clippy::too_many_arguments)]
fn apply_stmt(
    cid: CallableId,
    stmt: &FlowStmt,
    ir: &CallableIr,
    resolved_types: &DetMap<LocalId, String>,
    graph: &SymbolGraph,
    lower_summaries: &DetMap<CallableId, CallableSummary>,
    scc_summaries: &DetMap<CallableId, CallableSummary>,
    limits: FuelLimits,
    env: &mut Env,
    closure_locals: &mut DetMap<LocalId, (CallableId, AnchorOrdinal, bool)>,
    aliases: &mut DetMap<LocalId, Place>,
    summary: &mut CallableSummary,
    block_out: &DetMap<BlockId, Env>,
) {
    match stmt {
        FlowStmt::Assign { dst, src } => {
            match src {
                Operand::Place(src_p) => {
                    copy_place_subtree(env, src_p, dst);
                    if dst.path.is_empty() {
                        if src_p.local != dst.local {
                            aliases.insert(dst.local, src_p.clone());
                        }
                        if src_p.path.is_empty()
                            && let Some(cl) = closure_locals.get(&src_p.local).copied()
                        {
                            closure_locals.insert(dst.local, cl);
                        }
                    }
                }
                Operand::Constant(_) => {
                    set_place(env, dst, PlaceState::new());
                    if dst.path.is_empty() {
                        aliases.remove(&dst.local);
                        closure_locals.remove(&dst.local);
                    }
                }
            }
            apply_scalar_sanitization_if_needed(env, dst, resolved_types);
        }
        FlowStmt::Phi { dst, inputs } => {
            let mut merged = PlaceState::new();
            for (pred_bb, pred_local) in inputs {
                if let Some(pred_env) = block_out.get(pred_bb) {
                    let st = lookup_place(pred_env, &Place::local(*pred_local));
                    join_place_state(&mut merged, &st);
                } else {
                    let st = lookup_place(env, &Place::local(*pred_local));
                    join_place_state(&mut merged, &st);
                }
            }
            let dst_place = Place::local(*dst);
            set_place(env, &dst_place, merged);
            aliases.remove(dst);
            apply_scalar_sanitization_if_needed(env, &dst_place, resolved_types);
        }
        FlowStmt::Project {
            dst,
            base,
            projection,
        } => {
            let projected = base.with_projection(projection.clone());
            copy_place_subtree(env, &projected, dst);
            if dst.path.is_empty() {
                if matches!(projection, Projection::Deref | Projection::Unwrap)
                    && base.local != dst.local
                {
                    aliases.insert(dst.local, base.clone());
                } else {
                    aliases.remove(&dst.local);
                }
            }
            apply_scalar_sanitization_if_needed(env, dst, resolved_types);
        }
        FlowStmt::StoreField {
            base,
            projection,
            src,
        } => {
            let st = lookup_place(env, src);
            let target_place = base.with_projection(projection.clone());
            if matches!(projection, Projection::Field(_) | Projection::IndexConst(_)) {
                set_place(env, &target_place, st.clone());
            } else {
                join_into_place(env, &target_place, &st);
            }
            if !st.is_empty() {
                mirror_mutation_to_aliases(env, &target_place, &st, aliases);
            }
        }
        FlowStmt::Concat { dst, parts } => {
            let mut merged = PlaceState::new();
            for part in parts {
                let st = eval_operand(env, part);
                join_place_state(&mut merged, &st);
            }
            let dst_place = Place::local(*dst);
            set_place(env, &dst_place, merged);
            aliases.remove(dst);
            apply_scalar_sanitization_if_needed(env, &dst_place, resolved_types);
        }
        FlowStmt::TryUnwrap { dst, src, .. } => {
            let unwrapped = src.with_projection(Projection::Unwrap);
            let dst_place = Place::local(*dst);
            copy_place_subtree(env, &unwrapped, &dst_place);
            if src.local != *dst {
                aliases.insert(*dst, src.clone());
            }
            apply_scalar_sanitization_if_needed(env, &dst_place, resolved_types);
        }
        FlowStmt::ClosureMake {
            dst,
            callee,
            captures,
            anchor,
        } => {
            let has_explicit_param0 = graph
                .callables
                .get(callee)
                .and_then(|(_, cir)| cir.params.first())
                .is_some_and(|p0| !captures.iter().any(|(cap_loc, _)| cap_loc == p0));
            closure_locals.insert(*dst, (*callee, *anchor, has_explicit_param0));
            aliases.remove(dst);

            let callee_sum = (*callee != cid)
                .then(|| {
                    lower_summaries
                        .get(callee)
                        .or_else(|| scc_summaries.get(callee))
                })
                .flatten();

            if let (Some(csum), Some((_, callee_ir))) = (callee_sum, graph.callables.get(callee)) {
                let mut capture_by_param_idx: DetMap<u16, &Place> = DetMap::new();
                for (cap_local, outer_place) in captures {
                    if let Some(pos) = callee_ir.params.iter().position(|p| p == cap_local) {
                        capture_by_param_idx
                            .insert(u16::try_from(pos).unwrap_or(u16::MAX), outer_place);
                    }
                }
                let mut closure_ret_by_path: DetMap<AccessPath, PlaceState> = DetMap::new();
                for ((origin, target), edge_cond) in &csum.edges {
                    let origin_states: PlaceState = match origin {
                        SummaryOrigin::Param(idx, origin_path) => {
                            if let Some(outer_place) = capture_by_param_idx.get(idx) {
                                lookup_place(env, &outer_place.with_path(origin_path))
                            } else {
                                PlaceState::new()
                            }
                        }
                        SummaryOrigin::Source(src_model, src_cid, src_anc) => {
                            // Only propagate Source -> Return out of a closure; Source -> Sink
                            // inside the closure already fires on the closure's own summary.
                            if matches!(target, SummaryTarget::Return(_)) {
                                let mut st = PlaceState::new();
                                st.insert(
                                    SummaryOrigin::Source(*src_model, *src_cid, *src_anc),
                                    FlowCondition {
                                        labels: edge_cond.labels,
                                        sanitized_by: edge_cond.sanitized_by,
                                        hop_rank: edge_cond
                                            .hop_rank
                                            .saturating_add(1)
                                            .min(limits.max_hops),
                                        via_call: Some(*anchor),
                                        via_callee: Some(*callee),
                                    },
                                );
                                st
                            } else {
                                PlaceState::new()
                            }
                        }
                        SummaryOrigin::Receiver(_) => PlaceState::new(),
                    };

                    for (caller_origin, caller_cond) in origin_states {
                        let composed_cond = if matches!(origin, SummaryOrigin::Source(..)) {
                            caller_cond
                        } else {
                            FlowCondition {
                                labels: caller_cond.labels.union(edge_cond.labels),
                                sanitized_by: caller_cond
                                    .sanitized_by
                                    .union(edge_cond.sanitized_by),
                                hop_rank: caller_cond
                                    .hop_rank
                                    .saturating_add(edge_cond.hop_rank)
                                    .saturating_add(1)
                                    .min(limits.max_hops),
                                via_call: Some(*anchor),
                                via_callee: Some(*callee),
                            }
                        };
                        match target {
                            SummaryTarget::Sink(sink_model, slot, sink_cid, sink_anc) => {
                                summary.insert_edge(
                                    caller_origin,
                                    SummaryTarget::Sink(*sink_model, *slot, *sink_cid, *sink_anc),
                                    composed_cond,
                                );
                            }
                            SummaryTarget::Return(ret_path) => {
                                let mut single = PlaceState::new();
                                single.insert(caller_origin, composed_cond);
                                join_place_state(
                                    closure_ret_by_path.entry(ret_path.clone()).or_default(),
                                    &single,
                                );
                            }
                            SummaryTarget::ArgMut(mut_idx, mut_path) => {
                                if let Some(outer_place) = capture_by_param_idx.get(mut_idx) {
                                    let p = outer_place.with_path(mut_path);
                                    let mut single = PlaceState::new();
                                    single.insert(caller_origin, composed_cond);
                                    join_into_place(env, &p, &single);
                                    mirror_mutation_to_aliases(env, &p, &single, aliases);
                                }
                            }
                            SummaryTarget::ReceiverMut(_) => {}
                        }
                    }
                }
                let dst_place = Place::local(*dst);
                clear_place_subtree(env, &dst_place);
                if !closure_ret_by_path.is_empty() {
                    let dst_paths = env.entry(*dst).or_default();
                    for (ret_path, st) in closure_ret_by_path {
                        if !st.is_empty() {
                            dst_paths.insert(ret_path, st);
                        }
                    }
                }
            } else {
                let mut merged = PlaceState::new();
                for (_, cap) in captures {
                    join_place_state(&mut merged, &lookup_place(env, cap));
                }
                set_place(env, &Place::local(*dst), merged);
            }
        }
        FlowStmt::SourceAnchor {
            place,
            model_id,
            label_bits,
            anchor,
        } => {
            let mut st = PlaceState::new();
            st.insert(
                SummaryOrigin::Source(*model_id, cid, *anchor),
                FlowCondition {
                    labels: LabelBitSet(if *label_bits == 0 { 1 } else { *label_bits }),
                    sanitized_by: SanitizerBitSet::NONE,
                    hop_rank: 0,
                    via_call: Some(*anchor),
                    via_callee: None,
                },
            );
            join_into_place(env, place, &st);
            apply_scalar_sanitization_if_needed(env, place, resolved_types);
        }
        FlowStmt::PropagatorAnchor { src, dst, .. } => {
            let st = lookup_place(env, src);
            join_into_place(env, dst, &st);
            if !st.is_empty() {
                mirror_mutation_to_aliases(env, dst, &st, aliases);
            }
            apply_scalar_sanitization_if_needed(env, dst, resolved_types);
        }
        FlowStmt::SanitizerAnchor {
            place,
            sanitizer_bits,
            ..
        } => {
            apply_sanitizer_bits(env, place, SanitizerBitSet(*sanitizer_bits), Some(aliases));
        }
        FlowStmt::SinkAnchor {
            place,
            model_id,
            arg_slot,
            anchor,
            receiver_local,
            expected_receiver_types,
        } => {
            if !expected_receiver_types.is_empty()
                && let Some(rloc) = receiver_local
                && let Some(resolved_ty) = resolved_types.get(rloc)
                && !type_matches_any_suffix(resolved_ty, expected_receiver_types)
            {
                return;
            }
            let st = lookup_place(env, place);
            for (origin, cond) in st {
                summary.insert_edge(
                    origin,
                    SummaryTarget::Sink(*model_id, *arg_slot, cid, *anchor),
                    cond,
                );
            }
        }
        FlowStmt::Return { value } => {
            record_return_and_mutations(ir, env, value.as_ref(), summary);
        }
        FlowStmt::CallStatic {
            dst,
            target,
            args,
            anchor,
        } => {
            let resolution = graph
                .callable_language(cid)
                .map(|lang| {
                    graph.resolve_static_call(
                        lang,
                        target,
                        u16::try_from(args.len()).unwrap_or(u16::MAX),
                        limits.max_dispatch_targets,
                    )
                })
                .unwrap_or(DispatchResolution::Unresolved);
            apply_call_resolution(
                resolution,
                None,
                dst.as_ref(),
                args,
                *anchor,
                resolved_types,
                lower_summaries,
                scc_summaries,
                limits,
                env,
                aliases,
                summary,
            );
        }
        FlowStmt::CallVirtual {
            dst,
            receiver,
            receiver_type_hint,
            method,
            arity,
            args,
            anchor,
        } => {
            if method == "__call__"
                && let Some(&(closure_cid, _, _)) = closure_locals.get(&receiver.local)
            {
                apply_call_resolution(
                    DispatchResolution::Targets(vec![closure_cid]),
                    None,
                    dst.as_ref(),
                    args,
                    *anchor,
                    resolved_types,
                    lower_summaries,
                    scc_summaries,
                    limits,
                    env,
                    aliases,
                    summary,
                );
                return;
            }

            if is_higher_order_combinator(method) {
                let mut invoked_closure = false;
                for arg in args {
                    if let Operand::Place(arg_p) = arg
                        && let Some(&(closure_cid, _, has_explicit_param0)) =
                            closure_locals.get(&arg_p.local)
                    {
                        invoked_closure = true;
                        let cb_args: Vec<Operand> = if has_explicit_param0 {
                            vec![Operand::Place(receiver.clone())]
                        } else {
                            Vec::new()
                        };
                        apply_call_resolution(
                            DispatchResolution::Targets(vec![closure_cid]),
                            None,
                            dst.as_ref(),
                            &cb_args,
                            *anchor,
                            resolved_types,
                            lower_summaries,
                            scc_summaries,
                            limits,
                            env,
                            aliases,
                            summary,
                        );
                    }
                }
                if invoked_closure {
                    return;
                }
            }

            let type_hint = receiver_type_hint
                .as_deref()
                .or_else(|| resolved_types.get(&receiver.local).map(String::as_str))
                .or_else(|| ir.local_types.get(&receiver.local).map(String::as_str));
            let resolution = graph
                .callable_language(cid)
                .map(|lang| {
                    graph.resolve_virtual_call(
                        lang,
                        type_hint,
                        method,
                        *arity,
                        limits.max_dispatch_targets,
                    )
                })
                .unwrap_or(DispatchResolution::Unresolved);
            apply_call_resolution(
                resolution,
                Some(receiver),
                dst.as_ref(),
                args,
                *anchor,
                resolved_types,
                lower_summaries,
                scc_summaries,
                limits,
                env,
                aliases,
                summary,
            );
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn apply_call_resolution(
    resolution: DispatchResolution,
    receiver: Option<&Place>,
    dst: Option<&Place>,
    args: &[Operand],
    anchor: AnchorOrdinal,
    resolved_types: &DetMap<LocalId, String>,
    lower_summaries: &DetMap<CallableId, CallableSummary>,
    scc_summaries: &DetMap<CallableId, CallableSummary>,
    limits: FuelLimits,
    env: &mut Env,
    aliases: &DetMap<LocalId, Place>,
    caller_summary: &mut CallableSummary,
) {
    let arg_states: Vec<PlaceState> = args.iter().map(|a| eval_operand(env, a)).collect();
    let recv_state = receiver.map(|r| lookup_place(env, r)).unwrap_or_default();

    match resolution {
        DispatchResolution::Targets(targets) => {
            let mut combined_ret: DetMap<AccessPath, PlaceState> = DetMap::new();
            let mut pending_muts: Vec<(Place, PlaceState)> = Vec::new();
            for callee_id in targets {
                let Some(callee_sum) = lower_summaries
                    .get(&callee_id)
                    .or_else(|| scc_summaries.get(&callee_id))
                else {
                    continue;
                };

                for ((origin, target), edge_cond) in &callee_sum.edges {
                    let composed_origin_states: PlaceState = match origin {
                        SummaryOrigin::Param(idx, origin_path) => {
                            if origin_path.is_empty() {
                                arg_states
                                    .get(usize::from(*idx))
                                    .cloned()
                                    .unwrap_or_default()
                            } else {
                                match args.get(usize::from(*idx)) {
                                    Some(Operand::Place(arg_p)) => {
                                        lookup_place(env, &arg_p.with_path(origin_path))
                                    }
                                    _ => PlaceState::new(),
                                }
                            }
                        }
                        SummaryOrigin::Receiver(origin_path) => {
                            if origin_path.is_empty() {
                                recv_state.clone()
                            } else if let Some(recv_p) = receiver {
                                lookup_place(env, &recv_p.with_path(origin_path))
                            } else {
                                PlaceState::new()
                            }
                        }
                        SummaryOrigin::Source(src_model, src_cid, src_anc) => {
                            let mut st = PlaceState::new();
                            st.insert(
                                SummaryOrigin::Source(*src_model, *src_cid, *src_anc),
                                FlowCondition {
                                    labels: edge_cond.labels,
                                    sanitized_by: edge_cond.sanitized_by,
                                    hop_rank: edge_cond
                                        .hop_rank
                                        .saturating_add(1)
                                        .min(limits.max_hops),
                                    via_call: Some(anchor),
                                    via_callee: Some(callee_id),
                                },
                            );
                            st
                        }
                    };

                    for (caller_origin, caller_cond) in composed_origin_states {
                        let composed_cond = if matches!(origin, SummaryOrigin::Source(..)) {
                            caller_cond
                        } else {
                            let next_hops = caller_cond
                                .hop_rank
                                .saturating_add(edge_cond.hop_rank)
                                .saturating_add(1)
                                .min(limits.max_hops);
                            FlowCondition {
                                labels: caller_cond.labels.union(edge_cond.labels),
                                sanitized_by: caller_cond
                                    .sanitized_by
                                    .union(edge_cond.sanitized_by),
                                hop_rank: next_hops,
                                via_call: Some(anchor),
                                via_callee: Some(callee_id),
                            }
                        };

                        match target {
                            SummaryTarget::Return(ret_path) => {
                                let mut single = PlaceState::new();
                                single.insert(caller_origin, composed_cond);
                                join_place_state(
                                    combined_ret.entry(ret_path.clone()).or_default(),
                                    &single,
                                );
                            }
                            SummaryTarget::Sink(sink_model, slot, sink_cid, sink_anc) => {
                                caller_summary.insert_edge(
                                    caller_origin,
                                    SummaryTarget::Sink(*sink_model, *slot, *sink_cid, *sink_anc),
                                    composed_cond,
                                );
                            }
                            SummaryTarget::ReceiverMut(path) => {
                                if let Some(recv) = receiver {
                                    let p = recv.with_path(path);
                                    let mut single = PlaceState::new();
                                    single.insert(caller_origin, composed_cond);
                                    pending_muts.push((p, single));
                                }
                            }
                            SummaryTarget::ArgMut(idx, path) => {
                                if let Some(Operand::Place(arg_place)) = args.get(usize::from(*idx))
                                {
                                    let p = arg_place.with_path(path);
                                    let mut single = PlaceState::new();
                                    single.insert(caller_origin, composed_cond);
                                    pending_muts.push((p, single));
                                }
                            }
                        }
                    }
                }
            }

            for (p, single) in pending_muts {
                join_into_place(env, &p, &single);
                mirror_mutation_to_aliases(env, &p, &single, aliases);
            }

            if let Some(dst_place) = dst {
                clear_place_subtree(env, dst_place);
                for (ret_path, st) in combined_ret {
                    if !st.is_empty() {
                        let target_p = dst_place.with_path(&ret_path);
                        join_into_place(env, &target_p, &st);
                    }
                }
                apply_scalar_sanitization_if_needed(env, dst_place, resolved_types);
            }
        }
        DispatchResolution::Megamorphic | DispatchResolution::Unresolved => {
            if let Some(dst_place) = dst {
                let mut ret = PlaceState::new();
                join_place_state(&mut ret, &recv_state);
                for st in &arg_states {
                    join_place_state(&mut ret, st);
                }
                set_place(env, dst_place, ret);
                apply_scalar_sanitization_if_needed(env, dst_place, resolved_types);
            }
        }
    }
}

fn record_return_and_mutations(
    ir: &CallableIr,
    env: &Env,
    return_place: Option<&Place>,
    summary: &mut CallableSummary,
) {
    if let Some(ret_place) = return_place
        && let Some(paths) = env.get(&ret_place.local)
    {
        for (path, st) in paths {
            if let Some(rel) = path.strip_prefix(&ret_place.path) {
                for (origin, cond) in st {
                    summary.insert_edge(
                        origin.clone(),
                        SummaryTarget::Return(rel.clone()),
                        cond.clone(),
                    );
                }
            } else if let Some(rel) = ret_place.path.strip_prefix(path) {
                for (origin, cond) in st {
                    summary.insert_edge(
                        project_origin(origin, &rel),
                        SummaryTarget::Return(AccessPath::empty()),
                        cond.clone(),
                    );
                }
            }
        }
    }

    if let Some(recv) = ir.receiver_local
        && let Some(paths) = env.get(&recv)
    {
        for (path, st) in paths {
            if !path.is_empty() {
                for (origin, cond) in st {
                    summary.insert_edge(
                        origin.clone(),
                        SummaryTarget::ReceiverMut(path.clone()),
                        cond.clone(),
                    );
                }
            }
        }
    }

    for (idx, param_local) in ir.params.iter().enumerate() {
        if let Some(paths) = env.get(param_local) {
            for (path, st) in paths {
                if !path.is_empty() {
                    for (origin, cond) in st {
                        summary.insert_edge(
                            origin.clone(),
                            SummaryTarget::ArgMut(
                                u16::try_from(idx).unwrap_or(u16::MAX),
                                path.clone(),
                            ),
                            cond.clone(),
                        );
                    }
                }
            }
        }
    }
}
