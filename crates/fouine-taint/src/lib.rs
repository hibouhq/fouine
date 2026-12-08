#![forbid(unsafe_code)]

use rayon::prelude::*;
use serde::{Deserialize, Serialize};

use fouine_core::{
    AnchorOrdinal, BlockId, CallableId, ContentDigest, DetMap, DetSet, FuelLimits, LocalId,
    RepoPath, SkipReason,
};
use fouine_ir::{
    AccessPath, BasicBlock, CallableIr, CallableSummary, FlowCondition, FlowStmt, GuardKind,
    LabelBitSet, Operand, Place, Projection, SanitizerBitSet, SummaryOrigin, SummaryTarget,
    Terminator,
};

pub mod scc;
pub mod symbol_graph;
pub mod witness;

pub use scc::{SccGroup, condense_scc_dag};
pub use symbol_graph::{DispatchResolution, SymbolGraph};
pub use witness::{
    CodeFlowStep, CodeFlowStepKind, Finding, FindingSeverity, InSourceSuppression, TaintRuleSpec,
    compute_flow_hash, compute_match_based_id, stitch_findings,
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

/// Computes the canonical `ADR-004 §3.3` summary cache key for an SCC:
/// hashes `taint_model_pack_digest`, sorted SCC callable IR digests, and sorted resolved
/// callee **summary digests** (never callee file hashes!).
pub fn compute_scc_summary_key(
    taint_model_pack_digest: ContentDigest,
    scc: &SccGroup,
    graph: &SymbolGraph,
    callee_summaries: &DetMap<CallableId, CallableSummary>,
    previous_summary_digests: &DetMap<CallableId, ContentDigest>,
) -> ContentDigest {
    let mut parts: Vec<Vec<u8>> = Vec::new();
    parts.push(taint_model_pack_digest.as_bytes().to_vec());

    for cid in &scc.members {
        parts.push(cid.0.as_bytes().to_vec());
        if let Some((_, ir)) = graph.callables.get(cid) {
            parts.push(ir.semantic_digest().as_bytes().to_vec());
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
        parts.push(callee.0.as_bytes().to_vec());
        if let Some(summary) = callee_summaries.get(&callee) {
            parts.push(summary.semantic_digest().as_bytes().to_vec());
        } else if let Some(prev_digest) = previous_summary_digests.get(&callee) {
            parts.push(prev_digest.as_bytes().to_vec());
        }
    }

    let slices: Vec<&[u8]> = parts.iter().map(Vec::as_slice).collect();
    ContentDigest::hash("fouine.summary.v1", &slices)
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
        produced: Vec<(CallableId, ContentDigest, CallableSummary, bool)>,
        skipped: Vec<(RepoPath, SkipReason, String)>,
    }

    for (_level, level_sccs) in by_level {
        let lower_snapshot = &out.summaries;

        let eval_one = |scc: &&SccGroup| -> LevelEvalResult {
            let key = compute_scc_summary_key(
                taint_model_pack_digest,
                scc,
                graph,
                lower_snapshot,
                prev_map,
            );

            if scc.members.len() == 1 {
                let cid = scc.members[0];
                if let Some(cached) = cache.get_summary(&key) {
                    let cutoff = prev_map.get(&cid) == Some(&cached.semantic_digest());
                    return LevelEvalResult {
                        was_cache_hit: true,
                        produced: vec![(cid, key, cached, cutoff)],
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
                        let cutoff = prev_map.get(cid) == Some(&cached.semantic_digest());
                        loaded.push((*cid, member_key, cached, cutoff));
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
                let cutoff = prev_map.get(&cid) == Some(&summary.semantic_digest());
                cache.put_summary(entry_key, &summary);
                produced.push((cid, entry_key, summary, cutoff));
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
            for (cid, entry_key, summary, cutoff) in res.produced {
                if cutoff {
                    out.stats.early_cutoff_hits += 1;
                }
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
type Env = DetMap<(LocalId, AccessPath), PlaceState>;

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
    changed
}

fn join_env(dst: &mut Env, src: &Env) -> bool {
    let mut changed = false;
    for (place_key, state) in src {
        let entry = dst.entry(place_key.clone()).or_default();
        if join_place_state(entry, state) {
            changed = true;
        }
    }
    changed
}

fn lookup_place(env: &Env, place: &Place) -> PlaceState {
    let mut result = PlaceState::new();
    for ((local, path), state) in env {
        if *local != place.local {
            continue;
        }
        if path == &place.path
            || path.is_empty()
            || place.path.as_slice().starts_with(path.as_slice())
            || path.as_slice().starts_with(place.path.as_slice())
        {
            join_place_state(&mut result, state);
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

fn set_place(env: &mut Env, place: &Place, state: PlaceState) {
    let key = (place.local, place.path.clone());
    if state.is_empty() {
        env.remove(&key);
    } else {
        env.insert(key, state);
    }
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

    let block_map: DetMap<BlockId, &BasicBlock> = ir.blocks.iter().map(|b| (b.id, b)).collect();
    let entry_id = ir.blocks[0].id;

    let mut entry_env = Env::new();
    for (idx, param_local) in ir.params.iter().enumerate() {
        let mut st = PlaceState::new();
        st.insert(
            SummaryOrigin::Param(u16::try_from(idx).unwrap_or(u16::MAX), AccessPath::empty()),
            FlowCondition {
                labels: LabelBitSet::ALL_DEFAULT,
                sanitized_by: SanitizerBitSet::NONE,
                hop_rank: 0,
                via_call: None,
                via_callee: None,
            },
        );
        entry_env.insert((*param_local, AccessPath::empty()), st);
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
        entry_env.insert((recv, AccessPath::empty()), st);
    }

    let mut block_in: DetMap<BlockId, Env> = DetMap::new();
    block_in.insert(entry_id, entry_env);

    let mut block_out: DetMap<BlockId, Env> = DetMap::new();
    let mut worklist: Vec<BlockId> = vec![entry_id];
    let mut iterations: u32 = 0;
    let max_block_steps = limits
        .max_scc_fixpoint_iterations
        .saturating_mul(u32::try_from(ir.blocks.len().max(1)).unwrap_or(1));

    while let Some(bid) = worklist.pop() {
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
                graph,
                lower_summaries,
                scc_summaries,
                limits,
                &mut env,
                &mut summary,
                &block_out,
            );
        }

        let mut successors: Vec<(BlockId, Env)> = Vec::new();
        match &block.terminator {
            Terminator::Goto { target } => {
                successors.push((*target, env.clone()));
            }
            Terminator::Branch {
                place,
                guard,
                true_block,
                false_block,
            } => {
                let mut true_env = env.clone();
                if let GuardKind::Allowlist | GuardKind::Sanitized(_) = guard {
                    let san_bit = match guard {
                        GuardKind::Sanitized(id) => 1u64.wrapping_shl(id.0 & 63),
                        GuardKind::Allowlist => u64::MAX,
                        _ => 0,
                    };
                    apply_sanitizer_bits(&mut true_env, place, SanitizerBitSet(san_bit));
                }
                successors.push((*true_block, true_env));
                successors.push((*false_block, env.clone()));
            }
            Terminator::Return { value } => {
                record_return_and_mutations(ir, &env, value.as_ref(), &mut summary);
            }
            Terminator::UnwindReturn | Terminator::Unreachable => {}
        }

        block_out.insert(bid, env);

        for (succ_id, succ_env) in successors {
            let entry = block_in.entry(succ_id).or_default();
            let was_empty = entry.is_empty();
            let changed = join_env(entry, &succ_env);
            if (changed || was_empty) && !worklist.contains(&succ_id) {
                worklist.push(succ_id);
            }
        }
    }

    summary
}

fn apply_sanitizer_bits(env: &mut Env, place: &Place, bits: SanitizerBitSet) {
    for ((local, path), state) in env.iter_mut() {
        if *local == place.local && (path == &place.path || place.path.is_empty()) {
            for cond in state.values_mut() {
                cond.sanitized_by = cond.sanitized_by.union(bits);
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn apply_stmt(
    cid: CallableId,
    stmt: &FlowStmt,
    ir: &CallableIr,
    graph: &SymbolGraph,
    lower_summaries: &DetMap<CallableId, CallableSummary>,
    scc_summaries: &DetMap<CallableId, CallableSummary>,
    limits: FuelLimits,
    env: &mut Env,
    summary: &mut CallableSummary,
    block_out: &DetMap<BlockId, Env>,
) {
    match stmt {
        FlowStmt::Assign { dst, src } => {
            let st = eval_operand(env, src);
            set_place(env, dst, st);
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
            set_place(env, &Place::local(*dst), merged);
        }
        FlowStmt::Project {
            dst,
            base,
            projection,
        } => {
            let projected = base.with_projection(projection.clone());
            let mut st = lookup_place(env, &projected);
            if st.is_empty() {
                st = lookup_place(env, base);
            }
            set_place(env, dst, st);
        }
        FlowStmt::StoreField {
            base,
            projection,
            src,
        } => {
            let st = lookup_place(env, src);
            let target_place = base.with_projection(projection.clone());
            let entry = env
                .entry((target_place.local, target_place.path.clone()))
                .or_default();
            join_place_state(entry, &st);
        }
        FlowStmt::Concat { dst, parts } => {
            let mut merged = PlaceState::new();
            for part in parts {
                let st = eval_operand(env, part);
                join_place_state(&mut merged, &st);
            }
            set_place(env, &Place::local(*dst), merged);
        }
        FlowStmt::TryUnwrap { dst, src, .. } => {
            let unwrapped = src.with_projection(Projection::Unwrap);
            let mut st = lookup_place(env, &unwrapped);
            if st.is_empty() {
                st = lookup_place(env, src);
            }
            set_place(env, &Place::local(*dst), st);
        }
        FlowStmt::ClosureMake { dst, captures, .. } => {
            let mut merged = PlaceState::new();
            for (_, cap) in captures {
                join_place_state(&mut merged, &lookup_place(env, cap));
            }
            set_place(env, &Place::local(*dst), merged);
        }
        FlowStmt::SourceAnchor {
            place,
            model_id,
            label_bits,
            anchor,
        } => {
            let mut st = PlaceState::new();
            st.insert(
                SummaryOrigin::Source(*model_id, *anchor),
                FlowCondition {
                    labels: LabelBitSet(if *label_bits == 0 { 1 } else { *label_bits }),
                    sanitized_by: SanitizerBitSet::NONE,
                    hop_rank: 0,
                    via_call: Some(*anchor),
                    via_callee: None,
                },
            );
            let entry = env.entry((place.local, place.path.clone())).or_default();
            join_place_state(entry, &st);
        }
        FlowStmt::PropagatorAnchor { src, dst, .. } => {
            let st = lookup_place(env, src);
            let entry = env.entry((dst.local, dst.path.clone())).or_default();
            join_place_state(entry, &st);
        }
        FlowStmt::SanitizerAnchor {
            place,
            sanitizer_bits,
            ..
        } => {
            apply_sanitizer_bits(env, place, SanitizerBitSet(*sanitizer_bits));
        }
        FlowStmt::BranchGuard { place, guard, .. } => {
            if let GuardKind::Allowlist | GuardKind::Sanitized(_) = guard {
                let bits = match guard {
                    GuardKind::Sanitized(id) => 1u64.wrapping_shl(id.0 & 63),
                    GuardKind::Allowlist => u64::MAX,
                    _ => 0,
                };
                apply_sanitizer_bits(env, place, SanitizerBitSet(bits));
            }
        }
        FlowStmt::SinkAnchor {
            place,
            model_id,
            arg_slot,
            anchor,
        } => {
            let st = lookup_place(env, place);
            for (origin, cond) in st {
                summary.insert_edge(
                    origin,
                    SummaryTarget::Sink(*model_id, *arg_slot, *anchor),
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
                lower_summaries,
                scc_summaries,
                limits,
                env,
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
            let type_hint = receiver_type_hint
                .as_deref()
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
                lower_summaries,
                scc_summaries,
                limits,
                env,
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
    lower_summaries: &DetMap<CallableId, CallableSummary>,
    scc_summaries: &DetMap<CallableId, CallableSummary>,
    limits: FuelLimits,
    env: &mut Env,
    caller_summary: &mut CallableSummary,
) {
    let arg_states: Vec<PlaceState> = args.iter().map(|a| eval_operand(env, a)).collect();
    let recv_state = receiver.map(|r| lookup_place(env, r)).unwrap_or_default();

    match resolution {
        DispatchResolution::Targets(targets) => {
            let mut combined_ret = PlaceState::new();
            for callee_id in targets {
                let Some(callee_sum) = lower_summaries
                    .get(&callee_id)
                    .or_else(|| scc_summaries.get(&callee_id))
                else {
                    continue;
                };

                for ((origin, target), edge_cond) in &callee_sum.edges {
                    let composed_origin_states: PlaceState = match origin {
                        SummaryOrigin::Param(idx, _) => arg_states
                            .get(usize::from(*idx))
                            .cloned()
                            .unwrap_or_default(),
                        SummaryOrigin::Receiver(_) => recv_state.clone(),
                        SummaryOrigin::Source(src_model, src_anc) => {
                            let mut st = PlaceState::new();
                            st.insert(
                                SummaryOrigin::Source(*src_model, *src_anc),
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
                        let composed_cond = if matches!(origin, SummaryOrigin::Source(_, _)) {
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
                            SummaryTarget::Return(_) => {
                                let mut single = PlaceState::new();
                                single.insert(caller_origin, composed_cond);
                                join_place_state(&mut combined_ret, &single);
                            }
                            SummaryTarget::Sink(sink_model, slot, sink_anc) => {
                                caller_summary.insert_edge(
                                    caller_origin,
                                    SummaryTarget::Sink(*sink_model, *slot, *sink_anc),
                                    composed_cond,
                                );
                            }
                            SummaryTarget::ReceiverMut(path) => {
                                if let Some(recv) = receiver {
                                    let mut p = recv.clone();
                                    for proj in path.as_slice() {
                                        p = p.with_projection(proj.clone());
                                    }
                                    let entry = env.entry((p.local, p.path)).or_default();
                                    let mut single = PlaceState::new();
                                    single.insert(caller_origin, composed_cond);
                                    join_place_state(entry, &single);
                                }
                            }
                            SummaryTarget::ArgMut(idx, path) => {
                                if let Some(Operand::Place(arg_place)) = args.get(usize::from(*idx))
                                {
                                    let mut p = arg_place.clone();
                                    for proj in path.as_slice() {
                                        p = p.with_projection(proj.clone());
                                    }
                                    let entry = env.entry((p.local, p.path)).or_default();
                                    let mut single = PlaceState::new();
                                    single.insert(caller_origin, composed_cond);
                                    join_place_state(entry, &single);
                                }
                            }
                        }
                    }
                }
            }

            if let Some(dst_place) = dst {
                set_place(env, dst_place, combined_ret);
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
    if let Some(ret_place) = return_place {
        let st = lookup_place(env, ret_place);
        for (origin, cond) in st {
            summary.insert_edge(origin, SummaryTarget::Return(AccessPath::empty()), cond);
        }
    }

    if let Some(recv) = ir.receiver_local {
        for ((local, path), st) in env {
            if *local == recv && !path.is_empty() {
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
        for ((local, path), st) in env {
            if *local == *param_local && !path.is_empty() {
                for (origin, cond) in st {
                    summary.insert_edge(
                        origin.clone(),
                        SummaryTarget::ArgMut(u16::try_from(idx).unwrap_or(u16::MAX), path.clone()),
                        cond.clone(),
                    );
                }
            }
        }
    }
}
