#![forbid(unsafe_code)]

use fouine_core::{CallableId, DetMap, DetSet};

use crate::SymbolGraph;

/// One strongly connected component in the condensed call graph (`ADR-004 §3`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SccGroup {
    pub members: Vec<CallableId>,
    pub level: usize,
    pub has_self_loop: bool,
}

/// Iterative (non-recursive) Tarjan SCC condensation producing a strictly canonical,
/// bottom-up topological ordering of SCCs (`L_0` leaves first).
pub fn condense_scc_dag(graph: &SymbolGraph) -> Vec<SccGroup> {
    let nodes: Vec<CallableId> = graph.callables.keys().copied().collect();
    if nodes.is_empty() {
        return Vec::new();
    }

    let mut index_of: DetMap<CallableId, usize> = DetMap::new();
    let mut lowlink: DetMap<CallableId, usize> = DetMap::new();
    let mut on_stack: DetSet<CallableId> = DetSet::new();
    let mut tarjan_stack: Vec<CallableId> = Vec::new();
    let mut next_index: usize = 0;
    let mut raw_sccs: Vec<Vec<CallableId>> = Vec::new();

    struct Frame {
        node: CallableId,
        neighbors: Vec<CallableId>,
        next_idx: usize,
    }

    for &root in &nodes {
        if index_of.contains_key(&root) {
            continue;
        }

        let mut call_stack: Vec<Frame> = Vec::new();
        index_of.insert(root, next_index);
        lowlink.insert(root, next_index);
        next_index += 1;
        tarjan_stack.push(root);
        on_stack.insert(root);

        let root_neighbors = graph
            .call_edges
            .get(&root)
            .map(|s| {
                s.iter()
                    .copied()
                    .filter(|c| graph.callables.contains_key(c))
                    .collect()
            })
            .unwrap_or_default();
        call_stack.push(Frame {
            node: root,
            neighbors: root_neighbors,
            next_idx: 0,
        });

        while let Some(frame) = call_stack.last_mut() {
            let v = frame.node;
            if frame.next_idx < frame.neighbors.len() {
                let w = frame.neighbors[frame.next_idx];
                frame.next_idx += 1;
                if let std::collections::btree_map::Entry::Vacant(vacant) = index_of.entry(w) {
                    vacant.insert(next_index);
                    lowlink.insert(w, next_index);
                    next_index += 1;
                    tarjan_stack.push(w);
                    on_stack.insert(w);

                    let w_neighbors = graph
                        .call_edges
                        .get(&w)
                        .map(|s| {
                            s.iter()
                                .copied()
                                .filter(|c| graph.callables.contains_key(c))
                                .collect()
                        })
                        .unwrap_or_default();
                    call_stack.push(Frame {
                        node: w,
                        neighbors: w_neighbors,
                        next_idx: 0,
                    });
                } else if on_stack.contains(&w) {
                    let lv = lowlink[&v];
                    let iw = index_of[&w];
                    if iw < lv {
                        lowlink.insert(v, iw);
                    }
                }
            } else {
                if lowlink[&v] == index_of[&v] {
                    let mut component = Vec::new();
                    while let Some(w) = tarjan_stack.pop() {
                        on_stack.remove(&w);
                        component.push(w);
                        if w == v {
                            break;
                        }
                    }
                    component.sort();
                    raw_sccs.push(component);
                }
                let finished = v;
                call_stack.pop();
                if let Some(parent) = call_stack.last() {
                    let p = parent.node;
                    let lf = lowlink[&finished];
                    let lp = lowlink[&p];
                    if lf < lp {
                        lowlink.insert(p, lf);
                    }
                }
            }
        }
    }

    let mut node_to_scc: DetMap<CallableId, usize> = DetMap::new();
    for (idx, members) in raw_sccs.iter().enumerate() {
        for &m in members {
            node_to_scc.insert(m, idx);
        }
    }

    let mut levels = vec![0usize; raw_sccs.len()];
    for (idx, members) in raw_sccs.iter().enumerate() {
        let mut max_callee_level: Option<usize> = None;
        for m in members {
            if let Some(callees) = graph.call_edges.get(m) {
                for c in callees {
                    if let Some(&c_scc) = node_to_scc.get(c)
                        && c_scc != idx
                    {
                        let l = levels[c_scc];
                        max_callee_level = Some(max_callee_level.map_or(l, |cur| cur.max(l)));
                    }
                }
            }
        }
        levels[idx] = max_callee_level.map_or(0, |l| l + 1);
    }

    let mut groups: Vec<SccGroup> = raw_sccs
        .into_iter()
        .enumerate()
        .map(|(idx, members)| {
            let has_self_loop = members.len() == 1
                && graph
                    .call_edges
                    .get(&members[0])
                    .is_some_and(|edges| edges.contains(&members[0]));
            SccGroup {
                members,
                level: levels[idx],
                has_self_loop,
            }
        })
        .collect();

    groups.sort_by(|a, b| {
        a.level
            .cmp(&b.level)
            .then_with(|| a.members.cmp(&b.members))
    });
    groups
}
