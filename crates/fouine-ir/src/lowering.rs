#![forbid(unsafe_code)]

//! Shared pure-L1 `FlowIR` CFG builder helpers (`ADR-015 §4 Lim 4`, `§5.5`).
//!
//! Keeps language frontends lean (~350–500 LOC of pure AST mapping) while guaranteeing
//! uniform ascending `BlockId` allocation (for `O(B)` topological CFG solving), exact
//! `SpanTable` registration, and unused `LocalTypeRef` pruning.

use fouine_core::{AnchorOrdinal, BlockId, CallableId, DetMap, DetSet, LocalId};

use crate::{
    BasicBlock, CallableIr, FlowStmt, GuardKind, LocalTypeRef, Operand, Place, SourceSpan,
    SpanTable, Terminator,
};

pub struct CfgBuilder<'a> {
    pub cid: CallableId,
    pub spans: &'a mut SpanTable,
    pub next_local: u32,
    pub next_anchor: u32,
    pub next_block: u32,
    pub locals: DetMap<String, LocalId>,
    pub local_types: DetMap<LocalId, String>,
    pub local_type_refs: DetMap<LocalId, LocalTypeRef>,
    pub guard_bools: DetMap<LocalId, (Place, GuardKind)>,
    pub blocks: Vec<BasicBlock>,
    pub cur_bb: BlockId,
}

impl<'a> CfgBuilder<'a> {
    pub fn new(cid: CallableId, spans: &'a mut SpanTable) -> Self {
        Self {
            cid,
            spans,
            next_local: 0,
            next_anchor: 0,
            next_block: 1,
            locals: DetMap::new(),
            local_types: DetMap::new(),
            local_type_refs: DetMap::new(),
            guard_bools: DetMap::new(),
            blocks: vec![BasicBlock {
                id: BlockId(0),
                statements: Vec::new(),
                terminator: Terminator::Unreachable,
            }],
            cur_bb: BlockId(0),
        }
    }

    pub fn alloc_local(&mut self, name: Option<&str>) -> LocalId {
        let id = LocalId(self.next_local);
        self.next_local += 1;
        if let Some(n) = name {
            self.locals.insert(n.to_string(), id);
        }
        id
    }

    pub fn get_or_alloc_local(&mut self, name: &str) -> LocalId {
        match self.locals.get(name).copied() {
            Some(l) => l,
            None => self.alloc_local(Some(name)),
        }
    }

    pub fn alloc_anchor(&mut self, span: SourceSpan, tok: impl Into<String>) -> AnchorOrdinal {
        let a = AnchorOrdinal(self.next_anchor);
        self.next_anchor += 1;
        self.spans.insert_with_token(self.cid, a, span, tok);
        a
    }

    pub fn alloc_block(&mut self) -> BlockId {
        let id = BlockId(self.next_block);
        self.next_block += 1;
        self.blocks.push(BasicBlock {
            id,
            statements: Vec::new(),
            terminator: Terminator::Unreachable,
        });
        id
    }

    pub fn push_stmt(&mut self, stmt: FlowStmt) {
        if let Some(b) = self.blocks.get_mut(self.cur_bb.0 as usize) {
            b.statements.push(stmt);
        }
    }

    pub fn set_term(&mut self, bid: BlockId, term: Terminator) {
        if let Some(b) = self.blocks.get_mut(bid.0 as usize) {
            b.terminator = term;
        }
    }

    pub fn is_return_term(&self, bid: BlockId) -> bool {
        self.blocks
            .get(bid.0 as usize)
            .is_some_and(|b| matches!(b.terminator, Terminator::Return { .. }))
    }

    pub fn is_terminated(&self, bid: BlockId) -> bool {
        self.blocks
            .get(bid.0 as usize)
            .is_some_and(|b| !matches!(b.terminator, Terminator::Unreachable))
    }

    pub fn finish(
        mut self,
        qualified_name: String,
        receiver_local: Option<LocalId>,
        params: Vec<LocalId>,
        tail_return: Option<Place>,
    ) -> CallableIr {
        let final_bb = self.cur_bb;
        if !self.is_terminated(final_bb) {
            self.set_term(final_bb, Terminator::Return { value: tail_return });
        }
        self.local_type_refs
            .retain(|loc, _| !self.local_types.contains_key(loc));
        prune_unused_type_refs(&self.blocks, &mut self.local_type_refs);
        CallableIr {
            qualified_name,
            receiver_local,
            params,
            local_types: self.local_types,
            local_type_refs: self.local_type_refs,
            blocks: self.blocks,
        }
    }
}

/// Retains `local_type_refs` reachable from READ positions (`CallVirtual` receivers,
/// arguments, assignments/concats/projections, `SinkAnchor` inputs, returns) so dead
/// discarded temporaries are pruned while Stage-2 scalar auto-sanitization still works.
pub fn prune_unused_type_refs(
    blocks: &[BasicBlock],
    local_type_refs: &mut DetMap<LocalId, LocalTypeRef>,
) {
    if local_type_refs.is_empty() {
        return;
    }
    let mut needed = DetSet::new();
    for block in blocks {
        for stmt in &block.statements {
            match stmt {
                FlowStmt::CallVirtual { receiver, args, .. } => {
                    needed.insert(receiver.local);
                    for a in args {
                        if let Operand::Place(p) = a {
                            needed.insert(p.local);
                        }
                    }
                }
                FlowStmt::CallStatic { args, .. } => {
                    for a in args {
                        if let Operand::Place(p) = a {
                            needed.insert(p.local);
                        }
                    }
                }
                FlowStmt::SinkAnchor {
                    place,
                    receiver_local,
                    ..
                } => {
                    needed.insert(place.local);
                    if let Some(rl) = receiver_local {
                        needed.insert(*rl);
                    }
                }
                FlowStmt::Assign {
                    src: Operand::Place(p),
                    ..
                } => {
                    needed.insert(p.local);
                }
                FlowStmt::Project { base, .. } => {
                    needed.insert(base.local);
                }
                FlowStmt::StoreField { base, src, .. } => {
                    needed.insert(base.local);
                    needed.insert(src.local);
                }
                FlowStmt::Concat { parts, .. } => {
                    for part in parts {
                        if let Operand::Place(p) = part {
                            needed.insert(p.local);
                        }
                    }
                }
                FlowStmt::ClosureMake { captures, .. } => {
                    for (_, p) in captures {
                        needed.insert(p.local);
                    }
                }
                FlowStmt::TryUnwrap { src, .. } => {
                    needed.insert(src.local);
                }
                FlowStmt::PropagatorAnchor { src, .. } => {
                    needed.insert(src.local);
                }
                FlowStmt::SanitizerAnchor { place, .. } => {
                    needed.insert(place.local);
                }
                FlowStmt::Phi { inputs, .. } => {
                    for (_, loc) in inputs {
                        needed.insert(*loc);
                    }
                }
                FlowStmt::Return { value: Some(p) } => {
                    needed.insert(p.local);
                }
                _ => {}
            }
        }
        match &block.terminator {
            Terminator::Branch { place, .. } => {
                needed.insert(place.local);
            }
            Terminator::Return { value: Some(p) } => {
                needed.insert(p.local);
            }
            _ => {}
        }
    }
    for _ in 0..4 {
        let mut added = Vec::new();
        for &loc in &needed {
            if let Some(LocalTypeRef::FieldOf { base_local, .. }) = local_type_refs.get(&loc)
                && !needed.contains(base_local)
            {
                added.push(*base_local);
            }
        }
        if added.is_empty() {
            break;
        }
        needed.extend(added);
    }
    local_type_refs.retain(|loc, _| needed.contains(loc));
}

#[inline]
fn contains_ascii_icase(haystack: &str, needle_lower: &str) -> bool {
    let h = haystack.as_bytes();
    let n = needle_lower.as_bytes();
    if h.len() < n.len() {
        return false;
    }
    h.windows(n.len())
        .any(|w| w.iter().zip(n).all(|(a, b)| a.to_ascii_lowercase() == *b))
}

#[inline]
fn eq_ascii_icase(a: &str, lower: &str) -> bool {
    a.eq_ignore_ascii_case(lower)
}

/// Zero-allocation generic guard callee matcher (allowlists / validation predicates) shared across
/// language frontends. Matches only callee text (not arguments).
#[inline]
pub fn is_generic_guard_callee(callee: &str) -> bool {
    let trimmed = callee.trim();
    if contains_ascii_icase(trimmed, "allowlist")
        || contains_ascii_icase(trimmed, "whitelist")
        || contains_ascii_icase(trimmed, "is_valid")
        || contains_ascii_icase(trimmed, "isvalid")
        || contains_ascii_icase(trimmed, "validate")
        || contains_ascii_icase(trimmed, "is_allowed")
    {
        return true;
    }
    let leaf = trimmed
        .rsplit(['.', ':'])
        .next()
        .unwrap_or(trimmed)
        .rsplit("->")
        .next()
        .unwrap_or(trimmed)
        .trim();
    eq_ascii_icase(leaf, "contains")
        || eq_ascii_icase(leaf, "count")
        || eq_ascii_icase(leaf, "regex_match")
}
