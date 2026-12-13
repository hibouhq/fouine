use tree_sitter::Node;

use fouine_core::{BlockId, CallableId, DetMap, DetSet, LocalId, RepoPath, SanitizerModelId};
use fouine_ir::lowering::is_generic_guard_callee;
use fouine_ir::{
    CallableIr, CfgBuilder, FlowStmt, GuardKind, GuardPolarity, ImportScope, LanguageId,
    LanguageTaintModels, LocalTypeRef, Operand, Place, Projection, SANITIZER_BOUNDS_CHECK_BIT,
    SANITIZER_INT_PARSE_BIT, SourceSpan, Terminator,
};

use crate::decl::{ModelHints, extract_declarator_name, extract_param_name};
use crate::syntax::{
    clean_cpp_type, collect_idents, file_static_qname, invert_polarity, is_addr_of_pointer_expr,
    is_arrow_field_expr, is_deref_pointer_expr, is_false_literal_expr, is_iso_c_scalar_type,
    is_preproc_branch, span_of, text_of,
};

pub(crate) struct CppLowerer<'a> {
    pub(crate) src: &'a str,
    pub(crate) path: &'a RepoPath,
    pub(crate) language: LanguageId,
    pub(crate) qname: String,
    pub(crate) file_static_fns: &'a DetSet<String>,
    pub(crate) models: &'a LanguageTaintModels,
    pub(crate) hints: ModelHints,
    pub(crate) imports: &'a ImportScope,
    pub(crate) cfg: CfgBuilder<'a>,
    pub(crate) child_callables: Vec<(CallableId, CallableIr)>,
    pub(crate) next_closure: u32,
    pub(crate) label_blocks: DetMap<String, BlockId>,
    pub(crate) break_targets: Vec<BlockId>,
    pub(crate) continue_targets: Vec<BlockId>,
    pub(crate) derefed_in_block: DetSet<(BlockId, Place)>,
}

fn collect_switch_cases<'t>(node: Node<'t>, out: &mut Vec<Node<'t>>) {
    let mut c = node.walk();
    for ch in node.named_children(&mut c) {
        let kind = ch.kind();
        if kind == "case_statement" {
            out.push(ch);
        } else if kind == "compound_statement" || is_preproc_branch(kind) {
            collect_switch_cases(ch, out);
        }
    }
}

fn first_set_bit(mask: u64) -> Option<u32> {
    (mask != 0).then(|| mask.trailing_zeros())
}

impl<'a> CppLowerer<'a> {
    fn materialize_place(&mut self, op: &Operand) -> Place {
        match op {
            Operand::Place(p) => p.clone(),
            Operand::Constant(_) => {
                let t = self.cfg.alloc_local(None);
                self.cfg.push_stmt(FlowStmt::Assign {
                    dst: Place::local(t),
                    src: op.clone(),
                });
                Place::local(t)
            }
        }
    }

    fn get_or_alloc_label_block(&mut self, label: &str) -> BlockId {
        if let Some(&bb) = self.label_blocks.get(label) {
            return bb;
        }
        let bb = self.cfg.alloc_block();
        self.label_blocks.insert(label.to_string(), bb);
        bb
    }

    #[inline]
    fn emit_ptr_deref_sinks(&mut self, ptr_place: &Place, span: SourceSpan) {
        if !self.hints.has_ptr_deref_sinks {
            return;
        }
        let sinks = self.models.match_call_sinks("__ptr_deref", "__ptr_deref");
        if sinks.is_empty()
            || !self
                .derefed_in_block
                .insert((self.cfg.cur_bb, ptr_place.clone()))
        {
            return;
        }
        for sink in sinks {
            let anc = self.cfg.alloc_anchor(span, "__ptr_deref");
            self.cfg.push_stmt(FlowStmt::SinkAnchor {
                place: ptr_place.clone(),
                model_id: sink.model_id,
                arg_slot: sink.arg_slot,
                anchor: anc,
                receiver_local: None,
                expected_receiver_types: Vec::new(),
                exact_place: true,
            });
        }
    }

    fn lower_bounds_guards(
        &mut self,
        node: Node<'_>,
        pol: GuardPolarity,
    ) -> Vec<(Place, GuardKind, GuardPolarity)> {
        if node.kind() != "binary_expression" {
            return Vec::new();
        }
        let op_txt = node
            .child_by_field_name("operator")
            .map(|n| text_of(n, self.src).trim())
            .unwrap_or("");
        let (Some(left_node), Some(right_node)) = (
            node.child_by_field_name("left"),
            node.child_by_field_name("right"),
        ) else {
            return Vec::new();
        };

        if op_txt == "&&" {
            let mut out: Vec<_> = self
                .lower_bounds_guards_node(left_node, pol)
                .into_iter()
                .filter(|g| g.2 == pol)
                .collect();
            out.extend(
                self.lower_bounds_guards_node(right_node, pol)
                    .into_iter()
                    .filter(|g| g.2 == pol),
            );
            return out;
        }
        if op_txt == "||" {
            let mut out: Vec<_> = self
                .lower_bounds_guards_node(left_node, pol)
                .into_iter()
                .filter(|g| g.2 != pol)
                .collect();
            out.extend(
                self.lower_bounds_guards_node(right_node, pol)
                    .into_iter()
                    .filter(|g| g.2 != pol),
            );
            return out;
        }

        let lhs = self.lower_expr(left_node);
        let rhs = self.lower_expr(right_node);
        let bound_guard = GuardKind::Sanitized(SanitizerModelId(SANITIZER_BOUNDS_CHECK_BIT));
        match (op_txt, lhs, rhs) {
            ("<" | "<=" | "==", Operand::Place(p), Operand::Constant(_))
            | (">" | ">=" | "==", Operand::Constant(_), Operand::Place(p)) => {
                vec![(p, bound_guard, pol)]
            }
            (">" | ">=" | "!=", Operand::Place(p), Operand::Constant(_))
            | ("<" | "<=" | "!=", Operand::Constant(_), Operand::Place(p)) => {
                vec![(p, bound_guard, invert_polarity(pol))]
            }
            _ => Vec::new(),
        }
    }

    fn lower_bounds_guards_node(
        &mut self,
        node: Node<'_>,
        pol: GuardPolarity,
    ) -> Vec<(Place, GuardKind, GuardPolarity)> {
        let mut cur = node;
        let mut cur_pol = pol;
        loop {
            match cur.kind() {
                "parenthesized_expression" => {
                    let Some(inner) = cur.named_child(0) else {
                        return Vec::new();
                    };
                    cur = inner;
                }
                "unary_expression" => {
                    let txt = text_of(cur, self.src).trim();
                    if (txt.starts_with('!') || txt.starts_with("not "))
                        && let Some(inner) = cur.child_by_field_name("argument")
                    {
                        cur_pol = invert_polarity(cur_pol);
                        cur = inner;
                    } else {
                        break;
                    }
                }
                _ => break,
            }
        }
        if cur.kind() == "binary_expression" {
            return self.lower_bounds_guards(cur, cur_pol);
        }
        let _ = self.lower_expr(cur);
        Vec::new()
    }

    /// Detects boolean guard predicates from either `TaintModelPack` sanitizer definitions
    /// (zero hardcoded domain names) or generic zero-alloc callee heuristics (`allowlist`,
    /// `validate`, `is_valid`, `contains`, etc.).
    fn match_direct_guard_call(&self, node: Node<'_>) -> Option<(GuardKind, Option<usize>)> {
        if node.kind() != "call_expression" {
            return None;
        }
        let fn_node = node.child_by_field_name("function")?;
        let raw_func = text_of(fn_node, self.src).trim();
        let (recv_text, method_name) = if fn_node.kind() == "field_expression" {
            (
                fn_node
                    .child_by_field_name("argument")
                    .map(|o| text_of(o, self.src).trim())
                    .unwrap_or(""),
                fn_node
                    .child_by_field_name("field")
                    .map(|n| text_of(n, self.src).trim())
                    .unwrap_or(raw_func),
            )
        } else {
            ("", raw_func.rsplit("::").next().unwrap_or(raw_func))
        };

        let sans = self
            .models
            .match_call_sanitizer_models(raw_func, recv_text, method_name);
        if let Some(san) = sans.first() {
            let guard = if san.sanitizer_bits == u64::MAX {
                GuardKind::Allowlist
            } else if let Some(bit) = first_set_bit(san.sanitizer_bits) {
                GuardKind::Sanitized(SanitizerModelId(bit))
            } else {
                GuardKind::Allowlist
            };
            let slot = san.arg_slot.or(san.in_place_arg).map(usize::from);
            return Some((guard, slot));
        }

        if is_generic_guard_callee(raw_func) {
            return Some((GuardKind::Allowlist, None));
        }
        None
    }

    fn detect_direct_guard(&mut self, node: Node<'_>) -> Option<(Place, GuardKind)> {
        let (guard_kind, preferred_slot) = self.match_direct_guard_call(node)?;
        let args = node.child_by_field_name("arguments")?;
        if let Some(slot) = preferred_slot
            && let Some(target_arg) = args.named_child(slot)
            && let Operand::Place(p) = self.lower_expr(target_arg)
        {
            return Some((p, guard_kind));
        }
        let mut c = args.walk();
        for ch in args.named_children(&mut c) {
            if let Operand::Place(p) = self.lower_expr(ch) {
                return Some((p, guard_kind));
            }
        }
        None
    }

    fn analyze_guards(&mut self, cond: Node<'_>) -> Vec<(Place, GuardKind, GuardPolarity)> {
        let mut cur = cond;
        let mut pol = GuardPolarity::Positive;
        loop {
            match cur.kind() {
                "condition_clause" => {
                    if let Some(v) = cur.child_by_field_name("value") {
                        cur = v;
                    } else if let Some(ch) = cur.named_child(0) {
                        cur = ch;
                    } else {
                        break;
                    }
                }
                "parenthesized_expression" => {
                    if let Some(i) = cur.named_child(0) {
                        cur = i;
                    } else {
                        break;
                    }
                }
                "unary_expression" => {
                    let txt = text_of(cur, self.src).trim();
                    if (txt.starts_with('!') || txt.starts_with("not "))
                        && let Some(i) = cur.child_by_field_name("argument")
                    {
                        pol = invert_polarity(pol);
                        cur = i;
                    } else {
                        break;
                    }
                }
                _ => break,
            }
        }
        if cur.kind() == "identifier"
            && let Some(&loc) = self.cfg.locals.get(text_of(cur, self.src))
            && let Some((p, k)) = self.cfg.guard_bools.get(&loc).cloned()
        {
            return vec![(p, k, pol)];
        }
        if let Some((p, k)) = self.detect_direct_guard(cur) {
            return vec![(p, k, pol)];
        }
        let bound_guards = self.lower_bounds_guards(cur, pol);
        if !bound_guards.is_empty() {
            return bound_guards;
        }
        let _ = self.lower_expr(cur);
        vec![(Place::local(LocalId(0)), GuardKind::Unknown, pol)]
    }

    fn analyze_guard(&mut self, cond: Node<'_>) -> (Place, GuardKind, GuardPolarity) {
        self.analyze_guards(cond).into_iter().next().unwrap_or((
            Place::local(LocalId(0)),
            GuardKind::Unknown,
            GuardPolarity::Positive,
        ))
    }

    fn emit_extra_guard_sanitizers(
        &mut self,
        extra_guards: &[(Place, GuardKind, GuardPolarity)],
        branch_pol: GuardPolarity,
        cond_span: SourceSpan,
    ) {
        for (extra_p, extra_k, extra_pol) in extra_guards {
            if *extra_pol != branch_pol {
                continue;
            }
            let (model_id, bits) = match extra_k {
                GuardKind::Allowlist => (SanitizerModelId(0), u64::MAX),
                GuardKind::Sanitized(id) if id.0 == SANITIZER_BOUNDS_CHECK_BIT => (
                    *id,
                    (1u64 << SANITIZER_BOUNDS_CHECK_BIT) | (1u64 << SANITIZER_INT_PARSE_BIT),
                ),
                GuardKind::Sanitized(id) => (*id, 1u64.wrapping_shl(id.0 & 63)),
                GuardKind::Unknown
                | GuardKind::NonNull
                | GuardKind::TypeCheck
                | GuardKind::ConstantComparison => continue,
            };
            let anc = self.cfg.alloc_anchor(cond_span, "bounds-guard");
            self.cfg.push_stmt(FlowStmt::SanitizerAnchor {
                place: extra_p.clone(),
                model_id,
                sanitizer_bits: bits,
                exact: false,
                anchor: anc,
            });
        }
    }

    pub(crate) fn walk_stmt(&mut self, node: Node<'_>) {
        let kind = node.kind();
        if is_preproc_branch(kind) {
            let cond_id = node.child_by_field_name("condition").map(|n| n.id());
            let name_id = node.child_by_field_name("name").map(|n| n.id());
            let mut c = node.walk();
            for ch in node.named_children(&mut c) {
                if Some(ch.id()) == cond_id || Some(ch.id()) == name_id {
                    continue;
                }
                self.walk_stmt(ch);
            }
            return;
        }
        match kind {
            "compound_statement" => {
                let mut c = node.walk();
                for ch in node.named_children(&mut c) {
                    self.walk_stmt(ch);
                }
            }
            "declaration" => {
                let ty = node
                    .child_by_field_name("type")
                    .map(|n| clean_cpp_type(text_of(n, self.src)))
                    .filter(|s| !s.is_empty());
                let mut c = node.walk();
                for ch in node.named_children(&mut c) {
                    match ch.kind() {
                        "init_declarator" => {
                            let val_node = ch.child_by_field_name("value");
                            let direct_guard = val_node.and_then(|v| self.detect_direct_guard(v));
                            let val_op = val_node.map(|v| self.lower_expr(v));
                            let var_name = ch.child_by_field_name("declarator").and_then(|d| {
                                extract_declarator_name(d, self.src, &self.models.qualifier_macros)
                            });
                            if let Some(name) = var_name {
                                let loc = self.cfg.get_or_alloc_local(&name);
                                if let Some(ref t) = ty {
                                    self.cfg.local_types.insert(loc, t.clone());
                                }
                                if let Some(g) = direct_guard {
                                    self.cfg.guard_bools.insert(loc, g);
                                }
                                if let Some(op) = val_op {
                                    self.cfg.push_stmt(FlowStmt::Assign {
                                        dst: Place::local(loc),
                                        src: op,
                                    });
                                }
                            }
                        }
                        "identifier"
                        | "pointer_declarator"
                        | "reference_declarator"
                        | "array_declarator" => {
                            if let Some(name) =
                                extract_declarator_name(ch, self.src, &self.models.qualifier_macros)
                            {
                                let loc = self.cfg.get_or_alloc_local(&name);
                                if let Some(ref t) = ty {
                                    self.cfg.local_types.insert(loc, t.clone());
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
            "expression_statement" => {
                let mut c = node.walk();
                for ch in node.named_children(&mut c) {
                    let _ = self.lower_expr(ch);
                }
            }
            "return_statement" => {
                let val = node.named_child(0).map(|e| self.lower_expr(e));
                let ret_place = match val {
                    Some(Operand::Place(p)) => Some(p),
                    _ => None,
                };
                let cur = self.cfg.cur_bb;
                self.cfg
                    .set_term(cur, Terminator::Return { value: ret_place });
            }
            "if_statement" => {
                let cond_node = node.child_by_field_name("condition");
                let cond_span = cond_node.map(span_of).unwrap_or_else(|| span_of(node));
                let guards = cond_node
                    .map(|c| self.analyze_guards(c))
                    .unwrap_or_else(|| {
                        vec![(
                            Place::local(LocalId(0)),
                            GuardKind::Unknown,
                            GuardPolarity::Positive,
                        )]
                    });
                let (guard_place, guard_kind, guard_pol) = guards.first().cloned().unwrap_or((
                    Place::local(LocalId(0)),
                    GuardKind::Unknown,
                    GuardPolarity::Positive,
                ));
                let extra_guards: Vec<_> = guards.into_iter().skip(1).collect();
                let entry_bb = self.cfg.cur_bb;
                let then_bb = self.cfg.alloc_block();
                let else_bb = self.cfg.alloc_block();
                let join_bb = self.cfg.alloc_block();
                self.cfg.set_term(
                    entry_bb,
                    Terminator::Branch {
                        place: guard_place,
                        guard: guard_kind,
                        polarity: guard_pol,
                        true_block: then_bb,
                        false_block: else_bb,
                    },
                );
                self.cfg.cur_bb = then_bb;
                self.emit_extra_guard_sanitizers(&extra_guards, GuardPolarity::Positive, cond_span);
                if let Some(cons) = node.child_by_field_name("consequence") {
                    self.walk_stmt(cons);
                }
                let then_end = self.cfg.cur_bb;
                if !self.cfg.is_terminated(then_end) {
                    self.cfg
                        .set_term(then_end, Terminator::Goto { target: join_bb });
                }
                self.cfg.cur_bb = else_bb;
                self.emit_extra_guard_sanitizers(&extra_guards, GuardPolarity::Negative, cond_span);
                if let Some(alt) = node.child_by_field_name("alternative") {
                    if alt.kind() == "else_clause" {
                        let mut c = alt.walk();
                        for ch in alt.named_children(&mut c) {
                            self.walk_stmt(ch);
                        }
                    } else {
                        self.walk_stmt(alt);
                    }
                }
                let else_end = self.cfg.cur_bb;
                if !self.cfg.is_terminated(else_end) {
                    self.cfg
                        .set_term(else_end, Terminator::Goto { target: join_bb });
                }
                self.cfg.cur_bb = join_bb;
            }
            "labeled_statement" => {
                let label_node = node.child_by_field_name("label").or_else(|| {
                    let mut c = node.walk();
                    node.named_children(&mut c)
                        .find(|ch| matches!(ch.kind(), "statement_identifier" | "identifier"))
                });
                let mut stmt_children = Vec::new();
                let mut c = node.walk();
                for ch in node.named_children(&mut c) {
                    if label_node.is_some_and(|ln| ln.id() == ch.id()) {
                        continue;
                    }
                    stmt_children.push(ch);
                }
                if let Some(ln) = label_node {
                    let label = text_of(ln, self.src).trim();
                    if !label.is_empty() {
                        let label_bb = self.get_or_alloc_label_block(label);
                        let cur_bb = self.cfg.cur_bb;
                        if !self.cfg.is_terminated(cur_bb) {
                            self.cfg
                                .set_term(cur_bb, Terminator::Goto { target: label_bb });
                        }
                        self.cfg.cur_bb = label_bb;
                    }
                }
                for st in stmt_children {
                    self.walk_stmt(st);
                }
            }
            "goto_statement" => {
                let label_node = node.child_by_field_name("label").or_else(|| {
                    let mut c = node.walk();
                    node.named_children(&mut c)
                        .find(|ch| matches!(ch.kind(), "statement_identifier" | "identifier"))
                });
                if let Some(ln) = label_node {
                    let label = text_of(ln, self.src).trim();
                    if !label.is_empty() {
                        let target = self.get_or_alloc_label_block(label);
                        let cur_bb = self.cfg.cur_bb;
                        if !self.cfg.is_terminated(cur_bb) {
                            self.cfg.set_term(cur_bb, Terminator::Goto { target });
                        }
                        self.cfg.cur_bb = self.cfg.alloc_block();
                    }
                }
            }
            "break_statement" => {
                if let Some(&target) = self.break_targets.last() {
                    let cur = self.cfg.cur_bb;
                    if !self.cfg.is_terminated(cur) {
                        self.cfg.set_term(cur, Terminator::Goto { target });
                    }
                    self.cfg.cur_bb = self.cfg.alloc_block();
                }
            }
            "continue_statement" => {
                if let Some(&target) = self.continue_targets.last() {
                    let cur = self.cfg.cur_bb;
                    if !self.cfg.is_terminated(cur) {
                        self.cfg.set_term(cur, Terminator::Goto { target });
                    }
                    self.cfg.cur_bb = self.cfg.alloc_block();
                }
            }
            "while_statement" => {
                let cond_bb = self.cfg.alloc_block();
                let body_bb = self.cfg.alloc_block();
                let after_bb = self.cfg.alloc_block();
                let cur = self.cfg.cur_bb;
                if !self.cfg.is_terminated(cur) {
                    self.cfg.set_term(cur, Terminator::Goto { target: cond_bb });
                }
                self.cfg.cur_bb = cond_bb;
                let (g_place, g_kind, g_pol) = node
                    .child_by_field_name("condition")
                    .map(|c| self.analyze_guard(c))
                    .unwrap_or((
                        Place::local(LocalId(0)),
                        GuardKind::Unknown,
                        GuardPolarity::Positive,
                    ));
                if !self.cfg.is_terminated(cond_bb) {
                    self.cfg.set_term(
                        cond_bb,
                        Terminator::Branch {
                            place: g_place,
                            guard: g_kind,
                            polarity: g_pol,
                            true_block: body_bb,
                            false_block: after_bb,
                        },
                    );
                }
                self.break_targets.push(after_bb);
                self.continue_targets.push(cond_bb);
                self.cfg.cur_bb = body_bb;
                if let Some(body) = node.child_by_field_name("body") {
                    self.walk_stmt(body);
                }
                let body_end = self.cfg.cur_bb;
                if !self.cfg.is_terminated(body_end) {
                    self.cfg
                        .set_term(body_end, Terminator::Goto { target: cond_bb });
                }
                self.break_targets.pop();
                self.continue_targets.pop();
                self.cfg.cur_bb = after_bb;
            }
            "do_statement" => {
                let body_bb = self.cfg.alloc_block();
                let cond_bb = self.cfg.alloc_block();
                let after_bb = self.cfg.alloc_block();
                let cur = self.cfg.cur_bb;
                if !self.cfg.is_terminated(cur) {
                    self.cfg.set_term(cur, Terminator::Goto { target: body_bb });
                }
                self.break_targets.push(after_bb);
                self.continue_targets.push(cond_bb);
                self.cfg.cur_bb = body_bb;
                if let Some(body) = node.child_by_field_name("body") {
                    self.walk_stmt(body);
                }
                let body_end = self.cfg.cur_bb;
                if !self.cfg.is_terminated(body_end) {
                    self.cfg
                        .set_term(body_end, Terminator::Goto { target: cond_bb });
                }
                self.break_targets.pop();
                self.continue_targets.pop();
                self.cfg.cur_bb = cond_bb;
                if let Some(cond) = node.child_by_field_name("condition") {
                    if is_false_literal_expr(cond, self.src) {
                        let _ = self.lower_expr(cond);
                        if !self.cfg.is_terminated(cond_bb) {
                            self.cfg
                                .set_term(cond_bb, Terminator::Goto { target: after_bb });
                        }
                    } else {
                        let (g_place, g_kind, g_pol) = self.analyze_guard(cond);
                        if !self.cfg.is_terminated(cond_bb) {
                            self.cfg.set_term(
                                cond_bb,
                                Terminator::Branch {
                                    place: g_place,
                                    guard: g_kind,
                                    polarity: g_pol,
                                    true_block: body_bb,
                                    false_block: after_bb,
                                },
                            );
                        }
                    }
                } else if !self.cfg.is_terminated(cond_bb) {
                    self.cfg
                        .set_term(cond_bb, Terminator::Goto { target: after_bb });
                }
                self.cfg.cur_bb = after_bb;
            }
            "for_statement" | "for_range_loop" => {
                if let Some(init) = node.child_by_field_name("initializer") {
                    self.walk_stmt(init);
                }
                if let Some(right) = node.child_by_field_name("right") {
                    let rhs_op = self.lower_expr(right);
                    if let Some(decl) = node.child_by_field_name("declarator")
                        && let Some(name) =
                            extract_declarator_name(decl, self.src, &self.models.qualifier_macros)
                    {
                        let loc = self.cfg.get_or_alloc_local(&name);
                        self.cfg.push_stmt(FlowStmt::Assign {
                            dst: Place::local(loc),
                            src: rhs_op,
                        });
                    }
                }
                let cond_bb = self.cfg.alloc_block();
                let body_bb = self.cfg.alloc_block();
                let step_bb = self.cfg.alloc_block();
                let after_bb = self.cfg.alloc_block();
                let cur = self.cfg.cur_bb;
                if !self.cfg.is_terminated(cur) {
                    self.cfg.set_term(cur, Terminator::Goto { target: cond_bb });
                }
                self.cfg.cur_bb = cond_bb;
                if let Some(cond) = node.child_by_field_name("condition") {
                    let (g_place, g_kind, g_pol) = self.analyze_guard(cond);
                    if !self.cfg.is_terminated(cond_bb) {
                        self.cfg.set_term(
                            cond_bb,
                            Terminator::Branch {
                                place: g_place,
                                guard: g_kind,
                                polarity: g_pol,
                                true_block: body_bb,
                                false_block: after_bb,
                            },
                        );
                    }
                } else if node.kind() == "for_range_loop" {
                    self.cfg.set_term(
                        cond_bb,
                        Terminator::Branch {
                            place: Place::local(LocalId(0)),
                            guard: GuardKind::Unknown,
                            polarity: GuardPolarity::Positive,
                            true_block: body_bb,
                            false_block: after_bb,
                        },
                    );
                } else {
                    self.cfg
                        .set_term(cond_bb, Terminator::Goto { target: body_bb });
                }
                self.break_targets.push(after_bb);
                self.continue_targets.push(step_bb);
                self.cfg.cur_bb = body_bb;
                if let Some(body) = node.child_by_field_name("body") {
                    self.walk_stmt(body);
                }
                let body_end = self.cfg.cur_bb;
                if !self.cfg.is_terminated(body_end) {
                    self.cfg
                        .set_term(body_end, Terminator::Goto { target: step_bb });
                }
                self.break_targets.pop();
                self.continue_targets.pop();
                self.cfg.cur_bb = step_bb;
                if let Some(upd) = node.child_by_field_name("update") {
                    let _ = self.lower_expr(upd);
                }
                let step_end = self.cfg.cur_bb;
                if !self.cfg.is_terminated(step_end) {
                    self.cfg
                        .set_term(step_end, Terminator::Goto { target: cond_bb });
                }
                self.cfg.cur_bb = after_bb;
            }
            "switch_statement" => {
                let cond_place = node
                    .child_by_field_name("condition")
                    .and_then(|cond| match self.lower_expr(cond) {
                        Operand::Place(p) => Some(p),
                        Operand::Constant(_) => None,
                    })
                    .unwrap_or_else(|| Place::local(LocalId(0)));
                let Some(body) = node.child_by_field_name("body") else {
                    return;
                };
                let mut cases = Vec::new();
                collect_switch_cases(body, &mut cases);
                if cases.is_empty() {
                    self.walk_stmt(body);
                    return;
                }
                let after_bb = self.cfg.alloc_block();
                self.break_targets.push(after_bb);
                let case_bbs: Vec<BlockId> = cases.iter().map(|_| self.cfg.alloc_block()).collect();
                let default_idx = cases
                    .iter()
                    .position(|cs| cs.child_by_field_name("value").is_none());

                for (idx, cs) in cases.iter().enumerate() {
                    if let Some(val) = cs.child_by_field_name("value") {
                        let _ = self.lower_expr(val);
                        let dispatch_bb = self.cfg.cur_bb;
                        let next_dispatch = self.cfg.alloc_block();
                        if !self.cfg.is_terminated(dispatch_bb) {
                            self.cfg.set_term(
                                dispatch_bb,
                                Terminator::Branch {
                                    place: cond_place.clone(),
                                    guard: GuardKind::Unknown,
                                    polarity: GuardPolarity::Positive,
                                    true_block: case_bbs[idx],
                                    false_block: next_dispatch,
                                },
                            );
                        }
                        self.cfg.cur_bb = next_dispatch;
                    }
                }
                let tail_dispatch = self.cfg.cur_bb;
                if !self.cfg.is_terminated(tail_dispatch) {
                    let fallback = default_idx.map(|i| case_bbs[i]).unwrap_or(after_bb);
                    self.cfg
                        .set_term(tail_dispatch, Terminator::Goto { target: fallback });
                }

                let mut prev_end: Option<BlockId> = None;
                for (idx, cs) in cases.iter().enumerate() {
                    let cur_case_bb = case_bbs[idx];
                    if let Some(pend) = prev_end
                        && !self.cfg.is_terminated(pend)
                    {
                        self.cfg.set_term(
                            pend,
                            Terminator::Goto {
                                target: cur_case_bb,
                            },
                        );
                    }
                    self.cfg.cur_bb = cur_case_bb;
                    let val_id = cs.child_by_field_name("value").map(|v| v.id());
                    let mut cc = cs.walk();
                    for st in cs.named_children(&mut cc) {
                        if Some(st.id()) == val_id {
                            continue;
                        }
                        self.walk_stmt(st);
                    }
                    prev_end = Some(self.cfg.cur_bb);
                }
                if let Some(last_end) = prev_end
                    && !self.cfg.is_terminated(last_end)
                {
                    self.cfg
                        .set_term(last_end, Terminator::Goto { target: after_bb });
                }
                self.break_targets.pop();
                self.cfg.cur_bb = after_bb;
            }
            "try_statement" => {
                if let Some(body) = node.child_by_field_name("body") {
                    self.walk_stmt(body);
                }
                let mut c = node.walk();
                for ch in node.named_children(&mut c) {
                    if ch.kind() == "catch_clause"
                        && let Some(b) = ch.child_by_field_name("body")
                    {
                        self.walk_stmt(b);
                    }
                }
            }
            _ => {}
        }
    }

    fn lower_expr(&mut self, node: Node<'_>) -> Operand {
        match node.kind() {
            "string_literal"
            | "raw_string_literal"
            | "concatenated_string"
            | "char_literal"
            | "number_literal"
            | "true"
            | "false"
            | "null"
            | "nullptr" => Operand::Constant(text_of(node, self.src).to_string()),
            "this" => {
                if let Some(&loc) = self.cfg.locals.get("this") {
                    Operand::Place(Place::local(loc))
                } else {
                    Operand::Constant("this".into())
                }
            }
            "identifier" => {
                let name = text_of(node, self.src).trim();
                if self.hints.has_member_sources {
                    let matched = self.models.match_member_sources(name);
                    if !matched.is_empty() {
                        let dst = self.cfg.alloc_local(None);
                        for (model_id, label_bits) in matched {
                            let anc = self.cfg.alloc_anchor(span_of(node), name);
                            self.cfg.push_stmt(FlowStmt::SourceAnchor {
                                place: Place::local(dst),
                                model_id,
                                label_bits,
                                anchor: anc,
                            });
                        }
                        return Operand::Place(Place::local(dst));
                    }
                }
                if let Some(&loc) = self.cfg.locals.get(name) {
                    Operand::Place(Place::local(loc))
                } else {
                    Operand::Constant(name.to_string())
                }
            }
            "condition_clause"
            | "parenthesized_expression"
            | "unary_expression"
            | "pointer_expression"
            | "cast_expression"
            | "update_expression" => {
                if let Some(inner) = node
                    .child_by_field_name("value")
                    .or_else(|| node.child_by_field_name("argument"))
                    .or_else(|| node.named_child(0))
                {
                    if is_addr_of_pointer_expr(node, self.src) {
                        return self.lower_addr_of_operand(inner);
                    }
                    let is_deref = is_deref_pointer_expr(node, self.src);
                    let op = self.lower_expr(inner);
                    if is_deref && let Operand::Place(ref p) = op {
                        self.emit_ptr_deref_sinks(p, span_of(node));
                    }
                    op
                } else {
                    Operand::Constant(String::new())
                }
            }
            "assignment_expression" => {
                let rhs = node
                    .child_by_field_name("right")
                    .map(|r| self.lower_expr(r))
                    .unwrap_or_else(|| Operand::Constant(String::new()));
                let op_txt = node
                    .child_by_field_name("operator")
                    .map(|n| text_of(n, self.src).trim())
                    .unwrap_or("=");
                let compound = op_txt != "=";
                if let Some(lhs) = node.child_by_field_name("left") {
                    if lhs.kind() == "field_expression"
                        && let (Some(base), Some(field)) = (
                            lhs.child_by_field_name("argument"),
                            lhs.child_by_field_name("field"),
                        )
                        && let Operand::Place(base_p) = self.lower_expr(base)
                    {
                        if is_arrow_field_expr(lhs, self.src) {
                            self.emit_ptr_deref_sinks(&base_p, span_of(lhs));
                        }
                        let field_name = text_of(field, self.src).trim().to_string();
                        let src_p = if compound {
                            let old_tmp = self.cfg.alloc_local(None);
                            self.cfg.push_stmt(FlowStmt::Project {
                                dst: Place::local(old_tmp),
                                base: base_p.clone(),
                                projection: Projection::Field(field_name.clone()),
                            });
                            let combined = self.cfg.alloc_local(None);
                            self.cfg.push_stmt(FlowStmt::Concat {
                                dst: combined,
                                parts: vec![Operand::Place(Place::local(old_tmp)), rhs.clone()],
                            });
                            Place::local(combined)
                        } else {
                            self.materialize_place(&rhs)
                        };
                        self.cfg.push_stmt(FlowStmt::StoreField {
                            base: base_p,
                            projection: Projection::Field(field_name),
                            src: src_p,
                        });
                    } else if lhs.kind() == "subscript_expression"
                        && let Some(arr) = lhs.child_by_field_name("argument")
                        && let Operand::Place(arr_p) = self.lower_expr(arr)
                    {
                        if let Some(idx) = lhs.child_by_field_name("index") {
                            let _ = self.lower_expr(idx);
                        }
                        self.emit_ptr_deref_sinks(&arr_p, span_of(lhs));
                        let src_p = self.materialize_place(&rhs);
                        self.cfg.push_stmt(FlowStmt::StoreField {
                            base: arr_p,
                            projection: Projection::IndexAny,
                            src: src_p,
                        });
                    } else if is_deref_pointer_expr(lhs, self.src)
                        && let Some(ptr_node) = lhs
                            .child_by_field_name("argument")
                            .or_else(|| lhs.named_child(0))
                        && let Operand::Place(ptr_p) = self.lower_expr(ptr_node)
                    {
                        self.emit_ptr_deref_sinks(&ptr_p, span_of(lhs));
                        let src_p = if compound {
                            let combined = self.cfg.alloc_local(None);
                            self.cfg.push_stmt(FlowStmt::Concat {
                                dst: combined,
                                parts: vec![Operand::Place(ptr_p.clone()), rhs.clone()],
                            });
                            Place::local(combined)
                        } else {
                            self.materialize_place(&rhs)
                        };
                        self.cfg.push_stmt(FlowStmt::StoreField {
                            base: ptr_p,
                            projection: Projection::Deref,
                            src: src_p,
                        });
                    } else if let Some(name) =
                        extract_declarator_name(lhs, self.src, &self.models.qualifier_macros)
                    {
                        let loc = self.cfg.get_or_alloc_local(&name);
                        let cur_bb = self.cfg.cur_bb;
                        self.derefed_in_block
                            .retain(|(bb, pl)| !(*bb == cur_bb && pl.local == loc));
                        if compound {
                            let tmp = self.cfg.alloc_local(None);
                            self.cfg.push_stmt(FlowStmt::Concat {
                                dst: tmp,
                                parts: vec![Operand::Place(Place::local(loc)), rhs.clone()],
                            });
                            self.cfg.push_stmt(FlowStmt::Assign {
                                dst: Place::local(loc),
                                src: Operand::Place(Place::local(tmp)),
                            });
                        } else {
                            self.cfg.push_stmt(FlowStmt::Assign {
                                dst: Place::local(loc),
                                src: rhs.clone(),
                            });
                        }
                    }
                }
                rhs
            }
            "binary_expression" => {
                let lhs = node
                    .child_by_field_name("left")
                    .map(|l| self.lower_expr(l))
                    .unwrap_or_else(|| Operand::Constant(String::new()));
                let rhs = node
                    .child_by_field_name("right")
                    .map(|r| self.lower_expr(r))
                    .unwrap_or_else(|| Operand::Constant(String::new()));
                let op_txt = node
                    .child_by_field_name("operator")
                    .map(|n| text_of(n, self.src).trim())
                    .unwrap_or("");
                // C++ stream insertion (`ss << user_input`) mutates the LHS stream object,
                // whereas C/scalar `x << y` is bitwise shift and must not overwrite `x`.
                if op_txt == "<<"
                    && self.language == LanguageId::Cpp
                    && let Operand::Place(ref lhs_p) = lhs
                    && !self
                        .cfg
                        .local_types
                        .get(&lhs_p.local)
                        .is_some_and(|ty| is_iso_c_scalar_type(ty))
                {
                    let tmp = self.cfg.alloc_local(None);
                    self.cfg.push_stmt(FlowStmt::Concat {
                        dst: tmp,
                        parts: vec![lhs.clone(), rhs],
                    });
                    self.cfg.push_stmt(FlowStmt::Assign {
                        dst: lhs_p.clone(),
                        src: Operand::Place(Place::local(tmp)),
                    });
                    return Operand::Place(lhs_p.clone());
                }
                if matches!((&lhs, &rhs), (Operand::Constant(_), Operand::Constant(_))) {
                    return Operand::Constant(text_of(node, self.src).to_string());
                }
                let dst = self.cfg.alloc_local(None);
                self.cfg.push_stmt(FlowStmt::Concat {
                    dst,
                    parts: vec![lhs, rhs],
                });
                Operand::Place(Place::local(dst))
            }
            "field_expression" => {
                let raw = text_of(node, self.src).trim();
                if self.hints.has_member_sources {
                    let matched = self.models.match_member_sources(raw);
                    if !matched.is_empty() {
                        let dst = self.cfg.alloc_local(None);
                        for (model_id, label_bits) in matched {
                            let anc = self.cfg.alloc_anchor(span_of(node), raw);
                            self.cfg.push_stmt(FlowStmt::SourceAnchor {
                                place: Place::local(dst),
                                model_id,
                                label_bits,
                                anchor: anc,
                            });
                        }
                        return Operand::Place(Place::local(dst));
                    }
                }
                let base = node
                    .child_by_field_name("argument")
                    .map(|b| self.lower_expr(b));
                if let Some(Operand::Place(p)) = base {
                    if is_arrow_field_expr(node, self.src) {
                        self.emit_ptr_deref_sinks(&p, span_of(node));
                    }
                    let field = node
                        .child_by_field_name("field")
                        .map(|n| text_of(n, self.src).trim().to_string())
                        .unwrap_or_default();
                    let dst = self.cfg.alloc_local(None);
                    if !field.is_empty() {
                        self.cfg.local_type_refs.insert(
                            dst,
                            LocalTypeRef::FieldOf {
                                base_local: p.local,
                                field: field.clone(),
                            },
                        );
                    }
                    self.cfg.push_stmt(FlowStmt::Project {
                        dst: Place::local(dst),
                        base: p,
                        projection: if field.is_empty() {
                            Projection::IndexAny
                        } else {
                            Projection::Field(field)
                        },
                    });
                    Operand::Place(Place::local(dst))
                } else {
                    Operand::Constant(raw.to_string())
                }
            }
            "subscript_expression" => {
                let base = node
                    .child_by_field_name("argument")
                    .map(|a| self.lower_expr(a));
                if let Some(idx) = node.child_by_field_name("index") {
                    let _ = self.lower_expr(idx);
                }
                if let Some(Operand::Place(p)) = base {
                    self.emit_ptr_deref_sinks(&p, span_of(node));
                    let dst = self.cfg.alloc_local(None);
                    self.cfg.push_stmt(FlowStmt::Project {
                        dst: Place::local(dst),
                        base: p,
                        projection: Projection::IndexAny,
                    });
                    Operand::Place(Place::local(dst))
                } else {
                    Operand::Constant(text_of(node, self.src).to_string())
                }
            }
            "conditional_expression" => {
                if let Some(c) = node.child_by_field_name("condition") {
                    let _ = self.lower_expr(c);
                }
                let a = node
                    .child_by_field_name("consequence")
                    .map(|n| self.lower_expr(n))
                    .unwrap_or_else(|| Operand::Constant(String::new()));
                let b = node
                    .child_by_field_name("alternative")
                    .map(|n| self.lower_expr(n))
                    .unwrap_or_else(|| Operand::Constant(String::new()));
                let dst = self.cfg.alloc_local(None);
                self.cfg.push_stmt(FlowStmt::Concat {
                    dst,
                    parts: vec![a, b],
                });
                Operand::Place(Place::local(dst))
            }
            "call_expression" => self.lower_call(node),
            "new_expression" => {
                let ty = node
                    .child_by_field_name("type")
                    .map(|t| clean_cpp_type(text_of(t, self.src)))
                    .unwrap_or_default();
                let mut args = Vec::new();
                if let Some(an) = node.child_by_field_name("arguments") {
                    let mut c = an.walk();
                    for ch in an.named_children(&mut c) {
                        args.push(self.lower_expr(ch));
                    }
                }
                let dst = self.cfg.alloc_local(None);
                if !ty.is_empty() {
                    self.cfg.local_types.insert(dst, ty.clone());
                }
                for sink in self.models.match_constructor_sinks(&ty) {
                    if let Some(Operand::Place(p)) = args.get(usize::from(sink.arg_slot)) {
                        let anc = self.cfg.alloc_anchor(span_of(node), format!("new {ty}"));
                        self.cfg.push_stmt(FlowStmt::SinkAnchor {
                            place: p.clone(),
                            model_id: sink.model_id,
                            arg_slot: sink.arg_slot,
                            anchor: anc,
                            receiver_local: None,
                            expected_receiver_types: Vec::new(),
                            exact_place: sink.exact_place,
                        });
                    }
                }
                if !args.is_empty() {
                    self.cfg.push_stmt(FlowStmt::Concat { dst, parts: args });
                }
                Operand::Place(Place::local(dst))
            }
            "lambda_expression" => self.lower_lambda(node),
            "sizeof_expression" | "alignof_expression" | "type_descriptor" => {
                Operand::Constant(text_of(node, self.src).to_string())
            }
            "initializer_list" => {
                let mut parts = Vec::new();
                let mut c = node.walk();
                for ch in node.named_children(&mut c) {
                    parts.push(self.lower_expr(ch));
                }
                let dst = self.cfg.alloc_local(None);
                if !parts.is_empty() {
                    self.cfg.push_stmt(FlowStmt::Concat { dst, parts });
                }
                Operand::Place(Place::local(dst))
            }
            _ => Operand::Constant(text_of(node, self.src).to_string()),
        }
    }

    /// Lowers the operand of ISO C/C++ unary address-of (`&expr`).
    ///
    /// Taking the address `&p->f`, `&p[i]`, or `&(*p)` computes an offset pointer without
    /// dereferencing `p` at runtime, so the outermost member/subscript/deref must NOT emit
    /// `__ptr_deref`. Inner chains (e.g. `a` in `&a->b->c`) still go through `lower_expr` and
    /// emit `__ptr_deref` because reading `a->b` genuinely dereferences `a`.
    fn lower_addr_of_operand(&mut self, mut node: Node<'_>) -> Operand {
        while node.kind() == "parenthesized_expression" {
            let Some(inner) = node.named_child(0) else {
                return Operand::Constant(String::new());
            };
            node = inner;
        }
        match node.kind() {
            "field_expression" => {
                let is_arrow = is_arrow_field_expr(node, self.src);
                let base = node.child_by_field_name("argument").map(|b| {
                    if is_arrow {
                        self.lower_expr(b)
                    } else {
                        self.lower_addr_of_operand(b)
                    }
                });
                if let Some(Operand::Place(p)) = base {
                    let field = node
                        .child_by_field_name("field")
                        .map(|n| text_of(n, self.src).trim().to_string())
                        .unwrap_or_default();
                    let dst = self.cfg.alloc_local(None);
                    if !field.is_empty() {
                        self.cfg.local_type_refs.insert(
                            dst,
                            LocalTypeRef::FieldOf {
                                base_local: p.local,
                                field: field.clone(),
                            },
                        );
                    }
                    self.cfg.push_stmt(FlowStmt::Project {
                        dst: Place::local(dst),
                        base: p,
                        projection: if field.is_empty() {
                            Projection::IndexAny
                        } else {
                            Projection::Field(field)
                        },
                    });
                    Operand::Place(Place::local(dst))
                } else {
                    Operand::Constant(text_of(node, self.src).to_string())
                }
            }
            "subscript_expression" => {
                let base = node
                    .child_by_field_name("argument")
                    .map(|a| self.lower_expr(a));
                if let Some(idx) = node.child_by_field_name("index") {
                    let _ = self.lower_expr(idx);
                }
                if let Some(Operand::Place(p)) = base {
                    let dst = self.cfg.alloc_local(None);
                    self.cfg.push_stmt(FlowStmt::Project {
                        dst: Place::local(dst),
                        base: p,
                        projection: Projection::IndexAny,
                    });
                    Operand::Place(Place::local(dst))
                } else {
                    Operand::Constant(text_of(node, self.src).to_string())
                }
            }
            "pointer_expression" if is_deref_pointer_expr(node, self.src) => node
                .child_by_field_name("argument")
                .or_else(|| node.named_child(0))
                .map(|inner| self.lower_expr(inner))
                .unwrap_or_else(|| Operand::Constant(String::new())),
            _ => self.lower_expr(node),
        }
    }

    fn lower_call(&mut self, node: Node<'_>) -> Operand {
        let fn_node = node.child_by_field_name("function");
        let raw_func_text = fn_node.map(|f| text_of(f, self.src).trim()).unwrap_or("");
        if matches!(
            raw_func_text,
            "sizeof"
                | "alignof"
                | "_Alignof"
                | "__alignof"
                | "__alignof__"
                | "typeof"
                | "typeof_unqual"
                | "__typeof"
                | "__typeof__"
                | "__typeof_unqual__"
                | "decltype"
                | "__builtin_types_compatible_p"
                | "__builtin_constant_p"
                | "__builtin_object_size"
                | "__builtin_dynamic_object_size"
        ) {
            return Operand::Constant(text_of(node, self.src).to_string());
        }
        let norm_func = if raw_func_text.contains("->") {
            std::borrow::Cow::Owned(raw_func_text.replace("->", "."))
        } else {
            std::borrow::Cow::Borrowed(raw_func_text)
        };

        // ANF receiver-first lowering.
        let recv_place = fn_node.and_then(|f| {
            let op = if f.kind() == "field_expression" {
                let base_op = f
                    .child_by_field_name("argument")
                    .map(|o| self.lower_expr(o));
                if is_arrow_field_expr(f, self.src)
                    && let Some(Operand::Place(ref p)) = base_op
                {
                    self.emit_ptr_deref_sinks(p, span_of(f));
                }
                base_op
            } else if matches!(f.kind(), "call_expression" | "parenthesized_expression") {
                Some(self.lower_expr(f))
            } else {
                None
            };
            match op {
                Some(Operand::Place(p)) => Some(p),
                _ => None,
            }
        });

        let mut args = Vec::new();
        if let Some(an) = node.child_by_field_name("arguments") {
            let mut c = an.walk();
            for ch in an.named_children(&mut c) {
                args.push(self.lower_expr(ch));
            }
        }

        let dst = self.cfg.alloc_local(None);
        let (recv_text, method_name) = if let Some(f) = fn_node
            && f.kind() == "field_expression"
        {
            (
                f.child_by_field_name("argument")
                    .map(|o| text_of(o, self.src).trim())
                    .unwrap_or(""),
                f.child_by_field_name("field")
                    .map(|n| text_of(n, self.src).trim())
                    .unwrap_or(raw_func_text),
            )
        } else {
            (
                "",
                raw_func_text.rsplit("::").next().unwrap_or(raw_func_text),
            )
        };

        let recv_type_hint = recv_place
            .as_ref()
            .and_then(|rp| self.cfg.local_types.get(&rp.local).cloned());

        let emission = self.models.emit_call_models_with_imports(
            &norm_func,
            recv_text,
            method_name,
            recv_place.as_ref(),
            recv_type_hint.as_deref(),
            Some(self.imports),
            &args,
            dst,
            |tok| self.cfg.alloc_anchor(span_of(node), tok),
        );
        if emission.matched_any() {
            for s in emission.statements {
                self.cfg.push_stmt(s);
            }
            return Operand::Place(Place::local(dst));
        }

        if let Some(rp) = recv_place {
            let anc = self
                .cfg
                .alloc_anchor(span_of(node), format!("{method_name}/{}", args.len()));
            self.cfg.push_stmt(FlowStmt::CallVirtual {
                dst: Some(Place::local(dst)),
                receiver: rp,
                receiver_type_hint: recv_type_hint,
                method: method_name.to_string(),
                arity: u16::try_from(args.len()).unwrap_or(u16::MAX),
                args,
                anchor: anc,
            });
        } else {
            let static_target = if self.file_static_fns.contains(raw_func_text) {
                file_static_qname(self.path, raw_func_text)
            } else {
                raw_func_text.to_string()
            };
            let anc = self
                .cfg
                .alloc_anchor(span_of(node), format!("{method_name}/{}", args.len()));
            self.cfg.push_stmt(FlowStmt::CallStatic {
                dst: Some(Place::local(dst)),
                target: static_target,
                args,
                anchor: anc,
            });
        }
        Operand::Place(Place::local(dst))
    }

    fn lower_lambda(&mut self, node: Node<'_>) -> Operand {
        self.next_closure += 1;
        let cqname = format!("{}::__lambda${}", self.qname, self.next_closure);

        let mut param_names: Vec<(String, Option<String>)> = Vec::new();
        if let Some(decl) = node.child_by_field_name("declarator")
            && let Some(params) = decl.child_by_field_name("parameters")
        {
            let mut pc = params.walk();
            for ch in params.named_children(&mut pc) {
                if matches!(
                    ch.kind(),
                    "parameter_declaration" | "optional_parameter_declaration"
                ) {
                    let ty = ch
                        .child_by_field_name("type")
                        .map(|t| clean_cpp_type(text_of(t, self.src)))
                        .filter(|s| !s.is_empty());
                    let pname = extract_param_name(ch, self.src, &self.models.qualifier_macros)
                        .unwrap_or_else(|| format!("__lp{}", param_names.len()));
                    param_names.push((pname, ty));
                }
            }
        }

        let body_idents = collect_idents(node, self.src);
        let mut cap_entries: Vec<(String, LocalId, Option<String>)> = Vec::new();
        for (name, &loc) in &self.cfg.locals {
            if !param_names.iter().any(|(pn, _)| pn == name) && body_idents.contains(name.as_str())
            {
                cap_entries.push((name.clone(), loc, self.cfg.local_types.get(&loc).cloned()));
            }
        }
        let total_arity = u16::try_from(param_names.len() + cap_entries.len()).unwrap_or(u16::MAX);
        let cid = CallableId::new(self.path, &cqname, total_arity);

        let mut child = CppLowerer {
            src: self.src,
            path: self.path,
            language: self.language,
            qname: cqname.clone(),
            file_static_fns: self.file_static_fns,
            models: self.models,
            hints: self.hints,
            imports: self.imports,
            cfg: CfgBuilder::new(cid, self.cfg.spans),
            child_callables: Vec::new(),
            next_closure: 0,
            label_blocks: DetMap::new(),
            break_targets: Vec::new(),
            continue_targets: Vec::new(),
            derefed_in_block: DetSet::new(),
        };
        let mut child_params = Vec::new();
        for (pname, pty) in &param_names {
            let loc = child.cfg.alloc_local(Some(pname));
            if let Some(t) = pty {
                child.cfg.local_types.insert(loc, t.clone());
            }
            child_params.push(loc);
        }
        let mut captures = Vec::new();
        for (cname, outer_loc, outer_ty) in cap_entries {
            let cap_loc = child.cfg.alloc_local(Some(&cname));
            if let Some(ty) = outer_ty {
                child.cfg.local_types.insert(cap_loc, ty);
            }
            child_params.push(cap_loc);
            captures.push((cap_loc, Place::local(outer_loc)));
        }
        if let Some(body) = node.child_by_field_name("body") {
            child.walk_stmt(body);
        }
        let nested = child.child_callables;
        let ir = child.cfg.finish(cqname, None, child_params, None);
        self.child_callables.extend(nested);
        self.child_callables.push((cid, ir));

        let dst = self.cfg.alloc_local(None);
        let anc = self.cfg.alloc_anchor(span_of(node), "lambda");
        self.cfg.push_stmt(FlowStmt::ClosureMake {
            dst,
            callee: cid,
            captures,
            anchor: anc,
        });
        Operand::Place(Place::local(dst))
    }
}
