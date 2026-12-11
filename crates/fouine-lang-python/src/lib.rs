#![forbid(unsafe_code)]

use tree_sitter::{Node, Parser};

use fouine_core::{
    AnchorOrdinal, BlockId, CallableId, ContentDigest, DetMap, DetSet, FileId, LocalId, RepoPath,
    SkipReason, SuppressionPolicy, SymbolId, extract_suppressions,
};
use fouine_ir::{
    BasicBlock, CallableIr, ExtractionInput, FlowStmt, GuardKind, GuardPolarity, ImportScope,
    LanguageFrontend, LanguageId, LanguageTaintModels, LocalTypeRef, Operand, Place, Projection,
    SourceSpan, SpanTable, SymbolDecl, SymbolKind, Terminator, UnitFacts,
};

static EMPTY_MODELS: LanguageTaintModels = LanguageTaintModels::empty();

/// Tier-2 `LanguageFrontend` proof (`ADR-002 §2`, `ADR-013 M5`): adds full cross-file Python
/// SAST without editing a single line of `fouine-taint`, `fouine-cache`, or `fouine-scheduler`.
pub struct PythonFrontend;

pub fn tree_sitter_language() -> tree_sitter::Language {
    tree_sitter_python::LANGUAGE.into()
}

impl LanguageFrontend for PythonFrontend {
    fn language_id(&self) -> LanguageId {
        LanguageId::Python
    }

    fn grammar_version(&self) -> &'static str {
        "tree-sitter-python-0.23"
    }

    fn extensions(&self) -> &'static [&'static str] {
        &["py"]
    }

    fn cost_weight(&self) -> u64 {
        2
    }

    fn extract_unit_facts(&self, input: &ExtractionInput<'_>) -> UnitFacts {
        if input.normalized_source.len() > input.limits.max_file_bytes {
            return skipped_unit(input, SkipReason::TooLarge);
        }

        let mut parser = Parser::new();
        parser
            .set_language(&tree_sitter_python::LANGUAGE.into())
            .expect("tree-sitter-python loads");
        let Some(tree) = parser.parse(input.normalized_source, None) else {
            return skipped_unit(input, SkipReason::ParseError);
        };

        let src = input.normalized_source;
        let sup = extract_suppressions(
            src,
            input.known_rule_ids,
            SuppressionPolicy::RequireJustification,
        );
        let mut facts = UnitFacts {
            file_id: FileId::from_path(input.path),
            path: input.path.clone(),
            language: LanguageId::Python,
            content_digest: ContentDigest::hash("fouine.src.v1", &[src.as_bytes()]),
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

        let mod_name = input
            .path
            .as_str()
            .trim_end_matches(".py")
            .replace('/', ".");
        facts.imports.package_or_module = Some(mod_name.clone());
        let models = input.taint_models.unwrap_or(&EMPTY_MODELS);
        walk_py(
            tree.root_node(),
            src,
            input.path,
            &mod_name,
            models,
            &mut facts,
        );
        facts
    }
}

fn skipped_unit(input: &ExtractionInput<'_>, reason: SkipReason) -> UnitFacts {
    UnitFacts {
        file_id: FileId::from_path(input.path),
        path: input.path.clone(),
        language: LanguageId::Python,
        content_digest: ContentDigest::hash("fouine.src.v1", &[input.normalized_source.as_bytes()]),
        declarations: Vec::new(),
        imports: ImportScope::default(),
        callables: DetMap::new(),
        resources: Vec::new(),
        suppressions: Vec::new(),
        invalid_suppression_lines: Vec::new(),
        ast_findings: Vec::new(),
        spans: SpanTable::default(),
        skipped: Some(reason),
        boundary_notices: Vec::new(),
    }
}

fn text_of<'a>(node: Node<'_>, src: &'a str) -> &'a str {
    src.get(node.start_byte()..node.end_byte()).unwrap_or("")
}

fn span_of(node: Node<'_>) -> SourceSpan {
    SourceSpan::new(node.start_byte() as u32, node.end_byte() as u32)
}

fn collect_referenced_identifiers<'a>(root: Node<'_>, src: &'a str) -> DetSet<&'a str> {
    let mut out = DetSet::new();
    let mut stack = vec![root];
    while let Some(n) = stack.pop() {
        if n.kind() == "identifier" {
            out.insert(text_of(n, src));
        } else if n.named_child_count() > 0 {
            let mut c = n.walk();
            for ch in n.named_children(&mut c) {
                stack.push(ch);
            }
        }
    }
    out
}

fn walk_py(
    node: Node<'_>,
    src: &str,
    path: &RepoPath,
    owner: &str,
    models: &LanguageTaintModels,
    facts: &mut UnitFacts,
) {
    let mut c = node.walk();
    for ch in node.children(&mut c) {
        match ch.kind() {
            "import_statement" => {
                let mut ic = ch.walk();
                for sub in ch.named_children(&mut ic) {
                    if sub.kind() == "aliased_import" {
                        if let (Some(n), Some(a)) = (
                            sub.child_by_field_name("name"),
                            sub.child_by_field_name("alias"),
                        ) {
                            facts.imports.explicit_imports.insert(
                                text_of(a, src).trim().to_string(),
                                text_of(n, src).trim().to_string(),
                            );
                        }
                    } else if sub.kind() == "dotted_name" {
                        let full = text_of(sub, src).trim().to_string();
                        if !full.is_empty() {
                            facts.imports.explicit_imports.insert(full.clone(), full);
                        }
                    }
                }
            }
            "import_from_statement" => {
                let mod_name = ch
                    .child_by_field_name("module_name")
                    .map(|m| text_of(m, src).trim().to_string())
                    .unwrap_or_default();
                if !mod_name.is_empty() {
                    let key = mod_name.rsplit('.').next().unwrap_or(&mod_name).to_string();
                    facts.imports.explicit_imports.insert(key, mod_name.clone());
                }
            }
            "function_definition" => extract_py_func(ch, src, path, owner, models, facts),
            "decorated_definition" => {
                if let Some(def) = ch.child_by_field_name("definition")
                    && def.kind() == "function_definition"
                {
                    extract_py_func(def, src, path, owner, models, facts);
                }
            }
            "class_definition" => {
                let cname = ch
                    .child_by_field_name("name")
                    .map(|n| text_of(n, src))
                    .unwrap_or("Class");
                let cqname = format!("{owner}.{cname}");
                facts.declarations.push(SymbolDecl {
                    id: SymbolId::new(path, &cqname),
                    qualified_name: cqname.clone(),
                    simple_name: cname.to_string(),
                    kind: SymbolKind::Class,
                    super_types: Vec::new(),
                    annotations: Vec::new(),
                    callable_id: None,
                    arity: None,
                    field_types: DetMap::new(),
                    return_type: None,
                    interface_methods: Vec::new(),
                });
                if let Some(body) = ch.child_by_field_name("body") {
                    walk_py(body, src, path, &cqname, models, facts);
                }
            }
            _ => {}
        }
    }
}

struct PyLowerer<'a> {
    src: &'a str,
    path: &'a RepoPath,
    qname: String,
    cid: CallableId,
    models: &'a LanguageTaintModels,
    imports: &'a ImportScope,
    spans: &'a mut SpanTable,
    child_callables: Vec<(CallableId, CallableIr)>,
    next_closure: u32,
    next_local: u32,
    next_anchor: u32,
    next_block: u32,
    locals: DetMap<String, LocalId>,
    local_types: DetMap<LocalId, String>,
    local_type_refs: DetMap<LocalId, LocalTypeRef>,
    guard_bools: DetMap<LocalId, (Place, GuardKind)>,
    blocks: Vec<BasicBlock>,
    cur_bb: BlockId,
}

impl<'a> PyLowerer<'a> {
    fn alloc_local(&mut self, name: Option<&str>) -> LocalId {
        let id = LocalId(self.next_local);
        self.next_local += 1;
        if let Some(n) = name {
            self.locals.insert(n.to_string(), id);
        }
        id
    }

    fn alloc_anchor(&mut self, node: Node<'_>, tok: impl Into<String>) -> AnchorOrdinal {
        let a = AnchorOrdinal(self.next_anchor);
        self.next_anchor += 1;
        self.spans
            .insert_with_token(self.cid, a, span_of(node), tok);
        a
    }

    fn alloc_block(&mut self) -> BlockId {
        let id = BlockId(self.next_block);
        self.next_block += 1;
        self.blocks.push(BasicBlock {
            id,
            statements: Vec::new(),
            terminator: Terminator::Unreachable,
        });
        id
    }

    fn push_stmt(&mut self, stmt: FlowStmt) {
        if let Some(b) = self.blocks.iter_mut().find(|b| b.id == self.cur_bb) {
            b.statements.push(stmt);
        }
    }

    fn set_term(&mut self, bid: BlockId, term: Terminator) {
        if let Some(b) = self.blocks.iter_mut().find(|b| b.id == bid) {
            b.terminator = term;
        }
    }

    fn is_return_term(&self, bid: BlockId) -> bool {
        self.blocks
            .iter()
            .find(|b| b.id == bid)
            .is_some_and(|b| matches!(b.terminator, Terminator::Return { .. }))
    }

    fn detect_direct_guard(&mut self, node: Node<'_>) -> Option<(Place, GuardKind, GuardPolarity)> {
        let raw = text_of(node, self.src);
        let lower = raw.to_ascii_lowercase();
        let is_guard = lower.contains("allowlist")
            || lower.contains("whitelist")
            || lower.contains("is_allowed")
            || lower.contains("is_valid")
            || lower.contains("validate");
        if !is_guard {
            return None;
        }
        if node.kind() == "comparison_operator" {
            // `x in ALLOWLIST` vs `x not in ALLOWLIST`
            let polarity = if lower.contains(" not in ") {
                GuardPolarity::Negative
            } else {
                GuardPolarity::Positive
            };
            if let Some(lhs) = node.named_child(0)
                && let Operand::Place(p) = self.lower_expr(lhs)
            {
                return Some((p, GuardKind::Allowlist, polarity));
            }
        }
        if node.kind() == "call"
            && let Some(an) = node.child_by_field_name("arguments")
        {
            let mut c = an.walk();
            for ch in an.named_children(&mut c) {
                if let Operand::Place(p) = self.lower_expr(ch) {
                    return Some((p, GuardKind::Allowlist, GuardPolarity::Positive));
                }
            }
        }
        None
    }

    fn analyze_guard_expr(&mut self, cond_node: Node<'_>) -> (Place, GuardKind, GuardPolarity) {
        let mut cur = cond_node;
        let mut polarity = GuardPolarity::Positive;
        loop {
            match cur.kind() {
                "parenthesized_expression" => {
                    if let Some(inner) = cur.named_child(0) {
                        cur = inner;
                    } else {
                        break;
                    }
                }
                "not_operator" => {
                    if let Some(inner) = cur.child_by_field_name("argument") {
                        polarity = match polarity {
                            GuardPolarity::Positive => GuardPolarity::Negative,
                            GuardPolarity::Negative => GuardPolarity::Positive,
                        };
                        cur = inner;
                    } else {
                        break;
                    }
                }
                _ => break,
            }
        }

        if cur.kind() == "identifier"
            && let Some(&loc) = self.locals.get(text_of(cur, self.src))
            && let Some((place, kind)) = self.guard_bools.get(&loc).cloned()
        {
            return (place, kind, polarity);
        }

        if let Some((place, kind, inner_pol)) = self.detect_direct_guard(cur) {
            let final_pol = match (polarity, inner_pol) {
                (GuardPolarity::Positive, p) => p,
                (GuardPolarity::Negative, GuardPolarity::Positive) => GuardPolarity::Negative,
                (GuardPolarity::Negative, GuardPolarity::Negative) => GuardPolarity::Positive,
            };
            return (place, kind, final_pol);
        }

        let _ = self.lower_expr(cur);
        (Place::local(LocalId(0)), GuardKind::Unknown, polarity)
    }

    fn lower_lambda(&mut self, node: Node<'_>) -> Operand {
        let closure_idx = self.next_closure;
        self.next_closure += 1;
        let child_qname = format!("{}$lambda{closure_idx}", self.qname);

        let mut explicit_params = Vec::new();
        if let Some(params) = node.child_by_field_name("parameters") {
            let mut c = params.walk();
            for ch in params.named_children(&mut c) {
                let pname = text_of(ch, self.src).split('=').next().unwrap_or("").trim();
                if !pname.is_empty() {
                    explicit_params.push(pname.to_string());
                }
            }
        }
        let explicit_names: DetSet<String> = explicit_params.iter().cloned().collect();
        let body_idents = node
            .child_by_field_name("body")
            .map(|b| collect_referenced_identifiers(b, self.src))
            .unwrap_or_default();
        let mut capture_entries: Vec<(String, LocalId, Option<String>)> = Vec::new();
        for (name, &outer_loc) in &self.locals {
            if !explicit_names.contains(name) && body_idents.contains(name.as_str()) {
                capture_entries.push((
                    name.clone(),
                    outer_loc,
                    self.local_types.get(&outer_loc).cloned(),
                ));
            }
        }

        let total_arity =
            u16::try_from(explicit_params.len() + capture_entries.len()).unwrap_or(u16::MAX);
        let child_cid = CallableId::new(self.path, &child_qname, total_arity);

        let mut child_lowerer = PyLowerer {
            src: self.src,
            path: self.path,
            qname: child_qname.clone(),
            cid: child_cid,
            models: self.models,
            imports: self.imports,
            spans: self.spans,
            child_callables: Vec::new(),
            next_closure: 0,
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
        };

        let mut child_param_locals = Vec::new();
        for pname in explicit_params {
            child_param_locals.push(child_lowerer.alloc_local(Some(&pname)));
        }
        let mut captures = Vec::new();
        for (cname, outer_loc, outer_ty) in capture_entries {
            let cap_loc = child_lowerer.alloc_local(Some(&cname));
            if let Some(ty) = outer_ty {
                child_lowerer.local_types.insert(cap_loc, ty);
            }
            child_param_locals.push(cap_loc);
            captures.push((cap_loc, Place::local(outer_loc)));
        }

        let mut tail_val = None;
        if let Some(body) = node.child_by_field_name("body")
            && let Operand::Place(p) = child_lowerer.lower_expr(body)
        {
            tail_val = Some(p);
        }
        let final_bb = child_lowerer.cur_bb;
        if !child_lowerer.is_return_term(final_bb) {
            child_lowerer.set_term(final_bb, Terminator::Return { value: tail_val });
        }

        let child_ir = CallableIr {
            qualified_name: child_qname.clone(),
            receiver_local: None,
            params: child_param_locals,
            local_types: child_lowerer.local_types,
            local_type_refs: child_lowerer.local_type_refs,
            blocks: child_lowerer.blocks,
        };
        let mut nested = child_lowerer.child_callables;
        self.child_callables.push((child_cid, child_ir));
        self.child_callables.append(&mut nested);

        let dst = self.alloc_local(None);
        let anchor = self.alloc_anchor(node, format!("closure:{child_qname}"));
        self.push_stmt(FlowStmt::ClosureMake {
            dst,
            callee: child_cid,
            captures,
            anchor,
        });
        Operand::Place(Place::local(dst))
    }

    fn walk_stmt(&mut self, node: Node<'_>) {
        match node.kind() {
            "block" => {
                let mut c = node.walk();
                for ch in node.named_children(&mut c) {
                    self.walk_stmt(ch);
                }
            }
            "expression_statement" => {
                if let Some(inner) = node.named_child(0) {
                    if inner.kind() == "assignment"
                        && let (Some(l), Some(r)) = (
                            inner.child_by_field_name("left"),
                            inner.child_by_field_name("right"),
                        )
                    {
                        let guard_info = self.detect_direct_guard(r);
                        let op = if guard_info.is_some() {
                            Operand::Constant(String::new())
                        } else {
                            self.lower_expr(r)
                        };
                        if l.kind() == "attribute"
                            && let (Some(obj), Some(attr)) = (
                                l.child_by_field_name("object"),
                                l.child_by_field_name("attribute"),
                            )
                            && let Operand::Place(base_p) = self.lower_expr(obj)
                        {
                            let src_p = match op {
                                Operand::Place(p) => p,
                                Operand::Constant(_) => {
                                    let tmp = self.alloc_local(None);
                                    self.push_stmt(FlowStmt::Assign {
                                        dst: Place::local(tmp),
                                        src: op,
                                    });
                                    Place::local(tmp)
                                }
                            };
                            self.push_stmt(FlowStmt::StoreField {
                                base: base_p,
                                projection: Projection::Field(text_of(attr, self.src).to_string()),
                                src: src_p,
                            });
                            return;
                        }
                        let vname = text_of(l, self.src);
                        let loc = match self.locals.get(vname).copied() {
                            Some(l) => l,
                            None => self.alloc_local(Some(vname)),
                        };
                        if let Some((guarded_p, gkind, GuardPolarity::Positive)) = guard_info {
                            self.guard_bools.insert(loc, (guarded_p, gkind));
                        } else {
                            self.guard_bools.remove(&loc);
                            self.push_stmt(FlowStmt::Assign {
                                dst: Place::local(loc),
                                src: op,
                            });
                        }
                    } else {
                        let _ = self.lower_expr(inner);
                    }
                }
            }
            "return_statement" => {
                let ret = node
                    .named_child(0)
                    .and_then(|expr| match self.lower_expr(expr) {
                        Operand::Place(p) => Some(p),
                        Operand::Constant(_) => None,
                    });
                self.set_term(self.cur_bb, Terminator::Return { value: ret });
            }
            "if_statement" => {
                let (guarded_place, guard, polarity) = node
                    .child_by_field_name("condition")
                    .map(|c| self.analyze_guard_expr(c))
                    .unwrap_or((
                        Place::local(LocalId(0)),
                        GuardKind::Unknown,
                        GuardPolarity::Positive,
                    ));

                let entry_bb = self.cur_bb;
                let then_bb = self.alloc_block();
                let else_bb = self.alloc_block();
                let join_bb = self.alloc_block();
                self.set_term(
                    entry_bb,
                    Terminator::Branch {
                        place: guarded_place,
                        guard,
                        polarity,
                        true_block: then_bb,
                        false_block: else_bb,
                    },
                );

                self.cur_bb = then_bb;
                if let Some(cons) = node.child_by_field_name("consequence") {
                    self.walk_stmt(cons);
                }
                let end_then = self.cur_bb;
                if !self.is_return_term(end_then) {
                    self.set_term(end_then, Terminator::Goto { target: join_bb });
                }

                self.cur_bb = else_bb;
                if let Some(alt) = node.child_by_field_name("alternative") {
                    if let Some(body) = alt.child_by_field_name("body") {
                        self.walk_stmt(body);
                    } else {
                        self.walk_stmt(alt);
                    }
                }
                let end_else = self.cur_bb;
                if !self.is_return_term(end_else) {
                    self.set_term(end_else, Terminator::Goto { target: join_bb });
                }

                self.cur_bb = join_bb;
            }
            "with_statement" | "try_statement" => {
                if let Some(body) = node.child_by_field_name("body") {
                    self.walk_stmt(body);
                }
            }
            _ => {}
        }
    }

    fn lower_expr(&mut self, node: Node<'_>) -> Operand {
        match node.kind() {
            "identifier" => {
                let name = text_of(node, self.src);
                self.locals
                    .get(name)
                    .map(|&l| Operand::Place(Place::local(l)))
                    .unwrap_or_else(|| Operand::Constant(name.to_string()))
            }
            "integer" | "float" | "true" | "false" | "none" => {
                Operand::Constant(text_of(node, self.src).to_string())
            }
            "string" => {
                let mut parts = Vec::new();
                let mut c = node.walk();
                for ch in node.named_children(&mut c) {
                    if ch.kind() == "interpolation"
                        && let Some(expr) = ch.child_by_field_name("expression")
                    {
                        parts.push(self.lower_expr(expr));
                    }
                }
                if parts.is_empty() {
                    Operand::Constant(text_of(node, self.src).to_string())
                } else {
                    let dst = self.alloc_local(None);
                    self.push_stmt(FlowStmt::Concat { dst, parts });
                    Operand::Place(Place::local(dst))
                }
            }
            "binary_operator" => {
                let mut parts = Vec::new();
                if let Some(l) = node.child_by_field_name("left") {
                    parts.push(self.lower_expr(l));
                }
                if let Some(r) = node.child_by_field_name("right") {
                    parts.push(self.lower_expr(r));
                }
                let dst = self.alloc_local(None);
                self.push_stmt(FlowStmt::Concat { dst, parts });
                Operand::Place(Place::local(dst))
            }
            "parenthesized_expression" => node
                .named_child(0)
                .map(|c| self.lower_expr(c))
                .unwrap_or_else(|| Operand::Constant(String::new())),
            "lambda" => self.lower_lambda(node),
            "dictionary" => {
                let dst = self.alloc_local(None);
                let mut c = node.walk();
                for ch in node.named_children(&mut c) {
                    if ch.kind() == "pair" {
                        let key = ch
                            .child_by_field_name("key")
                            .map(|k| {
                                text_of(k, self.src)
                                    .trim()
                                    .trim_matches('"')
                                    .trim_matches('\'')
                                    .to_string()
                            })
                            .unwrap_or_default();
                        if let Some(val) = ch.child_by_field_name("value")
                            && let Operand::Place(p) = self.lower_expr(val)
                            && !key.is_empty()
                        {
                            self.push_stmt(FlowStmt::StoreField {
                                base: Place::local(dst),
                                projection: Projection::IndexConst(key),
                                src: p,
                            });
                        }
                    }
                }
                Operand::Place(Place::local(dst))
            }
            "subscript" => {
                let base = node
                    .child_by_field_name("value")
                    .map(|v| self.lower_expr(v));
                let sub = node.child_by_field_name("subscript").map(|s| {
                    text_of(s, self.src)
                        .trim()
                        .trim_matches('"')
                        .trim_matches('\'')
                        .to_string()
                });
                if let Some(Operand::Place(p)) = base {
                    let dst = self.alloc_local(None);
                    let proj = match sub {
                        Some(k) if !k.is_empty() => Projection::IndexConst(k),
                        _ => Projection::IndexAny,
                    };
                    self.push_stmt(FlowStmt::Project {
                        dst: Place::local(dst),
                        base: p,
                        projection: proj,
                    });
                    Operand::Place(Place::local(dst))
                } else {
                    Operand::Constant(text_of(node, self.src).to_string())
                }
            }
            "attribute" => {
                let raw = text_of(node, self.src);
                let matched_sources = self.models.match_member_sources(raw);
                if !matched_sources.is_empty() {
                    let dst = self.alloc_local(None);
                    for (model_id, label_bits) in matched_sources {
                        let anc = self.alloc_anchor(node, raw);
                        self.push_stmt(FlowStmt::SourceAnchor {
                            place: Place::local(dst),
                            model_id,
                            label_bits,
                            anchor: anc,
                        });
                    }
                    return Operand::Place(Place::local(dst));
                }
                let base = node
                    .child_by_field_name("object")
                    .map(|o| self.lower_expr(o));
                let attr = node
                    .child_by_field_name("attribute")
                    .map(|a| text_of(a, self.src))
                    .unwrap_or("");
                if let Some(Operand::Place(p)) = base {
                    let dst = self.alloc_local(None);
                    self.local_type_refs.insert(
                        dst,
                        LocalTypeRef::FieldOf {
                            base_local: p.local,
                            field: attr.to_string(),
                        },
                    );
                    self.push_stmt(FlowStmt::Project {
                        dst: Place::local(dst),
                        base: p,
                        projection: Projection::Field(attr.to_string()),
                    });
                    Operand::Place(Place::local(dst))
                } else {
                    Operand::Constant(raw.to_string())
                }
            }
            "call" => {
                let func_node = node.child_by_field_name("function");
                let func_text = func_node.map(|f| text_of(f, self.src)).unwrap_or("");
                // ANF receiver-first lowering (`ADR-015 §1.1`).
                let recv_place = func_node.and_then(|fn_node| {
                    let recv_op = if fn_node.kind() == "attribute" {
                        fn_node
                            .child_by_field_name("object")
                            .map(|o| self.lower_expr(o))
                    } else if matches!(
                        fn_node.kind(),
                        "call" | "parenthesized_expression" | "lambda"
                    ) {
                        Some(self.lower_expr(fn_node))
                    } else {
                        None
                    };
                    match recv_op {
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
                let dst = self.alloc_local(None);
                let (recv_text, method_name) = if let Some(fn_node) = func_node
                    && fn_node.kind() == "attribute"
                {
                    (
                        fn_node
                            .child_by_field_name("object")
                            .map(|o| text_of(o, self.src))
                            .unwrap_or(""),
                        fn_node
                            .child_by_field_name("attribute")
                            .map(|a| text_of(a, self.src))
                            .unwrap_or(func_text),
                    )
                } else {
                    ("", func_text)
                };

                let recv_type_hint = recv_place
                    .as_ref()
                    .and_then(|rp| self.local_types.get(&rp.local).cloned());

                let models = self.models;
                let imports = self.imports;
                let emission = models.emit_call_models_with_imports(
                    func_text,
                    recv_text,
                    method_name,
                    recv_place.as_ref(),
                    recv_type_hint.as_deref(),
                    Some(imports),
                    &args,
                    dst,
                    |tok| self.alloc_anchor(node, tok),
                );
                if emission.matched_any() {
                    for stmt in emission.statements {
                        self.push_stmt(stmt);
                    }
                    return Operand::Place(Place::local(dst));
                }

                if let Some(rp) = recv_place {
                    let anc = self.alloc_anchor(node, format!("{method_name}/{}", args.len()));
                    self.push_stmt(FlowStmt::CallVirtual {
                        dst: Some(Place::local(dst)),
                        receiver: rp,
                        receiver_type_hint: recv_type_hint,
                        method: method_name.to_string(),
                        arity: u16::try_from(args.len()).unwrap_or(u16::MAX),
                        args,
                        anchor: anc,
                    });
                } else {
                    let anc = self.alloc_anchor(node, format!("{func_text}/{}", args.len()));
                    self.push_stmt(FlowStmt::CallStatic {
                        dst: Some(Place::local(dst)),
                        target: func_text.to_string(),
                        args,
                        anchor: anc,
                    });
                }
                Operand::Place(Place::local(dst))
            }
            _ => Operand::Constant(text_of(node, self.src).to_string()),
        }
    }
}

fn extract_py_func(
    node: Node<'_>,
    src: &str,
    path: &RepoPath,
    owner: &str,
    models: &LanguageTaintModels,
    facts: &mut UnitFacts,
) {
    let Some(name_node) = node.child_by_field_name("name") else {
        return;
    };
    let name = text_of(name_node, src);
    let qname = format!("{owner}.{name}");

    let mut params_info = Vec::new();
    if let Some(params) = node.child_by_field_name("parameters") {
        let mut c = params.walk();
        for ch in params.named_children(&mut c) {
            let raw = text_of(ch, src);
            let p = raw
                .split(':')
                .next()
                .unwrap_or("")
                .split('=')
                .next()
                .unwrap_or("")
                .trim();
            let pty = ch
                .child_by_field_name("type")
                .map(|t| text_of(t, src).trim().to_string())
                .filter(|s| !s.is_empty());
            if !p.is_empty() && p != "self" && p != "cls" {
                params_info.push((p.to_string(), pty));
            }
        }
    }
    let return_type = node
        .child_by_field_name("return_type")
        .map(|r| text_of(r, src).trim().to_string())
        .filter(|s| !s.is_empty());

    let arity = u16::try_from(params_info.len()).unwrap_or(u16::MAX);
    let cid = CallableId::new(path, &qname, arity);
    let imports_snapshot = facts.imports.clone();
    let mut lowerer = PyLowerer {
        src,
        path,
        qname: qname.clone(),
        cid,
        models,
        imports: &imports_snapshot,
        spans: &mut facts.spans,
        child_callables: Vec::new(),
        next_closure: 0,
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
    };

    let mut param_locals = Vec::with_capacity(params_info.len());
    for (pname, pty) in params_info {
        let loc = lowerer.alloc_local(Some(&pname));
        if let Some(ty) = pty {
            lowerer.local_types.insert(loc, ty);
        }
        param_locals.push(loc);
    }

    if let Some(body) = node.child_by_field_name("body") {
        lowerer.walk_stmt(body);
    }
    let final_bb = lowerer.cur_bb;
    if !lowerer.is_return_term(final_bb) {
        lowerer.set_term(final_bb, Terminator::Return { value: None });
    }

    let child_callables = lowerer.child_callables;

    facts.declarations.push(SymbolDecl {
        id: SymbolId::new(path, &qname),
        qualified_name: qname.clone(),
        simple_name: name.to_string(),
        kind: SymbolKind::Function,
        super_types: Vec::new(),
        annotations: Vec::new(),
        callable_id: Some(cid),
        arity: Some(arity),
        field_types: DetMap::new(),
        return_type,
        interface_methods: Vec::new(),
    });
    facts.callables.insert(
        cid,
        CallableIr {
            qualified_name: qname,
            receiver_local: None,
            params: param_locals,
            local_types: lowerer.local_types,
            local_type_refs: lowerer.local_type_refs,
            blocks: lowerer.blocks,
        },
    );
    for (ccid, cir) in child_callables {
        facts.callables.insert(ccid, cir);
    }
}
