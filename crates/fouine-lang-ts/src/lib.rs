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

pub struct TypeScriptFrontend;

pub fn tree_sitter_language(path: &RepoPath) -> tree_sitter::Language {
    if matches!(path.extension(), Some("tsx" | "jsx")) {
        tree_sitter_typescript::LANGUAGE_TSX.into()
    } else {
        tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into()
    }
}

impl LanguageFrontend for TypeScriptFrontend {
    fn language_id(&self) -> LanguageId {
        LanguageId::TypeScript
    }

    fn grammar_version(&self) -> &'static str {
        "tree-sitter-typescript-0.23"
    }

    fn extensions(&self) -> &'static [&'static str] {
        &["ts", "tsx", "js", "jsx", "mjs", "cjs"]
    }

    fn cost_weight(&self) -> u64 {
        2
    }

    fn extract_unit_facts(&self, input: &ExtractionInput<'_>) -> UnitFacts {
        if input.normalized_source.len() > input.limits.max_file_bytes {
            return skipped_unit(input, SkipReason::TooLarge);
        }

        let mut parser = Parser::new();
        let lang = if matches!(input.path.extension(), Some("tsx" | "jsx")) {
            tree_sitter_typescript::LANGUAGE_TSX.into()
        } else {
            tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into()
        };
        parser
            .set_language(&lang)
            .expect("tree-sitter-typescript loads");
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
            language: LanguageId::TypeScript,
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
            .trim_end_matches(".tsx")
            .trim_end_matches(".ts")
            .trim_end_matches(".jsx")
            .trim_end_matches(".js")
            .replace('/', ".");
        facts.imports.package_or_module = Some(mod_name.clone());
        let models = input.taint_models.unwrap_or(&EMPTY_MODELS);
        walk_ts_nodes(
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
        language: LanguageId::TypeScript,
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

fn clean_ts_type(raw: &str) -> Option<String> {
    let t = raw.trim().trim_start_matches(':').trim();
    if t.is_empty() {
        None
    } else {
        Some(t.to_string())
    }
}

fn extract_ts_params(node: Node<'_>, src: &str) -> Vec<(String, Option<String>)> {
    let mut out = Vec::new();
    if let Some(params) = node.child_by_field_name("parameters") {
        let mut c = params.walk();
        for ch in params.named_children(&mut c) {
            let pname = ch
                .child_by_field_name("pattern")
                .map(|p| text_of(p, src))
                .unwrap_or_else(|| text_of(ch, src).split(':').next().unwrap_or("").trim());
            let pty = ch
                .child_by_field_name("type")
                .and_then(|t| clean_ts_type(text_of(t, src)));
            if !pname.is_empty() {
                out.push((pname.to_string(), pty));
            }
        }
    } else if let Some(single) = node.child_by_field_name("parameter") {
        let pname = text_of(single, src).trim();
        if !pname.is_empty() {
            out.push((pname.to_string(), None));
        }
    }
    out
}

fn walk_ts_nodes(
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
                if let Some(source) = ch.child_by_field_name("source") {
                    let mod_path = text_of(source, src)
                        .trim()
                        .trim_matches('"')
                        .trim_matches('\'')
                        .to_string();
                    if !mod_path.is_empty() {
                        let key = mod_path.rsplit('/').next().unwrap_or(&mod_path).to_string();
                        facts.imports.explicit_imports.insert(key, mod_path);
                    }
                }
            }
            "interface_declaration" => {
                let iname = ch
                    .child_by_field_name("name")
                    .map(|n| text_of(n, src).trim().to_string())
                    .unwrap_or_default();
                if !iname.is_empty() {
                    let mut interface_methods = Vec::new();
                    let mut field_types = DetMap::new();
                    if let Some(body) = ch.child_by_field_name("body") {
                        let mut bc = body.walk();
                        for member in body.named_children(&mut bc) {
                            if member.kind() == "method_signature" {
                                let mname = member
                                    .child_by_field_name("name")
                                    .map(|n| text_of(n, src).trim().to_string())
                                    .unwrap_or_default();
                                let arity = u16::try_from(extract_ts_params(member, src).len())
                                    .unwrap_or(u16::MAX);
                                if !mname.is_empty() {
                                    interface_methods.push((mname, arity));
                                }
                            } else if member.kind() == "property_signature"
                                && let (Some(n), Some(t)) = (
                                    member.child_by_field_name("name"),
                                    member.child_by_field_name("type"),
                                )
                                && let Some(ty) = clean_ts_type(text_of(t, src))
                            {
                                field_types.insert(text_of(n, src).trim().to_string(), ty);
                            }
                        }
                    }
                    let qname = format!("{owner}.{iname}");
                    facts.declarations.push(SymbolDecl {
                        id: SymbolId::new(path, &qname),
                        qualified_name: qname,
                        simple_name: iname,
                        kind: SymbolKind::Interface,
                        super_types: Vec::new(),
                        annotations: Vec::new(),
                        callable_id: None,
                        arity: None,
                        field_types,
                        return_type: None,
                        interface_methods,
                    });
                }
            }
            "function_declaration" | "method_definition" => {
                extract_ts_func(ch, src, path, owner, None, models, facts);
            }
            "export_statement" | "lexical_declaration" | "variable_declaration" => {
                walk_ts_nodes(ch, src, path, owner, models, facts);
            }
            "variable_declarator" => {
                if let (Some(name), Some(val)) = (
                    ch.child_by_field_name("name"),
                    ch.child_by_field_name("value"),
                ) && (val.kind() == "arrow_function" || val.kind() == "function_expression")
                {
                    extract_ts_func(
                        val,
                        src,
                        path,
                        owner,
                        Some(text_of(name, src)),
                        models,
                        facts,
                    );
                }
            }
            "class_declaration" => {
                let cname = ch
                    .child_by_field_name("name")
                    .map(|n| text_of(n, src))
                    .unwrap_or("AnonClass");
                let cqname = format!("{owner}.{cname}");
                let mut field_types = DetMap::new();
                if let Some(body) = ch.child_by_field_name("body") {
                    let mut bc = body.walk();
                    for member in body.named_children(&mut bc) {
                        if member.kind() == "public_field_definition"
                            && let (Some(n), Some(t)) = (
                                member.child_by_field_name("name"),
                                member.child_by_field_name("type"),
                            )
                            && let Some(ty) = clean_ts_type(text_of(t, src))
                        {
                            field_types.insert(text_of(n, src).trim().to_string(), ty);
                        }
                    }
                }
                facts.declarations.push(SymbolDecl {
                    id: SymbolId::new(path, &cqname),
                    qualified_name: cqname.clone(),
                    simple_name: cname.to_string(),
                    kind: SymbolKind::Class,
                    super_types: Vec::new(),
                    annotations: Vec::new(),
                    callable_id: None,
                    arity: None,
                    field_types,
                    return_type: None,
                    interface_methods: Vec::new(),
                });
                if let Some(body) = ch.child_by_field_name("body") {
                    walk_ts_nodes(body, src, path, &cqname, models, facts);
                }
            }
            _ => {}
        }
    }
}

struct TsLowerer<'a> {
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

impl<'a> TsLowerer<'a> {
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

    fn detect_direct_guard_call(&mut self, node: Node<'_>) -> Option<(Place, GuardKind)> {
        if node.kind() != "call_expression" {
            return None;
        }
        let raw = text_of(node, self.src);
        let lower = raw.to_ascii_lowercase();
        let is_guard = lower.contains("allowlist")
            || lower.contains("whitelist")
            || raw.contains(".includes(")
            || raw.contains(".has(")
            || lower.contains("isallowed")
            || lower.contains("isvalid")
            || lower.contains("validate");
        if !is_guard {
            return None;
        }
        if let Some(an) = node.child_by_field_name("arguments") {
            let mut c = an.walk();
            for ch in an.named_children(&mut c) {
                if let Operand::Place(p) = self.lower_expr(ch) {
                    return Some((p, GuardKind::Allowlist));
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
                "unary_expression" => {
                    let op = cur
                        .child_by_field_name("operator")
                        .map(|o| text_of(o, self.src))
                        .unwrap_or("");
                    if op == "!"
                        && let Some(inner) = cur.child_by_field_name("argument")
                    {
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

        if let Some((place, kind)) = self.detect_direct_guard_call(cur) {
            return (place, kind, polarity);
        }

        let _ = self.lower_expr(cur);
        (Place::local(LocalId(0)), GuardKind::Unknown, polarity)
    }

    fn lower_closure(&mut self, node: Node<'_>) -> Operand {
        let closure_idx = self.next_closure;
        self.next_closure += 1;
        let child_qname = format!("{}$closure{closure_idx}", self.qname);

        let explicit_params = extract_ts_params(node, self.src);
        let explicit_names: DetSet<String> =
            explicit_params.iter().map(|(n, _)| n.clone()).collect();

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

        let mut child_lowerer = TsLowerer {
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
        for (pname, pty) in explicit_params {
            let loc = child_lowerer.alloc_local(Some(&pname));
            if let Some(ty) = pty {
                child_lowerer.local_types.insert(loc, ty);
            }
            child_param_locals.push(loc);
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
        if let Some(body) = node.child_by_field_name("body") {
            if body.kind() == "statement_block" {
                child_lowerer.walk_stmt(body);
            } else if let Operand::Place(p) = child_lowerer.lower_expr(body) {
                tail_val = Some(p);
            }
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
            "statement_block" => {
                let mut c = node.walk();
                for ch in node.named_children(&mut c) {
                    self.walk_stmt(ch);
                }
            }
            "lexical_declaration" | "variable_declaration" => {
                let mut c = node.walk();
                for ch in node.named_children(&mut c) {
                    if ch.kind() == "variable_declarator"
                        && let (Some(name_node), Some(val_node)) = (
                            ch.child_by_field_name("name"),
                            ch.child_by_field_name("value"),
                        )
                    {
                        let guard_info = self.detect_direct_guard_call(val_node);
                        let op = if guard_info.is_some() {
                            Operand::Constant(String::new())
                        } else {
                            self.lower_expr(val_node)
                        };
                        let declared_ty = ch
                            .child_by_field_name("type")
                            .and_then(|t| clean_ts_type(text_of(t, self.src)));
                        if name_node.kind() == "object_pattern" {
                            // Destructuring `const { id, name } = req.query`
                            let mut pc = name_node.walk();
                            for prop in name_node.named_children(&mut pc) {
                                let raw_prop = text_of(prop, self.src);
                                let (key_name, vname) = match raw_prop.split_once(':') {
                                    Some((k, v)) => (k.trim(), v.trim()),
                                    None => (raw_prop.trim(), raw_prop.trim()),
                                };
                                if !vname.is_empty() {
                                    let loc = self.alloc_local(Some(vname));
                                    if let Operand::Place(base_p) = &op {
                                        self.push_stmt(FlowStmt::Project {
                                            dst: Place::local(loc),
                                            base: base_p.clone(),
                                            projection: Projection::Field(key_name.to_string()),
                                        });
                                    } else {
                                        self.push_stmt(FlowStmt::Assign {
                                            dst: Place::local(loc),
                                            src: op.clone(),
                                        });
                                    }
                                }
                            }
                        } else {
                            let vname = text_of(name_node, self.src);
                            let loc = self.alloc_local(Some(vname));
                            if let Some(ty) = declared_ty {
                                self.local_types.insert(loc, ty);
                            }
                            if let Some((guarded_p, gkind)) = guard_info {
                                self.guard_bools.insert(loc, (guarded_p, gkind));
                            } else {
                                self.push_stmt(FlowStmt::Assign {
                                    dst: Place::local(loc),
                                    src: op,
                                });
                            }
                        }
                    }
                }
            }
            "expression_statement" => {
                if let Some(expr) = node.named_child(0) {
                    let _ = self.lower_expr(expr);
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
                if let Some(alt) = node.child_by_field_name("alternative")
                    && let Some(body) = alt.named_child(0)
                {
                    self.walk_stmt(body);
                }
                let end_else = self.cur_bb;
                if !self.is_return_term(end_else) {
                    self.set_term(end_else, Terminator::Goto { target: join_bb });
                }

                self.cur_bb = join_bb;
            }
            "try_statement" => {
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
            "string" | "number" | "true" | "false" | "null" | "undefined" => {
                Operand::Constant(text_of(node, self.src).to_string())
            }
            "await_expression" | "parenthesized_expression" | "as_expression" => node
                .named_child(0)
                .map(|c| self.lower_expr(c))
                .unwrap_or_else(|| Operand::Constant(String::new())),
            "arrow_function" | "function_expression" => self.lower_closure(node),
            "object" => {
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
                                projection: Projection::Field(key),
                                src: p,
                            });
                        }
                    } else if ch.kind() == "shorthand_property_identifier" {
                        let key = text_of(ch, self.src).trim();
                        if let Some(&loc) = self.locals.get(key) {
                            self.push_stmt(FlowStmt::StoreField {
                                base: Place::local(dst),
                                projection: Projection::Field(key.to_string()),
                                src: Place::local(loc),
                            });
                        }
                    }
                }
                Operand::Place(Place::local(dst))
            }
            "member_expression" => {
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
                let prop = node
                    .child_by_field_name("property")
                    .map(|p| text_of(p, self.src))
                    .unwrap_or("");
                if let Some(Operand::Place(p)) = base {
                    let dst = self.alloc_local(None);
                    self.local_type_refs.insert(
                        dst,
                        LocalTypeRef::FieldOf {
                            base_local: p.local,
                            field: prop.to_string(),
                        },
                    );
                    self.push_stmt(FlowStmt::Project {
                        dst: Place::local(dst),
                        base: p,
                        projection: Projection::Field(prop.to_string()),
                    });
                    return Operand::Place(Place::local(dst));
                }
                Operand::Constant(raw.to_string())
            }
            "template_string" => {
                let mut parts = Vec::new();
                let mut c = node.walk();
                for ch in node.named_children(&mut c) {
                    if ch.kind() == "template_substitution"
                        && let Some(inner) = ch.named_child(0)
                    {
                        parts.push(self.lower_expr(inner));
                    }
                }
                let dst = self.alloc_local(None);
                self.push_stmt(FlowStmt::Concat { dst, parts });
                Operand::Place(Place::local(dst))
            }
            "binary_expression" => {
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
            "assignment_expression" => {
                let lhs_node = node.child_by_field_name("left");
                let lhs = lhs_node.map(|l| text_of(l, self.src)).unwrap_or("");
                let rhs = node
                    .child_by_field_name("right")
                    .map(|r| self.lower_expr(r))
                    .unwrap_or_else(|| Operand::Constant(String::new()));
                let lhs_sinks = self.models.match_assign_lhs_sinks(lhs);
                if !lhs_sinks.is_empty()
                    && let Operand::Place(p) = &rhs
                {
                    for sink in lhs_sinks {
                        let anc = self.alloc_anchor(node, lhs);
                        self.push_stmt(FlowStmt::SinkAnchor {
                            place: p.clone(),
                            model_id: sink.model_id,
                            arg_slot: 0,
                            anchor: anc,
                            receiver_local: None,
                            expected_receiver_types: Vec::new(),
                            exact_place: sink.exact_place,
                        });
                    }
                } else if let Some(ln) = lhs_node
                    && ln.kind() == "member_expression"
                    && let (Some(obj), Some(prop)) = (
                        ln.child_by_field_name("object"),
                        ln.child_by_field_name("property"),
                    )
                    && let Operand::Place(base_p) = self.lower_expr(obj)
                {
                    let src_p = match &rhs {
                        Operand::Place(p) => p.clone(),
                        Operand::Constant(_) => {
                            let tmp = self.alloc_local(None);
                            self.push_stmt(FlowStmt::Assign {
                                dst: Place::local(tmp),
                                src: rhs.clone(),
                            });
                            Place::local(tmp)
                        }
                    };
                    self.push_stmt(FlowStmt::StoreField {
                        base: base_p,
                        projection: Projection::Field(text_of(prop, self.src).to_string()),
                        src: src_p,
                    });
                } else if let Some(&loc) = self.locals.get(lhs) {
                    self.push_stmt(FlowStmt::Assign {
                        dst: Place::local(loc),
                        src: rhs.clone(),
                    });
                }
                rhs
            }
            "call_expression" => {
                let func_node = node.child_by_field_name("function");
                let func_text = func_node.map(|f| text_of(f, self.src)).unwrap_or("");
                // ANF receiver-first lowering (`ADR-015 §1.1`).
                let recv_place = func_node.and_then(|fn_node| {
                    let recv_op = if fn_node.kind() == "member_expression" {
                        fn_node
                            .child_by_field_name("object")
                            .map(|o| self.lower_expr(o))
                    } else if matches!(
                        fn_node.kind(),
                        "call_expression"
                            | "parenthesized_expression"
                            | "await_expression"
                            | "arrow_function"
                            | "function_expression"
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
                    && fn_node.kind() == "member_expression"
                {
                    (
                        fn_node
                            .child_by_field_name("object")
                            .map(|o| text_of(o, self.src))
                            .unwrap_or(""),
                        fn_node
                            .child_by_field_name("property")
                            .map(|p| text_of(p, self.src))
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

#[allow(clippy::too_many_arguments)]
fn extract_ts_func(
    node: Node<'_>,
    src: &str,
    path: &RepoPath,
    owner: &str,
    explicit_name: Option<&str>,
    models: &LanguageTaintModels,
    facts: &mut UnitFacts,
) {
    let name = explicit_name
        .or_else(|| node.child_by_field_name("name").map(|n| text_of(n, src)))
        .unwrap_or("anon");
    let qname = format!("{owner}.{name}");

    let params_info = extract_ts_params(node, src);
    let return_type = node
        .child_by_field_name("return_type")
        .and_then(|r| clean_ts_type(text_of(r, src)));

    let arity = u16::try_from(params_info.len()).unwrap_or(u16::MAX);
    let cid = CallableId::new(path, &qname, arity);
    let imports_snapshot = facts.imports.clone();
    let mut lowerer = TsLowerer {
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

    let mut tail_val = None;
    if let Some(body) = node.child_by_field_name("body") {
        if body.kind() == "statement_block" {
            lowerer.walk_stmt(body);
        } else if let Operand::Place(p) = lowerer.lower_expr(body) {
            tail_val = Some(p);
        }
    }
    let final_bb = lowerer.cur_bb;
    if !lowerer.is_return_term(final_bb) {
        lowerer.set_term(final_bb, Terminator::Return { value: tail_val });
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
