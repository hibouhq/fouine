#![forbid(unsafe_code)]

use tree_sitter::{Node, Parser};

use fouine_core::{
    AnchorOrdinal, BlockId, CallableId, ContentDigest, DetMap, DetSet, FileId, LocalId, RepoPath,
    SkipReason, SuppressionPolicy, SymbolId, extract_suppressions,
};
use fouine_ir::{
    BasicBlock, CallableIr, ExtractionInput, FlowStmt, GuardKind, GuardPolarity, ImportScope,
    LanguageFrontend, LanguageId, LanguageTaintModels, LocalTypeRef, Operand, Place, Projection,
    SourceSpan, SpanTable, SymbolDecl, SymbolKind, Terminator, UnitFacts, normalize_type_name,
    prune_unused_type_refs,
};

static EMPTY_MODELS: LanguageTaintModels = LanguageTaintModels::empty();

pub struct GoFrontend;

pub fn tree_sitter_language() -> tree_sitter::Language {
    tree_sitter_go::LANGUAGE.into()
}

impl LanguageFrontend for GoFrontend {
    fn language_id(&self) -> LanguageId {
        LanguageId::Go
    }

    fn grammar_version(&self) -> &'static str {
        "tree-sitter-go-0.23"
    }

    fn extensions(&self) -> &'static [&'static str] {
        &["go"]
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
            .set_language(&tree_sitter_go::LANGUAGE.into())
            .expect("tree-sitter-go loads");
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
            language: LanguageId::Go,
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

        let root = tree.root_node();
        let mut pkg = String::from("main");

        // Pass 1: package, imports, and type declarations (structs & structural interfaces).
        let mut c1 = root.walk();
        for ch in root.children(&mut c1) {
            match ch.kind() {
                "package_clause" => {
                    pkg = text_of(ch, src)
                        .trim_start_matches("package")
                        .trim()
                        .to_string();
                    facts.imports.package_or_module = Some(pkg.clone());
                }
                "import_declaration" => extract_go_imports(ch, src, &mut facts.imports),
                "type_declaration" => {
                    extract_go_type_decl(ch, src, input.path, &pkg, &mut facts);
                }
                _ => {}
            }
        }

        // Pass 2: functions and methods (with full imports + package context).
        let models = input.taint_models.unwrap_or(&EMPTY_MODELS);
        let mut c2 = root.walk();
        for ch in root.children(&mut c2) {
            if ch.kind() == "function_declaration" || ch.kind() == "method_declaration" {
                extract_go_func(ch, src, input.path, &pkg, models, &mut facts);
            }
        }
        facts
    }
}

fn skipped_unit(input: &ExtractionInput<'_>, reason: SkipReason) -> UnitFacts {
    UnitFacts {
        file_id: FileId::from_path(input.path),
        path: input.path.clone(),
        language: LanguageId::Go,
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

fn extract_go_imports(node: Node<'_>, src: &str, imports: &mut ImportScope) {
    let mut stack = vec![node];
    while let Some(cur) = stack.pop() {
        if cur.kind() == "import_spec" {
            let raw_path = cur
                .child_by_field_name("path")
                .map(|p| text_of(p, src).trim().trim_matches('"').trim_matches('`'))
                .unwrap_or("");
            if raw_path.is_empty() {
                continue;
            }
            let alias = cur
                .child_by_field_name("name")
                .map(|n| text_of(n, src).trim().to_string())
                .unwrap_or_else(|| raw_path.rsplit('/').next().unwrap_or(raw_path).to_string());
            if alias == "." {
                imports.wildcard_imports.push(raw_path.to_string());
            } else if alias != "_" {
                imports.explicit_imports.insert(alias, raw_path.to_string());
            }
        } else {
            let mut c = cur.walk();
            for ch in cur.named_children(&mut c) {
                stack.push(ch);
            }
        }
    }
}

fn extract_go_type_decl(
    node: Node<'_>,
    src: &str,
    path: &RepoPath,
    pkg: &str,
    facts: &mut UnitFacts,
) {
    let mut c = node.walk();
    for ch in node.named_children(&mut c) {
        if ch.kind() != "type_spec" {
            continue;
        }
        let Some(name_node) = ch.child_by_field_name("name") else {
            continue;
        };
        let simple_name = text_of(name_node, src).trim().to_string();
        if simple_name.is_empty() {
            continue;
        }
        let qname = format!("{pkg}.{simple_name}");
        let Some(ty_node) = ch.child_by_field_name("type") else {
            continue;
        };
        match ty_node.kind() {
            "struct_type" => {
                let mut field_types = DetMap::new();
                let mut sc = ty_node.walk();
                for sub in ty_node.named_children(&mut sc) {
                    if sub.kind() == "field_declaration_list" {
                        let mut fc = sub.walk();
                        for fdecl in sub.named_children(&mut fc) {
                            if fdecl.kind() != "field_declaration" {
                                continue;
                            }
                            let fty = fdecl
                                .child_by_field_name("type")
                                .map(|t| text_of(t, src).trim().to_string())
                                .unwrap_or_default();
                            if fty.is_empty() {
                                continue;
                            }
                            let mut nc = fdecl.walk();
                            let mut saw_name = false;
                            for child in fdecl.named_children(&mut nc) {
                                if child.kind() == "field_identifier" {
                                    field_types.insert(
                                        text_of(child, src).trim().to_string(),
                                        fty.clone(),
                                    );
                                    saw_name = true;
                                }
                            }
                            // Embedded struct field (`*sql.DB`): field name is the normalized simple type name.
                            if !saw_name {
                                let norm = normalize_type_name(&fty);
                                let emb_name = norm.rsplit('.').next().unwrap_or(norm);
                                if !emb_name.is_empty() {
                                    field_types.insert(emb_name.to_string(), fty);
                                }
                            }
                        }
                    }
                }
                facts.declarations.push(SymbolDecl {
                    id: SymbolId::new(path, &qname),
                    qualified_name: qname,
                    simple_name,
                    kind: SymbolKind::Struct,
                    super_types: Vec::new(),
                    annotations: Vec::new(),
                    callable_id: None,
                    arity: None,
                    field_types,
                    return_type: None,
                    interface_methods: Vec::new(),
                });
            }
            "interface_type" => {
                let mut interface_methods = Vec::new();
                let mut ic = ty_node.walk();
                for elem in ty_node.named_children(&mut ic) {
                    if elem.kind() == "method_elem" || elem.kind() == "method_spec" {
                        let mname = elem
                            .child_by_field_name("name")
                            .map(|n| text_of(n, src).trim().to_string())
                            .unwrap_or_default();
                        let arity = elem
                            .child_by_field_name("parameters")
                            .map(|p| count_go_params(p))
                            .unwrap_or(0);
                        if !mname.is_empty() {
                            interface_methods.push((mname, arity));
                        }
                    }
                }
                facts.declarations.push(SymbolDecl {
                    id: SymbolId::new(path, &qname),
                    qualified_name: qname,
                    simple_name,
                    kind: SymbolKind::Interface,
                    super_types: Vec::new(),
                    annotations: Vec::new(),
                    callable_id: None,
                    arity: None,
                    field_types: DetMap::new(),
                    return_type: None,
                    interface_methods,
                });
            }
            _ => {}
        }
    }
}

fn count_go_params(params_node: Node<'_>) -> u16 {
    let mut count = 0u16;
    let mut c = params_node.walk();
    for ch in params_node.named_children(&mut c) {
        if ch.kind() == "parameter_declaration" || ch.kind() == "variadic_parameter_declaration" {
            let mut idents = 0u16;
            let mut pc = ch.walk();
            for sub in ch.named_children(&mut pc) {
                if sub.kind() == "identifier" {
                    idents = idents.saturating_add(1);
                }
            }
            // Unnamed parameter `(string)` counts as 1; named `(a, b string)` counts as 2.
            count = count.saturating_add(idents.max(1));
        }
    }
    count
}

fn extract_go_params(params_node: Node<'_>, src: &str) -> Vec<(String, Option<String>)> {
    let mut out = Vec::new();
    let mut c = params_node.walk();
    for ch in params_node.named_children(&mut c) {
        if ch.kind() == "parameter_declaration" || ch.kind() == "variadic_parameter_declaration" {
            let pty = ch
                .child_by_field_name("type")
                .map(|t| text_of(t, src).trim().to_string())
                .filter(|s| !s.is_empty());
            let mut pc = ch.walk();
            for ident in ch.named_children(&mut pc) {
                if ident.kind() == "identifier" {
                    out.push((text_of(ident, src).to_string(), pty.clone()));
                }
            }
        }
    }
    out
}

fn extract_go_return_type(node: Node<'_>, src: &str) -> Option<String> {
    let res = node.child_by_field_name("result")?;
    if res.kind() == "parameter_list" {
        let mut c = res.walk();
        for ch in res.named_children(&mut c) {
            if ch.kind() == "parameter_declaration"
                && let Some(t) = ch.child_by_field_name("type")
            {
                let txt = text_of(t, src).trim();
                if !txt.is_empty() {
                    return Some(txt.to_string());
                }
            } else {
                let txt = text_of(ch, src).trim();
                if !txt.is_empty() {
                    return Some(txt.to_string());
                }
            }
        }
        None
    } else {
        let txt = text_of(res, src).trim();
        (!txt.is_empty()).then(|| txt.to_string())
    }
}

struct GoLowerer<'a> {
    src: &'a str,
    path: &'a RepoPath,
    pkg: &'a str,
    qname: String,
    cid: CallableId,
    models: &'a LanguageTaintModels,
    imports: &'a ImportScope,
    spans: &'a mut SpanTable,
    child_callables: Vec<(CallableId, CallableIr)>,
    child_decls: Vec<SymbolDecl>,
    next_closure: u32,
    next_local: u32,
    next_anchor: u32,
    next_block: u32,
    locals: DetMap<String, LocalId>,
    local_types: DetMap<LocalId, String>,
    local_type_refs: DetMap<LocalId, LocalTypeRef>,
    /// Tracks 1-hop boolean guard variables (`ok := allowlist.Contains(x)`).
    guard_bools: DetMap<LocalId, (Place, GuardKind)>,
    blocks: Vec<BasicBlock>,
    cur_bb: BlockId,
}

impl<'a> GoLowerer<'a> {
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
        if let Some(b) = self.blocks.get_mut(self.cur_bb.0 as usize) {
            b.statements.push(stmt);
        }
    }

    fn set_term(&mut self, bid: BlockId, term: Terminator) {
        if let Some(b) = self.blocks.get_mut(bid.0 as usize) {
            b.terminator = term;
        }
    }

    fn is_return_term(&self, bid: BlockId) -> bool {
        self.blocks
            .get(bid.0 as usize)
            .is_some_and(|b| matches!(b.terminator, Terminator::Return { .. }))
    }

    fn imported_package(&self, receiver: &str) -> Option<&str> {
        if self.locals.contains_key(receiver) {
            return None;
        }
        self.imports
            .explicit_imports
            .get(receiver)
            .map(String::as_str)
    }

    /// Resolves import alias for a package selector (`myexec.Command` -> `("exec.Command", "exec")`).
    fn canonicalize_import_call(
        &self,
        func_text: &str,
        recv_text: &str,
        method_name: &str,
    ) -> (String, String) {
        if let Some(pkg_path) = self.imported_package(recv_text) {
            let canonical_pkg = pkg_path.rsplit('/').next().unwrap_or(pkg_path);
            return (
                format!("{canonical_pkg}.{method_name}"),
                canonical_pkg.to_string(),
            );
        }
        (func_text.to_string(), recv_text.to_string())
    }

    /// Detects an allowlist/guard predicate expression and extracts `(guarded_place, guard_kind, polarity)`.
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
                        && let Some(inner) = cur.child_by_field_name("operand")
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

        // 1-hop boolean variable (`ok := allowlist(x); if !ok { return }`).
        if cur.kind() == "identifier" {
            let name = text_of(cur, self.src);
            if let Some(&loc) = self.locals.get(name)
                && let Some((guarded_place, guard_kind)) = self.guard_bools.get(&loc).cloned()
            {
                return (guarded_place, guard_kind, polarity);
            }
        }

        if let Some((place, kind)) = self.detect_direct_guard_call(cur) {
            return (place, kind, polarity);
        }

        // Lower condition so side-effects/nested sinks in `if` conditions are never skipped.
        let _ = self.lower_expr(cur);
        (Place::local(LocalId(0)), GuardKind::Unknown, polarity)
    }

    fn detect_direct_guard_call(&mut self, node: Node<'_>) -> Option<(Place, GuardKind)> {
        if node.kind() == "index_expression" {
            let map_name = node
                .child_by_field_name("operand")
                .map(|o| text_of(o, self.src).to_ascii_lowercase())
                .unwrap_or_default();
            if (map_name.contains("allow")
                || map_name.contains("white")
                || map_name.contains("valid")
                || map_name.contains("safe"))
                && let Some(idx) = node.child_by_field_name("index")
                && let Operand::Place(p) = self.lower_expr(idx)
            {
                return Some((p, GuardKind::Allowlist));
            }
            return None;
        }
        if node.kind() != "call_expression" {
            return None;
        }
        let func_text = node
            .child_by_field_name("function")
            .map(|f| text_of(f, self.src))
            .unwrap_or("");
        let lower_fn = func_text.to_ascii_lowercase();
        let is_guard = lower_fn.contains("allowlist")
            || lower_fn.contains("whitelist")
            || func_text.contains("HasPrefix")
            || lower_fn.contains("isallowed")
            || lower_fn.contains("is_allowed")
            || lower_fn.contains("isvalid")
            || lower_fn.contains("matchstring")
            || lower_fn.contains("validate");
        if !is_guard {
            return None;
        }

        // Extract guarded Place from the AST arguments first (not substring matching!).
        if let Some(args_node) = node.child_by_field_name("arguments") {
            let mut c = args_node.walk();
            for ch in args_node.named_children(&mut c) {
                if let Operand::Place(p) = self.lower_expr(ch) {
                    return Some((p, GuardKind::Allowlist));
                }
            }
        }
        if let Some(fn_node) = node.child_by_field_name("function")
            && fn_node.kind() == "selector_expression"
            && let Some(obj) = fn_node.child_by_field_name("operand")
            && let Operand::Place(p) = self.lower_expr(obj)
        {
            return Some((p, GuardKind::Allowlist));
        }
        None
    }

    fn walk_stmt(&mut self, node: Node<'_>) {
        match node.kind() {
            "block" | "statement_list" => {
                let mut c = node.walk();
                for ch in node.children(&mut c) {
                    self.walk_stmt(ch);
                }
            }
            "var_declaration" => {
                let mut c = node.walk();
                for ch in node.named_children(&mut c) {
                    if ch.kind() == "var_spec" {
                        let declared_ty = ch
                            .child_by_field_name("type")
                            .map(|t| text_of(t, self.src).trim().to_string())
                            .filter(|s| !s.is_empty());
                        let mut lhs_names = Vec::new();
                        let mut rhs_ops = Vec::new();
                        let mut sc = ch.walk();
                        for sub in ch.named_children(&mut sc) {
                            if sub.kind() == "identifier" {
                                lhs_names.push(text_of(sub, self.src).to_string());
                            } else if sub.kind() == "expression_list" {
                                let mut ec = sub.walk();
                                for expr in sub.named_children(&mut ec) {
                                    rhs_ops.push(self.lower_expr(expr));
                                }
                            }
                        }
                        for (i, name) in lhs_names.into_iter().enumerate() {
                            if name == "_" {
                                continue;
                            }
                            let loc = self.alloc_local(Some(&name));
                            if let Some(ref ty) = declared_ty {
                                self.local_types.insert(loc, ty.clone());
                            }
                            if let Some(op) = rhs_ops.get(i) {
                                self.push_stmt(FlowStmt::Assign {
                                    dst: Place::local(loc),
                                    src: op.clone(),
                                });
                            }
                        }
                    }
                }
            }
            "short_var_declaration" | "assignment_statement" => {
                if let (Some(left), Some(right)) = (
                    node.child_by_field_name("left"),
                    node.child_by_field_name("right"),
                ) {
                    let mut lc = left.walk();
                    let lhs_nodes: Vec<Node<'_>> = left.named_children(&mut lc).collect();
                    let mut rc = right.walk();
                    let rhs_nodes: Vec<Node<'_>> = right.named_children(&mut rc).collect();

                    // Check 1-hop boolean guard assignment: `ok := allowlist.Contains(x)`
                    let single_guard_info = if lhs_nodes.len() == 1 && rhs_nodes.len() == 1 {
                        self.detect_direct_guard_call(rhs_nodes[0])
                    } else {
                        None
                    };

                    let rhs_ops: Vec<Operand> = if single_guard_info.is_some() {
                        vec![Operand::Constant(String::new())]
                    } else {
                        rhs_nodes.iter().map(|n| self.lower_expr(*n)).collect()
                    };

                    let is_tuple_unpack = lhs_nodes.len() > 1 && rhs_ops.len() == 1;
                    for (i, lhs_node) in lhs_nodes.into_iter().enumerate() {
                        if lhs_node.kind() == "selector_expression" {
                            if let (Some(obj), Some(field)) = (
                                lhs_node.child_by_field_name("operand"),
                                lhs_node.child_by_field_name("field"),
                            ) && let Operand::Place(base_p) = self.lower_expr(obj)
                            {
                                let field_name = text_of(field, self.src).to_string();
                                let src_p = match rhs_ops.get(i).or_else(|| rhs_ops.first()) {
                                    Some(Operand::Place(p)) => p.clone(),
                                    _ => {
                                        let tmp = self.alloc_local(None);
                                        self.push_stmt(FlowStmt::Assign {
                                            dst: Place::local(tmp),
                                            src: Operand::Constant(String::new()),
                                        });
                                        Place::local(tmp)
                                    }
                                };
                                self.push_stmt(FlowStmt::StoreField {
                                    base: base_p,
                                    projection: Projection::Field(field_name),
                                    src: src_p,
                                });
                            }
                            continue;
                        }

                        let name = text_of(lhs_node, self.src);
                        if name == "_" {
                            continue;
                        }
                        let loc = match self.locals.get(name).copied() {
                            Some(l) => l,
                            None => self.alloc_local(Some(name)),
                        };

                        if let Some((guarded_p, guard_kind)) = &single_guard_info {
                            self.guard_bools
                                .insert(loc, (guarded_p.clone(), *guard_kind));
                            continue;
                        } else {
                            self.guard_bools.remove(&loc);
                        }

                        if is_tuple_unpack {
                            if let Some(Operand::Place(tuple_p)) = rhs_ops.first() {
                                self.push_stmt(FlowStmt::Project {
                                    dst: Place::local(loc),
                                    base: tuple_p.clone(),
                                    projection: Projection::IndexConst(i.to_string()),
                                });
                                if i == 0
                                    && let Some(tref) =
                                        self.local_type_refs.get(&tuple_p.local).cloned()
                                {
                                    self.local_type_refs.insert(loc, tref);
                                }
                                if i == 0
                                    && let Some(ty) = self.local_types.get(&tuple_p.local).cloned()
                                {
                                    self.local_types.insert(loc, ty);
                                }
                            }
                        } else if let Some(op) = rhs_ops.get(i).or_else(|| rhs_ops.first()) {
                            if let Operand::Place(p) = op {
                                if let Some(ty) = self.local_types.get(&p.local).cloned() {
                                    self.local_types.insert(loc, ty);
                                } else if let Some(tref) =
                                    self.local_type_refs.get(&p.local).cloned()
                                {
                                    self.local_type_refs.insert(loc, tref);
                                }
                            }
                            self.push_stmt(FlowStmt::Assign {
                                dst: Place::local(loc),
                                src: op.clone(),
                            });
                        }
                    }
                }
            }
            "return_statement" => {
                let mut ret_ops = Vec::new();
                if let Some(list) = node.named_child(0) {
                    if list.kind() == "expression_list" {
                        let mut c = list.walk();
                        for expr in list.named_children(&mut c) {
                            ret_ops.push(self.lower_expr(expr));
                        }
                    } else {
                        ret_ops.push(self.lower_expr(list));
                    }
                }
                let ret = match ret_ops.len() {
                    0 => None,
                    1 => match ret_ops.into_iter().next() {
                        Some(Operand::Place(p)) => Some(p),
                        _ => None,
                    },
                    _ => {
                        let tuple = self.alloc_local(None);
                        let mut stored_any = false;
                        for (idx, op) in ret_ops.into_iter().enumerate() {
                            if let Operand::Place(p) = op {
                                self.push_stmt(FlowStmt::StoreField {
                                    base: Place::local(tuple),
                                    projection: Projection::IndexConst(idx.to_string()),
                                    src: p,
                                });
                                stored_any = true;
                            }
                        }
                        if stored_any {
                            Some(Place::local(tuple))
                        } else {
                            None
                        }
                    }
                };
                self.set_term(self.cur_bb, Terminator::Return { value: ret });
            }
            "if_statement" => {
                if let Some(init) = node.child_by_field_name("initializer") {
                    self.walk_stmt(init);
                }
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
                    self.walk_stmt(alt);
                }
                let end_else = self.cur_bb;
                if !self.is_return_term(end_else) {
                    self.set_term(end_else, Terminator::Goto { target: join_bb });
                }

                self.cur_bb = join_bb;
            }
            "go_statement" | "defer_statement" => {
                if let Some(expr) = node.named_child(0) {
                    let _ = self.lower_expr(expr);
                }
            }
            "for_statement" => {
                let mut c = node.walk();
                for ch in node.named_children(&mut c) {
                    if ch.kind() == "range_clause" {
                        if let (Some(left), Some(right)) = (
                            ch.child_by_field_name("left"),
                            ch.child_by_field_name("right"),
                        ) {
                            let rhs = self.lower_expr(right);
                            let mut lc = left.walk();
                            for l in left.named_children(&mut lc) {
                                let name = text_of(l, self.src);
                                if name != "_" {
                                    let loc = self.alloc_local(Some(name));
                                    self.push_stmt(FlowStmt::Assign {
                                        dst: Place::local(loc),
                                        src: rhs.clone(),
                                    });
                                }
                            }
                        }
                    } else if ch.kind() == "block" {
                        self.walk_stmt(ch);
                    }
                }
            }
            "expression_switch_statement" | "type_switch_statement" => {
                let mut c = node.walk();
                for ch in node.named_children(&mut c) {
                    if matches!(ch.kind(), "expression_case" | "type_case" | "default_case") {
                        let mut cc = ch.walk();
                        for sub in ch.named_children(&mut cc) {
                            if sub.kind() != "expression_list" {
                                self.walk_stmt(sub);
                            }
                        }
                    }
                }
            }
            _ => {
                if node.kind() == "call_expression" {
                    let _ = self.lower_expr(node);
                } else {
                    let mut c = node.walk();
                    for ch in node.named_children(&mut c) {
                        self.walk_stmt(ch);
                    }
                }
            }
        }
    }

    fn lower_func_literal(&mut self, node: Node<'_>) -> Operand {
        let closure_idx = self.next_closure;
        self.next_closure += 1;
        let child_qname = format!("{}$closure{closure_idx}", self.qname);

        let explicit_params = node
            .child_by_field_name("parameters")
            .map(|p| extract_go_params(p, self.src))
            .unwrap_or_default();
        let explicit_names: DetSet<String> =
            explicit_params.iter().map(|(n, _)| n.clone()).collect();

        // Capture ONLY outer locals actually referenced as AST `identifier` nodes in the closure body.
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

        let mut child_lowerer = GoLowerer {
            src: self.src,
            path: self.path,
            pkg: self.pkg,
            qname: child_qname.clone(),
            cid: child_cid,
            models: self.models,
            imports: self.imports,
            spans: self.spans,
            child_callables: Vec::new(),
            child_decls: Vec::new(),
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

        if let Some(body) = node.child_by_field_name("body") {
            child_lowerer.walk_stmt(body);
        }
        let final_bb = child_lowerer.cur_bb;
        if !child_lowerer.is_return_term(final_bb) {
            child_lowerer.set_term(final_bb, Terminator::Return { value: None });
        }
        child_lowerer
            .local_type_refs
            .retain(|loc, _| !child_lowerer.local_types.contains_key(loc));
        prune_unused_type_refs(&child_lowerer.blocks, &mut child_lowerer.local_type_refs);

        let child_ir = CallableIr {
            qualified_name: child_qname.clone(),
            receiver_local: None,
            params: child_param_locals,
            local_types: child_lowerer.local_types,
            local_type_refs: child_lowerer.local_type_refs,
            blocks: child_lowerer.blocks,
        };
        let mut nested_callables = child_lowerer.child_callables;
        let mut nested_decls = child_lowerer.child_decls;

        self.child_callables.push((child_cid, child_ir));
        self.child_callables.append(&mut nested_callables);
        self.child_decls.append(&mut nested_decls);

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

    fn lower_expr(&mut self, node: Node<'_>) -> Operand {
        match node.kind() {
            "identifier" => {
                let name = text_of(node, self.src);
                self.locals
                    .get(name)
                    .map(|&l| Operand::Place(Place::local(l)))
                    .unwrap_or_else(|| Operand::Constant(name.to_string()))
            }
            "interpreted_string_literal"
            | "raw_string_literal"
            | "int_literal"
            | "float_literal"
            | "true"
            | "false"
            | "nil" => Operand::Constant(text_of(node, self.src).to_string()),
            "parenthesized_expression" => node
                .named_child(0)
                .map(|c| self.lower_expr(c))
                .unwrap_or_else(|| Operand::Constant(String::new())),
            "unary_expression" => {
                let op = node
                    .child_by_field_name("operator")
                    .map(|o| text_of(o, self.src))
                    .unwrap_or("");
                let Some(inner) = node.child_by_field_name("operand") else {
                    return Operand::Constant(text_of(node, self.src).to_string());
                };
                let lowered = self.lower_expr(inner);
                if op == "&" {
                    // Preserve direct Place so `&dst` shares exact identity for `json.Unmarshal` / pointer writes.
                    lowered
                } else if op == "*"
                    && let Operand::Place(p) = lowered
                {
                    let dst = self.alloc_local(None);
                    self.push_stmt(FlowStmt::Project {
                        dst: Place::local(dst),
                        base: p,
                        projection: Projection::Deref,
                    });
                    Operand::Place(Place::local(dst))
                } else {
                    lowered
                }
            }
            "composite_literal" => {
                let dst = self.alloc_local(None);
                if let Some(ty) = node.child_by_field_name("type") {
                    let ty_txt = text_of(ty, self.src).trim();
                    if !ty_txt.is_empty() {
                        let resolved_ty = if !ty_txt.contains('.') {
                            format!("{}.{ty_txt}", self.pkg)
                        } else {
                            ty_txt.to_string()
                        };
                        self.local_types.insert(dst, resolved_ty);
                    }
                }
                if let Some(body) = node.child_by_field_name("body") {
                    let mut c = body.walk();
                    for elem in body.named_children(&mut c) {
                        if elem.kind() == "keyed_element" {
                            let key = elem
                                .named_child(0)
                                .map(|k| text_of(k, self.src).trim().trim_matches('"').to_string())
                                .unwrap_or_default();
                            if let Some(val_node) = elem.named_child(1) {
                                let inner_val = if val_node.kind() == "literal_element" {
                                    val_node.named_child(0).unwrap_or(val_node)
                                } else {
                                    val_node
                                };
                                if let Operand::Place(p) = self.lower_expr(inner_val)
                                    && !key.is_empty()
                                {
                                    self.push_stmt(FlowStmt::StoreField {
                                        base: Place::local(dst),
                                        projection: Projection::Field(key),
                                        src: p,
                                    });
                                }
                            }
                        } else if elem.kind() == "literal_element"
                            && let Some(inner) = elem.named_child(0)
                            && let Operand::Place(p) = self.lower_expr(inner)
                        {
                            self.push_stmt(FlowStmt::StoreField {
                                base: Place::local(dst),
                                projection: Projection::IndexAny,
                                src: p,
                            });
                        }
                    }
                }
                Operand::Place(Place::local(dst))
            }
            "func_literal" => self.lower_func_literal(node),
            "selector_expression" => {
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
                    .child_by_field_name("operand")
                    .map(|o| self.lower_expr(o));
                let field = node
                    .child_by_field_name("field")
                    .map(|f| text_of(f, self.src))
                    .unwrap_or("");
                if let Some(Operand::Place(p)) = base {
                    let dst = self.alloc_local(None);
                    self.local_type_refs.insert(
                        dst,
                        LocalTypeRef::FieldOf {
                            base_local: p.local,
                            field: field.to_string(),
                        },
                    );
                    self.push_stmt(FlowStmt::Project {
                        dst: Place::local(dst),
                        base: p,
                        projection: Projection::Field(field.to_string()),
                    });
                    Operand::Place(Place::local(dst))
                } else {
                    Operand::Constant(raw.to_string())
                }
            }
            "index_expression" => {
                let base = node
                    .child_by_field_name("operand")
                    .map(|o| self.lower_expr(o));
                let index_txt = node
                    .child_by_field_name("index")
                    .map(|i| text_of(i, self.src).trim().trim_matches('"').to_string());
                if let Some(Operand::Place(p)) = base {
                    let dst = self.alloc_local(None);
                    let proj = match index_txt {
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
            "binary_expression" => {
                let mut parts = Vec::new();
                if let Some(l) = node.child_by_field_name("left") {
                    parts.push(self.lower_expr(l));
                }
                if let Some(r) = node.child_by_field_name("right") {
                    parts.push(self.lower_expr(r));
                }
                let tmp = self.alloc_local(None);
                self.push_stmt(FlowStmt::Concat { dst: tmp, parts });
                Operand::Place(Place::local(tmp))
            }
            "type_conversion_expression" => {
                let dst = self.alloc_local(None);
                if let Some(ty) = node.child_by_field_name("type") {
                    let ty_txt = text_of(ty, self.src).trim();
                    if !ty_txt.is_empty() {
                        self.local_types.insert(dst, ty_txt.to_string());
                    }
                }
                if let Some(op_node) = node.child_by_field_name("operand") {
                    let op = self.lower_expr(op_node);
                    self.push_stmt(FlowStmt::Assign {
                        dst: Place::local(dst),
                        src: op,
                    });
                }
                Operand::Place(Place::local(dst))
            }
            "call_expression" => {
                let func_node = node.child_by_field_name("function");
                let func_text = func_node.map(|f| text_of(f, self.src)).unwrap_or("");
                let is_direct_closure_call = func_node.is_some_and(|fn_node| {
                    fn_node.kind() == "func_literal"
                        || (fn_node.kind() == "identifier"
                            && self.locals.contains_key(text_of(fn_node, self.src)))
                });
                // ANF receiver-first lowering (`ADR-015 §1.1`): lower any chained receiver
                // or callable expression BEFORE matching the outer call.
                let recv_place = func_node.and_then(|fn_node| {
                    let recv_op = if fn_node.kind() == "selector_expression" {
                        fn_node
                            .child_by_field_name("operand")
                            .map(|o| self.lower_expr(o))
                    } else if matches!(
                        fn_node.kind(),
                        "call_expression" | "parenthesized_expression" | "func_literal"
                    ) {
                        Some(self.lower_expr(fn_node))
                    } else if fn_node.kind() == "identifier"
                        && let Some(&loc) = self.locals.get(text_of(fn_node, self.src))
                    {
                        Some(Operand::Place(Place::local(loc)))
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

                // Direct closure invocation (`go func(x string) { ... }(tainted)` or `cb(x)`).
                if is_direct_closure_call && let Some(rp) = recv_place {
                    let anc = self.alloc_anchor(node, format!("__call__/{}", args.len()));
                    self.push_stmt(FlowStmt::CallVirtual {
                        dst: Some(Place::local(dst)),
                        receiver: rp,
                        receiver_type_hint: None,
                        method: "__call__".to_string(),
                        arity: u16::try_from(args.len()).unwrap_or(u16::MAX),
                        args,
                        anchor: anc,
                    });
                    return Operand::Place(Place::local(dst));
                }

                let (raw_recv_text, method_name) = if let Some(fn_node) = func_node
                    && fn_node.kind() == "selector_expression"
                {
                    (
                        fn_node
                            .child_by_field_name("operand")
                            .map(|o| text_of(o, self.src))
                            .unwrap_or(""),
                        fn_node
                            .child_by_field_name("field")
                            .map(|f| text_of(f, self.src))
                            .unwrap_or(func_text),
                    )
                } else {
                    ("", func_text)
                };

                let (canon_func, canon_recv) =
                    self.canonicalize_import_call(func_text, raw_recv_text, method_name);

                // String formatting language semantics (`fmt.Sprintf`)
                if canon_func == "fmt.Sprintf" {
                    self.push_stmt(FlowStmt::Concat { dst, parts: args });
                    return Operand::Place(Place::local(dst));
                }

                let recv_type_hint = recv_place
                    .as_ref()
                    .and_then(|rp| self.local_types.get(&rp.local).cloned())
                    .map(|ty| {
                        if let Some((alias, "Template")) = normalize_type_name(&ty).split_once('.')
                            && matches!(
                                self.imports.explicit_imports.get(alias).map(String::as_str),
                                Some("html/template" | "text/template")
                            )
                        {
                            return "template.Template".to_string();
                        }
                        ty
                    });
                // A package selector has no method receiver. Prefix it with
                // `package:` so receiver-constrained models (e.g. template.Template,
                // sql.DB, DB) can never match imported-package calls such as
                // url.Parse or time.Parse.
                let model_recv_type: Option<String> = recv_type_hint.clone().or_else(|| {
                    self.imported_package(raw_recv_text)
                        .map(|pkg| format!("package:{pkg}"))
                });

                let models = self.models;
                let imports = self.imports;
                let emission = models.emit_call_models_with_imports(
                    &canon_func,
                    &canon_recv,
                    method_name,
                    recv_place.as_ref(),
                    model_recv_type.as_deref(),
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

                self.local_type_refs.insert(
                    dst,
                    LocalTypeRef::ReturnOf {
                        callee: canon_func.clone(),
                    },
                );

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
                    let anc = self.alloc_anchor(node, format!("{canon_func}/{}", args.len()));
                    self.push_stmt(FlowStmt::CallStatic {
                        dst: Some(Place::local(dst)),
                        target: canon_func,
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

fn extract_go_func(
    node: Node<'_>,
    src: &str,
    path: &RepoPath,
    pkg: &str,
    models: &LanguageTaintModels,
    facts: &mut UnitFacts,
) {
    let Some(name_node) = node.child_by_field_name("name") else {
        return;
    };
    let name = text_of(name_node, src);

    // Extract optional Go method receiver `(s *Server)`.
    let receiver_info = node.child_by_field_name("receiver").and_then(|rec_list| {
        let params = extract_go_params(rec_list, src);
        params.into_iter().next()
    });
    let qname = if let Some((_, Some(ref rty))) = receiver_info {
        let norm_rty = normalize_type_name(rty);
        format!("{pkg}.{norm_rty}.{name}")
    } else {
        format!("{pkg}.{name}")
    };

    let params_info = node
        .child_by_field_name("parameters")
        .map(|p| extract_go_params(p, src))
        .unwrap_or_default();
    let return_type = extract_go_return_type(node, src);

    let arity = u16::try_from(params_info.len()).unwrap_or(u16::MAX);
    let cid = CallableId::new(path, &qname, arity);
    let imports_snapshot = facts.imports.clone();
    let mut lowerer = GoLowerer {
        src,
        path,
        pkg,
        qname: qname.clone(),
        cid,
        models,
        imports: &imports_snapshot,
        spans: &mut facts.spans,
        child_callables: Vec::new(),
        child_decls: Vec::new(),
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

    let receiver_local = if let Some((rname, rty)) = receiver_info {
        let rloc = lowerer.alloc_local(Some(&rname));
        if let Some(ty) = rty {
            let norm = normalize_type_name(&ty);
            let full = if !norm.contains('.') {
                format!("{pkg}.{norm}")
            } else {
                norm.to_string()
            };
            lowerer.local_types.insert(rloc, full);
        }
        Some(rloc)
    } else {
        None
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
    lowerer
        .local_type_refs
        .retain(|loc, _| !lowerer.local_types.contains_key(loc));
    prune_unused_type_refs(&lowerer.blocks, &mut lowerer.local_type_refs);

    let child_callables = lowerer.child_callables;
    let child_decls = lowerer.child_decls;

    facts.declarations.push(SymbolDecl {
        id: SymbolId::new(path, &qname),
        qualified_name: qname.clone(),
        simple_name: name.to_string(),
        kind: if receiver_local.is_some() {
            SymbolKind::Method
        } else {
            SymbolKind::Function
        },
        super_types: Vec::new(),
        annotations: Vec::new(),
        callable_id: Some(cid),
        arity: Some(arity),
        field_types: DetMap::new(),
        return_type,
        interface_methods: Vec::new(),
    });
    facts.declarations.extend(child_decls);

    facts.callables.insert(
        cid,
        CallableIr {
            qualified_name: qname,
            receiver_local,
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
