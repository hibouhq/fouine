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

pub struct JavaFrontend;

pub fn tree_sitter_language() -> tree_sitter::Language {
    tree_sitter_java::LANGUAGE.into()
}

impl LanguageFrontend for JavaFrontend {
    fn language_id(&self) -> LanguageId {
        LanguageId::Java
    }

    fn grammar_version(&self) -> &'static str {
        "tree-sitter-java-0.23"
    }

    fn extensions(&self) -> &'static [&'static str] {
        &["java", "xml"]
    }

    fn cost_weight(&self) -> u64 {
        3
    }

    fn extract_unit_facts(&self, input: &ExtractionInput<'_>) -> UnitFacts {
        if input.normalized_source.len() > input.limits.max_file_bytes {
            return empty_skipped_unit(input, SkipReason::TooLarge);
        }

        if input.path.extension() == Some("xml") {
            return extract_java_xml_companion(input);
        }

        let mut parser = Parser::new();
        parser
            .set_language(&tree_sitter_java::LANGUAGE.into())
            .expect("tree-sitter-java grammar loads");

        let Some(tree) = parser.parse(input.normalized_source, None) else {
            return empty_skipped_unit(input, SkipReason::ParseError);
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
            language: LanguageId::Java,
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
        let mut cursor = root.walk();
        for child in root.children(&mut cursor) {
            match child.kind() {
                "package_declaration" => {
                    let pkg = text_of(child, src)
                        .trim_start_matches("package")
                        .trim_end_matches(';')
                        .trim()
                        .to_string();
                    if !pkg.is_empty() {
                        facts.imports.package_or_module = Some(pkg);
                    }
                }
                "import_declaration" => {
                    let raw_imp = text_of(child, src)
                        .trim()
                        .trim_start_matches("import")
                        .trim();
                    let imp = match raw_imp.strip_prefix("static") {
                        Some(rest) if rest.starts_with(char::is_whitespace) => rest.trim(),
                        _ => raw_imp,
                    }
                    .trim_end_matches(';')
                    .trim()
                    .to_string();
                    if let Some(prefix) = imp.strip_suffix(".*") {
                        facts.imports.wildcard_imports.push(prefix.to_string());
                    } else if let Some(simple) = imp.rsplit('.').next() {
                        facts
                            .imports
                            .explicit_imports
                            .insert(simple.to_string(), imp.clone());
                    }
                }
                "class_declaration"
                | "interface_declaration"
                | "record_declaration"
                | "enum_declaration" => {
                    let models = input.taint_models.unwrap_or(&EMPTY_MODELS);
                    extract_type_decl(child, src, input.path, models, &mut facts);
                }
                _ => {}
            }
        }

        facts
    }
}

fn empty_skipped_unit(input: &ExtractionInput<'_>, reason: SkipReason) -> UnitFacts {
    UnitFacts {
        file_id: FileId::from_path(input.path),
        path: input.path.clone(),
        language: LanguageId::Java,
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
    SourceSpan::new(
        u32::try_from(node.start_byte()).unwrap_or(u32::MAX),
        u32::try_from(node.end_byte()).unwrap_or(u32::MAX),
    )
}

fn collect_annotations(node: Node<'_>, src: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut c = node.walk();
    for ch in node.children(&mut c) {
        if ch.kind() == "modifiers" {
            let mut mc = ch.walk();
            for m in ch.children(&mut mc) {
                if m.kind() == "marker_annotation" || m.kind() == "annotation" {
                    let raw = text_of(m, src);
                    let name = raw
                        .trim_start_matches('@')
                        .split('(')
                        .next()
                        .unwrap_or("")
                        .trim();
                    if let Some(simple) = name.rsplit('.').next()
                        && !simple.is_empty()
                    {
                        out.push(simple.to_string());
                    }
                }
            }
        }
    }
    out
}

fn extract_type_decl(
    node: Node<'_>,
    src: &str,
    path: &RepoPath,
    models: &LanguageTaintModels,
    facts: &mut UnitFacts,
) {
    let Some(name_node) = node.child_by_field_name("name") else {
        return;
    };
    let simple_name = text_of(name_node, src).to_string();
    let qname = match &facts.imports.package_or_module {
        Some(pkg) => format!("{pkg}.{simple_name}"),
        None => simple_name.clone(),
    };

    let annotations = collect_annotations(node, src);
    let mut super_types = Vec::new();
    let mut field_types: DetMap<String, String> = DetMap::new();
    let mut fields_for_lombok: Vec<String> = Vec::new();

    let mut c = node.walk();
    for ch in node.children(&mut c) {
        if ch.kind() == "superclass"
            || ch.kind() == "super_interfaces"
            || ch.kind() == "extends_interfaces"
        {
            let raw = text_of(ch, src)
                .trim_start_matches("extends")
                .trim_start_matches("implements")
                .trim();
            for part in raw.split(',') {
                let clean = part.split('<').next().unwrap_or("").trim();
                if !clean.is_empty() {
                    let resolved = facts
                        .imports
                        .explicit_imports
                        .get(clean)
                        .cloned()
                        .unwrap_or_else(|| clean.to_string());
                    super_types.push(resolved);
                }
            }
        }
    }

    let kind = match node.kind() {
        "interface_declaration" => SymbolKind::Interface,
        _ => SymbolKind::Class,
    };

    let has_lombok_data = annotations.iter().any(|a| {
        matches!(
            a.as_str(),
            "Data" | "Value" | "Getter" | "Setter" | "Builder"
        )
    });

    if let Some(body) = node.child_by_field_name("body") {
        // First pass: collect class fields and DI-injected field types.
        let mut bc = body.walk();
        for member in body.children(&mut bc) {
            if member.kind() == "field_declaration" {
                let ty = member
                    .child_by_field_name("type")
                    .map(|t| {
                        text_of(t, src)
                            .split('<')
                            .next()
                            .unwrap_or("")
                            .trim()
                            .to_string()
                    })
                    .unwrap_or_default();
                let resolved_ty = facts
                    .imports
                    .explicit_imports
                    .get(&ty)
                    .cloned()
                    .unwrap_or(ty);
                let mut fc = member.walk();
                for fch in member.children(&mut fc) {
                    if fch.kind() == "variable_declarator"
                        && let Some(fn_node) = fch.child_by_field_name("name")
                    {
                        let fname = text_of(fn_node, src).to_string();
                        if !resolved_ty.is_empty() {
                            field_types.insert(fname.clone(), resolved_ty.clone());
                        }
                        fields_for_lombok.push(fname);
                    }
                }
            }
        }

        facts.declarations.push(SymbolDecl {
            id: SymbolId::new(path, &qname),
            qualified_name: qname.clone(),
            simple_name: simple_name.clone(),
            kind,
            super_types,
            annotations: annotations.clone(),
            callable_id: None,
            arity: None,
            field_types: field_types.clone(),
            return_type: None,
            interface_methods: Vec::new(),
        });

        // Synthesize Lombok getter/setter transfer stubs (`ADR-003 §3.1`) without javac!
        if has_lombok_data {
            for field in &fields_for_lombok {
                synthesize_lombok_accessors(path, &qname, field, facts);
            }
        }

        // Second pass: lower methods and constructors.
        let mut bc2 = body.walk();
        for member in body.children(&mut bc2) {
            match member.kind() {
                "method_declaration" | "constructor_declaration" => {
                    extract_java_method(
                        member,
                        src,
                        path,
                        &qname,
                        &annotations,
                        &field_types,
                        models,
                        facts,
                    );
                }
                "class_declaration" | "interface_declaration" | "record_declaration" => {
                    extract_type_decl(member, src, path, models, facts);
                }
                _ => {}
            }
        }
    } else {
        facts.declarations.push(SymbolDecl {
            id: SymbolId::new(path, &qname),
            qualified_name: qname,
            simple_name,
            kind,
            super_types,
            annotations,
            callable_id: None,
            arity: None,
            field_types,
            return_type: None,
            interface_methods: Vec::new(),
        });
    }
}

fn synthesize_lombok_accessors(
    path: &RepoPath,
    owner_qname: &str,
    field: &str,
    facts: &mut UnitFacts,
) {
    let cap = capitalize(field);
    // Getter: `this.<field> -> return`
    let get_qname = format!("{owner_qname}.get{cap}");
    let get_cid = CallableId::new(path, &get_qname, 0);
    facts.callables.insert(
        get_cid,
        CallableIr {
            qualified_name: get_qname,
            receiver_local: Some(LocalId(0)),
            params: Vec::new(),
            local_types: DetMap::new(),
            local_type_refs: DetMap::new(),
            blocks: vec![BasicBlock {
                id: BlockId(0),
                statements: vec![FlowStmt::Project {
                    dst: Place::local(LocalId(1)),
                    base: Place::local(LocalId(0)),
                    projection: Projection::Field(field.to_string()),
                }],
                terminator: Terminator::Return {
                    value: Some(Place::local(LocalId(1))),
                },
            }],
        },
    );

    // Setter: `param0 -> this.<field>`
    let set_qname = format!("{owner_qname}.set{cap}");
    let set_cid = CallableId::new(path, &set_qname, 1);
    facts.callables.insert(
        set_cid,
        CallableIr {
            qualified_name: set_qname,
            receiver_local: Some(LocalId(0)),
            params: vec![LocalId(1)],
            local_types: DetMap::new(),
            local_type_refs: DetMap::new(),
            blocks: vec![BasicBlock {
                id: BlockId(0),
                statements: vec![FlowStmt::StoreField {
                    base: Place::local(LocalId(0)),
                    projection: Projection::Field(field.to_string()),
                    src: Place::local(LocalId(1)),
                }],
                terminator: Terminator::Return { value: None },
            }],
        },
    );
}

fn capitalize(s: &str) -> String {
    let mut chars = s.chars();
    match chars.next() {
        Some(first) => first.to_uppercase().collect::<String>() + chars.as_str(),
        None => String::new(),
    }
}

struct JavaLowerer<'a> {
    src: &'a str,
    path: &'a RepoPath,
    qname: String,
    cid: CallableId,
    imports: &'a ImportScope,
    models: &'a LanguageTaintModels,
    spans: &'a mut SpanTable,
    child_callables: Vec<(CallableId, CallableIr)>,
    next_closure: u32,
    next_local: u32,
    next_anchor: u32,
    next_block: u32,
    locals: DetMap<String, LocalId>,
    local_types: DetMap<LocalId, String>,
    local_type_refs: DetMap<LocalId, LocalTypeRef>,
    blocks: Vec<BasicBlock>,
}

impl<'a> JavaLowerer<'a> {
    fn alloc_local(&mut self, name: Option<&str>) -> LocalId {
        let id = LocalId(self.next_local);
        self.next_local += 1;
        if let Some(n) = name {
            self.locals.insert(n.to_string(), id);
        }
        id
    }

    fn alloc_anchor(&mut self, node: Node<'_>, norm_token: impl Into<String>) -> AnchorOrdinal {
        let anc = AnchorOrdinal(self.next_anchor);
        self.next_anchor += 1;
        self.spans
            .insert_with_token(self.cid, anc, span_of(node), norm_token);
        anc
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

    fn push_stmt(&mut self, bid: BlockId, stmt: FlowStmt) {
        if let Some(b) = self.blocks.iter_mut().find(|b| b.id == bid) {
            b.statements.push(stmt);
        }
    }

    fn set_term(&mut self, bid: BlockId, term: Terminator) {
        if let Some(b) = self.blocks.iter_mut().find(|b| b.id == bid) {
            b.terminator = term;
        }
    }

    fn lower_block(&mut self, node: Node<'_>, mut cur_bb: BlockId) -> BlockId {
        let mut c = node.walk();
        for ch in node.children(&mut c) {
            cur_bb = self.lower_stmt(ch, cur_bb);
        }
        cur_bb
    }

    fn lower_stmt(&mut self, node: Node<'_>, cur_bb: BlockId) -> BlockId {
        match node.kind() {
            "block" | "constructor_body" => self.lower_block(node, cur_bb),
            "local_variable_declaration" => {
                let declared_ty = node
                    .child_by_field_name("type")
                    .map(|t| {
                        text_of(t, self.src)
                            .split('<')
                            .next()
                            .unwrap_or("")
                            .trim()
                            .to_string()
                    })
                    .unwrap_or_default();
                let mut c = node.walk();
                for ch in node.children(&mut c) {
                    if ch.kind() == "variable_declarator"
                        && let Some(name_node) = ch.child_by_field_name("name")
                    {
                        let var_name = text_of(name_node, self.src);
                        let local = self.alloc_local(Some(var_name));
                        if !declared_ty.is_empty() && declared_ty != "var" {
                            let resolved = self
                                .imports
                                .explicit_imports
                                .get(&declared_ty)
                                .cloned()
                                .unwrap_or_else(|| declared_ty.clone());
                            self.local_types.insert(local, resolved);
                        }
                        if let Some(init) = ch.child_by_field_name("value") {
                            let op = self.lower_expr(init, cur_bb);
                            // Infer `var` concrete type from `new Foo(...)`.
                            if declared_ty == "var"
                                && init.kind() == "object_creation_expression"
                                && let Some(ty_node) = init.child_by_field_name("type")
                            {
                                let ty = text_of(ty_node, self.src)
                                    .split('<')
                                    .next()
                                    .unwrap_or("")
                                    .trim()
                                    .to_string();
                                self.local_types.insert(local, ty);
                            }
                            self.push_stmt(
                                cur_bb,
                                FlowStmt::Assign {
                                    dst: Place::local(local),
                                    src: op,
                                },
                            );
                        }
                    }
                }
                cur_bb
            }
            "expression_statement" => {
                if let Some(expr) = node.named_child(0) {
                    let _ = self.lower_expr(expr, cur_bb);
                }
                cur_bb
            }
            "return_statement" => {
                let ret_place = node.named_child(0).map(|expr| {
                    let op = self.lower_expr(expr, cur_bb);
                    match op {
                        Operand::Place(p) => p,
                        Operand::Constant(c) => {
                            let tmp = self.alloc_local(None);
                            self.push_stmt(
                                cur_bb,
                                FlowStmt::Assign {
                                    dst: Place::local(tmp),
                                    src: Operand::Constant(c),
                                },
                            );
                            Place::local(tmp)
                        }
                    }
                });
                self.set_term(cur_bb, Terminator::Return { value: ret_place });
                cur_bb
            }
            "if_statement" => {
                let mut polarity = GuardPolarity::Positive;
                let mut guard = GuardKind::Unknown;
                let mut guarded_place = Place::local(LocalId(0));

                if let Some(mut cond_node) = node.child_by_field_name("condition") {
                    loop {
                        match cond_node.kind() {
                            "parenthesized_expression" => {
                                if let Some(inner) = cond_node.named_child(0) {
                                    cond_node = inner;
                                } else {
                                    break;
                                }
                            }
                            "unary_expression" => {
                                let raw = text_of(cond_node, self.src).trim();
                                if raw.starts_with('!')
                                    && let Some(inner) = cond_node.named_child(0)
                                {
                                    polarity = match polarity {
                                        GuardPolarity::Positive => GuardPolarity::Negative,
                                        GuardPolarity::Negative => GuardPolarity::Positive,
                                    };
                                    cond_node = inner;
                                } else {
                                    break;
                                }
                            }
                            _ => break,
                        }
                    }
                    let cond_text = text_of(cond_node, self.src);
                    let cond_lower = cond_text.to_ascii_lowercase();
                    if cond_lower.contains("allowlist")
                        || cond_lower.contains("whitelist")
                        || cond_text.contains("startsWith")
                        || cond_text.contains("matches(")
                        || cond_lower.contains("isallowed")
                        || cond_lower.contains("isvalid")
                    {
                        guard = GuardKind::Allowlist;
                        if cond_node.kind() == "method_invocation" {
                            let args =
                                self.lower_args(cond_node.child_by_field_name("arguments"), cur_bb);
                            if let Some(Operand::Place(p)) =
                                args.into_iter().find(|a| matches!(a, Operand::Place(_)))
                            {
                                guarded_place = p;
                            } else if let Some(obj) = cond_node.child_by_field_name("object")
                                && let Operand::Place(p) = self.lower_expr(obj, cur_bb)
                            {
                                guarded_place = p;
                            } else if let Some(loc) =
                                find_first_known_local(cond_text, &self.locals)
                            {
                                guarded_place = Place::local(loc);
                            }
                        } else if let Some(loc) = find_first_known_local(cond_text, &self.locals) {
                            guarded_place = Place::local(loc);
                        }
                    } else if let Some(loc) = find_first_known_local(cond_text, &self.locals) {
                        guarded_place = Place::local(loc);
                    }
                }

                let then_bb = self.alloc_block();
                let else_bb = self.alloc_block();
                let join_bb = self.alloc_block();

                self.set_term(
                    cur_bb,
                    Terminator::Branch {
                        place: guarded_place,
                        guard,
                        polarity,
                        true_block: then_bb,
                        false_block: else_bb,
                    },
                );

                if let Some(cons) = node.child_by_field_name("consequence") {
                    let end_then = self.lower_stmt(cons, then_bb);
                    if !is_return_term(&self.blocks, end_then) {
                        self.set_term(end_then, Terminator::Goto { target: join_bb });
                    }
                } else {
                    self.set_term(then_bb, Terminator::Goto { target: join_bb });
                }

                if let Some(alt) = node.child_by_field_name("alternative") {
                    let end_else = self.lower_stmt(alt, else_bb);
                    if !is_return_term(&self.blocks, end_else) {
                        self.set_term(end_else, Terminator::Goto { target: join_bb });
                    }
                } else {
                    self.set_term(else_bb, Terminator::Goto { target: join_bb });
                }

                join_bb
            }
            "try_statement" | "try_with_resources_statement" => {
                let mut cur = cur_bb;
                if let Some(body) = node.child_by_field_name("body") {
                    cur = self.lower_stmt(body, cur);
                }
                cur
            }
            _ => cur_bb,
        }
    }

    fn lower_expr(&mut self, node: Node<'_>, cur_bb: BlockId) -> Operand {
        match node.kind() {
            "identifier" => {
                let name = text_of(node, self.src);
                if let Some(&loc) = self.locals.get(name) {
                    Operand::Place(Place::local(loc))
                } else {
                    Operand::Constant(name.to_string())
                }
            }
            "string_literal" | "decimal_integer_literal" | "true" | "false" | "null_literal" => {
                Operand::Constant(text_of(node, self.src).to_string())
            }
            "parenthesized_expression" => node
                .named_child(0)
                .map(|c| self.lower_expr(c, cur_bb))
                .unwrap_or_else(|| Operand::Constant(String::new())),
            "assignment_expression" => {
                let rhs = node
                    .child_by_field_name("right")
                    .map(|r| self.lower_expr(r, cur_bb))
                    .unwrap_or_else(|| Operand::Constant(String::new()));
                if let Some(lhs) = node.child_by_field_name("left") {
                    if lhs.kind() == "field_access"
                        && let (Some(obj), Some(field)) = (
                            lhs.child_by_field_name("object"),
                            lhs.child_by_field_name("field"),
                        )
                        && let Operand::Place(base_p) = self.lower_expr(obj, cur_bb)
                    {
                        let src_p = match &rhs {
                            Operand::Place(p) => p.clone(),
                            Operand::Constant(_) => {
                                let tmp = self.alloc_local(None);
                                self.push_stmt(
                                    cur_bb,
                                    FlowStmt::Assign {
                                        dst: Place::local(tmp),
                                        src: rhs.clone(),
                                    },
                                );
                                Place::local(tmp)
                            }
                        };
                        self.push_stmt(
                            cur_bb,
                            FlowStmt::StoreField {
                                base: base_p,
                                projection: Projection::Field(text_of(field, self.src).to_string()),
                                src: src_p,
                            },
                        );
                        return rhs;
                    }
                    let lhs_name = text_of(lhs, self.src);
                    if let Some(&loc) = self.locals.get(lhs_name) {
                        self.push_stmt(
                            cur_bb,
                            FlowStmt::Assign {
                                dst: Place::local(loc),
                                src: rhs.clone(),
                            },
                        );
                        return Operand::Place(Place::local(loc));
                    }
                }
                rhs
            }
            "binary_expression" => {
                let mut parts = Vec::new();
                if let Some(l) = node.child_by_field_name("left") {
                    parts.push(self.lower_expr(l, cur_bb));
                }
                if let Some(r) = node.child_by_field_name("right") {
                    parts.push(self.lower_expr(r, cur_bb));
                }
                let tmp = self.alloc_local(None);
                self.push_stmt(cur_bb, FlowStmt::Concat { dst: tmp, parts });
                Operand::Place(Place::local(tmp))
            }
            "field_access" => {
                let base = node
                    .child_by_field_name("object")
                    .map(|o| self.lower_expr(o, cur_bb));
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
                    self.push_stmt(
                        cur_bb,
                        FlowStmt::Project {
                            dst: Place::local(dst),
                            base: p,
                            projection: Projection::Field(field.to_string()),
                        },
                    );
                    Operand::Place(Place::local(dst))
                } else {
                    Operand::Constant(text_of(node, self.src).to_string())
                }
            }
            "object_creation_expression" => {
                let ty = node
                    .child_by_field_name("type")
                    .map(|t| text_of(t, self.src))
                    .unwrap_or("");
                let raw_ty = ty.split('<').next().unwrap_or("").trim();
                let resolved_ty = if raw_ty.contains('.') {
                    raw_ty.to_string()
                } else if let Some(imp) = self.imports.explicit_imports.get(raw_ty) {
                    imp.clone()
                } else if self.imports.wildcard_imports.is_empty()
                    && let Some(pkg) = self.imports.package_or_module.as_deref()
                {
                    format!("{pkg}.{raw_ty}")
                } else {
                    raw_ty.to_string()
                };
                let simple_ty = resolved_ty.rsplit('.').next().unwrap_or(&resolved_ty);
                let args = self.lower_args(node.child_by_field_name("arguments"), cur_bb);
                let tmp = self.alloc_local(None);
                if !resolved_ty.is_empty() {
                    self.local_types.insert(tmp, resolved_ty.clone());
                }

                let mut matched_sinks = Vec::new();
                let mut seen_sinks = DetSet::new();
                for query_ty in [raw_ty, simple_ty] {
                    if query_ty.is_empty() {
                        continue;
                    }
                    for sink in self.models.match_constructor_sinks(query_ty) {
                        if seen_sinks.insert((sink.model_id, sink.arg_slot)) {
                            matched_sinks.push(sink);
                        }
                    }
                }
                for sink in matched_sinks {
                    if let Some(Operand::Place(p)) = args.get(sink.arg_slot as usize) {
                        let anc = self.alloc_anchor(node, format!("new {raw_ty}"));
                        self.push_stmt(
                            cur_bb,
                            FlowStmt::SinkAnchor {
                                place: p.clone(),
                                model_id: sink.model_id,
                                arg_slot: sink.arg_slot,
                                anchor: anc,
                                receiver_local: None,
                                expected_receiver_types: Vec::new(),
                                exact_place: sink.exact_place,
                            },
                        );
                    }
                }

                // Emit a constructor call edge so package-qualified and imported
                // constructors (`new com.acme.Dao(arg)`) participate in cross-file
                // summary propagation and witness traces (`ADR-003`, `ADR-004`).
                if !resolved_ty.is_empty() && !simple_ty.is_empty() {
                    let ctor_target = format!("{resolved_ty}.{simple_ty}");
                    let anc = self.alloc_anchor(
                        node,
                        format!("new {ctor_target}/{arity}", arity = args.len()),
                    );
                    self.push_stmt(
                        cur_bb,
                        FlowStmt::CallStatic {
                            dst: None,
                            target: ctor_target,
                            args: args.clone(),
                            anchor: anc,
                        },
                    );
                }

                if !args.is_empty() {
                    self.push_stmt(
                        cur_bb,
                        FlowStmt::Concat {
                            dst: tmp,
                            parts: args,
                        },
                    );
                }
                Operand::Place(Place::local(tmp))
            }
            "lambda_expression" => self.lower_lambda(node, cur_bb),
            "method_invocation" => self.lower_method_invocation(node, cur_bb),
            _ => Operand::Constant(text_of(node, self.src).to_string()),
        }
    }

    fn lower_lambda(&mut self, node: Node<'_>, cur_bb: BlockId) -> Operand {
        let closure_idx = self.next_closure;
        self.next_closure += 1;
        let child_qname = format!("{}$lambda{closure_idx}", self.qname);

        let mut explicit_params = Vec::new();
        if let Some(params) = node.child_by_field_name("parameters") {
            if params.kind() == "identifier" {
                explicit_params.push(text_of(params, self.src).trim().to_string());
            } else {
                let mut c = params.walk();
                for ch in params.named_children(&mut c) {
                    let pname = ch
                        .child_by_field_name("name")
                        .map(|n| text_of(n, self.src).trim().to_string())
                        .unwrap_or_else(|| text_of(ch, self.src).trim().to_string());
                    if !pname.is_empty() {
                        explicit_params.push(pname);
                    }
                }
            }
        }
        let explicit_names: DetSet<String> = explicit_params.iter().cloned().collect();
        let mut body_idents = DetSet::new();
        if let Some(b) = node.child_by_field_name("body") {
            let mut stack = vec![b];
            while let Some(n) = stack.pop() {
                if n.kind() == "identifier" {
                    body_idents.insert(text_of(n, self.src));
                } else if n.named_child_count() > 0 {
                    let mut c = n.walk();
                    for ch in n.named_children(&mut c) {
                        stack.push(ch);
                    }
                }
            }
        }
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

        let mut child_lowerer = JavaLowerer {
            src: self.src,
            path: self.path,
            qname: child_qname.clone(),
            cid: child_cid,
            imports: self.imports,
            models: self.models,
            spans: self.spans,
            child_callables: Vec::new(),
            next_closure: 0,
            next_local: 0,
            next_anchor: 0,
            next_block: 0,
            locals: DetMap::new(),
            local_types: DetMap::new(),
            local_type_refs: DetMap::new(),
            blocks: Vec::new(),
        };

        let entry_bb = child_lowerer.alloc_block();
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

        let mut end_bb = entry_bb;
        let mut tail_val = None;
        if let Some(body) = node.child_by_field_name("body") {
            if body.kind() == "block" {
                end_bb = child_lowerer.lower_stmt(body, entry_bb);
            } else if let Operand::Place(p) = child_lowerer.lower_expr(body, entry_bb) {
                tail_val = Some(p);
            }
        }
        if child_lowerer
            .blocks
            .iter()
            .find(|b| b.id == end_bb)
            .is_some_and(|b| matches!(b.terminator, Terminator::Unreachable))
        {
            child_lowerer.set_term(end_bb, Terminator::Return { value: tail_val });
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
        self.push_stmt(
            cur_bb,
            FlowStmt::ClosureMake {
                dst,
                callee: child_cid,
                captures,
                anchor,
            },
        );
        Operand::Place(Place::local(dst))
    }

    fn lower_args(&mut self, args_node: Option<Node<'_>>, cur_bb: BlockId) -> Vec<Operand> {
        let mut out = Vec::new();
        let Some(an) = args_node else { return out };
        let mut c = an.walk();
        for ch in an.named_children(&mut c) {
            out.push(self.lower_expr(ch, cur_bb));
        }
        out
    }

    fn lower_method_invocation(&mut self, node: Node<'_>, cur_bb: BlockId) -> Operand {
        let method = node
            .child_by_field_name("name")
            .map(|n| text_of(n, self.src))
            .unwrap_or("");
        let obj_node = node.child_by_field_name("object");
        let obj_text = obj_node.map(|o| text_of(o, self.src)).unwrap_or("");
        let full_call = if obj_text.is_empty() {
            method.to_string()
        } else {
            format!("{obj_text}.{method}")
        };
        // ANF receiver-first lowering (`ADR-015 §1.1`): always lower receiver once before matching.
        let recv_place = obj_node.and_then(|on| match self.lower_expr(on, cur_bb) {
            Operand::Place(p) => Some(p),
            Operand::Constant(_) => None,
        });
        let args = self.lower_args(node.child_by_field_name("arguments"), cur_bb);
        let dst = self.alloc_local(None);

        let recv_type_hint = recv_place
            .as_ref()
            .and_then(|rp| self.local_types.get(&rp.local).cloned());
        let models = self.models;
        let imports = self.imports;
        let emission = models.emit_call_models_with_imports(
            &full_call,
            obj_text,
            method,
            recv_place.as_ref(),
            recv_type_hint.as_deref(),
            Some(imports),
            &args,
            dst,
            |tok| self.alloc_anchor(node, tok),
        );
        if emission.matched_any() {
            for stmt in emission.statements {
                self.push_stmt(cur_bb, stmt);
            }
            return Operand::Place(Place::local(dst));
        }

        // StringBuilder.append language semantics
        if method == "append"
            && let Some(recv) = recv_place
        {
            let mut parts = vec![Operand::Place(recv.clone())];
            parts.extend(args);
            self.push_stmt(
                cur_bb,
                FlowStmt::Concat {
                    dst: recv.local,
                    parts,
                },
            );
            return Operand::Place(recv);
        }

        // JavaBean DTO fallback (`obj.setFoo(v)` / `obj.getFoo()`, `ADR-003 §3.1`)
        if let Some(recv_place) = recv_place {
            if let Some(field_suffix) = method.strip_prefix("set")
                && !field_suffix.is_empty()
                && args.len() == 1
                && let Operand::Place(val_place) = &args[0]
                && !self.local_types.contains_key(&recv_place.local)
            {
                let field = decapitalize(field_suffix);
                self.push_stmt(
                    cur_bb,
                    FlowStmt::StoreField {
                        base: recv_place,
                        projection: Projection::Field(field),
                        src: val_place.clone(),
                    },
                );
                return Operand::Place(Place::local(dst));
            }

            let anc = self.alloc_anchor(node, format!("{method}/{arity}", arity = args.len()));
            let type_hint = self.local_types.get(&recv_place.local).cloned();
            self.push_stmt(
                cur_bb,
                FlowStmt::CallVirtual {
                    dst: Some(Place::local(dst)),
                    receiver: recv_place,
                    receiver_type_hint: type_hint,
                    method: method.to_string(),
                    arity: u16::try_from(args.len()).unwrap_or(u16::MAX),
                    args,
                    anchor: anc,
                },
            );
            return Operand::Place(Place::local(dst));
        }

        // 6. Static / same-class call
        let target = if obj_text.is_empty() {
            self.imports
                .explicit_imports
                .get(method)
                .cloned()
                .unwrap_or_else(|| method.to_string())
        } else if obj_text.contains('.') {
            format!("{obj_text}.{method}")
        } else if let Some(resolved_obj) = self.imports.explicit_imports.get(obj_text) {
            format!("{resolved_obj}.{method}")
        } else if obj_text.starts_with(|c: char| c.is_ascii_uppercase())
            && self.imports.wildcard_imports.is_empty()
            && let Some(pkg) = self.imports.package_or_module.as_deref()
        {
            format!("{pkg}.{obj_text}.{method}")
        } else {
            format!("{obj_text}.{method}")
        };
        let anc = self.alloc_anchor(node, format!("{target}/{arity}", arity = args.len()));
        self.push_stmt(
            cur_bb,
            FlowStmt::CallStatic {
                dst: Some(Place::local(dst)),
                target,
                args,
                anchor: anc,
            },
        );
        Operand::Place(Place::local(dst))
    }
}

fn decapitalize(s: &str) -> String {
    let mut chars = s.chars();
    match chars.next() {
        Some(first) => first.to_lowercase().collect::<String>() + chars.as_str(),
        None => String::new(),
    }
}

fn is_return_term(blocks: &[BasicBlock], bid: BlockId) -> bool {
    blocks
        .iter()
        .find(|b| b.id == bid)
        .is_some_and(|b| matches!(b.terminator, Terminator::Return { .. }))
}

fn find_first_known_local(text: &str, locals: &DetMap<String, LocalId>) -> Option<LocalId> {
    for (name, &id) in locals {
        if text.contains(name.as_str()) {
            return Some(id);
        }
    }
    None
}

#[allow(clippy::too_many_arguments)]
fn extract_java_method(
    node: Node<'_>,
    src: &str,
    path: &RepoPath,
    owner_qname: &str,
    class_annotations: &[String],
    field_types: &DetMap<String, String>,
    models: &LanguageTaintModels,
    facts: &mut UnitFacts,
) {
    let Some(name_node) = node.child_by_field_name("name") else {
        return;
    };
    let method_name = text_of(name_node, src);
    let method_annotations = collect_annotations(node, src);
    let mut combined_scope_anns: Vec<String> = class_annotations.to_vec();
    combined_scope_anns.extend(method_annotations.iter().cloned());

    let mut raw_params = Vec::new();
    if let Some(params_node) = node.child_by_field_name("parameters") {
        let mut pc = params_node.walk();
        for ch in params_node.children(&mut pc) {
            if ch.kind() == "formal_parameter" || ch.kind() == "spread_parameter" {
                let pname = ch
                    .child_by_field_name("name")
                    .map(|n| text_of(n, src).to_string())
                    .unwrap_or_default();
                let ptype = ch
                    .child_by_field_name("type")
                    .map(|t| {
                        text_of(t, src)
                            .split('<')
                            .next()
                            .unwrap_or("")
                            .trim()
                            .to_string()
                    })
                    .unwrap_or_default();
                let p_ann = collect_annotations(ch, src);
                let matched = models.match_param_sources(
                    &combined_scope_anns,
                    &p_ann,
                    &ptype,
                    text_of(ch, src),
                );
                if !pname.is_empty() {
                    raw_params.push((pname, ptype, matched, ch));
                }
            }
        }
    }

    let qname = format!("{owner_qname}.{method_name}");
    let return_type = node
        .child_by_field_name("type")
        .map(|t| {
            text_of(t, src)
                .split('<')
                .next()
                .unwrap_or("")
                .trim()
                .to_string()
        })
        .filter(|s| !s.is_empty());
    let arity = u16::try_from(raw_params.len()).unwrap_or(u16::MAX);
    let cid = CallableId::new(path, &qname, arity);

    let imports_snapshot = facts.imports.clone();
    let mut lowerer = JavaLowerer {
        src,
        path,
        qname: qname.clone(),
        cid,
        imports: &imports_snapshot,
        models,
        spans: &mut facts.spans,
        child_callables: Vec::new(),
        next_closure: 0,
        next_local: 0,
        next_anchor: 0,
        next_block: 0,
        locals: DetMap::new(),
        local_types: DetMap::new(),
        local_type_refs: DetMap::new(),
        blocks: Vec::new(),
    };

    let this_local = lowerer.alloc_local(Some("this"));
    lowerer
        .local_types
        .insert(this_local, owner_qname.to_string());

    // Bind class fields into local scope with their declared/DI types!
    for (fname, ftype) in field_types {
        let floc = lowerer.alloc_local(Some(fname));
        lowerer.local_types.insert(floc, ftype.clone());
    }

    let entry_bb = lowerer.alloc_block();
    let mut param_locals = Vec::with_capacity(raw_params.len());
    for (pname, ptype, matched_sources, pnode) in raw_params {
        let ploc = lowerer.alloc_local(Some(&pname));
        if !ptype.is_empty() {
            let resolved = imports_snapshot
                .explicit_imports
                .get(&ptype)
                .cloned()
                .unwrap_or(ptype);
            lowerer.local_types.insert(ploc, resolved);
        }
        param_locals.push(ploc);
        for (model_id, label_bits) in matched_sources {
            let anc = lowerer.alloc_anchor(pnode, format!("param:{pname}"));
            lowerer.push_stmt(
                entry_bb,
                FlowStmt::SourceAnchor {
                    place: Place::local(ploc),
                    model_id,
                    label_bits,
                    anchor: anc,
                },
            );
        }
    }

    if let Some(body) = node.child_by_field_name("body") {
        let end_bb = lowerer.lower_stmt(body, entry_bb);
        if lowerer
            .blocks
            .iter()
            .find(|b| b.id == end_bb)
            .is_some_and(|b| matches!(b.terminator, Terminator::Unreachable))
        {
            lowerer.set_term(end_bb, Terminator::Return { value: None });
        }
    } else if class_annotations.iter().any(|a| a == "Mapper")
        && let Some(&first_param) = param_locals.first()
    {
        // MapStruct `@Mapper` interface method: synthesize DTO param0 -> return transfer (`ADR-003 §3.1`)!
        lowerer.set_term(
            entry_bb,
            Terminator::Return {
                value: Some(Place::local(first_param)),
            },
        );
    }

    let child_callables = lowerer.child_callables;
    let ir = CallableIr {
        qualified_name: qname.clone(),
        receiver_local: Some(this_local),
        params: param_locals,
        local_types: lowerer.local_types,
        local_type_refs: lowerer.local_type_refs,
        blocks: lowerer.blocks,
    };

    facts.declarations.push(SymbolDecl {
        id: SymbolId::new(path, &qname),
        qualified_name: qname,
        simple_name: method_name.to_string(),
        kind: SymbolKind::Method,
        super_types: Vec::new(),
        annotations: method_annotations,
        callable_id: Some(cid),
        arity: Some(arity),
        field_types: DetMap::new(),
        return_type,
        interface_methods: Vec::new(),
    });
    facts.callables.insert(cid, ir);
    for (ccid, cir) in child_callables {
        facts.callables.insert(ccid, cir);
    }
}

/// Enterprise Java XML companion (`ADR-003 §3.1`):
/// - Spring `<bean id="..." class="..."/>` DI bindings
/// - MyBatis `Mapper.xml` (`<mapper namespace="...">` with `${param}` SQLi sink vs safe `#{param}`)
fn extract_java_xml_companion(input: &ExtractionInput<'_>) -> UnitFacts {
    let src = input.normalized_source;
    let mut facts = UnitFacts {
        file_id: FileId::from_path(input.path),
        path: input.path.clone(),
        language: LanguageId::Java,
        content_digest: ContentDigest::hash("fouine.src.v1", &[src.as_bytes()]),
        declarations: Vec::new(),
        imports: ImportScope::default(),
        callables: DetMap::new(),
        resources: Vec::new(),
        suppressions: Vec::new(),
        invalid_suppression_lines: Vec::new(),
        ast_findings: Vec::new(),
        spans: SpanTable::default(),
        skipped: None,
        boundary_notices: Vec::new(),
    };

    // 1. Spring `<bean id="..." class="..."/>`
    let mut pos = 0usize;
    while let Some(rel) = src[pos..].find("<bean ") {
        let start = pos + rel;
        let end = src[start..]
            .find('>')
            .map(|e| start + e + 1)
            .unwrap_or(src.len());
        let tag = &src[start..end];
        if let Some(cls) = xml_attr(tag, "class") {
            let id = xml_attr(tag, "id").unwrap_or_else(|| cls.clone());
            facts.declarations.push(SymbolDecl {
                id: SymbolId::new(input.path, &cls),
                qualified_name: cls.clone(),
                simple_name: id,
                kind: SymbolKind::Bean,
                super_types: Vec::new(),
                annotations: vec!["Bean".into()],
                callable_id: None,
                arity: None,
                field_types: DetMap::new(),
                return_type: None,
                interface_methods: Vec::new(),
            });
        }
        pos = end;
    }

    // 1b. Classic Jakarta/JEE `web.xml` `<servlet-class>` declarations (`ADR-003 §3.1`)
    let mut spos = 0usize;
    while let Some(rel) = src[spos..].find("<servlet-class>") {
        let start = spos + rel + "<servlet-class>".len();
        let Some(end_rel) = src[start..].find("</servlet-class>") else {
            break;
        };
        let cls = src[start..start + end_rel].trim();
        if !cls.is_empty() {
            facts.declarations.push(SymbolDecl {
                id: SymbolId::new(input.path, cls),
                qualified_name: cls.to_string(),
                simple_name: cls.rsplit('.').next().unwrap_or(cls).to_string(),
                kind: SymbolKind::Bean,
                super_types: Vec::new(),
                annotations: vec!["RestController".into(), "Servlet".into()],
                callable_id: None,
                arity: None,
                field_types: DetMap::new(),
                return_type: None,
                interface_methods: Vec::new(),
            });
        }
        spos = start + end_rel + "</servlet-class>".len();
    }

    // 2. MyBatis `<mapper namespace="com.acme.UserMapper">`
    if let Some(ns_pos) = src.find("<mapper")
        && let Some(tag_end) = src[ns_pos..].find('>')
        && let Some(namespace) = xml_attr(&src[ns_pos..ns_pos + tag_end + 1], "namespace")
    {
        for stmt_tag in ["select", "update", "delete", "insert"] {
            let open_pat = format!("<{stmt_tag} ");
            let close_pat = format!("</{stmt_tag}>");
            let mut cursor = 0usize;
            while let Some(rel) = src[cursor..].find(&open_pat) {
                let start = cursor + rel;
                let Some(head_end_rel) = src[start..].find('>') else {
                    break;
                };
                let head = &src[start..start + head_end_rel + 1];
                let body_start = start + head_end_rel + 1;
                let body_end = src[body_start..]
                    .find(&close_pat)
                    .map(|e| body_start + e)
                    .unwrap_or(src.len());
                let body = &src[body_start..body_end];

                let mybatis_sinks = input
                    .taint_models
                    .unwrap_or(&EMPTY_MODELS)
                    .mybatis_interpolation_sinks();
                if let Some(method_id) = xml_attr(head, "id")
                    && let Some(interp_rel) = body.find("${")
                    && !mybatis_sinks.is_empty()
                {
                    let qname = format!("{namespace}.{method_id}");
                    let cid = CallableId::new(input.path, &qname, 1);
                    let interp_byte = body_start + interp_rel;
                    let interp_end = body[interp_rel..]
                        .find('}')
                        .map(|e| interp_byte + e + 1)
                        .unwrap_or(interp_byte + 2);
                    let mut stmts = Vec::with_capacity(mybatis_sinks.len());
                    for (idx, sink_id) in mybatis_sinks.into_iter().enumerate() {
                        let anc = AnchorOrdinal(idx as u32);
                        facts.spans.insert_with_token(
                            cid,
                            anc,
                            SourceSpan::new(interp_byte as u32, interp_end as u32),
                            format!("mybatis:${{{method_id}}}"),
                        );
                        stmts.push(FlowStmt::SinkAnchor {
                            place: Place::local(LocalId(0)),
                            model_id: sink_id,
                            arg_slot: 0,
                            anchor: anc,
                            receiver_local: None,
                            expected_receiver_types: Vec::new(),
                            exact_place: false,
                        });
                    }
                    facts.callables.insert(
                        cid,
                        CallableIr {
                            qualified_name: qname.clone(),
                            receiver_local: None,
                            params: vec![LocalId(0)],
                            local_types: DetMap::new(),
                            local_type_refs: DetMap::new(),
                            blocks: vec![BasicBlock {
                                id: BlockId(0),
                                statements: stmts,
                                terminator: Terminator::Return { value: None },
                            }],
                        },
                    );
                    facts.declarations.push(SymbolDecl {
                        id: SymbolId::new(input.path, &qname),
                        qualified_name: qname,
                        simple_name: method_id,
                        kind: SymbolKind::Method,
                        super_types: Vec::new(),
                        annotations: vec!["MyBatisMapper".into()],
                        callable_id: Some(cid),
                        arity: Some(1),
                        field_types: DetMap::new(),
                        return_type: None,
                        interface_methods: Vec::new(),
                    });
                }
                cursor = body_end + close_pat.len().min(src.len().saturating_sub(body_end));
            }
        }
    }

    facts
}

fn xml_attr(tag: &str, attr: &str) -> Option<String> {
    let pat = format!("{attr}=\"");
    let start = tag.find(&pat)? + pat.len();
    let end = tag[start..].find('"')?;
    Some(tag[start..start + end].to_string())
}
