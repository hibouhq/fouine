#![forbid(unsafe_code)]

use tree_sitter::{Node, Parser};

use fouine_core::{
    AnchorOrdinal, BlockId, CallableId, ContentDigest, DetMap, FileId, LocalId, RepoPath,
    SkipReason, SuppressionPolicy, SymbolId, extract_suppressions,
};
use fouine_ir::{
    BasicBlock, CallableIr, ExtractionInput, FlowStmt, GuardKind, ImportScope, LanguageFrontend,
    LanguageId, Operand, Place, SourceSpan, SpanTable, SymbolDecl, SymbolKind, Terminator,
    UnitFacts, models,
};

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
        let mut c = root.walk();
        for ch in root.children(&mut c) {
            if ch.kind() == "package_clause" {
                pkg = text_of(ch, src)
                    .trim_start_matches("package")
                    .trim()
                    .to_string();
                facts.imports.package_or_module = Some(pkg.clone());
            } else if ch.kind() == "function_declaration" || ch.kind() == "method_declaration" {
                extract_go_func(ch, src, input.path, &pkg, &mut facts);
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

struct GoLowerer<'a> {
    src: &'a str,
    cid: CallableId,
    spans: &'a mut SpanTable,
    next_local: u32,
    next_anchor: u32,
    next_block: u32,
    locals: DetMap<String, LocalId>,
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

    fn walk_stmt(&mut self, node: Node<'_>) {
        match node.kind() {
            "block" | "statement_list" => {
                let mut c = node.walk();
                for ch in node.children(&mut c) {
                    self.walk_stmt(ch);
                }
            }
            "short_var_declaration" | "assignment_statement" => {
                if let (Some(left), Some(right)) = (
                    node.child_by_field_name("left"),
                    node.child_by_field_name("right"),
                ) {
                    let mut lc = left.walk();
                    let lhs_names: Vec<String> = left
                        .named_children(&mut lc)
                        .map(|n| text_of(n, self.src).to_string())
                        .collect();
                    let mut rc = right.walk();
                    let rhs_ops: Vec<Operand> = right
                        .named_children(&mut rc)
                        .map(|n| self.lower_expr(n))
                        .collect();
                    for (i, name) in lhs_names.into_iter().enumerate() {
                        if name == "_" {
                            continue;
                        }
                        let loc = match self.locals.get(&name).copied() {
                            Some(l) => l,
                            None => self.alloc_local(Some(&name)),
                        };
                        if let Some(op) = rhs_ops.get(i).or_else(|| rhs_ops.first()) {
                            self.push_stmt(FlowStmt::Assign {
                                dst: Place::local(loc),
                                src: op.clone(),
                            });
                        }
                    }
                }
            }
            "return_statement" => {
                let ret = node
                    .named_child(0)
                    .and_then(|list| list.named_child(0))
                    .and_then(|first| match self.lower_expr(first) {
                        Operand::Place(p) => Some(p),
                        Operand::Constant(_) => None,
                    });
                self.set_term(self.cur_bb, Terminator::Return { value: ret });
            }
            "if_statement" => {
                let cond_text = node
                    .child_by_field_name("condition")
                    .map(|c| text_of(c, self.src))
                    .unwrap_or("");
                let guarded_local = self
                    .locals
                    .iter()
                    .find(|(name, _)| cond_text.contains(name.as_str()))
                    .map(|(_, &l)| l)
                    .unwrap_or(LocalId(0));
                let guard = if cond_text.contains("allowlist")
                    || cond_text.contains("whitelist")
                    || cond_text.contains("HasPrefix")
                {
                    GuardKind::Allowlist
                } else {
                    GuardKind::Unknown
                };

                let entry_bb = self.cur_bb;
                let then_bb = self.alloc_block();
                let else_bb = self.alloc_block();
                let join_bb = self.alloc_block();

                self.set_term(
                    entry_bb,
                    Terminator::Branch {
                        place: Place::local(guarded_local),
                        guard,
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

    fn lower_expr(&mut self, node: Node<'_>) -> Operand {
        match node.kind() {
            "identifier" => {
                let name = text_of(node, self.src);
                self.locals
                    .get(name)
                    .map(|&l| Operand::Place(Place::local(l)))
                    .unwrap_or_else(|| Operand::Constant(name.to_string()))
            }
            "interpreted_string_literal" | "raw_string_literal" | "int_literal" => {
                Operand::Constant(text_of(node, self.src).to_string())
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
            "call_expression" => {
                let func_text = node
                    .child_by_field_name("function")
                    .map(|f| text_of(f, self.src))
                    .unwrap_or("");
                let mut args = Vec::new();
                if let Some(an) = node.child_by_field_name("arguments") {
                    let mut c = an.walk();
                    for ch in an.named_children(&mut c) {
                        args.push(self.lower_expr(ch));
                    }
                }
                let dst = self.alloc_local(None);

                // Sources
                if func_text.ends_with(".FormValue")
                    || func_text.ends_with("Query().Get")
                    || func_text.ends_with(".Header.Get")
                    || func_text.ends_with(".Query") && func_text.starts_with("c.")
                    || func_text.ends_with(".Param")
                {
                    let anc = self.alloc_anchor(node, func_text);
                    self.push_stmt(FlowStmt::SourceAnchor {
                        place: Place::local(dst),
                        model_id: models::SRC_HTTP_INPUT,
                        label_bits: 1,
                        anchor: anc,
                    });
                    return Operand::Place(Place::local(dst));
                }
                if func_text == "os.Getenv" {
                    let anc = self.alloc_anchor(node, "os.Getenv");
                    self.push_stmt(FlowStmt::SourceAnchor {
                        place: Place::local(dst),
                        model_id: models::SRC_ENV_OR_CLI,
                        label_bits: 1,
                        anchor: anc,
                    });
                    return Operand::Place(Place::local(dst));
                }

                // Sanitizers
                if func_text == "strconv.Atoi" || func_text == "strconv.ParseInt" {
                    if let Some(Operand::Place(p)) = args.first() {
                        self.push_stmt(FlowStmt::Assign {
                            dst: Place::local(dst),
                            src: Operand::Place(p.clone()),
                        });
                        let anc = self.alloc_anchor(node, func_text);
                        self.push_stmt(FlowStmt::SanitizerAnchor {
                            place: Place::local(dst),
                            model_id: models::SAN_INT_PARSE,
                            sanitizer_bits: models::SAN_BIT_INT_PARSE,
                            exact: true,
                            anchor: anc,
                        });
                        return Operand::Place(Place::local(dst));
                    }
                }
                if func_text == "filepath.Base" || func_text == "filepath.Clean" {
                    if let Some(Operand::Place(p)) = args.first() {
                        self.push_stmt(FlowStmt::Assign {
                            dst: Place::local(dst),
                            src: Operand::Place(p.clone()),
                        });
                        let anc = self.alloc_anchor(node, func_text);
                        self.push_stmt(FlowStmt::SanitizerAnchor {
                            place: Place::local(dst),
                            model_id: models::SAN_PATH_CLEAN,
                            sanitizer_bits: models::SAN_BIT_PATH_CLEAN,
                            exact: true,
                            anchor: anc,
                        });
                        return Operand::Place(Place::local(dst));
                    }
                }

                // Concatenation
                if func_text == "fmt.Sprintf" {
                    self.push_stmt(FlowStmt::Concat { dst, parts: args });
                    return Operand::Place(Place::local(dst));
                }

                // Sinks
                if (func_text.ends_with(".Query")
                    || func_text.ends_with(".Exec")
                    || func_text.ends_with(".QueryRow"))
                    && let Some(Operand::Place(p)) = args.first()
                {
                    let anc = self.alloc_anchor(node, format!("{func_text}(arg0)"));
                    self.push_stmt(FlowStmt::SinkAnchor {
                        place: p.clone(),
                        model_id: models::SINK_SQL_EXEC,
                        arg_slot: 0,
                        anchor: anc,
                    });
                    return Operand::Place(Place::local(dst));
                }
                if func_text == "exec.Command" || func_text == "exec.CommandContext" {
                    for (slot, arg) in args.iter().enumerate() {
                        if let Operand::Place(p) = arg {
                            let anc = self.alloc_anchor(node, "exec.Command");
                            self.push_stmt(FlowStmt::SinkAnchor {
                                place: p.clone(),
                                model_id: models::SINK_CMD_EXEC,
                                arg_slot: slot as u8,
                                anchor: anc,
                            });
                            break;
                        }
                    }
                    return Operand::Place(Place::local(dst));
                }
                if (func_text == "os.ReadFile" || func_text == "os.Open")
                    && let Some(Operand::Place(p)) = args.first()
                {
                    let anc = self.alloc_anchor(node, func_text);
                    self.push_stmt(FlowStmt::SinkAnchor {
                        place: p.clone(),
                        model_id: models::SINK_PATH_TRAVERSAL,
                        arg_slot: 0,
                        anchor: anc,
                    });
                    return Operand::Place(Place::local(dst));
                }

                let anc = self.alloc_anchor(node, format!("{func_text}/{}", args.len()));
                self.push_stmt(FlowStmt::CallStatic {
                    dst: Some(Place::local(dst)),
                    target: func_text.to_string(),
                    args,
                    anchor: anc,
                });
                Operand::Place(Place::local(dst))
            }
            _ => Operand::Constant(text_of(node, self.src).to_string()),
        }
    }
}

fn extract_go_func(node: Node<'_>, src: &str, path: &RepoPath, pkg: &str, facts: &mut UnitFacts) {
    let Some(name_node) = node.child_by_field_name("name") else {
        return;
    };
    let name = text_of(name_node, src);
    let qname = format!("{pkg}.{name}");

    let mut param_names = Vec::new();
    if let Some(params) = node.child_by_field_name("parameters") {
        let mut c = params.walk();
        for ch in params.named_children(&mut c) {
            if ch.kind() == "parameter_declaration" {
                let mut pc = ch.walk();
                for ident in ch.named_children(&mut pc) {
                    if ident.kind() == "identifier" {
                        param_names.push(text_of(ident, src).to_string());
                    }
                }
            }
        }
    }

    let arity = u16::try_from(param_names.len()).unwrap_or(u16::MAX);
    let cid = CallableId::new(path, &qname, arity);
    let mut lowerer = GoLowerer {
        src,
        cid,
        spans: &mut facts.spans,
        next_local: 0,
        next_anchor: 0,
        next_block: 1,
        locals: DetMap::new(),
        blocks: vec![BasicBlock {
            id: BlockId(0),
            statements: Vec::new(),
            terminator: Terminator::Unreachable,
        }],
        cur_bb: BlockId(0),
    };

    let param_locals: Vec<LocalId> = param_names
        .iter()
        .map(|p| lowerer.alloc_local(Some(p)))
        .collect();

    if let Some(body) = node.child_by_field_name("body") {
        lowerer.walk_stmt(body);
    }
    let final_bb = lowerer.cur_bb;
    if !lowerer.is_return_term(final_bb) {
        lowerer.set_term(final_bb, Terminator::Return { value: None });
    }

    facts.declarations.push(SymbolDecl {
        id: SymbolId::new(path, &qname),
        qualified_name: qname.clone(),
        simple_name: name.to_string(),
        kind: SymbolKind::Function,
        super_types: Vec::new(),
        annotations: Vec::new(),
        callable_id: Some(cid),
        arity: Some(arity),
    });

    facts.callables.insert(
        cid,
        CallableIr {
            qualified_name: qname,
            receiver_local: None,
            params: param_locals,
            local_types: DetMap::new(),
            blocks: lowerer.blocks,
        },
    );
}
