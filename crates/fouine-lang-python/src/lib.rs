#![forbid(unsafe_code)]

use tree_sitter::{Node, Parser};

use fouine_core::{
    AnchorOrdinal, BlockId, CallableId, ContentDigest, DetMap, FileId, LocalId, RepoPath,
    SkipReason, SuppressionPolicy, SymbolId, extract_suppressions,
};
use fouine_ir::{
    BasicBlock, CallableIr, ExtractionInput, FlowStmt, GuardKind, ImportScope, LanguageFrontend,
    LanguageId, LanguageTaintModels, Operand, Place, SourceSpan, SpanTable, SymbolDecl, SymbolKind,
    Terminator, UnitFacts,
};

static EMPTY_MODELS: LanguageTaintModels = LanguageTaintModels {
    param_sources: Vec::new(),
    expr_sources: Vec::new(),
    sanitizers: Vec::new(),
    propagators: Vec::new(),
    sinks: Vec::new(),
};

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
                if let Some(body) = ch.child_by_field_name("body") {
                    walk_py(body, src, path, &format!("{owner}.{cname}"), models, facts);
                }
            }
            _ => {}
        }
    }
}

struct PyLowerer<'a> {
    src: &'a str,
    cid: CallableId,
    models: &'a LanguageTaintModels,
    spans: &'a mut SpanTable,
    next_local: u32,
    next_anchor: u32,
    next_block: u32,
    locals: DetMap<String, LocalId>,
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
                        let op = self.lower_expr(r);
                        let vname = text_of(l, self.src);
                        let loc = match self.locals.get(vname).copied() {
                            Some(l) => l,
                            None => self.alloc_local(Some(vname)),
                        };
                        self.push_stmt(FlowStmt::Assign {
                            dst: Place::local(loc),
                            src: op,
                        });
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
                    || cond_text.contains("ALLOWLIST")
                    || cond_text.contains("whitelist")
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
            "call" => {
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
                let (recv_text, method_name) =
                    func_text.rsplit_once('.').unwrap_or(("", func_text));

                // 1. Data-driven Sources
                let matched_sources =
                    self.models
                        .match_call_sources(func_text, recv_text, method_name);
                if !matched_sources.is_empty() {
                    for (model_id, label_bits) in matched_sources {
                        let anc = self.alloc_anchor(node, func_text);
                        self.push_stmt(FlowStmt::SourceAnchor {
                            place: Place::local(dst),
                            model_id,
                            label_bits,
                            anchor: anc,
                        });
                    }
                    return Operand::Place(Place::local(dst));
                }

                // 2. Data-driven Sanitizers
                let matched_sans =
                    self.models
                        .match_call_sanitizers(func_text, recv_text, method_name);
                if !matched_sans.is_empty()
                    && let Some(Operand::Place(p)) = args.first()
                {
                    self.push_stmt(FlowStmt::Assign {
                        dst: Place::local(dst),
                        src: Operand::Place(p.clone()),
                    });
                    for (san_id, san_bits) in matched_sans {
                        let anc = self.alloc_anchor(node, func_text);
                        self.push_stmt(FlowStmt::SanitizerAnchor {
                            place: Place::local(dst),
                            model_id: san_id,
                            sanitizer_bits: san_bits,
                            exact: true,
                            anchor: anc,
                        });
                    }
                    return Operand::Place(Place::local(dst));
                }

                // 3. Data-driven Propagators
                let matched_props = self.models.match_call_propagators(func_text, method_name);
                if !matched_props.is_empty()
                    && let Some(Operand::Place(p)) = args.first()
                {
                    for (prop_id, _) in matched_props {
                        let anc = self.alloc_anchor(node, func_text);
                        self.push_stmt(FlowStmt::PropagatorAnchor {
                            src: p.clone(),
                            dst: Place::local(dst),
                            model_id: prop_id,
                            anchor: anc,
                        });
                    }
                    return Operand::Place(Place::local(dst));
                }

                // 4. Data-driven Sinks
                let matched_sinks = self.models.match_call_sinks(func_text, method_name);
                if !matched_sinks.is_empty() {
                    for sink in matched_sinks {
                        if let Some(Operand::Place(p)) = args.get(sink.arg_slot as usize) {
                            let anc = self.alloc_anchor(node, func_text);
                            self.push_stmt(FlowStmt::SinkAnchor {
                                place: p.clone(),
                                model_id: sink.model_id,
                                arg_slot: sink.arg_slot,
                                anchor: anc,
                            });
                        }
                    }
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

    let mut param_names = Vec::new();
    if let Some(params) = node.child_by_field_name("parameters") {
        let mut c = params.walk();
        for ch in params.named_children(&mut c) {
            let p = text_of(ch, src)
                .split(':')
                .next()
                .unwrap_or("")
                .split('=')
                .next()
                .unwrap_or("")
                .trim();
            if !p.is_empty() && p != "self" && p != "cls" {
                param_names.push(p.to_string());
            }
        }
    }

    let arity = u16::try_from(param_names.len()).unwrap_or(u16::MAX);
    let cid = CallableId::new(path, &qname, arity);
    let mut lowerer = PyLowerer {
        src,
        cid,
        models,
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
