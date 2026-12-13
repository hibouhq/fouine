#![forbid(unsafe_code)]

use tree_sitter::{Node, Parser};

use fouine_core::{
    CallableId, ContentDigest, DetMap, DetSet, FileId, LocalId, RepoPath, SkipReason,
    SuppressionPolicy, SymbolId, extract_suppressions,
};
use fouine_ir::{
    CallableIr, CfgBuilder, ExtractionInput, FlowStmt, GuardKind, GuardPolarity, ImportScope,
    LanguageFrontend, LanguageId, LanguageTaintModels, LocalTypeRef, Operand, Place, Projection,
    SourceSpan, SpanTable, SymbolDecl, SymbolKind, Terminator, UnitFacts,
};

static EMPTY_MODELS: LanguageTaintModels = LanguageTaintModels::empty();

/// Tier-1 PHP `LanguageFrontend` (`ADR-015 P4`) built on shared `CfgBuilder` + `FlowIR`.
pub struct PhpFrontend;

pub fn tree_sitter_language() -> tree_sitter::Language {
    tree_sitter_php::LANGUAGE_PHP.into()
}

impl LanguageFrontend for PhpFrontend {
    fn language_id(&self) -> LanguageId {
        LanguageId::Php
    }

    fn grammar_version(&self) -> &'static str {
        "tree-sitter-php-0.23"
    }

    fn extensions(&self) -> &'static [&'static str] {
        &["php", "phtml"]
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
            .set_language(&tree_sitter_php::LANGUAGE_PHP.into())
            .expect("tree-sitter-php loads");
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
            language: LanguageId::Php,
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
            .trim_end_matches(".php")
            .replace('/', ".");
        facts.imports.package_or_module = Some(mod_name.clone());
        let models = input.taint_models.unwrap_or(&EMPTY_MODELS);

        let root = tree.root_node();
        walk_php_top(root, src, input.path, &mod_name, false, models, &mut facts);

        // Also lower top-level script statements (common in PHP endpoints outside functions/classes!).
        let script_owner = facts.imports.package_or_module.clone().unwrap_or(mod_name);
        extract_php_script_body(root, src, input.path, &script_owner, models, &mut facts);
        facts
    }
}

fn skipped_unit(input: &ExtractionInput<'_>, reason: SkipReason) -> UnitFacts {
    UnitFacts {
        file_id: FileId::from_path(input.path),
        path: input.path.clone(),
        language: LanguageId::Php,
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

fn collect_php_vars<'a>(root: Node<'_>, src: &'a str) -> DetSet<&'a str> {
    let mut out = DetSet::new();
    let mut stack = vec![root];
    while let Some(n) = stack.pop() {
        if n.kind() == "variable_name" {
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

fn normalize_php_type(raw: &str) -> String {
    raw.trim()
        .trim_start_matches('?')
        .trim_start_matches('\\')
        .replace('\\', ".")
}

fn walk_php_top(
    node: Node<'_>,
    src: &str,
    path: &RepoPath,
    owner: &str,
    in_class: bool,
    models: &LanguageTaintModels,
    facts: &mut UnitFacts,
) {
    let mut cur_owner = owner.to_string();
    let mut c = node.walk();
    for ch in node.named_children(&mut c) {
        match ch.kind() {
            "namespace_definition" => {
                let ns_name = ch
                    .child_by_field_name("name")
                    .map(|n| normalize_php_type(text_of(n, src)))
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| cur_owner.clone());
                facts.imports.package_or_module = Some(ns_name.clone());
                if let Some(body) = ch.child_by_field_name("body") {
                    walk_php_top(body, src, path, &ns_name, false, models, facts);
                } else {
                    cur_owner = ns_name;
                }
            }
            "namespace_use_declaration" => {
                let mut uc = ch.walk();
                for u in ch.named_children(&mut uc) {
                    if u.kind() == "namespace_use_clause" {
                        let fqn = normalize_php_type(
                            u.named_child(0).map(|n| text_of(n, src)).unwrap_or(""),
                        );
                        let alias = u
                            .child_by_field_name("alias")
                            .map(|a| text_of(a, src).trim().to_string())
                            .unwrap_or_else(|| fqn.rsplit('.').next().unwrap_or(&fqn).to_string());
                        if !fqn.is_empty() && !alias.is_empty() {
                            facts.imports.explicit_imports.insert(alias, fqn);
                        }
                    } else if u.kind() == "namespace_name" {
                        let fqn = normalize_php_type(text_of(u, src));
                        let alias = fqn.rsplit('.').next().unwrap_or(&fqn).to_string();
                        if !fqn.is_empty() && !alias.is_empty() {
                            facts.imports.explicit_imports.insert(alias, fqn);
                        }
                    }
                }
            }
            "function_definition" | "method_declaration" => {
                extract_php_fn(ch, src, path, &cur_owner, in_class, models, facts);
            }
            "class_declaration" => {
                let cname = ch
                    .child_by_field_name("name")
                    .map(|n| text_of(n, src).trim().to_string())
                    .unwrap_or_else(|| "AnonClass".into());
                let cqname = if cur_owner.is_empty() {
                    cname.clone()
                } else {
                    format!("{cur_owner}.{cname}")
                };
                let mut super_types = Vec::new();
                let mut field_types = DetMap::new();
                let mut cc = ch.walk();
                for sub in ch.named_children(&mut cc) {
                    if sub.kind() == "base_clause" {
                        let mut bc = sub.walk();
                        for b in sub.named_children(&mut bc) {
                            let bt = normalize_php_type(text_of(b, src));
                            if !bt.is_empty() {
                                super_types.push(bt);
                            }
                        }
                    }
                }
                if let Some(body) = ch.child_by_field_name("body") {
                    let mut bc = body.walk();
                    for member in body.named_children(&mut bc) {
                        if member.kind() == "property_declaration" {
                            let pty = member
                                .child_by_field_name("type")
                                .map(|t| normalize_php_type(text_of(t, src)))
                                .filter(|s| !s.is_empty());
                            if let Some(ty) = pty {
                                let mut pc = member.walk();
                                for pel in member.named_children(&mut pc) {
                                    if pel.kind() == "property_element"
                                        && let Some(vn) = pel.child_by_field_name("name")
                                    {
                                        let fname = text_of(vn, src)
                                            .trim()
                                            .trim_start_matches('$')
                                            .to_string();
                                        if !fname.is_empty() {
                                            field_types.insert(fname, ty.clone());
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                facts.declarations.push(SymbolDecl {
                    id: SymbolId::new(path, &cqname),
                    qualified_name: cqname.clone(),
                    simple_name: cname,
                    kind: SymbolKind::Class,
                    super_types,
                    annotations: Vec::new(),
                    callable_id: None,
                    arity: None,
                    field_types,
                    return_type: None,
                    interface_methods: Vec::new(),
                });
                if let Some(body) = ch.child_by_field_name("body") {
                    walk_php_top(body, src, path, &cqname, true, models, facts);
                }
            }
            _ => {}
        }
    }
}

struct PhpLowerer<'a> {
    src: &'a str,
    path: &'a RepoPath,
    qname: String,
    models: &'a LanguageTaintModels,
    imports: &'a ImportScope,
    cfg: CfgBuilder<'a>,
    child_callables: Vec<(CallableId, CallableIr)>,
    next_closure: u32,
}

impl<'a> PhpLowerer<'a> {
    fn detect_direct_guard(&mut self, node: Node<'_>) -> Option<(Place, GuardKind)> {
        if node.kind() != "function_call_expression" {
            return None;
        }
        let raw = text_of(node, self.src);
        let lower = raw.to_ascii_lowercase();
        let is_guard = lower.contains("in_array(")
            || lower.contains("allowlist")
            || lower.contains("whitelist")
            || lower.contains("is_allowed")
            || lower.contains("preg_match(");
        if !is_guard {
            return None;
        }
        if let Some(args) = node.child_by_field_name("arguments") {
            let mut c = args.walk();
            for ch in args.named_children(&mut c) {
                let inner = if ch.kind() == "argument" {
                    ch.named_child(ch.named_child_count().saturating_sub(1))
                        .unwrap_or(ch)
                } else {
                    ch
                };
                if let Operand::Place(p) = self.lower_expr(inner) {
                    return Some((p, GuardKind::Allowlist));
                }
            }
        }
        None
    }

    fn analyze_guard(&mut self, cond: Node<'_>) -> (Place, GuardKind, GuardPolarity) {
        let mut cur = cond;
        let mut pol = GuardPolarity::Positive;
        loop {
            match cur.kind() {
                "parenthesized_expression" => {
                    if let Some(i) = cur.named_child(0) {
                        cur = i;
                    } else {
                        break;
                    }
                }
                "unary_op_expression" => {
                    if text_of(cur, self.src).trim().starts_with('!')
                        && let Some(i) = cur.named_child(0)
                    {
                        pol = match pol {
                            GuardPolarity::Positive => GuardPolarity::Negative,
                            GuardPolarity::Negative => GuardPolarity::Positive,
                        };
                        cur = i;
                    } else {
                        break;
                    }
                }
                _ => break,
            }
        }
        if cur.kind() == "variable_name"
            && let Some(&loc) = self.cfg.locals.get(text_of(cur, self.src))
            && let Some((p, k)) = self.cfg.guard_bools.get(&loc).cloned()
        {
            return (p, k, pol);
        }
        if let Some((p, k)) = self.detect_direct_guard(cur) {
            return (p, k, pol);
        }
        let _ = self.lower_expr(cur);
        (Place::local(LocalId(0)), GuardKind::Unknown, pol)
    }

    fn walk_stmt(&mut self, node: Node<'_>) {
        match node.kind() {
            "compound_statement" => {
                let mut c = node.walk();
                for ch in node.named_children(&mut c) {
                    self.walk_stmt(ch);
                }
            }
            "expression_statement" => {
                if let Some(e) = node.named_child(0) {
                    let _ = self.lower_expr(e);
                }
            }
            "echo_statement" => {
                let mut args = Vec::new();
                let mut c = node.walk();
                for ch in node.named_children(&mut c) {
                    args.push(self.lower_expr(ch));
                }
                let dst = self.cfg.alloc_local(None);
                let emission = self.models.emit_call_models_with_imports(
                    "echo",
                    "",
                    "echo",
                    None,
                    None,
                    Some(self.imports),
                    &args,
                    dst,
                    |tok| self.cfg.alloc_anchor(span_of(node), tok),
                );
                for s in emission.statements {
                    self.cfg.push_stmt(s);
                }
            }
            "return_statement" => {
                let ret = node.named_child(0).and_then(|e| match self.lower_expr(e) {
                    Operand::Place(p) => Some(p),
                    Operand::Constant(_) => None,
                });
                self.cfg
                    .set_term(self.cfg.cur_bb, Terminator::Return { value: ret });
            }
            "if_statement" => {
                let (place, guard, polarity) = node
                    .child_by_field_name("condition")
                    .map(|c| self.analyze_guard(c))
                    .unwrap_or((
                        Place::local(LocalId(0)),
                        GuardKind::Unknown,
                        GuardPolarity::Positive,
                    ));
                let entry_bb = self.cfg.cur_bb;
                let then_bb = self.cfg.alloc_block();
                let else_bb = self.cfg.alloc_block();
                let join_bb = self.cfg.alloc_block();
                self.cfg.set_term(
                    entry_bb,
                    Terminator::Branch {
                        place,
                        guard,
                        polarity,
                        true_block: then_bb,
                        false_block: else_bb,
                    },
                );
                self.cfg.cur_bb = then_bb;
                if let Some(body) = node.child_by_field_name("body") {
                    self.walk_stmt(body);
                }
                let end_then = self.cfg.cur_bb;
                if !self.cfg.is_return_term(end_then) {
                    self.cfg
                        .set_term(end_then, Terminator::Goto { target: join_bb });
                }
                self.cfg.cur_bb = else_bb;
                if let Some(alt) = node.child_by_field_name("alternative") {
                    self.walk_stmt(alt);
                }
                let end_else = self.cfg.cur_bb;
                if !self.cfg.is_return_term(end_else) {
                    self.cfg
                        .set_term(end_else, Terminator::Goto { target: join_bb });
                }
                self.cfg.cur_bb = join_bb;
            }
            _ => {}
        }
    }

    fn lower_closure(&mut self, node: Node<'_>) -> Operand {
        let idx = self.next_closure;
        self.next_closure += 1;
        let child_qname = format!("{}$closure{idx}", self.qname);

        let mut explicit_params = Vec::new();
        if let Some(params) = node.child_by_field_name("parameters") {
            let mut c = params.walk();
            for ch in params.named_children(&mut c) {
                if let Some(n) = ch.child_by_field_name("name") {
                    explicit_params.push(text_of(n, self.src).trim().to_string());
                }
            }
        }
        let explicit_set: DetSet<String> = explicit_params.iter().cloned().collect();
        let body_vars = node
            .child_by_field_name("body")
            .map(|b| collect_php_vars(b, self.src))
            .unwrap_or_default();
        let mut cap_entries = Vec::new();
        for (name, &outer_loc) in &self.cfg.locals {
            if !explicit_set.contains(name) && body_vars.contains(name.as_str()) {
                cap_entries.push((name.clone(), outer_loc));
            }
        }

        let total_arity =
            u16::try_from(explicit_params.len() + cap_entries.len()).unwrap_or(u16::MAX);
        let child_cid = CallableId::new(self.path, &child_qname, total_arity);
        let mut child = PhpLowerer {
            src: self.src,
            path: self.path,
            qname: child_qname.clone(),
            models: self.models,
            imports: self.imports,
            cfg: CfgBuilder::new(child_cid, self.cfg.spans),
            child_callables: Vec::new(),
            next_closure: 0,
        };
        let mut param_locals = Vec::new();
        for p in explicit_params {
            param_locals.push(child.cfg.alloc_local(Some(&p)));
        }
        let mut captures = Vec::new();
        for (cname, outer_loc) in cap_entries {
            let cap_loc = child.cfg.alloc_local(Some(&cname));
            param_locals.push(cap_loc);
            captures.push((cap_loc, Place::local(outer_loc)));
        }
        if let Some(body) = node.child_by_field_name("body") {
            child.walk_stmt(body);
        }
        let child_ir = child
            .cfg
            .finish(child_qname.clone(), None, param_locals, None);
        let mut nested = child.child_callables;
        self.child_callables.push((child_cid, child_ir));
        self.child_callables.append(&mut nested);

        let dst = self.cfg.alloc_local(None);
        let anchor = self
            .cfg
            .alloc_anchor(span_of(node), format!("closure:{child_qname}"));
        self.cfg.push_stmt(FlowStmt::ClosureMake {
            dst,
            callee: child_cid,
            captures,
            anchor,
        });
        Operand::Place(Place::local(dst))
    }

    fn lower_args(&mut self, args_node: Option<Node<'_>>) -> Vec<Operand> {
        let mut args = Vec::new();
        let Some(an) = args_node else { return args };
        let mut c = an.walk();
        for ch in an.named_children(&mut c) {
            let inner = if ch.kind() == "argument" {
                ch.named_child(ch.named_child_count().saturating_sub(1))
                    .unwrap_or(ch)
            } else {
                ch
            };
            args.push(self.lower_expr(inner));
        }
        args
    }

    fn lower_expr(&mut self, node: Node<'_>) -> Operand {
        match node.kind() {
            "variable_name" => {
                let raw = text_of(node, self.src);
                let matched_sources = self.models.match_member_sources(raw);
                if !matched_sources.is_empty() {
                    let dst = self.cfg.alloc_local(None);
                    for (model_id, label_bits) in matched_sources {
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
                self.cfg
                    .locals
                    .get(raw)
                    .map(|&l| Operand::Place(Place::local(l)))
                    .unwrap_or_else(|| Operand::Constant(raw.to_string()))
            }
            "string" | "integer" | "float" | "boolean" | "null" => {
                Operand::Constant(text_of(node, self.src).to_string())
            }
            "encapsed_string" => {
                let mut parts = Vec::new();
                let mut c = node.walk();
                for ch in node.named_children(&mut c) {
                    if ch.kind() != "string_content" {
                        parts.push(self.lower_expr(ch));
                    }
                }
                if parts.is_empty() {
                    Operand::Constant(text_of(node, self.src).to_string())
                } else {
                    let dst = self.cfg.alloc_local(None);
                    self.cfg.push_stmt(FlowStmt::Concat { dst, parts });
                    Operand::Place(Place::local(dst))
                }
            }
            "parenthesized_expression" => node
                .named_child(0)
                .map(|c| self.lower_expr(c))
                .unwrap_or_else(|| Operand::Constant(String::new())),
            "anonymous_function_creation_expression" | "arrow_function" => self.lower_closure(node),
            "binary_expression" => {
                let mut parts = Vec::new();
                if let Some(l) = node.child_by_field_name("left") {
                    parts.push(self.lower_expr(l));
                }
                if let Some(r) = node.child_by_field_name("right") {
                    parts.push(self.lower_expr(r));
                }
                let dst = self.cfg.alloc_local(None);
                self.cfg.push_stmt(FlowStmt::Concat { dst, parts });
                Operand::Place(Place::local(dst))
            }
            "subscript_expression" => {
                let raw = text_of(node, self.src);
                let matched_sources = self.models.match_member_sources(raw);
                if !matched_sources.is_empty() {
                    let dst = self.cfg.alloc_local(None);
                    for (model_id, label_bits) in matched_sources {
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
                let base = node.named_child(0).map(|o| self.lower_expr(o));
                let idx = node.named_child(1).map(|i| {
                    text_of(i, self.src)
                        .trim()
                        .trim_matches('\'')
                        .trim_matches('"')
                        .to_string()
                });
                if let Some(Operand::Place(p)) = base {
                    let dst = self.cfg.alloc_local(None);
                    self.cfg.push_stmt(FlowStmt::Project {
                        dst: Place::local(dst),
                        base: p,
                        projection: match idx {
                            Some(k) if !k.is_empty() => Projection::IndexConst(k),
                            _ => Projection::IndexAny,
                        },
                    });
                    Operand::Place(Place::local(dst))
                } else {
                    Operand::Constant(raw.to_string())
                }
            }
            "member_access_expression" => {
                let base = node
                    .child_by_field_name("object")
                    .map(|o| self.lower_expr(o));
                let name = node
                    .child_by_field_name("name")
                    .map(|n| text_of(n, self.src).to_string())
                    .unwrap_or_default();
                if let Some(Operand::Place(p)) = base {
                    let dst = self.cfg.alloc_local(None);
                    self.cfg.local_type_refs.insert(
                        dst,
                        LocalTypeRef::FieldOf {
                            base_local: p.local,
                            field: name.clone(),
                        },
                    );
                    self.cfg.push_stmt(FlowStmt::Project {
                        dst: Place::local(dst),
                        base: p,
                        projection: Projection::Field(name),
                    });
                    Operand::Place(Place::local(dst))
                } else {
                    Operand::Constant(text_of(node, self.src).to_string())
                }
            }
            "assignment_expression" => {
                let lhs_node = node.child_by_field_name("left");
                let rhs_node = node.child_by_field_name("right");
                let guard_info = rhs_node.and_then(|r| self.detect_direct_guard(r));
                let rhs = if guard_info.is_some() {
                    Operand::Constant(String::new())
                } else {
                    rhs_node
                        .map(|r| self.lower_expr(r))
                        .unwrap_or_else(|| Operand::Constant(String::new()))
                };
                if let Some(ln) = lhs_node {
                    if ln.kind() == "member_access_expression"
                        && let (Some(obj), Some(field)) = (
                            ln.child_by_field_name("object"),
                            ln.child_by_field_name("name"),
                        )
                        && let Operand::Place(base_p) = self.lower_expr(obj)
                    {
                        let src_p = match &rhs {
                            Operand::Place(p) => p.clone(),
                            Operand::Constant(_) => {
                                let t = self.cfg.alloc_local(None);
                                self.cfg.push_stmt(FlowStmt::Assign {
                                    dst: Place::local(t),
                                    src: rhs.clone(),
                                });
                                Place::local(t)
                            }
                        };
                        self.cfg.push_stmt(FlowStmt::StoreField {
                            base: base_p,
                            projection: Projection::Field(text_of(field, self.src).to_string()),
                            src: src_p,
                        });
                    } else {
                        let name = text_of(ln, self.src);
                        let loc = self.cfg.get_or_alloc_local(name);
                        if let Some((gp, gk)) = guard_info {
                            self.cfg.guard_bools.insert(loc, (gp, gk));
                        } else {
                            self.cfg.guard_bools.remove(&loc);
                            self.cfg.push_stmt(FlowStmt::Assign {
                                dst: Place::local(loc),
                                src: rhs.clone(),
                            });
                        }
                    }
                }
                rhs
            }
            "object_creation_expression" => {
                let ty = node
                    .named_child(0)
                    .map(|n| normalize_php_type(text_of(n, self.src)))
                    .unwrap_or_default();
                let args = node
                    .named_children(&mut node.walk())
                    .find(|n| n.kind() == "arguments")
                    .map(|a| self.lower_args(Some(a)))
                    .unwrap_or_default();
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
            "include_expression"
            | "include_once_expression"
            | "require_expression"
            | "require_once_expression" => {
                let args = node
                    .named_child(0)
                    .map(|e| vec![self.lower_expr(e)])
                    .unwrap_or_default();
                let dst = self.cfg.alloc_local(None);
                let emission = self.models.emit_call_models_with_imports(
                    "include",
                    "",
                    "include",
                    None,
                    None,
                    Some(self.imports),
                    &args,
                    dst,
                    |tok| self.cfg.alloc_anchor(span_of(node), tok),
                );
                for s in emission.statements {
                    self.cfg.push_stmt(s);
                }
                Operand::Place(Place::local(dst))
            }
            "function_call_expression" | "member_call_expression" | "scoped_call_expression" => {
                let (recv_place, recv_text, method_name, func_text) =
                    if node.kind() == "member_call_expression" {
                        let obj = node.child_by_field_name("object");
                        let r_text = obj.map(|o| text_of(o, self.src)).unwrap_or("");
                        let m_name = node
                            .child_by_field_name("name")
                            .map(|n| text_of(n, self.src))
                            .unwrap_or("");
                        let rp = obj.and_then(|o| match self.lower_expr(o) {
                            Operand::Place(p) => Some(p),
                            Operand::Constant(_) => None,
                        });
                        (rp, r_text, m_name, format!("{r_text}->{m_name}"))
                    } else if node.kind() == "scoped_call_expression" {
                        let scope = node
                            .child_by_field_name("scope")
                            .map(|s| text_of(s, self.src))
                            .unwrap_or("");
                        let m_name = node
                            .child_by_field_name("name")
                            .map(|n| text_of(n, self.src))
                            .unwrap_or("");
                        (None, scope, m_name, format!("{scope}::{m_name}"))
                    } else {
                        let fn_text = node
                            .child_by_field_name("function")
                            .map(|f| text_of(f, self.src))
                            .unwrap_or("");
                        (None, "", fn_text, fn_text.to_string())
                    };
                let args = self.lower_args(node.child_by_field_name("arguments"));
                let dst = self.cfg.alloc_local(None);
                let recv_type_hint = recv_place
                    .as_ref()
                    .and_then(|rp| self.cfg.local_types.get(&rp.local).cloned());
                let emission = self.models.emit_call_models_with_imports(
                    &func_text,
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
                    let anc = self
                        .cfg
                        .alloc_anchor(span_of(node), format!("{func_text}/{}", args.len()));
                    self.cfg.push_stmt(FlowStmt::CallStatic {
                        dst: Some(Place::local(dst)),
                        target: func_text,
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

fn extract_php_fn(
    node: Node<'_>,
    src: &str,
    path: &RepoPath,
    owner: &str,
    in_class: bool,
    models: &LanguageTaintModels,
    facts: &mut UnitFacts,
) {
    let Some(name_node) = node.child_by_field_name("name") else {
        return;
    };
    let fname = text_of(name_node, src).trim();
    let qname = format!("{owner}.{fname}");
    let mut param_info: Vec<(String, Option<String>)> = Vec::new();
    if let Some(params) = node.child_by_field_name("parameters") {
        let mut c = params.walk();
        for ch in params.named_children(&mut c) {
            if let Some(n) = ch.child_by_field_name("name") {
                let pty = ch
                    .child_by_field_name("type")
                    .map(|t| normalize_php_type(text_of(t, src)))
                    .filter(|s| !s.is_empty());
                param_info.push((text_of(n, src).trim().to_string(), pty));
            }
        }
    }
    let is_method = in_class || node.kind() == "method_declaration";
    let arity = u16::try_from(param_info.len()).unwrap_or(u16::MAX);
    let cid = CallableId::new(path, &qname, arity);
    let imports_snap = facts.imports.clone();
    let mut lowerer = PhpLowerer {
        src,
        path,
        qname: qname.clone(),
        models,
        imports: &imports_snap,
        cfg: CfgBuilder::new(cid, &mut facts.spans),
        child_callables: Vec::new(),
        next_closure: 0,
    };
    let receiver_local = if is_method {
        let this_loc = lowerer.cfg.alloc_local(Some("$this"));
        lowerer.cfg.local_types.insert(this_loc, owner.to_string());
        Some(this_loc)
    } else {
        None
    };
    let mut param_locals = Vec::with_capacity(param_info.len());
    for (pname, pty) in param_info {
        let loc = lowerer.cfg.alloc_local(Some(&pname));
        if let Some(t) = pty {
            lowerer.cfg.local_types.insert(loc, t);
        }
        param_locals.push(loc);
    }
    if let Some(body) = node.child_by_field_name("body") {
        lowerer.walk_stmt(body);
    }
    let child_callables = lowerer.child_callables;
    let ir = lowerer
        .cfg
        .finish(qname.clone(), receiver_local, param_locals, None);
    facts.declarations.push(SymbolDecl {
        id: SymbolId::new(path, &qname),
        qualified_name: qname,
        simple_name: fname.to_string(),
        kind: if is_method {
            SymbolKind::Method
        } else {
            SymbolKind::Function
        },
        super_types: Vec::new(),
        annotations: Vec::new(),
        callable_id: Some(cid),
        arity: Some(arity),
        field_types: DetMap::new(),
        return_type: None,
        interface_methods: Vec::new(),
    });
    facts.callables.insert(cid, ir);
    for (ccid, cir) in child_callables {
        facts.callables.insert(ccid, cir);
    }
}

fn extract_php_script_body(
    root: Node<'_>,
    src: &str,
    path: &RepoPath,
    owner: &str,
    models: &LanguageTaintModels,
    facts: &mut UnitFacts,
) {
    let mut top_stmts = Vec::new();
    let mut c = root.walk();
    for ch in root.named_children(&mut c) {
        if !matches!(
            ch.kind(),
            "php_tag"
                | "function_definition"
                | "class_declaration"
                | "namespace_definition"
                | "namespace_use_declaration"
                | "text"
                | "comment"
        ) {
            top_stmts.push(ch);
        }
    }
    if top_stmts.is_empty() {
        return;
    }
    let qname = format!("{owner}.<script>");
    let cid = CallableId::new(path, &qname, 0);
    let imports_snap = facts.imports.clone();
    let mut lowerer = PhpLowerer {
        src,
        path,
        qname: qname.clone(),
        models,
        imports: &imports_snap,
        cfg: CfgBuilder::new(cid, &mut facts.spans),
        child_callables: Vec::new(),
        next_closure: 0,
    };
    for stmt in top_stmts {
        lowerer.walk_stmt(stmt);
    }
    let child_callables = lowerer.child_callables;
    let ir = lowerer.cfg.finish(qname, None, Vec::new(), None);
    facts.callables.insert(cid, ir);
    for (ccid, cir) in child_callables {
        facts.callables.insert(ccid, cir);
    }
}
