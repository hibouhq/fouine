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

/// Tier-1 C# `LanguageFrontend` (`ADR-015 P4`) built on shared `CfgBuilder` + `FlowIR`.
pub struct CSharpFrontend;

pub fn tree_sitter_language() -> tree_sitter::Language {
    tree_sitter_c_sharp::LANGUAGE.into()
}

impl LanguageFrontend for CSharpFrontend {
    fn language_id(&self) -> LanguageId {
        LanguageId::CSharp
    }

    fn grammar_version(&self) -> &'static str {
        "tree-sitter-c-sharp-0.23"
    }

    fn extensions(&self) -> &'static [&'static str] {
        &["cs"]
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
            .set_language(&tree_sitter_c_sharp::LANGUAGE.into())
            .expect("tree-sitter-c-sharp loads");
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
            language: LanguageId::CSharp,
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

        let models = input.taint_models.unwrap_or(&EMPTY_MODELS);
        let default_ns = input
            .path
            .as_str()
            .trim_end_matches(".cs")
            .replace('/', ".");
        walk_cs_nodes(
            tree.root_node(),
            src,
            input.path,
            &default_ns,
            &[],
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
        language: LanguageId::CSharp,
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

fn collect_attrs(node: Node<'_>, src: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut c = node.walk();
    for ch in node.named_children(&mut c) {
        if ch.kind() == "attribute_list" {
            let mut ac = ch.walk();
            for attr in ch.named_children(&mut ac) {
                if attr.kind() == "attribute"
                    && let Some(n) = attr.child_by_field_name("name")
                {
                    out.push(text_of(n, src).trim().to_string());
                }
            }
        }
    }
    out
}

fn collect_idents<'a>(root: Node<'_>, src: &'a str) -> DetSet<&'a str> {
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

fn walk_cs_nodes(
    node: Node<'_>,
    src: &str,
    path: &RepoPath,
    owner: &str,
    class_attrs: &[String],
    models: &LanguageTaintModels,
    facts: &mut UnitFacts,
) {
    let mut c = node.walk();
    for ch in node.named_children(&mut c) {
        match ch.kind() {
            "using_directive" => {
                let raw = text_of(ch, src)
                    .trim_start_matches("using ")
                    .trim_end_matches(';')
                    .trim()
                    .to_string();
                if !raw.is_empty() {
                    let key = raw.rsplit('.').next().unwrap_or(&raw).to_string();
                    facts.imports.explicit_imports.insert(key, raw);
                }
            }
            "namespace_declaration" | "file_scoped_namespace_declaration" => {
                let ns = ch
                    .child_by_field_name("name")
                    .map(|n| text_of(n, src).trim().to_string())
                    .unwrap_or_else(|| owner.to_string());
                facts.imports.package_or_module = Some(ns.clone());
                if let Some(body) = ch.child_by_field_name("body") {
                    walk_cs_nodes(body, src, path, &ns, class_attrs, models, facts);
                } else {
                    walk_cs_nodes(ch, src, path, &ns, class_attrs, models, facts);
                }
            }
            "class_declaration" | "struct_declaration" | "record_declaration" => {
                let cname = ch
                    .child_by_field_name("name")
                    .map(|n| text_of(n, src).trim().to_string())
                    .unwrap_or_else(|| "AnonClass".into());
                let cqname = format!("{owner}.{cname}");
                let attrs = collect_attrs(ch, src);
                let mut super_types = Vec::new();
                let mut field_types = DetMap::new();
                let mut bc = ch.walk();
                for sub in ch.named_children(&mut bc) {
                    if sub.kind() == "base_list" {
                        let mut sc = sub.walk();
                        for base in sub.named_children(&mut sc) {
                            let bt = text_of(base, src).trim().to_string();
                            if !bt.is_empty() {
                                super_types.push(bt);
                            }
                        }
                    }
                }
                if let Some(body) = ch.child_by_field_name("body") {
                    let mut fc = body.walk();
                    for member in body.named_children(&mut fc) {
                        if member.kind() == "field_declaration"
                            || member.kind() == "property_declaration"
                        {
                            let fty = member
                                .child_by_field_name("type")
                                .map(|t| text_of(t, src).trim().to_string())
                                .unwrap_or_default();
                            if !fty.is_empty()
                                && let Some(n) = member.child_by_field_name("name")
                            {
                                field_types.insert(text_of(n, src).trim().to_string(), fty);
                            }
                        }
                    }
                    facts.declarations.push(SymbolDecl {
                        id: SymbolId::new(path, &cqname),
                        qualified_name: cqname.clone(),
                        simple_name: cname,
                        kind: SymbolKind::Class,
                        super_types,
                        annotations: attrs.clone(),
                        callable_id: None,
                        arity: None,
                        field_types,
                        return_type: None,
                        interface_methods: Vec::new(),
                    });
                    walk_cs_nodes(body, src, path, &cqname, &attrs, models, facts);
                }
            }
            "method_declaration" | "constructor_declaration" => {
                extract_cs_method(ch, src, path, owner, class_attrs, models, facts);
            }
            _ => {}
        }
    }
}

struct CsLowerer<'a> {
    src: &'a str,
    path: &'a RepoPath,
    qname: String,
    models: &'a LanguageTaintModels,
    imports: &'a ImportScope,
    cfg: CfgBuilder<'a>,
    child_callables: Vec<(CallableId, CallableIr)>,
    next_closure: u32,
}

impl<'a> CsLowerer<'a> {
    fn detect_direct_guard(&mut self, node: Node<'_>) -> Option<(Place, GuardKind)> {
        if node.kind() != "invocation_expression" {
            return None;
        }
        let raw = text_of(node, self.src);
        let lower = raw.to_ascii_lowercase();
        let is_guard = lower.contains("allowlist")
            || lower.contains("whitelist")
            || lower.contains("isallowed")
            || lower.contains("isvalid")
            || lower.contains("validate")
            || raw.contains(".Contains(");
        if !is_guard {
            return None;
        }
        if let Some(args) = node.child_by_field_name("arguments") {
            let mut c = args.walk();
            for ch in args.named_children(&mut c) {
                let inner = if ch.kind() == "argument" {
                    ch.named_child(0).unwrap_or(ch)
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
                "prefix_unary_expression" => {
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
        if cur.kind() == "identifier"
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
            "block" => {
                let mut c = node.walk();
                for ch in node.named_children(&mut c) {
                    self.walk_stmt(ch);
                }
            }
            "local_declaration_statement" => {
                let mut stack = vec![node];
                while let Some(cur) = stack.pop() {
                    if cur.kind() == "variable_declaration" {
                        let ty = cur
                            .child_by_field_name("type")
                            .map(|t| text_of(t, self.src).trim().to_string())
                            .filter(|s| !s.is_empty() && s != "var");
                        let mut vc = cur.walk();
                        for ch in cur.named_children(&mut vc) {
                            if ch.kind() == "variable_declarator" {
                                let name = ch
                                    .child_by_field_name("name")
                                    .or_else(|| ch.named_child(0))
                                    .map(|n| text_of(n, self.src).trim().to_string())
                                    .unwrap_or_default();
                                if name.is_empty() {
                                    continue;
                                }
                                let val_node = ch
                                    .child_by_field_name("initializer")
                                    .or_else(|| {
                                        let mut ic = ch.walk();
                                        ch.named_children(&mut ic)
                                            .find(|n| n.kind() == "equals_value_clause")
                                    })
                                    .map(|e| {
                                        if e.kind() == "equals_value_clause" {
                                            e.named_child(0).unwrap_or(e)
                                        } else {
                                            e
                                        }
                                    })
                                    .or_else(|| {
                                        let mut ic = ch.walk();
                                        ch.named_children(&mut ic).nth(1)
                                    });
                                let loc = self.cfg.alloc_local(Some(&name));
                                if let Some(ref t) = ty {
                                    self.cfg.local_types.insert(loc, t.clone());
                                }
                                if let Some(vn) = val_node {
                                    if let Some((gp, gk)) = self.detect_direct_guard(vn) {
                                        self.cfg.guard_bools.insert(loc, (gp, gk));
                                    } else {
                                        let op = self.lower_expr(vn);
                                        self.cfg.push_stmt(FlowStmt::Assign {
                                            dst: Place::local(loc),
                                            src: op,
                                        });
                                    }
                                }
                            }
                        }
                    } else if cur.named_child_count() > 0 {
                        let mut c = cur.walk();
                        for ch in cur.named_children(&mut c) {
                            stack.push(ch);
                        }
                    }
                }
            }
            "expression_statement" => {
                if let Some(e) = node.named_child(0) {
                    let _ = self.lower_expr(e);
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
                if let Some(cons) = node.child_by_field_name("consequence") {
                    self.walk_stmt(cons);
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
            "using_statement" | "try_statement" | "for_each_statement" | "for_statement" => {
                let mut c = node.walk();
                for ch in node.named_children(&mut c) {
                    if ch.kind() == "block" {
                        self.walk_stmt(ch);
                    }
                }
            }
            _ => {}
        }
    }

    fn lower_lambda(&mut self, node: Node<'_>) -> Operand {
        let idx = self.next_closure;
        self.next_closure += 1;
        let child_qname = format!("{}$lambda{idx}", self.qname);

        let mut explicit_params = Vec::new();
        if let Some(params) = node.child_by_field_name("parameters") {
            let mut c = params.walk();
            for ch in params.named_children(&mut c) {
                let name = ch
                    .child_by_field_name("name")
                    .map(|n| text_of(n, self.src).trim().to_string())
                    .unwrap_or_else(|| text_of(ch, self.src).trim().to_string());
                if !name.is_empty() {
                    explicit_params.push(name);
                }
            }
        }
        let explicit_set: DetSet<String> = explicit_params.iter().cloned().collect();
        let body_idents = node
            .child_by_field_name("body")
            .map(|b| collect_idents(b, self.src))
            .unwrap_or_default();
        let mut cap_entries = Vec::new();
        for (name, &outer_loc) in &self.cfg.locals {
            if !explicit_set.contains(name) && body_idents.contains(name.as_str()) {
                cap_entries.push((
                    name.clone(),
                    outer_loc,
                    self.cfg.local_types.get(&outer_loc).cloned(),
                ));
            }
        }

        let total_arity =
            u16::try_from(explicit_params.len() + cap_entries.len()).unwrap_or(u16::MAX);
        let child_cid = CallableId::new(self.path, &child_qname, total_arity);
        let mut child = CsLowerer {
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
        for (cname, outer_loc, outer_ty) in cap_entries {
            let cap_loc = child.cfg.alloc_local(Some(&cname));
            if let Some(ty) = outer_ty {
                child.cfg.local_types.insert(cap_loc, ty);
            }
            param_locals.push(cap_loc);
            captures.push((cap_loc, Place::local(outer_loc)));
        }
        let mut tail = None;
        if let Some(body) = node.child_by_field_name("body") {
            if body.kind() == "block" {
                child.walk_stmt(body);
            } else if let Operand::Place(p) = child.lower_expr(body) {
                tail = Some(p);
            }
        }
        let child_ir = child
            .cfg
            .finish(child_qname.clone(), None, param_locals, tail);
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

    fn lower_expr(&mut self, node: Node<'_>) -> Operand {
        match node.kind() {
            "identifier" => {
                let name = text_of(node, self.src);
                self.cfg
                    .locals
                    .get(name)
                    .map(|&l| Operand::Place(Place::local(l)))
                    .unwrap_or_else(|| Operand::Constant(name.to_string()))
            }
            "string_literal"
            | "verbatim_string_literal"
            | "integer_literal"
            | "real_literal"
            | "boolean_literal"
            | "null_literal" => Operand::Constant(text_of(node, self.src).to_string()),
            "interpolated_string_expression" => {
                let mut parts = Vec::new();
                let mut c = node.walk();
                for ch in node.named_children(&mut c) {
                    if ch.kind() == "interpolation"
                        && let Some(inner) = ch.named_child(0)
                    {
                        parts.push(self.lower_expr(inner));
                    }
                }
                let dst = self.cfg.alloc_local(None);
                self.cfg.push_stmt(FlowStmt::Concat { dst, parts });
                Operand::Place(Place::local(dst))
            }
            "parenthesized_expression" | "await_expression" | "cast_expression" => node
                .named_child(node.named_child_count().saturating_sub(1))
                .map(|c| self.lower_expr(c))
                .unwrap_or_else(|| Operand::Constant(String::new())),
            "lambda_expression" => self.lower_lambda(node),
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
            "member_access_expression" | "element_access_expression" => {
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
                let base = node
                    .child_by_field_name("expression")
                    .or_else(|| node.named_child(0))
                    .map(|e| self.lower_expr(e));
                if let Some(Operand::Place(p)) = base {
                    let field = node
                        .child_by_field_name("name")
                        .map(|n| text_of(n, self.src).to_string())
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
            "assignment_expression" => {
                let rhs = node
                    .child_by_field_name("right")
                    .map(|r| self.lower_expr(r))
                    .unwrap_or_else(|| Operand::Constant(String::new()));
                if let Some(lhs) = node.child_by_field_name("left") {
                    if lhs.kind() == "member_access_expression"
                        && let (Some(obj), Some(name)) = (
                            lhs.child_by_field_name("expression"),
                            lhs.child_by_field_name("name"),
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
                            projection: Projection::Field(text_of(name, self.src).to_string()),
                            src: src_p,
                        });
                    } else {
                        let name = text_of(lhs, self.src);
                        let loc = self.cfg.get_or_alloc_local(name);
                        self.cfg.push_stmt(FlowStmt::Assign {
                            dst: Place::local(loc),
                            src: rhs.clone(),
                        });
                    }
                }
                rhs
            }
            "object_creation_expression" => {
                let ty = node
                    .child_by_field_name("type")
                    .map(|t| text_of(t, self.src).trim().to_string())
                    .unwrap_or_default();
                let mut args = Vec::new();
                let arg_list = node.child_by_field_name("arguments").or_else(|| {
                    let mut ac = node.walk();
                    node.named_children(&mut ac)
                        .find(|n| n.kind() == "argument_list")
                });
                if let Some(an) = arg_list {
                    let mut c = an.walk();
                    for ch in an.named_children(&mut c) {
                        let inner = if ch.kind() == "argument" {
                            ch.named_child(0).unwrap_or(ch)
                        } else {
                            ch
                        };
                        args.push(self.lower_expr(inner));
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
            "invocation_expression" => {
                let fn_node = node.child_by_field_name("function");
                let func_text = fn_node.map(|f| text_of(f, self.src)).unwrap_or("");
                let recv_place = fn_node.and_then(|f| {
                    let op = if f.kind() == "member_access_expression" {
                        f.child_by_field_name("expression")
                            .map(|o| self.lower_expr(o))
                    } else if matches!(
                        f.kind(),
                        "invocation_expression" | "parenthesized_expression"
                    ) {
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
                let arg_list = node.child_by_field_name("arguments").or_else(|| {
                    let mut ac = node.walk();
                    node.named_children(&mut ac)
                        .find(|n| n.kind() == "argument_list")
                });
                if let Some(an) = arg_list {
                    let mut c = an.walk();
                    for ch in an.named_children(&mut c) {
                        let inner = if ch.kind() == "argument" {
                            ch.named_child(0).unwrap_or(ch)
                        } else {
                            ch
                        };
                        args.push(self.lower_expr(inner));
                    }
                }
                let dst = self.cfg.alloc_local(None);
                let (recv_text, method_name) = if let Some(f) = fn_node
                    && f.kind() == "member_access_expression"
                {
                    (
                        f.child_by_field_name("expression")
                            .map(|o| text_of(o, self.src))
                            .unwrap_or(""),
                        f.child_by_field_name("name")
                            .map(|n| text_of(n, self.src))
                            .unwrap_or(func_text),
                    )
                } else {
                    ("", func_text)
                };
                let recv_type_hint = recv_place
                    .as_ref()
                    .and_then(|rp| self.cfg.local_types.get(&rp.local).cloned());
                let emission = self.models.emit_call_models_with_imports(
                    func_text,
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

fn extract_cs_method(
    node: Node<'_>,
    src: &str,
    path: &RepoPath,
    owner: &str,
    class_attrs: &[String],
    models: &LanguageTaintModels,
    facts: &mut UnitFacts,
) {
    let Some(name_node) = node.child_by_field_name("name") else {
        return;
    };
    let mname = text_of(name_node, src).trim();
    let qname = format!("{owner}.{mname}");
    let mut scope_attrs = class_attrs.to_vec();
    scope_attrs.extend(collect_attrs(node, src));
    let return_type = node
        .child_by_field_name("returns")
        .or_else(|| node.child_by_field_name("type"))
        .map(|t| text_of(t, src).trim().to_string())
        .filter(|s| !s.is_empty());

    let mut params_info = Vec::new();
    if let Some(params) = node.child_by_field_name("parameters") {
        let mut c = params.walk();
        for ch in params.named_children(&mut c) {
            if ch.kind() == "parameter" {
                let pname = ch
                    .child_by_field_name("name")
                    .map(|n| text_of(n, src).trim().to_string())
                    .unwrap_or_default();
                let pty = ch
                    .child_by_field_name("type")
                    .map(|t| text_of(t, src).trim().to_string())
                    .unwrap_or_default();
                let pattrs = collect_attrs(ch, src);
                let matched =
                    models.match_param_sources(&scope_attrs, &pattrs, &pty, text_of(ch, src));
                if !pname.is_empty() {
                    params_info.push((pname, pty, matched, ch));
                }
            }
        }
    }

    let arity = u16::try_from(params_info.len()).unwrap_or(u16::MAX);
    let cid = CallableId::new(path, &qname, arity);
    let imports_snap = facts.imports.clone();
    let mut lowerer = CsLowerer {
        src,
        path,
        qname: qname.clone(),
        models,
        imports: &imports_snap,
        cfg: CfgBuilder::new(cid, &mut facts.spans),
        child_callables: Vec::new(),
        next_closure: 0,
    };

    let this_loc = lowerer.cfg.alloc_local(Some("this"));
    lowerer.cfg.local_types.insert(this_loc, owner.to_string());

    let mut param_locals = Vec::with_capacity(params_info.len());
    for (pname, pty, matched, pnode) in params_info {
        let loc = lowerer.cfg.alloc_local(Some(&pname));
        if !pty.is_empty() {
            lowerer.cfg.local_types.insert(loc, pty);
        }
        param_locals.push(loc);
        for (model_id, label_bits) in matched {
            let anc = lowerer
                .cfg
                .alloc_anchor(span_of(pnode), format!("param:{pname}"));
            lowerer.cfg.push_stmt(FlowStmt::SourceAnchor {
                place: Place::local(loc),
                model_id,
                label_bits,
                anchor: anc,
            });
        }
    }

    if let Some(body) = node.child_by_field_name("body") {
        lowerer.walk_stmt(body);
    }

    let child_callables = lowerer.child_callables;
    let ir = lowerer
        .cfg
        .finish(qname.clone(), Some(this_loc), param_locals, None);

    facts.declarations.push(SymbolDecl {
        id: SymbolId::new(path, &qname),
        qualified_name: qname,
        simple_name: mname.to_string(),
        kind: SymbolKind::Method,
        super_types: Vec::new(),
        annotations: scope_attrs,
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
