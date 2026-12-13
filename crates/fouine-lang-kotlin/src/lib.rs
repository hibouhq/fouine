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

/// Tier-1 Kotlin `LanguageFrontend` (`ADR-015 P4`) built on shared `CfgBuilder` + `FlowIR`.
pub struct KotlinFrontend;

pub fn tree_sitter_language() -> tree_sitter::Language {
    tree_sitter_kotlin_ng::LANGUAGE.into()
}

impl LanguageFrontend for KotlinFrontend {
    fn language_id(&self) -> LanguageId {
        LanguageId::Kotlin
    }

    fn grammar_version(&self) -> &'static str {
        "tree-sitter-kotlin-ng-1.1"
    }

    fn extensions(&self) -> &'static [&'static str] {
        &["kt", "kts"]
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
            .set_language(&tree_sitter_kotlin_ng::LANGUAGE.into())
            .expect("tree-sitter-kotlin-ng loads");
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
            language: LanguageId::Kotlin,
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
        let default_pkg = input
            .path
            .as_str()
            .trim_end_matches(".kts")
            .trim_end_matches(".kt")
            .replace('/', ".");
        let ctx = KtUnitCtx {
            src,
            path: input.path,
            models,
        };
        walk_kt_nodes(tree.root_node(), &ctx, &default_pkg, false, &[], &mut facts);
        facts
    }
}

fn skipped_unit(input: &ExtractionInput<'_>, reason: SkipReason) -> UnitFacts {
    UnitFacts {
        file_id: FileId::from_path(input.path),
        path: input.path.clone(),
        language: LanguageId::Kotlin,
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

fn collect_kt_annotations(node: Node<'_>, src: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut stack = vec![node];
    while let Some(cur) = stack.pop() {
        let mut c = cur.walk();
        for ch in cur.named_children(&mut c) {
            match ch.kind() {
                "modifiers" | "parameter_modifiers" => stack.push(ch),
                "annotation" => {
                    let raw = text_of(ch, src)
                        .trim_start_matches('@')
                        .split('(')
                        .next()
                        .unwrap_or("")
                        .trim();
                    if !raw.is_empty() {
                        out.push(raw.to_string());
                    }
                }
                _ => {}
            }
        }
    }
    out
}

fn collect_idents<'a>(root: Node<'_>, src: &'a str) -> DetSet<&'a str> {
    let mut out = DetSet::new();
    let mut stack = vec![root];
    while let Some(n) = stack.pop() {
        if n.kind() == "identifier" || n.kind() == "simple_identifier" {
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

#[derive(Clone, Copy)]
struct KtUnitCtx<'a> {
    src: &'a str,
    path: &'a RepoPath,
    models: &'a LanguageTaintModels,
}

fn walk_kt_nodes(
    node: Node<'_>,
    ctx: &KtUnitCtx<'_>,
    owner: &str,
    in_class: bool,
    class_anns: &[String],
    facts: &mut UnitFacts,
) {
    let mut pkg = owner.to_string();
    let mut c = node.walk();
    for ch in node.named_children(&mut c) {
        match ch.kind() {
            "package_header" => {
                let p = text_of(ch, ctx.src)
                    .trim_start_matches("package")
                    .trim()
                    .to_string();
                if !p.is_empty() {
                    pkg = p.clone();
                    facts.imports.package_or_module = Some(p);
                }
            }
            "import_list" => {
                walk_kt_nodes(ch, ctx, &pkg, in_class, class_anns, facts);
            }
            "import_header" | "import" => {
                let raw = text_of(ch, ctx.src)
                    .trim_start_matches("import")
                    .trim()
                    .to_string();
                if !raw.is_empty() {
                    let key = raw.rsplit('.').next().unwrap_or(&raw).to_string();
                    facts.imports.explicit_imports.insert(key, raw);
                }
            }
            "class_declaration" | "object_declaration" => {
                let cname = ch
                    .child_by_field_name("name")
                    .or_else(|| {
                        let mut nc = ch.walk();
                        ch.named_children(&mut nc)
                            .find(|n| n.kind() == "type_identifier" || n.kind() == "identifier")
                    })
                    .map(|n| text_of(n, ctx.src).trim().to_string())
                    .unwrap_or_else(|| "AnonClass".into());
                let cqname = format!("{pkg}.{cname}");
                let anns = collect_kt_annotations(ch, ctx.src);
                facts.declarations.push(SymbolDecl {
                    id: SymbolId::new(ctx.path, &cqname),
                    qualified_name: cqname.clone(),
                    simple_name: cname,
                    kind: SymbolKind::Class,
                    super_types: Vec::new(),
                    annotations: anns.clone(),
                    callable_id: None,
                    arity: None,
                    field_types: DetMap::new(),
                    return_type: None,
                    interface_methods: Vec::new(),
                });
                let mut bc = ch.walk();
                for sub in ch.named_children(&mut bc) {
                    if sub.kind() == "class_body" {
                        walk_kt_nodes(sub, ctx, &cqname, true, &anns, facts);
                    }
                }
            }
            "function_declaration" => {
                extract_kt_fn(ch, ctx, &pkg, in_class, class_anns, facts);
            }
            _ => {}
        }
    }
}

struct KtLowerer<'a> {
    src: &'a str,
    path: &'a RepoPath,
    qname: String,
    models: &'a LanguageTaintModels,
    imports: &'a ImportScope,
    cfg: CfgBuilder<'a>,
    child_callables: Vec<(CallableId, CallableIr)>,
    next_closure: u32,
}

impl<'a> KtLowerer<'a> {
    fn detect_direct_guard(&mut self, node: Node<'_>) -> Option<(Place, GuardKind)> {
        if node.kind() != "call_expression" {
            return None;
        }
        let raw = text_of(node, self.src);
        let lower = raw.to_ascii_lowercase();
        let is_guard = lower.contains("allowlist")
            || lower.contains("whitelist")
            || lower.contains("isallowed")
            || lower.contains("isvalid")
            || raw.contains(".contains(");
        if !is_guard {
            return None;
        }
        let mut c = node.walk();
        for ch in node.named_children(&mut c) {
            if ch.kind() == "call_suffix" {
                let mut sc = ch.walk();
                for sub in ch.named_children(&mut sc) {
                    if sub.kind() == "value_arguments" {
                        let mut ac = sub.walk();
                        for arg in sub.named_children(&mut ac) {
                            let inner = if arg.kind() == "value_argument" {
                                arg.named_child(arg.named_child_count().saturating_sub(1))
                                    .unwrap_or(arg)
                            } else {
                                arg
                            };
                            if let Operand::Place(p) = self.lower_expr(inner) {
                                return Some((p, GuardKind::Allowlist));
                            }
                        }
                    }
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
                "prefix_expression" => {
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
        if (cur.kind() == "identifier" || cur.kind() == "simple_identifier")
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
            "function_body" | "block" | "control_structure_body" | "statements" => {
                let mut c = node.walk();
                for ch in node.named_children(&mut c) {
                    self.walk_stmt(ch);
                }
            }
            "property_declaration" => {
                let mut var_name = String::new();
                let mut var_ty = None;
                let mut val_node = None;
                let mut c = node.walk();
                for ch in node.named_children(&mut c) {
                    if ch.kind() == "variable_declaration" {
                        let mut vc = ch.walk();
                        for sub in ch.named_children(&mut vc) {
                            if sub.kind() == "identifier" || sub.kind() == "simple_identifier" {
                                var_name = text_of(sub, self.src).trim().to_string();
                            } else if sub.kind() == "user_type" {
                                var_ty = Some(text_of(sub, self.src).trim().to_string());
                            }
                        }
                    } else if !matches!(
                        ch.kind(),
                        "modifiers" | "binding_pattern_kind" | "variable_declaration"
                    ) {
                        val_node = Some(ch);
                    }
                }
                if !var_name.is_empty() {
                    let loc = self.cfg.alloc_local(Some(&var_name));
                    if let Some(ty) = var_ty {
                        self.cfg.local_types.insert(loc, ty);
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
            "jump_expression" | "return_expression" => {
                if node.kind() == "return_expression"
                    || text_of(node, self.src).trim_start().starts_with("return")
                {
                    let mut ret = None;
                    let mut c = node.walk();
                    for ch in node.named_children(&mut c) {
                        if ch.kind() == "label" {
                            continue;
                        }
                        if let Operand::Place(p) = self.lower_expr(ch) {
                            ret = Some(p);
                        }
                    }
                    self.cfg
                        .set_term(self.cfg.cur_bb, Terminator::Return { value: ret });
                }
            }
            "if_expression" => {
                let cond_node = node.named_child(0);
                let (place, guard, polarity) =
                    cond_node.map(|c| self.analyze_guard(c)).unwrap_or((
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
                let mut bodies = Vec::new();
                let mut c = node.walk();
                for ch in node.named_children(&mut c).skip(1) {
                    bodies.push(ch);
                }
                self.cfg.cur_bb = then_bb;
                if let Some(&cons) = bodies.first() {
                    self.walk_stmt(cons);
                }
                let end_then = self.cfg.cur_bb;
                if !self.cfg.is_return_term(end_then) {
                    self.cfg
                        .set_term(end_then, Terminator::Goto { target: join_bb });
                }
                self.cfg.cur_bb = else_bb;
                if let Some(&alt) = bodies.get(1) {
                    self.walk_stmt(alt);
                }
                let end_else = self.cfg.cur_bb;
                if !self.cfg.is_return_term(end_else) {
                    self.cfg
                        .set_term(end_else, Terminator::Goto { target: join_bb });
                }
                self.cfg.cur_bb = join_bb;
            }
            _ => {
                let _ = self.lower_expr(node);
            }
        }
    }

    fn lower_lambda(&mut self, node: Node<'_>) -> Operand {
        let idx = self.next_closure;
        self.next_closure += 1;
        let child_qname = format!("{}$lambda{idx}", self.qname);

        let mut explicit_params = Vec::new();
        let mut c = node.walk();
        for ch in node.named_children(&mut c) {
            if ch.kind() == "lambda_parameters" {
                let mut pc = ch.walk();
                for p in ch.named_children(&mut pc) {
                    let n = text_of(p, self.src).split(':').next().unwrap_or("").trim();
                    if !n.is_empty() {
                        explicit_params.push(n.to_string());
                    }
                }
            }
        }
        if explicit_params.is_empty() && collect_idents(node, self.src).contains("it") {
            explicit_params.push("it".to_string());
        }
        let explicit_set: DetSet<String> = explicit_params.iter().cloned().collect();
        let body_idents = collect_idents(node, self.src);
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
        let mut child = KtLowerer {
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
        let mut bc = node.walk();
        for ch in node.named_children(&mut bc) {
            if ch.kind() == "statements" {
                child.walk_stmt(ch);
            }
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

    fn lower_expr(&mut self, node: Node<'_>) -> Operand {
        match node.kind() {
            "identifier" | "simple_identifier" => {
                let name = text_of(node, self.src);
                self.cfg
                    .locals
                    .get(name)
                    .map(|&l| Operand::Place(Place::local(l)))
                    .unwrap_or_else(|| Operand::Constant(name.to_string()))
            }
            "integer_literal" | "real_literal" | "boolean_literal" | "null_literal" => {
                Operand::Constant(text_of(node, self.src).to_string())
            }
            "string_literal" | "line_string_literal" | "multi_line_string_literal" => {
                let mut parts = Vec::new();
                let mut stack = vec![node];
                while let Some(cur) = stack.pop() {
                    if cur.kind() == "interpolated_expression" || cur.kind() == "interpolation" {
                        if let Some(inner) = cur.named_child(0) {
                            parts.push(self.lower_expr(inner));
                        }
                    } else if cur.kind() == "interpolated_identifier" {
                        let name = text_of(cur, self.src).trim_start_matches('$');
                        if let Some(&loc) = self.cfg.locals.get(name) {
                            parts.push(Operand::Place(Place::local(loc)));
                        }
                    } else if cur.kind() == "string_content" {
                        // `tree-sitter-kotlin-ng` can keep simple `$id` inside `string_content`.
                        let raw = text_of(cur, self.src);
                        let bytes = raw.as_bytes();
                        let mut i = 0;
                        while i < bytes.len() {
                            if bytes[i] == b'$' {
                                let mut j = i + 1;
                                let braced = j < bytes.len() && bytes[j] == b'{';
                                if braced {
                                    j += 1;
                                }
                                let start = j;
                                while j < bytes.len()
                                    && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'_')
                                {
                                    j += 1;
                                }
                                if j > start
                                    && let Some(ident) = raw.get(start..j)
                                    && let Some(&loc) = self.cfg.locals.get(ident)
                                {
                                    parts.push(Operand::Place(Place::local(loc)));
                                }
                                i = j;
                            } else {
                                i += 1;
                            }
                        }
                    } else if cur.named_child_count() > 0 {
                        let mut c = cur.walk();
                        for ch in cur.named_children(&mut c) {
                            stack.push(ch);
                        }
                    }
                }
                if parts.is_empty() {
                    // Fallback scan over full string literal text for `$ident` / `${ident}` when
                    // the grammar splits `$` as an unnamed token outside `string_content`.
                    let raw = text_of(node, self.src);
                    let bytes = raw.as_bytes();
                    let mut i = 0;
                    while i < bytes.len() {
                        if bytes[i] == b'$' {
                            let mut j = i + 1;
                            if j < bytes.len() && bytes[j] == b'{' {
                                j += 1;
                            }
                            let start = j;
                            while j < bytes.len()
                                && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'_')
                            {
                                j += 1;
                            }
                            if j > start
                                && let Some(ident) = raw.get(start..j)
                                && let Some(&loc) = self.cfg.locals.get(ident)
                            {
                                parts.push(Operand::Place(Place::local(loc)));
                            }
                            i = j;
                        } else {
                            i += 1;
                        }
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
            "lambda_literal" => self.lower_lambda(node),
            "additive_expression" | "binary_expression" => {
                let mut parts = Vec::new();
                let mut c = node.walk();
                for ch in node.named_children(&mut c) {
                    parts.push(self.lower_expr(ch));
                }
                let dst = self.cfg.alloc_local(None);
                self.cfg.push_stmt(FlowStmt::Concat { dst, parts });
                Operand::Place(Place::local(dst))
            }
            "navigation_expression" => {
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
                let field = node
                    .named_child(1)
                    .map(|s| text_of(s, self.src).trim_start_matches('.').to_string())
                    .unwrap_or_default();
                if let Some(Operand::Place(p)) = base {
                    let dst = self.cfg.alloc_local(None);
                    self.cfg.local_type_refs.insert(
                        dst,
                        LocalTypeRef::FieldOf {
                            base_local: p.local,
                            field: field.clone(),
                        },
                    );
                    self.cfg.push_stmt(FlowStmt::Project {
                        dst: Place::local(dst),
                        base: p,
                        projection: Projection::Field(field),
                    });
                    Operand::Place(Place::local(dst))
                } else {
                    Operand::Constant(raw.to_string())
                }
            }
            "assignment" => {
                let lhs = node.named_child(0);
                let rhs = node
                    .named_child(1)
                    .map(|r| self.lower_expr(r))
                    .unwrap_or_else(|| Operand::Constant(String::new()));
                if let Some(ln) = lhs {
                    let name = text_of(ln, self.src);
                    let loc = self.cfg.get_or_alloc_local(name);
                    self.cfg.push_stmt(FlowStmt::Assign {
                        dst: Place::local(loc),
                        src: rhs.clone(),
                    });
                }
                rhs
            }
            "call_expression" => {
                let fn_node = node.named_child(0);
                let func_text = fn_node.map(|f| text_of(f, self.src)).unwrap_or("");
                let (recv_place, recv_text, method_name) = if let Some(f) = fn_node
                    && f.kind() == "navigation_expression"
                {
                    let obj = f.named_child(0);
                    let r_text = obj.map(|o| text_of(o, self.src)).unwrap_or("");
                    let m_name = f
                        .named_child(1)
                        .map(|s| text_of(s, self.src).trim_start_matches('.'))
                        .unwrap_or(func_text);
                    let rp = obj.and_then(|o| match self.lower_expr(o) {
                        Operand::Place(p) => Some(p),
                        Operand::Constant(_) => None,
                    });
                    (rp, r_text, m_name)
                } else {
                    (None, "", func_text)
                };

                let mut args = Vec::new();
                let mut c = node.walk();
                for ch in node.named_children(&mut c).skip(1) {
                    if ch.kind() == "call_suffix" {
                        let mut sc = ch.walk();
                        for sub in ch.named_children(&mut sc) {
                            if sub.kind() == "value_arguments" {
                                let mut ac = sub.walk();
                                for arg in sub.named_children(&mut ac) {
                                    let inner = if arg.kind() == "value_argument" {
                                        arg.named_child(arg.named_child_count().saturating_sub(1))
                                            .unwrap_or(arg)
                                    } else {
                                        arg
                                    };
                                    args.push(self.lower_expr(inner));
                                }
                            } else if sub.kind() == "annotated_lambda"
                                || sub.kind() == "lambda_literal"
                            {
                                let lam = if sub.kind() == "annotated_lambda" {
                                    sub.named_child(sub.named_child_count().saturating_sub(1))
                                        .unwrap_or(sub)
                                } else {
                                    sub
                                };
                                args.push(self.lower_lambda(lam));
                            }
                        }
                    } else if ch.kind() == "value_arguments" {
                        let mut ac = ch.walk();
                        for arg in ch.named_children(&mut ac) {
                            let inner = if arg.kind() == "value_argument" {
                                arg.named_child(arg.named_child_count().saturating_sub(1))
                                    .unwrap_or(arg)
                            } else {
                                arg
                            };
                            args.push(self.lower_expr(inner));
                        }
                    } else if ch.kind() == "annotated_lambda" || ch.kind() == "lambda_literal" {
                        let lam = if ch.kind() == "annotated_lambda" {
                            ch.named_child(ch.named_child_count().saturating_sub(1))
                                .unwrap_or(ch)
                        } else {
                            ch
                        };
                        args.push(self.lower_lambda(lam));
                    }
                }

                let dst = self.cfg.alloc_local(None);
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

                // Kotlin constructors (`File(path)`, `ProcessBuilder(cmd)`) use call syntax without `new`.
                for sink in self.models.match_constructor_sinks(func_text) {
                    if let Some(Operand::Place(p)) = args.get(usize::from(sink.arg_slot)) {
                        let anc = self
                            .cfg
                            .alloc_anchor(span_of(node), format!("new {func_text}"));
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

fn extract_kt_fn(
    node: Node<'_>,
    ctx: &KtUnitCtx<'_>,
    owner: &str,
    in_class: bool,
    class_anns: &[String],
    facts: &mut UnitFacts,
) {
    let mut fn_name = String::new();
    let mut params_node = None;
    let mut body_node = None;
    let mut c = node.walk();
    for ch in node.named_children(&mut c) {
        match ch.kind() {
            "identifier" | "simple_identifier" if fn_name.is_empty() => {
                fn_name = text_of(ch, ctx.src).trim().to_string();
            }
            "function_value_parameters" => params_node = Some(ch),
            "function_body" => body_node = Some(ch),
            _ => {}
        }
    }
    if fn_name.is_empty() {
        return;
    }
    let qname = format!("{owner}.{fn_name}");
    let mut scope_anns = class_anns.to_vec();
    scope_anns.extend(collect_kt_annotations(node, ctx.src));

    let mut params_info = Vec::new();
    if let Some(pn) = params_node {
        let mut pc = pn.walk();
        let mut pending_pattrs: Vec<String> = Vec::new();
        for ch in pn.named_children(&mut pc) {
            if ch.kind() == "parameter_modifiers" {
                pending_pattrs.extend(collect_kt_annotations(ch, ctx.src));
                continue;
            }
            if ch.kind() == "parameter" || ch.kind() == "function_value_parameter" {
                let raw = text_of(ch, ctx.src);
                let mut pattrs = std::mem::take(&mut pending_pattrs);
                pattrs.extend(collect_kt_annotations(ch, ctx.src));
                let mut pname = String::new();
                let mut pty = String::new();
                let mut stack = vec![ch];
                while let Some(sub) = stack.pop() {
                    if (sub.kind() == "identifier" || sub.kind() == "simple_identifier")
                        && pname.is_empty()
                    {
                        pname = text_of(sub, ctx.src).trim().to_string();
                    } else if sub.kind() == "user_type" && pty.is_empty() {
                        pty = text_of(sub, ctx.src).trim().to_string();
                    } else if sub.kind() == "parameter" || sub.kind() == "function_value_parameter"
                    {
                        let mut sc = sub.walk();
                        let children: Vec<_> = sub.named_children(&mut sc).collect();
                        for x in children.into_iter().rev() {
                            stack.push(x);
                        }
                    }
                }
                if pname.is_empty() {
                    pname = raw
                        .split(':')
                        .next()
                        .unwrap_or("")
                        .split_whitespace()
                        .last()
                        .unwrap_or("")
                        .trim()
                        .to_string();
                }
                let matched = ctx
                    .models
                    .match_param_sources(&scope_anns, &pattrs, &pty, raw);
                if !pname.is_empty() {
                    params_info.push((pname, pty, matched, ch));
                }
            }
        }
    }

    let arity = u16::try_from(params_info.len()).unwrap_or(u16::MAX);
    let cid = CallableId::new(ctx.path, &qname, arity);
    let imports_snap = facts.imports.clone();
    let mut lowerer = KtLowerer {
        src: ctx.src,
        path: ctx.path,
        qname: qname.clone(),
        models: ctx.models,
        imports: &imports_snap,
        cfg: CfgBuilder::new(cid, &mut facts.spans),
        child_callables: Vec::new(),
        next_closure: 0,
    };

    let receiver_local = if in_class {
        let loc = lowerer.cfg.alloc_local(Some("this"));
        lowerer.cfg.local_types.insert(loc, owner.to_string());
        Some(loc)
    } else {
        None
    };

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

    let mut tail = None;
    if let Some(body) = body_node {
        if let Some(first) = body.named_child(0)
            && first.kind() == "block"
        {
            lowerer.walk_stmt(first);
        } else if let Some(expr) = body.named_child(0)
            && let Operand::Place(p) = lowerer.lower_expr(expr)
        {
            tail = Some(p);
        } else {
            lowerer.walk_stmt(body);
        }
    }

    let child_callables = lowerer.child_callables;
    let ir = lowerer
        .cfg
        .finish(qname.clone(), receiver_local, param_locals, tail);

    facts.declarations.push(SymbolDecl {
        id: SymbolId::new(ctx.path, &qname),
        qualified_name: qname,
        simple_name: fn_name,
        kind: if in_class {
            SymbolKind::Method
        } else {
            SymbolKind::Function
        },
        super_types: Vec::new(),
        annotations: scope_anns,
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

#[cfg(test)]
mod tests {
    use super::*;
    use fouine_core::FuelLimits;

    #[test]
    fn kotlin_lowers_interpolated_sql_string() {
        let src = r#"
@RestController
class OrderController {
    @GetMapping
    fun unsafeSql(@RequestParam id: String, stmt: Statement) {
        val sql = "SELECT * FROM orders WHERE id = '$id'"
        stmt.executeQuery(sql)
    }
}
"#;
        let path = RepoPath::new("OrderController.kt").unwrap();
        let known = DetSet::new();
        let limits = FuelLimits::default();
        let facts = KotlinFrontend.extract_unit_facts(&ExtractionInput {
            path: &path,
            normalized_source: src,
            limits,
            known_rule_ids: Some(&known),
            taint_models: None,
        });
        let has_concat = facts.callables.values().any(|c| {
            c.blocks
                .iter()
                .flat_map(|b| &b.statements)
                .any(|s| matches!(s, FlowStmt::Concat { .. }))
        });
        assert!(has_concat, "expected interpolated `$id` to emit Concat");
    }
}
