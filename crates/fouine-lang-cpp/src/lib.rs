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

/// Tier-1 C/C++ `LanguageFrontend` (`ADR-015 P4`) built on shared `CfgBuilder` + `FlowIR`.
pub struct CppFrontend;

pub fn tree_sitter_language() -> tree_sitter::Language {
    tree_sitter_cpp::LANGUAGE.into()
}

impl LanguageFrontend for CppFrontend {
    fn language_id(&self) -> LanguageId {
        LanguageId::Cpp
    }

    fn grammar_version(&self) -> &'static str {
        "tree-sitter-cpp-0.23"
    }

    fn extensions(&self) -> &'static [&'static str] {
        &["c", "cc", "cpp", "cxx", "h", "hpp"]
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
            .set_language(&tree_sitter_cpp::LANGUAGE.into())
            .expect("tree-sitter-cpp loads");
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
            language: LanguageId::Cpp,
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
        let default_ns = file_stem_module(input.path.as_str());
        walk_cpp_nodes(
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
        language: LanguageId::Cpp,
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

fn file_stem_module(path: &str) -> String {
    let trimmed = path
        .trim_end_matches(".hpp")
        .trim_end_matches(".cpp")
        .trim_end_matches(".cxx")
        .trim_end_matches(".cc")
        .trim_end_matches(".c")
        .trim_end_matches(".h");
    trimmed.replace('/', "::")
}

fn text_of<'a>(node: Node<'_>, src: &'a str) -> &'a str {
    src.get(node.start_byte()..node.end_byte()).unwrap_or("")
}

fn span_of(node: Node<'_>) -> SourceSpan {
    SourceSpan::new(node.start_byte() as u32, node.end_byte() as u32)
}

fn clean_cpp_type(raw: &str) -> String {
    raw.trim()
        .trim_start_matches("const ")
        .trim_start_matches("volatile ")
        .trim_start_matches("struct ")
        .trim_start_matches("class ")
        .trim_end_matches('&')
        .trim_end_matches('*')
        .trim_end_matches("const")
        .trim()
        .to_string()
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

fn walk_cpp_nodes(
    node: Node<'_>,
    src: &str,
    path: &RepoPath,
    ns: &str,
    class_stack: &[String],
    models: &LanguageTaintModels,
    facts: &mut UnitFacts,
) {
    let mut c = node.walk();
    for ch in node.named_children(&mut c) {
        match ch.kind() {
            "preproc_include" => {
                if let Some(p) = ch.child_by_field_name("path") {
                    let inc = text_of(p, src)
                        .trim()
                        .trim_matches(|ch| ch == '"' || ch == '<' || ch == '>');
                    if !inc.is_empty() {
                        let alias = inc
                            .rsplit('/')
                            .next()
                            .unwrap_or(inc)
                            .trim_end_matches(".hpp")
                            .trim_end_matches(".h")
                            .to_string();
                        facts
                            .imports
                            .explicit_imports
                            .insert(alias, inc.to_string());
                    }
                }
            }
            "using_declaration" => {
                let raw = text_of(ch, src)
                    .trim()
                    .trim_start_matches("using")
                    .trim_start_matches("namespace")
                    .trim_end_matches(';')
                    .trim();
                if let Some(last) = raw.rsplit("::").next()
                    && !last.is_empty()
                {
                    facts
                        .imports
                        .explicit_imports
                        .insert(last.to_string(), raw.to_string());
                }
            }
            "namespace_definition" => {
                let sub = ch
                    .child_by_field_name("name")
                    .map(|n| text_of(n, src).trim().to_string())
                    .filter(|s| !s.is_empty());
                let next_ns = match sub {
                    Some(name) if !ns.is_empty() => format!("{ns}::{name}"),
                    Some(name) => name,
                    None => ns.to_string(),
                };
                if let Some(body) = ch.child_by_field_name("body") {
                    walk_cpp_nodes(body, src, path, &next_ns, class_stack, models, facts);
                }
            }
            "class_specifier" | "struct_specifier" => {
                let type_name = ch
                    .child_by_field_name("name")
                    .map(|n| text_of(n, src).trim().to_string())
                    .filter(|s| !s.is_empty());
                if let Some(name) = type_name {
                    let mut field_types = DetMap::new();
                    let mut super_types = Vec::new();
                    let mut bc = ch.walk();
                    for sub in ch.named_children(&mut bc) {
                        if sub.kind() == "base_class_clause" {
                            let mut sc = sub.walk();
                            for base in sub.named_children(&mut sc) {
                                if matches!(
                                    base.kind(),
                                    "type_identifier" | "qualified_identifier" | "template_type"
                                ) {
                                    let bt = clean_cpp_type(text_of(base, src));
                                    if !bt.is_empty() {
                                        super_types.push(bt);
                                    }
                                }
                            }
                        }
                    }
                    if let Some(body) = ch.child_by_field_name("body") {
                        collect_cpp_fields(body, src, &mut field_types);
                    }
                    let qname = qualified_cpp_name(ns, class_stack, &name);
                    facts.declarations.push(SymbolDecl {
                        id: SymbolId::new(path, &qname),
                        qualified_name: qname,
                        simple_name: name.clone(),
                        kind: SymbolKind::Class,
                        super_types,
                        annotations: Vec::new(),
                        callable_id: None,
                        arity: None,
                        field_types,
                        return_type: None,
                        interface_methods: Vec::new(),
                    });
                    let mut next_stack = class_stack.to_vec();
                    next_stack.push(name);
                    if let Some(body) = ch.child_by_field_name("body") {
                        walk_cpp_nodes(body, src, path, ns, &next_stack, models, facts);
                    }
                }
            }
            "template_declaration" | "linkage_specification" | "declaration_list" => {
                walk_cpp_nodes(ch, src, path, ns, class_stack, models, facts);
            }
            "function_definition" => {
                extract_cpp_function(ch, src, path, ns, class_stack, models, facts);
            }
            _ => {}
        }
    }
}

fn collect_cpp_fields(body: Node<'_>, src: &str, out: &mut DetMap<String, String>) {
    let mut c = body.walk();
    for item in body.named_children(&mut c) {
        if item.kind() == "field_declaration"
            && let Some(ty_node) = item.child_by_field_name("type")
        {
            let ty = clean_cpp_type(text_of(ty_node, src));
            if ty.is_empty() {
                continue;
            }
            let mut dc = item.walk();
            for ch in item.named_children(&mut dc) {
                if ch.id() == ty_node.id() {
                    continue;
                }
                if let Some(fname) = extract_declarator_name(ch, src) {
                    out.insert(fname, ty.clone());
                }
            }
        }
    }
}

fn qualified_cpp_name(ns: &str, class_stack: &[String], leaf: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    if !ns.is_empty() {
        parts.push(ns);
    }
    for c in class_stack {
        parts.push(c.as_str());
    }
    parts.push(leaf);
    parts.join("::")
}

fn find_function_declarator<'a>(node: Node<'a>) -> Option<Node<'a>> {
    if node.kind() == "function_declarator" {
        return Some(node);
    }
    if let Some(decl) = node.child_by_field_name("declarator")
        && let Some(found) = find_function_declarator(decl)
    {
        return Some(found);
    }
    let mut c = node.walk();
    for ch in node.named_children(&mut c) {
        if let Some(found) = find_function_declarator(ch) {
            return Some(found);
        }
    }
    None
}

fn extract_declarator_name(node: Node<'_>, src: &str) -> Option<String> {
    match node.kind() {
        "identifier"
        | "field_identifier"
        | "destructor_name"
        | "operator_name"
        | "qualified_identifier" => {
            let t = text_of(node, src).trim();
            if t.is_empty() {
                None
            } else {
                Some(t.to_string())
            }
        }
        "init_declarator"
        | "pointer_declarator"
        | "reference_declarator"
        | "array_declarator"
        | "parenthesized_declarator"
        | "function_declarator" => {
            if let Some(inner) = node.child_by_field_name("declarator") {
                return extract_declarator_name(inner, src);
            }
            let mut c = node.walk();
            for ch in node.named_children(&mut c) {
                if let Some(name) = extract_declarator_name(ch, src) {
                    return Some(name);
                }
            }
            None
        }
        _ => None,
    }
}

struct CppLowerer<'a> {
    src: &'a str,
    path: &'a RepoPath,
    qname: String,
    models: &'a LanguageTaintModels,
    imports: &'a ImportScope,
    cfg: CfgBuilder<'a>,
    child_callables: Vec<(CallableId, CallableIr)>,
    next_closure: u32,
}

impl<'a> CppLowerer<'a> {
    fn detect_direct_guard(&mut self, node: Node<'_>) -> Option<(Place, GuardKind)> {
        if node.kind() != "call_expression" {
            return None;
        }
        let raw = text_of(node, self.src);
        let lower = raw.to_ascii_lowercase();
        let is_guard = lower.contains("allowlist")
            || lower.contains("whitelist")
            || lower.contains("is_valid")
            || lower.contains("isvalid")
            || lower.contains("validate")
            || lower.contains("is_allowed")
            || lower.contains("contains(")
            || lower.contains("count(")
            || lower.contains("regex_match(");
        if !is_guard {
            return None;
        }
        if let Some(args) = node.child_by_field_name("arguments") {
            let mut c = args.walk();
            for ch in args.named_children(&mut c) {
                if let Operand::Place(p) = self.lower_expr(ch) {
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
                            let var_name = ch
                                .child_by_field_name("declarator")
                                .and_then(|d| extract_declarator_name(d, self.src));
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
                            if let Some(name) = extract_declarator_name(ch, self.src) {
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
                let (guard_place, guard_kind, guard_pol) = node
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
                        place: guard_place,
                        guard: guard_kind,
                        polarity: guard_pol,
                        true_block: then_bb,
                        false_block: else_bb,
                    },
                );
                self.cfg.cur_bb = then_bb;
                if let Some(cons) = node.child_by_field_name("consequence") {
                    self.walk_stmt(cons);
                }
                let then_end = self.cfg.cur_bb;
                if !self.cfg.is_return_term(then_end) {
                    self.cfg
                        .set_term(then_end, Terminator::Goto { target: join_bb });
                }
                self.cfg.cur_bb = else_bb;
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
                if !self.cfg.is_return_term(else_end) {
                    self.cfg
                        .set_term(else_end, Terminator::Goto { target: join_bb });
                }
                self.cfg.cur_bb = join_bb;
            }
            "while_statement" | "do_statement" | "for_statement" | "for_range_loop" => {
                if let Some(init) = node.child_by_field_name("initializer") {
                    self.walk_stmt(init);
                }
                if let Some(cond) = node.child_by_field_name("condition") {
                    let _ = self.lower_expr(cond);
                }
                if let Some(right) = node.child_by_field_name("right") {
                    let rhs_op = self.lower_expr(right);
                    if let Some(decl) = node.child_by_field_name("declarator")
                        && let Some(name) = extract_declarator_name(decl, self.src)
                    {
                        let loc = self.cfg.get_or_alloc_local(&name);
                        self.cfg.push_stmt(FlowStmt::Assign {
                            dst: Place::local(loc),
                            src: rhs_op,
                        });
                    }
                }
                if let Some(body) = node.child_by_field_name("body") {
                    self.walk_stmt(body);
                }
                if let Some(upd) = node.child_by_field_name("update") {
                    let _ = self.lower_expr(upd);
                }
            }
            "switch_statement" => {
                if let Some(cond) = node.child_by_field_name("condition") {
                    let _ = self.lower_expr(cond);
                }
                if let Some(body) = node.child_by_field_name("body") {
                    let mut c = body.walk();
                    for ch in body.named_children(&mut c) {
                        if ch.kind() == "case_statement" {
                            let mut cc = ch.walk();
                            for st in ch.named_children(&mut cc) {
                                self.walk_stmt(st);
                            }
                        }
                    }
                }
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
                    self.lower_expr(inner)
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
                if let Some(lhs) = node.child_by_field_name("left") {
                    if lhs.kind() == "field_expression"
                        && let (Some(base), Some(field)) = (
                            lhs.child_by_field_name("argument"),
                            lhs.child_by_field_name("field"),
                        )
                        && let Operand::Place(base_p) = self.lower_expr(base)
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
                            projection: Projection::Field(
                                text_of(field, self.src).trim().to_string(),
                            ),
                            src: src_p,
                        });
                    } else if lhs.kind() == "subscript_expression"
                        && let Some(arr) = lhs.child_by_field_name("argument")
                        && let Operand::Place(arr_p) = self.lower_expr(arr)
                    {
                        self.cfg.push_stmt(FlowStmt::Assign {
                            dst: arr_p,
                            src: rhs.clone(),
                        });
                    } else if let Some(name) = extract_declarator_name(lhs, self.src) {
                        let loc = self.cfg.get_or_alloc_local(&name);
                        if op_txt == "+=" {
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
                // C++ stream insertion (`ss << user_input`) mutates the LHS stream object!
                if op_txt == "<<"
                    && let Operand::Place(ref lhs_p) = lhs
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
                let dst = self.cfg.alloc_local(None);
                self.cfg.push_stmt(FlowStmt::Concat {
                    dst,
                    parts: vec![lhs, rhs],
                });
                Operand::Place(Place::local(dst))
            }
            "field_expression" => {
                let raw = text_of(node, self.src).trim();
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
                let base = node
                    .child_by_field_name("argument")
                    .map(|b| self.lower_expr(b));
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
                        });
                    }
                }
                if !args.is_empty() {
                    self.cfg.push_stmt(FlowStmt::Concat { dst, parts: args });
                }
                Operand::Place(Place::local(dst))
            }
            "lambda_expression" => self.lower_lambda(node),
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

    fn lower_call(&mut self, node: Node<'_>) -> Operand {
        let fn_node = node.child_by_field_name("function");
        let raw_func_text = fn_node.map(|f| text_of(f, self.src).trim()).unwrap_or("");
        let norm_func = raw_func_text.replace("->", ".");

        // ANF receiver-first lowering.
        let recv_place = fn_node.and_then(|f| {
            let op = if f.kind() == "field_expression" {
                f.child_by_field_name("argument")
                    .map(|o| self.lower_expr(o))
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
            let anc = self
                .cfg
                .alloc_anchor(span_of(node), format!("{method_name}/{}", args.len()));
            self.cfg.push_stmt(FlowStmt::CallStatic {
                dst: Some(Place::local(dst)),
                target: raw_func_text.to_string(),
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
                    let pname = ch
                        .child_by_field_name("declarator")
                        .and_then(|d| extract_declarator_name(d, self.src))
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
            qname: cqname.clone(),
            models: self.models,
            imports: self.imports,
            cfg: CfgBuilder::new(cid, self.cfg.spans),
            child_callables: Vec::new(),
            next_closure: 0,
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

fn extract_cpp_function(
    fn_node: Node<'_>,
    src: &str,
    path: &RepoPath,
    ns: &str,
    class_stack: &[String],
    models: &LanguageTaintModels,
    facts: &mut UnitFacts,
) {
    let Some(decl) = fn_node.child_by_field_name("declarator") else {
        return;
    };
    let Some(fn_decl) = find_function_declarator(decl) else {
        return;
    };
    let Some(raw_name) = fn_decl
        .child_by_field_name("declarator")
        .and_then(|n| extract_declarator_name(n, src))
    else {
        return;
    };
    let Some(body) = fn_node.child_by_field_name("body") else {
        return;
    };

    let (qname, simple_name, recv_owner) = if let Some((owner, method)) = raw_name.rsplit_once("::")
    {
        let full = if ns.is_empty() {
            raw_name.clone()
        } else {
            format!("{ns}::{raw_name}")
        };
        (full, method.to_string(), Some(owner.to_string()))
    } else {
        let full = qualified_cpp_name(ns, class_stack, &raw_name);
        (full, raw_name.clone(), class_stack.last().cloned())
    };

    let return_type = fn_node
        .child_by_field_name("type")
        .map(|n| clean_cpp_type(text_of(n, src)))
        .filter(|s| !s.is_empty() && s != "void");

    let mut params_info: Vec<(String, Option<String>, String, SourceSpan)> = Vec::new();
    if let Some(params) = fn_decl.child_by_field_name("parameters") {
        let mut pc = params.walk();
        for p in params.named_children(&mut pc) {
            if matches!(
                p.kind(),
                "parameter_declaration" | "optional_parameter_declaration"
            ) {
                let raw_p = text_of(p, src).to_string();
                let p_ty = p
                    .child_by_field_name("type")
                    .map(|n| clean_cpp_type(text_of(n, src)))
                    .filter(|s| !s.is_empty());
                let p_name = p
                    .child_by_field_name("declarator")
                    .and_then(|d| extract_declarator_name(d, src))
                    .unwrap_or_else(|| format!("__param_{}", params_info.len()));
                params_info.push((p_name, p_ty, raw_p, span_of(p)));
            }
        }
    }

    let arity = u16::try_from(params_info.len()).unwrap_or(u16::MAX);
    let cid = CallableId::new(path, &qname, arity);
    let imports_snapshot = facts.imports.clone();

    let mut lowerer = CppLowerer {
        src,
        path,
        qname: qname.clone(),
        models,
        imports: &imports_snapshot,
        cfg: CfgBuilder::new(cid, &mut facts.spans),
        child_callables: Vec::new(),
        next_closure: 0,
    };

    let receiver_local = recv_owner.as_ref().map(|owner| {
        let loc = lowerer.cfg.alloc_local(Some("this"));
        lowerer.cfg.local_types.insert(loc, owner.clone());
        loc
    });

    let mut param_locals = Vec::new();
    for (pname, pty, raw_p, pspan) in &params_info {
        let loc = lowerer.cfg.alloc_local(Some(pname));
        if let Some(t) = pty {
            lowerer.cfg.local_types.insert(loc, t.clone());
        }
        param_locals.push(loc);
        for (model_id, label_bits) in
            models.match_param_sources(&[], &[], pty.as_deref().unwrap_or(""), raw_p)
        {
            let anc = lowerer.cfg.alloc_anchor(*pspan, pname.clone());
            lowerer.cfg.push_stmt(FlowStmt::SourceAnchor {
                place: Place::local(loc),
                model_id,
                label_bits,
                anchor: anc,
            });
        }
    }

    lowerer.walk_stmt(body);
    let child_callables = lowerer.child_callables;
    let ir = lowerer
        .cfg
        .finish(qname.clone(), receiver_local, param_locals, None);

    facts.declarations.push(SymbolDecl {
        id: SymbolId::new(path, &qname),
        qualified_name: qname,
        simple_name,
        kind: if recv_owner.is_some() {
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
    facts.callables.insert(cid, ir);
    for (ccid, cir) in child_callables {
        facts.callables.insert(ccid, cir);
    }
}
