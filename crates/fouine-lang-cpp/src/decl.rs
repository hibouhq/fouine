use tree_sitter::Node;

use fouine_core::{CallableId, DetMap, DetSet, RepoPath, SymbolId};
use fouine_ir::{
    CfgBuilder, FlowStmt, LanguageId, LanguageTaintModels, Place, SourceSpan, SymbolDecl,
    SymbolKind, UnitFacts,
};

use crate::lower::CppLowerer;
use crate::macros::{
    parse_macro_function_header, try_extract_macro_define, try_extract_macro_function_def,
};
use crate::syntax::{
    C_TYPE_QUALIFIERS, clean_cpp_type, file_static_qname, is_all_caps_macro_token,
    is_reserved_or_qualifier_macro, is_transparent_decl_container, qualified_cpp_name, span_of,
    text_of,
};

#[derive(Clone, Copy, Debug)]
pub(crate) struct ModelHints {
    pub(crate) has_ptr_deref_sinks: bool,
    pub(crate) has_member_sources: bool,
}

impl ModelHints {
    #[inline]
    pub(crate) fn from_models(models: &LanguageTaintModels) -> Self {
        Self {
            has_ptr_deref_sinks: !models
                .match_call_sinks("__ptr_deref", "__ptr_deref")
                .is_empty(),
            has_member_sources: models
                .expr_sources
                .iter()
                .any(|m| !m.member_prefixes.is_empty()),
        }
    }
}

fn fn_has_static_storage(fn_node: Node<'_>, src: &str) -> bool {
    let mut c = fn_node.walk();
    for ch in fn_node.named_children(&mut c) {
        if ch.kind() == "storage_class_specifier" && text_of(ch, src).trim() == "static" {
            return true;
        }
    }
    false
}

pub(crate) fn collect_file_static_fns(
    root: Node<'_>,
    src: &str,
    extra_qualifiers: &[String],
) -> DetSet<String> {
    let mut out = DetSet::new();
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        let mut c = node.walk();
        for ch in node.named_children(&mut c) {
            if ch.kind() == "function_definition" {
                if fn_has_static_storage(ch, src)
                    && let Some(decl) = ch.child_by_field_name("declarator")
                    && let Some(fn_decl) = find_function_declarator(decl)
                    && let Some(raw_name) = fn_decl
                        .child_by_field_name("declarator")
                        .and_then(|n| extract_declarator_name(n, src, extra_qualifiers))
                    && !raw_name.contains("::")
                {
                    out.insert(raw_name);
                }
            } else if is_transparent_decl_container(ch.kind()) {
                stack.push(ch);
            }
        }
    }
    out
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn walk_cpp_nodes(
    node: Node<'_>,
    src: &str,
    path: &RepoPath,
    language: LanguageId,
    ns: &str,
    class_stack: &[String],
    file_static_fns: &DetSet<String>,
    models: &LanguageTaintModels,
    hints: ModelHints,
    facts: &mut UnitFacts,
) {
    let mut c = node.walk();
    let mut pending_macro_hdr: Option<(&str, SourceSpan)> = None;
    for ch in node.named_children(&mut c) {
        if ch.kind() == "compound_statement"
            && let Some((hdr_text, hdr_span)) = pending_macro_hdr.take()
            && try_extract_macro_define(
                hdr_text,
                hdr_span,
                ch,
                src,
                path,
                language,
                ns,
                class_stack,
                file_static_fns,
                models,
                hints,
                facts,
            )
        {
            continue;
        }
        pending_macro_hdr = None;
        let kind = ch.kind();
        if is_transparent_decl_container(kind) {
            walk_cpp_nodes(
                ch,
                src,
                path,
                language,
                ns,
                class_stack,
                file_static_fns,
                models,
                hints,
                facts,
            );
            continue;
        }
        match kind {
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
                    walk_cpp_nodes(
                        body,
                        src,
                        path,
                        language,
                        &next_ns,
                        class_stack,
                        file_static_fns,
                        models,
                        hints,
                        facts,
                    );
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
                        collect_cpp_fields(body, src, &models.qualifier_macros, &mut field_types);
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
                        walk_cpp_nodes(
                            body,
                            src,
                            path,
                            language,
                            ns,
                            &next_stack,
                            file_static_fns,
                            models,
                            hints,
                            facts,
                        );
                    }
                }
            }
            "function_definition" => {
                if !try_extract_macro_function_def(
                    ch,
                    src,
                    path,
                    language,
                    ns,
                    class_stack,
                    file_static_fns,
                    models,
                    hints,
                    facts,
                ) {
                    extract_cpp_function(
                        ch,
                        src,
                        path,
                        language,
                        ns,
                        class_stack,
                        file_static_fns,
                        models,
                        hints,
                        facts,
                    );
                }
            }
            "expression_statement" | "declaration" | "ERROR" => {
                let txt = text_of(ch, src);
                if parse_macro_function_header(txt, class_stack, &models.qualifier_macros).is_some()
                {
                    pending_macro_hdr = Some((txt, span_of(ch)));
                }
            }
            _ => {}
        }
    }
}

fn collect_cpp_fields(
    body: Node<'_>,
    src: &str,
    extra_qualifiers: &[String],
    out: &mut DetMap<String, String>,
) {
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
                if let Some(fname) = extract_declarator_name(ch, src, extra_qualifiers) {
                    out.insert(fname, ty.clone());
                }
            }
        }
    }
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

pub(crate) fn extract_declarator_name(
    node: Node<'_>,
    src: &str,
    extra_qualifiers: &[String],
) -> Option<String> {
    match node.kind() {
        "identifier"
        | "field_identifier"
        | "destructor_name"
        | "operator_name"
        | "qualified_identifier" => {
            let t = text_of(node, src).trim();
            if t.is_empty()
                || C_TYPE_QUALIFIERS.contains(&t)
                || extra_qualifiers.iter().any(|q| q == t)
            {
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
        | "function_declarator"
        | "attributed_declarator" => {
            let primary = node
                .child_by_field_name("declarator")
                .and_then(|inner| extract_declarator_name(inner, src, extra_qualifiers));
            if let Some(ref name) = primary
                && (!node.has_error() || !is_reserved_or_qualifier_macro(name, extra_qualifiers))
            {
                return primary;
            }
            let size_id = (node.kind() == "array_declarator")
                .then(|| node.child_by_field_name("size").map(|s| s.id()))
                .flatten();
            let val_id = (node.kind() == "init_declarator")
                .then(|| node.child_by_field_name("value").map(|s| s.id()))
                .flatten();
            let mut c = node.walk();
            for ch in node.named_children(&mut c) {
                if Some(ch.id()) == size_id
                    || Some(ch.id()) == val_id
                    || matches!(
                        ch.kind(),
                        "parameter_list"
                            | "argument_list"
                            | "attribute_declaration"
                            | "attribute_specifier"
                            | "ms_declspec_modifier"
                            | "type_qualifier"
                    )
                {
                    continue;
                }
                if let Some(name) = extract_declarator_name(ch, src, extra_qualifiers) {
                    return Some(name);
                }
            }
            primary
        }
        _ => None,
    }
}

pub(crate) fn pick_param_ident<'a>(
    candidates: &[&'a str],
    extra_qualifiers: &[String],
) -> Option<&'a str> {
    candidates
        .iter()
        .copied()
        .rev()
        .find(|id| {
            !is_reserved_or_qualifier_macro(id, extra_qualifiers) && !is_all_caps_macro_token(id)
        })
        .or_else(|| {
            candidates
                .iter()
                .copied()
                .rev()
                .find(|id| !is_reserved_or_qualifier_macro(id, extra_qualifiers))
        })
        .or_else(|| candidates.last().copied())
}

fn collect_param_ident_candidates<'a>(
    param_node: Node<'a>,
    src: &'a str,
    extra_qualifiers: &[String],
    skip_type_and_default: bool,
) -> Vec<&'a str> {
    let type_id = skip_type_and_default
        .then(|| param_node.child_by_field_name("type").map(|n| n.id()))
        .flatten();
    let default_id = skip_type_and_default
        .then(|| {
            param_node
                .child_by_field_name("default_value")
                .map(|n| n.id())
        })
        .flatten();
    let mut stack = vec![param_node];
    let mut ordered: Vec<(usize, &'a str)> = Vec::new();
    while let Some(n) = stack.pop() {
        if Some(n.id()) == type_id || Some(n.id()) == default_id {
            continue;
        }
        if matches!(
            n.kind(),
            "parameter_list"
                | "argument_list"
                | "call_expression"
                | "attribute_declaration"
                | "attribute_specifier"
                | "ms_declspec_modifier"
                | "sizeof_expression"
        ) {
            continue;
        }
        if n.kind() == "identifier" {
            let t = text_of(n, src).trim();
            if !t.is_empty()
                && !C_TYPE_QUALIFIERS.contains(&t)
                && !extra_qualifiers.iter().any(|q| q == t)
            {
                ordered.push((n.start_byte(), t));
            }
            continue;
        }
        if matches!(
            n.kind(),
            "array_declarator" | "init_declarator" | "function_declarator"
        ) {
            if let Some(decl) = n.child_by_field_name("declarator") {
                stack.push(decl);
                continue;
            }
            let skip_id = match n.kind() {
                "array_declarator" => n.child_by_field_name("size").map(|x| x.id()),
                "init_declarator" => n.child_by_field_name("value").map(|x| x.id()),
                "function_declarator" => n.child_by_field_name("parameters").map(|x| x.id()),
                _ => None,
            };
            let mut c = n.walk();
            for ch in n.named_children(&mut c) {
                if Some(ch.id()) != skip_id {
                    stack.push(ch);
                }
            }
            continue;
        }
        let mut c = n.walk();
        for ch in n.named_children(&mut c) {
            stack.push(ch);
        }
    }
    ordered.sort_by_key(|(b, _)| *b);
    ordered.into_iter().map(|(_, s)| s).collect()
}

/// Extracts a parameter name generically across clean C/C++ declarators and unpreprocessed
/// macro-annotated signatures (e.g., `__user`, `__maybe_unused`, `_In_`, `WINAPI`, `_Nullable`).
pub(crate) fn extract_param_name(
    param_node: Node<'_>,
    src: &str,
    extra_qualifiers: &[String],
) -> Option<String> {
    if !param_node.has_error()
        && let Some(decl) = param_node.child_by_field_name("declarator")
        && let Some(name) = extract_declarator_name(decl, src, extra_qualifiers)
        && !is_reserved_or_qualifier_macro(&name, extra_qualifiers)
        && !is_all_caps_macro_token(&name)
    {
        return Some(name);
    }

    let mut candidates = collect_param_ident_candidates(param_node, src, extra_qualifiers, true);
    if candidates.is_empty() {
        // An error-free parameter with a type node and nothing in its declarator slot is
        // genuinely unnamed (`void foo(int)` or `void foo(void)`).
        if param_node.child_by_field_name("type").is_some() && !param_node.has_error() {
            return None;
        }
        candidates = collect_param_ident_candidates(param_node, src, extra_qualifiers, false);
        if param_node.kind() == "ERROR"
            && candidates.len() <= 1
            && !text_of(param_node, src).contains('*')
        {
            return None;
        }
    }
    pick_param_ident(&candidates, extra_qualifiers).map(str::to_string)
}

#[allow(clippy::too_many_arguments)]
fn extract_cpp_function(
    fn_node: Node<'_>,
    src: &str,
    path: &RepoPath,
    language: LanguageId,
    ns: &str,
    class_stack: &[String],
    file_static_fns: &DetSet<String>,
    models: &LanguageTaintModels,
    hints: ModelHints,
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
        .and_then(|n| extract_declarator_name(n, src, &models.qualifier_macros))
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
    } else if class_stack.is_empty() && file_static_fns.contains(&raw_name) {
        let tu_qname = file_static_qname(path, &raw_name);
        (tu_qname.clone(), tu_qname, None)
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
                "parameter_declaration" | "optional_parameter_declaration" | "ERROR"
            ) {
                let raw_p = text_of(p, src).to_string();
                let p_ty = p
                    .child_by_field_name("type")
                    .map(|n| clean_cpp_type(text_of(n, src)))
                    .filter(|s| !s.is_empty());
                let p_name = extract_param_name(p, src, &models.qualifier_macros)
                    .unwrap_or_else(|| format!("__param_{}", params_info.len()));
                params_info.push((p_name, p_ty, raw_p, span_of(p)));
            }
        }
    }

    lower_cpp_body(
        qname,
        simple_name,
        recv_owner,
        return_type,
        params_info,
        body,
        src,
        path,
        language,
        file_static_fns,
        models,
        hints,
        facts,
    );
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn lower_cpp_body(
    qname: String,
    simple_name: String,
    recv_owner: Option<String>,
    return_type: Option<String>,
    params_info: Vec<(String, Option<String>, String, SourceSpan)>,
    body: Node<'_>,
    src: &str,
    path: &RepoPath,
    language: LanguageId,
    file_static_fns: &DetSet<String>,
    models: &LanguageTaintModels,
    hints: ModelHints,
    facts: &mut UnitFacts,
) {
    let arity = u16::try_from(params_info.len()).unwrap_or(u16::MAX);
    let cid = CallableId::new(path, &qname, arity);

    let (ir, child_callables) = {
        let mut lowerer = CppLowerer {
            src,
            path,
            language,
            qname: qname.clone(),
            file_static_fns,
            models,
            hints,
            imports: &facts.imports,
            cfg: CfgBuilder::new(cid, &mut facts.spans),
            child_callables: Vec::new(),
            next_closure: 0,
            label_blocks: DetMap::new(),
            break_targets: Vec::new(),
            continue_targets: Vec::new(),
            derefed_in_block: DetSet::new(),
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
        (ir, child_callables)
    };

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
