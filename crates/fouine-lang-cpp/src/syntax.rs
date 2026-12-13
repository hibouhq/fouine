use tree_sitter::Node;

use fouine_core::{DetSet, RepoPath};
use fouine_ir::{GuardPolarity, SourceSpan};

/// Standard ISO C99 / C++ type qualifiers that can appear inside declarators.
pub(crate) const C_TYPE_QUALIFIERS: &[&str] = &["const", "volatile", "restrict"];

#[inline]
pub(crate) fn is_preproc_branch(kind: &str) -> bool {
    matches!(
        kind,
        "preproc_ifdef" | "preproc_if" | "preproc_else" | "preproc_elif"
    )
}

#[inline]
pub(crate) fn is_transparent_decl_container(kind: &str) -> bool {
    matches!(
        kind,
        "template_declaration" | "linkage_specification" | "declaration_list"
    ) || is_preproc_branch(kind)
}

#[inline]
pub(crate) fn text_of<'a>(node: Node<'_>, src: &'a str) -> &'a str {
    src.get(node.start_byte()..node.end_byte()).unwrap_or("")
}

#[inline]
pub(crate) fn span_of(node: Node<'_>) -> SourceSpan {
    SourceSpan::new(node.start_byte() as u32, node.end_byte() as u32)
}

#[inline]
pub(crate) fn is_valid_c_ident(s: &str) -> bool {
    let bytes = s.as_bytes();
    !bytes.is_empty()
        && (bytes[0].is_ascii_alphabetic() || bytes[0] == b'_')
        && bytes[1..]
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || b == b'_')
}

/// Identifies ISO C/C++ reserved identifiers and qualifier macros likely to be type/calling
/// annotations in unpreprocessed source (`C11 §7.1.3` / `C++ [lex.name]`: `__*` and `_[A-Z]*`),
/// ISO type qualifiers, and pack-configured `qualifier_macros`.
#[inline]
pub(crate) fn is_reserved_or_qualifier_macro(ident: &str, extra_qualifiers: &[String]) -> bool {
    C_TYPE_QUALIFIERS.contains(&ident)
        || ident.starts_with("__")
        || (ident.starts_with('_') && ident.as_bytes().get(1).is_some_and(u8::is_ascii_uppercase))
        || extra_qualifiers.iter().any(|q| q == ident)
}

/// All-caps macro/annotation token heuristic (`WINAPI`, `IN`, `OUT`, `EXPORT`), distinct from
/// lowercase/mixed-case user variable names when choosing between multiple declarator tokens.
#[inline]
pub(crate) fn is_all_caps_macro_token(ident: &str) -> bool {
    ident.len() >= 2
        && ident.bytes().any(|b| b.is_ascii_uppercase())
        && ident
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
}

/// Returns true for ISO C/C++ built-in scalar/integer/character types and `<stdint.h>`/`<stddef.h>`
/// width typedefs so C bitwise `x << y` isn't confused with C++ stream insertion `ss << y`.
#[inline]
pub(crate) fn is_iso_c_scalar_type(ty: &str) -> bool {
    let mut any = false;
    for tok in ty.split_whitespace() {
        any = true;
        let known = matches!(
            tok,
            "int"
                | "unsigned"
                | "signed"
                | "long"
                | "short"
                | "char"
                | "bool"
                | "_Bool"
                | "size_t"
                | "ssize_t"
                | "ptrdiff_t"
                | "uintptr_t"
                | "intptr_t"
                | "intmax_t"
                | "uintmax_t"
                | "wchar_t"
                | "char8_t"
                | "char16_t"
                | "char32_t"
        ) || (tok.ends_with("_t")
            && (tok.starts_with("uint") || tok.starts_with("int")));
        if !known {
            return false;
        }
    }
    any
}

pub(crate) fn clean_cpp_type(raw: &str) -> String {
    let mut s = raw.trim();
    loop {
        let prev = s;
        s = s.trim_end_matches(['*', '&', ' ', '\t']);
        for kw in [
            "const", "volatile", "restrict", "struct", "class", "enum", "typename",
        ] {
            if let Some(rest) = s.strip_prefix(kw)
                && rest.starts_with(|c: char| c.is_ascii_whitespace() || c == '*' || c == '&')
            {
                s = rest.trim_start();
            }
            if let Some(rest) = s.strip_suffix(kw)
                && rest.ends_with(|c: char| c.is_ascii_whitespace() || c == '*' || c == '&')
            {
                s = rest.trim_end();
            }
        }
        if s == prev {
            break;
        }
    }
    s.to_string()
}

pub(crate) fn collect_idents<'a>(root: Node<'_>, src: &'a str) -> DetSet<&'a str> {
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

#[inline]
pub(crate) fn is_header_path(path: &RepoPath) -> bool {
    matches!(
        path.as_str().rsplit('.').next(),
        Some("h" | "H" | "hpp" | "hh" | "hxx")
    )
}

pub(crate) fn file_stem_module(path: &str) -> String {
    let trimmed = path
        .trim_end_matches(".hpp")
        .trim_end_matches(".hxx")
        .trim_end_matches(".cpp")
        .trim_end_matches(".cxx")
        .trim_end_matches(".cc")
        .trim_end_matches(".hh")
        .trim_end_matches(".c")
        .trim_end_matches(".h");
    trimmed.replace('/', "::")
}

pub(crate) fn qualified_cpp_name(ns: &str, class_stack: &[String], leaf: &str) -> String {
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

pub(crate) fn file_static_qname(path: &RepoPath, fn_name: &str) -> String {
    let stem: String = path
        .as_str()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .collect();
    format!("__tu_static__{stem}__{fn_name}")
}

#[inline]
pub(crate) fn invert_polarity(pol: GuardPolarity) -> GuardPolarity {
    match pol {
        GuardPolarity::Positive => GuardPolarity::Negative,
        GuardPolarity::Negative => GuardPolarity::Positive,
    }
}

#[inline]
pub(crate) fn is_arrow_field_expr(node: Node<'_>, src: &str) -> bool {
    node.kind() == "field_expression"
        && node
            .child_by_field_name("operator")
            .map(|o| text_of(o, src).trim() == "->")
            .unwrap_or_else(|| text_of(node, src).contains("->"))
}

#[inline]
pub(crate) fn is_deref_pointer_expr(node: Node<'_>, src: &str) -> bool {
    node.kind() == "pointer_expression"
        && node
            .child_by_field_name("operator")
            .map(|o| text_of(o, src).trim() == "*")
            .unwrap_or_else(|| text_of(node, src).trim_start().starts_with('*'))
}

#[inline]
pub(crate) fn is_addr_of_pointer_expr(node: Node<'_>, src: &str) -> bool {
    node.kind() == "pointer_expression"
        && node
            .child_by_field_name("operator")
            .map(|o| text_of(o, src).trim() == "&")
            .unwrap_or_else(|| text_of(node, src).trim_start().starts_with('&'))
}

pub(crate) fn is_false_literal_expr(mut node: Node<'_>, src: &str) -> bool {
    loop {
        match node.kind() {
            "condition_clause" => {
                let Some(next) = node
                    .child_by_field_name("value")
                    .or_else(|| node.named_child(0))
                else {
                    return false;
                };
                node = next;
            }
            "parenthesized_expression" => {
                let Some(next) = node.named_child(0) else {
                    return false;
                };
                node = next;
            }
            _ => break,
        }
    }
    matches!(
        text_of(node, src).trim(),
        "0" | "0u" | "0l" | "0ul" | "0UL" | "false" | "NULL" | "nullptr"
    )
}
