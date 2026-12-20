use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::path::{Component, Path};

use fouine_core::{LineIndex, SpanRegion, normalize_newlines};
use fouine_worker::ScanOutput;
use tree_sitter::{Node, Parser};

pub(crate) fn filter_findings(root: &Path, max_file_bytes: usize, out: &mut ScanOutput) -> usize {
    // A selected file may include omitted regions. Never certify absence
    // for the whole file, even when this scan emitted no test findings.
    for run in &mut out.sarif.runs {
        if let Some(properties) = &mut run.properties {
            properties.hibou_coverage.target_paths.clear();
        }
    }
    let Ok(root) = root.canonicalize() else {
        return 0;
    };
    let mut parser = Parser::new();
    if parser
        .set_language(&fouine_lang_rust::tree_sitter_language())
        .is_err()
    {
        return 0;
    }
    let mut files = BTreeMap::new();
    let before = out.findings.len();
    out.findings.retain(|finding| {
        let path = finding.path.as_str();
        if !path.ends_with(".rs") {
            return true;
        }
        let spans = files
            .entry(path.to_owned())
            .or_insert_with(|| read_test_spans(&root, path, max_file_bytes, &mut parser));
        !inside_test(spans, finding.region)
    });
    for run in &mut out.sarif.runs {
        run.results.retain(|result| {
            let Some(location) = result.locations.first().map(|loc| &loc.physical_location) else {
                return true;
            };
            let Some(region) = &location.region else {
                return true;
            };
            let Some(spans) = files.get(&location.artifact_location.uri) else {
                return true;
            };
            !inside_test(
                spans,
                SpanRegion {
                    start_line: region.start_line,
                    start_column: region.start_column,
                    end_line: region.end_line,
                    end_column: region.end_column,
                },
            )
        });
    }
    before - out.findings.len()
}

fn read_test_spans(
    root: &Path,
    path: &str,
    max_file_bytes: usize,
    parser: &mut Parser,
) -> Vec<SpanRegion> {
    let path = Path::new(path);
    if !path
        .components()
        .all(|part| matches!(part, Component::Normal(_)))
    {
        return Vec::new();
    }
    let Ok(path) = root.join(path).canonicalize() else {
        return Vec::new();
    };
    if !path.starts_with(root) || !path.is_file() {
        return Vec::new();
    }
    let mut bytes = Vec::new();
    let Ok(file) = fs::File::open(path) else {
        return Vec::new();
    };
    if file
        .take(max_file_bytes.saturating_add(1) as u64)
        .read_to_end(&mut bytes)
        .is_err()
        || bytes.len() > max_file_bytes
    {
        return Vec::new();
    }
    test_spans(&normalize_newlines(&bytes), parser)
}

fn test_spans(source: &[u8], parser: &mut Parser) -> Vec<SpanRegion> {
    let Some(tree) = parser.parse(source, None) else {
        return Vec::new();
    };
    let lines = LineIndex::new(source);
    let mut pending = vec![tree.root_node()];
    let mut spans = Vec::new();
    while let Some(node) = pending.pop() {
        let mut cursor = node.walk();
        let mut test_attribute = None;
        for child in node.named_children(&mut cursor) {
            match child.kind() {
                "line_comment" | "block_comment" => {}
                "attribute_item" => {
                    if !child.has_error() && is_test_attribute(child, source) {
                        test_attribute.get_or_insert(child.start_byte());
                    }
                }
                "inner_attribute_item"
                    if !child.has_error() && is_test_attribute(child, source) =>
                {
                    if let Some(span) = lines.region(node.start_byte(), node.end_byte()) {
                        spans.push(span);
                    }
                    break;
                }
                kind => {
                    let start = test_attribute.take();
                    if let Some(start) = start
                        && !child.has_error()
                        && (kind.ends_with("_item")
                            || matches!(kind, "macro_definition" | "use_declaration"))
                    {
                        if let Some(span) = lines.region(start, child.end_byte()) {
                            spans.push(span);
                        }
                    } else {
                        pending.push(child);
                    }
                }
            }
        }
    }
    spans
}

fn is_test_attribute(node: Node<'_>, source: &[u8]) -> bool {
    let Some(attribute) = node.named_child(0) else {
        return false;
    };
    let Some(path) = attribute.named_child(0) else {
        return false;
    };
    let Some(args) = attribute.child_by_field_name("arguments") else {
        return false;
    };
    let Some(test) = args.named_child(0) else {
        return false;
    };
    path.utf8_text(source) == Ok("cfg")
        && args
            .utf8_text(source)
            .is_ok_and(|text| text.starts_with('(') && text.ends_with(')'))
        && args.child_count() == 3
        && test.utf8_text(source) == Ok("test")
}

fn inside_test(spans: &[SpanRegion], finding: SpanRegion) -> bool {
    spans.iter().any(|span| {
        (span.start_line, span.start_column) <= (finding.start_line, finding.start_column)
            && (finding.start_line, finding.start_column) < (span.end_line, span.end_column)
            && (finding.end_line, finding.end_column) <= (span.end_line, span.end_column)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unrelated_parse_errors_do_not_hide_valid_test_items() {
        let src = b"fn production() { let missing = ; }\n#[cfg(test)] mod fixtures {}";
        let mut parser = Parser::new();
        parser
            .set_language(&fouine_lang_rust::tree_sitter_language())
            .unwrap();
        assert!(parser.parse(src, None).unwrap().root_node().has_error());
        let spans = test_spans(src, &mut parser);
        assert_eq!(spans.len(), 1);
        assert_eq!(spans[0].start_line, 2);
    }

    #[test]
    fn only_filters_rust_test_items_and_nested_test_items() {
        let src = b"#[cfg(test)] mod example { fn fixture() {} } fn live() {}
#[cfg(any(test, feature = \"live\"))] fn also_live() {}
fn outer() {
    #[cfg(test)] fn nested() {}
    fn nested_live() {}
}
mod inner { #![cfg(test)] fn fixture() {} }";
        let mut parser = Parser::new();
        parser
            .set_language(&fouine_lang_rust::tree_sitter_language())
            .unwrap();
        let spans = test_spans(src, &mut parser);
        let lines = LineIndex::new(src);
        for (symbol, excluded) in [
            ("fixture", true),
            ("fn live", false),
            ("also_live", false),
            ("nested()", true),
            ("nested_live", false),
            ("mod inner", false),
            ("fixture() {} }", true),
        ] {
            let offset = std::str::from_utf8(src).unwrap().rfind(symbol).unwrap();
            let finding = lines.region(offset, offset + symbol.len()).unwrap();
            assert_eq!(inside_test(&spans, finding), excluded, "{symbol}");
        }
    }
}
