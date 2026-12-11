#![forbid(unsafe_code)]

use tree_sitter::Parser;

use fouine_core::{
    ContentDigest, DetMap, FileId, SkipReason, SuppressionPolicy, extract_suppressions,
};
use fouine_ir::{ExtractionInput, ImportScope, LanguageFrontend, LanguageId, SpanTable, UnitFacts};

/// Tier-2 CST-only Ruby `LanguageFrontend` (`ADR-015 §4 Lim 4`).
///
/// Validates file size, parses with `tree-sitter-ruby`, extracts inline suppressions, and exposes
/// the `tree_sitter::Language` for CST `SearchRule` evaluation with zero CFG boilerplate.
pub struct RubyFrontend;

pub fn tree_sitter_language() -> tree_sitter::Language {
    tree_sitter_ruby::LANGUAGE.into()
}

impl LanguageFrontend for RubyFrontend {
    fn language_id(&self) -> LanguageId {
        LanguageId::Ruby
    }

    fn grammar_version(&self) -> &'static str {
        "tree-sitter-ruby-0.23"
    }

    fn extensions(&self) -> &'static [&'static str] {
        &["rb"]
    }

    fn cost_weight(&self) -> u64 {
        1
    }

    fn extract_unit_facts(&self, input: &ExtractionInput<'_>) -> UnitFacts {
        if input.normalized_source.len() > input.limits.max_file_bytes {
            return skipped_unit(input, SkipReason::TooLarge);
        }

        let mut parser = Parser::new();
        parser
            .set_language(&tree_sitter_ruby::LANGUAGE.into())
            .expect("tree-sitter-ruby loads");
        if parser.parse(input.normalized_source, None).is_none() {
            return skipped_unit(input, SkipReason::ParseError);
        }

        let src = input.normalized_source;
        let sup = extract_suppressions(
            src,
            input.known_rule_ids,
            SuppressionPolicy::RequireJustification,
        );
        UnitFacts {
            file_id: FileId::from_path(input.path),
            path: input.path.clone(),
            language: LanguageId::Ruby,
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
        }
    }
}

fn skipped_unit(input: &ExtractionInput<'_>, reason: SkipReason) -> UnitFacts {
    UnitFacts {
        file_id: FileId::from_path(input.path),
        path: input.path.clone(),
        language: LanguageId::Ruby,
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
