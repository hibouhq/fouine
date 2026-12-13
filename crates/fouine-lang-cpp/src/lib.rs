#![forbid(unsafe_code)]

mod decl;
mod lower;
mod macros;
mod syntax;

use tree_sitter::Parser;

use fouine_core::{
    ContentDigest, DetMap, DetSet, FileId, SkipReason, SuppressionPolicy, extract_suppressions,
};
use fouine_ir::{
    ExtractionInput, ImportScope, LanguageFrontend, LanguageId, LanguageTaintModels, SpanTable,
    UnitFacts,
};

use crate::decl::{ModelHints, collect_file_static_fns, walk_cpp_nodes};
use crate::syntax::{file_stem_module, is_header_path};

static EMPTY_MODELS: LanguageTaintModels = LanguageTaintModels::empty();

/// Tier-1 C `LanguageFrontend` (`TODO.md §7.1`) built on shared `CfgBuilder` + `FlowIR`.
pub struct CFrontend;

/// Tier-1 C/C++ `LanguageFrontend` (`ADR-015 P4`) built on shared `CfgBuilder` + `FlowIR`.
pub struct CppFrontend;

pub fn tree_sitter_language() -> tree_sitter::Language {
    tree_sitter_cpp::LANGUAGE.into()
}

impl LanguageFrontend for CFrontend {
    fn language_id(&self) -> LanguageId {
        LanguageId::C
    }

    fn grammar_version(&self) -> &'static str {
        "tree-sitter-cpp-0.23"
    }

    fn extensions(&self) -> &'static [&'static str] {
        &["c", "h"]
    }

    fn cost_weight(&self) -> u64 {
        2
    }

    fn extract_unit_facts(&self, input: &ExtractionInput<'_>) -> UnitFacts {
        extract_c_or_cpp_unit_facts(input, LanguageId::C)
    }
}

impl LanguageFrontend for CppFrontend {
    fn language_id(&self) -> LanguageId {
        LanguageId::Cpp
    }

    fn grammar_version(&self) -> &'static str {
        "tree-sitter-cpp-0.23"
    }

    fn extensions(&self) -> &'static [&'static str] {
        &["cc", "cpp", "cxx", "hpp", "hh", "hxx"]
    }

    fn cost_weight(&self) -> u64 {
        2
    }

    fn extract_unit_facts(&self, input: &ExtractionInput<'_>) -> UnitFacts {
        extract_c_or_cpp_unit_facts(input, LanguageId::Cpp)
    }
}

fn extract_c_or_cpp_unit_facts(input: &ExtractionInput<'_>, language: LanguageId) -> UnitFacts {
    if input.normalized_source.len() > input.limits.max_file_bytes {
        return skipped_unit(input, language, SkipReason::TooLarge);
    }

    let src = input.normalized_source;
    let sup = extract_suppressions(
        src,
        input.known_rule_ids,
        SuppressionPolicy::RequireJustification,
    );
    let mut facts = UnitFacts {
        file_id: FileId::from_path(input.path),
        path: input.path.clone(),
        language,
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

    // Pure-macro / declaration-free header files without `{` cannot contain struct bodies,
    // namespaces, or function definitions (`walk_cpp_nodes` only lowers braced constructs).
    if is_header_path(input.path) && !src.as_bytes().contains(&b'{') {
        return facts;
    }

    let mut parser = Parser::new();
    parser
        .set_language(&tree_sitter_cpp::LANGUAGE.into())
        .expect("tree-sitter-cpp loads");
    let Some(tree) = parser.parse(src, None) else {
        return skipped_unit(input, language, SkipReason::ParseError);
    };

    let models = input.taint_models.unwrap_or(&EMPTY_MODELS);
    let hints = ModelHints::from_models(models);
    let default_ns = file_stem_module(input.path.as_str());
    let file_static_fns = if is_header_path(input.path) {
        DetSet::new()
    } else {
        collect_file_static_fns(tree.root_node(), src, &models.qualifier_macros)
    };
    walk_cpp_nodes(
        tree.root_node(),
        src,
        input.path,
        language,
        &default_ns,
        &[],
        &file_static_fns,
        models,
        hints,
        &mut facts,
    );
    facts
}

fn skipped_unit(
    input: &ExtractionInput<'_>,
    language: LanguageId,
    reason: SkipReason,
) -> UnitFacts {
    UnitFacts {
        file_id: FileId::from_path(input.path),
        path: input.path.clone(),
        language,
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::syntax::clean_cpp_type;
    use fouine_core::{
        FuelLimits, LocalId, RepoPath, SanitizerModelId, SinkModelId, SourceModelId,
    };
    use fouine_ir::lowering::is_generic_guard_callee;
    use fouine_ir::{
        ExprSourceModel, FlowStmt, GuardKind, GuardPolarity, Operand, ParamSourceModel, Projection,
        SANITIZER_BOUNDS_CHECK_BIT, SanitizerModel, SinkModel, Terminator,
    };

    #[test]
    fn c_and_cpp_frontends_report_distinct_languages_and_extensions() {
        assert_eq!(CFrontend.language_id(), LanguageId::C);
        assert_eq!(CFrontend.extensions(), &["c", "h"]);
        assert_eq!(CppFrontend.language_id(), LanguageId::Cpp);
        assert_eq!(
            CppFrontend.extensions(),
            &["cc", "cpp", "cxx", "hpp", "hh", "hxx"]
        );
    }

    #[test]
    fn lowers_syscall_define_user_param_goto_labels_and_ptr_deref() {
        let mut models = LanguageTaintModels::default();
        models.param_sources.push(ParamSourceModel {
            model_id: SourceModelId(1),
            label_bits: 1,
            param_raw_contains: vec!["__user".into()],
            ..Default::default()
        });
        models.expr_sources.push(ExprSourceModel {
            model_id: SourceModelId(1),
            label_bits: 1,
            call_equals: vec!["read".into()],
            out_arg: Some(1),
            ..Default::default()
        });
        models.sinks.push(SinkModel {
            model_id: SinkModelId(9),
            call_equals: vec!["__ptr_deref".into()],
            ..Default::default()
        });
        models.sinks.push(SinkModel {
            model_id: SinkModelId(2),
            call_equals: vec!["system".into()],
            scan_all_args: true,
            ..Default::default()
        });

        let src = r#"
SYSCALL_DEFINE3(demo_write, unsigned int, fd, const char __user *, ubuf, size_t, count)
{
    char kbuf[64];
    char c = *ubuf;
    if (count > 64)
        goto err_out;
    read(fd, kbuf, count);
err_out:
    system(kbuf);
    return (long)c;
}
"#;
        let path = RepoPath::new("fs/demo.c").unwrap();
        let facts = CFrontend.extract_unit_facts(&ExtractionInput {
            path: &path,
            normalized_source: src,
            limits: FuelLimits::default(),
            known_rule_ids: None,
            taint_models: Some(&models),
        });
        assert_eq!(facts.language, LanguageId::C);
        let ir = facts
            .callables
            .values()
            .find(|ir| ir.qualified_name.ends_with("demo_write"))
            .expect("SYSCALL_DEFINE3 macro lowered generically as demo_write");

        let mut saw_user_source = false;
        let mut saw_read_out_source = false;
        let mut saw_ptr_deref_sink = false;
        let mut saw_label_system_sink = false;
        let mut saw_bounds_branch = false;
        let mut saw_goto = false;

        for bb in &ir.blocks {
            match bb.terminator {
                Terminator::Branch {
                    guard: GuardKind::Sanitized(SanitizerModelId(SANITIZER_BOUNDS_CHECK_BIT)),
                    polarity: GuardPolarity::Negative,
                    ..
                } => saw_bounds_branch = true,
                Terminator::Goto { .. } => saw_goto = true,
                _ => {}
            }
            for stmt in &bb.statements {
                match stmt {
                    FlowStmt::SourceAnchor {
                        model_id: SourceModelId(1),
                        place,
                        ..
                    } => {
                        if ir.params.get(1) == Some(&place.local) {
                            saw_user_source = true;
                        } else {
                            saw_read_out_source = true;
                        }
                    }
                    FlowStmt::SinkAnchor {
                        model_id: SinkModelId(9),
                        ..
                    } => saw_ptr_deref_sink = true,
                    FlowStmt::SinkAnchor {
                        model_id: SinkModelId(2),
                        ..
                    } => saw_label_system_sink = true,
                    _ => {}
                }
            }
        }
        assert!(saw_user_source, "expected __user source on arg 1");
        assert!(saw_read_out_source, "expected out_arg source on read()");
        assert!(saw_ptr_deref_sink, "expected __ptr_deref sink on *ubuf");
        assert!(
            saw_label_system_sink,
            "expected system() sink inside labeled_statement err_out:"
        );
        assert!(
            saw_bounds_branch,
            "expected count > 64 negative-polarity SANITIZER_BOUNDS_CHECK_BIT guard"
        );
        assert!(saw_goto, "expected Goto terminator for goto err_out");
    }

    #[test]
    fn extracts_generic_macro_annotated_params_and_function_macros() {
        let mut models = LanguageTaintModels::default();
        models.qualifier_macros.push("CUSTOM_TAG".into());
        models.sinks.push(SinkModel {
            model_id: SinkModelId(2),
            call_equals: vec!["system".into()],
            scan_all_args: true,
            ..Default::default()
        });

        let src = r#"
void multi_eco(
    const char __user *ubuf,
    int flags __maybe_unused,
    _In_ const char *src,
    _Out_writes_(len) char *dst,
    int (*cb)(int inner),
    char buf[MAX_N],
    const char *URL,
    int __x,
    const char __user *__p,
    CUSTOM_TAG const char *tagged
) {
    system(ubuf); system(flags); system(src); system(dst); system(cb);
    system(buf); system(URL); system(__x); system(__p); system(tagged);
}

BPF_CALL_2(bpf_helper, unsigned long, r1, const char *, msg) {
    return r1;
}

TEST_F(SecurityFixture, CommandExec) {
    system(msg);
}

PHP_FUNCTION(run_q) {
    return;
}

DEFINE_HANDLER(my_fn, int fd, const char *buf) {
    (void)fd; (void)buf;
}

struct FOO {
    FOO(int x) { (void)x; }
};
"#;
        let path = RepoPath::new("src/poly.cpp").unwrap();
        let facts = CppFrontend.extract_unit_facts(&ExtractionInput {
            path: &path,
            normalized_source: src,
            limits: FuelLimits::default(),
            known_rule_ids: None,
            taint_models: Some(&models),
        });

        let ir = facts
            .callables
            .values()
            .find(|ir| ir.qualified_name.ends_with("multi_eco"))
            .expect("multi_eco callable");
        assert_eq!(ir.params.len(), 10);
        // Every extracted parameter name must match the corresponding body identifier
        // (bound into the exact same LocalId passed to `system(...)`).
        let sink_locals: Vec<LocalId> = ir
            .blocks
            .iter()
            .flat_map(|b| &b.statements)
            .filter_map(|s| match s {
                FlowStmt::SinkAnchor {
                    model_id: SinkModelId(2),
                    place,
                    ..
                } => Some(place.local),
                _ => None,
            })
            .collect();
        assert_eq!(sink_locals, ir.params);

        assert!(
            facts
                .callables
                .values()
                .any(|ir| ir.qualified_name.ends_with("bpf_helper") && ir.params.len() == 2)
        );
        assert!(
            facts
                .callables
                .values()
                .any(|ir| ir.qualified_name.ends_with("SecurityFixture__CommandExec"))
        );
        assert!(
            facts
                .callables
                .values()
                .any(|ir| ir.qualified_name.ends_with("run_q"))
        );
        let handler = facts
            .callables
            .values()
            .find(|ir| ir.qualified_name.ends_with("my_fn"))
            .expect("DEFINE_HANDLER callable");
        assert_eq!(handler.params.len(), 2);
        assert!(
            facts
                .callables
                .values()
                .any(|ir| ir.qualified_name.ends_with("FOO::FOO") && ir.params.len() == 1)
        );
    }

    #[test]
    fn lowers_switch_break_do_while_zero_shift_and_typeof_without_false_bugs() {
        let mut models = LanguageTaintModels::default();
        models.param_sources.push(ParamSourceModel {
            model_id: SourceModelId(1),
            label_bits: 1,
            param_raw_contains: vec!["__user".into()],
            ..Default::default()
        });
        models.sinks.push(SinkModel {
            model_id: SinkModelId(9),
            call_equals: vec!["__ptr_deref".into()],
            ..Default::default()
        });
        models.sinks.push(SinkModel {
            model_id: SinkModelId(2),
            call_equals: vec!["system".into()],
            scan_all_args: true,
            ..Default::default()
        });

        let c_src = r#"
void test_c_cfg(int cmd, const char *user_cmd, const char __user *ubuf, unsigned int count, int user_shift) {
    switch (cmd) {
    case 1:
        return;
    case 2:
        system(user_cmd);
        break;
    default:
        break;
    }

    do {
        if (count <= 64)
            break;
        return;
    } while (0);
    unsigned int sz = count;

    int base = 1;
    int mask = base << user_shift;
    size_t tsz = sizeof(*ubuf);
    typeof(*ubuf) copy_val = 0;
    (void)sz; (void)mask; (void)tsz; (void)copy_val;
}
"#;
        let c_path = RepoPath::new("src/cfg.c").unwrap();
        let c_facts = CFrontend.extract_unit_facts(&ExtractionInput {
            path: &c_path,
            normalized_source: c_src,
            limits: FuelLimits::default(),
            known_rule_ids: None,
            taint_models: Some(&models),
        });
        let ir = c_facts
            .callables
            .values()
            .find(|ir| ir.qualified_name.ends_with("test_c_cfg"))
            .unwrap();

        // 1. `switch` dispatch connects to case 2 (`system(user_cmd)`) despite `case 1: return;`.
        assert!(
            ir.blocks
                .iter()
                .any(|b| b.statements.iter().any(|s| matches!(
                    s,
                    FlowStmt::SinkAnchor {
                        model_id: SinkModelId(2),
                        ..
                    }
                ))),
            "expected system() sink in case 2 after case 1 return"
        );
        // 2. `typeof(*ubuf)` and `sizeof(*ubuf)` must NOT emit `__ptr_deref`.
        assert!(
            !ir.blocks
                .iter()
                .any(|b| b.statements.iter().any(|s| matches!(
                    s,
                    FlowStmt::SinkAnchor {
                        model_id: SinkModelId(9),
                        ..
                    }
                ))),
            "unevaluated typeof(*ubuf)/sizeof(*ubuf) must not emit __ptr_deref"
        );
        // 3. C bitwise `base << user_shift` must NOT assign back into `base`.
        let base_loc = ir
            .blocks
            .iter()
            .flat_map(|b| &b.statements)
            .find_map(|s| match s {
                FlowStmt::Assign {
                    dst,
                    src: Operand::Constant(c),
                } if c == "1" => Some(dst.local),
                _ => None,
            })
            .expect("int base = 1 assignment");
        let assigned_to_base = ir
            .blocks
            .iter()
            .flat_map(|b| &b.statements)
            .filter(|s| matches!(s, FlowStmt::Assign { dst, .. } if dst.local == base_loc))
            .count();
        assert_eq!(
            assigned_to_base, 1,
            "only `int base = 1` should assign to base"
        );

        // 4. `do { if (count <= 64) break; return; } while (0)` must route true branch to post-loop `after_bb`.
        let mut branch_true_target = None;
        for b in &ir.blocks {
            if let Terminator::Branch {
                guard: GuardKind::Sanitized(SanitizerModelId(SANITIZER_BOUNDS_CHECK_BIT)),
                polarity: GuardPolarity::Positive,
                true_block,
                ..
            } = b.terminator
            {
                branch_true_target = Some(true_block);
            }
        }
        let then_bb = branch_true_target.expect("count <= 64 branch");
        let then_block = ir.blocks.iter().find(|b| b.id == then_bb).unwrap();
        assert!(matches!(then_block.terminator, Terminator::Goto { .. }));
    }

    #[test]
    fn lowers_ifdef_switch_subscript_store_compound_assign_branch_deref_and_compound_bounds() {
        let mut models = LanguageTaintModels::default();
        models.param_sources.push(ParamSourceModel {
            model_id: SourceModelId(1),
            label_bits: 1,
            param_raw_contains: vec!["__user".into()],
            ..Default::default()
        });
        models.sinks.push(SinkModel {
            model_id: SinkModelId(9),
            call_equals: vec!["__ptr_deref".into()],
            ..Default::default()
        });
        models.sinks.push(SinkModel {
            model_id: SinkModelId(2),
            call_equals: vec!["system".into()],
            scan_all_args: true,
            ..Default::default()
        });

        let c_src = r#"
void test_edge_cases(
    int cond,
    const char *cmd,
    const char __user *uptr,
    const char *kptr,
    size_t a,
    size_t b
) {
    switch (cond) {
#ifdef CONFIG_FEAT
    case 1:
        system(cmd);
        break;
#endif
    default:
        break;
    }

    char *argv[2];
    argv[0] = (char *)cmd;
    argv[1] = NULL;
    system(argv[0]);

    size_t scaled = a;
    scaled *= sizeof(int);
    system((const char *)scaled);

    const char *p = kptr;
    if (cond) {
        p = uptr;
    } else {
        volatile char x = *p;
        (void)x;
    }
    volatile char y = *p;
    (void)y;

    char buf[16];
    if (a > sizeof(buf) - 1 || b > 128)
        return;
}
"#;
        let c_path = RepoPath::new("src/edges.c").unwrap();
        let c_facts = CFrontend.extract_unit_facts(&ExtractionInput {
            path: &c_path,
            normalized_source: c_src,
            limits: FuelLimits::default(),
            known_rule_ids: None,
            taint_models: Some(&models),
        });
        let ir = c_facts
            .callables
            .values()
            .find(|ir| ir.qualified_name.ends_with("test_edge_cases"))
            .unwrap();

        // 1. #ifdef case 1, argv subscript weak store, and scaled *= sizeof(int) all reach system().
        let sys_sinks = ir
            .blocks
            .iter()
            .flat_map(|b| &b.statements)
            .filter(|s| {
                matches!(
                    s,
                    FlowStmt::SinkAnchor {
                        model_id: SinkModelId(2),
                        ..
                    }
                )
            })
            .count();
        assert_eq!(sys_sinks, 3);

        // 2. argv[1] = NULL emits StoreField { IndexAny }, NOT strong Assign overwriting argv.
        assert!(ir.blocks.iter().any(|b| {
            b.statements.iter().any(|s| {
                matches!(
                    s,
                    FlowStmt::StoreField {
                        projection: Projection::IndexAny,
                        ..
                    }
                )
            })
        }));

        // 3. `argv` subscript in pre-if block (deduped once per block across 3 accesses) +
        // `*p` in both else block and post-if join block (block-scoped deref dedup).
        let deref_sinks = ir
            .blocks
            .iter()
            .flat_map(|b| &b.statements)
            .filter(|s| {
                matches!(
                    s,
                    FlowStmt::SinkAnchor {
                        model_id: SinkModelId(9),
                        ..
                    }
                )
            })
            .count();
        assert_eq!(deref_sinks, 3);

        // 4. Compound `||` bounds guard emits primary Branch for `a` AND extra SanitizerAnchor for `b`.
        assert!(ir.blocks.iter().any(|b| matches!(
            b.terminator,
            Terminator::Branch {
                guard: GuardKind::Sanitized(SanitizerModelId(SANITIZER_BOUNDS_CHECK_BIT)),
                polarity: GuardPolarity::Negative,
                ..
            }
        )));
        assert!(ir.blocks.iter().any(|b| {
            b.statements.iter().any(|s| {
                matches!(
                    s,
                    FlowStmt::SanitizerAnchor {
                        model_id: SanitizerModelId(SANITIZER_BOUNDS_CHECK_BIT),
                        ..
                    }
                )
            })
        }));
    }

    #[test]
    fn model_driven_boolean_guard_and_zero_alloc_callee_matcher_work_generically() {
        let mut models = LanguageTaintModels::default();
        models.sanitizers.push(SanitizerModel {
            model_id: SanitizerModelId(SANITIZER_BOUNDS_CHECK_BIT),
            sanitizer_bits: 1u64 << SANITIZER_BOUNDS_CHECK_BIT,
            call_equals: vec!["custom_policy_ok".into()],
            arg_slot: Some(1),
            ..Default::default()
        });

        let c_src = r#"
void check_guard(int tag, int n) {
    if (!custom_policy_ok(tag, n))
        return;
}
"#;
        let c_path = RepoPath::new("src/guard.c").unwrap();
        let facts = CFrontend.extract_unit_facts(&ExtractionInput {
            path: &c_path,
            normalized_source: c_src,
            limits: FuelLimits::default(),
            known_rule_ids: None,
            taint_models: Some(&models),
        });
        let ir = facts
            .callables
            .values()
            .find(|ir| ir.qualified_name.ends_with("check_guard"))
            .unwrap();
        assert!(ir.blocks.iter().any(|b| {
            matches!(
                b.terminator,
                Terminator::Branch {
                    ref place,
                    guard: GuardKind::Sanitized(SanitizerModelId(SANITIZER_BOUNDS_CHECK_BIT)),
                    polarity: GuardPolarity::Negative,
                    ..
                } if place.local == ir.params[1]
            )
        }));

        assert!(is_generic_guard_callee("allowlist_check"));
        assert!(is_generic_guard_callee("set.contains"));
        assert!(is_generic_guard_callee("std::regex_match"));
        assert!(!is_generic_guard_callee("memcpy"));
        assert!(!is_generic_guard_callee("foo_bar"));
    }

    #[test]
    fn clean_cpp_type_preserves_const_suffix_identifiers() {
        assert_eq!(clean_cpp_type("const struct foo_const *"), "foo_const");
        assert_eq!(clean_cpp_type("char const *"), "char");
    }

    #[test]
    fn unary_address_of_does_not_emit_outer_ptr_deref_sink() {
        let mut models = LanguageTaintModels::default();
        models.sinks.push(SinkModel {
            model_id: SinkModelId(1),
            call_equals: vec!["__ptr_deref".into()],
            arg_slot: 0,
            ..Default::default()
        });

        let c_src = r#"
void addr_ops(struct req *p, struct outer *o, int i) {
    take_ptr(&p->len);
    take_ptr(&p->sub.len);
    take_ptr(&p[i]);
    take_ptr(&p[i].len);
    take_ptr(&(*p));
    take_ptr(&o->inner->leaf);
}
"#;
        let c_path = RepoPath::new("src/addr.c").unwrap();
        let facts = CFrontend.extract_unit_facts(&ExtractionInput {
            path: &c_path,
            normalized_source: c_src,
            limits: FuelLimits::default(),
            known_rule_ids: None,
            taint_models: Some(&models),
        });
        let ir = facts
            .callables
            .values()
            .find(|ir| ir.qualified_name.ends_with("addr_ops"))
            .expect("addr_ops callable");
        let p_local = ir.params[0];
        let o_local = ir.params[1];

        let mut p_derefs = 0usize;
        let mut o_derefs = 0usize;
        let mut total_derefs = 0usize;
        for b in &ir.blocks {
            for s in &b.statements {
                if let FlowStmt::SinkAnchor {
                    model_id: SinkModelId(1),
                    place,
                    ..
                } = s
                {
                    total_derefs += 1;
                    if place.local == p_local {
                        p_derefs += 1;
                    }
                    if place.local == o_local {
                        o_derefs += 1;
                    }
                }
            }
        }
        // Only `&o->inner->leaf` dereferences `o` (once, to read `o->inner`); `&p->len`,
        // `&p[i]`, and `&(*p)` compute addresses without dereferencing `p` or `o->inner`.
        assert_eq!(p_derefs, 0);
        assert_eq!(o_derefs, 1);
        assert_eq!(total_derefs, 1);
    }
}
