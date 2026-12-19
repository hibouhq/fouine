use fouine_ir::LanguageId;
use fouine_rules::CompiledRulePack;

#[test]
fn large_regex_bucket_matches_independent_searches() {
    let patterns = [
        r"abcd",
        r"bcde",
        r"abcd.*",
        r"(?i)ALPHA",
        r"prefix|suffix",
        r"(optional)?end",
        r"\bfoo\s+literal",
        r"😺cat",
        r"nope[abc]",
        r"^",
        r"(?i:hello)world",
        r"short?",
    ];
    let mut yaml = String::from("rules:\n");
    for i in 0..528 {
        let pattern = patterns[i % patterns.len()];
        yaml.push_str(&format!("  - id: bench/rule{i}\n    languages: [java]\n    message: test\n    severity: WARNING\n    pattern-regex: '{pattern}'\n    metadata:\n      cwe: CWE-89\n"));
    }
    let pack = CompiledRulePack::compile_yaml_documents(&[("a.yaml", &yaml)]).unwrap();
    let oracle: Vec<_> = pack
        .rules
        .iter()
        .map(|r| regex::Regex::new(r.regex_pattern.as_ref().unwrap()).unwrap())
        .collect();
    for text in [
        "",
        "abcde alpha suffix end foo literal 😺cat HELLOworld shor",
        &"abcde".repeat(150),
    ] {
        let got: Vec<_> = pack
            .match_top_level_regex_rules(LanguageId::Java, None, text)
            .into_iter()
            .map(|m| (m.rule_id, m.normalized_match))
            .collect();
        let mut expected = Vec::new();
        for (r, re) in pack.rules.iter().zip(&oracle) {
            for m in re.find_iter(text) {
                expected.push((r.id.clone(), m.as_str().trim().to_string()));
            }
        }
        assert_eq!(got, expected);
    }
}
