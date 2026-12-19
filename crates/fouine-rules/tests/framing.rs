use fouine_rules::CompiledRulePack;

fn frame(json: &[u8]) -> Vec<u8> {
    let mut bytes = b"FRPK\0\0\0\x02".to_vec();
    bytes.extend(zstd::encode_all(json, 3).unwrap());
    bytes
}

#[test]
fn only_one_complete_v2_frame_is_accepted() {
    let mut pack = CompiledRulePack::empty();
    let bytes = pack.to_bytes().unwrap();
    assert_eq!(&bytes[..8], b"FRPK\0\0\0\x02");
    assert_eq!(CompiledRulePack::from_bytes(&bytes).unwrap(), pack);
    let json = serde_json::to_vec(&pack).unwrap();
    for invalid in [
        &bytes[..7],
        &bytes[..bytes.len() - 1],
        &json,
        &[&bytes[..8], &json].concat(),
        &[&bytes[..], &bytes[8..]].concat(),
    ] {
        assert!(CompiledRulePack::from_bytes(invalid).is_err());
    }
    for version in [0, 1, 3] {
        let mut bad = bytes.clone();
        bad[7] = version;
        assert!(CompiledRulePack::from_bytes(&bad).is_err());
        pack.format_version = version.into();
        assert!(pack.to_bytes().is_err());
        assert!(CompiledRulePack::from_bytes(&frame(&serde_json::to_vec(&pack).unwrap())).is_err());
    }
    let mut corrupt = bytes;
    *corrupt.last_mut().unwrap() ^= 1;
    assert!(CompiledRulePack::from_bytes(&corrupt).is_err());
}

#[test]
fn sources_and_derived_data_are_neither_shipped_nor_trusted() {
    let src = "rules:\n  - id: local/example\n    languages: [go]\n    metadata: {cwe: CWE-89}\n    pattern: run($X)\n";
    let build = |text| {
        CompiledRulePack::compile_yaml_documents(&[("private/path.yaml", text)])
            .unwrap()
            .to_bytes()
            .unwrap()
    };
    let bytes = build(src);
    assert_eq!(bytes, build(&format!("# private comment\n{src}")));
    let payload = zstd::decode_all(&bytes[8..]).unwrap();
    assert!(!String::from_utf8_lossy(&payload).contains("private"));
    let value: serde_json::Value = serde_json::from_slice(&payload).unwrap();
    for name in [
        "yaml_sources_zstd",
        "taint_specs",
        "rpack_digest",
        "taint_model_pack_digest",
    ] {
        assert!(value.get(name).is_none());
        let mut bad = value.clone();
        bad[name] = serde_json::json!([]);
        assert!(CompiledRulePack::from_bytes(&frame(&serde_json::to_vec(&bad).unwrap())).is_err());
    }
    let mut bad = value;
    let first = bad["rules"][0].clone();
    bad["rules"].as_array_mut().unwrap().push(first);
    assert!(CompiledRulePack::from_bytes(&frame(&serde_json::to_vec(&bad).unwrap())).is_err());
}

#[test]
fn minimum_engine_uses_semver_precedence() {
    let pack = CompiledRulePack::empty().with_min_engine_version("1.2.3");
    assert!(pack.check_engine_compatibility("1.2.3-rc.1").is_err());
    assert!(pack.check_engine_compatibility("invalid").is_err());
    assert!(pack.check_engine_compatibility("1.2.3+build").is_ok());
    assert!(pack.with_min_engine_version("1.2.3-").to_bytes().is_err());
}

#[test]
fn categories_are_scalar_and_security_metadata_is_consistent() {
    let source = "apiVersion: fouine.hibou.dev/v1\nkind: GraphRule\nid: local/label\nlanguages: [terraform]\nmatch: {kinds: [TerraformModule]}\n";
    let compile = |extra: &str| {
        CompiledRulePack::compile_yaml_documents(&[("local.yaml", &format!("{source}{extra}"))])
    };
    for bad in [
        "concern: [security, reliability]",
        "concern: unclassified",
        "concern: security",
        "concern: OTHER",
        "concern: performance\ncwe: CWE-89",
        "concern: performance\ntags: [security]",
        "concern: reliability\nconcern: performance",
    ] {
        assert!(compile(bad).is_err(), "{bad}");
    }
    let pack = compile("concern: performance").unwrap();
    let decoded = CompiledRulePack::from_bytes(&pack.to_bytes().unwrap()).unwrap();
    assert_eq!(decoded.rules[0].concern.as_str(), "performance");
    assert!(decoded.rules[0].cwe_ids.is_empty());
    let other = compile("concern: maintainability").unwrap();
    assert_ne!(other.rpack_digest, pack.rpack_digest);
    assert!(
        fouine_rules::diff_packs(&pack, &other)
            .render_patch()
            .contains("maintainability")
    );
    let secret = "apiVersion: fouine.hibou.dev/v1\nkind: SecretRulePack\nrules:\n  - id: local/check\n    concern: performance\n    pattern: demo\n";
    assert!(CompiledRulePack::compile_yaml_documents(&[("secret.yaml", secret)]).is_err());
}

#[test]
fn engine_floor_and_upgrade_selection_agree() {
    use fouine_rules::{
        RPACK_FORMAT, SemVer, UpgradeLevel, VersionCandidate, select_upgrade_candidate,
    };
    for v in ["0.0.9", "0.1.0-rc.1"] {
        let pack = CompiledRulePack::empty().with_min_engine_version(v);
        assert!(pack.to_bytes().is_err());
        assert!(pack.check_engine_compatibility("0.0.0-dev").is_err());
        assert!(CompiledRulePack::from_bytes(&frame(&serde_json::to_vec(&pack).unwrap())).is_err());
    }
    for bad in ["1", "1.0", "01.0.0", "1.0.0-", "1.0.0-01"] {
        assert!(SemVer::parse(bad).is_none());
    }
    let version = |s| SemVer::parse(s).unwrap();
    let candidate = |v, min| VersionCandidate {
        version: version(v),
        min_engine_version: version(min),
        format_version: RPACK_FORMAT,
        sha256: "a".repeat(64),
    };
    let opts = [
        candidate("1.0.0", "0.2.0-rc.2"),
        candidate("1.1.0", "0.2.0"),
        candidate("1.2.0-rc.1", "0.1.0"),
    ];
    let choice = select_upgrade_candidate(
        None,
        &opts,
        version("0.2.0-rc.10+linux"),
        RPACK_FORMAT,
        UpgradeLevel::Major,
    );
    assert_eq!(choice.selected.unwrap().version, version("1.0.0"));
    assert_eq!(choice.newer_requires_engine.unwrap().0, version("1.1.0"));
}

#[test]
fn minimum_engine_is_derived_from_pack_features_and_enforced_across_versions() {
    let base_pack = CompiledRulePack::compile_yaml_documents(&[(
        "base.yaml",
        "rules:\n  - id: local/go\n    languages: [go]\n    metadata: {cwe: CWE-89}\n    pattern: run($X)\n",
    )])
    .unwrap();
    assert_eq!(base_pack.min_engine_version, "0.1.0");
    assert_eq!(base_pack.derive_min_engine_version().unwrap(), "0.1.0");

    let tf_companion_pack = CompiledRulePack::compile_yaml_documents(&[(
        "tf.yaml",
        r#"apiVersion: fouine.hibou.dev/v1
kind: GraphRule
id: local/s3-pab
concern: security
cwe: [CWE-732]
languages: [terraform]
match:
  kinds: [aws_s3_bucket]
  where:
    - attr: has_public_access_block
      op: eq
      value: "false"
"#,
    )])
    .unwrap();
    assert_eq!(tf_companion_pack.min_engine_version, "0.3.0");
    assert_eq!(
        tf_companion_pack.derive_min_engine_version().unwrap(),
        "0.3.0"
    );

    let base_bytes = base_pack.to_bytes().unwrap();
    let tf_bytes = tf_companion_pack.to_bytes().unwrap();
    let future_bytes = tf_companion_pack
        .clone()
        .with_min_engine_version("0.4.0")
        .to_bytes()
        .unwrap();

    // Oldest maintained (0.0.9), minimum (0.1.0), stable (0.3.0), prerelease (0.4.0-rc.1), candidate (0.4.0).
    assert!(CompiledRulePack::from_bytes_for_engine(&base_bytes, "0.0.9").is_err());
    assert!(CompiledRulePack::from_bytes_for_engine(&base_bytes, "0.1.0").is_ok());
    assert!(CompiledRulePack::from_bytes_for_engine(&tf_bytes, "0.1.0").is_err());
    assert!(CompiledRulePack::from_bytes_for_engine(&tf_bytes, "0.2.0").is_err());
    assert!(CompiledRulePack::from_bytes_for_engine(&tf_bytes, "0.3.0").is_ok());
    assert!(CompiledRulePack::from_bytes_for_engine(&future_bytes, "0.3.0").is_err());
    assert!(CompiledRulePack::from_bytes_for_engine(&future_bytes, "0.4.0-rc.1").is_err());
    assert!(CompiledRulePack::from_bytes_for_engine(&future_bytes, "0.4.0").is_ok());

    // Spoofed wire header claiming 0.1.0 for a 0.3.0 feature pack must be rejected.
    let mut spoofed = tf_companion_pack;
    spoofed.min_engine_version = "0.1.0".into();
    assert!(spoofed.to_bytes().is_err());
    let spoofed_frame = frame(&serde_json::to_vec(&spoofed).unwrap());
    assert!(CompiledRulePack::from_bytes(&spoofed_frame).is_err());

    // Unsupported LanguageId::Unknown must be rejected on write and decode.
    let mut bad_lang = base_pack.clone();
    bad_lang.rules[0].languages = vec![fouine_ir::LanguageId::Unknown];
    assert!(bad_lang.derive_min_engine_version().is_err());
    assert!(bad_lang.to_bytes().is_err());
    let bad_lang_frame = frame(&serde_json::to_vec(&bad_lang).unwrap());
    assert!(CompiledRulePack::from_bytes(&bad_lang_frame).is_err());

    // Invalid CST PatternRegex and LanguageId::Unknown taint model must be rejected.
    let mut bad_cst = base_pack.clone();
    bad_cst.rules[0].rule_clause = Some(fouine_rules::RuleClause::MetavariableRegex {
        metavariable: "$X".into(),
        regex: "[unclosed".into(),
    });
    assert!(bad_cst.derive_min_engine_version().is_err());
    assert!(bad_cst.to_bytes().is_err());

    let mut bad_model = base_pack;
    bad_model
        .taint_models
        .by_language
        .insert(fouine_ir::LanguageId::Unknown, Default::default());
    assert!(bad_model.derive_min_engine_version().is_err());
    assert!(bad_model.to_bytes().is_err());

    // `protects` GraphJoinSpec raises the floor to 0.3.0.
    let join_pack = CompiledRulePack::compile_yaml_documents(&[(
        "join.yaml",
        r#"apiVersion: fouine.hibou.dev/v1
kind: GraphRule
id: local/TF-JOIN-001
concern: security
cwe: [CWE-732]
languages: [terraform]
match:
  kinds: [aws_s3_bucket]
  join:
    via_edge: protects
    binding_kinds: [aws_s3_bucket_public_access_block]
    subject_edge: protects
    target_edge: protects
    target_kinds: [aws_s3_bucket]
"#,
    )])
    .unwrap();
    assert_eq!(join_pack.min_engine_version, "0.3.0");
    assert_eq!(join_pack.derive_min_engine_version().unwrap(), "0.3.0");
}

#[test]
fn cst_and_taint_dsl_operators_raise_engine_floor_and_reject_secret_backtracking() {
    let base = CompiledRulePack::compile_yaml_documents(&[(
        "base.yaml",
        r#"rules:
  - id: acme/BASE-001
    name: base-rule
    concern: security
    metadata:
      cwe: ["CWE-79"]
    languages: [java]
    severity: ERROR
    message: test
    pattern: "foo($X)"
"#,
    )])
    .unwrap();
    assert_eq!(base.derive_min_engine_version().unwrap(), "0.1.0");

    for clause in [
        fouine_rules::RuleClause::FocusMetavariable("$X".into()),
        fouine_rules::RuleClause::MetavariableRegex {
            metavariable: "$X".into(),
            regex: "abc+".into(),
        },
        fouine_rules::RuleClause::MetavariablePattern {
            metavariable: "$X".into(),
            clause: Box::new(fouine_rules::RuleClause::PatternRegex("abc".into())),
        },
        fouine_rules::RuleClause::MetavariableComparison {
            metavariable: "$X".into(),
            op: fouine_rules::CmpOp::Gt,
            rhs: "1".into(),
            base: None,
            bitand_mask: None,
        },
    ] {
        let mut p = base.clone();
        p.rules[0].rule_clause = Some(clause);
        assert_eq!(p.derive_min_engine_version().unwrap(), "0.3.0");
    }

    // Dynamic taint mode with label/requires stays in DynamicTaintClauses and raises floor to 0.3.0.
    let taint_pack = CompiledRulePack::compile_yaml_documents(&[(
        "taint.yaml",
        r#"rules:
  - id: acme/TAINT-001
    name: taint-rule
    concern: security
    metadata:
      cwe: ["CWE-89"]
    languages: [java]
    severity: ERROR
    mode: taint
    message: test taint
    pattern-sources:
      - pattern: "src($X)"
        label: USER
    pattern-sinks:
      - pattern: "sink($X)"
        requires: USER
"#,
    )])
    .unwrap();
    assert_eq!(taint_pack.min_engine_version, "0.3.0");
    assert_eq!(taint_pack.derive_min_engine_version().unwrap(), "0.3.0");

    // Backtracking regex in secret path_pattern is explicitly refused.
    let mut bad_secret = base;
    bad_secret
        .secret_rules
        .push(fouine_rules::secrets::CompiledSecretRule {
            id: "acme/SEC-BAD".into(),
            name: "bad-secret".into(),
            message: "bad".into(),
            pattern: "tok_[a-z]+".into(),
            secret_group: None,
            path_pattern: Some("foo(?=bar)".into()),
            min_entropy_milli: 0,
            min_digits: 0,
            min_uppercase: 0,
            min_lowercase: 0,
            ignore_if_contains: Vec::new(),
            severity: fouine_taint::FindingSeverity::Error,
            confidence: "high".into(),
            keywords: Vec::new(),
            references: Vec::new(),
            cwe_id: 798,
        });
    assert!(bad_secret.derive_min_engine_version().is_err());
}
