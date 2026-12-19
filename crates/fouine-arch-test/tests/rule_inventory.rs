//! Documentation-only cross-references must never enter runtime packs.
use fouine_core::{DetMap, DetSet};
use fouine_rules::{CompiledRulePack, secrets::normalize_secret_slug};

#[test]
fn inventory_matches_the_complete_embedded_catalog() {
    let pack = CompiledRulePack::embedded_default();
    let inventory = include_str!("../../../docs/rule-inventory.md");
    let mut expected = DetMap::new();
    for rule in &pack.rules {
        let id = rule.id.as_str();
        let concern = if id == "H-META-001" {
            "unclassified"
        } else {
            rule.concern.as_str()
        };
        assert!(expected.insert(id, (rule.name.as_str(), concern)).is_none());
    }
    for rule in &pack.secret_rules {
        assert!(
            expected
                .insert(&rule.id, (&rule.name, "security"))
                .is_none()
        );
    }
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../rules");
    let mut sources = DetMap::new();
    let mut origins = DetSet::new();
    for row in inventory.lines().filter(|row| row.starts_with("| H-")) {
        let cells: Vec<_> = row.split('|').map(str::trim).collect();
        let id = cells[1];
        let (name, concern) = expected
            .remove(id)
            .unwrap_or_else(|| panic!("duplicate or unknown {id}"));
        let (rule, path) = cells[2]
            .split_once("](../rules/")
            .expect("link the rule YAML");
        assert_eq!(rule.strip_prefix('['), Some(name), "{id}");
        let path = path.strip_suffix(')').unwrap();
        assert!(
            path.split('/')
                .all(|segment| !matches!(segment, "" | "." | ".."))
        );
        let ids = sources.entry(path).or_insert_with(|| {
            std::fs::read_to_string(root.join(path))
                .unwrap()
                .lines()
                .filter_map(|line| {
                    line.trim_start()
                        .trim_start_matches("- ")
                        .strip_prefix("id: ")
                })
                .map(|s| s.trim_matches('"').to_owned())
                .collect::<DetSet<_>>()
        });
        assert!(ids.contains(id), "wrong source for {id}");
        assert_eq!(cells[3], concern, "{id}");
        assert!(
            cells[4] == "—" || cells[4].contains("[`"),
            "missing ID or explicit gap for {id}"
        );
        if id.starts_with("H-SEC-") && id != "H-SEC-001" {
            let origin = cells[4].split('`').nth(1).expect("missing imported ID");
            assert!(origins.insert(origin), "duplicate origin {origin}");
            assert_eq!(normalize_secret_slug(origin), name, "{id}");
            let namespace = origin.split('.').next().unwrap();
            assert!(cells[4].ends_with(&format!("][{namespace}]")), "{id}");
        }
    }
    assert!(expected.is_empty(), "missing inventory rows: {expected:?}");
}

#[test]
fn provenance_notices_and_unapproved_comparison_guards() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let license = std::fs::read_to_string(root.join("LICENSE")).expect("LICENSE must exist");
    assert!(license.contains("Mozilla Public License"));
    let notices = std::fs::read_to_string(root.join("THIRD_PARTY_NOTICES.md"))
        .expect("THIRD_PARTY_NOTICES.md must exist");
    assert!(!notices.trim().is_empty());
    let notes = std::fs::read_to_string(root.join("docs/LICENSING-NOTES.md"))
        .expect("docs/LICENSING-NOTES.md must exist");
    assert!(!notes.trim().is_empty());

    // Blocked or unreviewed scanners must fail closed (ADR-021 §2, LICENSING-NOTES.md).
    for blocked in [
        "tflint",
        "gosec",
        "flawfinder",
        "grype",
        "osv-scanner",
        "semgrep",
        "snyk",
        "codeql",
        "unreviewed-tool",
    ] {
        assert!(
            !fouine_bench::is_reviewed_open_source_scanner(blocked),
            "expected blocked/unreviewed scanner {blocked}"
        );
        assert!(
            fouine_bench::validate_comparison_scanner(blocked).is_err(),
            "expected comparison to be disabled for {blocked}"
        );
    }

    // Conditionally reviewed open-source tools must surface explicit caveats.
    assert_eq!(
        fouine_bench::validate_comparison_scanner("fouine"),
        Ok(None)
    );
    for allowed in [
        "trivy",
        "checkov",
        "kics",
        "hadolint",
        "opengrep",
        "gitleaks",
        "kingfisher",
    ] {
        assert!(
            fouine_bench::is_reviewed_open_source_scanner(allowed),
            "expected conditionally reviewed open-source scanner {allowed}"
        );
        let caveat = fouine_bench::validate_comparison_scanner(allowed)
            .expect("allowed scanner must pass gate")
            .expect("external scanner must carry license/ruleset caveat");
        assert!(
            !caveat.trim().is_empty(),
            "empty caveat for external scanner {allowed}"
        );
    }

    // Approval records must pin SHA-256 digests and reject restricted rulesets/licenses.
    let valid_approval = fouine_bench::ComparisonApprovalRecord {
        tool: "opengrep".into(),
        version: "1.0.0".into(),
        binary_sha256: "a".repeat(64),
        engine_license: "LGPL-2.1".into(),
        checks_or_rules_license: "Apache-2.0".into(),
        corpus_license: "MIT".into(),
        reviewer: "sec-review".into(),
        permitted_channels: vec!["internal-ci".into()],
    };
    assert!(valid_approval.validate().is_ok());

    let mut bad_ruleset = valid_approval.clone();
    bad_ruleset.checks_or_rules_license = "semgrep-rules".into();
    assert!(bad_ruleset.validate().is_err());

    let mut missing_sha = valid_approval;
    missing_sha.binary_sha256 = "not-a-digest".into();
    assert!(missing_sha.validate().is_err());

    // Release workflows and rules/LICENSE must preserve licensing notices and checksums.
    assert!(root.join("rules/LICENSE").is_file());
    for wf in [
        ".github/workflows/release.yml",
        ".github/workflows/release-rules.yml",
    ] {
        let content = std::fs::read_to_string(root.join(wf)).expect("workflow must exist");
        assert!(
            content.contains("THIRD_PARTY_NOTICES.md")
                && content.contains("RULES_LICENSE")
                && content.contains("SHA256SUMS"),
            "{wf} must bundle notices, rules license, and SHA256SUMS"
        );
    }

    // Runtime FRPK v2 bytes must exclude documentation/inventory URLs and YAML sources.
    let bytes = CompiledRulePack::embedded_default().to_bytes().unwrap();
    for forbidden in ["rule-inventory.md", "checkov.io", "avd.aquasec.com"] {
        assert!(
            !bytes
                .windows(forbidden.len())
                .any(|w| w == forbidden.as_bytes()),
            "runtime pack leaked documentation reference `{forbidden}`"
        );
    }
}

#[test]
fn full_catalog_provenance_audit_enforces_clean_room_and_tool_approvals() {
    let pack = CompiledRulePack::embedded_default();
    let inventory = include_str!("../../../docs/rule-inventory.md");
    let mut source_by_id = DetMap::new();
    for row in inventory.lines().filter(|row| row.starts_with("| H-")) {
        let cells: Vec<_> = row.split('|').map(str::trim).collect();
        let id = cells[1];
        if let Some((_, path_part)) = cells[2].split_once("](../rules/") {
            let path = path_part.trim_end_matches(')');
            source_by_id.insert(id, path);
        }
    }

    let mut expected_ids = DetSet::new();
    let mut records = Vec::new();
    for rule in &pack.rules {
        let id = rule.id.as_str().to_string();
        let src = source_by_id
            .get(id.as_str())
            .copied()
            .unwrap_or("rules/unknown");
        expected_ids.insert(id.clone());
        records.push(fouine_bench::RuleProvenanceRecord {
            rule_id: id,
            source_file: src.into(),
            license: "Apache-2.0".into(),
            origin: "first-party".into(),
            attribution_ref: None,
        });
    }
    for rule in &pack.secret_rules {
        let id = rule.id.clone();
        let src = source_by_id
            .get(id.as_str())
            .copied()
            .unwrap_or("rules/secrets");
        expected_ids.insert(id.clone());
        records.push(fouine_bench::RuleProvenanceRecord {
            rule_id: id,
            source_file: src.into(),
            license: "Apache-2.0".into(),
            origin: "attributed-external-permissive".into(),
            attribution_ref: Some("THIRD_PARTY_NOTICES.md".into()),
        });
    }

    let corpora = vec![fouine_bench::CorpusProvenanceRecord {
        corpus_id: "fouine-clean-room-fixtures".into(),
        license: "Apache-2.0".into(),
        source_revision: "local-workspace".into(),
        archive_sha256: "b".repeat(64),
        clean_room_or_redacted_secrets: true,
    }];
    let tools = vec![fouine_bench::ComparisonApprovalRecord {
        tool: "kingfisher".into(),
        version: "2.22.0".into(),
        binary_sha256: "c".repeat(64),
        engine_license: "Apache-2.0".into(),
        checks_or_rules_license: "Apache-2.0".into(),
        corpus_license: "Apache-2.0".into(),
        reviewer: "sec-review".into(),
        permitted_channels: vec!["internal-ci".into()],
    }];

    let summary =
        fouine_bench::audit_provenance_manifest(&expected_ids, &records, &corpora, &tools)
            .expect("complete catalog provenance audit must pass");
    assert_eq!(summary.rules_audited, expected_ids.len());
    assert_eq!(summary.corpora_audited, 1);
    assert_eq!(summary.tool_approvals_audited, 1);

    // Fail closed on on-hold tools (gosec, flawfinder, tflint).
    for blocked in ["gosec", "flawfinder", "tflint"] {
        let mut bad_tools = tools.clone();
        bad_tools[0].tool = blocked.into();
        let errs =
            fouine_bench::audit_provenance_manifest(&expected_ids, &records, &corpora, &bad_tools)
                .expect_err("blocked tool must fail provenance audit");
        assert!(errs.iter().any(|e| e.contains(blocked)));
    }

    // Fail closed on copyleft/proprietary rule origins.
    for bad_origin in ["hadolint", "semgrep-rules"] {
        let mut bad_records = records.clone();
        bad_records[0].origin = bad_origin.into();
        let errs =
            fouine_bench::audit_provenance_manifest(&expected_ids, &bad_records, &corpora, &tools)
                .expect_err("restricted rule origin must fail provenance audit");
        assert!(errs.iter().any(|e| e.contains(bad_origin)));
    }

    // Fail closed on missing external attribution and unredacted corpora.
    let mut unattr = records.clone();
    unattr[0].origin = "external-mit".into();
    unattr[0].attribution_ref = None;
    assert!(
        fouine_bench::audit_provenance_manifest(&expected_ids, &unattr, &corpora, &tools).is_err()
    );

    let mut unredacted = corpora;
    unredacted[0].clean_room_or_redacted_secrets = false;
    assert!(
        fouine_bench::audit_provenance_manifest(&expected_ids, &records, &unredacted, &tools)
            .is_err()
    );
}
