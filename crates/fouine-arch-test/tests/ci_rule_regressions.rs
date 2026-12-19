use fouine_core::{DetMap, FuelLimits, RepoPath};
use fouine_iac::analyze_github_actions;
use fouine_ir::UnitFacts;

fn analyze(src: &str) -> UnitFacts {
    let path = RepoPath::new(".github/workflows/ci.yml").unwrap();
    analyze_github_actions(&path, src, &DetMap::new(), FuelLimits::default())
}

#[test]
fn polyglot_taint_checks_command_arguments_and_env_precedence() {
    let facts = analyze(
        r#"on: pull_request
env:
  INPUT: ${{ github.event.pull_request.title }}
jobs:
  build:
    env:
      OVERLAY: ${{ github.event.pull_request.title }}
    steps:
      - shell: node
        env:
          OVERLAY: trusted
        run: |
          const { INPUT: } = process.env;
          let value = process.env.INPUT;
          execSync("value"); // execSync(value)
          execSync("echo safe"); console.log(value);
          // execSync(value)
          /*
          execSync(value);
          */
          value = "constant";
          execSync(value);
          execSync(process.env.OVERLAY);
          execSync("safe"); execSync(process.env.INPUT);
          spawn("echo", [process.env.INPUT], {shell: true})
          spawn("echo", [process.env.INPUT], {shell: false})
          let other = process.env.INPUT;
          if (condition) {
          other = "constant";
          }
          execSync(other);
      - shell: python
        env:
          INPUT: trusted
        run: |
          os.system(os.environ["INPUT"])
  overridden:
    env:
      INPUT: trusted
    steps:
      - shell: node
        run: |
          execSync(process.env.INPUT);
"#,
    );
    let flows: Vec<_> = facts
        .resources
        .iter()
        .filter(|node| {
            node.attributes
                .get("issue")
                .is_some_and(|v| v == "host_tainted_command")
        })
        .collect();
    assert_eq!(flows.len(), 3, "{flows:?}");
    assert!(flows.iter().all(|flow| flow.name == "INPUT"));
}

#[test]
fn distinguishes_github_permissions_and_checks_reusable_workflow_and_container_pins() {
    let facts = analyze(
        r#"on: push
permissions: write-all
jobs:
  scoped:
    permissions: {contents: write}
    uses: owner/repo/.github/workflows/ci.yml@main
  inherited:
    uses: owner/repo/.github/workflows/ci.yml@0123456789abcdef0123456789abcdef01234567
  mutable-image:
    steps:
      - uses: docker://alpine:3
  pinned-image:
    steps:
      - uses: docker://alpine@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
"#,
    );
    for (name, write_all, unpinned) in [
        ("scoped", "false", "true"),
        ("inherited", "true", "false"),
        ("mutable-image", "true", "true"),
        ("pinned-image", "true", "false"),
    ] {
        let job = facts
            .resources
            .iter()
            .find(|node| node.name == name)
            .unwrap();
        assert_eq!(job.attributes["write_all_permissions"], write_all, "{name}");
        assert_eq!(job.attributes["has_unpinned_action"], unpinned, "{name}");
    }
}
