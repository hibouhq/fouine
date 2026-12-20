//! Original, inert workspace fixtures. Never invoke a provider, shell or renderer outside Fouine.
use fouine_core::{DetMap, DetSet, FuelLimits, RepoPath};
use fouine_iac::analyze_iac_workspace;
use fouine_ir::UnitFacts;
use fouine_rules::{CompiledRulePack, RuleMode};
use std::sync::OnceLock;

type Files = DetMap<RepoPath, String>;

fn pack() -> &'static CompiledRulePack {
    static PACK: OnceLock<CompiledRulePack> = OnceLock::new();
    PACK.get_or_init(CompiledRulePack::embedded_default)
}

fn scan(files: &Files) -> Vec<UnitFacts> {
    let mut units = analyze_iac_workspace(files, FuelLimits::default(), None);
    pack().evaluate_iac_graph_rules(&mut units);
    units
}

fn assert_case(files: &Files, expected: &[&str]) {
    assert_case_with_allowed_notice(files, expected, None);
}

fn assert_case_with_allowed_notice(files: &Files, expected: &[&str], allowed_notice: Option<&str>) {
    let units = scan(files);
    let mut ids = Vec::new();
    for u in &units {
        assert!(
            u.skipped.is_none()
                && u.boundary_notices
                    .iter()
                    .all(|(code, _)| allowed_notice == Some(code.as_str())),
            "{:?}",
            u.boundary_notices
        );
        assert!(!u.resources.is_empty(), "no facts for {}", u.path.as_str());
        for f in &u.ast_findings {
            let origin = &f.origin.as_ref().unwrap().template_span;
            let source = &files[&origin.path];
            let span = origin.span.start_byte as usize..origin.span.end_byte as usize;
            assert!(
                source.get(span).is_some_and(|s| !s.trim().is_empty()),
                "bad span for {f:?}"
            );
            assert!(
                !f.message.contains("fixture-value"),
                "argument leaked into report"
            );
            ids.push(f.rule_id.as_str());
        }
    }
    assert_eq!(units.len(), files.len(), "unparsed input {files:?}");
    ids.sort_unstable();
    assert_eq!(ids, expected, "{files:?}");
}

fn one(path: &str, text: String) -> Files {
    [(RepoPath::new(path).unwrap(), text)].into()
}

fn pod(spec: &str, container: &str) -> String {
    format!(
        "apiVersion: v1\nkind: Pod\nmetadata: {{name: worker, namespace: team}}\nspec:\n  {spec}\n  containers:\n    - name: main\n      {container}\n"
    )
}

fn rbac(subject: &str, role_ns: &str, kind: &str) -> Files {
    let mut files = one(
        "pod.yaml",
        pod("serviceAccountName: worker", "image: app:1"),
    );
    files.insert(
        RepoPath::new("binding.yaml").unwrap(),
        format!(
            "apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {{name: access, namespace: data}}
roleRef: {{apiGroup: rbac.authorization.k8s.io, kind: {kind}, name: reader}}
subjects: [{{kind: ServiceAccount, name: worker, namespace: {subject}}}]
"
        ),
    );
    files.insert(
        RepoPath::new("role.yaml").unwrap(),
        format!(
            "apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: {{name: reader, namespace: {role_ns}}}
rules: [{{apiGroups: [''], resources: [secrets], verbs: [get]}}]
"
        ),
    );
    files
}

fn policy(label: &str, namespace: &str) -> Files {
    let mut files = one(
        "pod.yaml",
        pod("", "image: app:1").replace("name: worker,", "name: worker, labels: {app: worker},"),
    );
    files.insert(
        RepoPath::new("policy.yaml").unwrap(),
        format!(
            "apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {{name: isolation, namespace: {namespace}, labels: {{owner: platform}}}}
spec:
  podSelector: {{matchLabels: {{app: {label}}}}}
"
        ),
    );
    files
}

fn pairs() -> Vec<(String, Files, Files)> {
    let mut cases = Vec::new();
    for (n, bad, good) in [
        (1, "FROM app:1\nUSER 0", "FROM app:1\nUSER 1000"),
        (2, "FROM app:latest\nUSER 1000", "FROM app:1\nUSER 1000"),
        (
            3,
            "ARG API_TOKEN=fixture-value",
            "ARG BUILD_DATE=fixture-value",
        ),
        (
            4,
            "RUN curl https://example.invalid/setup | sh",
            "RUN curl https://example.invalid/setup > setup",
        ),
        (
            5,
            "ADD https://example.invalid/archive /opt/",
            "ADD archive /opt/",
        ),
        (6, "RUN chmod 0777 /opt", "RUN chmod 0755 /opt"),
        (7, "EXPOSE 22/tcp", "EXPOSE 2222/tcp"),
    ] {
        let file = |s: &str| {
            one(
                "Dockerfile",
                if s.starts_with("FROM") {
                    format!("{s}\n")
                } else {
                    format!("FROM app:1\nUSER 1000\n{s}\n")
                },
            )
        };
        cases.push((format!("H-DOCKER-{n:03}"), file(bad), file(good)));
    }
    for (n, attr, bad, good) in [
        (1, "privileged", "true", "false"),
        (2, "runAsUser", "0", "1000"),
        (3, "image", "app:latest", "app:1"),
        (4, "allowPrivilegeEscalation", "true", "false"),
        (5, "readOnlyRootFilesystem", "false", "true"),
        (6, "capabilities", "{add: [SYS_ADMIN]}", "{drop: [ALL]}"),
        (7, "hostNetwork", "true", "false"),
        (8, "hostPID", "true", "false"),
        (9, "hostIPC", "true", "false"),
        (
            10,
            "volumes",
            "[{name: work, hostPath: {path: /work}}]",
            "[{name: work, emptyDir: {}}]",
        ),
    ] {
        let file = |v: &str| {
            let field = format!("{attr}: {v}");
            one(
                "pod.yaml",
                match n {
                    3 => pod("", &field),
                    7..=10 => pod(&field, "image: app:1"),
                    _ => pod(
                        "",
                        &format!("image: app:1\n      securityContext:\n        {field}"),
                    ),
                },
            )
        };
        cases.push((format!("H-K8S-{n:03}"), file(bad), file(good)));
    }
    let role = |resource: &str, verb: &str| {
        one(
            "role.yaml",
            format!(
                "apiVersion: rbac.authorization.k8s.io/v1\nkind: Role\nmetadata: {{name: reader}}\nrules: [{{apiGroups: [''], resources: ['{resource}'], verbs: ['{verb}']}}]\n"
            ),
        )
    };
    cases.push(("H-K8S-011".into(), role("*", "*"), role("pods", "get")));
    cases.push((
        "H-K8S-012".into(),
        rbac("team", "data", "Role"),
        rbac("another", "data", "Role"),
    ));
    cases.push((
        "H-K8S-013".into(),
        role("pods/exec", "create"),
        role("pods/log", "get"),
    ));
    cases.push((
        "H-K8S-014".into(),
        policy("other", "team"),
        policy("worker", "team"),
    ));
    for (n, kind, key, bad, good) in [
        (
            1,
            "aws_vpc_security_group_ingress_rule",
            "cidr_ipv4",
            r#""0.0.0.0/0""#,
            r#""10.0.0.0/8""#,
        ),
        (
            2,
            "aws_s3_bucket_acl",
            "acl",
            r#""public-read""#,
            r#""private""#,
        ),
        (
            3,
            "aws_iam_policy",
            "policy",
            r#"jsonencode({ Statement = [{ Effect = "Allow", Action = "*", Resource = "arn:example" }] })"#,
            r#"jsonencode({ Statement = [{ Effect = "Allow", Action = "s3:GetObject", Resource = "arn:example" }] })"#,
        ),
        (4, "aws_db_instance", "publicly_accessible", "true", "false"),
        (5, "aws_rds_cluster", "storage_encrypted", "false", "true"),
        (6, "aws_ebs_volume", "encrypted", "false", "true"),
        (7, "aws_kms_key", "enable_key_rotation", "false", "true"),
        (
            8,
            "aws_instance",
            "http_tokens",
            r#""optional""#,
            r#""required""#,
        ),
        (
            9,
            "aws_s3_bucket_public_access_block",
            "block_public_acls",
            "false",
            "true",
        ),
        (
            10,
            "google_storage_bucket_iam_member",
            "member",
            r#""allUsers""#,
            r#""user:reader@example.invalid""#,
        ),
        (
            11,
            "azurerm_storage_account",
            "min_tls_version",
            r#""TLS1_0""#,
            r#""TLS1_2""#,
        ),
        (
            12,
            "google_compute_firewall",
            "source_ranges",
            r#"["0.0.0.0/0"]"#,
            r#"["10.0.0.0/8"]"#,
        ),
    ] {
        let file = |v: &str| {
            let assignment = format!("{key} = {v}");
            let body = if n == 8 {
                format!("metadata_options {{\n    {assignment}\n  }}")
            } else {
                assignment
            };
            one(
                "main.tf",
                format!("resource \"{kind}\" \"sample\" {{\n  {body}\n}}\n"),
            )
        };
        cases.push((format!("H-TF-{n:03}"), file(bad), file(good)));
    }
    let variable = |ty: &str| {
        one(
            "main.tf",
            format!("variable \"region\" {{\n  type = {ty}\n}}\n"),
        )
    };
    cases.push((
        "H-TF-013".into(),
        variable("\"string\""),
        variable("string"),
    ));
    let module = |extra: &str| {
        let mut files = one(
            "main.tf",
            format!("module \"worker\" {{\n  source = \"./worker\"\n  count = 1\n  {extra}\n}}\n"),
        );
        files.insert(
            RepoPath::new("worker/main.tf").unwrap(),
            "variable \"name\" { default = \"worker\" }\n".into(),
        );
        files
    };
    cases.push((
        "H-TF-014".into(),
        module("for_each = {}"),
        module("# for_each = {}"),
    ));
    let output = |v: &str| one("main.tf", format!("output \"site\" {{\n value = {v}\n}}\n"));
    cases.push((
        "H-TF-015".into(),
        output(r#""${var.region}""#),
        output(r#""site-${var.region}""#),
    ));
    cases.push((
        "H-SH-001".into(),
        one(
            "Dockerfile",
            "FROM alpine:3.20\nRUN eval \"echo $MSG\"\n".into(),
        ),
        one(
            "Dockerfile",
            "FROM alpine:3.20\nRUN echo \"hello\"\n".into(),
        ),
    ));
    cases.push((
        "H-SH-002".into(),
        one(
            ".github/workflows/ci.yml",
            "name: ci\non: push\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo \"${{ github.event.issue.title }}\"\n".into(),
        ),
        one(
            ".github/workflows/ci.yml",
            "name: ci\non: push\njobs:\n  build:\n    runs-on: ubuntu-latest\n    env:\n      TITLE: ${{ github.event.issue.title }}\n    steps:\n      - run: echo \"$TITLE\"\n".into(),
        ),
    ));
    cases.push((
        "H-SH-003".into(),
        one(
            "Dockerfile",
            "ARG APP_VER=1.0\nFROM alpine:3.20\nRUN echo \"$APP_VER\"\n".into(),
        ),
        one(
            "Dockerfile",
            "ARG APP_VER=1.0\nFROM alpine:3.20\nARG APP_VER\nRUN echo \"$APP_VER\"\n".into(),
        ),
    ));
    cases.push((
        "H-SH-004".into(),
        one(
            "Dockerfile",
            "FROM alpine:3.20\nRUN [[ -f /etc/hosts ]]\n".into(),
        ),
        one(
            "Dockerfile",
            "FROM alpine:3.20\nSHELL [\"/bin/bash\", \"-c\"]\nRUN [[ -f /etc/hosts ]]\n".into(),
        ),
    ));
    cases.push((
        "H-SH-006".into(),
        one(
            "Dockerfile",
            "FROM alpine:3.20\nENV DIR=/app\nRUN rm -rf $DIR\n".into(),
        ),
        one(
            "Dockerfile",
            "FROM alpine:3.20\nENV DIR=/app\nRUN rm -rf \"$DIR\"\n".into(),
        ),
    ));
    cases.push((
        "H-SH-007".into(),
        one(
            ".github/workflows/ci.yml",
            "name: ci\non: push\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - run: curl -fsSL https://example.com/i.sh | sh\n".into(),
        ),
        one(
            ".github/workflows/ci.yml",
            "name: ci\non: push\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - run: curl -fsSL https://example.com/i.sh -o i.sh\n".into(),
        ),
    ));
    cases.push((
        "H-SH-009".into(),
        one(
            "Dockerfile",
            "FROM alpine:3.20\nRUN echo ok > /tmp/out.txt\n".into(),
        ),
        one(
            "Dockerfile",
            "FROM alpine:3.20\nRUN t=$(mktemp) && echo ok > \"$t\"\n".into(),
        ),
    ));
    cases.push((
        "H-GHA-001".into(),
        one(
            ".github/workflows/ci.yml",
            "name: ci\non: pull_request_target\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@0123456789abcdef0123456789abcdef01234567\n        with:\n          ref: ${{ github.event.pull_request.head.sha }}\n      - run: echo build\n".into(),
        ),
        one(
            ".github/workflows/ci.yml",
            "name: ci\non: pull_request\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@0123456789abcdef0123456789abcdef01234567\n        with:\n          ref: ${{ github.event.pull_request.head.sha }}\n      - run: echo build\n".into(),
        ),
    ));
    cases.push((
        "H-GHA-002".into(),
        one(
            ".github/workflows/ci.yml",
            "name: ci\non: push\npermissions: write-all\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo ok\n".into(),
        ),
        one(
            ".github/workflows/ci.yml",
            "name: ci\non: push\npermissions:\n  contents: read\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo ok\n".into(),
        ),
    ));
    cases.push((
        "H-GHA-003".into(),
        one(
            ".github/workflows/ci.yml",
            "name: ci\non: push\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n".into(),
        ),
        one(
            ".github/workflows/ci.yml",
            "name: ci\non: push\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@0123456789abcdef0123456789abcdef01234567\n".into(),
        ),
    ));
    cases.push((
        "H-GLCI-001".into(),
        one(
            ".gitlab-ci.yml",
            "build:\n  stage: build\n  only:\n    - main\n  script:\n    - echo ok\n".into(),
        ),
        one(
            ".gitlab-ci.yml",
            "build:\n  stage: build\n  rules:\n    - if: $CI_COMMIT_BRANCH\n  script:\n    - echo ok\n".into(),
        ),
    ));
    cases.push((
        "H-K8S-015".into(),
        one(
            "pod.yaml",
            pod(
                "securityContext:\n    seccompProfile:\n      type: Unconfined",
                "image: app:1",
            ),
        ),
        one(
            "pod.yaml",
            pod(
                "securityContext:\n    seccompProfile:\n      type: RuntimeDefault",
                "image: app:1",
            ),
        ),
    ));
    cases.push((
        "H-K8S-016".into(),
        one(
            "pod.yaml",
            pod("automountServiceAccountToken: true", "image: app:1"),
        ),
        one(
            "pod.yaml",
            pod("automountServiceAccountToken: false", "image: app:1"),
        ),
    ));
    cases.push((
        "H-K8S-017".into(),
        one(
            "pod.yaml",
            pod(
                "restartPolicy: Always",
                "image: app:1\n      ports:\n        - containerPort: 8080\n          hostPort: 8080",
            ),
        ),
        one(
            "pod.yaml",
            pod(
                "restartPolicy: Always",
                "image: app:1\n      ports:\n        - containerPort: 8080",
            ),
        ),
    ));
    cases.push((
        "H-TF-016".into(),
        one(
            "main.tf",
            "resource \"aws_sqs_queue\" \"jobs\" {\n  sqs_managed_sse_enabled = false\n}\n".into(),
        ),
        one(
            "main.tf",
            "resource \"aws_sqs_queue\" \"jobs\" {\n  sqs_managed_sse_enabled = true\n}\n".into(),
        ),
    ));
    cases.push((
        "H-TF-017".into(),
        one(
            "main.tf",
            "resource \"azurerm_storage_account\" \"assets\" {\n  allow_nested_items_to_be_public = true\n}\n".into(),
        ),
        one(
            "main.tf",
            "resource \"azurerm_storage_account\" \"assets\" {\n  allow_nested_items_to_be_public = false\n}\n".into(),
        ),
    ));
    cases.push((
        "H-TF-018".into(),
        one(
            "main.tf",
            "resource \"google_sql_database_instance\" \"db\" {\n  settings {\n    ip_configuration {\n      ipv4_enabled = true\n    }\n  }\n}\n".into(),
        ),
        one(
            "main.tf",
            "resource \"google_sql_database_instance\" \"db\" {\n  settings {\n    ip_configuration {\n      ipv4_enabled = false\n    }\n  }\n}\n".into(),
        ),
    ));
    let pinned_docker = |line: &str| {
        one(
            "Dockerfile",
            format!(
                "FROM alpine:3.20@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\nUSER app\n{line}\n"
            ),
        )
    };
    cases.push((
        "H-DOCKER-008".into(),
        pinned_docker("ENV NODE_TLS_REJECT_UNAUTHORIZED=0"),
        pinned_docker("ENV NODE_TLS_REJECT_UNAUTHORIZED=1"),
    ));
    cases.push((
        "H-DOCKER-009".into(),
        pinned_docker("RUN sudo apt-get update"),
        pinned_docker("RUN apt-get update"),
    ));
    cases.push((
        "H-DOCKER-010".into(),
        pinned_docker("RUN apt-get install -y ca-certificates"),
        pinned_docker("RUN apt-get install -y --no-install-recommends ca-certificates"),
    ));
    extend_cloud_and_api_pairs(&mut cases);
    cases
}

fn extend_cloud_and_api_pairs(cases: &mut Vec<(String, Files, Files)>) {
    let cfn = |kind, props: &str| {
        one(
            "template.yaml",
            format!("Resources:\n  Fixture:\n    Type: {kind}\n    Properties:\n{props}\n"),
        )
    };
    let bucket = |ignore| {
        cfn(
            "AWS::S3::Bucket",
            &format!(
                "      AccessControl: PublicRead\n      PublicAccessBlockConfiguration: {{BlockPublicAcls: false, IgnorePublicAcls: {ignore}}}\n      OwnershipControls: {{Rules: [{{ObjectOwnership: BucketOwnerPreferred}}]}}"
            ),
        )
    };
    cases.push(("H-CFN-001".into(), bucket(false), bucket(true)));

    let ingress = |cidr| {
        cfn(
            "AWS::EC2::SecurityGroup",
            &format!(
                "      GroupDescription: matrix fixture\n      SecurityGroupIngress:\n        - {{IpProtocol: -1, CidrIp: {cidr}}}"
            ),
        )
    };
    cases.push((
        "H-CFN-002".into(),
        ingress("0.0.0.0/0"),
        ingress("10.0.0.0/8"),
    ));
    let volume = |encrypted| cfn("AWS::EC2::Volume", &format!("      Encrypted: {encrypted}"));
    cases.push(("H-CFN-003".into(), volume(false), volume(true)));

    let storage = |allow| {
        one(
            "storage.json",
            format!(
                r#"{{"$schema":"https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#",
"resources":[{{"type":"Microsoft.Storage/storageAccounts","name":"matrixfixture","properties":{{"allowBlobPublicAccess":{allow}}}}}]}}"#,
            ),
        )
    };
    cases.push(("H-ARM-001".into(), storage(true), storage(false)));

    let play = |validate| {
        one(
            "playbooks/fetch.yml",
            format!(
                "- hosts: localhost\n  tasks:\n    - name: Fetch catalog\n      ansible.builtin.get_url:\n        url: https://example.invalid/catalog\n        dest: /tmp/catalog\n        validate_certs: {validate}\n"
            ),
        )
    };
    cases.push(("H-ANS-001".into(), play(false), play(true)));

    let server = |scheme| {
        one(
            "openapi.yaml",
            format!(
                "openapi: 3.0.3\nservers: [{{url: {scheme}://api.example.invalid}}]\npaths:\n  /catalog:\n    get: {{responses: {{}}}}\n"
            ),
        )
    };
    cases.push(("H-OAS-001".into(), server("http"), server("https")));
    let operation = |security| {
        one(
            "openapi.yaml",
            format!(
                "openapi: 3.0.3\nsecurity: [{{apiKey: []}}]\npaths:\n  /catalog:\n    post:\n      security: {security}\n      responses: {{}}\n"
            ),
        )
    };
    cases.push((
        "H-OAS-002".into(),
        operation("[{}]"),
        operation("[{apiKey: []}]"),
    ));

    let rds_public = |public| {
        cfn(
            "AWS::RDS::DBInstance",
            &format!("      PubliclyAccessible: {public}\n      StorageEncrypted: true"),
        )
    };
    cases.push(("H-CFN-004".into(), rds_public(true), rds_public(false)));

    let iam = |action, resource| {
        cfn(
            "AWS::IAM::Policy",
            &format!(
                "      PolicyName: app\n      PolicyDocument:\n        Statement:\n          - Effect: Allow\n            Action: {action}\n            Resource: {resource}"
            ),
        )
    };
    cases.push((
        "H-CFN-005".into(),
        iam("'*'", "'*'"),
        iam("'s3:GetObject'", "'arn:aws:s3:::example/*'"),
    ));

    let rds_enc = |encrypted| {
        cfn(
            "AWS::RDS::DBCluster",
            &format!("      StorageEncrypted: {encrypted}"),
        )
    };
    cases.push(("H-CFN-006".into(), rds_enc(false), rds_enc(true)));

    let sqs = |extra| cfn("AWS::SQS::Queue", extra);
    cases.push((
        "H-CFN-007".into(),
        sqs("      SqsManagedSseEnabled: false"),
        sqs("      SqsManagedSseEnabled: false\n      KmsMasterKeyId: alias/app-key"),
    ));

    let arm_tls = |tls| {
        one(
            "storage.json",
            format!(
                r#"{{"$schema":"https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#",
"resources":[{{"type":"Microsoft.Storage/storageAccounts","name":"matrixtls","properties":{{"minimumTlsVersion":"{tls}"}}}}]}}"#,
            ),
        )
    };
    cases.push(("H-ARM-002".into(), arm_tls("TLS1_0"), arm_tls("TLS1_2")));

    let arm_nsg = |src| {
        one(
            "nsg.json",
            format!(
                r#"{{"$schema":"https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#",
"resources":[{{"type":"Microsoft.Network/networkSecurityGroups","name":"webnsg","properties":{{"securityRules":[{{"name":"ssh","properties":{{"access":"Allow","direction":"Inbound","sourceAddressPrefix":"{src}","destinationPortRange":"22"}}}}]}}}}]}}"#,
            ),
        )
    };
    cases.push(("H-ARM-003".into(), arm_nsg("*"), arm_nsg("10.0.0.0/8")));

    let arm_sql = |access| {
        one(
            "sql.json",
            format!(
                r#"{{"$schema":"https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#",
"resources":[{{"type":"Microsoft.Sql/servers","name":"appsql","properties":{{"publicNetworkAccess":"{access}"}}}}]}}"#,
            ),
        )
    };
    cases.push(("H-ARM-004".into(), arm_sql("Enabled"), arm_sql("Disabled")));

    let ans_pipe = |cmd| {
        one(
            "playbooks/install.yml",
            format!(
                "- hosts: localhost\n  tasks:\n    - name: Setup tool\n      ansible.builtin.shell: {cmd}\n"
            ),
        )
    };
    cases.push((
        "H-ANS-002".into(),
        ans_pipe("curl -fsSL https://example.invalid/install.sh | bash"),
        ans_pipe("curl -fsSL https://example.invalid/install.sh -o /tmp/install.sh"),
    ));

    let ans_mode = |mode| {
        one(
            "playbooks/perms.yml",
            format!(
                "- hosts: localhost\n  tasks:\n    - name: Configure file\n      ansible.builtin.file:\n        path: /etc/app.conf\n        mode: \"{mode}\"\n"
            ),
        )
    };
    cases.push(("H-ANS-003".into(), ans_mode("0777"), ans_mode("0640")));

    let ans_gpg = |allow| {
        one(
            "playbooks/pkg.yml",
            format!(
                "- hosts: localhost\n  tasks:\n    - name: Install package\n      ansible.builtin.apt:\n        name: curl\n        allow_unauthenticated: {allow}\n"
            ),
        )
    };
    cases.push(("H-ANS-004".into(), ans_gpg(true), ans_gpg(false)));

    let oas_key = |location| {
        one(
            "openapi.yaml",
            format!(
                "openapi: 3.0.3\nservers: [{{url: https://api.example.invalid}}]\ncomponents:\n  securitySchemes:\n    apiKey:\n      type: apiKey\n      in: {location}\n      name: token\npaths:\n  /catalog:\n    get: {{responses: {{}}}}\n"
            ),
        )
    };
    cases.push(("H-OAS-003".into(), oas_key("query"), oas_key("header")));

    let oas_server = |extra| {
        one(
            "openapi.yaml",
            format!(
                "openapi: 3.0.3\nservers:\n  - url: https://{{tenant}}.example.invalid\n{extra}paths:\n  /catalog:\n    get: {{responses: {{}}}}\n"
            ),
        )
    };
    cases.push((
        "H-OAS-004".into(),
        oas_server(""),
        oas_server(
            "    variables:\n      tenant:\n        default: app\n        enum: [app, docs]\n",
        ),
    ));

    cases.push((
        "H-K8S-018".into(),
        one("pod.yaml", pod("restartPolicy: Always", "image: nginx")),
        one(
            "pod.yaml",
            pod("restartPolicy: Always", "image: nginx:1.27"),
        ),
    ));
    cases.push((
        "H-K8S-019".into(),
        one(
            "pod.yaml",
            pod(
                "restartPolicy: Always",
                "image: app:1\n      imagePullPolicy: Never",
            ),
        ),
        one(
            "pod.yaml",
            pod(
                "restartPolicy: Always",
                "image: app:1\n      imagePullPolicy: IfNotPresent",
            ),
        ),
    ));
    let deployment_with_policy = |container_extra: &str| {
        let mut files = one(
            "deploy.yaml",
            format!(
                "apiVersion: apps/v1\nkind: Deployment\nmetadata: {{name: web, namespace: team, labels: {{app: web}}}}\nspec:\n  selector: {{matchLabels: {{app: web}}}}\n  template:\n    metadata: {{labels: {{app: web}}}}\n    spec:\n      containers:\n        - name: web\n          image: app:1\n{container_extra}\n"
            ),
        );
        files.insert(
            RepoPath::new("netpol.yaml").unwrap(),
            "apiVersion: networking.k8s.io/v1\nkind: NetworkPolicy\nmetadata: {name: web-np, namespace: team}\nspec:\n  podSelector: {matchLabels: {app: web}}\n".into(),
        );
        files
    };
    cases.push((
        "H-K8S-020".into(),
        deployment_with_policy(""),
        deployment_with_policy("          resources: {limits: {memory: 256Mi}}"),
    ));
    cases.push((
        "H-K8S-021".into(),
        deployment_with_policy(
            "          resources: {limits: {memory: 256Mi}}\n          ports: [{containerPort: 8080}]",
        ),
        deployment_with_policy(
            "          resources: {limits: {memory: 256Mi}}\n          ports: [{containerPort: 8080}]\n          readinessProbe: {tcpSocket: {port: 8080}}",
        ),
    ));

    let tf_res = |kind, body| {
        one(
            "main.tf",
            format!("resource \"{kind}\" \"sample\" {{\n  {body}\n}}\n"),
        )
    };
    cases.push((
        "H-TF-019".into(),
        tf_res("aws_cloudtrail", "enable_logging = false"),
        tf_res("aws_cloudtrail", "enable_logging = true"),
    ));
    cases.push((
        "H-TF-020".into(),
        tf_res("aws_cloudtrail", "enable_log_file_validation = false"),
        tf_res("aws_cloudtrail", "enable_log_file_validation = true"),
    ));
    cases.push((
        "H-TF-021".into(),
        tf_res(
            "aws_s3_bucket_versioning",
            "versioning_configuration {\n    status = \"Suspended\"\n  }",
        ),
        tf_res(
            "aws_s3_bucket_versioning",
            "versioning_configuration {\n    status = \"Enabled\"\n  }",
        ),
    ));
    cases.push((
        "H-TF-022".into(),
        tf_res("aws_db_instance", "backup_retention_period = 0"),
        tf_res("aws_db_instance", "backup_retention_period = 7"),
    ));
    cases.push((
        "H-TF-023".into(),
        tf_res(
            "azurerm_kubernetes_cluster",
            "role_based_access_control_enabled = false",
        ),
        tf_res(
            "azurerm_kubernetes_cluster",
            "role_based_access_control_enabled = true",
        ),
    ));
    cases.push((
        "H-TF-024".into(),
        tf_res("google_container_cluster", "enable_legacy_abac = true"),
        tf_res("google_container_cluster", "enable_legacy_abac = false"),
    ));
    cases.push((
        "H-TF-025".into(),
        tf_res("google_container_cluster", "logging_service = \"none\""),
        tf_res(
            "google_container_cluster",
            "logging_service = \"logging.googleapis.com/kubernetes\"",
        ),
    ));

    cases.push((
        "H-GLCI-002".into(),
        one(
            ".gitlab-ci.yml",
            "build:\n  stage: build\n  image: alpine:latest\n  script:\n    - echo ok\n".into(),
        ),
        one(
            ".gitlab-ci.yml",
            "build:\n  stage: build\n  image: alpine:3.20\n  script:\n    - echo ok\n".into(),
        ),
    ));
    cases.push((
        "H-GLCI-003".into(),
        one(
            ".gitlab-ci.yml",
            "build:\n  stage: build\n  variables:\n    API_TOKEN: fixture-value\n  script:\n    - echo ok\n".into(),
        ),
        one(
            ".gitlab-ci.yml",
            "build:\n  stage: build\n  variables:\n    API_TOKEN: $CI_API_TOKEN\n  script:\n    - echo ok\n".into(),
        ),
    ));
    cases.push((
        "H-GHA-004".into(),
        one(
            ".github/workflows/ci.yml",
            "name: ci\non: pull_request_target\npermissions:\n  contents: read\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/cache@0123456789abcdef0123456789abcdef01234567\n".into(),
        ),
        one(
            ".github/workflows/ci.yml",
            "name: ci\non: pull_request\npermissions:\n  contents: read\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/cache@0123456789abcdef0123456789abcdef01234567\n".into(),
        ),
    ));
    cases.push((
        "H-GHA-005".into(),
        one(
            ".github/workflows/ci.yml",
            "name: ci\non: workflow_run\njobs:\n  dl:\n    runs-on: ubuntu-latest\n    timeout-minutes: 10\n    steps:\n      - uses: actions/download-artifact@0123456789abcdef0123456789abcdef01234567\n".into(),
        ),
        one(
            ".github/workflows/ci.yml",
            "name: ci\non: push\njobs:\n  dl:\n    runs-on: ubuntu-latest\n    timeout-minutes: 10\n    steps:\n      - uses: actions/download-artifact@0123456789abcdef0123456789abcdef01234567\n".into(),
        ),
    ));
    cases.push((
        "H-GHA-006".into(),
        one(
            ".github/workflows/ci.yml",
            "name: ci\non: push\njobs:\n  build:\n    runs-on: ubuntu-latest\n    strategy:\n      matrix:\n        os: [ubuntu-latest]\n    steps:\n      - run: echo ok\n".into(),
        ),
        one(
            ".github/workflows/ci.yml",
            "name: ci\non: push\njobs:\n  build:\n    runs-on: ubuntu-latest\n    timeout-minutes: 15\n    strategy:\n      matrix:\n        os: [ubuntu-latest]\n    steps:\n      - run: echo ok\n".into(),
        ),
    ));
    cases.push((
        "H-GHA-007".into(),
        one(
            ".github/workflows/ci.yml",
            "name: ci\non: pull_request\njobs:\n  build:\n    runs-on: self-hosted\n    timeout-minutes: 10\n    steps:\n      - run: echo ok\n".into(),
        ),
        one(
            ".github/workflows/ci.yml",
            "name: ci\non: push\njobs:\n  build:\n    runs-on: self-hosted\n    timeout-minutes: 10\n    steps:\n      - run: echo ok\n".into(),
        ),
    ));
    cases.push((
        "H-GLCI-004".into(),
        one(
            ".gitlab-ci.yml",
            "build:\n  stage: build\n  variables:\n    DOCKER_TLS_CERTDIR: \"\"\n  script:\n    - echo ok\n".into(),
        ),
        one(
            ".gitlab-ci.yml",
            "build:\n  stage: build\n  variables:\n    DOCKER_TLS_CERTDIR: \"/certs\"\n  script:\n    - echo ok\n".into(),
        ),
    ));
    cases.push((
        "H-GLCI-005".into(),
        one(
            ".gitlab-ci.yml",
            "include:\n  - remote: https://example.invalid/ci.yml\nbuild:\n  script:\n    - echo ok\n".into(),
        ),
        one(
            ".gitlab-ci.yml",
            "include:\n  - project: group/repo\n    ref: 0123456789abcdef0123456789abcdef01234567\n    file: /ci.yml\nbuild:\n  script:\n    - echo ok\n".into(),
        ),
    ));
    cases.push((
        "H-GLCI-006".into(),
        one(
            ".gitlab-ci.yml",
            "sast_scan:\n  stage: test\n  allow_failure: true\n  script:\n    - echo scan\n".into(),
        ),
        one(
            ".gitlab-ci.yml",
            "sast_scan:\n  stage: test\n  allow_failure: false\n  script:\n    - echo scan\n"
                .into(),
        ),
    ));
    cases.push((
        "H-DOCKER-011".into(),
        one(
            "Dockerfile",
            "FROM alpine:3.20\nHEALTHCHECK NONE\nUSER app\n".into(),
        ),
        one(
            "Dockerfile",
            "FROM alpine:3.20\nHEALTHCHECK CMD wget -qO- http://127.0.0.1/health\nUSER app\n"
                .into(),
        ),
    ));
    cases.push((
        "H-DOCKER-012".into(),
        one(
            "Dockerfile",
            "FROM alpine:3.20\nCOPY .env /app/.env\nUSER app\n".into(),
        ),
        one(
            "Dockerfile",
            "FROM alpine:3.20\nCOPY app.bin /app/app.bin\nUSER app\n".into(),
        ),
    ));
    cases.push((
        "H-DOCKER-013".into(),
        one(
            "Dockerfile",
            "FROM python:3.12-slim\nRUN pip install requests\nUSER app\n".into(),
        ),
        one(
            "Dockerfile",
            "FROM python:3.12-slim\nRUN pip install --no-cache-dir requests\nUSER app\n".into(),
        ),
    ));
    cases.push((
        "H-DOCKER-014".into(),
        one(
            "Dockerfile",
            "FROM alpine:3.20\nRUN apk add curl\nUSER app\n".into(),
        ),
        one(
            "Dockerfile",
            "FROM alpine:3.20\nRUN apk add --no-cache curl\nUSER app\n".into(),
        ),
    ));
    cases.push((
        "H-K8S-022".into(),
        one(
            "ingress.yaml",
            "apiVersion: networking.k8s.io/v1\nkind: Ingress\nmetadata:\n  name: web\n  namespace: prod\nspec:\n  rules:\n    - host: app.example.invalid\n      http:\n        paths:\n          - path: /\n            pathType: Prefix\n            backend:\n              service:\n                name: web\n                port:\n                  number: 80\n".into(),
        ),
        one(
            "ingress.yaml",
            "apiVersion: networking.k8s.io/v1\nkind: Ingress\nmetadata:\n  name: web\n  namespace: prod\nspec:\n  tls:\n    - hosts: [app.example.invalid]\n      secretName: web-tls\n  rules:\n    - host: app.example.invalid\n      http:\n        paths:\n          - path: /\n            pathType: Prefix\n            backend:\n              service:\n                name: web\n                port:\n                  number: 80\n".into(),
        ),
    ));
    cases.push((
        "H-K8S-023".into(),
        one(
            "sa.yaml",
            "apiVersion: v1\nkind: ServiceAccount\nmetadata:\n  name: app\n  namespace: prod\nautomountServiceAccountToken: true\n".into(),
        ),
        one(
            "sa.yaml",
            "apiVersion: v1\nkind: ServiceAccount\nmetadata:\n  name: app\n  namespace: prod\nautomountServiceAccountToken: false\n".into(),
        ),
    ));
    cases.push((
        "H-K8S-024".into(),
        one(
            "pod.yaml",
            "apiVersion: v1\nkind: Pod\nmetadata:\n  name: app\n  namespace: prod\nspec:\n  hostAliases:\n    - ip: 127.0.0.1\n      hostnames: [db.local]\n  containers:\n    - name: app\n      image: app:1.0\n".into(),
        ),
        one(
            "pod.yaml",
            "apiVersion: v1\nkind: Pod\nmetadata:\n  name: app\n  namespace: prod\nspec:\n  containers:\n    - name: app\n      image: app:1.0\n".into(),
        ),
    ));
    cases.push((
        "H-K8S-025".into(),
        one(
            "pod.yaml",
            "apiVersion: v1\nkind: Pod\nmetadata:\n  name: app\n  namespace: prod\nspec:\n  shareProcessNamespace: true\n  containers:\n    - name: app\n      image: app:1.0\n".into(),
        ),
        one(
            "pod.yaml",
            "apiVersion: v1\nkind: Pod\nmetadata:\n  name: app\n  namespace: prod\nspec:\n  shareProcessNamespace: false\n  containers:\n    - name: app\n      image: app:1.0\n".into(),
        ),
    ));
    cases.push((
        "H-TF-026".into(),
        one(
            "main.tf",
            "resource \"aws_ecr_repository\" \"r\" {\n  image_tag_mutability = \"MUTABLE\"\n}\n"
                .into(),
        ),
        one(
            "main.tf",
            "resource \"aws_ecr_repository\" \"r\" {\n  image_tag_mutability = \"IMMUTABLE\"\n}\n"
                .into(),
        ),
    ));
    cases.push((
        "H-TF-027".into(),
        one(
            "main.tf",
            "resource \"aws_sns_topic\" \"t\" {\n  name = \"alerts\"\n}\n".into(),
        ),
        one(
            "main.tf",
            "resource \"aws_sns_topic\" \"t\" {\n  name = \"alerts\"\n  kms_master_key_id = \"alias/aws/sns\"\n}\n".into(),
        ),
    ));
    cases.push((
        "H-TF-028".into(),
        one(
            "main.tf",
            "resource \"aws_dynamodb_table\" \"d\" {\n  server_side_encryption {\n    enabled = false\n  }\n}\n".into(),
        ),
        one(
            "main.tf",
            "resource \"aws_dynamodb_table\" \"d\" {\n  server_side_encryption {\n    enabled = true\n  }\n}\n".into(),
        ),
    ));
    cases.push((
        "H-TF-029".into(),
        one(
            "main.tf",
            "resource \"azurerm_key_vault\" \"kv\" {\n  purge_protection_enabled = false\n}\n"
                .into(),
        ),
        one(
            "main.tf",
            "resource \"azurerm_key_vault\" \"kv\" {\n  purge_protection_enabled = true\n}\n"
                .into(),
        ),
    ));
    cases.push((
        "H-TF-030".into(),
        one(
            "main.tf",
            "resource \"azurerm_postgresql_server\" \"pg\" {\n  ssl_enforcement_enabled = false\n}\n".into(),
        ),
        one(
            "main.tf",
            "resource \"azurerm_postgresql_server\" \"pg\" {\n  ssl_enforcement_enabled = true\n}\n".into(),
        ),
    ));
    cases.push((
        "H-TF-031".into(),
        one(
            "main.tf",
            "resource \"google_kms_crypto_key\" \"k\" {\n  purpose = \"ENCRYPT_DECRYPT\"\n}\n".into(),
        ),
        one(
            "main.tf",
            "resource \"google_kms_crypto_key\" \"k\" {\n  purpose = \"ENCRYPT_DECRYPT\"\n  rotation_period = \"7776000s\"\n}\n".into(),
        ),
    ));
    cases.push((
        "H-CFN-008".into(),
        one(
            "template.yaml",
            "AWSTemplateFormatVersion: '2010-09-09'\nResources:\n  Repo:\n    Type: AWS::ECR::Repository\n    Properties:\n      ImageTagMutability: MUTABLE\n".into(),
        ),
        one(
            "template.yaml",
            "AWSTemplateFormatVersion: '2010-09-09'\nResources:\n  Repo:\n    Type: AWS::ECR::Repository\n    Properties:\n      ImageTagMutability: IMMUTABLE\n".into(),
        ),
    ));
    cases.push((
        "H-CFN-009".into(),
        one(
            "template.yaml",
            "AWSTemplateFormatVersion: '2010-09-09'\nResources:\n  Topic:\n    Type: AWS::SNS::Topic\n    Properties:\n      TopicName: alerts\n".into(),
        ),
        one(
            "template.yaml",
            "AWSTemplateFormatVersion: '2010-09-09'\nResources:\n  Topic:\n    Type: AWS::SNS::Topic\n    Properties:\n      TopicName: alerts\n      KmsMasterKeyId: alias/aws/sns\n".into(),
        ),
    ));
    cases.push((
        "H-ARM-005".into(),
        one(
            "azuredeploy.json",
            r#"{"$schema":"https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#","contentVersion":"1.0.0.0","resources":[{"type":"Microsoft.KeyVault/vaults","apiVersion":"2023-02-01","name":"kv","properties":{"enablePurgeProtection":false}}]}"#.into(),
        ),
        one(
            "azuredeploy.json",
            r#"{"$schema":"https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#","contentVersion":"1.0.0.0","resources":[{"type":"Microsoft.KeyVault/vaults","apiVersion":"2023-02-01","name":"kv","properties":{"enablePurgeProtection":true}}]}"#.into(),
        ),
    ));
    cases.push((
        "H-ARM-006".into(),
        one(
            "azuredeploy.json",
            r#"{"$schema":"https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#","contentVersion":"1.0.0.0","resources":[{"type":"Microsoft.DBforPostgreSQL/servers","apiVersion":"2017-12-01","name":"pg","properties":{"sslEnforcement":"Disabled"}}]}"#.into(),
        ),
        one(
            "azuredeploy.json",
            r#"{"$schema":"https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#","contentVersion":"1.0.0.0","resources":[{"type":"Microsoft.DBforPostgreSQL/servers","apiVersion":"2017-12-01","name":"pg","properties":{"sslEnforcement":"Enabled"}}]}"#.into(),
        ),
    ));
    cases.push((
        "H-ANS-005".into(),
        one(
            "playbooks/auth.yml",
            "- hosts: localhost\n  tasks:\n    - name: create db user\n      postgresql_user:\n        name: app\n        password: fixture-value\n".into(),
        ),
        one(
            "playbooks/auth.yml",
            "- hosts: localhost\n  tasks:\n    - name: create db user\n      no_log: true\n      postgresql_user:\n        name: app\n        password: fixture-value\n".into(),
        ),
    ));
    cases.push((
        "H-OAS-005".into(),
        one(
            "openapi.yaml",
            "openapi: '3.0.3'\ncomponents:\n  securitySchemes:\n    basicAuth:\n      type: http\n      scheme: basic\npaths: {}\n".into(),
        ),
        one(
            "openapi.yaml",
            "openapi: '3.0.3'\ncomponents:\n  securitySchemes:\n    oauth:\n      type: oauth2\npaths: {}\n".into(),
        ),
    ));
    cases.push((
        "H-OAS-006".into(),
        one(
            "openapi.yaml",
            "openapi: '3.0.3'\ncomponents:\n  securitySchemes:\n    oauth:\n      type: oauth2\npaths:\n  /items:\n    get:\n      security:\n        - oauth: []\n      responses: {}\n".into(),
        ),
        one(
            "openapi.yaml",
            "openapi: '3.0.3'\ncomponents:\n  securitySchemes:\n    oauth:\n      type: oauth2\npaths:\n  /items:\n    get:\n      security:\n        - oauth: [read:items]\n      responses: {}\n".into(),
        ),
    ));
}

#[test]
fn cloud_and_api_rules_respect_unknowns_and_local_overrides() {
    assert_case(
        &one(
            "template.yaml",
            r#"Resources:
  Dormant:
    Type: AWS::EC2::Volume
    Condition: "Off"
    Properties: {Encrypted: false}
  Unresolved:
    Type: AWS::EC2::Volume
    Properties: {Encrypted: {Ref: EncryptionSetting}}
Conditions:
  "Off": {"Fn::Equals": ["prod", "test"]}
"#
            .into(),
        ),
        &[],
    );
    assert_case(
        &one(
            "openapi.yaml",
            r#"openapi: 3.0.3
servers: [{url: http://api.example.invalid}]
paths:
  /catalog:
    servers: [{url: https://api.example.invalid}]
    post:
      security: [{apiKey: []}]
      responses: {}
"#
            .into(),
        ),
        &[],
    );
    assert_case(
        &one(
            "openapi.yaml",
            r#"openapi: 3.0.3
servers: [{url: https://api.example.invalid}]
paths:
  /catalog:
    get:
      servers: [{url: http://api.example.invalid}]
      responses: {}
"#
            .into(),
        ),
        &["H-OAS-001"],
    );
    assert_case(
        &one(
            "infra/main.bicep",
            r#"resource acct 'Microsoft.Storage/storageAccounts@2023-01-01' = {
  properties: {
    minimumTlsVersion: 'TLS1_1'
  }
}
resource rule 'Microsoft.Network/networkSecurityGroups/securityRules@2023-05-01' = {
  properties: {
    access: 'Allow'
    direction: 'Inbound'
    sourceAddressPrefix: '0.0.0.0/0'
    destinationPortRange: '22'
  }
}
resource sql 'Microsoft.Sql/servers@2022-05-01-preview' = {
  properties: {
    publicNetworkAccess: 'Enabled'
  }
}
"#
            .into(),
        ),
        &["H-ARM-002", "H-ARM-003", "H-ARM-004"],
    );
}

#[test]
fn every_embedded_graph_rule_has_an_isolated_positive_and_safe_neighbor() {
    let cases = pairs();
    let covered: DetSet<_> = cases.iter().map(|(id, _, _)| id.as_str()).collect();
    let shipped: DetSet<_> = pack()
        .rules
        .iter()
        .filter(|r| matches!(r.mode, RuleMode::Graph(_)))
        .map(|r| r.id.as_str())
        .collect();
    assert_eq!(
        covered, shipped,
        "update paired cases with the rule catalog"
    );
    for (id, bad, good) in cases {
        for (files, expected) in [(bad, vec![id.as_str()]), (good, vec![])] {
            for (ending, final_newline) in [("\n", true), ("\r\n", true), ("\n", false)] {
                let variant = files
                    .iter()
                    .map(|(path, text)| {
                        let mut text = text.trim_end_matches('\n').replace('\n', ending);
                        if final_newline {
                            text.push_str(ending);
                        }
                        (path.clone(), text)
                    })
                    .collect();
                let allowed_notice =
                    (id == "H-GLCI-005").then_some("fouine.boundary.external_module_unresolved");
                assert_case_with_allowed_notice(&variant, &expected, allowed_notice);
            }
        }
    }
}

#[test]
fn graph_scale() {
    measure_graph(1000, 1);
}

#[test]
#[ignore = "optional timing run on an idle machine"]
fn graph_latency() {
    for count in [100, 1000, 10_000] {
        measure_graph(count, 30);
    }
}

#[allow(clippy::disallowed_methods)]
fn measure_graph(count: usize, samples: usize) {
    let input: Files = (0..count)
        .map(|i| {
            (
                RepoPath::new(format!("svc{i}/Dockerfile")).unwrap(),
                format!("FROM app:1\nUSER 1000\nRUN echo {i}\nEXPOSE 22\n"),
            )
        })
        .collect();
    let mut units = analyze_iac_workspace(&input, FuelLimits::default(), None);
    let pack = pack();
    assert_eq!(units.len(), count);
    let mut times = Vec::with_capacity(samples);
    for _ in 0..samples {
        for unit in &mut units {
            unit.ast_findings.clear();
        }
        let started = std::time::Instant::now();
        pack.evaluate_iac_graph_rules(&mut units);
        times.push(started.elapsed().as_nanos());
        assert!(
            units.iter().all(|u| {
                u.ast_findings.len() == 1 && u.ast_findings[0].rule_id == "H-DOCKER-007"
            })
        );
    }
    times.sort_unstable();
    let percentile = |p: usize| times[(p * samples).div_ceil(100) - 1];
    eprintln!(
        "graph_only files={count} samples={samples} p50_ns={} p95_ns={}",
        percentile(50),
        percentile(95)
    );
}

#[test]
fn rbac_joins_respect_referenced_kind_and_namespaces() {
    assert_case(&rbac("team", "other", "Role"), &[]);
    assert_case(&rbac("team", "data", "ClusterRole"), &[]);
    let mut files = rbac("team", "data", "ClusterRole");
    let role = files.get_mut(&RepoPath::new("role.yaml").unwrap()).unwrap();
    *role = role
        .replace("kind: Role", "kind: ClusterRole")
        .replace(", namespace: data", "");
    assert_case(&files, &["H-K8S-012"]);
}

#[test]
fn a_policy_in_another_namespace_neither_covers_nor_masks_a_gap() {
    let foreign = policy("worker", "another");
    let workload = scan(&foreign)
        .into_iter()
        .flat_map(|u| u.resources)
        .find(|r| r.kind == "Pod")
        .unwrap();
    assert_eq!(workload.attributes["has_network_policy"], "false");
    let mut files = policy("other", "team");
    files.insert(
        RepoPath::new("another.yaml").unwrap(),
        foreign[&RepoPath::new("policy.yaml").unwrap()].clone(),
    );
    assert_case(&files, &["H-K8S-014"]);
}

#[test]
fn incomplete_yaml_and_selectors_report_boundaries_without_exposing_values() {
    let mut files = policy("worker", "team");
    files.insert(
        RepoPath::new("broken.yaml").unwrap(),
        "apiVersion: v1\nkind: Pod\nspec: [fixture-value".into(),
    );
    let policy = files
        .get_mut(&RepoPath::new("policy.yaml").unwrap())
        .unwrap();
    *policy = policy.replace(
        "matchLabels: {app: worker}",
        "matchExpressions: [{key: app, operator: Exists}]",
    );
    let units = scan(&files);
    let notices: Vec<_> = units.iter().flat_map(|u| &u.boundary_notices).collect();
    assert_eq!(notices.len(), 2);
    assert!(
        notices
            .iter()
            .all(|(_, msg)| !msg.contains("fixture-value"))
    );
    let workload = units
        .iter()
        .flat_map(|u| &u.resources)
        .find(|r| r.kind == "Pod")
        .unwrap();
    assert!(!workload.attributes.contains_key("has_network_policy"));
    assert!(!workload.attributes.contains_key("missing_network_policy"));
}

#[test]
fn pod_uid_is_inherited_per_container_unless_explicitly_overridden() {
    for parent in [0, 1000] {
        for child in [None, Some(0), Some(1000)] {
            for list in ["containers", "initContainers", "ephemeralContainers"] {
                let setting = child
                    .map(|uid| format!("securityContext: {{runAsUser: {uid}}}"))
                    .unwrap_or_default();
                let mut src = pod(
                    &format!("securityContext: {{runAsUser: {parent}}}"),
                    &format!("image: app:1\n      {setting}"),
                );
                if list != "containers" {
                    src=src.replace("  containers:",&format!("  containers: [{{name: app, image: 'app:1', securityContext: {{runAsUser: 1000}}}}]\n  {list}:"));
                }
                let expected: &[&str] = if child.unwrap_or(parent) == 0 {
                    &["H-K8S-002"]
                } else {
                    &[]
                };
                assert_case(&one("pod.yaml", src), expected);
            }
        }
    }
}

#[test]
fn stage_inheritance_survives_alias_chains_and_final_overrides() {
    let named = "FROM app:1 AS stage_1\nUSER 1000\nFROM scratch\nUSER 0\nFROM stage_1";
    assert_case(&one("Dockerfile", named.into()), &[]);
    for depth in 1..=12 {
        let mut src = String::from("FROM app:1 AS base0\nUSER 1000\n");
        for i in 1..=depth {
            src.push_str(&format!("FROM base{} AS base{i}\n", i - 1));
        }
        assert_case(&one("Containerfile", src.clone()), &[]);
        src.push_str("USER 0");
        assert_case(&one("Containerfile", src), &["H-DOCKER-001"]);
    }
}

#[test]
fn compiled_pack_and_workspace_order_preserve_cross_file_results() {
    let runtime = CompiledRulePack::from_bytes(&pack().to_bytes().unwrap()).unwrap();
    let mut files = Files::new();
    for i in 0..128 {
        for (path, text) in rbac("team", if i % 2 == 0 { "data" } else { "other" }, "Role") {
            files.insert(
                RepoPath::new(format!("release{i}/{}", path.as_str())).unwrap(),
                text,
            );
        }
    }
    let baseline = scan(&files);
    let mut reversed = analyze_iac_workspace(&files, FuelLimits::default(), None);
    reversed.reverse();
    runtime.evaluate_iac_graph_rules(&mut reversed);
    reversed.reverse();
    assert_eq!(baseline, reversed);
    assert_eq!(
        baseline.iter().map(|u| u.ast_findings.len()).sum::<usize>(),
        64
    );
    for unit in baseline {
        let path = unit.path.as_str();
        let (dir, file) = path.split_once('/').unwrap();
        let release: usize = dir.strip_prefix("release").unwrap().parse().unwrap();
        let expected = usize::from(file == "pod.yaml" && release.is_multiple_of(2));
        assert_eq!(unit.ast_findings.len(), expected, "{path}");
    }
}

#[test]
fn terraform_declarations_ignore_nested_keys_and_report_incomplete_blocks() {
    let src = r#"variable "obj" {
  default = {
    type = "string"
  }
}
module "child" {
  count = 0
  args = {
    for_each = {}
  }
}"#;
    assert_case(&one("main.tf", src.into()), &[]);
    for (header, body) in [
        ("variable", "type = \"string\""),
        ("output", "value = var.x"),
        ("module", "count = 1\nfor_each = {}"),
    ] {
        let units = scan(&one("main.tf", format!("{header} \"sample\" {{\n{body}")));
        assert!(units[0].ast_findings.is_empty());
        assert_eq!(
            units[0].boundary_notices[0].0,
            "fouine.boundary.incomplete_terraform_block"
        );
    }
}

#[test]
fn concerns_survive_pack_scan_sarif_and_ide_queries() {
    use fouine_worker::{ScanConfig, scan_workspace_in_memory};
    let text = "variable \"region\" {\n  type = \"string\"\n}\n";
    let files = one("main.tf", text.into());
    let runtime = CompiledRulePack::from_bytes(&pack().to_bytes().unwrap()).unwrap();
    let out = scan_workspace_in_memory(&files, &runtime, &ScanConfig::default());
    let finding = out
        .findings
        .iter()
        .find(|f| f.rule_id.as_str() == "H-TF-013")
        .unwrap();
    assert_eq!(finding.region.start_line, 2);
    assert_eq!(
        serde_json::to_value(finding).unwrap()["concern"],
        "maintainability"
    );
    let run = serde_json::to_value(&out.sarif.runs[0]).unwrap();
    let desc = run["tool"]["driver"]["rules"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["id"] == "H-TF-013")
        .unwrap();
    assert_eq!(desc["properties"]["fouineConcern"], "maintainability");
    assert!(desc["properties"].get("security-severity").is_none());
    assert!(desc.get("relationships").is_none());
    assert_eq!(
        desc["properties"]["tags"],
        serde_json::json!(["maintainability"])
    );
    let mut ide = fouine_lsp::LspServerState::new("file:///work", None);
    let diagnostics = ide.did_open_or_change(RepoPath::new("main.tf").unwrap(), text.into());
    let data = diagnostics
        .iter()
        .find(|d| d.code == "H-TF-013")
        .unwrap()
        .data
        .as_ref()
        .unwrap();
    assert_eq!(data.concern.as_str(), "maintainability");
    assert_eq!(data.category, "iac");
    for (query, expected) in [
        ("type:iac concern:maintainability", 1),
        ("concern:security", 0),
        ("category:iac", 1),
    ] {
        let panel = ide.panel_findings_json(None, Some(query));
        assert_eq!(
            panel["findings"].as_array().unwrap().len(),
            expected,
            "{panel}"
        );
    }
}

#[test]
fn incomplete_policy_joins_are_scoped_and_rechecked_after_cache_hits() {
    use fouine_worker::{ScanConfig, scan_directory, scan_targets};
    use std::{fs, path::PathBuf};
    let root = std::env::temp_dir().join(format!("fouine-policy-{}", std::process::id()));
    fs::create_dir(&root).unwrap();
    let cfg = ScanConfig {
        cache_dir: Some(root.join(".fouine")),
        limits: FuelLimits {
            max_file_bytes: 1024,
            ..Default::default()
        },
        ..Default::default()
    };
    for (path, text) in policy("other", "team") {
        fs::write(root.join(path.as_str()), text).unwrap();
    }
    let scan = || scan_directory(&root, pack(), &cfg).unwrap();
    let gap = |out: &fouine_worker::ScanOutput| {
        out.findings
            .iter()
            .any(|f| f.rule_id.as_str() == "H-K8S-014")
    };
    assert!(gap(&scan()));
    assert!(gap(&scan()));
    for _ in 0..2 {
        let out = scan_targets(
            &root,
            &[PathBuf::from("pod.yaml"), PathBuf::from("policy.yaml")],
            pack(),
            &cfg,
        )
        .unwrap();
        assert!(!gap(&out));
        assert_eq!(
            out.sarif.runs[0]
                .properties
                .as_ref()
                .unwrap()
                .hibou_coverage
                .effective_scope,
            "partial"
        );
    }
    assert!(scan_targets(&root, &[PathBuf::from("missing.yaml")], pack(), &cfg).is_err());
    let companion = root.join("companion.yaml");
    for broken in [
        vec![0xff],
        vec![b'a'; 1025],
        b"apiVersion: v1\nkind: NetworkPolicy\nspec: [invalid".to_vec(),
    ] {
        fs::write(&companion, broken).unwrap();
        for out in [
            scan(),
            scan(),
            scan_directory(
                &root,
                pack(),
                &ScanConfig {
                    cache_dir: None,
                    ..cfg.clone()
                },
            )
            .unwrap(),
        ] {
            assert!(!gap(&out));
            assert!(!out.notifications.is_empty());
        }
    }
    fs::create_dir(root.join("other")).unwrap();
    fs::rename(&companion, root.join("other/broken.yaml")).unwrap();
    assert!(gap(&scan()), "unrelated deployment must retain its finding");
    let matching = policy("worker", "team");
    fs::write(
        &companion,
        &matching[&RepoPath::new("policy.yaml").unwrap()],
    )
    .unwrap();
    assert!(!gap(&scan()));
    assert!(!gap(&scan()));
    fs::remove_file(&companion).unwrap();
    assert!(gap(&scan()));
    let mut ide = fouine_lsp::LspServerState::new(format!("file://{}", root.display()), None);
    ide.config.limits = cfg.limits;
    fs::remove_file(root.join("other/broken.yaml")).unwrap();
    fs::write(&companion, vec![0xff; 1025]).unwrap();
    ide.index_workspace_from_disk();
    assert_eq!(ide.local_status_json()["skippedInputs"], 1);
    assert_eq!(ide.local_status_json()["incompleteCoverage"], true);
    assert!(
        ide.buffers
            .contains_key(&RepoPath::new("pod.yaml").unwrap())
    );
    assert!(
        !ide.last_findings
            .iter()
            .any(|f| f.rule_id.as_str() == "H-K8S-014")
    );
    fs::remove_file(&companion).unwrap();
    ide.handle_watched_files(&[(format!("file://{}", companion.display()), 3)]);
    assert_eq!(ide.local_status_json()["incompleteCoverage"], false);
    assert!(
        ide.last_findings
            .iter()
            .any(|f| f.rule_id.as_str() == "H-K8S-014")
    );
    fs::remove_dir_all(root).unwrap();
}
