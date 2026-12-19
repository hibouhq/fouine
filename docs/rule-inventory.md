# Fouine rule inventory

Reviewed 2026-12-19. Start with [Dockerfiles](#dockerfiles), [Kubernetes](#kubernetes),
[Terraform](#terraform), [code and diagnostics](#code-and-diagnostics) or
[secret detectors](#secret-detectors). Search by either tool's ID. Select a
Fouine name for the source, or run `fouine rules show ID` to inspect the compiled rule.

**Overlap** means that the linked public check addresses a related question.
These are independently researched pointers, with no imported tests or external
tool runs. They establish neither identical detection nor permission to reuse a
rule. **—** means no reviewed identifier here. It makes no claim of absence.
**Origin** identifies the specific input used by the existing secret importer.
This inventory is documentation only. Never auto-convert ignores from it.

For validation, pin each reviewed tool and check revision, run the same original
fixture and safe neighbor, then check target, origin and unknowns under
[ADR-021](adr/021-misconfiguration-coverage-and-validation.md). The reference
links reflect documentation at review time. Follow the [licensing review](LICENSING-NOTES.md)
before any external comparison. Keep records for new rules here. CI checks the
ID, source file, name and concern against the compiled catalog, and checks
imported IDs against the same normalization used during import.

## Dockerfiles

| Fouine ID | Definition | Concern | Overlap | Scope |
|---|---|---|---|---|
| H-DOCKER-001 | [final-stage-root](../rules/iac/H-DOCKER-dockerfile.yaml) | security | Checkov [`CKV_DOCKER_3`](https://www.checkov.io/5.Policy%20Index/dockerfile.html) · Checkov [`CKV_DOCKER_8`](https://www.checkov.io/5.Policy%20Index/dockerfile.html) · Trivy [`AVD-DS-0002`](https://avd.aquasec.com/misconfig/dockerfile/general/avd-ds-0002/) · KICS [`67fd0c4a-68cf-46d7-8c41-bc9fba7e40ae`](https://docs.kics.io/latest/queries/dockerfile-queries/67fd0c4a-68cf-46d7-8c41-bc9fba7e40ae/) · Hadolint [`DL3002`](https://github.com/hadolint/hadolint/wiki/DL3002) | Final stage and local alias inheritance. External image defaults are unknown. |
| H-DOCKER-002 | [latest-base-image](../rules/iac/H-DOCKER-dockerfile.yaml) | security | Checkov [`CKV_DOCKER_7`](https://www.checkov.io/5.Policy%20Index/dockerfile.html) · Trivy [`AVD-DS-0001`](https://avd.aquasec.com/misconfig/dockerfile/general/avd-ds-0001/) · Hadolint [`DL3007`](https://github.com/hadolint/hadolint/wiki/DL3007) | Explicit latest tag. Digest pins are excluded. |
| H-DOCKER-003 | [secret-in-arg-or-env](../rules/iac/H-DOCKER-dockerfile.yaml) | security | Docker [`SecretsUsedInArgOrEnv`](https://docs.docker.com/reference/build-checks/secrets-used-in-arg-or-env/) | Name heuristic. No credential validation. |
| H-DOCKER-004 | [curl-pipe-shell](../rules/iac/H-DOCKER-dockerfile.yaml) | security | KICS [`fc775e75-fcfb-4c98-b2f2-910c5858b359`](https://docs.kics.io/latest/queries/dockerfile-queries/fc775e75-fcfb-4c98-b2f2-910c5858b359/) | Requires a shell pipeline. Downloader use alone is broader. |
| H-DOCKER-005 | [add-remote-url](../rules/iac/H-DOCKER-dockerfile.yaml) | security | Checkov [`CKV_DOCKER_4`](https://www.checkov.io/5.Policy%20Index/dockerfile.html) · Trivy [`AVD-DS-0005`](https://avd.aquasec.com/misconfig/dockerfile/general/avd-ds-0005/) · KICS [`4b410d24-1cbe-4430-a632-62c9a931cf1c`](https://docs.kics.io/latest/queries/dockerfile-queries/4b410d24-1cbe-4430-a632-62c9a931cf1c/) | Remote HTTP(S) sources only. |
| H-DOCKER-006 | [chmod-777](../rules/iac/H-DOCKER-dockerfile.yaml) | security | — | Literal mode check. |
| H-DOCKER-007 | [expose-ssh](../rules/iac/H-DOCKER-dockerfile.yaml) | security | Checkov [`CKV_DOCKER_1`](https://www.checkov.io/5.Policy%20Index/dockerfile.html) · KICS [`5907595b-5b6d-4142-b173-dbb0e73fbff8`](https://docs.kics.io/latest/queries/dockerfile-queries/5907595b-5b6d-4142-b173-dbb0e73fbff8/) | Explicit SSH port. |
| H-DOCKER-008 | [tls-reject-unauthorized-zero](../rules/iac/H-DOCKER-dockerfile.yaml) | security | — | Explicit `NODE_TLS_REJECT_UNAUTHORIZED=0` in ARG/ENV. |
| H-DOCKER-009 | [run-uses-sudo](../rules/iac/H-DOCKER-dockerfile.yaml) | maintainability | — | Flags `sudo` inside `RUN`; prefer `USER`. |
| H-DOCKER-010 | [apt-get-no-install-recommends](../rules/iac/H-DOCKER-dockerfile.yaml) | performance | — | Flags `apt-get install` without `--no-install-recommends`. |
| H-DOCKER-011 | [healthcheck-none](../rules/iac/H-DOCKER-dockerfile.yaml) | reliability | — | See rule YAML for scope. |
| H-DOCKER-012 | [copy-sensitive-host-path](../rules/iac/H-DOCKER-dockerfile.yaml) | security | — | See rule YAML for scope. |
| H-DOCKER-013 | [pip-install-missing-no-cache-dir](../rules/iac/H-DOCKER-dockerfile.yaml) | performance | — | See rule YAML for scope. |
| H-DOCKER-014 | [apk-add-missing-no-cache](../rules/iac/H-DOCKER-dockerfile.yaml) | performance | — | See rule YAML for scope. |

## Kubernetes

| Fouine ID | Definition | Concern | Overlap | Scope |
|---|---|---|---|---|
| H-K8S-001 | [privileged-container](../rules/iac/H-K8S-001-privileged.yaml) | security | Checkov [`CKV_K8S_16`](https://www.checkov.io/5.Policy%20Index/kubernetes.html) · Trivy [`AVD-KSV-0017`](https://avd.aquasec.com/misconfig/kubernetes/general/avd-ksv-0017/) | Container setting, including init containers. |
| H-K8S-002 | [container-run-as-root](../rules/iac/H-K8S-kubernetes.yaml) | security | Checkov [`CKV_K8S_23`](https://www.checkov.io/5.Policy%20Index/kubernetes.html) · Trivy [`AVD-KSV-0012`](https://avd.aquasec.com/misconfig/kubernetes/general/avd-ksv-0012/) | Pod inheritance and container overrides. |
| H-K8S-003 | [mutable-latest-image-tag](../rules/iac/H-K8S-kubernetes.yaml) | security | Checkov [`CKV_K8S_14`](https://www.checkov.io/5.Policy%20Index/kubernetes.html) · Trivy [`AVD-KSV-0013`](https://avd.aquasec.com/misconfig/kubernetes/general/avd-ksv-0013/) | Tag semantics can differ for implicit tags. |
| H-K8S-004 | [container-allow-privilege-escalation](../rules/iac/H-K8S-kubernetes.yaml) | security | Checkov [`CKV_K8S_20`](https://www.checkov.io/5.Policy%20Index/kubernetes.html) · Trivy [`AVD-KSV-0001`](https://avd.aquasec.com/misconfig/kubernetes/general/avd-ksv-0001/) | Explicit escalation setting. |
| H-K8S-005 | [container-writable-root-filesystem](../rules/iac/H-K8S-kubernetes.yaml) | security | Checkov [`CKV_K8S_22`](https://www.checkov.io/5.Policy%20Index/kubernetes.html) · Trivy [`AVD-KSV-0014`](https://avd.aquasec.com/misconfig/kubernetes/general/avd-ksv-0014/) | Explicit writable root. |
| H-K8S-006 | [container-dangerous-linux-capability](../rules/iac/H-K8S-kubernetes.yaml) | security | Checkov [`CKV_K8S_36`](https://www.checkov.io/5.Policy%20Index/kubernetes.html) · Trivy [`AVD-KSV-0005`](https://avd.aquasec.com/misconfig/kubernetes/general/avd-ksv-0005/) | Selected capabilities. SYS_ADMIN is one overlap. |
| H-K8S-007 | [pod-host-network](../rules/iac/H-K8S-kubernetes.yaml) | security | Checkov [`CKV_K8S_19`](https://www.checkov.io/5.Policy%20Index/kubernetes.html) · Trivy [`AVD-KSV-0009`](https://avd.aquasec.com/misconfig/kubernetes/general/avd-ksv-0009/) | Pod network namespace. |
| H-K8S-008 | [pod-host-pid](../rules/iac/H-K8S-kubernetes.yaml) | security | Checkov [`CKV_K8S_17`](https://www.checkov.io/5.Policy%20Index/kubernetes.html) · Trivy [`AVD-KSV-0010`](https://avd.aquasec.com/misconfig/kubernetes/general/avd-ksv-0010/) | Pod process namespace. |
| H-K8S-009 | [pod-host-ipc](../rules/iac/H-K8S-kubernetes.yaml) | security | Checkov [`CKV_K8S_18`](https://www.checkov.io/5.Policy%20Index/kubernetes.html) · Trivy [`AVD-KSV-0008`](https://avd.aquasec.com/misconfig/kubernetes/general/avd-ksv-0008/) | Pod IPC namespace. |
| H-K8S-010 | [pod-host-path-volume](../rules/iac/H-K8S-kubernetes.yaml) | security | Trivy [`AVD-KSV-0023`](https://avd.aquasec.com/misconfig/kubernetes/general/avd-ksv-0023/) | Host path volume. |
| H-K8S-011 | [rbac-wildcard-permissions](../rules/iac/H-K8S-kubernetes.yaml) | security | Checkov [`CKV_K8S_49`](https://www.checkov.io/5.Policy%20Index/kubernetes.html) | Rule wildcard check. |
| H-K8S-012 | [pod-bound-to-secret-reader-role](../rules/iac/H-K8S-kubernetes.yaml) | security | KICS [`b7bca5c4-1dab-4c2c-8cbe-3050b9d59b14`](https://docs.kics.io/latest/queries/kubernetes-queries/b7bca5c4-1dab-4c2c-8cbe-3050b9d59b14/) | Fouine joins workload, subject, binding and role. A role alone is insufficient. |
| H-K8S-013 | [rbac-pod-exec-grant](../rules/iac/H-K8S-kubernetes.yaml) | security | Checkov [`CKV2_K8S_2`](https://www.checkov.io/5.Policy%20Index/kubernetes.html) · KICS [`c589f42c-7924-4871-aee2-1cede9bc7cbc`](https://docs.kics.io/latest/queries/kubernetes-queries/c589f42c-7924-4871-aee2-1cede9bc7cbc/) | Subresource and verb scope varies. |
| H-K8S-014 | [workload-missing-network-policy](../rules/iac/H-K8S-kubernetes.yaml) | security | Checkov [`CKV2_K8S_6`](https://www.checkov.io/5.Policy%20Index/kubernetes.html) | Partial graph and selector support. No proof of enforcement. |
| H-K8S-015 | [container-unconfined-seccomp](../rules/iac/H-K8S-kubernetes.yaml) | security | — | Explicit seccompProfile.type=Unconfined. |
| H-K8S-016 | [pod-automount-service-account-token](../rules/iac/H-K8S-kubernetes.yaml) | security | — | Explicit automountServiceAccountToken: true. |
| H-K8S-017 | [container-host-port](../rules/iac/H-K8S-kubernetes.yaml) | security | — | Container port with hostPort > 0. |
| H-K8S-018 | [untagged-container-image](../rules/iac/H-K8S-kubernetes.yaml) | reliability | — | Container omits image tag and digest. |
| H-K8S-019 | [mutable-tag-cached-pull-policy](../rules/iac/H-K8S-kubernetes.yaml) | reliability | — | `Never` or `IfNotPresent` on untagged/mutable tag. |
| H-K8S-020 | [workload-missing-memory-limit](../rules/iac/H-K8S-kubernetes.yaml) | reliability | — | Controller app container omits `resources.limits.memory`. |
| H-K8S-021 | [service-missing-health-probes](../rules/iac/H-K8S-kubernetes.yaml) | reliability | — | Controller app container with ports omits probes. |
| H-K8S-022 | [ingress-missing-tls](../rules/iac/H-K8S-kubernetes.yaml) | security | — | See rule YAML for scope. |
| H-K8S-023 | [service-account-automount-token](../rules/iac/H-K8S-kubernetes.yaml) | security | — | See rule YAML for scope. |
| H-K8S-024 | [pod-host-aliases](../rules/iac/H-K8S-kubernetes.yaml) | security | — | See rule YAML for scope. |
| H-K8S-025 | [pod-share-process-namespace](../rules/iac/H-K8S-kubernetes.yaml) | security | — | See rule YAML for scope. |

## Terraform

| Fouine ID | Definition | Concern | Overlap | Scope |
|---|---|---|---|---|
| H-TF-001 | [open-security-group](../rules/iac/H-TF-terraform.yaml) | security | Checkov [`CKV_AWS_24`](https://www.checkov.io/5.Policy%20Index/terraform.html) · Trivy [`AVD-AWS-0107`](https://avd.aquasec.com/misconfig/aws/ec2/avd-aws-0107/) | Public CIDR heuristic. Checkov reference is port-specific. |
| H-TF-002 | [public-s3-bucket](../rules/iac/H-TF-terraform.yaml) | security | Checkov [`CKV_AWS_20`](https://www.checkov.io/5.Policy%20Index/terraform.html) | ACL on bucket or companion. |
| H-TF-003 | [wildcard-iam-policy](../rules/iac/H-TF-terraform.yaml) | security | Checkov [`CKV_AWS_1`](https://www.checkov.io/5.Policy%20Index/terraform.html) | Text heuristic. Review action and resource scope. |
| H-TF-004 | [aws-rds-publicly-accessible](../rules/iac/H-TF-terraform.yaml) | security | Checkov [`CKV_AWS_17`](https://www.checkov.io/5.Policy%20Index/terraform.html) · Trivy [`AVD-AWS-0180`](https://avd.aquasec.com/misconfig/aws/rds/avd-aws-0180/) | Explicit public flag. |
| H-TF-005 | [aws-rds-unencrypted](../rules/iac/H-TF-terraform.yaml) | security | Checkov [`CKV_AWS_16`](https://www.checkov.io/5.Policy%20Index/terraform.html) | Explicit storage encryption value. |
| H-TF-006 | [aws-ebs-unencrypted](../rules/iac/H-TF-terraform.yaml) | security | Checkov [`CKV_AWS_3`](https://www.checkov.io/5.Policy%20Index/terraform.html) · Trivy [`AVD-AWS-0026`](https://avd.aquasec.com/misconfig/aws/ec2/avd-aws-0026/) | EBS volume only. |
| H-TF-007 | [aws-kms-no-rotation](../rules/iac/H-TF-terraform.yaml) | security | Checkov [`CKV_AWS_7`](https://www.checkov.io/5.Policy%20Index/terraform.html) | Explicit rotation flag. |
| H-TF-008 | [aws-ec2-imdsv1-allowed](../rules/iac/H-TF-terraform.yaml) | security | Checkov [`CKV_AWS_79`](https://www.checkov.io/5.Policy%20Index/terraform.html) · Trivy [`AVD-AWS-0028`](https://avd.aquasec.com/misconfig/aws/ec2/avd-aws-0028/) | Token mode on instance or launch template. |
| H-TF-009 | [aws-s3-public-access-unblocked](../rules/iac/H-TF-terraform.yaml) | security | Checkov [`CKV_AWS_53`](https://www.checkov.io/5.Policy%20Index/terraform.html) | Public ACL blocking flag. |
| H-TF-010 | [gcp-public-storage-bucket](../rules/iac/H-TF-terraform.yaml) | security | Checkov [`CKV_GCP_28`](https://www.checkov.io/5.Policy%20Index/terraform.html) | Public IAM member. |
| H-TF-011 | [azure-storage-weak-tls](../rules/iac/H-TF-terraform.yaml) | security | Checkov [`CKV_AZURE_44`](https://www.checkov.io/5.Policy%20Index/terraform.html) | TLS floor. |
| H-TF-012 | [gcp-open-firewall](../rules/iac/H-TF-terraform.yaml) | security | Checkov [`CKV_GCP_2`](https://www.checkov.io/5.Policy%20Index/terraform.html) | Source range heuristic. Check protocol and ports separately. |
| H-TF-013 | [quoted-variable-type](../rules/iac/H-TF-terraform.yaml) | maintainability | — | Quoted primitive constraints. |
| H-TF-014 | [conflicting-module-iteration](../rules/iac/H-TF-terraform.yaml) | reliability | — | [Module iteration conflict](https://opentofu.org/docs/v1.11/language/meta-arguments/count/). No stable external ID recorded. |
| H-TF-015 | [redundant-output-interpolation](../rules/iac/H-TF-terraform.yaml) | maintainability | TFLint language plugin [`terraform_deprecated_interpolation`](https://github.com/terraform-linters/tflint-ruleset-terraform/blob/main/docs/rules/terraform_deprecated_interpolation.md) | Simple output references only. Plugin documentation only, binary on hold. |
| H-TF-016 | [aws-sqs-managed-sse-disabled](../rules/iac/H-TF-terraform.yaml) | security | — | Explicit `sqs_managed_sse_enabled = false`. |
| H-TF-017 | [azure-storage-public-blob](../rules/iac/H-TF-terraform.yaml) | security | — | Explicit `allow_nested_items_to_be_public = true`. |
| H-TF-018 | [gcp-sql-public-ip](../rules/iac/H-TF-terraform.yaml) | security | — | Explicit `ipv4_enabled = true` on Cloud SQL instance. |
| H-TF-019 | [aws-cloudtrail-logging-disabled](../rules/iac/H-TF-terraform.yaml) | security | — | Explicit `enable_logging = false`. |
| H-TF-020 | [aws-cloudtrail-validation-disabled](../rules/iac/H-TF-terraform.yaml) | security | — | Explicit `enable_log_file_validation = false`. |
| H-TF-021 | [aws-s3-versioning-suspended](../rules/iac/H-TF-terraform.yaml) | reliability | — | Explicit `Suspended` or `Disabled` bucket versioning status. |
| H-TF-022 | [aws-rds-backup-disabled](../rules/iac/H-TF-terraform.yaml) | reliability | — | Explicit `backup_retention_period = 0`. |
| H-TF-023 | [azure-aks-rbac-disabled](../rules/iac/H-TF-terraform.yaml) | security | — | Explicit `role_based_access_control_enabled = false`. |
| H-TF-024 | [gcp-gke-legacy-abac-enabled](../rules/iac/H-TF-terraform.yaml) | security | — | Explicit `enable_legacy_abac = true`. |
| H-TF-025 | [gcp-gke-logging-disabled](../rules/iac/H-TF-terraform.yaml) | security | — | Explicit `logging_service = "none"`. |
| H-TF-026 | [aws-ecr-mutable-image-tags](../rules/iac/H-TF-terraform.yaml) | security | — | See rule YAML for scope. |
| H-TF-027 | [aws-sns-topic-unencrypted](../rules/iac/H-TF-terraform.yaml) | security | — | See rule YAML for scope. |
| H-TF-028 | [aws-dynamodb-encryption-disabled](../rules/iac/H-TF-terraform.yaml) | security | — | See rule YAML for scope. |
| H-TF-029 | [azure-keyvault-purge-protection-disabled](../rules/iac/H-TF-terraform.yaml) | security | — | See rule YAML for scope. |
| H-TF-030 | [azure-postgresql-ssl-disabled](../rules/iac/H-TF-terraform.yaml) | security | — | See rule YAML for scope. |
| H-TF-031 | [gcp-kms-key-rotation-disabled](../rules/iac/H-TF-terraform.yaml) | security | — | See rule YAML for scope. |

## Cloud templates, Ansible, OpenAPI and CI pipelines

| Fouine ID | Definition | Concern | Overlap |
|---|---|---|---|
| H-ANS-001 | [certificate-validation-disabled](../rules/iac/H-ANS-tls.yaml) | security | — |
| H-ANS-002 | [shell-pipe-download](../rules/iac/H-ANS-tls.yaml) | security | — |
| H-ANS-003 | [world-writable-mode](../rules/iac/H-ANS-tls.yaml) | security | — |
| H-ANS-004 | [package-gpg-verification-disabled](../rules/iac/H-ANS-tls.yaml) | security | — |
| H-ANS-005 | [credential-task-missing-no-log](../rules/iac/H-ANS-tls.yaml) | security | — |
| H-ARM-001 | [storage-public-blob-access-allowed](../rules/iac/H-ARM-azure-storage.yaml) | security | — |
| H-ARM-002 | [storage-weak-tls](../rules/iac/H-ARM-azure-storage.yaml) | security | — |
| H-ARM-003 | [nsg-unrestricted-ingress](../rules/iac/H-ARM-azure-storage.yaml) | security | — |
| H-ARM-004 | [sql-public-network-access](../rules/iac/H-ARM-azure-storage.yaml) | security | — |
| H-ARM-005 | [keyvault-purge-protection-disabled](../rules/iac/H-ARM-azure-storage.yaml) | security | — |
| H-ARM-006 | [postgresql-ssl-disabled](../rules/iac/H-ARM-azure-storage.yaml) | security | — |
| H-CFN-001 | [public-s3-acl](../rules/iac/H-CFN-cloudformation.yaml) | security | — |
| H-CFN-002 | [unrestricted-ingress](../rules/iac/H-CFN-cloudformation.yaml) | security | — |
| H-CFN-003 | [ebs-encryption-disabled](../rules/iac/H-CFN-cloudformation.yaml) | security | — |
| H-CFN-004 | [rds-publicly-accessible](../rules/iac/H-CFN-cloudformation.yaml) | security | — |
| H-CFN-005 | [iam-wildcard-policy](../rules/iac/H-CFN-cloudformation.yaml) | security | — |
| H-CFN-006 | [rds-storage-unencrypted](../rules/iac/H-CFN-cloudformation.yaml) | security | — |
| H-CFN-007 | [sqs-encryption-disabled](../rules/iac/H-CFN-cloudformation.yaml) | security | — |
| H-CFN-008 | [ecr-mutable-image-tags](../rules/iac/H-CFN-cloudformation.yaml) | security | — |
| H-CFN-009 | [sns-topic-unencrypted](../rules/iac/H-CFN-cloudformation.yaml) | security | — |
| H-GHA-001 | [pull-request-target-checkout](../rules/iac/H-GHA-github-actions.yaml) | security | — |
| H-GHA-002 | [write-all-permissions](../rules/iac/H-GHA-github-actions.yaml) | security | — |
| H-GHA-003 | [unpinned-action](../rules/iac/H-GHA-github-actions.yaml) | security | — |
| H-GHA-004 | [untrusted-trigger-cache](../rules/iac/H-GHA-github-actions.yaml) | security | — |
| H-GHA-005 | [workflow-run-untrusted-artifact](../rules/iac/H-GHA-github-actions.yaml) | security | — |
| H-GHA-006 | [missing-job-timeout](../rules/iac/H-GHA-github-actions.yaml) | reliability | — |
| H-GHA-007 | [untrusted-trigger-self-hosted-runner](../rules/iac/H-GHA-github-actions.yaml) | security | — |
| H-GLCI-001 | [deprecated-only-except](../rules/iac/H-GLCI-gitlab-ci.yaml) | maintainability | — |
| H-GLCI-002 | [mutable-latest-image](../rules/iac/H-GLCI-gitlab-ci.yaml) | security | — |
| H-GLCI-003 | [inline-secret-variable](../rules/iac/H-GLCI-gitlab-ci.yaml) | security | — |
| H-GLCI-004 | [docker-tls-certdir-disabled](../rules/iac/H-GLCI-gitlab-ci.yaml) | security | — |
| H-GLCI-005 | [unpinned-external-include](../rules/iac/H-GLCI-gitlab-ci.yaml) | security | — |
| H-GLCI-006 | [security-job-allow-failure](../rules/iac/H-GLCI-gitlab-ci.yaml) | security | — |
| H-OAS-001 | [plaintext-http-operation](../rules/iac/H-OAS-api-security.yaml) | security | — |
| H-OAS-002 | [anonymous-write-operation](../rules/iac/H-OAS-api-security.yaml) | security | — |
| H-OAS-003 | [api-key-in-query](../rules/iac/H-OAS-api-security.yaml) | security | — |
| H-OAS-004 | [unconstrained-server-variable](../rules/iac/H-OAS-api-security.yaml) | security | — |
| H-OAS-005 | [http-basic-auth-scheme](../rules/iac/H-OAS-api-security.yaml) | security | — |
| H-OAS-006 | [oauth2-operation-empty-scopes](../rules/iac/H-OAS-api-security.yaml) | security | — |

## Code and diagnostics

The suppression diagnostic is engine health. Its authored security metadata does not make it a vulnerability.

| Fouine ID | Definition | Concern | Overlap |
|---|---|---|---|
| H-CPP-001 | [command-injection](../rules/cpp/H-CPP-taint.yaml) | security | — |
| H-CPP-002 | [sql-injection](../rules/cpp/H-CPP-taint.yaml) | security | — |
| H-CPP-003 | [path-traversal](../rules/cpp/H-CPP-taint.yaml) | security | — |
| H-CPP-004 | [buffer-overflow](../rules/cpp/H-CPP-taint.yaml) | security | — |
| H-CPP-005 | [double-free](../rules/cpp/H-CPP-security.yaml) | security | — |
| H-CPP-006 | [unsafe-gets-strcpy](../rules/cpp/H-CPP-security.yaml) | security | — |
| H-CPP-007 | [insecure-temp-name](../rules/cpp/H-CPP-security.yaml) | security | — |
| H-CPP-008 | [predictable-security-random](../rules/cpp/H-CPP-security.yaml) | security | — |
| H-CPP-009 | [tls-peer-verification-disabled](../rules/cpp/H-CPP-security.yaml) | security | — |
| H-CPP-010 | [dynamic-system-popen](../rules/cpp/H-CPP-security.yaml) | security | — |
| H-CPP-011 | [unbounded-alloca](../rules/cpp/H-CPP-security.yaml) | reliability | — |
| H-CPP-012 | [curl-redir-protocols-all](../rules/cpp/H-CPP-security.yaml) | security | — |
| H-CPP-013 | [libxml2-noent-xxe](../rules/cpp/H-CPP-security.yaml) | security | — |
| H-CS-001 | [sql-injection](../rules/csharp/H-CS-taint.yaml) | security | — |
| H-CS-002 | [command-injection](../rules/csharp/H-CS-taint.yaml) | security | — |
| H-CS-003 | [path-traversal](../rules/csharp/H-CS-taint.yaml) | security | — |
| H-CS-004 | [ssrf](../rules/csharp/H-CS-taint.yaml) | security | — |
| H-CS-005 | [unsafe-deserialization](../rules/csharp/H-CS-taint.yaml) | security | — |
| H-CS-006 | [open-redirect](../rules/csharp/H-CS-taint.yaml) | security | — |
| H-CS-007 | [reflected-xss](../rules/csharp/H-CS-taint.yaml) | security | — |
| H-CS-008 | [binaryformatter-deserialize](../rules/csharp/H-CS-security.yaml) | security | — |
| H-CS-009 | [weak-hash](../rules/csharp/H-CS-security.yaml) | security | — |
| H-CS-010 | [tls-skip-verify](../rules/csharp/H-CS-security.yaml) | security | — |
| H-CS-011 | [xxe-dtd-processing-parse](../rules/csharp/H-CS-security.yaml) | security | — |
| H-CS-012 | [process-use-shell-execute](../rules/csharp/H-CS-security.yaml) | security | — |
| H-CS-013 | [weak-random](../rules/csharp/H-CS-security.yaml) | security | — |
| H-CS-014 | [aspnet-cors-allow-any-origin](../rules/csharp/H-CS-security.yaml) | security | — |
| H-CS-015 | [aspnet-raw-html](../rules/csharp/H-CS-security.yaml) | security | — |
| H-CS-016 | [aspnet-ignore-antiforgery](../rules/csharp/H-CS-security.yaml) | security | — |
| H-CS-017 | [newtonsoft-typenamehandling](../rules/csharp/H-CS-security.yaml) | security | — |
| H-CS-018 | [zip-entry-path-traversal](../rules/csharp/H-CS-security.yaml) | security | — |
| H-CS-019 | [jwt-unverified](../rules/csharp/H-CS-security.yaml) | security | — |
| H-CS-020 | [xml-document-xmlresolver-enabled](../rules/csharp/H-CS-security.yaml) | security | — |
| H-CS-021 | [jwt-lifetime-validation-disabled](../rules/csharp/H-CS-security.yaml) | security | — |
| H-GO-001 | [sql-injection](../rules/go/H-GO-taint.yaml) | security | — |
| H-GO-002 | [command-injection](../rules/go/H-GO-taint.yaml) | security | — |
| H-GO-003 | [path-traversal](../rules/go/H-GO-taint.yaml) | security | — |
| H-GO-004 | [ssrf](../rules/go/H-GO-taint.yaml) | security | — |
| H-GO-005 | [reflected-xss](../rules/go/H-GO-taint.yaml) | security | — |
| H-GO-006 | [open-redirect](../rules/go/H-GO-taint.yaml) | security | — |
| H-GO-007 | [template-injection](../rules/go/H-GO-taint.yaml) | security | — |
| H-GO-008 | [tls-skip-verify](../rules/go/H-GO-008-tls-skip-verify.yaml) | security | gosec [`G402`](https://github.com/securego/gosec) |
| H-GO-009 | [weak-cipher](../rules/go/H-GO-security.yaml) | security | — |
| H-GO-010 | [weak-hash](../rules/go/H-GO-security.yaml) | security | — |
| H-GO-011 | [tls-deprecated-version](../rules/go/H-GO-security.yaml) | security | — |
| H-GO-012 | [ssh-ignore-host-key](../rules/go/H-GO-security.yaml) | security | — |
| H-GO-013 | [world-writable-permissions](../rules/go/H-GO-security.yaml) | security | — |
| H-GO-014 | [jwt-unverified](../rules/go/H-GO-security.yaml) | security | — |
| H-GO-015 | [cors-wildcard](../rules/go/H-GO-security.yaml) | security | — |
| H-GO-016 | [cookie-insecure](../rules/go/H-GO-security.yaml) | security | — |
| H-GO-017 | [weak-rsa-key](../rules/go/H-GO-security.yaml) | security | — |
| H-GO-018 | [syscall-exec](../rules/go/H-GO-security.yaml) | security | — |
| H-GO-019 | [cgi-serve](../rules/go/H-GO-security.yaml) | security | — |
| H-GO-020 | [http-plaintext-serve](../rules/go/H-GO-security.yaml) | security | — |
| H-GO-021 | [weak-random](../rules/go/H-GO-security.yaml) | security | — |
| H-GO-022 | [html-template-unescaped](../rules/go/H-GO-security.yaml) | security | — |
| H-GO-023 | [hardcoded-bind-all-interfaces](../rules/go/H-GO-security.yaml) | security | — |
| H-GO-024 | [tls-insecure-skip-verify](../rules/go/H-GO-security.yaml) | security | — |
| H-GO-025 | [grpc-insecure-credentials](../rules/go/H-GO-security.yaml) | security | — |
| H-GO-026 | [grpc-server-reflection](../rules/go/H-GO-security.yaml) | security | — |
| H-GO-027 | [gin-trust-all-proxies](../rules/go/H-GO-security.yaml) | security | — |
| H-GO-028 | [cookie-not-httponly](../rules/go/H-GO-security.yaml) | security | — |
| H-GO-029 | [zip-entry-path-traversal](../rules/go/H-GO-security.yaml) | security | — |
| H-GO-030 | [jwt-none-alg](../rules/go/H-GO-security.yaml) | security | — |
| H-GO-031 | [pprof-default-mux-exposed](../rules/go/H-GO-security.yaml) | security | — |
| H-GO-032 | [tls-client-cert-unverified](../rules/go/H-GO-security.yaml) | security | — |
| H-JAVA-001 | [sql-injection](../rules/java/H-JAVA-001-jdbc-sqli.yaml) | security | — |
| H-JAVA-002 | [command-injection](../rules/java/H-JAVA-taint.yaml) | security | — |
| H-JAVA-003 | [path-traversal](../rules/java/H-JAVA-taint.yaml) | security | — |
| H-JAVA-004 | [unsafe-deserialization](../rules/java/H-JAVA-taint.yaml) | security | — |
| H-JAVA-005 | [ssrf](../rules/java/H-JAVA-taint.yaml) | security | — |
| H-JAVA-006 | [reflected-xss](../rules/java/H-JAVA-taint.yaml) | security | — |
| H-JAVA-007 | [jndi-ldap-injection](../rules/java/H-JAVA-taint.yaml) | security | — |
| H-JAVA-008 | [xxe](../rules/java/H-JAVA-taint.yaml) | security | — |
| H-JAVA-009 | [open-redirect](../rules/java/H-JAVA-taint.yaml) | security | — |
| H-JAVA-010 | [template-injection](../rules/java/H-JAVA-taint.yaml) | security | — |
| H-JAVA-011 | [weak-rsa-key](../rules/java/H-JAVA-011-012-weak-crypto.yaml) | security | — |
| H-JAVA-012 | [weak-hash](../rules/java/H-JAVA-011-012-weak-crypto.yaml) | security | — |
| H-JAVA-013 | [weak-cipher](../rules/java/H-JAVA-security.yaml) | security | — |
| H-JAVA-014 | [tls-skip-verify](../rules/java/H-JAVA-security.yaml) | security | — |
| H-JAVA-015 | [jackson-default-typing](../rules/java/H-JAVA-security.yaml) | security | — |
| H-JAVA-016 | [xstream-unsafe-deser](../rules/java/H-JAVA-security.yaml) | security | — |
| H-JAVA-017 | [spel-expression-parser](../rules/java/H-JAVA-security.yaml) | security | — |
| H-JAVA-018 | [spring-csrf-disabled](../rules/java/H-JAVA-security.yaml) | security | — |
| H-JAVA-019 | [spring-cors-wildcard](../rules/java/H-JAVA-security.yaml) | security | — |
| H-JAVA-020 | [jwt-unverified](../rules/java/H-JAVA-security.yaml) | security | — |
| H-JAVA-021 | [cookie-insecure](../rules/java/H-JAVA-security.yaml) | security | — |
| H-JAVA-022 | [cookie-not-httponly](../rules/java/H-JAVA-security.yaml) | security | — |
| H-JAVA-023 | [script-engine-eval](../rules/java/H-JAVA-security.yaml) | security | — |
| H-JAVA-024 | [weak-random](../rules/java/H-JAVA-security.yaml) | security | — |
| H-JAVA-025 | [trust-manager-skip-verify](../rules/java/H-JAVA-security.yaml) | security | — |
| H-JAVA-026 | [ldap-object-deserialization](../rules/java/H-JAVA-security.yaml) | security | — |
| H-JAVA-027 | [gcm-static-iv](../rules/java/H-JAVA-security.yaml) | security | — |
| H-JAVA-028 | [xxe-disallow-doctype-false](../rules/java/H-JAVA-security.yaml) | security | — |
| H-JAVA-029 | [runtime-exec-string](../rules/java/H-JAVA-security.yaml) | security | — |
| H-JAVA-030 | [spring-security-ignoring-all](../rules/java/H-JAVA-security.yaml) | security | — |
| H-JAVA-031 | [netty-insecure-trust-manager](../rules/java/H-JAVA-security.yaml) | security | — |
| H-JAVA-032 | [unsafe-reflection-forname](../rules/java/H-JAVA-security.yaml) | security | — |
| H-JAVA-033 | [zip-entry-path-traversal](../rules/java/H-JAVA-security.yaml) | security | — |
| H-JAVA-034 | [xmlinputfactory-external-entities](../rules/java/H-JAVA-security.yaml) | security | — |
| H-JAVA-035 | [hostname-verifier-allow-all](../rules/java/H-JAVA-security.yaml) | security | — |
| H-JAVA-036 | [xxe-expand-entity-references](../rules/java/H-JAVA-security.yaml) | security | — |
| H-KT-001 | [sql-injection](../rules/kotlin/H-KT-taint.yaml) | security | — |
| H-KT-002 | [command-injection](../rules/kotlin/H-KT-taint.yaml) | security | — |
| H-KT-003 | [path-traversal](../rules/kotlin/H-KT-taint.yaml) | security | — |
| H-KT-004 | [ssrf](../rules/kotlin/H-KT-taint.yaml) | security | — |
| H-KT-005 | [open-redirect](../rules/kotlin/H-KT-taint.yaml) | security | — |
| H-KT-006 | [unsafe-deserialization](../rules/kotlin/H-KT-taint.yaml) | security | — |
| H-KT-007 | [weak-hash](../rules/kotlin/H-KT-security.yaml) | security | — |
| H-KT-008 | [runtime-exec](../rules/kotlin/H-KT-security.yaml) | security | — |
| H-KT-009 | [weak-random](../rules/kotlin/H-KT-security.yaml) | security | — |
| H-KT-010 | [webview-javascript-enabled](../rules/kotlin/H-KT-security.yaml) | security | — |
| H-KT-011 | [ktor-cors-any-host](../rules/kotlin/H-KT-security.yaml) | security | — |
| H-KT-012 | [hostname-verifier-allow-all](../rules/kotlin/H-KT-security.yaml) | security | — |
| H-KT-013 | [webview-universal-file-access](../rules/kotlin/H-KT-security.yaml) | security | — |
| H-KT-014 | [webview-javascript-interface](../rules/kotlin/H-KT-security.yaml) | security | — |
| H-KT-015 | [android-world-accessible-mode](../rules/kotlin/H-KT-security.yaml) | security | — |
| H-KT-016 | [zip-entry-path-traversal](../rules/kotlin/H-KT-security.yaml) | security | — |
| H-KT-017 | [jwt-unverified](../rules/kotlin/H-KT-security.yaml) | security | — |
| H-KT-018 | [xmlinputfactory-external-entities](../rules/kotlin/H-KT-security.yaml) | security | — |
| H-KT-019 | [android-cleartext-connection-spec](../rules/kotlin/H-KT-security.yaml) | security | — |
| H-META-001 | [invalid-suppression](../rules/meta/H-META-invalid-suppression.yaml) | unclassified | — |
| H-PHP-001 | [sql-injection](../rules/php/H-PHP-taint.yaml) | security | — |
| H-PHP-002 | [command-injection](../rules/php/H-PHP-taint.yaml) | security | — |
| H-PHP-003 | [path-traversal](../rules/php/H-PHP-taint.yaml) | security | — |
| H-PHP-004 | [reflected-xss](../rules/php/H-PHP-taint.yaml) | security | — |
| H-PHP-005 | [unsafe-deserialization](../rules/php/H-PHP-taint.yaml) | security | — |
| H-PHP-006 | [code-injection](../rules/php/H-PHP-taint.yaml) | security | — |
| H-PHP-007 | [unsafe-unserialize](../rules/php/H-PHP-security.yaml) | security | — |
| H-PHP-008 | [curl-ssl-verify-false](../rules/php/H-PHP-security.yaml) | security | — |
| H-PHP-009 | [weak-hash](../rules/php/H-PHP-security.yaml) | security | — |
| H-PHP-010 | [extract-variable-overwrite](../rules/php/H-PHP-security.yaml) | security | — |
| H-PHP-011 | [dynamic-eval](../rules/php/H-PHP-security.yaml) | security | — |
| H-PHP-012 | [laravel-raw-sql](../rules/php/H-PHP-security.yaml) | security | — |
| H-PHP-013 | [laravel-mass-assignment-unguard](../rules/php/H-PHP-security.yaml) | security | — |
| H-PHP-014 | [curl-ssl-verifyhost-disabled](../rules/php/H-PHP-security.yaml) | security | — |
| H-PHP-015 | [session-cookie-httponly-disabled](../rules/php/H-PHP-security.yaml) | security | — |
| H-PHP-016 | [jwt-none-alg](../rules/php/H-PHP-security.yaml) | security | — |
| H-PHP-017 | [libxml-noent-xxe](../rules/php/H-PHP-security.yaml) | security | — |
| H-PHP-018 | [session-cookie-secure-disabled](../rules/php/H-PHP-security.yaml) | security | — |
| H-PY-001 | [sql-injection](../rules/python/H-PY-taint.yaml) | security | — |
| H-PY-002 | [command-injection](../rules/python/H-PY-taint.yaml) | security | — |
| H-PY-003 | [path-traversal](../rules/python/H-PY-taint.yaml) | security | — |
| H-PY-004 | [ssrf](../rules/python/H-PY-taint.yaml) | security | — |
| H-PY-005 | [unsafe-deserialization](../rules/python/H-PY-taint.yaml) | security | — |
| H-PY-006 | [code-injection](../rules/python/H-PY-taint.yaml) | security | — |
| H-PY-007 | [template-injection](../rules/python/H-PY-taint.yaml) | security | — |
| H-PY-008 | [open-redirect](../rules/python/H-PY-taint.yaml) | security | — |
| H-PY-009 | [unsafe-yaml-load](../rules/python/H-PY-009-unsafe-yaml.yaml) | security | Bandit [`B506`](https://bandit.readthedocs.io/en/latest/plugins/index.html) |
| H-PY-010 | [dynamic-eval](../rules/python/H-PY-security.yaml) | security | — |
| H-PY-011 | [dynamic-exec](../rules/python/H-PY-security.yaml) | security | Bandit [`B102`](https://bandit.readthedocs.io/en/latest/plugins/index.html) |
| H-PY-012 | [pickle-loads](../rules/python/H-PY-security.yaml) | security | — |
| H-PY-013 | [subprocess-shell-true](../rules/python/H-PY-security.yaml) | security | Bandit [`B602`](https://bandit.readthedocs.io/en/latest/plugins/index.html) |
| H-PY-014 | [requests-verify-false](../rules/python/H-PY-security.yaml) | security | Bandit [`B501`](https://bandit.readthedocs.io/en/latest/plugins/index.html) |
| H-PY-015 | [weak-hash](../rules/python/H-PY-security.yaml) | security | Bandit [`B324`](https://bandit.readthedocs.io/en/latest/plugins/index.html) |
| H-PY-016 | [jinja2-autoescape-false](../rules/python/H-PY-security.yaml) | security | — |
| H-PY-017 | [insecure-mktemp](../rules/python/H-PY-security.yaml) | security | — |
| H-PY-018 | [unsafe-xml-parse](../rules/python/H-PY-security.yaml) | security | — |
| H-PY-019 | [flask-debug-true](../rules/python/H-PY-security.yaml) | security | Bandit [`B201`](https://bandit.readthedocs.io/en/latest/plugins/index.html) |
| H-PY-020 | [os-chmod-777](../rules/python/H-PY-security.yaml) | security | — |
| H-PY-021 | [ssl-unverified-context](../rules/python/H-PY-security.yaml) | security | — |
| H-PY-022 | [weak-random](../rules/python/H-PY-security.yaml) | security | — |
| H-PY-023 | [jwt-unverified](../rules/python/H-PY-security.yaml) | security | — |
| H-PY-024 | [django-mark-safe](../rules/python/H-PY-security.yaml) | security | — |
| H-PY-025 | [fastapi-cors-wildcard-credentials](../rules/python/H-PY-security.yaml) | security | — |
| H-PY-026 | [django-csrf-exempt](../rules/python/H-PY-security.yaml) | security | — |
| H-PY-027 | [tarfile-extractall-unfiltered](../rules/python/H-PY-security.yaml) | security | — |
| H-PY-028 | [jwt-none-alg](../rules/python/H-PY-security.yaml) | security | — |
| H-PY-029 | [lxml-resolve-entities-xxe](../rules/python/H-PY-security.yaml) | security | — |
| H-PY-030 | [zipfile-extractall-unvalidated](../rules/python/H-PY-security.yaml) | security | — |
| H-RB-001 | [code-injection](../rules/ruby/H-RB-security.yaml) | security | — |
| H-RB-002 | [unsafe-yaml-load](../rules/ruby/H-RB-security.yaml) | security | — |
| H-RB-003 | [marshal-unsafe-load](../rules/ruby/H-RB-security.yaml) | security | — |
| H-RB-004 | [open-uri-command-pipe](../rules/ruby/H-RB-security.yaml) | security | — |
| H-RB-005 | [tls-peer-verification-disabled](../rules/ruby/H-RB-security.yaml) | security | — |
| H-RB-006 | [string-evaluation](../rules/ruby/H-RB-security.yaml) | security | — |
| H-RB-007 | [weak-digest-api](../rules/ruby/H-RB-security.yaml) | security | — |
| H-RB-008 | [rails-html-safe](../rules/ruby/H-RB-security.yaml) | security | — |
| H-RB-009 | [rails-permit-all-parameters](../rules/ruby/H-RB-security.yaml) | security | — |
| H-RB-010 | [rails-skip-csrf-protection](../rules/ruby/H-RB-security.yaml) | security | — |
| H-RB-011 | [rails-render-inline](../rules/ruby/H-RB-security.yaml) | security | — |
| H-RB-012 | [erb-new-dynamic](../rules/ruby/H-RB-security.yaml) | security | — |
| H-RB-013 | [zip-entry-path-traversal](../rules/ruby/H-RB-security.yaml) | security | — |
| H-RB-014 | [jwt-unverified](../rules/ruby/H-RB-security.yaml) | security | — |
| H-RB-015 | [nokogiri-noent-xxe](../rules/ruby/H-RB-security.yaml) | security | — |
| H-RB-016 | [rails-force-ssl-disabled](../rules/ruby/H-RB-security.yaml) | security | — |
| H-RUST-001 | [sql-injection](../rules/rust/H-RUST-taint.yaml) | security | — |
| H-RUST-002 | [command-injection](../rules/rust/H-RUST-taint.yaml) | security | — |
| H-RUST-003 | [path-traversal](../rules/rust/H-RUST-taint.yaml) | security | — |
| H-RUST-004 | [ssrf](../rules/rust/H-RUST-taint.yaml) | security | — |
| H-RUST-005 | [open-redirect](../rules/rust/H-RUST-taint.yaml) | security | — |
| H-RUST-006 | [tls-skip-verify](../rules/rust/H-RUST-security.yaml) | security | — |
| H-RUST-007 | [reqwest-accept-invalid-hostnames](../rules/rust/H-RUST-security.yaml) | security | — |
| H-RUST-008 | [mem-transmute](../rules/rust/H-RUST-security.yaml) | security | — |
| H-RUST-009 | [mem-zeroed](../rules/rust/H-RUST-security.yaml) | security | — |
| H-RUST-010 | [mem-uninitialized](../rules/rust/H-RUST-security.yaml) | security | — |
| H-RUST-011 | [weak-hash](../rules/rust/H-RUST-security.yaml) | security | — |
| H-RUST-012 | [shell-command-invocation](../rules/rust/H-RUST-security.yaml) | security | — |
| H-RUST-013 | [jwt-unverified](../rules/rust/H-RUST-security.yaml) | security | — |
| H-RUST-014 | [world-writable-permissions](../rules/rust/H-RUST-security.yaml) | security | — |
| H-RUST-015 | [predictable-temp-path](../rules/rust/H-RUST-security.yaml) | security | — |
| H-RUST-016 | [unsafe-set-len](../rules/rust/H-RUST-security.yaml) | reliability | — |
| H-RUST-017 | [mutex-lock-unwrap](../rules/rust/H-RUST-security.yaml) | reliability | — |
| H-RUST-018 | [cors-permissive-layer](../rules/rust/H-RUST-security.yaml) | security | — |
| H-RUST-019 | [cstr-from-ptr-unbounded](../rules/rust/H-RUST-security.yaml) | security | — |
| H-RUST-020 | [slice-from-raw-parts](../rules/rust/H-RUST-security.yaml) | security | — |
| H-RUST-021 | [box-from-raw](../rules/rust/H-RUST-security.yaml) | reliability | — |
| H-RUST-022 | [env-mutation-multithreaded](../rules/rust/H-RUST-security.yaml) | reliability | — |
| H-RUST-023 | [zip-archive-raw-entry-name](../rules/rust/H-RUST-security.yaml) | security | — |
| H-RUST-024 | [jwt-exp-validation-disabled](../rules/rust/H-RUST-security.yaml) | security | — |
| H-RUST-025 | [actix-cors-send-wildcard](../rules/rust/H-RUST-security.yaml) | security | — |
| H-SH-001 | [dynamic-eval-execution](../rules/shell/H-SH-security.yaml) | security | — |
| H-SH-002 | [host-input-command-injection](../rules/shell/H-SH-security.yaml) | security | — |
| H-SH-003 | [undefined-or-out-of-scope-variable](../rules/shell/H-SH-security.yaml) | reliability | — |
| H-SH-004 | [bashism-in-posix-script](../rules/shell/H-SH-security.yaml) | reliability | — |
| H-SH-005 | [curl-insecure-tls](../rules/shell/H-SH-security.yaml) | security | — |
| H-SH-006 | [unquoted-destructive-rm](../rules/shell/H-SH-security.yaml) | security | — |
| H-SH-007 | [curl-or-wget-pipe-shell](../rules/shell/H-SH-security.yaml) | security | — |
| H-SH-008 | [wget-insecure-tls](../rules/shell/H-SH-security.yaml) | security | — |
| H-SH-009 | [predictable-temp-file](../rules/shell/H-SH-security.yaml) | security | — |
| H-SH-010 | [chmod-world-writable](../rules/shell/H-SH-security.yaml) | security | — |
| H-TS-001 | [sql-injection](../rules/ts/H-TS-taint.yaml) | security | — |
| H-TS-002 | [command-injection](../rules/ts/H-TS-taint.yaml) | security | — |
| H-TS-003 | [reflected-xss](../rules/ts/H-TS-taint.yaml) | security | — |
| H-TS-004 | [path-traversal](../rules/ts/H-TS-taint.yaml) | security | — |
| H-TS-005 | [ssrf](../rules/ts/H-TS-taint.yaml) | security | — |
| H-TS-006 | [open-redirect](../rules/ts/H-TS-taint.yaml) | security | — |
| H-TS-007 | [code-injection](../rules/ts/H-TS-taint.yaml) | security | — |
| H-TS-008 | [template-injection](../rules/ts/H-TS-taint.yaml) | security | — |
| H-TS-009 | [dynamic-eval](../rules/ts/H-TS-009-eval.yaml) | security | — |
| H-TS-010 | [new-function-eval](../rules/ts/H-TS-security.yaml) | security | — |
| H-TS-011 | [tls-skip-verify](../rules/ts/H-TS-security.yaml) | security | — |
| H-TS-012 | [node-tls-reject-unauthorized-zero](../rules/ts/H-TS-security.yaml) | security | — |
| H-TS-013 | [react-unsafe-html](../rules/ts/H-TS-security.yaml) | security | — |
| H-TS-014 | [document-write-xss](../rules/ts/H-TS-security.yaml) | security | — |
| H-TS-015 | [weak-hash](../rules/ts/H-TS-security.yaml) | security | — |
| H-TS-016 | [weak-cipher](../rules/ts/H-TS-security.yaml) | security | — |
| H-TS-017 | [jwt-unverified](../rules/ts/H-TS-security.yaml) | security | — |
| H-TS-018 | [jwt-none-alg](../rules/ts/H-TS-security.yaml) | security | — |
| H-TS-019 | [child-process-shell-true](../rules/ts/H-TS-security.yaml) | security | — |
| H-TS-020 | [cors-wildcard](../rules/ts/H-TS-security.yaml) | security | — |
| H-TS-021 | [cookie-insecure](../rules/ts/H-TS-security.yaml) | security | — |
| H-TS-022 | [dom-innerhtml-template](../rules/ts/H-TS-security.yaml) | security | — |
| H-TS-023 | [weak-random](../rules/ts/H-TS-security.yaml) | security | — |
| H-TS-024 | [vm-code-injection](../rules/ts/H-TS-security.yaml) | security | — |
| H-TS-025 | [postmessage-wildcard-origin](../rules/ts/H-TS-security.yaml) | security | — |
| H-TS-026 | [express-cors-reflect-origin](../rules/ts/H-TS-security.yaml) | security | — |
| H-TS-027 | [nextjs-dangerously-allow-svg](../rules/ts/H-TS-security.yaml) | security | — |
| H-TS-028 | [helmet-csp-disabled](../rules/ts/H-TS-security.yaml) | security | — |
| H-TS-029 | [object-setprototypeof](../rules/ts/H-TS-security.yaml) | security | — |
| H-TS-030 | [graphql-introspection-enabled](../rules/ts/H-TS-security.yaml) | security | — |
| H-TS-031 | [libxmljs-noent-xxe](../rules/ts/H-TS-security.yaml) | security | — |
| H-TS-032 | [express-cookie-httponly-false](../rules/ts/H-TS-security.yaml) | security | — |

## Secret detectors

The catalog uses the exact ID spellings from the [Kingfisher v2.22.0 release](https://github.com/mongodb/kingfisher/tree/v2.22.0/crates/kingfisher-rules/generated/rules).
Betterleaks and Veles identifiers are the namespaced forms in that distribution.
See [notices](../THIRD_PARTY_NOTICES.md) for licenses and attribution.
The first-party Hibou detector has no imported ID.

| Fouine ID | Definition | Concern | Origin |
|---|---|---|---|
| H-SEC-001 | [hibou-pat](../rules/secrets/H-SEC-hibou.yaml) | security | — |
| H-SEC-002 | [1password-secret-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.1password-secret-key`][betterleaks] |
| H-SEC-003 | [1password-service-account-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.1password-service-account-token`][betterleaks] |
| H-SEC-004 | [abuseipdb-api-key-1](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.abuseipdb-api-key.1`][betterleaks] |
| H-SEC-005 | [adafruit-api-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.adafruit-api-key`][betterleaks] |
| H-SEC-006 | [adobe-client-id](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.adobe-client-id`][betterleaks] |
| H-SEC-007 | [adobe-client-secret](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.adobe-client-secret`][betterleaks] |
| H-SEC-008 | [age-secret-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.age-secret-key`][betterleaks] |
| H-SEC-009 | [aikido-ci-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.aikido-ci-token`][betterleaks] |
| H-SEC-010 | [aikido-client-id](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.aikido-client-id`][betterleaks] |
| H-SEC-011 | [aikido-client-secret](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.aikido-client-secret`][betterleaks] |
| H-SEC-012 | [airtable-api-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.airtable-api-key`][betterleaks] |
| H-SEC-013 | [airtable-oauth-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.airtable-oauth-token`][betterleaks] |
| H-SEC-014 | [airtable-personnal-access-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.airtable-personnal-access-token`][betterleaks] |
| H-SEC-015 | [aiven-auth-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.aiven-auth-token`][betterleaks] |
| H-SEC-016 | [algolia-api-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.algolia-api-key`][betterleaks] |
| H-SEC-017 | [algolia-application-id](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.algolia-application-id`][betterleaks] |
| H-SEC-018 | [alibaba-access-key-id](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.alibaba-access-key-id`][betterleaks] |
| H-SEC-019 | [alibaba-secret-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.alibaba-secret-key`][betterleaks] |
| H-SEC-020 | [alibaba-sts-access-key-id](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.alibaba-sts-access-key-id`][betterleaks] |
| H-SEC-021 | [alibaba-sts-access-key-secret](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.alibaba-sts-access-key-secret`][betterleaks] |
| H-SEC-022 | [alibaba-sts-security-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.alibaba-sts-security-token`][betterleaks] |
| H-SEC-023 | [amp-access-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`kingfisher.amp-access-token`][kingfisher] |
| H-SEC-024 | [amp-personal-access-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`kingfisher.amp-personal-access-token`][kingfisher] |
| H-SEC-025 | [amplitude-secret-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.amplitude-secret-key`][betterleaks] |
| H-SEC-026 | [anthropic-admin-api-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.anthropic-admin-api-key`][betterleaks] |
| H-SEC-027 | [anthropic-api-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.anthropic-api-key`][betterleaks] |
| H-SEC-028 | [anthropic-oauth-access-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.anthropic-oauth-access-token`][betterleaks] |
| H-SEC-029 | [anthropic-oauth-refresh-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.anthropic-oauth-refresh-token`][betterleaks] |
| H-SEC-030 | [apify-api-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.apify-api-token`][betterleaks] |
| H-SEC-031 | [apollo-api-key-1](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.apollo-api-key.1`][betterleaks] |
| H-SEC-032 | [artifactory-api-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.artifactory-api-key`][betterleaks] |
| H-SEC-033 | [artifactory-jfrog-url](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.artifactory-jfrog-url`][betterleaks] |
| H-SEC-034 | [artifactory-reference-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.artifactory-reference-token`][betterleaks] |
| H-SEC-035 | [asaas-api-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.asaas-api-token`][betterleaks] |
| H-SEC-036 | [asana-client-id](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.asana-client-id`][betterleaks] |
| H-SEC-037 | [asana-client-secret](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.asana-client-secret`][betterleaks] |
| H-SEC-038 | [assemblyai-api-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.assemblyai-api-key`][betterleaks] |
| H-SEC-039 | [atlassian-api-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.atlassian-api-token`][betterleaks] |
| H-SEC-040 | [attio-api-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`kingfisher.attio-api-token`][kingfisher] |
| H-SEC-041 | [auth0-client-id-1](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.auth0-client-id.1`][betterleaks] |
| H-SEC-042 | [auth0-client-secret-1](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.auth0-client-secret.1`][betterleaks] |
| H-SEC-043 | [auth0-domain-1](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.auth0-domain.1`][betterleaks] |
| H-SEC-044 | [authress-service-client-access-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.authress-service-client-access-key`][betterleaks] |
| H-SEC-045 | [aws-access-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.aws-access-token`][betterleaks] |
| H-SEC-046 | [aws-amazon-bedrock-api-key-long-lived](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.aws-amazon-bedrock-api-key-long-lived`][betterleaks] |
| H-SEC-047 | [aws-amazon-bedrock-api-key-short-lived](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.aws-amazon-bedrock-api-key-short-lived`][betterleaks] |
| H-SEC-048 | [aws-secret-access-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.aws-secret-access-key`][betterleaks] |
| H-SEC-049 | [aws-session-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.aws-session-token`][betterleaks] |
| H-SEC-050 | [azure-ad-client-secret](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.azure-ad-client-secret`][betterleaks] |
| H-SEC-051 | [azure-app-configuration-connection-string](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.azure-app-configuration-connection-string`][betterleaks] |
| H-SEC-052 | [azure-client-id](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.azure-client-id`][betterleaks] |
| H-SEC-053 | [azure-openai-resource](../rules/secrets/H-SEC-catalog.yaml) | security | [`kingfisher.azure-openai.resource`][kingfisher] |
| H-SEC-054 | [azure-servicebus-connection-string](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.azure-servicebus-connection-string`][betterleaks] |
| H-SEC-055 | [azure-storage-account-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.azure-storage-account-key`][betterleaks] |
| H-SEC-056 | [azure-storage-account-name](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.azure-storage-account-name`][betterleaks] |
| H-SEC-057 | [azure-tenant-id](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.azure-tenant-id`][betterleaks] |
| H-SEC-058 | [beamer-api-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.beamer-api-token`][betterleaks] |
| H-SEC-059 | [bitbucket-client-id](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.bitbucket-client-id`][betterleaks] |
| H-SEC-060 | [bitbucket-client-secret](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.bitbucket-client-secret`][betterleaks] |
| H-SEC-061 | [bitbucket-data-center-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.bitbucket-data-center-token`][betterleaks] |
| H-SEC-062 | [bitbucketcredentials](../rules/secrets/H-SEC-catalog.yaml) | security | [`veles.secrets/bitbucketcredentials`][veles] |
| H-SEC-063 | [bitly-access-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.bitly-access-token`][betterleaks] |
| H-SEC-064 | [bitrise-access-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.bitrise-access-token`][betterleaks] |
| H-SEC-065 | [bittrex-access-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.bittrex-access-key`][betterleaks] |
| H-SEC-066 | [bittrex-secret-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.bittrex-secret-key`][betterleaks] |
| H-SEC-067 | [bitwardenoauth2access](../rules/secrets/H-SEC-catalog.yaml) | security | [`veles.secrets/bitwardenoauth2access`][veles] |
| H-SEC-068 | [blacksmith-api-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`kingfisher.blacksmith-api-key`][kingfisher] |
| H-SEC-069 | [blacksmith-api-key-sdk](../rules/secrets/H-SEC-catalog.yaml) | security | [`kingfisher.blacksmith-api-key.sdk`][kingfisher] |
| H-SEC-070 | [box-api-access-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.box-api-access-token`][betterleaks] |
| H-SEC-071 | [brave-search-api-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.brave-search-api-key`][betterleaks] |
| H-SEC-072 | [browser-use-api-host](../rules/secrets/H-SEC-catalog.yaml) | security | [`kingfisher.browser-use.api-host`][kingfisher] |
| H-SEC-073 | [browser-use-api-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`kingfisher.browser-use.api-key`][kingfisher] |
| H-SEC-074 | [browserbase-api-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`kingfisher.browserbase-api-key`][kingfisher] |
| H-SEC-075 | [browserstack-access-key-1](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.browserstack-access-key.1`][betterleaks] |
| H-SEC-076 | [browserstack-username-1](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.browserstack-username.1`][betterleaks] |
| H-SEC-077 | [buildkite-service-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.buildkite-service-token`][betterleaks] |
| H-SEC-078 | [buildkite-user-access-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.buildkite-user-access-token`][betterleaks] |
| H-SEC-079 | [cal-api-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.cal-api-key`][betterleaks] |
| H-SEC-080 | [canadian-digital-service-notify-api-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.canadian-digital-service-notify-api-key`][betterleaks] |
| H-SEC-081 | [canva-client-id](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.canva-client-id`][betterleaks] |
| H-SEC-082 | [canva-client-secret](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.canva-client-secret`][betterleaks] |
| H-SEC-083 | [cartesia-api-key-1](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.cartesia-api-key.1`][betterleaks] |
| H-SEC-084 | [cerebras-api-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.cerebras-api-key`][betterleaks] |
| H-SEC-085 | [checkout-secret-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.checkout-secret-key`][betterleaks] |
| H-SEC-086 | [circleci-personal-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.circleci-personal-token`][betterleaks] |
| H-SEC-087 | [circleci-project-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.circleci-project-token`][betterleaks] |
| H-SEC-088 | [circleciproject](../rules/secrets/H-SEC-catalog.yaml) | security | [`veles.secrets/circleciproject`][veles] |
| H-SEC-089 | [cisco-meraki-api-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.cisco-meraki-api-key`][betterleaks] |
| H-SEC-090 | [civo-api-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.civo-api-key`][betterleaks] |
| H-SEC-091 | [clerk-secret-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.clerk-secret-key`][betterleaks] |
| H-SEC-092 | [clickhouse-cloud-api-secret-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.clickhouse-cloud-api-secret-key`][betterleaks] |
| H-SEC-093 | [clickhouse-cloud-key-id](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.clickhouse-cloud-key-id`][betterleaks] |
| H-SEC-094 | [clickup-personal-api-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.clickup-personal-api-token`][betterleaks] |
| H-SEC-095 | [clojars-api-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.clojars-api-token`][betterleaks] |
| H-SEC-096 | [cloudflare-account-id-1](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.cloudflare-account-id.1`][betterleaks] |
| H-SEC-097 | [cloudflare-api-key-1](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.cloudflare-api-key.1`][betterleaks] |
| H-SEC-098 | [cloudflare-api-key-2](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.cloudflare-api-key.2`][betterleaks] |
| H-SEC-099 | [cloudflare-global-api-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.cloudflare-global-api-key`][betterleaks] |
| H-SEC-100 | [cloudflare-origin-ca-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.cloudflare-origin-ca-key`][betterleaks] |
| H-SEC-101 | [cloudflareapitoken](../rules/secrets/H-SEC-catalog.yaml) | security | [`veles.secrets/cloudflareapitoken`][veles] |
| H-SEC-102 | [cloudinary-api-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.cloudinary-api-key`][betterleaks] |
| H-SEC-103 | [cloudinary-api-secret](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.cloudinary-api-secret`][betterleaks] |
| H-SEC-104 | [cloudinary-cloud-name](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.cloudinary-cloud-name`][betterleaks] |
| H-SEC-105 | [cloudsmith-api-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.cloudsmith-api-key`][betterleaks] |
| H-SEC-106 | [cockroachlabs-cloud-api-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.cockroachlabs-cloud-api-key`][betterleaks] |
| H-SEC-107 | [codecatalystcredentials](../rules/secrets/H-SEC-catalog.yaml) | security | [`veles.secrets/codecatalystcredentials`][veles] |
| H-SEC-108 | [codecommitcredentials](../rules/secrets/H-SEC-catalog.yaml) | security | [`veles.secrets/codecommitcredentials`][veles] |
| H-SEC-109 | [codecov-access-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.codecov-access-token`][betterleaks] |
| H-SEC-110 | [cohere-api-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.cohere-api-token`][betterleaks] |
| H-SEC-111 | [coinbase-access-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.coinbase-access-token`][betterleaks] |
| H-SEC-112 | [composio-api-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.composio-api-key`][betterleaks] |
| H-SEC-113 | [configcat-sdk-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.configcat-sdk-key`][betterleaks] |
| H-SEC-114 | [configcat-sdk-key-extended](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.configcat-sdk-key-extended`][betterleaks] |
| H-SEC-115 | [confluent-access-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.confluent-access-token`][betterleaks] |
| H-SEC-116 | [confluent-secret-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.confluent-secret-key`][betterleaks] |
| H-SEC-117 | [connection-string-password-double-quoted](../rules/secrets/H-SEC-catalog.yaml) | security | [`kingfisher.connection-string.password.double-quoted`][kingfisher] |
| H-SEC-118 | [connection-string-password-jdbc-query](../rules/secrets/H-SEC-catalog.yaml) | security | [`kingfisher.connection-string.password.jdbc-query`][kingfisher] |
| H-SEC-119 | [connection-string-password-odbc-braced](../rules/secrets/H-SEC-catalog.yaml) | security | [`kingfisher.connection-string.password.odbc-braced`][kingfisher] |
| H-SEC-120 | [connection-string-password-single-quoted](../rules/secrets/H-SEC-catalog.yaml) | security | [`kingfisher.connection-string.password.single-quoted`][kingfisher] |
| H-SEC-121 | [connection-string-password-unquoted](../rules/secrets/H-SEC-catalog.yaml) | security | [`kingfisher.connection-string.password.unquoted`][kingfisher] |
| H-SEC-122 | [contentful-delivery-api-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.contentful-delivery-api-token`][betterleaks] |
| H-SEC-123 | [convex-cli-access-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`kingfisher.convex-cli-access-token`][kingfisher] |
| H-SEC-124 | [convex-deploy-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`kingfisher.convex-deploy-key`][kingfisher] |
| H-SEC-125 | [convex-preview-deploy-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`kingfisher.convex-preview-deploy-key`][kingfisher] |
| H-SEC-126 | [couchbase-capella-api-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.couchbase-capella-api-key`][betterleaks] |
| H-SEC-127 | [coveralls-personal-api-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.coveralls-personal-api-token`][betterleaks] |
| H-SEC-128 | [coveralls-repo-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.coveralls-repo-token`][betterleaks] |
| H-SEC-129 | [coveralls-repo-token-coveralls-yml](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.coveralls-repo-token-coveralls-yml`][betterleaks] |
| H-SEC-130 | [crates-io-api-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.crates-io-api-key`][betterleaks] |
| H-SEC-131 | [curl-auth-header](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.curl-auth-header`][betterleaks] |
| H-SEC-132 | [curl-auth-user](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.curl-auth-user`][betterleaks] |
| H-SEC-133 | [cursor-api-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.cursor-api-key`][betterleaks] |
| H-SEC-134 | [cypress-project-id](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.cypress-project-id`][betterleaks] |
| H-SEC-135 | [cypress-record-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.cypress-record-key`][betterleaks] |
| H-SEC-136 | [dagger-cloud-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`kingfisher.dagger-cloud-token`][kingfisher] |
| H-SEC-137 | [dagger-cloud-token-prefixed](../rules/secrets/H-SEC-catalog.yaml) | security | [`kingfisher.dagger-cloud-token.prefixed`][kingfisher] |
| H-SEC-138 | [databento-api-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.databento-api-key`][betterleaks] |
| H-SEC-139 | [databricks-api-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.databricks-api-token`][betterleaks] |
| H-SEC-140 | [datadog-api-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.datadog-api-key`][betterleaks] |
| H-SEC-141 | [datadog-application-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.datadog-application-key`][betterleaks] |
| H-SEC-142 | [datagov-api-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.datagov-api-key`][betterleaks] |
| H-SEC-143 | [datastax-astra-application-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.datastax-astra-application-token`][betterleaks] |
| H-SEC-144 | [daytona-api-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.daytona-api-key`][betterleaks] |
| H-SEC-145 | [deepgram-api-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.deepgram-api-key`][betterleaks] |
| H-SEC-146 | [deepseek-api-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.deepseek-api-key`][betterleaks] |
| H-SEC-147 | [defined-networking-api-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.defined-networking-api-token`][betterleaks] |
| H-SEC-148 | [deno-account-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.deno-account-token`][betterleaks] |
| H-SEC-149 | [denopatorg](../rules/secrets/H-SEC-catalog.yaml) | security | [`veles.secrets/denopatorg`][veles] |
| H-SEC-150 | [devcycle-server-sdk-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.devcycle-server-sdk-key`][betterleaks] |
| H-SEC-151 | [devin-personal-api-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.devin-personal-api-key`][betterleaks] |
| H-SEC-152 | [devin-service-api-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.devin-service-api-key`][betterleaks] |
| H-SEC-153 | [devin-service-user-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.devin-service-user-token`][betterleaks] |
| H-SEC-154 | [digitalocean-access-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.digitalocean-access-token`][betterleaks] |
| H-SEC-155 | [digitalocean-pat](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.digitalocean-pat`][betterleaks] |
| H-SEC-156 | [digitalocean-refresh-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.digitalocean-refresh-token`][betterleaks] |
| H-SEC-157 | [digitaloceanapikey](../rules/secrets/H-SEC-catalog.yaml) | security | [`veles.secrets/digitaloceanapikey`][veles] |
| H-SEC-158 | [discord-api-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.discord-api-token`][betterleaks] |
| H-SEC-159 | [discord-client-id](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.discord-client-id`][betterleaks] |
| H-SEC-160 | [discord-client-secret](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.discord-client-secret`][betterleaks] |
| H-SEC-161 | [discord-webhook-url](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.discord-webhook-url`][betterleaks] |
| H-SEC-162 | [disqus-api-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.disqus-api-key`][betterleaks] |
| H-SEC-163 | [docker-swarm-join-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.docker-swarm-join-token`][betterleaks] |
| H-SEC-164 | [docker-swarm-unlock-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.docker-swarm-unlock-key`][betterleaks] |
| H-SEC-165 | [dockerhub-organization-access-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.dockerhub-organization-access-token`][betterleaks] |
| H-SEC-166 | [dockerhub-personal-access-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.dockerhub-personal-access-token`][betterleaks] |
| H-SEC-167 | [doppler-api-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.doppler-api-token`][betterleaks] |
| H-SEC-168 | [droneci-access-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.droneci-access-token`][betterleaks] |
| H-SEC-169 | [dropbox-api-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.dropbox-api-token`][betterleaks] |
| H-SEC-170 | [dropbox-long-lived-api-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.dropbox-long-lived-api-token`][betterleaks] |
| H-SEC-171 | [dropbox-short-lived-api-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.dropbox-short-lived-api-token`][betterleaks] |
| H-SEC-172 | [duffel-api-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.duffel-api-token`][betterleaks] |
| H-SEC-173 | [dynatrace-api-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.dynatrace-api-token`][betterleaks] |
| H-SEC-174 | [e2b-api-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.e2b-api-key`][betterleaks] |
| H-SEC-175 | [easypost-api-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.easypost-api-token`][betterleaks] |
| H-SEC-176 | [easypost-test-api-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.easypost-test-api-token`][betterleaks] |
| H-SEC-177 | [ebay-client-id](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.ebay-client-id`][betterleaks] |
| H-SEC-178 | [ebay-client-secret](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.ebay-client-secret`][betterleaks] |
| H-SEC-179 | [elastic-cloud-api-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.elastic-cloud-api-key`][betterleaks] |
| H-SEC-180 | [elevenlabs-api-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.elevenlabs-api-key`][betterleaks] |
| H-SEC-181 | [endorlabs-api-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.endorlabs-api-key`][betterleaks] |
| H-SEC-182 | [endorlabs-api-secret](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.endorlabs-api-secret`][betterleaks] |
| H-SEC-183 | [etsy-open-api-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.etsy-open-api-key`][betterleaks] |
| H-SEC-184 | [exa-api-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`kingfisher.exa-api-key`][kingfisher] |
| H-SEC-185 | [exa-eu-api-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`kingfisher.exa-eu-api-key`][kingfisher] |
| H-SEC-186 | [exoscale-api-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.exoscale-api-key`][betterleaks] |
| H-SEC-187 | [exoscale-api-secret](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.exoscale-api-secret`][betterleaks] |
| H-SEC-188 | [facebook-access-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.facebook-access-token`][betterleaks] |
| H-SEC-189 | [facebook-page-access-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.facebook-page-access-token`][betterleaks] |
| H-SEC-190 | [facebook-secret](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.facebook-secret`][betterleaks] |
| H-SEC-191 | [fal-api-key-1](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.fal-api-key.1`][betterleaks] |
| H-SEC-192 | [fastly-api-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.fastly-api-token`][betterleaks] |
| H-SEC-193 | [figma-personal-access-header-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.figma-personal-access-header-token`][betterleaks] |
| H-SEC-194 | [figma-personal-access-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.figma-personal-access-token`][betterleaks] |
| H-SEC-195 | [finicity-api-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.finicity-api-token`][betterleaks] |
| H-SEC-196 | [finicity-client-secret](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.finicity-client-secret`][betterleaks] |
| H-SEC-197 | [finnhub-access-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.finnhub-access-token`][betterleaks] |
| H-SEC-198 | [firecrawl-api-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.firecrawl-api-key`][betterleaks] |
| H-SEC-199 | [fireworks-ai-api-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`kingfisher.fireworks-ai-api-key`][kingfisher] |
| H-SEC-200 | [flickr-access-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.flickr-access-token`][betterleaks] |
| H-SEC-201 | [flutterwave-encryption-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.flutterwave-encryption-key`][betterleaks] |
| H-SEC-202 | [flutterwave-secret-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.flutterwave-secret-key`][betterleaks] |
| H-SEC-203 | [flyio-access-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.flyio-access-token`][betterleaks] |
| H-SEC-204 | [frameio-api-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.frameio-api-token`][betterleaks] |
| H-SEC-205 | [freemius-secret-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.freemius-secret-key`][betterleaks] |
| H-SEC-206 | [freshbooks-access-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.freshbooks-access-token`][betterleaks] |
| H-SEC-207 | [fullstory-api-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.fullstory-api-key`][betterleaks] |
| H-SEC-208 | [gcp-api-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.gcp-api-key`][betterleaks] |
| H-SEC-209 | [gcp-application-default-credentials](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.gcp-application-default-credentials`][betterleaks] |
| H-SEC-210 | [gcp-gemini-api](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.gcp-gemini-api`][betterleaks] |
| H-SEC-211 | [gcp-service-account](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.gcp-service-account`][betterleaks] |
| H-SEC-212 | [generic-credential-uri](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.generic-credential-uri`][betterleaks] |
| H-SEC-213 | [gitea-access-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.gitea-access-token`][betterleaks] |
| H-SEC-214 | [github-app-client-id](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.github-app-client-id`][betterleaks] |
| H-SEC-215 | [github-app-client-secret](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.github-app-client-secret`][betterleaks] |
| H-SEC-216 | [github-app-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.github-app-token`][betterleaks] |
| H-SEC-217 | [github-fine-grained-pat](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.github-fine-grained-pat`][betterleaks] |
| H-SEC-218 | [github-legacy-oauth-client-id](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.github-legacy-oauth-client-id`][betterleaks] |
| H-SEC-219 | [github-legacy-oauth-client-secret](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.github-legacy-oauth-client-secret`][betterleaks] |
| H-SEC-220 | [github-oauth](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.github-oauth`][betterleaks] |
| H-SEC-221 | [github-pat](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.github-pat`][betterleaks] |
| H-SEC-222 | [github-refresh-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.github-refresh-token`][betterleaks] |
| H-SEC-223 | [gitlab-cicd-job-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.gitlab-cicd-job-token`][betterleaks] |
| H-SEC-224 | [gitlab-deploy-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.gitlab-deploy-token`][betterleaks] |
| H-SEC-225 | [gitlab-feature-flag-client-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.gitlab-feature-flag-client-token`][betterleaks] |
| H-SEC-226 | [gitlab-feed-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.gitlab-feed-token`][betterleaks] |
| H-SEC-227 | [gitlab-incoming-mail-address-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.gitlab-incoming-mail-address-token`][betterleaks] |
| H-SEC-228 | [gitlab-incoming-mail-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.gitlab-incoming-mail-token`][betterleaks] |
| H-SEC-229 | [gitlab-kubernetes-agent-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.gitlab-kubernetes-agent-token`][betterleaks] |
| H-SEC-230 | [gitlab-oauth-app-secret](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.gitlab-oauth-app-secret`][betterleaks] |
| H-SEC-231 | [gitlab-pat](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.gitlab-pat`][betterleaks] |
| H-SEC-232 | [gitlab-pat-routable](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.gitlab-pat-routable`][betterleaks] |
| H-SEC-233 | [gitlab-pat-routable-versioned](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.gitlab-pat-routable-versioned`][betterleaks] |
| H-SEC-234 | [gitlab-ptt](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.gitlab-ptt`][betterleaks] |
| H-SEC-235 | [gitlab-rrt](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.gitlab-rrt`][betterleaks] |
| H-SEC-236 | [gitlab-runner-authentication-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.gitlab-runner-authentication-token`][betterleaks] |
| H-SEC-237 | [gitlab-runner-authentication-token-routable](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.gitlab-runner-authentication-token-routable`][betterleaks] |
| H-SEC-238 | [gitlab-scim-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.gitlab-scim-token`][betterleaks] |
| H-SEC-239 | [gitlab-session-cookie](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.gitlab-session-cookie`][betterleaks] |
| H-SEC-240 | [gitter-access-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.gitter-access-token`][betterleaks] |
| H-SEC-241 | [glean-api-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`kingfisher.glean-api-token`][kingfisher] |
| H-SEC-242 | [glean-api-token-cli-config](../rules/secrets/H-SEC-catalog.yaml) | security | [`kingfisher.glean-api-token.cli-config`][kingfisher] |
| H-SEC-243 | [glean-api-token-server-url](../rules/secrets/H-SEC-catalog.yaml) | security | [`kingfisher.glean-api-token.server-url`][kingfisher] |
| H-SEC-244 | [gocardless-api-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.gocardless-api-token`][betterleaks] |
| H-SEC-245 | [grafana-api-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.grafana-api-key`][betterleaks] |
| H-SEC-246 | [grafana-cloud-api-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.grafana-cloud-api-token`][betterleaks] |
| H-SEC-247 | [grafana-service-account-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.grafana-service-account-token`][betterleaks] |
| H-SEC-248 | [greptile-api-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.greptile-api-key`][betterleaks] |
| H-SEC-249 | [groq-api-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.groq-api-key`][betterleaks] |
| H-SEC-250 | [gumroad-access-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.gumroad-access-token`][betterleaks] |
| H-SEC-251 | [harness-api-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.harness-api-key`][betterleaks] |
| H-SEC-252 | [hashicorp-tf-api-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.hashicorp-tf-api-token`][betterleaks] |
| H-SEC-253 | [hashicorp-tf-password](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.hashicorp-tf-password`][betterleaks] |
| H-SEC-254 | [hcpclientcredentials](../rules/secrets/H-SEC-catalog.yaml) | security | [`veles.secrets/hcpclientcredentials`][veles] |
| H-SEC-255 | [hcpclientcredentials-client-id](../rules/secrets/H-SEC-catalog.yaml) | security | [`veles.secrets/hcpclientcredentials-client-id`][veles] |
| H-SEC-256 | [helicone-api-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`kingfisher.helicone-api-key`][kingfisher] |
| H-SEC-257 | [heroku-api-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.heroku-api-key`][betterleaks] |
| H-SEC-258 | [heroku-api-key-v2](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.heroku-api-key-v2`][betterleaks] |
| H-SEC-259 | [herokuplatformkey](../rules/secrets/H-SEC-catalog.yaml) | security | [`veles.secrets/herokuplatformkey`][veles] |
| H-SEC-260 | [hex-api-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`kingfisher.hex-api-token`][kingfisher] |
| H-SEC-261 | [higgsfield-combined](../rules/secrets/H-SEC-catalog.yaml) | security | [`kingfisher.higgsfield.combined`][kingfisher] |
| H-SEC-262 | [higgsfield-key-id](../rules/secrets/H-SEC-catalog.yaml) | security | [`kingfisher.higgsfield.key-id`][kingfisher] |
| H-SEC-263 | [higgsfield-split](../rules/secrets/H-SEC-catalog.yaml) | security | [`kingfisher.higgsfield.split`][kingfisher] |
| H-SEC-264 | [highnote-secret-live-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.highnote-secret-live-key`][betterleaks] |
| H-SEC-265 | [hightouch-api-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`kingfisher.hightouch-api-key`][kingfisher] |
| H-SEC-266 | [honeycomb-api-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.honeycomb-api-key`][betterleaks] |
| H-SEC-267 | [hubspot-api-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.hubspot-api-key`][betterleaks] |
| H-SEC-268 | [huggingface-access-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.huggingface-access-token`][betterleaks] |
| H-SEC-269 | [huggingface-organization-api-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.huggingface-organization-api-token`][betterleaks] |
| H-SEC-270 | [hunter-api-key-1](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.hunter-api-key.1`][betterleaks] |
| H-SEC-271 | [ibm-cloud-user-api-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.ibm-cloud-user-api-key`][betterleaks] |
| H-SEC-272 | [influxdb-api-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.influxdb-api-token`][betterleaks] |
| H-SEC-273 | [infomaniak-api-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.infomaniak-api-token`][betterleaks] |
| H-SEC-274 | [infracost-api-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.infracost-api-token`][betterleaks] |
| H-SEC-275 | [infura-api-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.infura-api-key`][betterleaks] |
| H-SEC-276 | [inngest-event-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`kingfisher.inngest-event-key`][kingfisher] |
| H-SEC-277 | [inngest-signing-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`kingfisher.inngest-signing-key`][kingfisher] |
| H-SEC-278 | [inngest-signing-key-api-url](../rules/secrets/H-SEC-catalog.yaml) | security | [`kingfisher.inngest-signing-key.api-url`][kingfisher] |
| H-SEC-279 | [instantly-api-key-1](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.instantly-api-key.1`][betterleaks] |
| H-SEC-280 | [intercom-api-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.intercom-api-key`][betterleaks] |
| H-SEC-281 | [intra42-client-secret](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.intra42-client-secret`][betterleaks] |
| H-SEC-282 | [ionic-personal-access-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.ionic-personal-access-token`][betterleaks] |
| H-SEC-283 | [jina-ai-api-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.jina-ai-api-key`][betterleaks] |
| H-SEC-284 | [jumpcloud-api-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.jumpcloud-api-key`][betterleaks] |
| H-SEC-285 | [jwt](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.jwt`][betterleaks] |
| H-SEC-286 | [jwt-base64](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.jwt-base64`][betterleaks] |
| H-SEC-287 | [kagi-api-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.kagi-api-key`][betterleaks] |
| H-SEC-288 | [kimi-api-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.kimi-api-key`][betterleaks] |
| H-SEC-289 | [klaviyo-api-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.klaviyo-api-key`][betterleaks] |
| H-SEC-290 | [kraken-access-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.kraken-access-token`][betterleaks] |
| H-SEC-291 | [kubernetes-secret-yaml](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.kubernetes-secret-yaml`][betterleaks] |
| H-SEC-292 | [kucoin-access-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.kucoin-access-token`][betterleaks] |
| H-SEC-293 | [kucoin-secret-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.kucoin-secret-key`][betterleaks] |
| H-SEC-294 | [labelbox-api-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.labelbox-api-key`][betterleaks] |
| H-SEC-295 | [labelbox-recursion-api-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.labelbox-recursion-api-key`][betterleaks] |
| H-SEC-296 | [langchain-langsmith-personal-access-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.langchain-langsmith-personal-access-token`][betterleaks] |
| H-SEC-297 | [langchain-langsmith-service-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.langchain-langsmith-service-key`][betterleaks] |
| H-SEC-298 | [langfuse-public-key-1](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.langfuse-public-key.1`][betterleaks] |
| H-SEC-299 | [langfuse-secret-key-1](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.langfuse-secret-key.1`][betterleaks] |
| H-SEC-300 | [lark-app-id](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.lark-app-id`][betterleaks] |
| H-SEC-301 | [lark-app-secret](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.lark-app-secret`][betterleaks] |
| H-SEC-302 | [launchdarkly-access-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.launchdarkly-access-token`][betterleaks] |
| H-SEC-303 | [lichess-personal-access-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.lichess-personal-access-token`][betterleaks] |
| H-SEC-304 | [lighton-paradigm-api-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.lighton-paradigm-api-key`][betterleaks] |
| H-SEC-305 | [linear-api-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.linear-api-key`][betterleaks] |
| H-SEC-306 | [linear-client-secret](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.linear-client-secret`][betterleaks] |
| H-SEC-307 | [linkedin-client-id](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.linkedin-client-id`][betterleaks] |
| H-SEC-308 | [linkedin-client-secret](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.linkedin-client-secret`][betterleaks] |
| H-SEC-309 | [litellm-proxy-api-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`kingfisher.litellm-proxy-api-key`][kingfisher] |
| H-SEC-310 | [livekit-api-key-id](../rules/secrets/H-SEC-catalog.yaml) | security | [`kingfisher.livekit-api-key-id`][kingfisher] |
| H-SEC-311 | [livekit-api-secret](../rules/secrets/H-SEC-catalog.yaml) | security | [`kingfisher.livekit-api-secret`][kingfisher] |
| H-SEC-312 | [livekit-api-secret-cli-config](../rules/secrets/H-SEC-catalog.yaml) | security | [`kingfisher.livekit-api-secret.cli-config`][kingfisher] |
| H-SEC-313 | [livekit-api-url](../rules/secrets/H-SEC-catalog.yaml) | security | [`kingfisher.livekit-api-url`][kingfisher] |
| H-SEC-314 | [llama-cloud-api-key-1](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.llama-cloud-api-key.1`][betterleaks] |
| H-SEC-315 | [lob-api-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.lob-api-key`][betterleaks] |
| H-SEC-316 | [looker-client-id](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.looker-client-id`][betterleaks] |
| H-SEC-317 | [looker-client-secret](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.looker-client-secret`][betterleaks] |
| H-SEC-318 | [lovable-workspace-api-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`kingfisher.lovable-workspace-api-key`][kingfisher] |
| H-SEC-319 | [luma-agents-api-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`kingfisher.luma-agents-api-key`][kingfisher] |
| H-SEC-320 | [mailchimp-api-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.mailchimp-api-key`][betterleaks] |
| H-SEC-321 | [mailersend-api-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.mailersend-api-token`][betterleaks] |
| H-SEC-322 | [mailgun-private-api-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.mailgun-private-api-token`][betterleaks] |
| H-SEC-323 | [mailgun-pub-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.mailgun-pub-key`][betterleaks] |
| H-SEC-324 | [mailgun-signing-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.mailgun-signing-key`][betterleaks] |
| H-SEC-325 | [mapbox-api-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.mapbox-api-token`][betterleaks] |
| H-SEC-326 | [mapbox-secret-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.mapbox-secret-token`][betterleaks] |
| H-SEC-327 | [maptiler-api-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.maptiler-api-key`][betterleaks] |
| H-SEC-328 | [maptiler-api-key-url](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.maptiler-api-key-url`][betterleaks] |
| H-SEC-329 | [mattermost-access-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.mattermost-access-token`][betterleaks] |
| H-SEC-330 | [maxmind-license-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.maxmind-license-key`][betterleaks] |
| H-SEC-331 | [mem0-api-key-1](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.mem0-api-key.1`][betterleaks] |
| H-SEC-332 | [mercury-production-api-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.mercury-production-api-token`][betterleaks] |
| H-SEC-333 | [mergify-application-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.mergify-application-key`][betterleaks] |
| H-SEC-334 | [messagebird-api-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.messagebird-api-token`][betterleaks] |
| H-SEC-335 | [messagebird-client-id](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.messagebird-client-id`][betterleaks] |
| H-SEC-336 | [meta-model-api-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`kingfisher.meta-model-api-key`][kingfisher] |
| H-SEC-337 | [microsoft-teams-webhook](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.microsoft-teams-webhook`][betterleaks] |
| H-SEC-338 | [midtrans-production-server-client-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.midtrans-production-server-client-key`][betterleaks] |
| H-SEC-339 | [minimax-api-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.minimax-api-key`][betterleaks] |
| H-SEC-340 | [miro-access-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.miro-access-token`][betterleaks] |
| H-SEC-341 | [miro-client-id](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.miro-client-id`][betterleaks] |
| H-SEC-342 | [miro-client-secret](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.miro-client-secret`][betterleaks] |
| H-SEC-343 | [mistral-api-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.mistral-api-key`][betterleaks] |
| H-SEC-344 | [modal-oauth-client-secret](../rules/secrets/H-SEC-catalog.yaml) | security | [`kingfisher.modal-oauth-client-secret`][kingfisher] |
| H-SEC-345 | [modal-oauth-client-secret-profile](../rules/secrets/H-SEC-catalog.yaml) | security | [`kingfisher.modal-oauth-client-secret.profile`][kingfisher] |
| H-SEC-346 | [modal-oauth-refresh-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`kingfisher.modal-oauth-refresh-token`][kingfisher] |
| H-SEC-347 | [modal-oauth-refresh-token-profile](../rules/secrets/H-SEC-catalog.yaml) | security | [`kingfisher.modal-oauth-refresh-token.profile`][kingfisher] |
| H-SEC-348 | [modal-proxy-token-secret](../rules/secrets/H-SEC-catalog.yaml) | security | [`kingfisher.modal-proxy-token-secret`][kingfisher] |
| H-SEC-349 | [modal-token-id](../rules/secrets/H-SEC-catalog.yaml) | security | [`kingfisher.modal-token-id`][kingfisher] |
| H-SEC-350 | [modal-token-secret](../rules/secrets/H-SEC-catalog.yaml) | security | [`kingfisher.modal-token-secret`][kingfisher] |
| H-SEC-351 | [monday-api-token-1](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.monday-api-token.1`][betterleaks] |
| H-SEC-352 | [mongodb-atlas-service-account-id](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.mongodb-atlas-service-account-id`][betterleaks] |
| H-SEC-353 | [mongodb-atlas-service-account-secret](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.mongodb-atlas-service-account-secret`][betterleaks] |
| H-SEC-354 | [mongodb-connection-string](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.mongodb-connection-string`][betterleaks] |
| H-SEC-355 | [mux-access-token-id-1](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.mux-access-token-id.1`][betterleaks] |
| H-SEC-356 | [mux-access-token-secret-1](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.mux-access-token-secret.1`][betterleaks] |
| H-SEC-357 | [n8n-api-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`kingfisher.n8n-api-key`][kingfisher] |
| H-SEC-358 | [n8n-api-key-api-url](../rules/secrets/H-SEC-catalog.yaml) | security | [`kingfisher.n8n-api-key.api-url`][kingfisher] |
| H-SEC-359 | [nango-environment-api-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`kingfisher.nango-environment-api-key`][kingfisher] |
| H-SEC-360 | [nango-environment-api-key-api-url](../rules/secrets/H-SEC-catalog.yaml) | security | [`kingfisher.nango-environment-api-key.api-url`][kingfisher] |
| H-SEC-361 | [neon-api-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.neon-api-key`][betterleaks] |
| H-SEC-362 | [netlify-access-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.netlify-access-token`][betterleaks] |
| H-SEC-363 | [new-relic-browser-api-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.new-relic-browser-api-token`][betterleaks] |
| H-SEC-364 | [new-relic-insert-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.new-relic-insert-key`][betterleaks] |
| H-SEC-365 | [new-relic-user-api-id](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.new-relic-user-api-id`][betterleaks] |
| H-SEC-366 | [new-relic-user-api-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.new-relic-user-api-key`][betterleaks] |
| H-SEC-367 | [ngrok-api-key-1](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.ngrok-api-key.1`][betterleaks] |
| H-SEC-368 | [notion-api-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.notion-api-token`][betterleaks] |
| H-SEC-369 | [novita-ai-api-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`kingfisher.novita-ai-api-key`][kingfisher] |
| H-SEC-370 | [npm-access-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.npm-access-token`][betterleaks] |
| H-SEC-371 | [npmjsaccesstoken](../rules/secrets/H-SEC-catalog.yaml) | security | [`veles.secrets/npmjsaccesstoken`][veles] |
| H-SEC-372 | [nuget-api-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.nuget-api-key`][betterleaks] |
| H-SEC-373 | [nuget-config-password](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.nuget-config-password`][betterleaks] |
| H-SEC-374 | [nvidia-api-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.nvidia-api-key`][betterleaks] |
| H-SEC-375 | [nx-cloud-access-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.nx-cloud-access-token`][betterleaks] |
| H-SEC-376 | [nx-cloud-access-token-nx-json](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.nx-cloud-access-token-nx-json`][betterleaks] |
| H-SEC-377 | [nylas-api-key-1](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.nylas-api-key.1`][betterleaks] |
| H-SEC-378 | [nytimes-access-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.nytimes-access-token`][betterleaks] |
| H-SEC-379 | [octopus-deploy-api-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.octopus-deploy-api-key`][betterleaks] |
| H-SEC-380 | [okta-access-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.okta-access-token`][betterleaks] |
| H-SEC-381 | [ollama-api-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.ollama-api-key`][betterleaks] |
| H-SEC-382 | [onesignal-rich-authentication-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.onesignal-rich-authentication-token`][betterleaks] |
| H-SEC-383 | [onfido-live-api-token-ca](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.onfido-live-api-token-ca`][betterleaks] |
| H-SEC-384 | [onfido-live-api-token-eu](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.onfido-live-api-token-eu`][betterleaks] |
| H-SEC-385 | [onfido-live-api-token-us](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.onfido-live-api-token-us`][betterleaks] |
| H-SEC-386 | [openai-api-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.openai-api-key`][betterleaks] |
| H-SEC-387 | [opencode-api-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`kingfisher.opencode-api-key`][kingfisher] |
| H-SEC-388 | [openrouter-api-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.openrouter-api-key`][betterleaks] |
| H-SEC-389 | [openshift-user-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.openshift-user-token`][betterleaks] |
| H-SEC-390 | [openweather-api-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.openweather-api-key`][betterleaks] |
| H-SEC-391 | [opsgenie-api-key-1](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.opsgenie-api-key.1`][betterleaks] |
| H-SEC-392 | [ovh-application-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.ovh-application-key`][betterleaks] |
| H-SEC-393 | [ovh-application-secret](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.ovh-application-secret`][betterleaks] |
| H-SEC-394 | [ovh-consumer-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.ovh-consumer-key`][betterleaks] |
| H-SEC-395 | [packagistorgreadtoken](../rules/secrets/H-SEC-catalog.yaml) | security | [`veles.secrets/packagistorgreadtoken`][veles] |
| H-SEC-396 | [packagistorgreadtoken-repository](../rules/secrets/H-SEC-catalog.yaml) | security | [`veles.secrets/packagistorgreadtoken-repository`][veles] |
| H-SEC-397 | [packagistorgupdatetoken](../rules/secrets/H-SEC-catalog.yaml) | security | [`veles.secrets/packagistorgupdatetoken`][veles] |
| H-SEC-398 | [packagistorgupdatetoken-repository](../rules/secrets/H-SEC-catalog.yaml) | security | [`veles.secrets/packagistorgupdatetoken-repository`][veles] |
| H-SEC-399 | [packagistsecret](../rules/secrets/H-SEC-catalog.yaml) | security | [`veles.secrets/packagistsecret`][veles] |
| H-SEC-400 | [packagistsecret-api-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`veles.secrets/packagistsecret-api-key`][veles] |
| H-SEC-401 | [paddle-live-api-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.paddle-live-api-key`][betterleaks] |
| H-SEC-402 | [pagerduty-authorization-token-1](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.pagerduty-authorization-token.1`][betterleaks] |
| H-SEC-403 | [paypal-client-id-1](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.paypal-client-id.1`][betterleaks] |
| H-SEC-404 | [paypal-client-secret-1](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.paypal-client-secret.1`][betterleaks] |
| H-SEC-405 | [perplexity-api-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.perplexity-api-key`][betterleaks] |
| H-SEC-406 | [persona-production-api-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.persona-production-api-key`][betterleaks] |
| H-SEC-407 | [pinecone-api-key-1](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.pinecone-api-key.1`][betterleaks] |
| H-SEC-408 | [pinecone-api-key-2](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.pinecone-api-key.2`][betterleaks] |
| H-SEC-409 | [pinterest-access-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.pinterest-access-token`][betterleaks] |
| H-SEC-410 | [plaid-api-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.plaid-api-token`][betterleaks] |
| H-SEC-411 | [plaid-client-id](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.plaid-client-id`][betterleaks] |
| H-SEC-412 | [plaid-secret-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.plaid-secret-key`][betterleaks] |
| H-SEC-413 | [planetscale-api-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.planetscale-api-token`][betterleaks] |
| H-SEC-414 | [planetscale-id](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.planetscale-id`][betterleaks] |
| H-SEC-415 | [planetscale-oauth-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.planetscale-oauth-token`][betterleaks] |
| H-SEC-416 | [planetscale-password](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.planetscale-password`][betterleaks] |
| H-SEC-417 | [plivo-auth-id](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.plivo-auth-id`][betterleaks] |
| H-SEC-418 | [plivo-auth-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.plivo-auth-token`][betterleaks] |
| H-SEC-419 | [polar-oauth-access-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.polar-oauth-access-token`][betterleaks] |
| H-SEC-420 | [polar-organization-access-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.polar-organization-access-token`][betterleaks] |
| H-SEC-421 | [polar-personal-access-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.polar-personal-access-token`][betterleaks] |
| H-SEC-422 | [polymarket-address](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.polymarket-address`][betterleaks] |
| H-SEC-423 | [polymarket-api-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.polymarket-api-key`][betterleaks] |
| H-SEC-424 | [polymarket-api-secret](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.polymarket-api-secret`][betterleaks] |
| H-SEC-425 | [polymarket-passphrase](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.polymarket-passphrase`][betterleaks] |
| H-SEC-426 | [polymarket-private-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.polymarket-private-key`][betterleaks] |
| H-SEC-427 | [posthog-personal-api-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.posthog-personal-api-key`][betterleaks] |
| H-SEC-428 | [postman-api-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.postman-api-token`][betterleaks] |
| H-SEC-429 | [postmancollectiontoken](../rules/secrets/H-SEC-catalog.yaml) | security | [`veles.secrets/postmancollectiontoken`][veles] |
| H-SEC-430 | [postmark-api-token-1](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.postmark-api-token.1`][betterleaks] |
| H-SEC-431 | [prefect-api-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.prefect-api-token`][betterleaks] |
| H-SEC-432 | [prime-intellect-api-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`kingfisher.prime-intellect-api-key`][kingfisher] |
| H-SEC-433 | [prime-intellect-api-key-cli-config](../rules/secrets/H-SEC-catalog.yaml) | security | [`kingfisher.prime-intellect-api-key.cli-config`][kingfisher] |
| H-SEC-434 | [private-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.private-key`][betterleaks] |
| H-SEC-435 | [privateai-api-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.privateai-api-token`][betterleaks] |
| H-SEC-436 | [proof-full-access-api-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.proof-full-access-api-key`][betterleaks] |
| H-SEC-437 | [pulumi-api-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.pulumi-api-token`][betterleaks] |
| H-SEC-438 | [qdrant-cloud-management-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`kingfisher.qdrant-cloud-management-key`][kingfisher] |
| H-SEC-439 | [qdrant-cloud-management-key-endpoint](../rules/secrets/H-SEC-catalog.yaml) | security | [`kingfisher.qdrant-cloud-management-key.endpoint`][kingfisher] |
| H-SEC-440 | [qdrant-database-api-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`kingfisher.qdrant-database-api-key`][kingfisher] |
| H-SEC-441 | [qdrant-database-api-key-url](../rules/secrets/H-SEC-catalog.yaml) | security | [`kingfisher.qdrant-database-api-key.url`][kingfisher] |
| H-SEC-442 | [railway-api-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`kingfisher.railway-api-token`][kingfisher] |
| H-SEC-443 | [railway-api-token-prefixed](../rules/secrets/H-SEC-catalog.yaml) | security | [`kingfisher.railway-api-token.prefixed`][kingfisher] |
| H-SEC-444 | [railway-project-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`kingfisher.railway-project-token`][kingfisher] |
| H-SEC-445 | [rainforest-pay-production-api-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.rainforest-pay-production-api-key`][betterleaks] |
| H-SEC-446 | [ramp-client-id](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.ramp-client-id`][betterleaks] |
| H-SEC-447 | [ramp-client-secret](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.ramp-client-secret`][betterleaks] |
| H-SEC-448 | [rapidapi-access-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.rapidapi-access-token`][betterleaks] |
| H-SEC-449 | [razorpay-key-id-1](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.razorpay-key-id.1`][betterleaks] |
| H-SEC-450 | [razorpay-key-secret-1](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.razorpay-key-secret.1`][betterleaks] |
| H-SEC-451 | [readme-api-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.readme-api-token`][betterleaks] |
| H-SEC-452 | [redirect-pizza-api-token-1](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.redirect-pizza-api-token.1`][betterleaks] |
| H-SEC-453 | [render-api-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.render-api-key`][betterleaks] |
| H-SEC-454 | [replicate-api-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.replicate-api-token`][betterleaks] |
| H-SEC-455 | [resend-api-key-1](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.resend-api-key.1`][betterleaks] |
| H-SEC-456 | [retell-api-key-1](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.retell-api-key.1`][betterleaks] |
| H-SEC-457 | [rootly-api-key-1](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.rootly-api-key.1`][betterleaks] |
| H-SEC-458 | [rubygems-api-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.rubygems-api-token`][betterleaks] |
| H-SEC-459 | [runpod-api-key-1](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.runpod-api-key.1`][betterleaks] |
| H-SEC-460 | [runway-api-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`kingfisher.runway-api-key`][kingfisher] |
| H-SEC-461 | [salesforce-access-token-1](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.salesforce-access-token.1`][betterleaks] |
| H-SEC-462 | [salesforce-instance-url-1](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.salesforce-instance-url.1`][betterleaks] |
| H-SEC-463 | [samsara-api-token-1](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.samsara-api-token.1`][betterleaks] |
| H-SEC-464 | [scaleway-secret-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.scaleway-secret-key`][betterleaks] |
| H-SEC-465 | [scalingo-api-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.scalingo-api-token`][betterleaks] |
| H-SEC-466 | [scalr-api-access-token-1](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.scalr-api-access-token.1`][betterleaks] |
| H-SEC-467 | [segment-public-api-token-1](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.segment-public-api-token.1`][betterleaks] |
| H-SEC-468 | [sendbird-access-id](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.sendbird-access-id`][betterleaks] |
| H-SEC-469 | [sendbird-access-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.sendbird-access-token`][betterleaks] |
| H-SEC-470 | [sendgrid-api-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.sendgrid-api-token`][betterleaks] |
| H-SEC-471 | [sendinblue-api-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.sendinblue-api-token`][betterleaks] |
| H-SEC-472 | [sentry-access-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.sentry-access-token`][betterleaks] |
| H-SEC-473 | [sentry-org-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.sentry-org-token`][betterleaks] |
| H-SEC-474 | [sentry-user-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.sentry-user-token`][betterleaks] |
| H-SEC-475 | [settlemint-application-access-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.settlemint-application-access-token`][betterleaks] |
| H-SEC-476 | [settlemint-personal-access-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.settlemint-personal-access-token`][betterleaks] |
| H-SEC-477 | [settlemint-service-access-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.settlemint-service-access-token`][betterleaks] |
| H-SEC-478 | [shippo-api-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.shippo-api-token`][betterleaks] |
| H-SEC-479 | [shopify-access-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.shopify-access-token`][betterleaks] |
| H-SEC-480 | [shopify-custom-access-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.shopify-custom-access-token`][betterleaks] |
| H-SEC-481 | [shopify-private-app-access-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.shopify-private-app-access-token`][betterleaks] |
| H-SEC-482 | [shopify-shared-secret](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.shopify-shared-secret`][betterleaks] |
| H-SEC-483 | [sidekiq-secret](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.sidekiq-secret`][betterleaks] |
| H-SEC-484 | [sidekiq-sensitive-url](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.sidekiq-sensitive-url`][betterleaks] |
| H-SEC-485 | [slack-app-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.slack-app-token`][betterleaks] |
| H-SEC-486 | [slack-bot-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.slack-bot-token`][betterleaks] |
| H-SEC-487 | [slack-config-access-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.slack-config-access-token`][betterleaks] |
| H-SEC-488 | [slack-config-refresh-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.slack-config-refresh-token`][betterleaks] |
| H-SEC-489 | [slack-legacy-bot-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.slack-legacy-bot-token`][betterleaks] |
| H-SEC-490 | [slack-legacy-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.slack-legacy-token`][betterleaks] |
| H-SEC-491 | [slack-legacy-workspace-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.slack-legacy-workspace-token`][betterleaks] |
| H-SEC-492 | [slack-session-cookie](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.slack-session-cookie`][betterleaks] |
| H-SEC-493 | [slack-session-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.slack-session-token`][betterleaks] |
| H-SEC-494 | [slack-user-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.slack-user-token`][betterleaks] |
| H-SEC-495 | [slack-webhook-url](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.slack-webhook-url`][betterleaks] |
| H-SEC-496 | [slackappconfigaccesstoken](../rules/secrets/H-SEC-catalog.yaml) | security | [`veles.secrets/slackappconfigaccesstoken`][veles] |
| H-SEC-497 | [slackappconfigrefreshtoken](../rules/secrets/H-SEC-catalog.yaml) | security | [`veles.secrets/slackappconfigrefreshtoken`][veles] |
| H-SEC-498 | [slackappleveltoken](../rules/secrets/H-SEC-catalog.yaml) | security | [`veles.secrets/slackappleveltoken`][veles] |
| H-SEC-499 | [snowflake-account-host-1](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.snowflake-account-host.1`][betterleaks] |
| H-SEC-500 | [snowflake-programmatic-access-token-1](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.snowflake-programmatic-access-token.1`][betterleaks] |
| H-SEC-501 | [snyk-api-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.snyk-api-token`][betterleaks] |
| H-SEC-502 | [sonar-api-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.sonar-api-token`][betterleaks] |
| H-SEC-503 | [sourcegraph-access-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.sourcegraph-access-token`][betterleaks] |
| H-SEC-504 | [square-access-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.square-access-token`][betterleaks] |
| H-SEC-505 | [squarespace-access-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.squarespace-access-token`][betterleaks] |
| H-SEC-506 | [sslmate-api-key-1](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.sslmate-api-key.1`][betterleaks] |
| H-SEC-507 | [stability-ai-api-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.stability-ai-api-key`][betterleaks] |
| H-SEC-508 | [stripe-access-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.stripe-access-token`][betterleaks] |
| H-SEC-509 | [sumologic-access-id](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.sumologic-access-id`][betterleaks] |
| H-SEC-510 | [sumologic-access-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.sumologic-access-token`][betterleaks] |
| H-SEC-511 | [supabase-management-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.supabase-management-token`][betterleaks] |
| H-SEC-512 | [supabase-project-api-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.supabase-project-api-key`][betterleaks] |
| H-SEC-513 | [supabase-project-url](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.supabase-project-url`][betterleaks] |
| H-SEC-514 | [tableau-personal-access-token-1](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.tableau-personal-access-token.1`][betterleaks] |
| H-SEC-515 | [tableau-personal-access-token-name-1](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.tableau-personal-access-token-name.1`][betterleaks] |
| H-SEC-516 | [tableau-server-host-1](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.tableau-server-host.1`][betterleaks] |
| H-SEC-517 | [tailscale-api-key-1](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.tailscale-api-key.1`][betterleaks] |
| H-SEC-518 | [tailscale-auth-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.tailscale-auth-key`][betterleaks] |
| H-SEC-519 | [tailscale-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.tailscale-key`][betterleaks] |
| H-SEC-520 | [tailscale-oauth-client-secret](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.tailscale-oauth-client-secret`][betterleaks] |
| H-SEC-521 | [tailscale-scim-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.tailscale-scim-key`][betterleaks] |
| H-SEC-522 | [tailscale-webhook-secret](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.tailscale-webhook-secret`][betterleaks] |
| H-SEC-523 | [tavily-api-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.tavily-api-key`][betterleaks] |
| H-SEC-524 | [telegram-bot-api-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.telegram-bot-api-token`][betterleaks] |
| H-SEC-525 | [telnyx-api-v2-key-1](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.telnyx-api-v2-key.1`][betterleaks] |
| H-SEC-526 | [temporal-cloud-api-key-1](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.temporal-cloud-api-key.1`][betterleaks] |
| H-SEC-527 | [thunderstore-api-token-1](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.thunderstore-api-token.1`][betterleaks] |
| H-SEC-528 | [tinybird-api-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`kingfisher.tinybird-api-token`][kingfisher] |
| H-SEC-529 | [togetherai-api-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.togetherai-api-key`][betterleaks] |
| H-SEC-530 | [travisci-access-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.travisci-access-token`][betterleaks] |
| H-SEC-531 | [triggerdev-api-url](../rules/secrets/H-SEC-catalog.yaml) | security | [`kingfisher.triggerdev-api-url`][kingfisher] |
| H-SEC-532 | [triggerdev-environment-secret](../rules/secrets/H-SEC-catalog.yaml) | security | [`kingfisher.triggerdev-environment-secret`][kingfisher] |
| H-SEC-533 | [triggerdev-personal-access-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`kingfisher.triggerdev-personal-access-token`][kingfisher] |
| H-SEC-534 | [tuist-api-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.tuist-api-token`][betterleaks] |
| H-SEC-535 | [tumblr-api-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.tumblr-api-key`][betterleaks] |
| H-SEC-536 | [turso-database-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`kingfisher.turso-database-token`][kingfisher] |
| H-SEC-537 | [turso-database-token-url](../rules/secrets/H-SEC-catalog.yaml) | security | [`kingfisher.turso-database-token.url`][kingfisher] |
| H-SEC-538 | [turso-platform-api-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`kingfisher.turso-platform-api-token`][kingfisher] |
| H-SEC-539 | [twilio-api-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.twilio-api-key`][betterleaks] |
| H-SEC-540 | [twitch-api-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.twitch-api-token`][betterleaks] |
| H-SEC-541 | [twitter-access-secret](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.twitter-access-secret`][betterleaks] |
| H-SEC-542 | [twitter-access-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.twitter-access-token`][betterleaks] |
| H-SEC-543 | [twitter-api-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.twitter-api-key`][betterleaks] |
| H-SEC-544 | [twitter-api-secret](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.twitter-api-secret`][betterleaks] |
| H-SEC-545 | [twitter-bearer-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.twitter-bearer-token`][betterleaks] |
| H-SEC-546 | [typeform-api-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.typeform-api-token`][betterleaks] |
| H-SEC-547 | [typesafe-jev-api-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`kingfisher.typesafe-jev-api-key`][kingfisher] |
| H-SEC-548 | [unkey-root-key-1](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.unkey-root-key.1`][betterleaks] |
| H-SEC-549 | [upcloud-api-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.upcloud-api-token`][betterleaks] |
| H-SEC-550 | [upstage-api-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.upstage-api-key`][betterleaks] |
| H-SEC-551 | [upstash-blob-token-1](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.upstash-blob-token.1`][betterleaks] |
| H-SEC-552 | [upstash-box-api-key-1](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.upstash-box-api-key.1`][betterleaks] |
| H-SEC-553 | [upstash-developer-api-key-1](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.upstash-developer-api-key.1`][betterleaks] |
| H-SEC-554 | [upstash-qstash-signing-key-1](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.upstash-qstash-signing-key.1`][betterleaks] |
| H-SEC-555 | [upstash-qstash-token-1](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.upstash-qstash-token.1`][betterleaks] |
| H-SEC-556 | [upstash-redis-rest-token-1](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.upstash-redis-rest-token.1`][betterleaks] |
| H-SEC-557 | [upstash-redis-rest-url-1](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.upstash-redis-rest-url.1`][betterleaks] |
| H-SEC-558 | [upstash-vector-rest-token-1](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.upstash-vector-rest-token.1`][betterleaks] |
| H-SEC-559 | [upstash-vector-rest-url-1](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.upstash-vector-rest-url.1`][betterleaks] |
| H-SEC-560 | [val-town-api-token-1](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.val-town-api-token.1`][betterleaks] |
| H-SEC-561 | [vast-ai-api-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`kingfisher.vast-ai-api-key`][kingfisher] |
| H-SEC-562 | [vast-ai-api-key-cli-argument](../rules/secrets/H-SEC-catalog.yaml) | security | [`kingfisher.vast-ai-api-key.cli-argument`][kingfisher] |
| H-SEC-563 | [vast-ai-api-key-cli-config](../rules/secrets/H-SEC-catalog.yaml) | security | [`kingfisher.vast-ai-api-key.cli-config`][kingfisher] |
| H-SEC-564 | [vault-service-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.vault-service-token`][betterleaks] |
| H-SEC-565 | [venice-api-key-legacy](../rules/secrets/H-SEC-catalog.yaml) | security | [`kingfisher.venice-api-key.legacy`][kingfisher] |
| H-SEC-566 | [venice-api-key-prefixed](../rules/secrets/H-SEC-catalog.yaml) | security | [`kingfisher.venice-api-key.prefixed`][kingfisher] |
| H-SEC-567 | [vercel-ai-gateway-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.vercel-ai-gateway-key`][betterleaks] |
| H-SEC-568 | [vercel-api-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.vercel-api-token`][betterleaks] |
| H-SEC-569 | [vercel-app-access-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.vercel-app-access-token`][betterleaks] |
| H-SEC-570 | [vercel-app-refresh-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.vercel-app-refresh-token`][betterleaks] |
| H-SEC-571 | [vercel-integration-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.vercel-integration-token`][betterleaks] |
| H-SEC-572 | [vercel-personal-access-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.vercel-personal-access-token`][betterleaks] |
| H-SEC-573 | [virustotal-api-key-1](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.virustotal-api-key.1`][betterleaks] |
| H-SEC-574 | [voyageai-api-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.voyageai-api-key`][betterleaks] |
| H-SEC-575 | [vultr-api-key-1](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.vultr-api-key.1`][betterleaks] |
| H-SEC-576 | [wakatime-api-key-1](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.wakatime-api-key.1`][betterleaks] |
| H-SEC-577 | [wakatime-api-key-2](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.wakatime-api-key.2`][betterleaks] |
| H-SEC-578 | [weatherstack-api-key-1](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.weatherstack-api-key.1`][betterleaks] |
| H-SEC-579 | [weaviate-api-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`kingfisher.weaviate-api-key`][kingfisher] |
| H-SEC-580 | [weaviate-api-key-url](../rules/secrets/H-SEC-catalog.yaml) | security | [`kingfisher.weaviate-api-key.url`][kingfisher] |
| H-SEC-581 | [weights-and-biases-api-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.weights-and-biases-api-key`][betterleaks] |
| H-SEC-582 | [weights-and-biases-api-key-v1](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.weights-and-biases-api-key-v1`][betterleaks] |
| H-SEC-583 | [wiz-client-id-1](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.wiz-client-id.1`][betterleaks] |
| H-SEC-584 | [wiz-client-secret-1](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.wiz-client-secret.1`][betterleaks] |
| H-SEC-585 | [woocommerce-consumer-secret-1](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.woocommerce-consumer-secret.1`][betterleaks] |
| H-SEC-586 | [workato-developer-api-token-1](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.workato-developer-api-token.1`][betterleaks] |
| H-SEC-587 | [workos-production-api-key-1](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.workos-production-api-key.1`][betterleaks] |
| H-SEC-588 | [xai-api-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.xai-api-key`][betterleaks] |
| H-SEC-589 | [xendit-production-api-key-1](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.xendit-production-api-key.1`][betterleaks] |
| H-SEC-590 | [yandex-access-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.yandex-access-token`][betterleaks] |
| H-SEC-591 | [yandex-api-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.yandex-api-key`][betterleaks] |
| H-SEC-592 | [yandex-aws-access-token](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.yandex-aws-access-token`][betterleaks] |
| H-SEC-593 | [zai-api-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.zai-api-key`][betterleaks] |
| H-SEC-594 | [zendesk-secret-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.zendesk-secret-key`][betterleaks] |
| H-SEC-595 | [zhipu-api-key](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.zhipu-api-key`][betterleaks] |
| H-SEC-596 | [zoho-client-id-1](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.zoho-client-id.1`][betterleaks] |
| H-SEC-597 | [zoho-client-secret-1](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.zoho-client-secret.1`][betterleaks] |
| H-SEC-598 | [zoho-oauth-token-1](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.zoho-oauth-token.1`][betterleaks] |
| H-SEC-599 | [zoho-zapi-key-1](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.zoho-zapi-key.1`][betterleaks] |
| H-SEC-600 | [zoom-client-id](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.zoom-client-id`][betterleaks] |
| H-SEC-601 | [zoom-client-secret](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.zoom-client-secret`][betterleaks] |
| H-SEC-602 | [zuplo-consumer-api-key-1](../rules/secrets/H-SEC-catalog.yaml) | security | [`betterleaks.zuplo-consumer-api-key.1`][betterleaks] |

[betterleaks]: https://github.com/mongodb/kingfisher/blob/v2.22.0/crates/kingfisher-rules/generated/rules/betterleaks.yml
[veles]: https://github.com/mongodb/kingfisher/blob/v2.22.0/crates/kingfisher-rules/generated/rules/veles.yml
[kingfisher]: https://github.com/mongodb/kingfisher/blob/v2.22.0/crates/kingfisher-rules/generated/rules/kingfisher.yml
