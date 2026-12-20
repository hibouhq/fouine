#!/usr/bin/env bash
set -euo pipefail

: "${FOUINE_RPACK_SIGNING_KEY:?signed publication requires a signing key}"
: "${FOUINE_PUBLISHER:?signed publication requires a publisher}"
: "${FOUINE_NAMESPACE:?signed publication requires a namespace}"
: "${FOUINE_KEY_ID:?signed publication requires a key ID}"
: "${FOUINE_OWNER:?signed publication requires a registry owner}"
: "${GITHUB_REF_NAME:?signed publication requires a release tag}"
: "${FOUINE_SNAPSHOT_EPOCH:?signed publication requires a snapshot epoch}"
[[ "$FOUINE_RPACK_SIGNING_KEY" =~ ^[[:xdigit:]]{64}$ ]] || {
  echo 'signing key must be a 32-byte hexadecimal seed' >&2
  exit 1
}
[[ "$FOUINE_SNAPSHOT_EPOCH" =~ ^[1-9][0-9]*$ ]] || {
  echo 'signed publication requires a positive snapshot epoch' >&2
  exit 1
}
[[ "$GITHUB_REF_NAME" =~ ^rules/v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]] || {
  echo 'invalid rulepack release tag' >&2
  exit 1
}
[[ "${FOUINE_OWNER,,}" =~ ^[a-z0-9][a-z0-9-]*$ && "${FOUINE_OWNER,,}" != hibouhq ]] || {
  echo 'use keyless publication for the official registry' >&2
  exit 1
}
version="${GITHUB_REF_NAME#rules/v}"
runtime="release-artifacts/fouine-default-${version}.rpack"
tests="release-artifacts/fouine-tests-${version}.tar.zst"
test -s "$runtime"
test -s "$tests"

# The signing key and registry credential stay in the environment, not argv.
target/release/fouine rules push \
  "ghcr.io/${FOUINE_OWNER,,}/fouine-rules:${version}" "$runtime" \
  --tests "$tests" --publisher "$FOUINE_PUBLISHER" \
  --namespace "$FOUINE_NAMESPACE" --key-id "$FOUINE_KEY_ID" \
  --snapshot-epoch "$FOUINE_SNAPSHOT_EPOCH"
