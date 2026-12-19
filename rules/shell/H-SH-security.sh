#!/usr/bin/env bash
set -eu

target="https://example.com"
msg="hello"

# ruleid: H-SH-001
eval "echo $msg"
# ruleid: H-SH-001
bash -c "echo $msg"
# ok: H-SH-001
eval "echo literal"
# ok: H-SH-001
echo "$msg"

# ruleid: H-SH-002
echo "${{ github.event.issue.title }}"
# ruleid: H-SH-002
printf "%s\n" "${{ github.head_ref }}"
# ok: H-SH-002
# ${{ github.event.issue.title }}
# ok: H-SH-002
echo "$msg"

# ruleid: H-SH-003
echo "$missing_local"
# ruleid: H-SH-003
echo "$UNDEFINED_UNDER_SET_U"
# ok: H-SH-003
echo "${missing_local:-fallback}"
# ok: H-SH-003
echo "$msg"

# ruleid: H-SH-005
curl -fsSL -k "$target"
# ruleid: H-SH-005
curl --insecure "$target"
# ok: H-SH-005
curl -fsSL "$target"
# ok: H-SH-005
echo "curl --insecure"

