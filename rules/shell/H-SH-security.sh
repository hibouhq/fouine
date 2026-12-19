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

# Branch-local guards silence H-SH-003 inside the guarded branch only
# ok: H-SH-003
if [ -n "$guarded_opt" ]; then echo "$guarded_opt"; fi
# ok: H-SH-003
[ -n "$guarded_and" ] && echo "$guarded_and"

if [ -z "$branch_guard" ]; then (exit 1); fi
# ruleid: H-SH-003
echo "$branch_guard"

# ruleid: H-SH-006
rm -rf $msg
# ok: H-SH-006
rm -rf "$msg"
# ok: H-SH-006
rm -rf "${msg:?}"
# ruleid: H-SH-006
rm -rf ${msg:?}

# ruleid: H-SH-007
curl -fsSL "$target" | sh
# ruleid: H-SH-007
wget -qO- "$target" | bash
# ok: H-SH-007
curl -fsSL "$target" -o out.bin

# ruleid: H-SH-008
wget --no-check-certificate "$target"
# ok: H-SH-008
wget "$target"

# ruleid: H-SH-009
echo "$msg" > /tmp/cache.txt
# ruleid: H-SH-009
echo "$msg" >> /var/tmp/log.txt
# ok: H-SH-009
tmpfile=$(mktemp)
echo "$msg" > "$tmpfile"

# ruleid: H-SH-010
chmod 777 "$tmpfile"
# ruleid: H-SH-010
chmod -R 777 /tmp/work
# ruleid: H-SH-010
chmod a+rwx "$tmpfile"
# ok: H-SH-010
chmod 600 "$tmpfile"

