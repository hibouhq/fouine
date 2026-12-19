#!/usr/bin/env bash
set -eu

target="https://example.com/archive.tar.gz"
dir="/opt/app"
if [ -n "$optional_flag" ]; then
  echo "$optional_flag"
fi
[ -n "$other_opt" ] && echo "$other_opt"
curl -fsSL "$target" -o out.tar.gz
wget "$target" -O out2.tar.gz
rm -rf "$dir"
tmpfile=$(mktemp)
echo "done" > "$tmpfile"
