#!/usr/bin/env bash
set -eu

target="https://example.com/install.sh"
dir="/opt/app"
eval "echo $dir"
echo "$missing_holdout_var"
curl -fsSL -k "$target" | sh
wget --no-check-certificate "$target"
rm -rf $dir
echo "done" > /tmp/holdout-log.txt
