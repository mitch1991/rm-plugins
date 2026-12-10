#!/bin/sh
# Syntax check of every .qmd under apps/*/qmd/ with qmldiff's check-compatibility, which parses the diffs and compares
# their hashes with a hashtab. The hashtab is empty, so no device file is needed and unhashed patches pass.
# SYNTAX ONLY: whether a hash or identifier exists in xochitl is verified on the device (docs/split/TASKS.md S3, S13).
# Usage: tools/qmd-check.sh <path to qmldiff>
set -eu

qmldiff="$(realpath "${1:?usage: qmd-check.sh <qmldiff>}")"
dir="$(mktemp -d)"
trap 'rm -rf "$dir"' EXIT
mkdir "$dir/root"
"$qmldiff" create-hashtab "$dir/root" "$dir/hashtab" >/dev/null

# Guards the check itself: a parser that accepted everything would turn this job green for broken patches.
"$qmldiff" check-compatibility "$dir/hashtab" tools/qmd-check/ok.qmd >/dev/null
if "$qmldiff" check-compatibility "$dir/hashtab" tools/qmd-check/broken.qmd >/dev/null 2>&1; then
  echo "qmd-check: the broken fixture was accepted, the check is not working" >&2
  exit 1
fi

failed=0
count=0
for f in $(find apps -path 'apps/*/qmd/*' -name '*.qmd' | sort); do
  count=$((count + 1))
  if ! out=$("$qmldiff" check-compatibility "$dir/hashtab" "$f" 2>&1); then
    echo "FAIL $f"
    echo "$out" | tail -n 5
    failed=1
  fi
done
[ "$count" -gt 0 ] || { echo "qmd-check: no .qmd files found" >&2; exit 1; }
echo "qmd-check: $count file(s) checked"
exit "$failed"
