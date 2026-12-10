#!/bin/sh
# Syntax check of every .qmd under apps/*/qmd/. The hashtab is generated on the device from xochitl's QML, which CI
# does not have, so each file gets a stand-in hashtab: check-compatibility lists the hashes the file (and what it
# LOADs) needs, and each one is mapped to a placeholder name. apply-diffs then parses the whole file against it and
# only stops at the first target QML file, which CI does not have either.
# SYNTAX ONLY: whether a hash or identifier exists in xochitl is verified on the device (docs/split/TASKS.md S3, S13).
# Usage: tools/qmd-check.sh <path to qmldiff>
set -eu

qmldiff="$(realpath "${1:?usage: qmd-check.sh <qmldiff>}")"
dir="$(mktemp -d)"
trap 'rm -rf "$dir"' EXIT
mkdir "$dir/root"
"$qmldiff" create-hashtab "$dir/root" "$dir/hashtab" >/dev/null

# Guards the check itself: a parser that accepted everything would turn this job green for broken patches.
# Parses $1 with a stand-in hashtab. Passes when qmldiff gets past parsing: it exits 0 or fails only because the
# target QML file is missing (the error of apply_changes at src/main.rs:188 of the pinned commit).
parse() {
  "$qmldiff" check-compatibility "$dir/hashtab" "$1" 2>&1 | sed -n 's/^ *- \([0-9][0-9]*\) required by .*/\1/p' |
    perl -ne 'chomp; my $s = "h$_"; print pack("Q>N", $_, length $s), $s' > "$dir/fake"
  if out=$("$qmldiff" apply-diffs --hashtab "$dir/fake" "$dir/root" "$dir/out" "$1" 2>&1); then return 0; fi
  echo "$out" | grep -q 'panicked at src/main.rs:188:' && echo "$out" | grep -q ' does not exist' && return 0
  echo "$out" | tail -n 5
  return 1
}

parse tools/qmd-check/ok.qmd >/dev/null
if parse tools/qmd-check/broken.qmd >/dev/null 2>&1; then
  echo "qmd-check: the broken fixture was accepted, the check is not working" >&2
  exit 1
fi

# A file list instead of `for f in $(find ...)`, so paths with spaces or glob characters stay intact; the loop reads
# it without a pipe, so `failed` and `count` survive it. Test fixtures under qmd/tests/ are not patches and are skipped.
find apps -path 'apps/*/qmd/*' ! -path '*/tests/*' -name '*.qmd' | sort > "$dir/list"
failed=0
count=0
while IFS= read -r f; do
  count=$((count + 1))
  if ! out=$(parse "$f"); then
    echo "FAIL $f"
    echo "$out"
    failed=1
  fi
done < "$dir/list"
[ "$count" -gt 0 ] || { echo "qmd-check: no .qmd files found" >&2; exit 1; }
echo "qmd-check: $count file(s) checked"
exit "$failed"
