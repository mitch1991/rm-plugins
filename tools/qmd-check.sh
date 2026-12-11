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
# Parses $1 with a stand-in hashtab. qmldiff parses every block of the file (and what it LOADs) before it applies any,
# so a pass means the whole file parsed: it exits 0, or fails only because the first target QML file is missing.
# qmldiff parses the QML inside INSERT/REDEFINE blocks only when it applies them to a target file, which CI does not
# have, so a handler like `onX: if (c) a = b` passes here and then drops the whole patch on the device. Reject it.
# qmldiff accepts a TRAVERSE that END AFFECT closes implicitly; that is fragile, so TRAVERSE and END TRAVERSE must pair.
parse() {
  [ "$(grep -c '^[[:space:]]*TRAVERSE ' "$1")" -eq "$(grep -c '^[[:space:]]*END TRAVERSE' "$1")" ] ||
    { echo "unbalanced TRAVERSE / END TRAVERSE"; return 1; }
  lint=0
  hits=$(perl tools/qmd-check/lint.pl "$1") || lint=$?
  [ "$lint" -ne 3 ] || { echo "$hits"; echo "statement as a property or handler value: wrap it in a block, e.g. onX: { if (c) a = b }"; return 1; }
  [ "$lint" -eq 0 ] || { echo "qmd-check: lint failed to run on $1"; return 1; }
  "$qmldiff" check-compatibility "$dir/hashtab" "$1" 2>&1 | sed -n 's/^ *- \([0-9][0-9]*\) required by .*/\1/p' |
    perl -ne 'chomp; my $s = "h$_"; print pack("Q>N", $_, length $s), $s' > "$dir/fake"
  if out=$("$qmldiff" apply-diffs --hashtab "$dir/fake" "$dir/root" "$dir/out" "$1" 2>&1); then return 0; fi
  if ! echo "$out" | grep -q 'Error while parsing' && echo "$out" | grep -q ' - file .* does not exist'; then return 0; fi
  echo "$out" | tail -n 5
  return 1
}

parse tools/qmd-check/ok.qmd >/dev/null
# block-if.qmd is the valid twin of inline-if.qmd (block forms, case labels, comments), so the lint is not over-eager.
parse tools/qmd-check/block-if.qmd >/dev/null
# broken.qmd: a parse error in its second block. unclosed.qmd: a TRAVERSE closed only by END AFFECT.
for fixture in broken unclosed; do
  if parse "tools/qmd-check/$fixture.qmd" >/dev/null 2>&1; then
    echo "qmd-check: the $fixture fixture was accepted, the check is not working" >&2
    exit 1
  fi
done

# inline-if.qmd: statements as handler values, which the device rejects. It must fail because of the lint rule.
out=$(parse tools/qmd-check/inline-if.qmd 2>&1) && { echo "qmd-check: the inline-if fixture was accepted" >&2; exit 1; }
[ "$(echo "$out" | grep -c '^line ')" -eq 3 ] ||
  { echo "qmd-check: the inline-if fixture was not rejected by the lint rule: $out" >&2; exit 1; }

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
