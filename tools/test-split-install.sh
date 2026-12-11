#!/bin/sh
# Tests of apps/split/install.sh and uninstall.sh against a fake root (RM_SPLIT_ROOT); no tablet needed.
set -eu

repo=$(cd "$(dirname "$0")/.." && pwd)
t=$(mktemp -d)
trap 'rm -rf "$t"' EXIT
fail() { echo "FAIL: $1" >&2; exit 1; }
install="sh $repo/apps/split/install.sh"
uninstall="sh $repo/apps/split/uninstall.sh"
export RM_SPLIT_ROOT=$t/root RM_SPLIT_TEST=1
h=$t/root/home/root

mkdir -p "$t/root/etc" "$h/xovi/extensions.d" "$h/.local/share/remarkable/xochitl" "$h/.cache/x/qmlcache"
echo xovi > "$h/xovi/xovi.so"
echo qrr > "$h/xovi/extensions.d/qt-resource-rebuilder.so"
printf '#!/bin/sh\ntouch "$(dirname "$0")/started"\n' > "$h/xovi/start"; chmod +x "$h/xovi/start"
echo doc > "$h/.local/share/remarkable/xochitl/doc.metadata"
echo cache > "$h/.cache/x/qmlcache/a"
export RM_SPLIT_XOVI_SHA256=$(sha256sum "$h/xovi/xovi.so" | cut -d' ' -f1)
export RM_SPLIT_QRR_SHA256=$(sha256sum "$h/xovi/extensions.d/qt-resource-rebuilder.so" | cut -d' ' -f1)

# snapshot: every path under the root with its checksum.
snap() { (cd "$t/root" && find . -type f -exec sha256sum {} + | sort -k2); }
# refused <message> <command...>: must fail with that message and change nothing.
refused() {
  msg=$1; shift
  _rbefore=$(snap)
  rc=0; "$@" >"$t/out" 2>"$t/err" || rc=$?
  [ "$rc" -ne 0 ] || fail "'$*' succeeded, expected a refusal"
  grep -q -- "$msg" "$t/err" || fail "'$*' did not print '$msg': $(cat "$t/err")"
  [ "$_rbefore" = "$(snap)" ] || fail "'$*' changed files although it refused"
}

for v in 3.29.1 3.29.1.0.1 3.29 3.28.0.0 ""; do
  printf 'IMG_VERSION="%s"\n' "$v" > "$t/root/etc/os-release"
  refused "not supported\|IMG_VERSION not found" $install --yes
done
rm "$t/root/etc/os-release"; refused "cannot read" $install --yes
printf 'IMG_VERSION="3.29.1.0"\n' > "$t/root/etc/os-release"
baseline=$(snap)

mv "$h/xovi/xovi.so" "$t/xovi.so"; refused "xovi not found" $install --yes; mv "$t/xovi.so" "$h/xovi/xovi.so"
echo other > "$h/xovi/extensions.d/qt-resource-rebuilder.so"
refused "not the pinned version" $install --yes
echo qrr > "$h/xovi/extensions.d/qt-resource-rebuilder.so"
refused "backup not confirmed" sh -c "$install < /dev/null"
refused "unknown argument" $install --bogus
RM_SPLIT_TEST= refused "not the pinned version" $install --yes
RM_SPLIT_ROOT=/ refused "must not be /" $install --yes

$install --yes >/dev/null || fail "install failed"
[ -f "$h/xovi/started" ] || fail "xovi/start was not run"
[ -f "$h/xovi/exthome/qt-resource-rebuilder/zz_rmsplit.qmd" ] || fail "entry file not installed"
[ ! -e "$h/.cache/x/qmlcache" ] || fail "qmlcache not cleared"
[ -s "$h/rm-plugins/split/manifest" ] || fail "no manifest"
[ -z "$(find "$t/root" -path '*systemd*')" ] || fail "install created a systemd file"
once=$(snap)
mkdir -p "$h/.cache/x/qmlcache"; echo cache > "$h/.cache/x/qmlcache/a"
$install --yes >/dev/null || fail "second install failed"
[ "$once" = "$(snap)" ] || fail "second install changed the result"

$uninstall >/dev/null || fail "uninstall failed"
$uninstall >/dev/null || fail "second uninstall failed"
rm -f "$h/xovi/started"
# xovi itself and the user data stay; nothing of the plugin is left.
after=$(snap | grep -v qmlcache)
expected=$(printf '%s\n' "$baseline" | grep -v qmlcache)
[ "$after" = "$expected" ] || fail "uninstall left a difference:
$after
---
$expected"
[ -z "$(find "$h/xovi/exthome" "$h/rm-plugins" -type f 2>/dev/null)" ] || fail "files left behind"
[ -z "$(find "$h/xovi/exthome/qt-resource-rebuilder" "$h/rm-plugins" -mindepth 1 -type d 2>/dev/null)" ] || fail "directories left behind"

# A hostile manifest must not delete outside the patch directory.
mkdir -p "$h/rm-plugins/split"
echo keep > "$h/keep"
printf '%s\n' "$h/keep" "$h/xovi/exthome/qt-resource-rebuilder/../../keep" > "$h/rm-plugins/split/manifest"
$uninstall >/dev/null 2>&1 || fail "uninstall with hostile manifest failed"
[ -f "$h/keep" ] || fail "uninstall deleted a file outside the patch directory"

# Reinstall with a hostile manifest and a symlinked directory: nothing outside the patch dir may go.
mkdir -p "$h/rm-plugins/split" "$h/xovi/exthome/qt-resource-rebuilder" "$t/outside"
echo keep > "$t/outside/x"
ln -s "$t/outside" "$h/xovi/exthome/qt-resource-rebuilder/link"
printf '%s\n' "$h/keep" "$h/xovi/exthome/qt-resource-rebuilder/../../keep" "$h/xovi/exthome/qt-resource-rebuilder/link/x" > "$h/rm-plugins/split/manifest"
$install --yes >/dev/null 2>&1 || fail "reinstall with hostile manifest failed"
[ -f "$h/keep" ] && [ -f "$t/outside/x" ] || fail "reinstall deleted a file outside the patch directory"
$uninstall >/dev/null 2>&1; rm -f "$h/xovi/exthome/qt-resource-rebuilder/link"

# --purge removes split.conf only.
mkdir -p "$h/.local/share/rm-plugins/split"
echo c > "$h/.local/share/rm-plugins/split/split.conf"; echo o > "$h/.local/share/rm-plugins/split/other"
$uninstall --purge >/dev/null || fail "purge failed"
[ ! -e "$h/.local/share/rm-plugins/split/split.conf" ] || fail "purge left split.conf"
[ -f "$h/.local/share/rm-plugins/split/other" ] && [ -f "$h/.local/share/remarkable/xochitl/doc.metadata" ] || fail "purge removed more than split.conf"

# A failed copy leaves a manifest that covers what was copied, so uninstall can clean up.
rm -rf "$h/xovi/exthome" "$h/rm-plugins"; mkdir -p "$h/xovi/exthome/qt-resource-rebuilder"
: > "$h/xovi/exthome/qt-resource-rebuilder/rmsplit"   # a file where a directory is needed: the copy fails
refused_rc=0; $install --yes >/dev/null 2>&1 || refused_rc=$?
[ "$refused_rc" -ne 0 ] || fail "install succeeded although a copy failed"
[ -f "$h/rm-plugins/split/manifest" ] || fail "no manifest after a failed copy"
[ ! -e "$h/rm-plugins/split/manifest.tmp" ] || fail "manifest.tmp left behind"
echo "split install tests passed"
