#!/bin/sh
# Tests of tools/package-release.sh and tools/deploy.sh up to the ssh call (no tablet needed: ssh is a stub).
set -eu

repo=$(cd "$(dirname "$0")/.." && pwd)
t=$(mktemp -d)
trap 'rm -rf "$t"' EXIT
fail() { echo "FAIL: $1" >&2; exit 1; }
# expect <exit code> <stderr text> <command...>: the command must fail with exactly that code and message.
expect() {
  code=$1 msg=$2; shift 2
  rc=0; "$@" 2>"$t/err" >/dev/null || rc=$?
  [ "$rc" = "$code" ] || fail "'$*' exited $rc, expected $code"
  grep -q -- "$msg" "$t/err" || fail "'$*' did not print '$msg': $(cat "$t/err")"
}

mkdir -p "$t/bin" "$t/kmods/6.12.49-imx" "$t/kmods2/6.12.49-imx" "$t/kmods3" "$t/stub"
for f in rm-vpnd rm-vpn; do echo "$f" > "$t/bin/$f"; done
echo so > "$t/rm-vpn.so"
for f in tun.ko wireguard.ko; do echo "$f" > "$t/kmods/6.12.49-imx/$f"; done
printf '# order\nstock udp_tunnel\nshipped tun\nshipped wireguard\n' > "$t/kmods/6.12.49-imx/deps.txt"
cp "$t/kmods/6.12.49-imx/deps.txt" "$t/kmods2/6.12.49-imx/"
echo x > "$t/kmods2/6.12.49-imx/tun.ko"   # wireguard.ko is missing

pkg="sh $repo/tools/package-release.sh"
zip=$($pkg 3.29.1.0 v0.1.0 "$t/bin" "$t/kmods" "$t/rm-vpn.so" "$t/out")
[ "$(basename "$zip")" = "rm-vpn-v0.1.0-fw3.29.1.0.zip" ] || fail "zip name: $zip"
mkdir "$t/x" && unzip -q "$zip" -d "$t/x"
for p in plugin/bin/rm-vpnd plugin/bin/rm-vpn plugin/kmods/6.12.49-imx/wireguard.ko xovi/extensions.d/rm-vpn.so \
         xovi/exthome/qt-resource-rebuilder/rm-vpn-3.29.1.0.qmd xovi/exthome/rm-vpn/3.29.1.0/VpnTile.qml xovi/exthome/rm-vpn/3.29.1.0/vpn-network.svg xovi/exthome/rm-vpn/3.29.1.0/vpn-network-error.svg FIRMWARE SHA256SUMS; do
  [ -f "$t/x/$p" ] || fail "missing in zip: $p"
done
[ -x "$t/x/plugin/bin/rm-vpn" ] || fail "rm-vpn is not executable"
[ "$(cat "$t/x/FIRMWARE")" = "3.29.1.0" ] || fail "FIRMWARE"
(cd "$t/x" && sha256sum -c --quiet SHA256SUMS) || fail "SHA256SUMS of the zip content"
zip2=$($pkg 3.29.1.0 v0.1.0 "$t/bin" "$t/kmods" "$t/rm-vpn.so" "$t/out2")
cmp -s "$zip" "$zip2" || fail "the same inputs gave a different zip"

expect 1 "incomplete or missing kmods" $pkg 3.29.1.0 v0.1.0 "$t/bin" "$t/kmods2" "$t/rm-vpn.so" "$t/o"
expect 1 "no kmods" $pkg 3.29.1.0 v0.1.0 "$t/bin" "$t/kmods3" "$t/rm-vpn.so" "$t/o"
expect 2 "bad tag" $pkg 3.29.1.0 ../v1 "$t/bin" "$t/kmods" "$t/rm-vpn.so" "$t/o"
expect 1 "missing:" $pkg 9.9.9 v0.1.0 "$t/bin" "$t/kmods" "$t/rm-vpn.so" "$t/o"
mv "$t/bin/rm-vpn" "$t/rm-vpn.moved"
expect 1 "missing: $t/bin/rm-vpn" $pkg 3.29.1.0 v0.1.0 "$t/bin" "$t/kmods" "$t/rm-vpn.so" "$t/o"

# package-split.sh: one zip, deterministic, with the scripts executable and no stray files.
szip=$(sh "$repo/tools/package-split.sh" v0.1.0 "$t/sout")
[ "$(basename "$szip")" = "rm-split-v0.1.0.zip" ] || fail "split zip name: $szip"
mkdir "$t/sx" && unzip -q "$szip" -d "$t/sx"
for p in install.sh uninstall.sh lib.sh LICENSE NOTICE qmd/3.29.1.0/zz_rmsplit.qmd; do
  [ -f "$t/sx/rm-split/$p" ] || fail "missing in split zip: $p"
done
[ -x "$t/sx/rm-split/install.sh" ] || fail "split install.sh is not executable"
[ "$(sh "$repo/tools/package-split.sh" v0.1.0 "$t/sout2")" != "" ] && cmp -s "$szip" "$t/sout2/rm-split-v0.1.0.zip" || fail "split zip is not reproducible"
expect 2 "bad tag" sh "$repo/tools/package-split.sh" ../v1 "$t/o"

# deploy.sh with an ssh stub that records its calls: the version query prints os-release, the install reads the tar.
cat > "$t/stub/ssh" <<'STUB'
#!/bin/sh
echo "$*" >> "$STUB_LOG"
case "$*" in
  *os-release*) printf 'IMG_VERSION="%s"\n' "$STUB_FW" ;;
  -t*) ;;
  *) cat > /dev/null ;;
esac
STUB
chmod +x "$t/stub/ssh"
export STUB_LOG="$t/ssh.log" STUB_FW=3.29.1.0
dep="env PATH=$t/stub:$PATH sh $repo/tools/deploy.sh"

expect 2 "bad host" $dep --no-verify "$zip" -oProxyCommand=x
[ ! -e "$STUB_LOG" ] || fail "ssh was called for a bad host"
expect 1 "no such file" $dep --no-verify "$t/missing.zip"
expect 1 "no SHA256SUMS" $dep "$zip"
mkdir "$t/rel" && cp "$zip" "$t/rel/" && z="$t/rel/$(basename "$zip")"
cp "$zip" "$t/rel/other-$(basename "$zip")"
(cd "$t/rel" && sha256sum -- *.zip > SHA256SUMS)
$dep "$z" > "$t/out.txt" 2>&1 || fail "verified deploy failed: $(cat "$t/out.txt")"
grep -q "installed for 3.29.1.0" "$t/out.txt" || fail "no success message"
[ "$(grep -c "^-o BatchMode=yes" "$STUB_LOG")" = 2 ] || fail "expected two ssh calls"
echo tampered >> "$z"
expect 1 "does not match SHA256SUMS" $dep "$z"
STUB_FW=3.30.0.0 expect 1 "tablet runs '3.30.0.0'" $dep --no-verify "$zip"
# deploy.sh with the split zip: the folder for the tablet's version must be in the zip, then install.sh runs (-t).
: > "$STUB_LOG"
mkdir "$t/srel" && cp "$szip" "$t/srel/" && sz="$t/srel/$(basename "$szip")"
(cd "$t/srel" && sha256sum -- *.zip > SHA256SUMS)
$dep "$sz" > "$t/sout.txt" 2>&1 || fail "split deploy failed: $(cat "$t/sout.txt")"
grep -q "split view installed for 3.29.1.0" "$t/sout.txt" || fail "no split success message"
grep -q "^-t .*sh install.sh$" "$STUB_LOG" || fail "install.sh was not run with a terminal: $(cat "$STUB_LOG")"
$dep --backup-done "$sz" > /dev/null 2>&1 || fail "split deploy with --backup-done failed"
grep -q "sh install.sh --yes$" "$STUB_LOG" || fail "--backup-done did not reach install.sh"
: > "$STUB_LOG"
STUB_FW=3.29.1.1 expect 1 "no patches for" $dep "$sz"
[ "$(grep -c "install.sh" "$STUB_LOG")" = 0 ] || fail "install.sh ran for an unsupported version"
echo "ok"
