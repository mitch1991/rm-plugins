# shellcheck shell=bash
# Sourced by bash scripts that need the reMarkable SDK of one firmware.toml entry (kmods/build.sh,
# xovi-ext/cross-build.sh). Expects die() and the fw_* variables from `kmods.py fw`.
# sdk_install <cache>: downloads the installer into <cache>, verifies fw_sdk_sha256 and installs the SDK once per
# checksum into <cache>/sdk-<sha256>, then sets `sdk` and `sdk_env` (its single environment-setup-* script).

# Downloads into the cache and verifies the SHA-256, also for files cached by an earlier run.
fetch() {
  local url=$1 sha=$2 dest=$3
  if [ -f "$dest" ] && echo "$sha  $dest" | sha256sum -c --status; then
    return
  fi
  rm -f "$dest" "$dest.part"
  curl -fsSL --proto '=https' --tlsv1.2 --retry 3 -o "$dest.part" "$url"
  echo "$sha  $dest.part" | sha256sum -c --quiet || { rm -f "$dest.part"; die "checksum mismatch: $url"; }
  mv "$dest.part" "$dest"
}

# The caller holds the cache lock (parallel builds share the cache).
sdk_install() {
  local cache=$1
  fetch "$fw_sdk_url" "$fw_sdk_sha256" "$cache/$fw_sdk_installer"
  # The installer writes absolute paths into the SDK, so the marker holds the install path and a moved cache (host
  # run, then Docker) reinstalls. It is written last.
  sdk="$(cd "$cache" && pwd -P)/sdk-$fw_sdk_sha256"
  if [ "$(cat "$sdk/.installed" 2>/dev/null)" != "$sdk" ]; then
    rm -rf "$sdk"
    sh "$cache/$fw_sdk_installer" -y -d "$sdk"
    echo "$sdk" >"$sdk/.installed"
  fi
  local env_setup=("$sdk"/environment-setup-*)
  [ ${#env_setup[@]} -eq 1 ] && [ -f "${env_setup[0]}" ] || die "expected one environment-setup-* in $sdk"
  # shellcheck disable=SC2034 # read by the caller
  sdk_env=${env_setup[0]}
}
