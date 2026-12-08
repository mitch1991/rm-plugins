# VPN plugin: task plan

Implementation plan for [DESIGN.md](DESIGN.md). Each task is **one pull request** (under 20 files and 500 changed
lines). Tasks run in order. A task marked **DEVICE** needs the maintainer and the tablet. The agent prepares
scripts and a checklist, then the task waits until the maintainer reports the results. Device tasks come at the end,
except where later work depends on what they find (T6, T14).

Target: Paper Pro, software **3.29.1.0** only. Other versions are added later through `firmware.toml`.

## Ground rules for every task

- Nothing private in the repo (see [HANDOVER.md](../HANDOVER.md) §1.1). Test keys are generated at test time.
- Rust code: `cargo fmt`, `cargo clippy -D warnings`, `cargo test` pass. Device binaries are static
  `aarch64-unknown-linux-musl`.
- CI runs on GitHub-hosted runners (`ubuntu-latest`, Docker available), following the security
  and cleanup rules in [HANDOVER.md](../HANDOVER.md) §1.3. In short: no secrets for fork PRs. **Every job that
  creates resources ends with an `if: always()` cleanup step**, which removes its build trees and only the Docker
  resources labelled with the run ID. A final cleanup job is not needed on GitHub-hosted runners (a fresh VM per job).

## Tasks

| # | Task | Phase | Needs |
|---|---|---|---|
| T1 | Task plan, doc fixes, merge rule (this PR) | – | – |
| T2 | Repo scaffold: Cargo workspace, `rm-common` skeleton, CI (fmt, clippy, test, musl check) | 3 | T1 |
| T2b | `firmware.toml` (3.29.1.0) and its validating reader in `rm-common` (split from T2 for the PR size limit) | 3 | T2 |
| T3 | Kernel module build script (`apps/vpn/kmods/build.sh`) with offline checks | 0 | T2 |
| T4 | CI: kmods build in Docker, per `firmware.toml` entry, artifacts + cleanup | 3 | T3 |
| T5 | Device spike kit: install/insmod checklist and a read-only info collector | 0 | T3 |
| T6 | **DEVICE**: insmod + `dmesg` + `ip link add wg0` (about 5 min), record in `SPIKE.md` | 0 | T4, T5 |
| T7 | `rm-common`: paths, state journal | 1 | T2 |
| T7b | `rm-common`: IPC protocol (split from T7 for the PR size limit) | 1 | T7 |
| T7c | `rm-common`: systemd unit helper (split from T7 for the PR size limit) | 1 | T7 |
| T8 | Daemon: `rm-vpnd` crate, X25519 key generation, strict base64 key decoding | 1 | T7 |
| T8b | Daemon: profile model and validation (split from T8 for the PR size limit) | 1 | T8 |
| T8c | Daemon: protected profile store (split from T8 for the PR size limit) | 1 | T8b |
| T8d | Daemon: `.conf` import into the store (split from T8c for the PR size limit) | 1 | T8c |
| T9 | Daemon: kernel module loader | 1 | T7, T6 |
| T10 | Daemon: WireGuard over generic netlink, `wg0` link and addresses | 1 | T8d, T9 |
| T11 | Daemon: full-tunnel routes, DNS through systemd-resolved, teardown from journal | 1 | T10 |
| T12 | Daemon: roaming and sleep/resume, home-network detection, leak protection | 1 | T11 |
| T12b | Daemon: rtnetlink watcher and hostname endpoint lookup through the uplink (split from T12 for the PR size limit) | 1 | T12 |
| T12b2 | Daemon: roaming on network changes: hostname re-lookup moves the WireGuard peer and its route (split from T12b for the PR size limit) | 1 | T12b |
| T12c | Daemon: stale-handshake error, kill switch kept on a crash restart (split from T12 for the PR size limit) | 1 | T12b |
| T12c2 | Daemon: home-network detection (gateway IPv4 + MAC from the neighbour table) (split from T12c) | 1 | T12c |
| T12c3 | Daemon: logind sleep/resume re-applies routes and DNS (split from T12c) | 1 | T12c |
| T13 | CLI `rm-vpn` and systemd unit, `repair` | 1 | T12 |
| T14 | **DEVICE**: install xovi on 3.29.1.0 and dump xochitl's QML for patching | 2 | – |
| T15 | xovi extension `rm-vpn.so` (QML type `RmVpn`) | 2 | T13 |
| T16 | `.qmd` patch: quick settings VPN tile | 2 | T14, T15 |
| T17 | `.qmd` patch: Settings → VPN tab | 2 | T16 |
| T18 | Release packaging, `tools/deploy.sh`, release workflow | 3 | T13, T17 |
| T19 | Hardening: diagnostics bundle, update recovery flow, uninstall | 4 | T18 |
| T20 | Docs: generic server guide (OPNsense, placeholders), xovi install guide, user guide | – | T18 |
| T21 | **DEVICE**: end-to-end validation from a release | all | T20 |

## Task details

**T2 Scaffold.** Root `Cargo.toml` workspace, `crates/rm-common` (small lib + test) and
`.github/workflows/ci.yml`: fmt, clippy, test and an aarch64 musl `cargo check`, on a pinned Rust image, with
per-job cleanup (`tools/ci-cleanup.sh`). Done when CI is green on the PR.

**T2b firmware.toml.** `firmware.toml` with the 3.29.1.0 entry (kernel branch, tarball, vermagic, SDK installer URL
and SHA-256) and a reader in `rm-common` that rejects unknown keys, duplicates, non-lowercase digests, non-https URLs
and a vermagic that does not belong to `kernel_release`. Split from T2 because of the PR size limit.

**T3 Kernel module build.** `build.sh <version>` reads `firmware.toml` and downloads the SDK and the kernel tarball
(checksums verified). It runs `ferrari_defconfig` and sets `TUN=m`, `WIREGUARD=m` and `LOCALVERSION`. Then it runs
`make modules` and writes `out/kmods/<uname -r>/`. Checks that fail the build:
- **Config diff guard:** the final `.config` must equal the stock `ferrari_defconfig` result, except for an
  explicit allowlist of new `=m` symbols (`TUN`, `WIREGUARD` and what they select). Any other difference fails the
  build, including int/string values and `n`↔`m`, because it can change struct layouts or symbol CRCs.
- The vermagic of every `.ko` equals the value in `firmware.toml`.
- **Symbol CRC cross-check (T3b):** a plain `ferrari_defconfig` tree is built too. Every symbol in a shipped
  module's `__versions` must come from another shipped module or from the stock `Module.symvers` with the same CRC,
  and the `Module.symvers` lines of `vmlinux` and of every stock dependency must be identical in both builds. This
  catches `IS_ENABLED()`/`IS_REACHABLE()` effects of the new `=m` symbols on exported symbols and their type
  signatures (genksyms CRCs). It does not prove the generated code is the same: a branch inside a function body
  or a static inline can change without changing any export. The device spike (T6) covers loading for real.
- A list of the modules required at load time (`modinfo -F depends`), split into "we ship" and "stock on the
  device".

Runs inside a Docker image (`apps/vpn/kmods/Dockerfile`) so local builds and CI builds match.

**T4 CI kmods.** A workflow job matrix comes from `firmware.toml` and runs T3 in Docker. It caches the SDK and the
tarball and uploads `kmods-<version>` artifacts. It runs only when started by hand (`workflow_dispatch`), because
a build takes about 24 minutes. The unit tests of the build checks run on every PR in `ci.yml`, but the build
itself does not: run it by hand before merging or releasing changes to `apps/vpn/kmods/`, `firmware.toml`,
`tools/ci-cleanup.sh` or the workflow. Cleanup follows HANDOVER §1.3: an `always()` step in the build job removes
the kernel tree and the run-labelled containers, images and volumes (no final cleanup job on hosted runners).

**T5 Spike kit.** `docs/vpn/SPIKE.md` with copy-paste steps. It also adds `tools/spike/collect-info.sh`, a
read-only collector that runs over SSH and prints `uname -r`, `lsmod`, the stock module list and `modinfo` for the
WireGuard dependencies. No network identifiers are collected.

**T6 DEVICE: insmod.** The maintainer copies the T4 artifact (or a local T3 build) and loads the modules
in dependency order with `insmod`. They then run `ip link add wg0 type wireguard` and `ip link del wg0`, and paste
`dmesg` and the collector output. Go: the modules load without version or CRC errors. No-go:
switch to the fallback in DESIGN §11, then re-plan T9 to T13. The handshake test waits for T21 (maintainer's
choice). A module that loads but fails at runtime is therefore found only there.

**T7 rm-common.** Path constants (DESIGN §9). Append-only state journal to undo network changes.
**T7b:** versioned JSON request/response protocol over `/run/rm-vpn.sock`, with a maximum message size,
`SO_PEERCRED` check (root only) and no secrets in any response type. **T7c:** helper that writes the systemd unit
file. Both were split from T7 for the PR size limit.

**T8 Keys and profile.** X25519 key generation. Store files are created `0600` inside a `0700` directory under
`/home/root/.local/share/rm-plugins/vpn/`. The profile model is validated: base64 key length and alphabet,
endpoint, CIDR, DNS, MTU range. Import of a standard `.conf` deletes the file after it is moved into the store.
Tests check that no `Debug`/log output contains the private key. Split for the PR size limit: **T8** keys
(the X25519 crates alone add about 120 lines to `Cargo.lock`), **T8b** profile validation, **T8c** store, **T8d** `.conf` import.

**T9 Module loader.** Loads only from `kmods/<uname -r>/`, in dependency order, with `finit_module`. Stock
dependencies come from `/lib/modules` (`.ko.zst` is decompressed in user space if the kernel can't). An unknown
version returns a clear "not supported" error and never forces a load.

**T10 WireGuard netlink.** Creates `wg0` through rtnetlink. Sets the private key, peer, PSK, keepalive and endpoint
through the WireGuard generic netlink family. Assigns addresses and the MTU. Reads handshake time and traffic
counters for status.

**T11 Routing and DNS.** Host route to the endpoint through the current gateway, `0.0.0.0/1` + `128.0.0.0/1`, IPv6
`::/1` + `8000::/1` or IPv6 blocked. DNS on `wg0` with `~.` through the systemd-resolved D-Bus API. Each change is
written to the journal first, so teardown, including after a crash, restores the exact previous state. Split
because of the PR size limit: T11 the routes (`route.rs`, every route tagged with the daemon's own protocol number
so a delete never removes someone else's route), T11b the journaled teardown, T11c DNS through systemd-resolved.

**T12 Events.** rtnetlink watcher: on a gateway or link change, re-point the endpoint route, and look up a hostname
endpoint again through the uplink (DESIGN §8). Kill switch `blackhole` routes. logind sleep/resume: re-apply
routes and DNS. Home detection compares the default gateway IPv4 + MAC with the stored pairs, for information only. Error state when the handshake is stale. The state never
toggles by itself (DESIGN §7a).
Split because of the PR size limit: T12 the kill switch routes (`blackhole`, higher metric, no device) and the
journaled re-pointing of the endpoint route, which picks the uplink from a routing table dump because the kernel's
own lookup answers with `wg0` or a blackhole once the tunnel is up; T12b the rtnetlink watcher (ignoring the
daemon's own route events) and the hostname lookup through the uplink; T12b2 the handler that ties them to the
re-pointing and moves the WireGuard peer to a new address; T12c the stale-handshake error and the start-up rule
that a crash restart keeps the kill switch in place (the journal is on `/run`, so entries at start mean a crash in
this boot); T12c2 home detection; T12c3 logind sleep/resume.

**T13 CLI and unit.** `rm-vpn keygen|show-pubkey [--qr]|setup|import|up|down|status|mark-home|homes|repair|uninstall|version`.
`repair` reinstalls the unit in `/etc` and starts it. Unit hardening is kept as far as root netlink allows.
The daemon's event loop calls `Watcher::set_tunnel` once `wg0` exists and runs `roam::on_network_change` on the
watcher's own thread (a hostname lookup can block for the 10 s D-Bus deadline), retrying after a back-off on error.
**T13 status:** the `rm-vpn` CLI (`apps/vpn/cli`, a socket client plus `repair`/`uninstall`), the hardened unit and the
static aarch64 musl `musl-build` CI job are in. T13b is in too: the daemon's `main` serves the socket (`server.rs`, up,
down and kill switch through `tunnel::Net`) and runs the event loop (`events.rs`): roaming with back-off, routes and
DNS again after resume, the handshake's health read every 10 s while up (a failing tunnel is **Error**, never turned
off), and the default gateway followed for `mark-home` and `Status.home_network`. A roam holds the change lock, so a
client's up or down during an endpoint lookup answers `busy`. `mark-home` stores no SSID (the daemon reads no Wi-Fi).
**T13b / T21 on-device checks for the unit:** a fresh `repair` starts the daemon (`ReadWritePaths=-/home/root`); an
import from `/home/root` and from `/tmp` works and the `.conf` is deleted; nothing in the daemon writes `/proc/sys` or
`/sys` (`ProtectKernelTunables`); `/run` is still fully writable (a `RuntimeDirectory` would need `SOCKET_PATH` and
`JOURNAL_PATH` to move).

**T14 DEVICE: xovi and QML dump.** The maintainer installs xovi + qt-resource-rebuilder by following xovi's own
instructions, and notes each step for the T20 guide. They then export xochitl's QML for the quick settings panel and the Settings page. This is required input
for T16 and T17. It stays private if the QML is not redistributable, in which case only file and object paths are
noted.
**T14 status:** done on 3.29.1.0. Install steps and the QML map (paths and object names only, the QML is not
committed) are in `docs/vpn/XOVI-DEVICE.md`. Open for T16/T17: where the quick settings widgets and the
`SettingsModel` are defined.

**T15 rm-vpn.so.** C++/Qt xovi extension, built with the SDK. It registers `RmVpn 1.0` with properties (state,
stats, profile summary, home) and invokable methods. Socket client only, with no network logic. A CI build job is
added.

**T16 / T17 UI patches.** Per-version `apps/vpn/qmd/3.29.1.0/`. Tile: Off / Connecting / On / Error, a long press
opens Settings, disabled without a profile, home hint. Settings tab: status, setup (on-device keygen, public key as
text + QR), server and tunnel fields with live validation, test connection, home networks, advanced (kill switch,
keepalive, diagnostics, repair, uninstall). An unknown version loads no patches.
**T16 status:** `apps/vpn/qmd/3.29.1.0/` has the patch and the tile (see its README). The patch was applied with
qmldiff to the `QuickSettingsWindow.qml` carved from the 3.29.1.0 `xochitl`, and is dropped on other versions. The
toggle grid is filled in C++, so the tile is a row below it, loaded from disk so a missing file or `rm-vpn.so` never
breaks the panel; it is installed per version (`rm-vpn/<version>/VpnTile.qml`). Long press opens the VPN tab. **T21:** the tile
shows up and looks right, `QuickSettingsToggle` ignores input when `enabled` is false, a `file://` QML load works
inside xochitl, and the polling stops when the panel closes (rm-vpnd gets no `status` requests every 5 s).
**T17 status (parts 1–3):** the patch adds a "VPN" sidebar entry and a disk-loaded page (`1000`, see the qmd README)
to the 3.29.1.0 `Settings.qml`. `VpnSettings.qml` has status, on-device keygen with the public key as text, and
server/tunnel fields with live validation (`VpnValidate.js`) and Save through `RmVpn.setProfile`, test connection
(up, 20 s for a handshake, down only if the test started it), home networks (mark, list, remove) and Advanced
(T17d): a kill switch toggle (`setKillSwitch`), a keepalive toggle that saves the *saved* profile with only
`persistent_keepalive` changed (25 s or off; no pre-shared key is sent, so the daemon keeps it, and Save carries the
saved keepalive along) and the USB SSH commands for the log, status, repair and uninstall. Repair and uninstall stay
CLI-only on purpose: they are needed when the daemon or (after an update) xovi and the page are gone, and a QProcess
in xochitl would let a UI plugin start root commands. **T17f:** the public key as a QR code and the daemon version.
QML cannot encode a QR code and a C++ encoder in `rm-vpn.so` would be a second copy of the key logic, so rm-vpnd
renders it (`qr::rows`, the `qrcode` crate without default features, level M) and sends the module matrix in
`Status::public_key_qr` next to `Status::version` (`rm_vpnd::VERSION`). In the status rather than a request of its
own, so it can never show another key than `public_key`; it adds about 1.2 KB to a poll. Both fields default when
absent, so a newer client still reads an older daemon's status. `rm-vpn.so` and the CLI drop a matrix without a QR
code's shape (side 21 + 4k up to 177, `0`/`1` rows); the page paints it once per key on a `Canvas`, black on white
with a 4-module quiet zone (8 px modules, ~36 mm), and `rm-vpn show-pubkey --qr` and `rm-vpn version` print the same
in a terminal. The T13 dispatcher must fill both fields (an encoding error is `internal`) and cache the matrix next
to the public key, rebuilding it only after `generate_keys` or `import_conf`, since the tile polls `status` too. T18 must install the CLI as `/home/root/rm-plugins/vpn/bin/rm-vpn`, the path the page shows. **T21:** `{ index: 1000 }` reaches `Settings.onOpened` through `settings/window/main`, and the sidebar entry
and page look right. Also check whether the Settings `Loader` unloads the page when Settings closes: a test connection
running then cannot send its `down` (rm-vpn.so's request socket goes with the page), so the tunnel it started stays up.

**T18 Releases.** The tag workflow builds the binaries, kmods and `rm-vpn.so`, then zips them per software version
with `SHA256SUMS`. `tools/deploy.sh` installs or updates over USB SSH. Ends with `if: always()` cleanup steps.
Done: `release.yml` (tag `v*`, reuses `kmods.yml` and `xovi-ext.yml` through `workflow_call`) publishes
`rm-vpn-<tag>-fw<version>.zip` per software version plus `SHA256SUMS`; `tools/package-release.sh` lays out `plugin/`
(→ `/home/root/rm-plugins/vpn/`) and `xovi/` (→ `/home/root/xovi/`); `tools/deploy.sh <zip> [host]` checks the
checksums and the tablet's `IMG_VERSION`, unpacks over ssh and runs `rm-vpn repair`. Not run for real yet: the first
tag run and the device install belong to T21.

**T19 Hardening.** Diagnostics bundle with redaction tests (no keys, endpoint, SSIDs or MACs). Post-update flow:
unit missing → `rm-vpn repair`. Unknown version → clear message, keys kept. Uninstall removes everything except the
user data, unless `--purge` is given.

**T20 Docs.** Generic WireGuard server guide with an OPNsense walkthrough (placeholders only). xovi install guide for
3.29.1.0. User guide covering setup, toggle and recovery.

**T21 DEVICE: end to end.** Fresh install from a release. Setup without SSH. Full tunnel from outside the home
network. Wi-Fi change and sleep/resume. Home hint. Kill switch on and off. Reboot (VPN off). A software update
followed by repair. Hostname endpoint lookup limits (DESIGN §8): check that resolved, asked on the uplink's
ifindex, gets an answer from the Wi-Fi network's DNS servers, and that the lookup still works with the kill switch
on when the DNS server is outside the Wi-Fi subnet. If not, add a host route to the uplink's DNS servers. Results
go in `SPIKE.md` / release notes.

## Decisions taken while planning

| Topic | Decision | Why |
|---|---|---|
| Merging | PRs auto-merge after the review window, once required checks are green and no feedback is open (HANDOVER §1.2) | Maintainer's choice, 2026-12-06 |
| Device work | At the end, except T6 (go/no-go load test) and T14 (QML needed for UI) | Agents can't reach the tablet. Only work that would be wasted without them comes early. |
| Kill switch | Route-based: `blackhole` routes that do not depend on `wg0` and stay until the user turns the VPN off (DESIGN §8). No iptables. | Avoids depending on the tablet's `iptables` binary. T19 evaluated nftables and kept routes (DESIGN §8). |
| Recovery path | The kill switch never blocks `usb0`, and `rm-vpn` over USB SSH is always the recovery path | After an update both xovi and the unit are gone, so the UI can't repair itself |
| `rm-vpn.so` language | C++/Qt (everything else Rust) | Registering a QML type needs Qt's C++ API |
| CI | `ubuntu-latest`, Docker builds, run-labelled `always()` cleanup per job | Switched from self-hosted runners (HANDOVER §1.3) |
