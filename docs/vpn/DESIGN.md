# VPN plugin: design (v2.1)

Status: **approved direction, pending Phase 0 (go/no-go spike).** Implementation plan: [TASKS.md](TASKS.md).
Target: reMarkable Paper Pro (`ferrari`, aarch64), software **3.29.1.0** first.

## 1. Goal

A WireGuard client for the reMarkable Paper Pro that:

- sends **all tablet traffic** through a WireGuard server (for example a home firewall);
- is switched on and off from a **toggle in the swipe-down quick settings menu**, next to Airplane mode and brightness;
- is configured in its **own tab in Settings** ("VPN");
- gets **credentials and home-network identification entered on the tablet** during setup. Nothing private ships in this repository;
- is **strictly manual**: it never switches itself on or off (see 7a);
- survives reboots and recovers from software updates.

## 2. Verified facts about the target

Collected on a Paper Pro running 3.29.1.0. Public information only.

| Item | Value |
|---|---|
| Kernel | `6.12.49`, vermagic `6.12.49+git-imx8mm-ferrari-geadc2c7b4701 SMP preempt mod_unload modversions aarch64` |
| Kernel source | `reMarkable/linux-imx-rm`, branch `rmpp_6.12.49_v3.29.x`, tarball `linux-imx-rel-6.0-y-3.29.1.0-eadc2c7b4701.tar.gz` (git LFS). Commit matches the running kernel. |
| Defconfig | `arch/arm64/configs/ferrari_defconfig` |
| Module loading | `CONFIG_MODULES=y`, `/proc/sys/kernel/modules_disabled=0` |
| Module signing | `CONFIG_MODULE_SIG=y`, `CONFIG_MODULE_SIG_FORCE` **not set**, `/sys/module/module/parameters/sig_enforce = N`, no lockdown LSM. Unsigned modules load (kernel gets tainted). |
| Symbol versions | `CONFIG_MODVERSIONS=y`. Modules must be built against this exact source and config. |
| Module compression | `CONFIG_MODULE_COMPRESS_ZSTD=y` (on-device modules are `.ko.zst`) |
| Missing | `CONFIG_TUN`, `CONFIG_WIREGUARD` (no `/dev/net/tun`, no modules) |
| Present as modules | `CRYPTO_CURVE25519`, `CRYPTO_CHACHA20POLY1305`, `CRYPTO_BLAKE2B`, `IP_NF_IPTABLES`, `IP6_NF_IPTABLES`, `ip_tunnel`, `tunnel4` |
| WireGuard selects (verified by T3 build) | Only `n`→`m` changes: `NET_UDP_TUNNEL`, `CRYPTO_LIB_CHACHA`, `CRYPTO_LIB_CHACHA20POLY1305`, `CRYPTO_LIB_CURVE25519`, `CRYPTO_LIB_POLY1305`. `DST_CACHE`, BLAKE2s and the generic/NEON crypto modules are already `y`/`m` in stock, so the kernel image is unchanged. The published defconfig has `CONFIG_LOCALVERSION="+git+eadc2c7b4701"`, which is not what the device kernel reports; the build empties it and passes the suffix as `LOCALVERSION`. |
| DNS | `systemd-resolved` active; `/etc/resolv.conf → /etc/resolv-conf.systemd` |
| Filesystems | root read-only (`ro` on cmdline); `/home` is an encrypted dm-crypt volume with ample space |
| Boot | `panic=2` on the kernel cmdline (auto-reboot after a panic) |
| Toolchain | Official SDK for 3.29.1.0: `remarkable-production-image-6.0.112-ferrari-public-x86_64-toolchain.sh` (see developer.remarkable.com) |
| UI framework | xochitl (Qt/QML). Not modified by stock firmware; we extend it through **xovi** (see 5). |

## 3. Architecture

```
xochitl (stock UI, Qt/QML)
 ├─ Quick settings (swipe down)  ── qmd patch ──►  [VPN] toggle tile
 └─ Settings                     ── qmd patch ──►  "VPN" tab (setup, profile, home network, advanced)
            │  QML object provided by the rm-vpn xovi extension
            ▼
   rm-vpn.so (xovi extension, native)  ── JSON over /run/rm-vpn.sock ──┐
                                                                       │
   rm-vpn CLI (SSH / debugging) ───────────────────────────────────────┤
                                                                       ▼
   rm-vpnd (Rust daemon, systemd service, runs as root)
    • loads kernel modules for the running kernel (from /home)
    • configures WireGuard via generic netlink (no wg-quick, no wg binary)
    • addresses + routes via rtnetlink
    • DNS via systemd-resolved D-Bus (per link)
    • watches network changes and sleep/resume (to keep an active tunnel working, never to toggle it)
   kmods/<uname -r>/{tun,wireguard,…}.ko   (built per software version)
```

Principles:

- The **daemon owns all state**. The UI is a remote control, so the VPN keeps running whether or not any UI is loaded.
- **No shell scripts on the device path** and no dependency on tablet tools that updates may change. Static
  `aarch64-unknown-linux-musl` Rust binaries.
- The UI extension is **thin**: it renders state and sends commands. If xovi breaks after a software update,
  the daemon and CLI keep working.

## 4. Kernel modules

- Built in CI from reMarkable's published source for each supported software version, with the official SDK
  toolchain: `ferrari_defconfig` + `CONFIG_TUN=m` + `CONFIG_WIREGUARD=m` (plus whatever they `select`, as modules).
  `LOCALVERSION` is set so the vermagic matches the device exactly.
- Shipped as `kmods/<uname -r>/*.ko`. The daemon only loads modules whose directory matches `uname -r` exactly.
  If none match, the UI shows "Software version X is not supported yet, update the plugin". It never forces a load.
- Loaded **on demand by the daemon only**, never at boot by module autoloading, so a faulty module cannot cause a
  boot loop (`panic=2`). Because the VPN is manual (see 7a), modules are only loaded when the user turns the VPN on.
- Prefer kernel WireGuard (battery). `tun.ko` is built as a fallback path for `wireguard-go`/userspace if kernel
  WireGuard misbehaves.

## 5. User interface (xovi)

The stock UI is extended with **xovi** (LD_PRELOAD extension framework) and **qt-resource-rebuilder**, which lets us
ship `.qmd` patches against xochitl's QML. AppLoad is **not** required for this plugin.

### 5.1 Quick settings toggle

- A **VPN** tile in the swipe-down quick settings panel, **next to Airplane mode and the brightness control**,
  styled like the stock tiles.
- States: Off · Connecting… · On (handshake age) · Error. Tap toggles. A long press opens Settings → VPN.
- Disabled with a short reason when there is no profile yet ("Set up VPN in Settings").
- On a network marked as home, the tile shows a hint ("Home network"). It is information only: the tile never
  changes state by itself, and tapping it works the same as anywhere else.

### 5.2 Settings → VPN tab

A new tab in Settings with these sections:

1. **Status**: state, endpoint, last handshake, data in/out, current network (home or not).
2. **Setup / Profile** (on-device credential entry, see 6):
   - *Generate key pair on this tablet* (default). The private key never leaves the device. Shows the **public key**
     on screen, as text and as a QR code, to add as a peer on the server.
   - *Server*: endpoint host/IP and port, server public key, optional pre-shared key. The saved key is never shown
     and an empty field keeps it, for the same server public key only; *Remove pre-shared key* removes it on save
     (`remove_preshared_key` in `set_profile`, merged by `Store::update_profile`).
   - *Tunnel*: tablet address(es) inside the tunnel, DNS server(s), MTU (default 1420).
   - *Test connection* (brings the tunnel up once, reports handshake and DNS).
3. **Home network** (on-device identification, see 7): "Mark the current network as home", list and remove home
   networks. Informational only (no automatic actions).
4. **Advanced**: kill switch (off by default), persistent keepalive (off by default, 25 s when on), diagnostics (copy the log path, version info), **Repair** (reinstall the system service after
   a software update), Uninstall.

### 5.3 Glue between QML and the daemon

`rm-vpn.so` is a small C++/Qt xovi extension that registers a QML type (for example `RmVpn 1.0`) exposing properties
(state, stats, profile summary without secrets) and invokable methods (up, down, setProfile, markHome, …), backed by
the daemon socket. Alternative if a shared component is preferable: the community `xovi-message-broker`. Decide in
Phase 2.

### 5.4 Version coupling

`.qmd` patches target xochitl's QML for a specific software version. Each supported version gets its own tested patch
set. An unknown version loads **no** UI patches (fail safe) and the CLI still works.

## 6. Credentials: entered on the tablet only

**This repository is public. No credentials, configs or network identifiers are ever committed.**

- The WireGuard key pair is **generated on the tablet** by the daemon. The private key is stored at
  `/home/root/.local/share/rm-plugins/vpn/` with mode `0600`, on the encrypted `/home`. It is never logged, never
  sent to the UI and never included in diagnostics.
- Server details (endpoint, server public key, optional PSK, tunnel addresses, DNS) are typed in Settings → VPN.
  Long base64 keys are validated as you type (length, alphabet, checksum-free sanity check), with a clear error.
- Optional power-user path: import a standard WireGuard `.conf` placed on the tablet by the user (over SSH). The file
  is parsed, its values are moved into the protected store, and the import file is deleted.
- The UI and CLI only ever see "private key present", the public key, and non-secret fields.

## 7. Home network: identified on the tablet only

- "Mark the current network as home" records the **default gateway's IPv4 address and MAC address** (and the SSID when
  readable) as seen at that moment, stored locally next to the profile. Nothing is preconfigured in the repo.
- "Home" means the current default gateway matches a stored IP+MAC pair. This needs no Wi-Fi APIs, and it cannot be
  spoofed by a network that merely reuses an SSID.
- **Use is informational only:** the status and the quick settings tile show "Home network", and turning the VPN on
  at home shows a one-line note that a tunnel from inside the home network may not connect (hairpin through your own
  public IP). The user decides. Nothing is switched automatically.

## 7a. Manual control only (no automatic toggling)

The VPN changes state **only** when the user taps the quick settings toggle, uses Settings → VPN, or runs the CLI.

- No auto-connect: not on boot, not on joining an unknown network, not on wake.
- No auto-disconnect: not on joining the home network. A home network is shown, never acted on.
- **After a reboot or software update the VPN is off.** The user turns it on again. (A reboot also clears loaded
  modules, which keeps a faulty module from being reloaded automatically.)
- While the VPN is **on**, the daemon still keeps it working: it re-points the endpoint route when Wi-Fi or the
  gateway changes and re-applies routes/DNS after sleep/resume. That maintains the user's choice and does not change it.
- If the tunnel fails while on (no handshake), the state becomes **Error** and stays on with the reason shown. It is
  not silently turned off.

## 8. Full-tunnel routing and DNS

- Does not rely on policy routing (`CONFIG_IP_MULTIPLE_TABLES` is not confirmed). Classic approach:
  - host route to the WireGuard endpoint via the current default gateway;
  - `0.0.0.0/1` + `128.0.0.0/1` via `wg0`;
  - IPv6: `::/1` + `8000::/1` via `wg0` when the profile has IPv6, else IPv6 is blocked while up (no leak).
- Roaming: on any gateway or link change, re-point the endpoint host route. WireGuard re-handshakes by itself.
- DNS: profile DNS set on `wg0` through systemd-resolved with routing domain `~.`, so all lookups use the tunnel.
- Without the kill switch, the `/1` routes belong to `wg0`. If `wg0` disappears (daemon crash, link error), the
  kernel removes them and traffic falls back to Wi-Fi.
- Kill switch (optional): route-based, no iptables. When on, the daemon also adds `blackhole` routes for
  `0.0.0.0/1`, `128.0.0.0/1`, `::/1` and `8000::/1` with a higher metric than the `wg0` routes. These routes do not
  depend on `wg0`, so they stay even when `wg0` is gone. They are journalled and removed only when the user turns
  the VPN off (or by `rm-vpn down` after a crash). The exceptions follow from the routing table: the endpoint host
  route, the connected Wi-Fi subnet (needed for DHCP and the gateway) and `usb0` (USB SSH). Known gaps: sockets bound
  to `wlan0` and traffic to the local subnet. T19 revisited this and kept the route-based design: nftables over netlink would add a second rule set to undo and depends on
  nf_tables being in the stock kernel (not checked), for gaps that only matter to software that binds to `wlan0`.
- A hostname endpoint is resolved before the tunnel comes up and again on every gateway or link change. The lookup
  goes **through the physical uplink**, not the tunnel: systemd-resolved `ResolveHostname` with the uplink's
  ifindex. Until a new lookup succeeds, the last known IP stays in use. A new IP replaces the old host route
  through the journal. Known limits, to check on the device (T21): with an ifindex, resolved asks only that link's
  servers, never the global ones; and with the kill switch on, a DNS server outside the Wi-Fi subnet matches the
  `blackhole` `/1` routes, so the lookup fails and the last known IP stays. If either bites, a host route to the
  uplink's DNS servers (like the endpoint route) is the planned fix.
- Teardown restores the previous routes and DNS exactly, including after a daemon crash (state journal).

## 9. Persistence and software updates

- Everything installable lives under `/home/root/rm-plugins/vpn/` (binaries, kmods, UI extension, qmd patches).
  User data lives under `/home/root/.local/share/rm-plugins/vpn/`.
- The systemd unit lives in `/etc` and is wiped by software updates. **Repair** (UI) or `rm-vpn repair` (CLI)
  re-installs it. xovi itself also has to be restarted or reinstalled after updates, per xovi's own instructions.
  Until xovi is back the UI is gone, so the dependable recovery path is `rm-vpn repair` over USB SSH.
- After an update to an unsupported version: no modules load, no UI patches load. Settings and keys are kept.

## 10. Repository layout and build

```
rm-plugins/
├─ Cargo.toml                       # workspace
├─ firmware.toml                    # version → kernel branch → tarball → vermagic → SDK URL
├─ crates/rm-common/                # IPC protocol, persistence/systemd helpers
├─ apps/vpn/
│  ├─ daemon/  cli/                 # Rust, static aarch64 musl
│  ├─ xovi-ext/                     # rm-vpn.so (QML type bridging to the daemon)
│  ├─ qmd/<version>/                # quick settings tile + Settings tab patches
│  └─ kmods/build.sh                # builds tun + wireguard for one firmware entry
├─ tools/deploy.sh                  # install/update over USB (scp/ssh), no secrets
└─ .github/workflows/               # lint/test, kmods matrix per firmware, release zips
```

Releases: one zip per plugin and software version, plus checksums.

## 11. Phases

| Phase | Delivers | Exit criterion |
|---|---|---|
| **0. Spike** | Build `tun.ko` + `wireguard.ko` for 3.29.1.0, `insmod` them, create `wg0` by hand | Modules load without version/CRC errors and `ip link add wg0 type wireguard` succeeds. The handshake over `wg0` is tested later, with the release (TASKS T21), by the maintainer's choice. |
| 1. Daemon + CLI | `rm-vpnd`, `rm-vpn` (keygen, setup, up/down/status, mark-home, repair), routing, DNS, roaming | Full tunnel survives Wi-Fi changes and sleep/resume |
| 2. UI | xovi setup guide, `rm-vpn.so`, quick settings tile, Settings → VPN tab | Set up end to end on the tablet without SSH |
| 3. CI + releases | firmware matrix, kmods build, release zips, deploy script | Clean install from a release on a fresh tablet |
| 4. Hardening | kill switch, update recovery, diagnostics | Survives a software update with a clear recovery path |

Phase 0 is go/no-go for loading. A module that loads but fails at runtime is found only at T21. The maintainer accepted
that risk to keep device work at the end. Fallback if our modules do not load or do not work: a userspace WireGuard client exposing a local proxy, used by
the cloud-sync proxy only (no full tunnel).

## 12. Server side (documented generically)

A WireGuard server with a peer for the tablet (its public key comes from the tablet's Settings → VPN screen), UDP port
forward, firewall and outbound NAT for the tunnel subnet, and the server's DNS resolver allowed for the tunnel subnet.
OPNsense walkthrough: [guides/SERVER.md](guides/SERVER.md). Install and user guides: [XOVI](guides/XOVI.md), [USER](guides/USER.md).

## 13. Risks

- **Tainted kernel** from unsigned out-of-tree modules: harmless functionally, visible in logs.
- **Source/binary mismatch**: if the shipped kernel differs from the published source, the module load fails cleanly
  (version/CRC error). Phase 0 answers this.
- **xovi/qmd fragility**: UI patches depend on xochitl internals per version. Mitigation: per-version patch sets, fail
  safe on unknown versions, CLI always available.
- **Battery**: keepalive off by default; daemon is event-driven, not polling.
- **Lock-out**: the kill switch could block connectivity if misconfigured. It stays off by default, is only active while
  the VPN is on (turning the VPN off removes it), and can be turned off from the CLI.

## 14. Decisions

| Decision | Choice |
|---|---|
| VPN protocol | WireGuard (kernel module) to a self-hosted server |
| Traffic | Full tunnel (all tablet traffic) |
| Toggle | Quick settings (swipe down), next to Airplane mode and brightness |
| Configuration | Own tab in Settings |
| Credentials | Entered or generated on the tablet. Never in the repo. |
| Home network | Identified on the tablet (gateway IP + MAC). Never in the repo. |
| Kill switch | Off by default (user can enable it in Settings → VPN → Advanced). Route-based, never blocks `usb0`. |
| Automatic toggling | **None.** Manual only: no auto-connect, no auto-off at home. VPN is off after reboot. |
