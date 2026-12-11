# rm-plugins

Plugins and system extensions for the **reMarkable Paper Pro**, built and maintained as one monorepo.

> **Status:** `split`: installable for 3.29.1.0, device acceptance test: 9 of 20 rows fully passed, 6 partly, 1 failed, 4 not run (see [test plan](docs/split/TESTPLAN.md)). The go decision is still provisional until the 30-minute run (row 10) is done. `vpn`: planning, not installable yet. Read the [handover document](docs/HANDOVER.md) first.

> **Unofficial.** This project is not affiliated with or endorsed by reMarkable AS. Modifying your tablet
> (developer mode, kernel modules, UI extensions) is at your own risk and may need redoing after every
> software update.

## Plugins

| Plugin | What it does | Status |
|---|---|---|
| [`vpn`](docs/vpn/DESIGN.md) | WireGuard client. Routes all tablet traffic through a WireGuard server. Toggle in the swipe-down quick settings, configuration in its own Settings tab. | Design, Phase 0 next |
| [`split`](docs/split/DESIGN.md) | Split view: two documents side by side, each one readable and annotatable. | Installable on 3.29.1.0. Acceptance: 9 of 20 rows pass, 6 partly, row 15 (notes) fails after deletion, rows 2, 10, 12 and 20 not run; second install run, manual removal, frame-count latency and second-client sync untested; go decision provisional ([test plan](docs/split/TESTPLAN.md), [guide](docs/split/USER.md)) |

More plugins will be added as separate folders under `apps/`, sharing code from `crates/`.

## Supported devices

| Device | Architecture | Status |
|---|---|---|
| reMarkable Paper Pro (`ferrari`) | aarch64 | Target |
| reMarkable Paper Pro Move (`chiappa`) | aarch64 | Not planned yet |
| reMarkable 1 / 2 | armv7 | Not planned |

Supported software versions are listed per plugin. Kernel modules are built per software version
(see [`firmware.toml`](docs/vpn/DESIGN.md#10-repository-layout-and-build) once it exists).

## Planned repository layout

```
rm-plugins/
├─ Cargo.toml                 # Rust workspace
├─ firmware.toml              # software version → kernel source branch → vermagic → SDK
├─ crates/
│  └─ rm-common/              # shared: daemon IPC, systemd/persistence helpers, xovi glue
├─ apps/
│  └─ vpn/                    # daemon, CLI, UI extensions, kernel module build
├─ tools/                     # deploy over USB/SSH, dev helpers
├─ docs/
│  ├─ HANDOVER.md             # start here: context, decisions, rules, next steps
│  ├─ vpn/DESIGN.md           # VPN plugin design
│  ├─ vpn/TASKS.md            # VPN plugin task plan (one PR per task)
│  ├─ split/FEASIBILITY.md    # split view feasibility report
│  ├─ split/DESIGN.md         # split view design
│  ├─ split/TASKS.md          # split view task plan
│  ├─ split/SPIKE.md          # split view device spike checklist
│  ├─ split/USER.md           # split view user guide and recovery
│  └─ split/TESTPLAN.md       # split view acceptance test plan
└─ .github/workflows/         # CI: build, per-firmware kernel modules, releases
```

## Rules for contributors (humans and agents)

- **This is a public repository. Never commit anything private:** no keys, passwords, WireGuard configs,
  IP addresses, hostnames or network identifiers of a real network. Use placeholders such as
  `vpn.example.com` and `203.0.113.10`. Credentials and network identification are entered **on the tablet**
  during setup and stored only on the tablet.
- One request, one branch, preferably one git worktree. Never commit to the default branch directly.
- Open a PR. PRs merge automatically after the review window; never merge yourself.

## License

The [`LICENSE`](LICENSE) file is MIT for the rest of the repository, except kernel-module sources and builds, which
follow the kernel's GPL-2.0. The licensing of the VPN plugin's kernel module is still open. The `split` plugin is **GPL-2.0-only**, because
it builds on ingatellent's GPL-2.0 patch: `apps/split/` carries its own [`LICENSE`](apps/split/LICENSE) (the GPL-2.0
text) and [`NOTICE`](apps/split/NOTICE), and its GPL code never moves into the other folders. The compatibility check (MIT parts, xovi under LGPL-3.0) is in
[docs/split/DESIGN.md](docs/split/DESIGN.md#10-licence).
