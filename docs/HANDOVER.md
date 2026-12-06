# Handover: rm-plugins

Read this before working on the repository. It records the context, the decisions made so far, the rules,
and the next steps, so any person or agent can pick the work up.

## 1. Non-negotiable rules

### 1.1 This is a PUBLIC repository

- **Never commit anything private.** That includes: WireGuard private/public keys of real devices, pre-shared
  keys, passwords, API tokens, `.conf` profiles, certificates and private keys, real IP addresses, domain names,
  hostnames, SSIDs, MAC addresses, serial numbers or device IDs, and screenshots showing any of these.
- Use placeholders from documentation ranges: `vpn.example.com`, `203.0.113.10` (RFC 5737), `10.99.0.2/32`,
  `fd00::/8` examples, `AAAA…=` for keys.
- **VPN credentials are entered on the reMarkable** during installation/configuration (Settings → VPN), or generated
  there. They are stored only on the tablet, never in the repo, never in CI, never in logs.
- **Home-network identification is done on the reMarkable** ("Mark the current network as home"). Nothing about a
  real network is preconfigured in code, docs, tests or fixtures.
- Test fixtures use generated throwaway keys only, created at test time.
- If something private is ever committed: do not just delete it in a new commit. Rotate the secret and tell the
  maintainer, because history must be rewritten.
- `.gitignore` blocks common secret file types. Treat it as a safety net, not a guarantee.

### 1.2 Git workflow

- One request → one branch → preferably one git worktree. Others may be working in parallel: never reset, clean,
  stash, delete or modify unrelated work.
- Never commit to the default branch directly. Push the task branch and open a PR.
- **Never merge, squash, rebase into, cherry-pick into or fast-forward the default branch yourself.** The
  maintainer has enabled auto-merge for agent PRs. A PR merges only when **all** of these hold:
  - required status checks are green. Once CI exists (T2 in [TASKS.md](vpn/TASKS.md)), they are enforced by branch
    protection on the default branch;
  - no review feedback is open. Every comment pauses the merge until it is answered;
  - 10 minutes have passed since the last push or comment with no new feedback, or the maintainer approved.
  The maintainer can stop any merge by leaving a comment or turning auto-merge off for the project.
- **Rule changes are recorded where they can be checked.** A change to this section must land in its own PR whose
  description states the decision and its date, and the maintainer must be able to block it during the review
  window. This rule came from the maintainer's instruction to the agent on 2026-12-06 and was introduced in PR #1.
- After opening a PR: watch CI and fix failures. Address each review comment one by one, and resolve each one
  after it is fixed.

### 1.3 CI on self-hosted runners (public repository)

A public repo on self-hosted runners lets anyone who opens a PR run code on the runner host, and access to the
Docker socket is effectively root on that host. So:

- **The real controls** are repository and runner settings, not the workflow file, because a fork PR runs its
  own edited copy of `ci.yml`:
  - "Require approval for all outside collaborators" for fork PR workflows;
  - the self-hosted runners sit in a runner group limited to this repository (and, where available, to workflows
    from `refs/heads/main`), and are ephemeral or VM-isolated.
  Until the approval setting is on, treat the self-hosted runners as exposed.
- `ci.yml` adds routing and a guard step: a first `runner` job sends fork PRs to `ubuntu-latest`, and every job
  starts with a step that fails on a self-hosted runner for a fork PR. This only stops honest PRs. It is defence in
  depth, not a security boundary. Job names stay the same on both runner types, so required status checks work.
- Never use `pull_request_target` or `workflow_run` together with a checkout of PR code.
- Repository setting: "Require approval for all outside collaborators" for fork PR workflows.
- PRs from forks get lint/test only, on GitHub-hosted runners, with no secrets.
- Prefer ephemeral runners (one job per runner, recreated afterwards) or runners in an isolated VM.
- `permissions:` is set to the minimum in every workflow (default `contents: read`).
- Build containers use a pinned image (version and digest) and run as the runner user, so a cancelled job cannot
  leave root-owned files in the workspace.
- **Cleanup:** every job that creates resources ends with an `if: always()` step that runs
  `tools/ci-cleanup.sh <job label>`. It removes the build tree and only the containers labelled
  `ci.job=<run_id>-<attempt>-<job>`. Containers also carry the run-wide label `ci.run=<run_id>-<attempt>`. Never run
  a global `docker system prune`, because parallel jobs may still need their resources. Each workflow also ends
  with an `if: always()` cleanup job that removes leftover containers of the run. Docker state is per host, so
  that job only helps on the same host. Ephemeral runners cover the rest. New workflows follow the same pattern.

### 1.4 Design before code

New plugins and major changes start with a design document under `docs/<plugin>/DESIGN.md`, reviewed by the
maintainer before implementation.

## 2. Context

- The maintainer uses a **reMarkable Paper Pro** (`ferrari`, aarch64) on software **3.29.1.0**, with developer mode
  enabled (root SSH over USB at `10.11.99.1`, the standard reMarkable USB address).
- The tablet syncs with a **self-hosted reMarkable cloud** through a cloud-sync proxy on the tablet. The VPN's main
  purpose is reaching that cloud (and the rest of the home network) when away from home.
- This repo is a **monorepo for several reMarkable plugins**. The VPN is the first one.

## 3. Current state

| Item | State |
|---|---|
| Repository | Docs (`README.md`, this file, `docs/vpn/`), a Cargo workspace (`crates/rm-common`) and CI (`.github/workflows/ci.yml`, `tools/ci-cleanup.sh`). No plugin code yet. |
| VPN design | Written: [docs/vpn/DESIGN.md](vpn/DESIGN.md). Direction approved. |
| Task plan | [docs/vpn/TASKS.md](vpn/TASKS.md): one PR per task, device tasks marked **DEVICE** |
| CI | Self-hosted runners `[self-hosted, local-hosted]` with Docker. Cleanup and runner security rules are in §1.3. |
| Phase 0 spike | Not started |
| xovi / AppLoad on the tablet | Not installed |
| Server side (WireGuard on the home firewall) | Not configured yet |

## 4. Key findings (verified on the device and in reMarkable's published sources)

- Kernel `6.12.49`. Exact vermagic: `6.12.49+git-imx8mm-ferrari-geadc2c7b4701 SMP preempt mod_unload modversions aarch64`.
- No `CONFIG_TUN` and no `CONFIG_WIREGUARD`, so we must build both as out-of-tree modules.
- Kernel source for this exact build is public: `reMarkable/linux-imx-rm`, branch `rmpp_6.12.49_v3.29.x`
  (git LFS tarball `linux-imx-rel-6.0-y-3.29.1.0-eadc2c7b4701.tar.gz`, `ferrari_defconfig`).
  Tip: the LFS object can be downloaded directly from
  `https://media.githubusercontent.com/media/reMarkable/linux-imx-rm/<branch>/<tarball>`.
- Module signing exists but is not enforced (`MODULE_SIG=y`, no `MODULE_SIG_FORCE`, `sig_enforce=N`, no lockdown).
  `MODVERSIONS=y`, so build against the exact source and config.
- WireGuard crypto dependencies and iptables are available as modules.
- `systemd-resolved` manages DNS. The root filesystem is read-only and `/etc` is reset by software updates. `/home`
  is encrypted and persistent.
- Official SDK toolchain for 3.29.1.0: `remarkable-production-image-6.0.112-ferrari-public-x86_64-toolchain.sh`
  (listed on developer.remarkable.com).

## 5. Decisions

| Topic | Decision |
|---|---|
| VPN | WireGuard, kernel module, to a self-hosted server |
| Traffic | All tablet traffic (full tunnel) |
| Toggle | **Swipe-down quick settings**, next to Airplane mode and the brightness control |
| Configuration | **Own "VPN" tab in Settings** |
| Credentials | Generated/entered **on the tablet**. Key pair generated on device; the public key is shown for the server admin. |
| Home network | Identified **on the tablet** ("Mark current network as home": gateway IP + MAC). Shown in the UI only, never acted on. |
| UI technology | xovi + qt-resource-rebuilder `.qmd` patches + a small xovi extension bridging QML to the daemon. AppLoad not needed. |
| Languages | Rust (daemon, CLI, shared crates). C++/Qt for the xovi extension `rm-vpn.so` (registering a QML type needs Qt's C++ API). QML for UI patches. |
| Kill switch | Off by default, user can enable it. Route-based: `blackhole` routes that do not depend on `wg0` (DESIGN §8). Never blocks `usb0`. |
| Automatic toggling | **None.** The VPN is strictly manual: no auto-connect, no auto-off at home, off after reboot. Home-network detection is informational only. |

## 6. Next steps

The ordered, PR-sized plan is [docs/vpn/TASKS.md](vpn/TASKS.md). The Phase 0 outline it is based on:

1. **Phase 0 spike**, the go/no-go:
   1. Install the 3.29.1.0 SDK toolchain in a build container.
   2. Fetch the kernel tarball for `rmpp_6.12.49_v3.29.x`, then `make ferrari_defconfig`, enable `TUN=m`,
      `WIREGUARD=m`, set `LOCALVERSION` to match the vermagic, and build `modules`.
   3. Confirm the vermagic of the built `.ko` files equals the device's, and that `modprobe --dump-modversions`
      CRCs line up.
   4. Copy to the tablet, `insmod` in dependency order, check `dmesg`, and create and delete `wg0` with `ip link`.
      The handshake test with a server is deferred to the end-to-end validation (TASKS T21).
   5. Record results in `docs/vpn/SPIKE.md` (no private data).
2. Write the generic server-side guide (placeholders only).
3. Phase 1: daemon + CLI, as designed.
4. Phase 2: xovi installation guide for 3.29, then the quick settings tile and the Settings tab.

## 7. Useful references

- reMarkable kernel sources: https://github.com/reMarkable/linux-imx-rm
- reMarkable developer links (SDK toolchains per version): https://developer.remarkable.com/links
- xovi: https://github.com/asivery/xovi
- xovi extensions (qt-resource-rebuilder, message broker): https://github.com/asivery/rm-xovi-extensions
- Example xovi `.qmd` UI patches: https://github.com/rmitchellscott/xovi-qmd-extensions
