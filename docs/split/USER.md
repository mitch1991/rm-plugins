# Split view: user guide

Two documents side by side on the reMarkable Paper Pro. Each pane scrolls, zooms and takes pen strokes on its own.
Design: [DESIGN.md](DESIGN.md). Test plan: [TESTPLAN.md](TESTPLAN.md).

> **Use at your own risk.** This plugin changes how the tablet's app draws its screen. It is not made, supported or
> approved by reMarkable. It does not change document files itself, but strokes you write and Notes notebooks are saved as normal documents, so back up first.

## 1. Supported devices and firmware

| Device | Firmware | State |
|---|---|---|
| reMarkable Paper Pro | **3.29.1.0** | Supported (the only tested build) |
| reMarkable Paper Pro Move | any | Untested. `install.sh` checks only the firmware version string, not the model, so do not run it here. |
| reMarkable 1 / 2 | any | Not supported (different CPU). Refused by the version check. |
| Any other firmware | any | Refused. Nothing is changed or loaded. |

`install.sh` refuses on any version without a patch folder; it does not check the device model. The match is exact. 3.29.1.1 is not 3.29.1.0, because the patches depend on names that change between builds.

## 2. Prerequisites

| Need | Notes |
|---|---|
| Developer mode | Turning it on needs a **factory reset that erases the tablet**. Before you enable it, sync or export every document (cloud sync, desktop app or USB web interface): local-only documents are lost. It It may affect your warranty and the reMarkable terms of use. Read reMarkable's current terms and decide for yourself. This project cannot decide it for you. |
| SSH over USB | `root@10.11.99.1`, with the password shown in Settings. |
| xovi + qt-resource-rebuilder | The pinned versions from [SPIKE.md](SPIKE.md) §2. `install.sh` checks their hashes and refuses other versions. They are not part of this repo. |
| A PC | For the backup in step 1 of the install. |
| Tethered use | xovi must run only after you start it by hand. Check that it is **not** set to auto-start (no systemd unit or boot hook): otherwise a reboot loads the patches again and "reboot gives stock" is false. |

## 3. Install

1. Back up your documents to the PC (the script prints this command and asks you to confirm):
   `scp -O -r root@10.11.99.1:/home/root/.local/share/remarkable/xochitl ./xochitl-backup`
2. Copy `apps/split/` to `/home/root/rm-plugins/split-src` on the tablet (`scp -O -r apps/split root@10.11.99.1:/home/root/rm-plugins/split-src`), then over SSH run `cd /home/root/rm-plugins/split-src && sh install.sh`.
   From a release, one command does steps 2 and 3 from your PC, with the same script as the VPN plugin: `tools/deploy.sh rm-split-<tag>.zip` (download `SHA256SUMS` next to the zip; add `--backup-done` once your backup is on the PC, or it asks).
3. The script checks the firmware, checks xovi, copies the patches, writes a manifest, clears the QML cache and runs
   `xovi/start`. xochitl restarts with the plugin.

It never creates a systemd unit and never copies your data on the tablet.

## 4. Use

| Action | How |
|---|---|
| Enter | Swipe down, tap **Split view**. Or press and hold a document in the library and tap **Split view** in the action bar. |
| Pick the second document | The second pane shows the library. Open a document there. |
| Layout | Landscape: left and right. Portrait: top and bottom. It follows the tablet's rotation. |
| Focus | The pane you last touched or wrote in is active. A black bar marks it. The toolbar acts on that pane. Tool, colour and thickness are kept per pane. |
| Swap | **Swap** in quick settings (or long press the **Split view** toggle). The panes change places. Page, zoom and unsaved strokes stay. |
| Presets | The divider row in quick settings: 50/50, 60/40, 40/60. |
| Pairs | With two documents open, tap **Save pair**. Later, opening either one offers to reopen the other. Choose **Not now**, **Don't ask**, or tap **Forget pair**. A deleted document drops its pair quietly. |
| Notes | **Notes** opens (or creates) a `[Memo] <name>` notebook for the open document in the other pane, in a "Memo" folder. |
| Exit | Toggle **Split view** off, or close the second document. The first pane stays as it was. |

Split view always starts off after a restart. Your pairs and notes links are stored in the plugin's own file
(`/home/root/.local/share/rm-plugins/split/split.conf`), never in your documents.

## 5. Uninstall

Over SSH: `cd /home/root/rm-plugins/split-src && sh uninstall.sh`. It removes only the files in the manifest, clears the QML cache and
asks you to reboot. `sh uninstall.sh --purge` also removes `split.conf`. Your documents are not touched. xovi stays
installed, because other plugins may use it.

## 6. After an OTA update

The tablet boots **stock**, because xovi is tethered. The patch files stay in `/home`, so if you start xovi by hand on the new firmware the old patches would load. **Run `sh uninstall.sh` before or right after an OTA update**, and do not start xovi until then. Do not reinstall straight away. Reinstall only once this repo
has a patch folder for the new version (`apps/split/qmd/<version>/`). Community patches usually arrive 2 to 4 weeks
after a release ([FEASIBILITY.md](FEASIBILITY.md)). On any other version, `install.sh` refuses and loads nothing.
Check that no official split view has shipped first: if it has, you do not need this plugin.

## 7. Recovery

> **Warning.** On one test run the tablet refused the root password over SSH after the first reboot with the plugin installed. The cause is not known yet (S16). Before you install, write down the password from the tablet's Settings (Help, About, Copyrights and licenses). If SSH is refused, a reboot still gives the stock UI.

| Problem | Do |
|---|---|
| Anything odd, screen or toolbar broken | **Reboot.** The tablet starts stock, because xovi is not started on boot. |
| Want the plugin gone | `ssh root@10.11.99.1`, then `sh uninstall.sh`, then reboot. |
| Script not at hand | Over SSH, as root: `xargs rm -f < /home/root/rm-plugins/split/manifest`, then `find /home/root/.cache -type d -name qmlcache -prune -exec rm -rf {} +`, then `rm -r /home/root/rm-plugins/split` (the manifest folder only; the copied scripts in `split-src` stay), optionally `rm -f /home/root/.local/share/rm-plugins/split/split.conf` (what `--purge` does), then reboot. |
| Documents look wrong | The plugin does not edit document files, but strokes and Notes notebooks are saved as normal documents, so a plugin bug can still show up there. Uninstall first, check with stock, and restore from your backup only as a last step. |

## 8. Credits and licences

The plugin is **GPL-2.0-only** ([LICENSE](../../apps/split/LICENSE)). It is based on
[ingatellent/xovi-qmd-extensions](https://github.com/ingatellent/xovi-qmd-extensions) (GPL-2.0). The companion notebook
idea comes from [noel88/rmpp-split-doc](https://github.com/noel88/rmpp-split-doc) (MIT). It runs on
[xovi](https://github.com/asivery/xovi) (LGPL-3.0) and
[rm-xovi-extensions](https://github.com/asivery/rm-xovi-extensions) by asivery, which are not redistributed. Full
credits: [NOTICE](../../apps/split/NOTICE).
