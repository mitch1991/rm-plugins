# Split view: acceptance test plan

Run on a Paper Pro with software **3.29.1.0** (task S13, **DEVICE**). Run order: row 1, rows 3 to 15, row 16
(manual removal), reinstall with `install.sh`, then row 2 (`uninstall.sh`) last. Result column: `pass` (the whole criterion was checked), `partial` (part of it was checked; the notes say which part
was not), `fail` (with notes), `not run`, or `n/a`.
Do not write serial numbers, IPs or account names in the results. Steps are in [USER.md](USER.md).

| # | Criterion | How to check | Result |
|---|---|---|---|
| 1 | Clean install | Back up, run `install.sh`. No errors, split toggle appears, a second run still works. | partial. First run passed: `install.sh --yes` printed no errors, xochitl stayed active, the journal shows no QML errors. Second run **not run**. |
| 2 | Clean uninstall | Run `uninstall.sh`, reboot. Stock UI, no toggle, patch files and `qmlcache` gone, documents unchanged. | not run (SSH was refused after the reboot, see S16). Queued in S15. |
| 3 | Both orientations | Landscape is left/right, portrait is top/bottom. Rotate with split on: no broken controls. | pass |
| 4 | Independent navigation | Turn pages in one pane: the other does not move. | pass |
| 5 | Independent zoom | Zoom one pane: the other keeps its zoom. | pass |
| 6 | Strokes persist: close | Write in each pane, close split view. Strokes are in the right documents. | pass |
| 7 | Strokes persist: reboot | Write in each pane, reboot. Strokes are in the right documents. | pass. Rebooted from Settings: tablet came back stock and the marks were in the right documents. |
| 8 | Strokes persist: sync | Sync, open both documents on another client. Strokes are in the right documents. | partial. Strokes checked through sync to the server. No second client was available, so opening on another client was **not run**. |
| 9 | Pen latency, both panes | Slow-motion video, frame count of pen to ink in pane 1, pane 2 and single view. Within the spike's range ([SPIKE.md](SPIKE.md) §8). | partial. No noticeable latency by eye in either pane or single view. Frame counts **not taken**, no video, so the spike's range is not checked. |
| 10 | 30-minute session | A 200+ page PDF in one pane and a notebook in the other, writing and paging for 30 minutes with `tools/spike/split-metrics.sh` running. No crash, kill or restart, free memory stays above 10%. | not run (skipped by the maintainer). Queued in S15. |
| 11 | Unsupported firmware loads nothing | Check that `install.sh` refuses (`RM_SPLIT_ROOT=/tmp/fake sh install.sh`, with `/tmp/fake/etc/os-release` holding `IMG_VERSION=3.29.1.1`: it must refuse and change nothing). On a real different build, xochitl is stock. | partial. `install.sh` refused 3.29.1.1 (supported: 3.29.1.0) and changed nothing. Stock xochitl on a real different build **not run**. |
| 12 | OTA behaviour | After an update the tablet boots stock, no toggle, no reboot loop. `install.sh` refuses until a patch folder exists. Also: after an OTA, run `uninstall.sh` (USER.md §6); starting xovi before that must not be done. | not run (no OTA available). Queued in S15. |
| 13 | Swap, presets | Swap keeps page, zoom and unsaved strokes. 50/50, 60/40, 40/60 work in both orientations. | pass |
| 14 | Pairs | Save pair, close both, open one: offer appears. Delete one document, open the other: no offer, no error. | pass |
| 15 | Notes | Create the companion, sync, reopen, trash it, open again: no crash, and Notes offers or creates a new companion. | **fail**. Steps run: companion created, then deleted in the Memo folder (deleted, not moved to the trash), document reopened, Notes tapped. Notes did not create a new companion. Whether xochitl crashed was not reported; sync and reopen of the companion before deletion were not reported. Fix task S14. |
| 16 | Recovery | Reboot gives stock. Manual removal (manifest files and `qmlcache`) gives stock. | partial. Reboot gives stock: pass. Manual removal **not run** (S15). The recovery procedure over SSH was not shown end to end (S16). |
| 17 | Second entry point | Long press a document in the library, tap **Split view** in the action bar: split on, document in the second pane. | pass |
| 18 | Focus | Touch and pen in each pane move the black bar and the toolbar. Tool, colour and thickness are kept per pane. | pass |
| 19 | Exit | Toggle off or close the second document: first pane unchanged. After a restart split view is off. | partial. Exit leaves the first pane unchanged: pass. Split view off after a restart: **not run**. |
| 20 | Uninstall twice, purge | Run `uninstall.sh` twice (no error), then `uninstall.sh --purge`: `split.conf` is removed, documents untouched. | not run. Queued in S15. |

Attach: latency frame counts, crash logs with identifiers removed, photos with no identifiers visible.

