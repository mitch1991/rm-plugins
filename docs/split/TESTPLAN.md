# Split view: acceptance test plan

Run on a Paper Pro with software **3.29.1.0** (task S13, **DEVICE**). Start from a fresh install with
`apps/split/install.sh` and end with `uninstall.sh`. Result column: `pass`, `fail` (with notes), or `n/a`.
Do not write serial numbers, IPs or account names in the results. Steps are in [USER.md](USER.md).

| # | Criterion | How to check | Result |
|---|---|---|---|
| 1 | Clean install | Back up, run `install.sh`. No errors, split toggle appears, a second run still works. | |
| 2 | Clean uninstall | Run `uninstall.sh`, reboot. Stock UI, no toggle, patch files and `qmlcache` gone, documents unchanged. | |
| 3 | Both orientations | Landscape is left/right, portrait is top/bottom. Rotate with split on: no broken controls. | |
| 4 | Independent navigation | Turn pages in one pane: the other does not move. | |
| 5 | Independent zoom | Zoom one pane: the other keeps its zoom. | |
| 6 | Strokes persist: close | Write in each pane, close split view. Strokes are in the right documents. | |
| 7 | Strokes persist: reboot | Write in each pane, reboot. Strokes are in the right documents. | |
| 8 | Strokes persist: sync | Sync, open both documents on another client. Strokes are in the right documents. | |
| 9 | Pen latency, both panes | Slow-motion video, frame count of pen to ink in pane 1, pane 2 and single view. Within the spike's range ([SPIKE.md](SPIKE.md) §8). | |
| 10 | 30-minute session | A 200+ page PDF in one pane and a notebook in the other, writing and paging for 30 minutes with `tools/spike/split-metrics.sh` running. No crash, kill or restart, free memory stays above 10%. | |
| 11 | Unsupported firmware loads nothing | Check that `install.sh` refuses (for example on a copy of `os-release` with another version). On a real different build, xochitl is stock. | |
| 12 | OTA behaviour | After an update the tablet boots stock, no toggle, no reboot loop. `install.sh` refuses until a patch folder exists. | |
| 13 | Swap, presets | Swap keeps page, zoom and unsaved strokes. 50/50, 60/40, 40/60 work in both orientations. | |
| 14 | Pairs | Save pair, close both, open one: offer appears. Delete one document, open the other: no offer, no error. | |
| 15 | Notes | Create the companion, sync, reopen, trash it, open again: no crash. | |
| 16 | Recovery | Reboot gives stock. Manual removal (manifest files and `qmlcache`) gives stock. | |

Attach: latency frame counts, crash logs with identifiers removed, photos with no identifiers visible.
