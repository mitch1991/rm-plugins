# Split view plugin: task plan

Plan for the split view plugin, based on [FEASIBILITY.md](FEASIBILITY.md). Each task is **one pull request** (under
20 files and 500 changed lines). Tasks run in order. A task marked **DEVICE** needs the maintainer and the tablet.
The agent prepares the scripts and a checklist, then the task waits until the maintainer reports the results.

Target: Paper Pro (`ferrari`), software **3.29.1.0** only. The Paper Pro Move and Paper Pure are secondary and
untested. The rules in [HANDOVER.md](../HANDOVER.md) §1 apply to every task. That includes CI cleanup: every job
that creates resources ends with an `if: always()` cleanup step.

## Tasks

| # | Task | Needs |
|---|---|---|
| S1 | Feasibility report and task plan (this PR) | – |
| S2 | Device spike kit: `docs/split/SPIKE.md` checklist and a read-only metrics collector | S1 |
| S3 | **DEVICE**: run the spike on the Paper Pro, record go/no-go | S2 |
| S4 | `docs/split/DESIGN.md`: pane model, version gating, storage, install, licence | S3 |
| S5 | CI: `.qmd` syntax check with a pinned qmldiff | – |
| S6 | Base patch for 3.29.1.0: two panes, both orientations, enter/exit, version-gated | S4, S5 |
| S7 | Active-pane indicator and correct per-pane toolbar | S6 |
| S8 | Swap panes and divider presets (50/50, 60/40) | S7 |
| S9 | Pair presets: remember document pairs and reopen them together | S6 |
| S10 | "Open notes for this document" (companion notebook) | S9 |
| S11 | Install and uninstall scripts with firmware check and data backup | S6 |
| S12 | User guide, recovery steps and acceptance test plan | S11 |
| S13 | **DEVICE**: acceptance test and final report | S12 |

## Task details

**S2 Spike kit.** `SPIKE.md` with copy-paste steps:
- Back up `/home/root/.local/share/remarkable/xochitl` to the PC.
- Install xovi and qt-resource-rebuilder, tethered. Skip this if VPN task T14 already did it.
- Install ingatellent's `3.29/splitView.qmd` unchanged, without its AppLoad lines.
- Test pen latency per pane against single view (slow-motion video), strokes in the right document after close,
  reboot and sync, refresh flashing, both orientations, and a 200+ page PDF next to a notebook.
- Uninstall back to stock.

`tools/spike/split-metrics.sh` samples xochitl's memory and CPU and free system memory as CSV. It is read-only and
collects no identifiers.

**S3 DEVICE: spike.** The maintainer runs `SPIKE.md` and reports the results. **No-go** if pen latency is visibly
worse in a pane, strokes land in the wrong document, or sync breaks in a way that can't be fixed. On no-go, or if
official split view has shipped in the meantime, the later tasks are skipped.

**S4 Design.** Needs the licence decision below. It covers:
- the second stock document view and how the "current document" is rerouted
- focus, the toolbar (including ingatellent issue #15) and enter/exit
- swap and divider presets
- where pair presets and companion links are stored (never in document metadata)
- per-version folders `apps/split/qmd/<version>/` with `IF VERSION MATCHES`
- the tethered install, recovery and attribution (NOTICE)

**S5 qmd check.** CI builds qmldiff at a pinned commit and parses every `.qmd` under `apps/*/qmd/`. A failing patch
on the tablet rolls back every other patch to the same file, so broken patches must not ship.

**S6 Base patch.** Two panes: left/right in landscape, top/bottom in portrait. Each pane navigates and zooms
independently, and you can write in both. Entering and leaving split view goes through the normal UI. Sizes are
derived from the screen instead of a hard-coded `1620`. The patch is wrapped in `IF VERSION MATCHES "^3\.29\."`.
xochitl's own QML is never committed, only hashed `.qmd` patches.

**S7–S10 Features.** S7 is a visible active-pane indicator, with the toolbar matching the active pane. S8 is swap,
without losing page, zoom or strokes, and divider presets per orientation. S9 is pair presets keyed by document ID,
with deleted documents dropped quietly. S10 is a companion notebook `[Memo] <name>` in a `Memo` folder, created
through xochitl's own path. Its idea comes from rmpp-split-doc and is credited.

**S11 Install.** `install.sh` refuses unknown versions, backs up user data on first install, copies the patches
and records a manifest, clears the qmlcache and runs `xovi/start`. It **never** adds a systemd drop-in.
`uninstall.sh` removes only what the manifest lists. Both are tested in CI against a fake root.

**S12 Docs.** User guide with supported devices and versions, developer mode implications (the user decides),
install, use, uninstall, behaviour after a software update and recovery over USB SSH. `TESTPLAN.md` has one row
per acceptance criterion of the brief.

**S13 DEVICE: acceptance.** The maintainer runs `TESTPLAN.md` from a fresh install. Results and a decision log
go in this file. Each failed row becomes a new fix task.

## Decisions

| Topic | Decision | Why |
|---|---|---|
| Starting point | Build on ingatellent's 3.29 `splitView.qmd`, not a port of rmpp-split-doc | It is the only prior art that works on 3.28+ and on the Paper Pro. rmpp-split-doc stops at 3.27 because of the toolbar. |
| Persistence | Tethered: xovi is never set up to start on boot | Upstream warns that auto-start can boot-loop encrypted tablets. After a reboot or update the tablet is stock again. |
| Device work | Done by the maintainer (S3, S13) | Agents can't reach the tablet |
| Official feature | Before each firmware port, check the release and beta notes. Stop if split view has shipped. | Avoids work the official feature makes pointless |
| Firmware support | Per-version patch folders, each gated with `IF VERSION MATCHES` | An unknown version must load nothing rather than crash |
| **Licence (OPEN)** | GPL-2.0 for the split plugin, reusing ingatellent's code, **or** MIT only, porting rmpp-split-doc / rm-hacks-qmd to 3.29 ourselves (about 1–2 extra weeks) | To be decided by the maintainer before S4 |
