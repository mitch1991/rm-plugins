# Split view plugin: task plan

Plan for the split view plugin, based on [FEASIBILITY.md](FEASIBILITY.md). Each task is **one pull request** (under
20 files and 500 changed lines). Tasks run in dependency order (the "Needs" column): a task starts once everything
it needs is merged, so S5, S9 and S11 can run alongside other tasks. A task marked **DEVICE** needs the maintainer
and the tablet. The agent prepares the scripts and a checklist, then the task waits until the maintainer reports
the results.

Target: Paper Pro (`ferrari`), software **3.29.1.0** only. Other devices are out of scope for now, as in the
README's Supported devices table. The rules in [HANDOVER.md](../HANDOVER.md) §1 apply to every task. That includes
CI cleanup: every job that creates resources ends with an `if: always()` cleanup step.

## Tasks

| # | Task | Needs |
|---|---|---|
| S1 | Feasibility report and task plan (this PR) | – |
| S2 | Device spike kit: `docs/split/SPIKE.md` checklist and a read-only metrics collector | S1, licence decision |
| S3 | **DEVICE**: run the spike on the Paper Pro, record go/no-go | S2 |
| S4 | `docs/split/DESIGN.md`: pane model, version gating, storage, install, licence | S3 |
| S5 | CI: `.qmd` syntax check with a pinned qmldiff | S1 |
| S6 | Base patch for 3.29.1.0: two panes, both orientations, enter/exit, version-gated | S4, S5 |
| S7 | Active-pane indicator, correct per-pane toolbar | S6 |
| S7b | "Split view" in the library selection action bar (names read on the device) | S7 |
| S8 | Swap panes and divider presets (50/50, 60/40, 40/60); the toggle's long press swaps panes instead of the S6 axis flip | S7 |
| S9 | Pair presets: remember document pairs and reopen them together | S6 |
| S10 | "Open notes for this document" (companion notebook) | S9 |
| S11 | Install and uninstall scripts with firmware check and data backup | S6 |
| S12 | User guide, recovery steps and acceptance test plan | S11 |
| S13 | **DEVICE**: acceptance test and final report | S12 |
| S14 | Notes recreates a companion that was deleted (TESTPLAN row 15) | S13 |
| S15 | **DEVICE**: run the rows left open in S13: 1 (second run), 2, 8 (second client), 9 (frame counts), 10, 11 (real other build), 12, 16 (manual removal), 19 (restart), 20 | S13 |
| S16 | **DEVICE**: find why SSH refused the root password after the first reboot; record the cause and the recovery path | S13 |

## Task details

**S2 Spike kit.** Waits for the licence decision (see Decisions), so the spike tests the code the plugin will
build on. `SPIKE.md` has copy-paste steps:
- Back up `/home/root/.local/share/remarkable/xochitl` to the PC (off the tablet).
- Install xovi and qt-resource-rebuilder, tethered, at **pinned release versions** written in `SPIKE.md`. If they
  are already installed, check the installed versions against the pinned ones and stop on a mismatch.
- Install the chosen starting patch: ingatellent's `3.29/splitView.qmd` unchanged without its AppLoad lines
  (GPL-2.0 path), or the 3.27 `split_doc` patches as they are, to see how far they get on 3.29 (MIT path).
- Test pen latency per pane against single view (slow-motion video), strokes in the right document after close,
  reboot and sync, refresh flashing, both orientations, and a 200+ page PDF next to a notebook for 30 minutes.
- Uninstall back to stock.

`tools/spike/split-metrics.sh` samples xochitl's memory and CPU and free system memory as CSV. It is read-only and
collects no identifiers.

**S3 DEVICE: spike.** The maintainer runs `SPIKE.md` and reports the results. **No-go** if any of these happen:
- pen latency is visibly worse in a pane than in single view
- strokes land in the wrong document, or are lost after close, reboot or sync
- sync breaks in a way that can't be fixed
- xochitl crashes, is killed or restarts during the 30-minute session
- free system memory falls below 10% of total during the session
- a page turn in one pane triggers a full-screen flash every time

On no-go, or if official split view has shipped in the meantime, the later tasks are skipped.

**S4 Design.** It covers:
- the second stock document view and how the "current document" is rerouted
- focus, the toolbar (including ingatellent issue #15) and enter/exit
- swap and divider presets
- where pair presets and companion links are stored (never in document metadata)
- per-version folders `apps/split/qmd/<version>/`, gated to the exact build (see Decisions)
- the tethered install, recovery and attribution (NOTICE), and licence compatibility (see Decisions)

**S5 qmd check.** CI builds qmldiff at the commit bundled in the qt-resource-rebuilder release pinned in `SPIKE.md`,
so CI and the tablet understand the same syntax. It parses the top-level entry files under `apps/*/qmd/<version>/` and
follows their `LOAD`s the way qt-resource-rebuilder does. The `rmsplit/` files are not parsed alone, because they have
no entry context. It also checks that the first line of each entry file is exactly `VERSION <folder name>`. A failing patch on the tablet rolls back every other patch to the same file, so broken patches must
not ship. This is a syntax check only: whether the hashes match xochitl's QML is verified **on the device** (S3,
S13), because the hashtab is generated there.

**S6 Base patch.** Two panes: left/right in landscape, top/bottom in portrait. Each pane navigates and zooms
independently, and you can write in both. Entering and leaving split view goes through the normal UI. Sizes are
derived from the screen instead of a hard-coded `1620`. The entry file `zz_rmsplit.qmd` starts with the exact line
`VERSION 3.29.1.0`, and the files it `LOAD`s (`rmsplit/`, which qt-resource-rebuilder does not scan) inherit it. xochitl's
own QML is never committed, only hashed `.qmd` patches. Exit deactivates the second view's Loader (DESIGN §4). The S6 device checklist checks
memory after exit.

**S7–S10 Features.** S7 is a visible active-pane indicator, with the toolbar matching the active pane (DESIGN §4).
S7b is "Split view" in the library's selection action bar, for one local document (DESIGN §4). No upstream patch hooks
that bar, so its names were read on the device. S8 is swap, without losing
page, zoom or strokes, and divider presets per orientation. Presets 50/50, 60/40 and 40/60 are the top or left pane's share, one per orientation, in quick settings. The S6 long-press axis flip is dropped: the long press swaps panes (DESIGN §5). S9 is pair presets keyed by document ID,
with deleted documents dropped quietly. S10 is a companion notebook `[Memo] <name>` in a `Memo` folder, created
through xochitl's own path (`LibraryController`), opened from **Notes** in quick settings; the link is kept with the
pair presets in `split.conf` (DESIGN §6). Its idea comes from rmpp-split-doc and is credited.

**S11 Install.** `uninstall.sh --purge` also removes the dead `splitInStandardOrientation` key (DESIGN §6). `install.sh` refuses any version without an exact matching `apps/split/qmd/<version>/` folder.
It does not copy user data on the tablet, because a copy can fill the user partition. Instead it prints the
`scp` command to back up `/home/root/.local/share/remarkable/xochitl` to the PC and asks for confirmation on first
install. It copies the patches and records a manifest, clears the qmlcache and runs `xovi/start`. It **never**
adds a systemd drop-in. `uninstall.sh` removes only what the manifest lists. Both are tested in CI against a fake
root.

**S12 Docs.** User guide with supported devices and versions, developer mode implications (the user decides),
install, use, uninstall, behaviour after a software update and recovery over USB SSH. `TESTPLAN.md` has one row
per acceptance criterion of the brief.

**S13 DEVICE: acceptance.** The maintainer runs `TESTPLAN.md` from a fresh install. Results and a decision log
go in this file. Each failed row becomes a new fix task.

**S14.** On the Paper Pro, a companion was created, then deleted in the Memo folder. Tapping Notes on the same document
did not create a new one. The stored link probably still points at the deleted id and the trashed check misses a fully
deleted document. Fix in `rmsplit/companion.qmd`, never crash. Done when the PR checklist covers: create, delete from
Memo, tap Notes again, and trash instead of delete.

**S15.** One PR that fills in the open TESTPLAN rows. Needs SSH, a second client, an OTA update and slow-motion video.

**S16.** After the first reboot SSH asked for the root password again and refused the one used before. Open question:
cause. Candidates: the plugin or `install.sh` (not ruled out), a regenerated password, developer-mode state, or the
PC's client settings. Until it is known, USER.md §7 carries a warning. Record the cause and fix the recovery path if
the plugin is involved.

## Decisions

| Topic | Decision | Why |
|---|---|---|
| Starting point | ingatellent's 3.29 `splitView.qmd` (GPL-2.0 path, see Licence). | ingatellent's patch is the only prior art that works on 3.28+ and on the Paper Pro. rmpp-split-doc stops at 3.27 because of the toolbar. Depends on the licence below. |
| Persistence | Tethered: xovi is never set up to start on boot | Upstream warns that auto-start can boot-loop encrypted tablets. After a reboot or update the tablet is stock again. |
| Device work | Done by the maintainer (S3, S13) | Agents can't reach the tablet |
| Official feature | Before each firmware port, check the release and beta notes. Stop if split view has shipped. | Avoids work the official feature makes pointless |
| Firmware support | One patch folder per exact build (for example `3.29.1.0`), gated by an entry file that starts with the exact `VERSION 3.29.1.0` line, and whose `LOAD`ed files inherit it (the pinned qmldiff `25681c3` has no `IF VERSION MATCHES`). `install.sh` uses the same exact match. | qmd hashes can change between point releases. An untested build must load nothing rather than fail and roll back other patches. |
| Toolchain versions | xovi and qt-resource-rebuilder pinned to release versions in `SPIKE.md` (rm-xovi-extensions `v19-23052026`, qmldiff commit `25681c3`). CI uses the same qmldiff. | qmd syntax support and hash behaviour depend on these versions |
| **Spike result** | **Provisional GO** (2026-12-10, Paper Pro 3.29.1.0). Latency, strokes after close, flashing, both orientations and toolbars passed. Sync, the 30-minute run and the reboot test were not run; they move to S13. | **Still provisional after S13**: row 10 (30-minute run, which covers the crash and memory no-go rules) was not run. No no-go rule was hit so far. The untested rows could still overturn this, so S13 must run them. Details and findings: `SPIKE.md` §8. |
| **Licence** | **GPL-2.0** for the split plugin, reusing ingatellent's code. Decided by the maintainer on 2026-12-08: the plugin is free, personal and not sold, so the stricter licence costs nothing. The MIT-only port (about 1–2 extra weeks) is dropped. | ingatellent's repo ships the GPL-2.0 text with no "or later" statement, so treat it as GPL-2.0-only until confirmed. Checked against the MIT parts of the repo and against loading through xovi (LGPL-3.0) in [DESIGN.md](DESIGN.md) §10. |

## Decision log (S13, 2026-12-11)

One bullet per issue met during the work. Format: issue, options, choice, reason. Acceptance results are in [TESTPLAN.md](TESTPLAN.md).

- **Upstream toolbar tool count (ingatellent #15).** Options: copy the upstream handler, or rewrite the count per active pane. Chose the rewrite (S8). The upstream handler was dead code.
- **`IF VERSION MATCHES` missing in the pinned qmldiff.** Options: bump qmldiff, or gate with an exact `VERSION` line in the entry file. Chose the exact line, because the qt-resource-rebuilder release bundles that commit and a bump would break the pin.
- **Patch error in `panes.qmd` (`onX: if (c) a = b`) dropped the whole MainView patch.** Options: fix by hand, or also make CI catch the class. Did both (S7b, then the CI stand-in check).
- **VPN (cross-reference, found during split testing; PR #68 has the full record; it is kept here only as a pointer): tile hidden by `Accessible.name`, icon not found for `file://`, `puts` in `rm-vpn.so` leaking into a child CLI's stdout.** Options: patch the device only, or fix in the repo. Fixed in the repo (#68), after checking on the device. It came up here because both patch sets load together.
- **xochitl start limit (4 starts in 10 minutes) rebooted the tablet.** Options: raise the limit, or batch changes. Chose batching and `reset-failed`, because stock limits stay untouched.
- **Document-menu hashes for "Open in split view" had no upstream source.** Options: guess, or read them on the device. Chose a library action bar entry with names read on the device (S7b).
- **Acceptance run (S13): 9 rows passed, 6 partial (1, 8, 9, 11, 16, 19), 1 failed (15), 4 not run (2, 10, 12, 20).** Options: block the whole task until all rows run, or record what ran and queue the rest. Chose to record and queue, so results stay visible.
- **Row 15 failed: Notes does not create a new companion after the old one was deleted.** Options: fix in this PR, or add a fix task. Added S14, as the task rules require.
- **The GO stays provisional.** Row 10 (30-minute run) and the second-client sync were not run. Options: call the GO confirmed, or keep it provisional. Kept it provisional until S15 runs row 10.
- **No SSH after the reboot (open issue, S16).** The first session worked, then the password was refused. Options: assume a regenerated password, or treat the plugin as a possible cause. Treated it as open, because a lost recovery path would trap users. Rows 1 (second run), 2, 16 (manual removal) and 20 are queued in S15, and USER.md §7 has a warning.