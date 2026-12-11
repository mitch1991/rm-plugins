# Split view plugin: design (v1)

Status: **design (S4), base patch next.** Spike verdict: provisional GO ([SPIKE.md](SPIKE.md) §8). Plan:
[TASKS.md](TASKS.md). Research: [FEASIBILITY.md](FEASIBILITY.md).
Target: reMarkable Paper Pro (`ferrari`, aarch64), software **3.29.1.0** only.

## 1. Goal

Two documents side by side on the Paper Pro, each one readable and annotatable, that:

- opens from the normal UI and always falls back to single view if anything fails;
- shows which pane is active, with a correct toolbar in each pane;
- can swap the panes and switch the divider between 50/50 and 60/40;
- remembers document pairs and companion notebooks without touching the documents;
- installs tethered, loads nothing on an untested build, and uninstalls back to stock.

**Non-goals:**

- More than two panes.
- Third-party apps (no AppLoad, no launcher).
- Changes to the reMarkable desktop or mobile apps, or to sync.
- Redistributing reMarkable binaries, QML or assets. The repo ships only `.qmd` diffs with hashed identifiers.
- Other devices or builds than the ones in §7.

## 2. Starting point

The base is [ingatellent/xovi-qmd-extensions](https://github.com/ingatellent/xovi-qmd-extensions) `3.29/splitView.qmd`
at commit `d8d50987c5b3263d82f6386ed475d3bfa5a87909`, without its AppLoad lines (decision in [TASKS.md](TASKS.md)). It
passed the spike for latency, strokes after close, flashing, both orientations and toolbars. Our copy is renamed, and
so is its settings category (§6), so it never clashes with ingatellent's own patches if a user also runs those.

## 3. Pane model

- **Two stock document views.** The first pane is xochitl's own document view. The second pane is a second instance of
  the same stock component, created by a Loader (`SplitDocumentView` upstream). Rendering, inking, fast-ink and saving
  all run through stock code. Nothing is drawn by hand.
- **Navigator.** Until a document is chosen for the second pane, it shows a document picker: the stock library view
  in a "pick for split" mode. Opening a document from it sets `openInSplitView` and opens the document through
  xochitl's normal open path.
- **Rerouting the "current document".** xochitl assumes one open document. Upstream adds `currentDocumentView`, which
  is the split view when `openInSplitView` and split view are on, and otherwise the stock view. It replaces the stock
  references that matter (open, close, toolbar, sleep screen) with it. We keep that mechanism. Every new place that
  reads the stock view directly is a bug. S6 lists the replaced references in the patch header.
- **Sizes come from the screen.** Pane sizes are computed from the window width and height and the divider ratio. No
  hard-coded `1620` or `1000` (FEASIBILITY Q3).
- **Layout.** Landscape: left/right. Portrait: top/bottom. Each pane navigates and zooms on its own.

## 4. Focus, toolbar, enter and exit

**Active pane.** The active pane is the one that last got pen or touch input. `currentDocumentView` follows it, so the
toolbar, menus and sleep screen act on that pane. The state is one flag, `Values.rmSplitSecondActive`. Touch sets it
through each pane's `MouseArea` (which also moves keyboard focus to the pane). Pen sets it through a `PointHandler`
for the stylus: it takes only a passive grab, so the stroke still goes to the canvas. The indicator, both toolbars
and the open path read the same flag, so they cannot disagree. The flag goes back to the first pane when split turns
off and when the second document is closed (the navigator shows again), so `currentDocumentView` never points at an
empty pane.

**Indicator.** A 4 px black bar along the active pane's edge next to the divider. It is only repainted when focus
changes, and only that strip is redrawn. The divider never moves for it, so there is no full-screen refresh. The spike
showed that the second pane's toolbar is easy to miss (SPIKE §8), so the indicator is S7's first deliverable. The bar
covers 4 px of the active pane's content at the divider. It is hidden in single view, and on the first pane while that
pane is full size (navigator without a split document). It is drawn above the pane, so it can cover 4 px of a toolbar
docked on the divider edge: the toolbar lives inside the stock view, and putting the bar under it would mean patching
the stock view.

**Tool state is per pane.** Each stock view keeps its own tool, colour and thickness (seen in the spike). We keep that
and do not patch tool state: sharing would mean patching stock pen code, and a different pen per pane is useful (for
example a highlighter on the PDF and a pen in the notebook). The indicator makes it visible which state applies. A
tool picked in a pane's toolbar applies to that pane only. The S7 device checklist confirms this.

**Toolbar ([issue #15](https://github.com/ingatellent/xovi-qmd-extensions/issues/15)).** Upstream left
`updateToolbarTools` commented out, so a pane's toolbar can show the wrong number of tools. Cause: both toolbars share
one `toolbarProvider`, and `updateToolbarTools(showableToolsCount)` sets one tool count for both. Each toolbar computes
its own `showableToolsCount` from its size and position. When the two differ, the last caller wins (upstream). In S6,
only the first pane ever called it. S7: each toolbar stores its own count in `Values`. While split is on, the
provider gets the **smaller** of the two, so neither toolbar overflows; the larger one shows a small gap. The value
does not depend on focus, so a focus switch never re-lays out the toolbars (only the indicator strip is redrawn).
Single view uses the first pane's own count. One count per toolbar would need stock C++ changes.
`Values is not defined` (`Toolbar.qml:67` and `:352` in the spike journal): `Toolbar.qml` does not import `common`,
which defines `Values`. Upstream gets that import only from its sticker patches. S7 adds the import to our toolbar patch.

**Enter.** A "Split view" toggle in the swipe-down quick settings (upstream's), or "Split view" in the library's
selection action bar (S7b, `rmsplit/menu.qmd`): press and hold one local document. It turns split on, marks the second
pane active, clears the selection through the stock cancel and opens the document through the stock window open, so
the second pane gets it. No upstream patch touches that bar, so its names were read from xochitl 3.29.1.0 on the device
and hashed with the device hashtab. Split view **always starts off** after xochitl
starts: the on/off state is not persisted, so a restart or crash never comes back into a half-loaded split.

The split follows the device: top/bottom in portrait, left/right in landscape. S8 dropped the S6 interim long press
that flipped this axis (and its `splitInStandardOrientation` key); a long press on the toggle now swaps the panes (§5).

**Exit.** Toggle off, or close the second pane's document. The second document is closed through the stock close path
(which saves). The Loader's `active` is set to `false`, and `sourceComponent` stays set: the navigator sets the
component only once, so it cannot be set again on each entry. A hidden but active Loader would keep a second
DocumentView alive, so exit always deactivates it (§12).

**Fallback to single view.** If the second view's Loader reports an error, or the document fails to open, split view
switches off and the first pane stays as it was. If the patch itself fails to apply, qmldiff rolls back and xochitl
starts stock.

## 5. Swap and divider presets

**Swap** exchanges the panes' **positions**, not their documents: `Values.rmSplitSwapped` moves the first pane to the
bottom or right and the second to the top or left. Both documents stay open, so page, zoom and unsaved strokes cannot
be lost. Reopening the documents in the other view was rejected. Checked in xochitl 3.29.1.0 (S8): `DocumentView.close()`
saves only the scroll position in QML, then sets `document = null`, clears `Settings.lastOpen` and emits
`documentClosed`. The strokes are written by C++ when the document is released, and zoom is not restored on reopen. A
swap by reopening would mean two closes and two opens, and page and zoom restored by hand.

The swap is not saved, like split on/off. It is cleared when split turns off or the second document closes. It can be
toggled, and applies, only while both panes are split: MainView publishes that as `Values.rmSplitCanSwap`, and every
reader (pane geometry, bars, status bar, gesture, quick settings) uses `Values.rmSplitSwap`, the flag gated by it. The active-pane bar, the status bar and the quick settings gesture
follow the panes: the bar stays on the divider edge, and the status bar and gesture stay with the top or right pane.

**Divider presets:** 50/50, 60/40 and 40/60. A preset is the **top or left** pane's share, so the label matches the
screen whichever document is there; with swap, the first pane gets the rest. One share is stored per orientation in the
existing keys: `portraitSplitQuotient` (portrait) and `horizontalSplitQuotient` (landscape). `Values.rmSplitShare` and
`rmSplitSetShare()` pick the key for the current orientation, which MainView publishes in `Values.rmSplitLayoutPortrait`
through a Binding (xochitl rotates in QML, so `Screen` does not show it). Until MainView has run, or if its patch did
not apply, that value is `null`: nothing is written and the quick settings row stays hidden. The share read back is
clamped to 0.1–0.9 (§6), with 0.5 for a value that is not a number.
There is no free dragging: on e-ink it means many partial refreshes and no clear benefit.

**UI.** While split is on, quick settings shows a row below the stock toggle grid: Swap, 50/50, 60/40, 40/60 (the
selected one highlighted; Swap is disabled until both panes are split). **Notes** (S10, §6) ends the row; while a
document is open with split off, the row shows only Notes. It sits where the VPN tile does; both insert after the grid, so either order works. A long
press on the Split view toggle also swaps.

## 6. Storage

Stored: divider ratio per orientation, "offer partner" setting, **pair presets** (pairs of document IDs) and
**companion links** (document ID → notebook ID). IDs are the document UUIDs, never names.

**Never written:** the user's documents, their `.metadata` or `.content` files, or anything else under
`/home/root/.local/share/remarkable/xochitl`.

**Choice: QML Settings, in our own file.** A Settings object owned by the patch, category `rmSplit`, with its file at
`/home/root/.local/share/rm-plugins/split/split.conf`. Pairs and links are stored as one JSON string per key.

| Option | Verdict |
|---|---|
| **QML Settings** | **Chosen.** Already used by upstream (its settings patch). Pure QML, so nothing native ships, no new dependency and no new attack surface. |
| JSON file under `/home/root/rm-plugins/split/` | Rejected. QML cannot write files without a helper or `QML_XHR_ALLOW_FILE_WRITE`, which is not set in xochitl's environment. |
| qt-command-executor or xovi-message-broker | Rejected. A native extension and a shell or IPC entry point just to store a few UUIDs. More to pin, validate and audit. |

The file lives in the user-data directory, not the install directory, as in the VPN design
([vpn/DESIGN.md](../vpn/DESIGN.md) §9). Then uninstall can remove every installed file and keep the user's pairs.
`uninstall.sh --purge` also removes the data.

**Own file (S9).** The patch sets `location` on its QtCore Settings (Qt 6.5+; xochitl 3.29.1.0 links Qt 6.10), so
the keys live in `split.conf`. The type comes from the patch's `IMPORT QtCore 6.5`; QSettings creates the missing
`rm-plugins/split/` folder on first write. There is no runtime fallback: an unknown property would stop Values from
loading, so if the device check fails, the patch goes back to the `rmSplit` category of xochitl's default file. S6–S8 used that fallback, so a divider share saved before S9 is not
carried over (pre-release only).

**Input checks.** Each ID read back must match the UUID pattern. Each pair must reference documents that still exist
and are not trashed. Anything else is dropped quietly: no error and no crash (S9, S10). The divider share is clamped
to 0.1–0.9 (S8).

**Dead keys.** S8 removed `splitInStandardOrientation` (the S6 axis flip). Settings cannot delete a key, so it may stay
in xochitl's default file for anyone who used S6. Stock and the patch ignore it; `uninstall.sh --purge` (S11) removes the whole `rmSplit` group there too.

### Pair presets (S9)

| Item | Behaviour |
|---|---|
| Keys | `pairs`: JSON list of `[first, second]` document IDs. `offerPartner`: the offer setting, default on. |
| Save / forget | Quick settings row (§5), while split is on: **Save pair** when both panes hold a document, **Forget pair** when that pair is saved. One partner per document: saving replaces any pair either document was in. |
| Offer | When a document opens in the first pane and has a saved partner that is not already open, a card offers **Open**, **Not now**, **Forget pair** and **Don't ask**. Open turns split on and opens the partner in the second pane through the stock open path, as the library's "Split view" action does (§4). |
| Setting | **Don't ask** sets `offerPartner` off. Saving a pair turns it back on, so the user never needs to edit the file. |
| Dropped pairs | On each first-pane open, only the pair of that document is checked. It is removed without a message when either document's parent chain reaches the trash, or when `Library.entryForId` misses it on two checks in a row (one miss can be a library still filling in at startup). A first miss, a broken parent chain or a lookup that throws is "unknown": the pair is kept, nothing is offered, only the log may show a warning. IDs are compared in lower case. |
| Helper | None. Pure QML in Values (`settings.qmd`) and MainView (`pairs.qmd`), so there is no native component to pin. |

### Companion notebooks (S10)

The idea comes from [noel88/rmpp-split-doc](https://github.com/noel88/rmpp-split-doc) (MIT); no code is reused.

| Item | Behaviour |
|---|---|
| Keys | `companions`: JSON list of `[document, notebook]` IDs, read and written by the pair-preset code (`rmSplitPairs(key)`), so it gets the same checks. `memoFolder`: the `Memo` folder's ID. |
| Action | **Notes** in the quick settings row (§5), whenever a document is open. With split off it is the row's only button. It opens the first pane's companion in the second pane through the stock open path, as the pair offer does. |
| Create | With no link: a top-level folder `Memo` (once, its ID saved) and a notebook `[Memo] <document name>` in it, through `LibraryController.createCollection` and `createDocument`, the calls xochitl's own create windows make. Sync sees a normal folder and notebook; no document file is written by the patch. Stock's free-space check comes first. |
| Trashed | A companion in the trash is replaced by a new one on the next tap, without asking (deleting from a folder moves it to the Trash, so this is the usual case; the old notebook stays restorable and its ID is logged; TESTPLAN row 15, fix task S14, to be confirmed on the device). A companion that is missing once `Library.isReady` is not replaced on its own, as one miss can be transient: the tap shows a stock notification with **Create new** (one tap only; a companion that is live again is opened instead). Restoring the old one from the trash first makes the link work again. The `Memo` folder is replaced only when trashed or missing after the library has loaded. Links of documents that are gone are dropped when a new companion is saved. |
| Errors | An unknown state (library still loading, broken parent chain, failed lookup or create) shows "Cannot open the notes for this document" and logs a warning, so a retry never leaves a second `Memo` folder. Nothing throws into xochitl. A companion notebook gets no companion of its own. |
| Limits | A `Memo` folder made by hand or by another tool is not found by name, so the first companion creates a second one. |

## 7. Firmware gating

- One folder per exact build: `apps/split/qmd/<version>/`, first `apps/split/qmd/3.29.1.0/`.
- The gate is the entry file: `zz_rmsplit.qmd` starts with the exact line `VERSION 3.29.1.0`. The files it `LOAD`s
  (`rmsplit/`, which qt-resource-rebuilder does not scan) inherit it. The pinned qmldiff (`25681c3`) has no
  `IF VERSION MATCHES`, so there is no regex gate. A prefix such as `3.29` is never used: qmd hashes can change between
  point releases, and a failing patch rolls back every other patch to the same file.
- This relies on two behaviours of qmldiff 25681c3 that are **not yet verified**: that a `VERSION` mismatch skips the
  entry file and everything it `LOAD`s, and that `LOAD`ed files inherit it. Until the device check (S13) confirms them,
  nothing else is assumed. S5 CI checks that the first line of each entry file is exactly `VERSION <folder name>`.
  The `rmsplit/` files carry no `VERSION` line, because qmldiff 25681c3 has no documented meaning for one there.
- `install.sh` reads `IMG_VERSION` from `/etc/os-release` and needs an **exact** folder name match (`grep -Fx`, no
  regex). Any other build: it refuses and copies nothing.
- A new build gets a new folder only after the patch is tested on it, and after the release and beta notes show no
  official split view.

**Pinned toolchain** (from SPIKE §2; CI uses the same qmldiff):

| Part | Pinned |
|---|---|
| Release bundle | [rm-xovi-extensions `v19-23052026`](https://github.com/asivery/rm-xovi-extensions/releases/tag/v19-23052026), `xovi-aarch64.tar.gz`, SHA-256 `32d64d1262ddc984e3235c7d0340a398fe6d5b3efa6a979865f5977b32630d27` |
| xovi | `xovi/xovi.so`, SHA-256 `d4df820c25c634c511de11067279d8310fa4f656dc52bd4540db6beac4ffd446` |
| qt-resource-rebuilder | `xovi/extensions.d/qt-resource-rebuilder.so`, SHA-256 `6726f561557406f36347e43fc2b44a88deef4fb273d2ece88f48f427dad8800f` |
| qmldiff | commit `25681c3cc7addb93fdbb41ceac1f1bdce8b2625d` (submodule at the tag above) |

`install.sh` checks the two `.so` hashes and refuses on a mismatch.

## 8. Install, uninstall and recovery

- **Tethered.** xovi runs only after `xovi/start`. Nothing creates a systemd unit or drop-in, or starts xovi on boot:
  upstream warns that auto-start can boot-loop encrypted tablets. After a reboot or update, the tablet is stock.
- **Backup off the tablet.** On first install, `install.sh` prints the `scp -O -r` command that copies
  `/home/root/.local/share/remarkable/xochitl` to the PC and waits for confirmation. It never copies user data on the
  tablet, because a copy there fills the user partition and is lost with it.
- **Install** checks the exact version (§7) and the pinned hashes. It refuses any patch file that mentions AppLoad
  (`grep -i apploa`, SPIKE §8 trap) and removes `._*` files. Then it copies the patches into
  `xovi/exthome/qt-resource-rebuilder/`, writes a manifest, clears the qmlcache and runs `xovi/start`.
- **Uninstall** removes only the files in the manifest, clears the qmlcache and asks for a reboot. Result: stock. xovi
  stays installed, because other plugins may use it.
- **Recovery.** Reboot: the tablet comes up stock. If needed, connect over USB SSH (`root@10.11.99.1`) and run
  `uninstall.sh`, or remove the manifest files and clear the qmlcache by hand. Nothing auto-starts, so a boot loop
  cannot come from this plugin.
- **Releases never bundle xovi**, the extensions or anything from reMarkable. Users fetch the pinned bundle from
  upstream (see §10).

## 9. Spike results and fixes

| Spike finding (SPIKE §8) | Fix or follow-up |
|---|---|
| Latency, strokes after close, flashing, orientations, toolbars passed | Keep upstream's pane mechanism (§3) |
| Sync, 30-minute run with metrics, reboot not tested | Acceptance rows in S13. A no-go there stops the plugin. |
| AppLoad lines left in: xochitl failed to start (`apploadWindowParent`) | AppLoad removed in S6. `install.sh` refuses AppLoad (§8). S5 can add the same check. |
| `._*` files make qmldiff log invalid UTF-8 | `install.sh` removes them before copying |
| `ReferenceError: Values is not defined` in `Toolbar.qml` | `common` import in the toolbar patch, S7 (§4) |
| Second pane's toolbar easy to miss | Active-pane indicator, S7 (§4) |
| Wrong number of tools (issue #15) | Each toolbar stores its count; the provider gets the smaller one while split, S7 (§4) |
| VPN coexistence not tested | Risk (§12). Both patch quick settings. Test in S13. |

## 10. Licence

**Decision: GPL-2.0-only for `apps/split/`.** Taken by the maintainer on **2026-12-08**, before the spike kit (S2): the
plugin is free, personal and not sold, so the stricter licence costs nothing. The MIT-only port is dropped.

| Part | Licence | Compatible? |
|---|---|---|
| ingatellent's patches | GPL-2.0 (`LICENSE.md`, no "or later" statement) | Treated as **GPL-2.0-only** until ingatellent says otherwise. Sets the plugin's licence. |
| [rm-hacks-qmd](https://github.com/asivery/rm-hacks-qmd), [rmpp-split-doc](https://github.com/noel88/rmpp-split-doc) | MIT | Yes. MIT code may go into a GPL-2.0 work. Its copyright and permission notice are kept in NOTICE. |
| This repository (`LICENSE`) | MIT | Yes, as separate parts. `apps/split/` carries its own GPL-2.0 `LICENSE`. GPL code never moves into the MIT parts (`crates/`, other apps). The split plugin may use MIT code. |
| [xovi](https://github.com/asivery/xovi) | LGPL-3.0 | Yes, as long as nothing is combined or shipped together. LGPL-3.0 and GPL-2.0-only cannot be combined into one distributed work ([GPL FAQ](https://www.gnu.org/licenses/gpl-faq.html#AllCompatibility)). Our `.qmd` files are text that qt-resource-rebuilder reads at runtime. They do not link to xovi, and we never ship xovi (§8). Running both on your own tablet is not distribution. |
| xochitl | Proprietary | We ship only diffs with hashed identifiers, never xochitl's QML or assets. |

**Compiled resources.** GPL-2.0 needs the source of anything we ship. Upstream's `ingatellentResources.rcc` is
compiled. Its images are in upstream's `images/` folder. S6 either drops the `.rcc` (built-in icons or text), or
commits the source images and builds the `.rcc` in CI. It never ships upstream's binary as is.

This is an engineering reading, not legal advice.

**NOTICE** (`apps/split/NOTICE`, created in S6, extended in S10):

- Split view patch based on [ingatellent/xovi-qmd-extensions](https://github.com/ingatellent/xovi-qmd-extensions),
  GPL-2.0, commit `d8d50987`.
- Companion-notebook idea and split-document approach from
  [noel88/rmpp-split-doc](https://github.com/noel88/rmpp-split-doc) (MIT), based on asivery's rm-hacks-qmd
  `split_doc` (MIT). MIT notices are kept in full.
- Runs on [xovi](https://github.com/asivery/xovi) (LGPL-3.0) and
  [qt-resource-rebuilder / qmldiff](https://github.com/asivery/rm-xovi-extensions) by asivery. These are not
  redistributed.

## 11. Repository layout

```
apps/split/
├─ LICENSE                 # GPL-2.0 text (S6)
├─ NOTICE                  # credits (S6, S10)
├─ qmd/3.29.1.0/           # version-gated patches, hashed identifiers only
├─ install.sh              # S11
└─ uninstall.sh            # S11
```

## 12. Risks

- **Single-document assumptions** in xochitl that `currentDocumentView` does not reroute: actions that hit the wrong
  pane. Mitigation: list of replaced references in the patch header, device checklists in S6 to S10.
- **Untested rules:** sync, memory or crash over 30 minutes, and reboot can still turn this into a no-go (S13).
- **Quick-settings clash with the VPN plugin:** a failing patch rolls back other patches to the same file. Mitigation:
  separate files, a coexistence row in S13.
- **Firmware updates:** hashes change. Mitigation: exact gating (§7), tethered loading, a new folder only after a test.
- **Gate inheritance unverified:** the `VERSION` gate and its inheritance by `LOAD`ed files (§7) are not yet checked
  against qmldiff 25681c3. Mitigation: S13 tests a non-matching folder on the device and confirms nothing loads.
- **Second view left active:** a Loader that stays active after exit keeps a second DocumentView in memory and may
  still receive input. Mitigation: exit sets `active: false` (§4); the S6 device checklist checks memory after exit.
- **Official split view** may ship and make this pointless. Mitigation: check release and beta notes before every port.
- **Pen focus:** the stylus `PointHandler` (§4) assumes xochitl delivers pen input through Qt Quick. If the device
  shows strokes landing in a pane that does not become active, S7 fails. Fallback: set the flag from a stroke signal
  of the stock canvas, with its name verified on the device first.
- **Licence:** if ingatellent's code turns out to have other terms, §10 is revisited before release.
- **Settings file path** may not be settable (§6 fallback).

## 13. Decisions

| Decision | Choice |
|---|---|
| Panes | Two: a second stock document view plus a navigator |
| Current document | Rerouted through `currentDocumentView` |
| Tool state | Per pane, made visible by the active-pane indicator |
| Tool count | Smaller of the two panes' counts while split, first pane's in single view (issue #15) |
| Split on/off | Not persisted. Always single view after a restart. |
| Swap | Swap positions, not documents |
| Divider | Presets 50/50, 60/40 and 40/60 (top or left share), one per orientation, no dragging |
| Storage | QML Settings in `/home/root/.local/share/rm-plugins/split/split.conf`. Never document metadata. |
| Companion | `[Memo] <name>` in a top-level `Memo` folder, made by `LibraryController`; link in `split.conf` (S10) |
| Gating | `apps/split/qmd/<version>/`; entry file starts with exact `VERSION <version>`, its `LOAD`ed files inherit it; exact match in `install.sh` |
| Install | Tethered, backup to the PC, manifest-based uninstall |
| Licence | GPL-2.0-only for `apps/split/` (2026-12-08). Rest of the repo MIT. |
