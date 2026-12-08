# Split view: feasibility report

Can a community-built split view (two documents side by side, both annotatable) run safely on the
reMarkable Paper Pro (`ferrari`) with software **3.29**? This report answers the ten research questions of the
feature brief. Research date: 2026-12-07. Public sources only.

## Verdict

**GO, on one condition: the device spike must pass** (see [TASKS.md](TASKS.md), S3).

None of the kill criteria hold today. Split view has not shipped officially. The injection toolchain works on
3.29. A working split view patch for 3.29 already exists. What cannot be checked without the tablet is pen
latency in both panes, refresh behaviour, sync with two open documents, and memory use. The spike settles these.

## Answers

| # | Question | Finding | Confidence |
|---|---|---|---|
| 1 | Official status | Not shipped. Split view is not in 3.27, 3.28 or 3.29. The [3.30 beta notes](https://support.remarkable.com/s/article/Overview-of-beta-software-releases) list a make-space tool, Screen Clear and Wi‑Fi certificates, but no split view. [Good e-Reader](https://goodereader.com/blog/remarkable-news/remarkable-will-soon-receive-split-screen-view) reported on 15 May 2026 that a beta would come "within the next month". Seven months later, nothing has appeared. | High |
| 2 | Toolchain on 3.29 | Works. [xovi](https://github.com/asivery/xovi) (LGPL-3.0) and [qt-resource-rebuilder](https://github.com/asivery/rm-xovi-extensions) run on 3.29. [qmldiff](https://github.com/asivery/qmldiff) has had `IF VERSION MATCHES` since September 2026, so a patch can refuse to load on other versions. [rmitchellscott/xovi-qmd-extensions](https://github.com/rmitchellscott/xovi-qmd-extensions) and [ingatellent/xovi-qmd-extensions](https://github.com/ingatellent/xovi-qmd-extensions) ship `3.29/` folders. Community patches usually follow a firmware release within 2–4 weeks. For example, 3.29 was released on 22 Oct and ingatellent's 3.29 hash fix landed on 26 Oct. | High |
| 3 | Prior art | [noel88/rmpp-split-doc](https://github.com/noel88/rmpp-split-doc) (MIT) is QML only: about 2,350 lines of `.qmd` based on the `split_doc` hack of [rm-hacks-qmd](https://github.com/asivery/rm-hacks-qmd) (also MIT). It supports 3.27 only. Its README says 3.28+ is unsupported because "the toolbar library can't be patched". Its persistence script starts xovi on boot through a systemd drop-in, which upstream warns can boot-loop encrypted tablets, **so we do not copy it**. [ingatellent/xovi-qmd-extensions](https://github.com/ingatellent/xovi-qmd-extensions) (GPL-2.0, with no "or later" statement, so GPL-2.0-only until confirmed) has `3.29/splitView.qmd` (445 lines). It adds a second stock document view and a second file navigator, a quick settings toggle and its own second toolbar. It has optional AppLoad lines and hard-codes `1620`, the Paper Pro's short screen side. Known bug: [issue #15](https://github.com/ingatellent/xovi-qmd-extensions/issues/15), "Toolbars in Split View can have wrong number of tools". | High |
| 4 | Rendering architecture | Both projects create a **second instance of xochitl's own document view**. Rendering, inking and saving all run through stock code, and nothing is drawn by hand. The risky part is the "current document" logic, which both patches reroute. xochitl may assume a single open document elsewhere. | Medium |
| 5 | Pen input and latency | Each pane is a stock document view, so the stock fast-ink path is used in each. No project reports latency problems, but none has measured them either. | **Unverified**, spike |
| 6 | E-ink refresh | There is no per-pane refresh control. xochitl still decides refreshes, so a page turn in one pane may flash the whole screen. Ghosting and colour cost must be observed. | **Unverified**, spike |
| 7 | Data integrity and sync | Each pane opens its document through the normal path, so saving should work per document. There is no evidence either way on how the sync engine handles two open documents. | **Unverified**, spike |
| 8 | Update resilience | xovi is tethered by design: after a reboot or software update the tablet boots stock, so it fails safe. Re-applying it means running `xovi/start` again (after rebuilding the hashtab on a new version) and only installing patches made for that version. Upstream [warns](https://github.com/asivery/rm-xovi-extensions) not to auto-start xovi on encrypted tablets because it can boot-loop. | High |
| 9 | Device risk | Developer mode factory-resets the tablet and enables root SSH. It is already enabled on the maintainer's device (see [HANDOVER.md](../HANDOVER.md) §2). Recovery: reboot to stock, or connect over USB SSH (`10.11.99.1`, the standard reMarkable USB address), remove the patch files and clear the qmlcache. | High |
| 10 | Performance | No data. The spike measures xochitl's memory and CPU with two views open, one of them a 200+ page PDF. | **Unverified**, spike |

## Implications for the plan

- **Base the work on ingatellent's 3.29 patch, provisionally.** It is the only prior art that works on 3.28+ and on
  the Paper Pro. Porting rmpp-split-doc means solving the 3.28 toolbar problem again. The choice depends on the
  open licence decision in [TASKS.md](TASKS.md), which is taken before the spike kit.
- **Stay tethered.** The plugin never sets up xovi to start on boot.
- **Gate each patch to the exact build** (for example `3.29.1.0`). Any other software version loads nothing.
- **Watch for the official feature.** Before each firmware port, check the release and beta notes. If split view
  has shipped, stop.

## Sources

- reMarkable, [Overview of beta software releases](https://support.remarkable.com/s/article/Overview-of-beta-software-releases)
- reMarkable, [Can I split the screen?](https://support.remarkable.com/s/article/Can-I-split-the-screen-on-reMarkable)
- Good e-Reader, [Remarkable will soon receive split screen view](https://goodereader.com/blog/remarkable-news/remarkable-will-soon-receive-split-screen-view) (15 May 2026)
- [asivery/xovi](https://github.com/asivery/xovi), [asivery/rm-xovi-extensions](https://github.com/asivery/rm-xovi-extensions), [asivery/qmldiff](https://github.com/asivery/qmldiff), [asivery/rm-hacks-qmd](https://github.com/asivery/rm-hacks-qmd)
- [noel88/rmpp-split-doc](https://github.com/noel88/rmpp-split-doc)
- [ingatellent/xovi-qmd-extensions](https://github.com/ingatellent/xovi-qmd-extensions), [rmitchellscott/xovi-qmd-extensions](https://github.com/rmitchellscott/xovi-qmd-extensions)
