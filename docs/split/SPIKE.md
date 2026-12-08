# Device spike: split view on 3.29.1.0 (S3)

Goal: find out, in one session, whether ingatellent's split view patch is good enough to build on. Go/no-go rules are
in §6 and in [TASKS.md](TASKS.md) (S3). Feasibility and open questions: [FEASIBILITY.md](FEASIBILITY.md).

**DEVICE:** every step here runs on the maintainer's Paper Pro by hand over USB SSH. xovi stays tethered: it only
runs after `xovi/start`, and a reboot returns the tablet to stock. Never set it up to start on boot.

## 0. Before you start

- Paper Pro on software **3.29.1.0**, connected by USB, developer mode on. The USB address is `10.11.99.1`.
- The software version is `IMG_VERSION` in `/etc/os-release` (`/etc/version` is only a build timestamp).
- Time: about 1 hour of work plus the 30 minute session.

```sh
DEV=root@10.11.99.1
ssh $DEV 'grep ^IMG_VERSION= /etc/os-release'   # must print IMG_VERSION="3.29.1.0", otherwise STOP
```

**Licence.** Decided by the maintainer for this task: the **GPL-2.0 path**. The plugin builds on ingatellent's
`3.29/splitView.qmd` (GPL-2.0, no "or later" statement, so GPL-2.0-only). The MIT path (port of
[rmpp-split-doc](https://github.com/noel88/rmpp-split-doc)) is not tested here. S4 checks the licence against the
README and xovi (LGPL-3.0).

## 1. Back up the documents to the PC

Documents live in `/home/root/.local/share/remarkable/xochitl`. A copy on the tablet fills the user partition and is
lost with it, so the backup goes **off the tablet** to the PC. Run this on the PC, in an empty directory with enough
free space (compare with `ssh $DEV 'du -sh /home/root/.local/share/remarkable/xochitl'`).

```sh
mkdir -p rm-backup && scp -O -r $DEV:/home/root/.local/share/remarkable/xochitl rm-backup/
ls rm-backup/xochitl | head   # must list .metadata, .content and .pdf files; if empty, STOP
```

The legacy protocol (`-O`) works on images without an SFTP server. Keep the backup until the spike is over and the
tablet is back on stock (§5).

## 2. Pin and check xovi and qt-resource-rebuilder

Pinned versions (looked up on GitHub releases on 2026-12-08):

| Part | Pinned | Source |
|---|---|---|
| Release bundle | [rm-xovi-extensions `v19-23052026`](https://github.com/asivery/rm-xovi-extensions/releases/tag/v19-23052026), asset `xovi-aarch64.tar.gz`, commit `7874154dba6793cc68a15fae0fb9dd272c4ed20a` | Stable v19 (23 May 2026). It is the release already used for the VPN work ([XOVI-DEVICE.md](../vpn/XOVI-DEVICE.md)). The newer `pre-v20-08092026` is a pre-release and not used. |
| xovi | the build inside that bundle (`xovi-aarch64.tar.gz` carries xovi and the extensions together; the separate [xovi](https://github.com/asivery/xovi) releases are not used) | See the file check below. |
| qt-resource-rebuilder | the build inside that bundle | Same. |
| **qmldiff commit (for S5)** | **`25681c3cc7addb93fdbb41ceac1f1bdce8b2625d`** | The `qmldiff` submodule of `qt-resource-rebuilder` at the tag `v19-23052026`. S5 builds CI's qmldiff at exactly this commit. |

The release page does not name the xovi core version inside the bundle, so the check below compares files, not
version strings.

On the PC, download the bundle and note its checksum and the checksums of the files inside:

```sh
mkdir -p xovi-pin && cd xovi-pin
curl -fLO https://github.com/asivery/rm-xovi-extensions/releases/download/v19-23052026/xovi-aarch64.tar.gz
sha256sum xovi-aarch64.tar.gz
mkdir x && tar -xzf xovi-aarch64.tar.gz -C x
find x -name '*.so' -exec sha256sum {} \; | sort -k2
cd ..
```

Is xovi already on the tablet?

```sh
ssh $DEV 'ls /home/root/xovi/start && find /home/root/xovi -name "*.so" -exec sha256sum {} \; | sort -k2'
```

- **Not installed** (`ls` fails): install it, then continue.
  ```sh
  scp -O xovi-pin/xovi-aarch64.tar.gz $DEV:/home/root/
  ssh $DEV 'tar -xzf /home/root/xovi-aarch64.tar.gz -C /home/root && rm /home/root/xovi-aarch64.tar.gz'
  ssh -t $DEV 'xovi/rebuild_hashtable'   # needs the device password; run again after every firmware update
  ```
- **Installed:** compare the two `.so` lists by file name. Every `.so` that exists in both must have the same hash.
  **On any mismatch, STOP.** Report the lists. Do not mix versions: ask for the pin to be updated, or reinstall
  from the pinned bundle after taking the backup in §1.

Start xovi **by hand** (tethered). This restarts xochitl with the patches loaded; stock again after a reboot:

```sh
ssh $DEV 'xovi/start'
```

Run it from `/home/root` (`ssh $DEV 'cd /home/root && xovi/start'` if it says "No such file"). Never create a systemd
drop-in or a boot hook for it: an encrypted tablet can boot-loop.

## 3. Install the starting patch (GPL path)

Source: [ingatellent/xovi-qmd-extensions](https://github.com/ingatellent/xovi-qmd-extensions), folder `3.29`, pinned
to commit `d8d50987c5b3263d82f6386ed475d3bfa5a87909` ("Fixing 3.29 hashes", 26 Oct 2026). Files stay unchanged,
except that the AppLoad lines are removed from `splitView.qmd` (the plugin supports no third-party apps).

```sh
mkdir -p split-src && cd split-src
BASE=https://raw.githubusercontent.com/ingatellent/xovi-qmd-extensions/d8d50987c5b3263d82f6386ed475d3bfa5a87909/3.29
for f in splitView.qmd ingatellentSettings.qmd ingatellentHelpers.qmd ingatellentResources.rcc; do
  curl -fLO "$BASE/$f"
done
ls -l   # splitView.qmd is about 21949 bytes
grep -n -i apploa splitView.qmd
```

The `grep` shows the AppLoad lines. Remove only those lines (and nothing else), keep the licence header, and write
down which line numbers you removed in the notes column of the results table. If removing them breaks the file's
structure (unbalanced braces), stop and report it: that is a finding.

```sh
# After editing; the same grep must now print nothing:
grep -n -i apploa splitView.qmd
cd ..
```

Copy the four files into xovi's patch directory, then clear the qmlcache and restart xochitl with xovi:

```sh
ssh $DEV 'mkdir -p /home/root/xovi/exthome/qt-resource-rebuilder'
scp -O split-src/splitView.qmd split-src/ingatellentSettings.qmd split-src/ingatellentHelpers.qmd \
  split-src/ingatellentResources.rcc $DEV:/home/root/xovi/exthome/qt-resource-rebuilder/
ssh $DEV 'find /home/root/.cache -type d -name qmlcache'   # note the path(s); normally one directory
ssh $DEV 'rm -rf <path printed above>'
ssh $DEV 'cd /home/root && xovi/start'
```

Open two documents in split view with the quick settings toggle. If the toggle is missing or xochitl falls back to
stock, look at `ssh $DEV 'journalctl -u xochitl --since "10 minutes ago" | tail -n 80'`, remove anything that looks
like an address, name or serial, and record it as a finding.

## 4. Run the tests

Sample xochitl's memory and CPU during the long test. The collector only reads `/proc`, collects no identifiers and
exits non-zero if xochitl stops or restarts:

```sh
ssh $DEV 'sh -s -- 10 1800' < tools/spike/split-metrics.sh > split-metrics.csv; echo "rc=$?"
```

(10 s interval for 1800 s.) Start it right before test 8. `rc=0` means the 30 minutes passed with the same xochitl
process. Quick look at the lowest free memory (column 6, percent):

```sh
awk -F, 'NR > 2 && (min == "" || $6 < min) { min = $6 } END { print "lowest free memory %:", min }' split-metrics.csv
```

Fill in the table. Use "pass", "fail" or "n/a", and put numbers and observations in the notes.

| # | Test | Result | Notes |
|---|---|---|---|
| 1 | Pen latency in **single view** (no patch pane open): slow-motion video, frames between pen touch and ink | | frames at the camera's fps |
| 2 | Pen latency in the **left or top** pane, same camera, same pen, same tool | | |
| 3 | Pen latency in the **right or bottom** pane | | |
| 4 | Strokes land in the correct document after closing split view | | Write in both panes, close, open each document alone |
| 5 | Strokes land in the correct document after a **reboot** | | Reboot with `reboot`, then open both documents (stock) |
| 6 | Strokes land in the correct document after **sync** to another client | | Phone or desktop app; also check nothing is lost |
| 7 | Refresh flashing on a page turn in each pane | | Full-screen flash on every page turn? Ghosting? |
| 8 | **Both orientations** (landscape and portrait) | | Layout, both panes usable, rotation while open |
| 9 | 200+ page PDF next to a notebook, **30 minutes**, writing and turning pages | | Attach `split-metrics.csv` summary: lowest free memory %, peak RSS, `rc` |
| 10 | Toolbar in each pane, both orientations | | Known upstream bug: [issue #15](https://github.com/ingatellent/xovi-qmd-extensions/issues/15), wrong number of tools |

Latency method: film the screen and pen tip at 120 fps or more, count frames from the first contact to the first
ink, three strokes per case, and give the median.

## 5. Uninstall back to stock

Remove the patch files, clear the qmlcache, reboot. This leaves your documents alone.

```sh
ssh $DEV 'cd /home/root/xovi/exthome/qt-resource-rebuilder && rm -f splitView.qmd ingatellentSettings.qmd ingatellentHelpers.qmd ingatellentResources.rcc'
ssh $DEV 'find /home/root/.cache -type d -name qmlcache'
ssh $DEV 'rm -rf <path printed above>'
ssh $DEV 'reboot'
```

After the reboot the tablet starts stock (xovi is not started). If something is wrong, the same commands work over USB
SSH at `10.11.99.1`. Check that both test documents open. Delete the PC backup only when you are sure.

## 6. Go/no-go

Go: none of the rules below is hit. Hitting **any one** is a **no-go**:

- pen latency visibly worse in a pane than in single view
- strokes land in the wrong document, or are lost after closing, rebooting or syncing
- sync breaks in a way that cannot be fixed
- xochitl crashes, is killed or restarts during the 30 minute session
- free system memory falls below 10% of the total during the session
- a page turn in one pane triggers a full-screen flash every time

On a no-go, or if an official split view has shipped meanwhile (check the
[beta notes](https://support.remarkable.com/s/article/Overview-of-beta-software-releases) and the release notes), the
later split tasks are skipped. Problems that look fixable (flashing in one pane, a wrong toolbar) are listed as
inputs for the design task S4.

## 7. Report back

Paste into the S3 task or a PR:

- the filled results table, with the removed AppLoad line numbers
- `split-metrics.csv` or a summary (lowest free memory %, peak RSS, `rc`)
- the `sha256sum` lists from §2 and the version output of §0
- crash logs (`journalctl -u xochitl`), **after removing** anything that looks like an address, name or serial: MAC
  addresses, IPs, SSIDs, hostnames. Check with
  `grep -Ei '([0-9a-f]{2}:){5}[0-9a-f]{2}|[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+'`
- the go/no-go verdict
