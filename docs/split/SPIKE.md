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
# must print IMG_VERSION="3.29.1.0", otherwise STOP
ssh $DEV 'grep ^IMG_VERSION= /etc/os-release'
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
# must list .metadata, .content and .pdf files; if empty, STOP
ls rm-backup/xochitl | head
```

The legacy protocol (`-O`) works on images without an SFTP server. Keep the backup until the spike is over and the
tablet is back on stock (§5).

## 2. Pin and check xovi and qt-resource-rebuilder

Pinned versions, looked up on GitHub releases on 2026-12-08. The SHA-256 values were taken from the files at that
time, so a release asset that is later replaced under the same tag fails the check below:

| Part | Pinned |
|---|---|
| Release bundle | [rm-xovi-extensions `v19-23052026`](https://github.com/asivery/rm-xovi-extensions/releases/tag/v19-23052026), asset `xovi-aarch64.tar.gz`, commit `7874154dba6793cc68a15fae0fb9dd272c4ed20a`. Stable v19 (23 May 2026), the release already used for the VPN work ([XOVI-DEVICE.md](../vpn/XOVI-DEVICE.md)). The newer `pre-v20-08092026` is a pre-release and not used. |
| Tarball SHA-256 | `32d64d1262ddc984e3235c7d0340a398fe6d5b3efa6a979865f5977b32630d27` |
| xovi | `xovi/xovi.so`, SHA-256 `d4df820c25c634c511de11067279d8310fa4f656dc52bd4540db6beac4ffd446`. The bundle carries xovi and the extensions together; the separate [xovi](https://github.com/asivery/xovi) releases are not used, and the release page does not name the xovi core version inside the bundle. |
| qt-resource-rebuilder | `xovi/extensions.d/qt-resource-rebuilder.so`, SHA-256 `6726f561557406f36347e43fc2b44a88deef4fb273d2ece88f48f427dad8800f` |
| **qmldiff commit (for S5)** | **`25681c3cc7addb93fdbb41ceac1f1bdce8b2625d`**, the `qmldiff` submodule of `qt-resource-rebuilder` at the tag `v19-23052026`. S5 builds CI's qmldiff at exactly this commit. |

On the PC, download the bundle and check it against the pinned hash. **If `sha256sum -c` prints FAILED, STOP.**

```sh
mkdir -p xovi-pin && cd xovi-pin
curl -fLO https://github.com/asivery/rm-xovi-extensions/releases/download/v19-23052026/xovi-aarch64.tar.gz
echo '32d64d1262ddc984e3235c7d0340a398fe6d5b3efa6a979865f5977b32630d27  xovi-aarch64.tar.gz' | sha256sum -c -
cd ..
```

Is xovi already on the tablet? Check the two pinned files and list everything else that would load:

```sh
ssh $DEV 'ls /home/root/xovi/start && sha256sum /home/root/xovi/xovi.so /home/root/xovi/extensions.d/qt-resource-rebuilder.so'
ssh $DEV 'ls -l /home/root/xovi/extensions.d /home/root/xovi/exthome/qt-resource-rebuilder'
```

- **Not installed** (`ls` fails): install it, then run the hash check below.
  ```sh
  scp -O xovi-pin/xovi-aarch64.tar.gz $DEV:/home/root/
  ssh $DEV 'tar -xzf /home/root/xovi-aarch64.tar.gz -C /home/root && rm /home/root/xovi-aarch64.tar.gz'
  # needs the device password; run again after every firmware update
  ssh -t $DEV 'xovi/rebuild_hashtable'
  ```
- **Installed:** the two hashes must equal the pinned values above. **On any mismatch, STOP.** Report the hashes. Do
  not mix versions: ask for the pin to be updated, or remove xovi and reinstall it from the pinned bundle after
  taking the backup in §1.

```sh
ssh $DEV 'sha256sum /home/root/xovi/xovi.so /home/root/xovi/extensions.d/qt-resource-rebuilder.so'
```

**Nothing else may load during the spike.** Other extensions would skew latency, memory and stability, and a leftover
`.qmd` can break or mask the split patch (a failing patch rolls back the other patches to the same file). Move aside
every extension except qt-resource-rebuilder, and every `.qmd`/`.rcc` already in the patch directory, into a
directory on the tablet (these are small files, not documents). Restore them in §5.

```sh
ssh $DEV 'mkdir -p /home/root/xovi/spike-aside/extensions.d /home/root/xovi/spike-aside/patches'
ssh $DEV 'cd /home/root/xovi/extensions.d && for f in *; do [ "$f" = qt-resource-rebuilder.so ] || mv "$f" ../spike-aside/extensions.d/; done'
ssh $DEV 'cd /home/root/xovi/exthome/qt-resource-rebuilder && for f in *.qmd *.rcc; do [ -e "$f" ] && mv "$f" /home/root/xovi/spike-aside/patches/; done; ls /home/root/xovi/spike-aside/*'
```

The VPN plugin is moved aside too. It gets its own short coexistence pass in §4a, so a VPN clash can never be mistaken
for a split result.

Start xovi **by hand** (tethered). This restarts xochitl with the patches loaded; stock again after a reboot:

```sh
ssh $DEV 'cd /home/root && xovi/start'
```

Never create a systemd drop-in or a boot hook for it: an encrypted tablet can boot-loop.

## 3. Install the starting patch (GPL path)

Source: [ingatellent/xovi-qmd-extensions](https://github.com/ingatellent/xovi-qmd-extensions), folder `3.29`, pinned
to commit `d8d50987c5b3263d82f6386ed475d3bfa5a87909` ("Fixing 3.29 hashes", 26 Oct 2026). The files stay unchanged,
except that the AppLoad lines are removed from `splitView.qmd` (the plugin supports no third-party apps). Expected
SHA-256 of the downloaded files, checked before anything is edited:

| File | SHA-256 |
|---|---|
| `splitView.qmd` | `d6fd1802a66e5752e2623a72a45fb00085b7d6bcb7577d3e73f84e80ce8c2718` |
| `ingatellentSettings.qmd` | `6e5b17d540d59429be448b36d9d2787ed840363e086370a44fc5a3d7b60c18d7` |
| `ingatellentHelpers.qmd` | `d783f2a5f1ef9ac126ed1558ab9fa0bc309208b915509600edf76f19d7e412f5` |
| `ingatellentResources.rcc` | `81bcd4aa3c4020d610daf44a3d4cd412277c04c1ca13b177d4893e5d4a16775a` |

```sh
mkdir -p split-src && cd split-src
BASE=https://raw.githubusercontent.com/ingatellent/xovi-qmd-extensions/d8d50987c5b3263d82f6386ed475d3bfa5a87909/3.29
for f in splitView.qmd ingatellentSettings.qmd ingatellentHelpers.qmd ingatellentResources.rcc; do
  curl -fLO "$BASE/$f"
done
cat > SHA256SUMS <<'EOF'
d6fd1802a66e5752e2623a72a45fb00085b7d6bcb7577d3e73f84e80ce8c2718  splitView.qmd
6e5b17d540d59429be448b36d9d2787ed840363e086370a44fc5a3d7b60c18d7  ingatellentSettings.qmd
d783f2a5f1ef9ac126ed1558ab9fa0bc309208b915509600edf76f19d7e412f5  ingatellentHelpers.qmd
81bcd4aa3c4020d610daf44a3d4cd412277c04c1ca13b177d4893e5d4a16775a  ingatellentResources.rcc
EOF
# every line must say OK, otherwise STOP
sha256sum -c SHA256SUMS
```

Remove the AppLoad lines: line 71 (`~{appLoadRequiredProperties}~`, which uses a slot) and everything from line 417
(`; Appload specific code - remove, if not using appload.`) to the end of the file (the AppLoad `AFFECT` blocks and
the `SLOT appLoadRequiredProperties` it fills). The `sed` only deletes after you have checked the line text:

```sh
# must print the two lines named above, otherwise STOP and report it
sed -n '71p;417p' splitView.qmd
sed -e '417,$d' -e '71d' splitView.qmd > splitView.qmd.new && mv splitView.qmd.new splitView.qmd
# must print nothing
grep -n -i apploa splitView.qmd
# 415 lines
wc -l splitView.qmd
cd ..
```

Record the removed line numbers (71 and 417 to 445) in the notes of the results table. If anything differs, that is
a finding.

Before copying, record which of these four files already exist on the tablet (the earlier step should have emptied
the directory, so normally none). Then copy, clear the qmlcache and restart xochitl with xovi:

```sh
ssh $DEV 'ls /home/root/xovi/exthome/qt-resource-rebuilder'
scp -O split-src/splitView.qmd split-src/ingatellentSettings.qmd split-src/ingatellentHelpers.qmd \
  split-src/ingatellentResources.rcc $DEV:/home/root/xovi/exthome/qt-resource-rebuilder/
ssh $DEV 'find /home/root/.cache -type d -name qmlcache -prune -exec rm -rf {} +'
ssh $DEV 'cd /home/root && xovi/start'
```

Open two documents in split view with the quick settings toggle. If the toggle is missing or xochitl falls back to
stock, look at `ssh $DEV 'journalctl -u xochitl --since "10 minutes ago" | tail -n 80'`, remove anything that looks
like an address, name or serial, and record it as a finding.

## 4. Run the tests

Do the tests in table order. The reboot test is **last** because a reboot returns the tablet to stock.

Sample xochitl's memory and CPU during the 30 minute session (test 9). The collector only reads `/proc`, collects no
identifiers and exits non-zero if xochitl stops or restarts:

```sh
ssh $DEV 'sh -s -- 10 1800' < tools/spike/split-metrics.sh > split-metrics.csv; echo "rc=$?"
```

(10 s interval for 1800 s.) Start it right before test 9 and do nothing else in the 30 minutes. `rc=0` means the
session ended with the same xochitl process. Summary (free memory % is column 6, RSS in kB is column 2):

```sh
awk -F, 'NR > 2 { if (min == "" || $6 < min) min = $6; if ($2 > max) max = $2 } END { print "lowest free memory %:", min; print "peak rss kb:", max }' split-metrics.csv
```

Fill in the table. Use "pass", "fail" or "n/a", and put numbers and observations in the notes.

| # | Test | Result | Notes |
|---|---|---|---|
| 1 | Pen latency in **single view** (no patch pane open): slow-motion video, frames between pen touch and ink | | frames at the camera's fps |
| 2 | Pen latency in the **left or top** pane, same camera, same pen, same tool | | |
| 3 | Pen latency in the **right or bottom** pane | | |
| 4 | Strokes land in the correct document after closing split view | | Write in both panes, close, open each document alone |
| 5 | Strokes land in the correct document after **sync** to another client | | Phone or desktop app; also check nothing is lost |
| 6 | Refresh flashing on a page turn in each pane | | Full-screen flash on every page turn? Ghosting? |
| 7 | **Both orientations** (landscape and portrait) | | Layout, both panes usable, rotation while open |
| 8 | Toolbar in each pane, both orientations | | Known upstream bug: [issue #15](https://github.com/ingatellent/xovi-qmd-extensions/issues/15), wrong number of tools |
| 9 | 200+ page PDF next to a notebook, **30 minutes**, writing and turning pages | | Attach the summary above: lowest free memory %, peak RSS, `rc` |
| 10 | Strokes land in the correct document after a **reboot** (last test) | | Run `reboot`, then open both documents. The tablet is stock now, which is expected |

Latency method: film the screen and pen tip at 120 fps or more, count frames from the first contact to the first
ink, three strokes per case, and give the median.

## 5. Uninstall back to stock

Remove only the files the spike added (the record from §3 says which), restore what §2 moved aside, clear the
qmlcache and reboot. This leaves your documents alone. If other patches that need `ingatellentSettings.qmd`,
`ingatellentHelpers.qmd` or `ingatellentResources.rcc` existed before the spike, they are in `spike-aside/patches`
and come back below.

```sh
ssh $DEV 'cd /home/root/xovi/exthome/qt-resource-rebuilder && rm -f splitView.qmd ingatellentSettings.qmd ingatellentHelpers.qmd ingatellentResources.rcc'
ssh $DEV 'mv /home/root/xovi/spike-aside/extensions.d/* /home/root/xovi/extensions.d/ 2>/dev/null; mv /home/root/xovi/spike-aside/patches/* /home/root/xovi/exthome/qt-resource-rebuilder/ 2>/dev/null; rmdir /home/root/xovi/spike-aside/extensions.d /home/root/xovi/spike-aside/patches /home/root/xovi/spike-aside'
ssh $DEV 'find /home/root/.cache -type d -name qmlcache -prune -exec rm -rf {} +'
ssh $DEV 'reboot'
```

After the reboot the tablet starts stock: xovi is not started. **xovi itself stays installed** (it is inert until
`xovi/start`, and the VPN work uses it). To remove it too, run `ssh $DEV 'rm -rf /home/root/xovi'`, only if nothing
else needs it. If something is wrong, the same commands work over USB SSH at `10.11.99.1`. Check that both test
documents open. Delete the PC backup only when you are sure.

## 4a. Coexistence pass with the VPN (after the table is complete)

Maintainer's choice: also check that the split patch and the VPN plugin load together. Both add a toggle to the quick
settings, so a clash is possible. Do this only after §4 is filled in, and **never use it for the go/no-go**: a result
that was hit with the VPN loaded does not count until it is repeated without it. Put the VPN's files back (names from
the repo: `rm-vpn.so`, `rm-vpn-<version>.qmd`; the manifest in [XOVI-DEVICE.md](../vpn/XOVI-DEVICE.md) is the source if
they ever change) and confirm they are in place before you write "VPN loaded":

```sh
ssh $DEV 'mv /home/root/xovi/spike-aside/extensions.d/rm-vpn.so /home/root/xovi/extensions.d/'
ssh $DEV 'cd /home/root/xovi/spike-aside/patches && mv rm-vpn* /home/root/xovi/exthome/qt-resource-rebuilder/'
ssh $DEV 'ls /home/root/xovi/extensions.d /home/root/xovi/exthome/qt-resource-rebuilder'
ssh $DEV 'find /home/root/.cache -type d -name qmlcache -prune -exec rm -rf {} +'
ssh $DEV 'cd /home/root && xovi/start'
```

If the VPN shipped other files (for example a `.rcc` or `.svg`; the §2 listing before the move shows them), move those
back too. The `ls` must show `rm-vpn.so`, `rm-vpn-*.qmd`, any VPN `.rcc` file you saw in the §2 listing, and `splitView.qmd`. If a
VPN file is missing, STOP and report it. Then fill in this row, with the VPN connected and again with it off:

| # | Test | Result | Notes |
|---|---|---|---|
| 11 | VPN loaded: yes/no, connected: yes/no. Split toggle **and** VPN toggle both present in the quick settings, VPN toggle works and the tunnel stays up with split view open, two documents open for 5 minutes without a crash | | If a toggle is missing, a patch to the same file was rolled back: report which |

## 6. Go/no-go

Go: none of the rules below is hit. Hitting **any one** is a **no-go**:

- pen latency visibly worse in a pane than in single view
- strokes land in the wrong document, or are lost after closing, rebooting or syncing
- sync breaks in a way that cannot be fixed
- xochitl crashes, is killed or restarts during the 30 minute session
- free system memory falls below 10% of the total during the session
- a page turn in one pane triggers a full-screen flash every time

Only §4 counts. Row 11 (§4a) is a finding for the design task, not a rule. On a no-go, or if an official split view has shipped meanwhile (check the
[beta notes](https://support.remarkable.com/s/article/Overview-of-beta-software-releases) and the release notes), the
later split tasks are skipped. Problems that look fixable (flashing in one pane, a wrong toolbar) are listed as
inputs for the design task S4.

## 7. Report back

Paste into the S3 task or a PR:

- the filled results table (including row 11 of §4a), with the removed AppLoad line numbers
- `split-metrics.csv` or a summary (lowest free memory %, peak RSS, `rc`)
- the hash output of §2 and §3 and the version output of §0
- crash logs (`journalctl -u xochitl`), **after removing** anything that looks like an address, name or serial: MAC
  addresses, IPs, SSIDs, hostnames. Check with
  `grep -Ein '([0-9a-f]{2}:){5}[0-9a-f]{2}|[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+|([0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4}'`.
  Also remove WireGuard details if the VPN was loaded: base64 keys (`grep -Ein '[A-Za-z0-9+/]{42,43}='`), the endpoint host name
  and the tunnel addresses. A regex does not reliably catch serial numbers, SSIDs or hostnames: read the log yourself for those too
- the go/no-go verdict

## 8. Results (run on 2026-12-10, Paper Pro, firmware 3.29.1.0)

xovi `v19-23052026` with `ingatellent/xovi-qmd-extensions` 3.29 at the pinned commit, tethered start, no other patches
loaded. The numbers (latency frames, free memory) were not reported, only pass or fail.

| # | Test | Result | Notes |
|---|---|---|---|
| 1 | Pen latency, single view | pass | |
| 2 | Pen latency, left or top pane | pass | |
| 3 | Pen latency, right or bottom pane | pass | |
| 4 | Strokes land in the correct document after closing split view | pass | |
| 5 | Strokes correct after sync to another client | **not tested** | Carried to S13 |
| 6 | Refresh flashing on a page turn, each pane | pass | |
| 7 | Both orientations | pass | |
| 8 | Toolbar in each pane, both orientations | pass | Each pane has its own toolbar and pen state; the second one is easy to miss |
| 9 | 200+ page PDF plus notebook, 30 minutes, metrics | **not tested** | Crash and free-memory rules unverified; carried to S13 |
| 10 | Strokes correct after reboot | **not tested** | Carried to S13 |
| 11 | VPN coexistence (§4a) | **not tested** | The VPN was moved aside and not put back, so nothing was learned about a clash |

Findings:

- **Verdict: provisional GO.** None of the §6 rules was hit in the rows that were run. Rows 5, 9 and 10 cover the sync,
  crash/memory and reboot rules, so they stay open. They are acceptance rows in S13.
- **Trap:** the AppLoad lines were left in `splitView.qmd` once. xochitl then failed to start with `Cannot assign to
  non-existent property "apploadWindowParent"` and the tablet fell back to stock without the Split control. Check
  `grep -c -i apploa splitView.qmd` on the tablet before `xovi/start`.
- `._*` files (from macOS copies) in the patch directory make qmldiff log "stream did not contain valid UTF-8". Harmless,
  but remove them.
- The journal showed `ReferenceError: Values is not defined` at `Toolbar.qml:67` and `:352` while the toolbar worked.
  Input for the design task S4 and the toolbar task S7.
- Input for S4/S7: the second pane's own toolbar is easy to miss, so an active-pane indicator would help.

