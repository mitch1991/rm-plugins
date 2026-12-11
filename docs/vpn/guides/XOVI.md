# Installing xovi on software 3.29.1.0

The plugin's UI (quick settings tile, Settings → VPN tab) is loaded by [xovi](https://github.com/asivery/xovi) with
qt-resource-rebuilder. Without xovi the VPN still works from the command line (`rm-vpn`). These steps were done on a
real Paper Pro on `3.29.1.0` and follow xovi's own instructions; if they disagree, xovi's current docs win.

You need USB SSH access to the tablet (`root@10.11.99.1`). On the Paper Pro this requires **developer mode, and turning it on factory-resets the tablet**: back up first. Enable it as described in reMarkable's developer mode documentation. The root password is shown in Settings → Help → About → Copyrights and licenses (check reMarkable's documentation if your version differs).

1. Download `xovi-aarch64.tar.gz` from the releases of
   [rm-xovi-extensions](https://github.com/asivery/rm-xovi-extensions/releases), **not** from the `xovi` repo itself:
   its releases carry only the `.so`, and `xovi/start` then fails with "No such file or directory".
2. Copy it to the tablet and extract: `tar -xzvf xovi-aarch64.tar.gz -C /home/root`. qt-resource-rebuilder is included.
3. Run `/home/root/xovi/rebuild_hashtable`. It asks for the device password and takes a while. **Run it again after
   every software update.**
4. Start with `/home/root/xovi/start`. Return to stock without a reboot with `/home/root/xovi/stock`. A reboot
   also returns to stock.
5. Do **not** make xovi start on boot: on an encrypted tablet this can cause a boot loop.

## Install the plugin

Download the release zip for your software version and `SHA256SUMS` into one folder. `deploy.sh` comes from a checkout of this repository (`tools/deploy.sh`). On your **PC**:

```sh
tools/deploy.sh rm-vpn-<tag>-fw3.29.1.0.zip           # host defaults to root@10.11.99.1
tools/deploy.sh rm-split-<tag>.zip                    # the split view plugin, same script (docs/split/USER.md)
```

Then on the **tablet** (over SSH), to load the UI extension and patches:

```sh
/home/root/xovi/start
```

`deploy.sh` also runs `rm-vpn repair` (installs the systemd unit). It checks the checksum and refuses a zip built for another software version. Re-running it updates in place;
your keys and profile are kept.  The CLI is `/home/root/rm-plugins/vpn/bin/rm-vpn`.

## After a software update

An update removes the systemd unit and the UI hook; `/home` (xovi, the plugin, your keys and profile) is kept. UI patches for an unknown version do not load (by design). Recover over USB SSH:

1. `/home/root/xovi/rebuild_hashtable`, then `/home/root/xovi/start`. Reinstall xovi only if xovi's own docs say so for the new version.
2. If a plugin release supports the new version, install it with `deploy.sh` (it runs `repair`). Otherwise run `/home/root/rm-plugins/vpn/bin/rm-vpn repair` to restore the CLI and unit.
