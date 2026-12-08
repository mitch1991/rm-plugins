# Installing xovi on software 3.29.1.0

The plugin's UI (quick settings tile, Settings → VPN tab) is loaded by [xovi](https://github.com/asivery/xovi) with
qt-resource-rebuilder. Without xovi the VPN still works from the command line (`rm-vpn`). These steps were done on a
real Paper Pro on `3.29.1.0` and follow xovi's own instructions; if they disagree, xovi's current docs win.

You need USB SSH access to the tablet (`root@10.11.99.1`, password in Settings → Help → About).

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

Download the release zip for your software version and `SHA256SUMS` into one folder, then on your PC:

```sh
tools/deploy.sh rm-vpn-<tag>-fw3.29.1.0.zip           # host defaults to root@10.11.99.1
/home/root/xovi/start                                  # on the tablet, to load the UI extension and patches
```

`deploy.sh` also runs `rm-vpn repair` (installs the systemd unit). It checks the checksum and refuses a zip built for another software version. Re-running it updates in place;
your keys and profile are kept.  The CLI is `/home/root/rm-plugins/vpn/bin/rm-vpn`.

## After a software update

An update wipes the systemd unit and xovi. UI patches for an unknown version do not load (by design). Recover over
USB SSH: `rm-vpn repair`, reinstall xovi (step 2–3 above), then install a plugin release that supports the new version.
