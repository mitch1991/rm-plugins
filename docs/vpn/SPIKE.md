# Device spike: load WireGuard on 3.29.1.0 (T6)

Goal: prove that the `wireguard` and `tun` modules built by `apps/vpn/kmods/build.sh` load on the device without
version or CRC errors and that `wg0` can be created. Go/no-go criteria are in `TASKS.md` (T6) and `DESIGN.md` §11.

Everything here is by hand over USB SSH. Nothing is installed permanently, and a reboot unloads the modules.

## 0. Before you start

- Device on the firmware listed in `firmware.toml` (3.29.1.0), connected by USB.
- Developer mode on, so root SSH works. The USB address is `10.11.99.1`.
- A build for exactly that firmware: the `kmods` artifact from CI (unpack it so the files end up in
  `out/kmods/<uname -r>/`), or a local `apps/vpn/kmods/build.sh 3.29.1.0`, which writes there directly.
  The directory holds the `.ko` files and `deps.txt`.

```sh
DEV=root@10.11.99.1
REL=$(ssh $DEV uname -r)   # must equal the directory name of the build
[ -n "$REL" ] && [ -d out/kmods/"$REL" ] && ls out/kmods/"$REL"/ || echo "STOP: no build for '$REL'"
```

If it prints STOP, do not continue. Modules built for another release must never be loaded
(never use `insmod -f` or `modprobe -f`).

## 1. Collect device info (read-only)

```sh
ssh $DEV 'sh -s' < tools/spike/collect-info.sh > spike-before.txt
```

The collector reads only. It prints the kernel release, `lsmod`, the stock module files and `modinfo` for the
WireGuard dependencies, and no network identifiers (no IPs, MACs, hostname or serial). Skim the file before sharing.

## 2. Copy the modules

The legacy protocol (`-O`) works on images without an SFTP server. A dedicated directory keeps the cleanup in
step 5 away from unrelated files; `/tmp` is RAM, so nothing persists.

```sh
ssh $DEV 'mkdir -p /tmp/spike'
scp -O out/kmods/"$REL"/*.ko $DEV:/tmp/spike/
ssh $DEV 'ls -l /tmp/spike'
```

## 3. Load in dependency order

`deps.txt` lists the order, dependencies first. Each line is `shipped <name>` (a `.ko` you copied) or
`stock <name>` (already on the device, not copied).

```sh
cat out/kmods/"$REL"/deps.txt
ssh $DEV 'dmesg -c > /dev/null'        # empty the kernel log so step 6 only contains this spike
```

For every `stock` line, make sure the module is loaded, then `insmod` each `shipped` line in the same order. Replace
`<stock>` and `<shipped>` with the names from `deps.txt`; the file name uses the same name (`-` may be `_`):

```sh
ssh $DEV 'modprobe <stock>; echo "modprobe rc=$?"'              # once per stock line; no-op when loaded or built in
ssh $DEV 'insmod /tmp/spike/<shipped>.ko; echo "insmod rc=$?"'  # once per shipped line, in file order
ssh $DEV 'dmesg'
```

Stop at the first non-zero rc and go to step 6.

## 4. Create and remove the interface

```sh
ssh $DEV 'ip link add wg0 type wireguard; echo "add rc=$?"'
ssh $DEV 'ip -d link show wg0'
ssh $DEV 'ip link del wg0; echo "del rc=$?"'
ssh $DEV 'dmesg'
```

Only `wg0` is created, with no address, key or route, so this does not touch the USB or Wi-Fi connection.

## 5. Collect again and unload

```sh
ssh $DEV 'sh -s' < tools/spike/collect-info.sh > spike-after.txt
```

Unload only the `shipped` modules, in reverse order of `deps.txt`, one command each. Stock modules stay loaded.
List them with:

```sh
grep '^shipped ' out/kmods/"$REL"/deps.txt | awk '{print $2}' | tac
```

```sh
ssh $DEV 'rmmod <shipped>; echo "rmmod rc=$?"'    # once per name from the list above
ssh $DEV 'rm -rf /tmp/spike'
```

Rebooting the device also clears everything.

## 6. Record the result

Paste the following into the T6 task or a PR, then fill in the table below:

- `spike-before.txt` and `spike-after.txt`
- the `dmesg` output of steps 3 and 4, **after redacting** MAC addresses, IPs, BSSIDs and SSIDs: the USB gadget
  and Wi-Fi drivers log them. Check with `grep -Ei '([0-9a-f]{2}:){5}[0-9a-f]{2}|[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+'`
- the `rc=` lines and error text of every `insmod`, `ip link add`, `ip link del` and `rmmod`

| Check | Result |
|---|---|
| `uname -r` equals the build directory name | |
| Every `shipped` module loads with `insmod` (no "Invalid module format", "disagrees about version of symbol", "Unknown symbol") | |
| `ip link add wg0 type wireguard` succeeds | |
| `dmesg` shows no oops or warning from the modules, and `tainted` is unchanged between the two files | |
| `ip link del wg0` and every `rmmod` return rc=0 | |

Go: all rows pass. No-go: use the fallback in `DESIGN.md` §11 and re-plan T9 to T13. A module that loads but fails
at runtime only shows up in the handshake test in T21.
