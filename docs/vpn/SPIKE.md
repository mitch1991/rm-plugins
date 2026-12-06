# Device spike: load WireGuard on 3.29.1.0 (T6)

Goal: prove that the `wireguard` and `tun` modules built by `apps/vpn/kmods/build.sh` load on the device without
version or CRC errors and that `wg0` can be created. Go/no-go criteria are in `TASKS.md` (T6) and `DESIGN.md` §11.

Everything here is by hand over USB SSH. Nothing is installed permanently, and a reboot unloads the modules.

## 0. Before you start

- Device on the firmware listed in `firmware.toml` (3.29.1.0), connected by USB.
- Developer mode on, so root SSH works. The USB address is `10.11.99.1`.
- A build for exactly that firmware: the `kmods` artifact from CI, or a local `apps/vpn/kmods/build.sh 3.29.1.0`.
  Both give a directory `kmods/<uname -r>/` with the `.ko` files and `deps.txt`.

```sh
DEV=root@10.11.99.1
REL=$(ssh $DEV uname -r)   # must equal the directory name of the build
echo "$REL"; ls out/kmods/"$REL"/
```

If the directory for `$REL` does not exist, stop. Modules built for another release must never be loaded
(never use `insmod -f` or `modprobe -f`).

## 1. Collect device info (read-only)

```sh
ssh $DEV 'sh -s' < tools/spike/collect-info.sh > spike-before.txt
```

The collector reads only. It prints the kernel release, `lsmod`, the stock module files and `modinfo` for the
WireGuard dependencies, and no network identifiers (no IPs, MACs, hostname or serial). Skim the file before sharing.

## 2. Copy the modules

```sh
scp out/kmods/"$REL"/*.ko $DEV:/tmp/
ssh $DEV 'ls -l /tmp/*.ko'
```

`/tmp` is RAM, so nothing persists.

## 3. Load in dependency order

`deps.txt` lists the order, dependencies first. Each line is `shipped <name>` (a `.ko` you copied) or
`stock <name>` (already on the device, not copied).

```sh
cat out/kmods/"$REL"/deps.txt
```

For every `stock` line, make sure the module is loaded, then `insmod` each `shipped` line in the same order. In the
following, replace `<stock>` and `<shipped>` with the names from `deps.txt`:

```sh
ssh $DEV 'modprobe <stock>'            # once per stock line; it is a no-op when loaded or built in
ssh $DEV 'insmod /tmp/<shipped>.ko'    # once per shipped line, in file order
ssh $DEV 'dmesg | tail -n 30'
```

Stop at the first failure and go to step 6 with the `dmesg` output.

## 4. Create and remove the interface

```sh
ssh $DEV 'ip link add wg0 type wireguard && ip -d link show wg0 | head -n 3; ip link del wg0'
ssh $DEV 'dmesg | tail -n 30'
```

Only `wg0` is created, with no address, key or route, so this does not touch the USB or Wi-Fi connection.

## 5. Collect again and unload

```sh
ssh $DEV 'sh -s' < tools/spike/collect-info.sh > spike-after.txt
ssh $DEV 'rmmod wireguard; rmmod tun; dmesg | tail -n 10'   # reverse load order; skip names you did not load
ssh $DEV 'rm -f /tmp/*.ko'
```

Rebooting the device also clears everything.

## 6. Record the result

Paste the following into the T6 task or a PR, then fill in the table below:

- `spike-before.txt` and `spike-after.txt`
- the `dmesg` output of steps 3 and 4
- exit status and error text of every `insmod` and of `ip link add`

| Check | Result |
|---|---|
| `uname -r` equals the build directory name | |
| Every `shipped` module loads with `insmod` (no "Invalid module format", "disagrees about version of symbol", "Unknown symbol") | |
| `ip link add wg0 type wireguard` succeeds | |
| `dmesg` shows no oops, warning or taint from the modules | |
| `ip link del wg0` and `rmmod` succeed | |

Go: all rows pass. No-go: use the fallback in `DESIGN.md` §11 and re-plan T9 to T13. A module that loads but fails
at runtime only shows up in the handshake test in T21.
