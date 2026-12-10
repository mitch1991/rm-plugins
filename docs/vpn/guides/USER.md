# VPN plugin user guide

Prerequisites: a [WireGuard server](SERVER.md) and the plugin installed ([xovi guide](XOVI.md)).
All steps happen on the tablet. Nothing private is stored in the repo, and the private key and pre-shared key are never shown in or sent to the UI.

> The commands below are provisional until the end-to-end validation (T21) and the first release. `rm-vpn` is at
> `/home/root/rm-plugins/vpn/bin/rm-vpn`; it is not on `PATH`, so use the full path over SSH.

## Set up

1. Open **Settings → VPN**.
2. *Generate key pair on this tablet*. The private key stays on the tablet. The **public key** appears as text and a QR code.
3. Add that public key as a peer on your server, with the tablet's tunnel address (for example `10.99.0.2/32`).
4. Fill in: server (`vpn.example.com` and port), server public key, optional pre-shared key, tablet address
   (`10.99.0.2/32`), DNS server (for example `10.99.0.1`), MTU (default 1420). Fields are validated as you type.
5. Tap **Test connection**: it brings the tunnel up once and reports the handshake and DNS.

Without the UI, the same works over SSH: `rm-vpn keygen`, `rm-vpn show-pubkey --qr`, `rm-vpn setup --endpoint
vpn.example.com:51820 --server-key <key> --address 10.99.0.2/32 --dns 10.99.0.1`.

## Use

- Swipe down for quick settings and tap the **VPN** tile to turn it on or off. States: Off, Connecting, On, Error.
- Long press the tile to open Settings → VPN. The tile is disabled until a profile exists.
- **Manual only.** Nothing turns the VPN on or off by itself. After a reboot or software update it is **off**.
- **Home network**: in Settings → VPN, *Mark the current network as home*. The tile then shows "Home network" there.
  It is only a hint; a tunnel from inside your home network may not connect.
- **Kill switch** (Advanced, off by default): while the VPN is on, traffic is blocked instead of falling back to Wi-Fi if the tunnel drops.
  Known gaps: traffic to the local Wi-Fi subnet and software that binds directly to Wi-Fi can still bypass it. It is removed when you turn the VPN off. USB SSH always keeps working.

## Recovery

| Problem | What to do |
|---|---|
| State **Error**, no handshake | Check the server, the port forward and the keys on both sides; use *Test connection*. |
| No internet with the kill switch | Turn the VPN off in the UI, or `rm-vpn down` over USB SSH. |
| After a software update the tile is gone | Over USB SSH: re-run `/home/root/xovi/rebuild_hashtable`, then `/home/root/xovi/start`. If the plugin supports the new version, run `/home/root/rm-plugins/vpn/bin/rm-vpn repair`; otherwise install a newer release with `deploy.sh`, which runs `repair` itself. See the [xovi guide](XOVI.md). |
| Need to report a bug | `rm-vpn diag` writes a diagnostics bundle with secrets redacted. Check it before sharing. |
| Remove everything | Settings → VPN → Advanced → Uninstall, or `rm-vpn uninstall` (add `--purge` to delete your keys and profile too). |
