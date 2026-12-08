# WireGuard server guide

The plugin needs a WireGuard server that you run. Everything below uses placeholders: replace `vpn.example.com`,
`203.0.113.10` and `10.99.0.0/24` with your own values. Never commit real keys or addresses.

## What the server needs

- A WireGuard interface with its own key pair, listening on UDP (default `51820`) on a public address.
- One **peer** for the tablet: its public key comes from the tablet (Settings → VPN, or `rm-vpn show-pubkey`), and
  its allowed IP is the tablet's tunnel address, for example `10.99.0.2/32`.
- A UDP port forward from the public address to the server, if it sits behind a router.
- Firewall rules that let the tunnel subnet out, and outbound NAT for it (the tablet sends all traffic through the tunnel).
- A DNS resolver the tunnel subnet may query (often the server's own address, for example `10.99.0.1`).
- A hostname (`vpn.example.com`) or fixed IP (`203.0.113.10`) for the endpoint. A hostname is re-resolved when Wi-Fi changes.

Optional: a pre-shared key per peer for extra protection. Paste it on the tablet; the tablet never shows it again.

## Generic Linux example

```ini
# /etc/wireguard/wg0.conf  (server)
[Interface]
Address = 10.99.0.1/24
ListenPort = 51820
PrivateKey = <server private key, generated on the server>

[Peer]
# tablet
PublicKey = <public key shown on the tablet>
AllowedIPs = 10.99.0.2/32
```

Enable forwarding and NAT persistently (replace `eth0` with the WAN interface).

```sh
# /etc/sysctl.d/99-wireguard.conf
net.ipv4.ip_forward=1
```

```nft
# /etc/nftables.conf  (merge into your existing rules; the input chain must also accept udp dport 51820)
table inet filter {
  chain forward {
    type filter hook forward priority 0; policy drop;
    ct state established,related accept
    iifname "wg0" oifname "eth0" accept
  }
}
table ip nat {
  chain postrouting {
    type nat hook postrouting priority 100;
    ip saddr 10.99.0.0/24 oifname "eth0" masquerade
  }
}
```

Apply with `sysctl --system` and `nft -f /etc/nftables.conf`, enable the `nftables` service, and start the tunnel with
`systemctl enable --now wg-quick@wg0`.

## OPNsense walkthrough

Menu names are those of OPNsense 24.x; they differ slightly between versions.

1. **VPN → WireGuard → Instances → +**. Name `tablet-vpn`, listen port `51820`, tunnel address `10.99.0.1/24`.
   Save, then use the key-generation button for the instance key pair. Copy the *public* key: you enter it on the tablet.
2. **VPN → WireGuard → Peers → +**. Name `tablet`, public key = the one from the tablet, optional pre-shared key,
   allowed IPs `10.99.0.2/32`. Leave the endpoint empty (the tablet connects in). Save.
3. Back in the instance, add the peer `tablet`. Enable WireGuard under **VPN → WireGuard → General** and apply.
4. **Firewall → Rules → WAN → +**: pass, UDP, destination *WAN address*, port `51820`.
   If OPNsense sits behind another router, forward UDP `51820` to it there.
5. **Interfaces → Assignments**: add the `wg` device as an interface (for example `TABLET`) and enable it.
   Under **Firewall → Rules → TABLET**, pass traffic from `10.99.0.0/24` to any.
6. **Firewall → NAT → Outbound**: switch to *Hybrid* mode, add a rule: interface `WAN`, source `10.99.0.0/24`,
   translation *Interface address*.
7. DNS: in **Services → Unbound DNS → Access Lists** allow `10.99.0.0/24`, and under **General** make sure Unbound
   listens on the `TABLET` interface. Use `10.99.0.1` as the DNS server on the tablet.
8. Dynamic public IP: point a DNS name (`vpn.example.com`) at it and use that name as the endpoint.

## Checking it works

On the server, `wg show` lists the peer with a recent *latest handshake* once the tablet connects. No handshake: check
the port forward, the public key on both sides, and that the endpoint is reachable from outside your home network.

Connecting from **inside** the home network may not work (the tablet would loop back to your own public IP); that is
why the tablet shows a "Home network" hint.
