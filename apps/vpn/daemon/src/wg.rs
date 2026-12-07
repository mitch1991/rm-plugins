//! The WireGuard interface (DESIGN §3): `wg0`, its addresses and its MTU through rtnetlink, keys and the peer
//! through the WireGuard generic netlink family. No `wg` or `wg-quick` binary is used.

use std::ffi::CStr;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::keys::{PresharedKey, PrivateKey, PublicKey, KEY_LEN};
use crate::netlink::{attrs, malformed, Message, NetlinkError, Socket};
use crate::profile::{Cidr, MTU_RANGE};

pub const IFNAME: &CStr = c"wg0";

// rtnetlink, <linux/if_link.h> and <linux/if_addr.h>. `libc` lacks some of these on musl.
const IFLA_IFNAME: u16 = 3;
const IFLA_MTU: u16 = 4;
const IFLA_LINKINFO: u16 = 18;
const IFLA_INFO_KIND: u16 = 1;
const IFA_ADDRESS: u16 = 1;
const IFA_LOCAL: u16 = 2;
const KIND: &[u8] = b"wireguard";
// Generic netlink controller, <linux/genetlink.h>.
const GENL_ID_CTRL: u16 = 0x10;
const CTRL_CMD_GETFAMILY: u8 = 3;
const CTRL_ATTR_FAMILY_ID: u16 = 1;
const CTRL_ATTR_FAMILY_NAME: u16 = 2;
// <linux/wireguard.h>.
const WG_CMD_GET_DEVICE: u8 = 0;
const WG_CMD_SET_DEVICE: u8 = 1;
const WG_GENL_VERSION: u8 = 1;
const WGDEVICE_A_IFNAME: u16 = 2;
const WGDEVICE_A_PRIVATE_KEY: u16 = 3;
const WGDEVICE_A_FLAGS: u16 = 5;
const WGDEVICE_A_PEERS: u16 = 8;
const WGDEVICE_F_REPLACE_PEERS: u32 = 1;
const WGPEER_A_PUBLIC_KEY: u16 = 1;
const WGPEER_A_PRESHARED_KEY: u16 = 2;
const WGPEER_A_FLAGS: u16 = 3;
const WGPEER_A_ENDPOINT: u16 = 4;
const WGPEER_A_PERSISTENT_KEEPALIVE_INTERVAL: u16 = 5;
const WGPEER_A_LAST_HANDSHAKE_TIME: u16 = 6;
const WGPEER_A_RX_BYTES: u16 = 7;
const WGPEER_A_TX_BYTES: u16 = 8;
const WGPEER_A_ALLOWEDIPS: u16 = 9;
const WGPEER_F_REPLACE_ALLOWEDIPS: u32 = 2;
/// Changes a peer that exists, never adds one.
const WGPEER_F_UPDATE_ONLY: u32 = 4;
const WGALLOWEDIP_A_FAMILY: u16 = 1;
const WGALLOWEDIP_A_IPADDR: u16 = 2;
const WGALLOWEDIP_A_CIDR_MASK: u16 = 3;

pub struct WireGuard {
    route: Socket,
    genl: Socket,
    /// The `wireguard` generic netlink family id, assigned by the kernel when the module loads.
    family: u16,
}

/// The server, with the endpoint already resolved through the uplink (DESIGN §8).
pub struct Peer<'a> {
    pub public_key: &'a PublicKey,
    pub preshared_key: Option<&'a PresharedKey>,
    pub endpoint: SocketAddr,
    pub persistent_keepalive: Option<u16>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerStats {
    pub public_key: PublicKey,
    /// Seconds; 0 when off.
    pub persistent_keepalive: u16,
    /// Wall-clock time of the last handshake; `None` before the first one.
    pub last_handshake: Option<SystemTime>,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
}

impl PeerStats {
    /// Zero if the clock went backwards since the handshake.
    pub fn handshake_age(&self, now: SystemTime) -> Option<Duration> {
        self.last_handshake
            .map(|t| now.duration_since(t).unwrap_or_default())
    }
}

/// What the kernel reports for `wg0`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Link {
    pub index: u32,
    pub mtu: u32,
    /// `false` if some other tool made a non-WireGuard link called `wg0`.
    pub wireguard: bool,
}

fn ifinfomsg(index: u32, flags: u32, change: u32) -> [u8; 16] {
    let mut h = [0u8; 16]; // family AF_UNSPEC, type 0
    h[4..8].copy_from_slice(&index.to_ne_bytes()); // `int ifi_index`, same layout for every valid index
    h[8..12].copy_from_slice(&flags.to_ne_bytes());
    h[12..16].copy_from_slice(&change.to_ne_bytes());
    h
}

/// `struct sockaddr_in` or `sockaddr_in6`, the endpoint layout WireGuard expects.
fn sockaddr(addr: SocketAddr) -> Vec<u8> {
    let mut out = Vec::with_capacity(28);
    match addr {
        SocketAddr::V4(a) => {
            out.extend_from_slice(&(libc::AF_INET as u16).to_ne_bytes());
            out.extend_from_slice(&a.port().to_be_bytes());
            out.extend_from_slice(&a.ip().octets());
            out.extend_from_slice(&[0; 8]);
        }
        SocketAddr::V6(a) => {
            out.extend_from_slice(&(libc::AF_INET6 as u16).to_ne_bytes());
            out.extend_from_slice(&a.port().to_be_bytes());
            out.extend_from_slice(&a.flowinfo().to_be_bytes());
            out.extend_from_slice(&a.ip().octets());
            out.extend_from_slice(&a.scope_id().to_ne_bytes());
        }
    }
    out
}

fn parse_link(op: &'static str, reply: &[u8]) -> Result<Link, NetlinkError> {
    let bad = || malformed(op, "short link message");
    let index = u32::from_ne_bytes(reply.get(4..8).ok_or_else(bad)?.try_into().unwrap());
    let (mut mtu, mut wireguard) = (None, false);
    for (ty, v) in attrs(op, reply.get(16..).ok_or_else(bad)?)? {
        match ty {
            IFLA_MTU => mtu = Some(u32::from_ne_bytes(v.try_into().map_err(|_| bad())?)),
            IFLA_LINKINFO => {
                let kind = attrs(op, v)?
                    .into_iter()
                    .find(|(t, _)| *t == IFLA_INFO_KIND);
                // The kernel may or may not NUL-terminate the kind string.
                wireguard = kind.is_some_and(|(_, k)| k.strip_suffix(b"\0").unwrap_or(k) == KIND);
            }
            _ => {}
        }
    }
    // A missing MTU must not read as 0, or a caller would "fix" a value the kernel never reported.
    let mtu = mtu.ok_or_else(|| malformed(op, "no IFLA_MTU in the link message"))?;
    Ok(Link {
        index,
        mtu,
        wireguard,
    })
}

impl WireGuard {
    /// Opens both sockets and looks up the `wireguard` family, which exists once the module is loaded (T9). Without
    /// the module this fails with `ENOENT`.
    pub fn open() -> Result<WireGuard, NetlinkError> {
        const OP: &str = "get wireguard family";
        let route = Socket::open(libc::NETLINK_ROUTE)?;
        let mut genl = Socket::open(libc::NETLINK_GENERIC)?;
        let mut msg = Message::new(GENL_ID_CTRL, 0, &[CTRL_CMD_GETFAMILY, 1, 0, 0]);
        msg.attr(CTRL_ATTR_FAMILY_NAME, b"wireguard\0");
        let mut family = None;
        for reply in genl.request(OP, &mut msg)? {
            let body = reply
                .get(4..)
                .ok_or_else(|| malformed(OP, "short genetlink header"))?;
            for (ty, v) in attrs(OP, body)? {
                if ty == CTRL_ATTR_FAMILY_ID {
                    let id = <[u8; 2]>::try_from(v).map_err(|_| malformed(OP, "bad family id"))?;
                    family = Some(u16::from_ne_bytes(id));
                }
            }
        }
        let family = family.ok_or_else(|| malformed(OP, "no family id in the reply"))?;
        Ok(WireGuard {
            route,
            genl,
            family,
        })
    }

    /// `wg0` as the kernel sees it, or `None` if it does not exist.
    pub fn link(&mut self) -> Result<Option<Link>, NetlinkError> {
        const OP: &str = "read wg0";
        let mut msg = Message::new(libc::RTM_GETLINK, 0, &ifinfomsg(0, 0, 0));
        msg.attr(IFLA_IFNAME, IFNAME.to_bytes_with_nul());
        match self.route.request(OP, &mut msg) {
            Ok(replies) => match replies.first() {
                Some(reply) => parse_link(OP, reply).map(Some),
                None => Err(malformed(OP, "no link in the reply")),
            },
            Err(NetlinkError::Io { source, .. }) if source.raw_os_error() == Some(libc::ENODEV) => {
                Ok(None)
            }
            Err(e) => Err(e),
        }
    }

    /// Creates `wg0` (down) with the given MTU. Fails if it already exists. The index comes from `RTM_GETLINK` on
    /// the same socket: `NLM_F_ECHO` is only honoured for new links since Linux 6.3.
    ///
    /// If that follow-up read fails, `wg0` may exist although an error is returned: run [`WireGuard::delete`]
    /// (journaled teardown does) before retrying, or the retry fails with `EEXIST`.
    pub fn create(&mut self, mtu: u16) -> Result<Link, NetlinkError> {
        const OP: &str = "create wg0";
        // Below 1280 the kernel disables IPv6 on the link and a later IPv6 address fails with an unclear error.
        if !MTU_RANGE.contains(&mtu) {
            return Err(NetlinkError::Unexpected {
                op: OP,
                reason: "MTU outside the supported range",
            });
        }
        let flags = (libc::NLM_F_CREATE | libc::NLM_F_EXCL) as u16;
        let mut msg = Message::new(libc::RTM_NEWLINK, flags, &ifinfomsg(0, 0, 0));
        msg.attr(IFLA_IFNAME, IFNAME.to_bytes_with_nul())
            .attr(IFLA_MTU, &u32::from(mtu).to_ne_bytes());
        msg.begin(IFLA_LINKINFO).attr(IFLA_INFO_KIND, KIND).end();
        self.route.request(OP, &mut msg)?;
        match self.link()? {
            Some(link) if link.wireguard => Ok(link),
            _ => Err(NetlinkError::Unexpected {
                op: OP,
                reason: "wg0 was replaced or removed right after creation",
            }),
        }
    }

    /// Deletes `wg0` by its index. `false` if it did not exist, so teardown can run more than once. A `wg0` that
    /// is not a WireGuard link belongs to someone else and is left alone. A WireGuard `wg0` made by another tool
    /// (`wg-quick`, `ip link`) cannot be told apart and is deleted: call this only for a `wg0` the state journal
    /// records as created by the daemon.
    pub fn delete(&mut self) -> Result<bool, NetlinkError> {
        let Some(link) = self.link()? else {
            return Ok(false);
        };
        if !link.wireguard {
            return Err(NetlinkError::Unexpected {
                op: "delete wg0",
                reason: "wg0 is not a WireGuard link; not deleting it",
            });
        }
        let mut msg = Message::new(libc::RTM_DELLINK, 0, &ifinfomsg(link.index, 0, 0));
        match self.route.request("delete wg0", &mut msg) {
            Ok(_) => Ok(true),
            Err(NetlinkError::Io { source, .. }) if source.raw_os_error() == Some(libc::ENODEV) => {
                Ok(false)
            }
            Err(e) => Err(e),
        }
    }

    pub fn add_address(&mut self, index: u32, cidr: Cidr) -> Result<(), NetlinkError> {
        let (family, ip) = match cidr.addr {
            IpAddr::V4(a) => (libc::AF_INET, a.octets().to_vec()),
            IpAddr::V6(a) => (libc::AF_INET6, a.octets().to_vec()),
        };
        // struct ifaddrmsg: family, prefix length, flags, scope (universe), index.
        let mut header = [family as u8, cidr.prefix, 0, 0, 0, 0, 0, 0];
        header[4..8].copy_from_slice(&index.to_ne_bytes());
        let flags = (libc::NLM_F_CREATE | libc::NLM_F_REPLACE) as u16;
        let mut msg = Message::new(libc::RTM_NEWADDR, flags, &header);
        msg.attr(IFA_LOCAL, &ip).attr(IFA_ADDRESS, &ip);
        self.route.request("add address", &mut msg).map(drop)
    }

    pub fn set_up(&mut self, index: u32) -> Result<(), NetlinkError> {
        let up = libc::IFF_UP as u32;
        let mut msg = Message::new(libc::RTM_NEWLINK, 0, &ifinfomsg(index, up, up));
        self.route.request("set wg0 up", &mut msg).map(drop)
    }

    /// Sets the private key and replaces all peers with `peer`, which routes everything (full tunnel). Without a
    /// keepalive the interval is set to 0, so a value left from an earlier profile does not stay.
    pub fn configure(&mut self, key: &PrivateKey, peer: &Peer) -> Result<(), NetlinkError> {
        let mut msg = configure_message(self.family, key, peer);
        self.genl.request("configure wg0", &mut msg).map(drop)
    }

    /// Points the configured peer at a new endpoint address (a hostname endpoint that changed its IP), leaving the
    /// keys and everything else as they are. With `WGPEER_F_UPDATE_ONLY` the kernel skips a peer it does not have
    /// and still reports success, so the peer is read back: a missing or different peer is an error.
    pub fn set_endpoint(
        &mut self,
        peer: &PublicKey,
        endpoint: SocketAddr,
    ) -> Result<(), NetlinkError> {
        const OP: &str = "set wg0 endpoint";
        let mut msg = endpoint_message(self.family, peer, endpoint);
        self.genl.request(OP, &mut msg)?;
        match self.stats()? {
            Some(stats) if stats.public_key == *peer => Ok(()),
            _ => Err(NetlinkError::Unexpected {
                op: OP,
                reason: "the peer is not configured on wg0",
            }),
        }
    }

    /// Handshake time and traffic of the peer; `None` if no peer is configured.
    pub fn stats(&mut self) -> Result<Option<PeerStats>, NetlinkError> {
        // The kernel serves WG_CMD_GET_DEVICE only as a dump.
        let header = [WG_CMD_GET_DEVICE, WG_GENL_VERSION, 0, 0];
        let mut msg = Message::new(self.family, libc::NLM_F_DUMP as u16, &header);
        msg.attr(WGDEVICE_A_IFNAME, IFNAME.to_bytes_with_nul());
        let replies = self.genl.request("read wg0", &mut msg)?;
        parse_stats(replies.iter().map(|r| &r[..]))
    }
}

/// The `WG_CMD_SET_DEVICE` request behind [`WireGuard::configure`]. Every nest carries `NLA_F_NESTED` (set by
/// [`Message::begin`]): WireGuard parses them strictly and rejects a nest without it.
fn configure_message(family: u16, key: &PrivateKey, peer: &Peer) -> Message {
    let header = [WG_CMD_SET_DEVICE, WG_GENL_VERSION, 0, 0];
    let mut msg = Message::new(family, 0, &header);

    msg.attr(WGDEVICE_A_IFNAME, IFNAME.to_bytes_with_nul())
        .attr(WGDEVICE_A_PRIVATE_KEY, key.expose())
        .attr(WGDEVICE_A_FLAGS, &WGDEVICE_F_REPLACE_PEERS.to_ne_bytes());
    msg.begin(WGDEVICE_A_PEERS).begin(0);
    msg.attr(WGPEER_A_PUBLIC_KEY, peer.public_key.as_bytes())
        .attr(WGPEER_A_FLAGS, &WGPEER_F_REPLACE_ALLOWEDIPS.to_ne_bytes())
        .attr(WGPEER_A_ENDPOINT, &sockaddr(peer.endpoint));
    let keepalive = peer.persistent_keepalive.unwrap_or(0);
    msg.attr(
        WGPEER_A_PERSISTENT_KEEPALIVE_INTERVAL,
        &keepalive.to_ne_bytes(),
    );
    if let Some(psk) = peer.preshared_key {
        msg.attr(WGPEER_A_PRESHARED_KEY, psk.expose());
    }
    msg.begin(WGPEER_A_ALLOWEDIPS);
    let any: [(libc::c_int, &[u8]); 2] = [(libc::AF_INET, &[0; 4]), (libc::AF_INET6, &[0; 16])];
    for (i, (family, ip)) in any.into_iter().enumerate() {
        msg.begin(i as u16)
            .attr(WGALLOWEDIP_A_FAMILY, &(family as u16).to_ne_bytes())
            .attr(WGALLOWEDIP_A_IPADDR, ip)
            .attr(WGALLOWEDIP_A_CIDR_MASK, &[0])
            .end();
    }
    msg.end().end().end();
    msg
}

/// The `WG_CMD_SET_DEVICE` request behind [`WireGuard::set_endpoint`]: no private key, no `REPLACE_PEERS`.
fn endpoint_message(family: u16, peer: &PublicKey, endpoint: SocketAddr) -> Message {
    let header = [WG_CMD_SET_DEVICE, WG_GENL_VERSION, 0, 0];
    let mut msg = Message::new(family, 0, &header);
    msg.attr(WGDEVICE_A_IFNAME, IFNAME.to_bytes_with_nul());
    msg.begin(WGDEVICE_A_PEERS).begin(0);
    msg.attr(WGPEER_A_PUBLIC_KEY, peer.as_bytes())
        .attr(WGPEER_A_FLAGS, &WGPEER_F_UPDATE_ONLY.to_ne_bytes())
        .attr(WGPEER_A_ENDPOINT, &sockaddr(endpoint));
    msg.end().end();
    msg
}

/// Reads the peer from a `WG_CMD_GET_DEVICE` dump. A peer with many allowed IPs can be continued in a later
/// message under the same public key; only its first entry carries the counters.
fn parse_stats<'a>(
    replies: impl Iterator<Item = &'a [u8]>,
) -> Result<Option<PeerStats>, NetlinkError> {
    const OP: &str = "read wg0";
    let mut found: Option<([u8; KEY_LEN], PeerStats)> = None;
    for reply in replies {
        let body = reply
            .get(4..)
            .ok_or_else(|| malformed(OP, "short genetlink header"))?;
        for (_, peers) in attrs(OP, body)?
            .into_iter()
            .filter(|(ty, _)| *ty == WGDEVICE_A_PEERS)
        {
            for (_, peer) in attrs(OP, peers)? {
                let mut key = None;
                let mut keepalive = 0;
                let mut stats = PeerStats {
                    public_key: PublicKey::from_bytes([0; KEY_LEN]),
                    persistent_keepalive: 0,
                    last_handshake: None,
                    rx_bytes: 0,
                    tx_bytes: 0,
                };
                for (ty, v) in attrs(OP, peer)? {
                    let bad = || malformed(OP, "peer attribute has the wrong size");
                    let u64_at = |at: usize| {
                        v.get(at..at + 8)
                            .map(|b| u64::from_ne_bytes(b.try_into().unwrap()))
                            .ok_or_else(bad)
                    };
                    match ty {
                        WGPEER_A_PUBLIC_KEY => {
                            key = Some(<[u8; KEY_LEN]>::try_from(v).map_err(|_| bad())?)
                        }
                        WGPEER_A_PERSISTENT_KEEPALIVE_INTERVAL => {
                            keepalive = u16::from_ne_bytes(v.try_into().map_err(|_| bad())?)
                        }
                        WGPEER_A_RX_BYTES => stats.rx_bytes = u64_at(0)?,
                        WGPEER_A_TX_BYTES => stats.tx_bytes = u64_at(0)?,
                        WGPEER_A_LAST_HANDSHAKE_TIME => {
                            // struct __kernel_timespec: 64-bit seconds and nanoseconds; all zero before a handshake.
                            let (secs, nanos) = (u64_at(0)?, u64_at(8)?);
                            let nanos = u32::try_from(nanos)
                                .ok()
                                .filter(|n| *n < 1_000_000_000)
                                .ok_or_else(|| {
                                    malformed(OP, "handshake nanoseconds out of range")
                                })?;
                            if secs != 0 || nanos != 0 {
                                let at = UNIX_EPOCH.checked_add(Duration::new(secs, nanos));
                                let far = || malformed(OP, "handshake time out of range");
                                stats.last_handshake = Some(at.ok_or_else(far)?);
                            }
                        }
                        _ => {}
                    }
                }
                let key = key.ok_or_else(|| malformed(OP, "peer without a public key"))?;
                (stats.public_key, stats.persistent_keepalive) =
                    (PublicKey::from_bytes(key), keepalive);
                match &found {
                    None => found = Some((key, stats)),
                    Some((first, _)) if *first == key => {}
                    Some(_) => {
                        return Err(NetlinkError::Unexpected {
                            op: OP,
                            reason: "more than one peer on wg0",
                        })
                    }
                }
            }
        }
    }
    Ok(found.map(|(_, stats)| stats))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::netlink::NLA_F_NESTED;
    use std::process::Command;

    const NAME: &str = "wg::tests::wireguard_in_network_namespace";

    fn link_reply(kind: &[u8]) -> Vec<u8> {
        let mut msg = Message::new(0, 0, &ifinfomsg(7, 0, 0));
        msg.attr(IFLA_MTU, &1380u32.to_ne_bytes());
        msg.begin(IFLA_LINKINFO).attr(IFLA_INFO_KIND, kind).end();
        msg.finish(1)[16..].to_vec()
    }

    #[test]
    fn parse_link_reads_index_mtu_and_kind() {
        let link = parse_link("t", &link_reply(b"wireguard\0")).unwrap();
        assert_eq!((link.index, link.mtu, link.wireguard), (7, 1380, true));
        assert!(!parse_link("t", &link_reply(b"dummy")).unwrap().wireguard);
        assert!(parse_link("t", &[0; 8]).is_err());
        let mut msg = Message::new(0, 0, &ifinfomsg(7, 0, 0));
        let no_mtu = msg.finish(1)[16..].to_vec();
        assert!(matches!(
            parse_link("t", &no_mtu),
            Err(NetlinkError::Malformed { .. })
        ));
    }

    fn peer_attrs(msg: &mut Message, key: u8, handshake: (u64, u64), rx: u64) {
        msg.begin(0).attr(WGPEER_A_PUBLIC_KEY, &[key; 32]);
        let mut ts = handshake.0.to_ne_bytes().to_vec();
        ts.extend_from_slice(&handshake.1.to_ne_bytes());
        msg.attr(WGPEER_A_LAST_HANDSHAKE_TIME, &ts)
            .attr(WGPEER_A_RX_BYTES, &rx.to_ne_bytes())
            .attr(WGPEER_A_TX_BYTES, &7u64.to_ne_bytes())
            .end();
    }

    /// A dump reply as the kernel sends it, without the `nlmsghdr`. `begin` sets `NLA_F_NESTED` on the nests,
    /// as the kernel's `nla_nest_start` does.
    fn device(peers: &[(u8, (u64, u64), u64)]) -> Vec<u8> {
        let mut msg = Message::new(0, 0, &[WG_CMD_GET_DEVICE, WG_GENL_VERSION, 0, 0]);
        msg.attr(WGDEVICE_A_IFNAME, b"wg0\0")
            .begin(WGDEVICE_A_PEERS);
        for &(key, hs, rx) in peers {
            peer_attrs(&mut msg, key, hs, rx);
        }
        msg.end().finish(1)[16..].to_vec()
    }

    fn parse(replies: &[Vec<u8>]) -> Result<Option<PeerStats>, NetlinkError> {
        parse_stats(replies.iter().map(|r| &r[..]))
    }

    #[test]
    fn stats_read_handshake_and_counters() {
        let reply = device(&[(1, (1_700_000_000, 5), 1234)]);
        assert_eq!(raw_types(&reply[4..])[1].0, WGDEVICE_A_PEERS | NLA_F_NESTED);
        let stats = parse(&[reply]).unwrap().unwrap();
        assert_eq!((stats.rx_bytes, stats.tx_bytes), (1234, 7));
        assert_eq!(stats.public_key, PublicKey::from_bytes([1; KEY_LEN]));
        let at = UNIX_EPOCH + Duration::new(1_700_000_000, 5);
        assert_eq!(stats.last_handshake, Some(at));
        let age = |now| stats.handshake_age(now);
        assert_eq!(
            age(at + Duration::from_secs(30)),
            Some(Duration::from_secs(30))
        );
        assert_eq!(age(at - Duration::from_secs(1)), Some(Duration::ZERO));
    }

    #[test]
    fn stats_without_handshake_or_peer() {
        let stats = parse(&[device(&[(1, (0, 0), 0)])]).unwrap().unwrap();
        assert_eq!(stats.last_handshake, None);
        assert_eq!(stats.handshake_age(SystemTime::now()), None);
        assert_eq!(parse(&[device(&[])]).unwrap(), None);
        assert_eq!(parse(&[]).unwrap(), None);
    }

    #[test]
    fn stats_merge_a_continued_peer_and_reject_a_second_one() {
        let continued = [device(&[(1, (0, 0), 10)]), device(&[(1, (0, 0), 0)])];
        assert_eq!(parse(&continued).unwrap().unwrap().rx_bytes, 10);
        let two = device(&[(1, (0, 0), 0), (2, (0, 0), 0)]);
        assert!(matches!(
            parse(&[two]),
            Err(NetlinkError::Unexpected { .. })
        ));
        let split = [device(&[(1, (0, 0), 0)]), device(&[(2, (0, 0), 0)])];
        assert!(matches!(
            parse(&split),
            Err(NetlinkError::Unexpected { .. })
        ));
    }

    #[test]
    fn stats_reject_malformed_peers() {
        let bad = |r| matches!(parse(&[r]), Err(NetlinkError::Malformed { .. }));
        assert!(bad(device(&[(1, (1, 1_000_000_000), 0)])));
        assert!(bad(device(&[(1, (u64::MAX, 0), 0)])));
        assert!(bad(vec![0, 1]));
        let mut msg = Message::new(0, 0, &[0; 4]);
        msg.begin(WGDEVICE_A_PEERS).begin(0);
        msg.attr(WGPEER_A_RX_BYTES, &[0; 4]).end().end();
        assert!(bad(msg.finish(1)[16..].to_vec()));
    }

    /// The raw attribute types of one level, flags included (`attrs` masks them).
    fn raw_types(mut data: &[u8]) -> Vec<(u16, &[u8])> {
        let mut out = Vec::new();
        while data.len() >= 4 {
            let len = u16::from_ne_bytes([data[0], data[1]]) as usize;
            out.push((u16::from_ne_bytes([data[2], data[3]]), &data[4..len]));
            data = &data[((len + 3) & !3).min(data.len())..];
        }
        out
    }

    #[test]
    fn configure_message_marks_every_nest() {
        let (key, server) = (
            PrivateKey::generate().unwrap(),
            PrivateKey::generate().unwrap(),
        );
        let server = server.public_key();
        let peer = Peer {
            public_key: &server,
            preshared_key: None,
            endpoint: "192.0.2.1:51820".parse().unwrap(),
            persistent_keepalive: None,
        };
        let mut msg = configure_message(0x20, &key, &peer);
        let bytes = msg.finish(1).to_vec();
        let nested = |ty: u16, data: &[u8]| -> Vec<u8> {
            let found = raw_types(data).into_iter().find(|(t, _)| t & 0x3fff == ty);
            let (t, v) = found.expect("attribute present");
            assert_eq!(t, ty | NLA_F_NESTED, "nest {ty} without NLA_F_NESTED");
            v.to_vec()
        };
        let peers = nested(WGDEVICE_A_PEERS, &bytes[20..]);
        let first = nested(0, &peers);
        let allowed = nested(WGPEER_A_ALLOWEDIPS, &first);
        for i in 0..2 {
            nested(i, &allowed);
        }
        let keepalive = raw_types(&first)
            .into_iter()
            .find(|(t, _)| *t == WGPEER_A_PERSISTENT_KEEPALIVE_INTERVAL);
        assert_eq!(keepalive.unwrap().1, &0u16.to_ne_bytes());
    }

    #[test]
    fn endpoint_message_changes_only_the_endpoint_of_an_existing_peer() {
        let server = PrivateKey::generate().unwrap().public_key();
        let endpoint = "198.51.100.8:51820".parse().unwrap();
        let bytes = endpoint_message(0x20, &server, endpoint).finish(1).to_vec();
        let device = raw_types(&bytes[20..]);
        let types: Vec<u16> = device.iter().map(|(t, _)| t & 0x3fff).collect();
        assert_eq!(
            types,
            [WGDEVICE_A_IFNAME, WGDEVICE_A_PEERS],
            "no key, no flags"
        );
        let peer = raw_types(device[1].1)[0].1.to_vec();
        let attrs: Vec<(u16, Vec<u8>)> = raw_types(&peer)
            .into_iter()
            .map(|(t, v)| (t, v.to_vec()))
            .collect();
        let want = [
            (WGPEER_A_PUBLIC_KEY, server.as_bytes().to_vec()),
            (WGPEER_A_FLAGS, WGPEER_F_UPDATE_ONLY.to_ne_bytes().to_vec()),
            (WGPEER_A_ENDPOINT, sockaddr(endpoint)),
        ];
        assert_eq!(attrs, want);
    }

    #[test]
    fn endpoint_sockaddr_layout() {
        let v4 = sockaddr("192.0.2.1:51820".parse().unwrap());
        assert_eq!(v4.len(), 16);
        assert_eq!(&v4[..2], &(libc::AF_INET as u16).to_ne_bytes());
        assert_eq!(&v4[2..8], &[0xca, 0x6c, 192, 0, 2, 1]);
        let v6 = sockaddr("[2001:db8::1]:443".parse().unwrap());
        assert_eq!(v6.len(), 28);
        assert_eq!(&v6[..2], &(libc::AF_INET6 as u16).to_ne_bytes());
        assert_eq!((&v6[2..4], v6[8], v6[23]), (&[1u8, 0xbb][..], 0x20, 1));
    }

    /// Printed when the network namespace test cannot run, so a skip is visible in the output.
    fn skip(reason: &str) {
        eprintln!("SKIPPED wireguard netlink test: {reason}");
    }

    /// Creates a real `wg0`, checks its MTU, adds addresses, brings it up and configures a peer. Runs only where it cannot touch the
    /// host's network: inside a fresh user + network namespace (`unshare -rn`), or in a throwaway container that
    /// sets `RM_VPN_NETNS_TEST`. CI sets it to `require`, so a missing module fails there instead of skipping.
    #[test]
    fn wireguard_in_network_namespace() {
        let mode = std::env::var("RM_VPN_NETNS_TEST").unwrap_or_default();
        // Only the documented values switch on the in-place run, so a typo like `0` never touches a real network.
        assert!(
            ["", "1", "require"].contains(&mode.as_str()),
            "RM_VPN_NETNS_TEST must be unset, 1 or require"
        );
        if mode.is_empty() {
            // Skip only when namespaces are not permitted at all; any failure of the real run is a failure.
            match Command::new("unshare").args(["-rn", "true"]).status() {
                Ok(s) if s.success() => {}
                Ok(_) => return skip("unshare -rn not permitted here"),
                Err(e) => return skip(&format!("unshare not available: {e}")),
            }
            // A stalled child must not hang the test run.
            let out = Command::new("timeout")
                .args(["120", "unshare", "-rn", "--"])
                .arg(std::env::current_exe().unwrap())
                .args(["--exact", NAME, "--nocapture"])
                .env("RM_VPN_NETNS_TEST", "1")
                .output()
                .unwrap();
            let stdout = String::from_utf8_lossy(&out.stdout);
            eprint!("{stdout}{}", String::from_utf8_lossy(&out.stderr));
            // A renamed test matches nothing and exits 0, so require that exactly this one ran.
            assert!(out.status.success(), "network namespace test failed");
            assert!(
                stdout.contains("test result: ok. 1 passed"),
                "test not found"
            );
            return;
        }
        let mut wg = match WireGuard::open() {
            Ok(wg) => wg,
            // No `wireguard` generic netlink family: the module is not loaded.
            Err(NetlinkError::Io { source, .. })
                if source.raw_os_error() == Some(libc::ENOENT) && mode != "require" =>
            {
                return skip("wireguard module not loaded");
            }
            Err(e) => panic!("{e}"),
        };
        // Never delete an existing wg0: one here means this is not an isolated namespace.
        assert_eq!(
            wg.link().unwrap(),
            None,
            "wg0 already exists; not running in an isolated netns?"
        );
        let link = wg.create(1380).unwrap();
        assert_eq!((link.mtu, link.wireguard), (1380, true));
        assert!(
            matches!(wg.create(1380), Err(NetlinkError::Io { source, .. }) if source.raw_os_error() == Some(libc::EEXIST)),
            "create must not reuse an existing wg0"
        );
        for (addr, prefix) in [("10.8.0.2", 24), ("fd00:8::2", 64)] {
            let addr = addr.parse().unwrap();
            wg.add_address(link.index, Cidr { addr, prefix }).unwrap();
        }
        wg.set_up(link.index).unwrap();
        assert_eq!(wg.stats().unwrap(), None, "no peer before configure");
        let (server, psk) = (
            PrivateKey::generate().unwrap(),
            PresharedKey::generate().unwrap(),
        );
        let server = server.public_key();
        let mut peer = Peer {
            public_key: &server,
            preshared_key: Some(&psk),
            endpoint: "192.0.2.1:51820".parse().unwrap(),
            persistent_keepalive: Some(25),
        };
        let key = PrivateKey::generate().unwrap();
        wg.configure(&key, &peer).unwrap();
        let stats = wg.stats().unwrap().expect("peer configured");
        assert_eq!((stats.last_handshake, stats.rx_bytes), (None, 0));
        assert_eq!((stats.public_key, stats.persistent_keepalive), (server, 25));
        // A second profile replaces the peer instead of adding one; `stats` rejects two peers.
        let other = PrivateKey::generate().unwrap().public_key();
        peer.public_key = &other;
        peer.preshared_key = None;
        peer.endpoint = "[2001:db8::1]:443".parse().unwrap();
        peer.persistent_keepalive = None;
        wg.configure(&key, &peer).unwrap();
        let stats = wg.stats().unwrap().expect("peer configured");
        assert_eq!((stats.public_key, stats.persistent_keepalive), (other, 0));
        assert!(wg.delete().unwrap());
        assert_eq!(wg.link().unwrap(), None);
        // Another tool's `wg0` of a different kind is never deleted.
        let mut msg = Message::new(
            libc::RTM_NEWLINK,
            libc::NLM_F_CREATE as u16,
            &ifinfomsg(0, 0, 0),
        );
        msg.attr(IFLA_IFNAME, IFNAME.to_bytes_with_nul());
        msg.begin(IFLA_LINKINFO)
            .attr(IFLA_INFO_KIND, b"dummy")
            .end();
        if wg.route.request("create dummy wg0", &mut msg).is_ok() {
            assert!(matches!(wg.delete(), Err(NetlinkError::Unexpected { .. })));
            assert!(!wg.link().unwrap().unwrap().wireguard);
        } else if mode == "require" {
            panic!("dummy links not available; the foreign wg0 check must run in CI");
        } else {
            skip("dummy links not available; foreign wg0 check not run");
        }
    }
}
