//! Home-network detection (DESIGN §7): the default gateway's IPv4 address and its MAC address from the neighbour
//! table, compared with the networks the user marked as home. Informational only: nothing here changes the VPN's
//! state (DESIGN §7a).

use std::fmt;
use std::net::Ipv4Addr;

use rm_common::ipc::HomeNetwork;

use crate::netlink::{attrs, malformed, Message, NetlinkError};
use crate::route::Routes;

// <linux/neighbour.h>. `libc` lacks some of these on musl.
const NDA_DST: u16 = 1;
const NDA_LLADDR: u16 = 2;
/// `ndm_state` bits whose link-layer address is known and current: `NUD_REACHABLE`, `NUD_STALE`, `NUD_DELAY` and
/// `NUD_PERMANENT`. `NUD_INCOMPLETE` and `NUD_FAILED` have none; `NUD_PROBE` is an address that stopped answering.
const NUD_USABLE: u16 = 0x02 | 0x04 | 0x08 | 0x80;
/// `struct ndmsg`: family, 3 padding bytes, ifindex, state, flags, type.
const NDMSG_LEN: usize = 12;
const AF_INET: u8 = libc::AF_INET as u8;
/// The 802.11 limit, in bytes.
const MAX_SSID_LEN: usize = 32;
/// Far more than anyone marks; keeps `homes.json` small.
pub const MAX_HOMES: usize = 32;

/// The default gateway as seen at one moment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Gateway {
    pub ip: Ipv4Addr,
    pub mac: [u8; 6],
}

/// A network the user marked as home. The SSID is only shown, never matched: a network can reuse any name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Home {
    pub gateway: Gateway,
    pub ssid: Option<String>,
}

/// An invalid [`HomeNetwork`]. The reason never quotes the value.
#[derive(Debug, PartialEq, Eq)]
pub struct HomeError(&'static str);

impl fmt::Display for HomeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "home network: {}", self.0)
    }
}

impl std::error::Error for HomeError {}

impl Home {
    /// Validates an entry from a client or from `homes.json`.
    pub fn from_network(network: &HomeNetwork) -> Result<Home, HomeError> {
        let ip: Ipv4Addr = network
            .gateway_ipv4
            .parse()
            .map_err(|_| HomeError("gateway is not an IPv4 address"))?;
        if ip.is_unspecified() || ip.is_broadcast() || ip.is_multicast() {
            return Err(HomeError("gateway is not a unicast address"));
        }
        let ssid = network.ssid.clone();
        if let Some(s) = &ssid {
            if s.is_empty() || s.len() > MAX_SSID_LEN || s.chars().any(char::is_control) {
                return Err(HomeError(
                    "SSID is empty, longer than 32 bytes or has control characters",
                ));
            }
        }
        let mac = parse_mac(&network.gateway_mac)?;
        Ok(Home {
            gateway: Gateway { ip, mac },
            ssid,
        })
    }

    /// The IPC and `homes.json` form, in canonical spelling.
    pub fn to_network(&self) -> HomeNetwork {
        HomeNetwork {
            gateway_ipv4: self.gateway.ip.to_string(),
            gateway_mac: format_mac(self.gateway.mac),
            ssid: self.ssid.clone(),
        }
    }
}

/// `aa:bb:cc:dd:ee:ff`, either case.
fn parse_mac(text: &str) -> Result<[u8; 6], HomeError> {
    let bad = || HomeError("gateway MAC is not six hex pairs separated by ':'");
    let mut mac = [0u8; 6];
    let mut parts = text.split(':');
    for byte in &mut mac {
        // from_str_radix alone would also take a sign, e.g. "+2".
        let hex = |p: &&str| p.len() == 2 && p.bytes().all(|b| b.is_ascii_hexdigit());
        let part = parts.next().filter(hex).ok_or_else(bad)?;
        *byte = u8::from_str_radix(part, 16).map_err(|_| bad())?;
    }
    match parts.next() {
        None => Ok(mac),
        Some(_) => Err(bad()),
    }
}

fn format_mac(mac: [u8; 6]) -> String {
    let parts: Vec<_> = mac.iter().map(|b| format!("{b:02x}")).collect();
    parts.join(":")
}

/// Whether `current` is one of the `stored` home networks, matched on IP and MAC. For the status and the tile only:
/// the caller must never turn the VPN on or off because of it (DESIGN §7a).
pub fn is_home(current: Option<&Gateway>, stored: &[Home]) -> bool {
    current.is_some_and(|gw| stored.iter().any(|h| h.gateway == *gw))
}

/// The MAC of IPv4 neighbour `ip` on link `oif` from an `RTM_GETNEIGH` dump. `None` without a usable entry, or when
/// its link-layer address is not an Ethernet one.
fn neighbour_mac(
    op: &'static str,
    dump: &[impl AsRef<[u8]>],
    oif: u32,
    ip: Ipv4Addr,
) -> Result<Option<[u8; 6]>, NetlinkError> {
    for reply in dump {
        let reply = reply.as_ref();
        let header = reply
            .get(..NDMSG_LEN)
            .ok_or_else(|| malformed(op, "short neighbour message"))?;
        let index = u32::from_ne_bytes(header[4..8].try_into().unwrap());
        let state = u16::from_ne_bytes([header[8], header[9]]);
        if header[0] != AF_INET || index != oif || state & NUD_USABLE == 0 {
            continue;
        }
        let (mut dst, mut mac) = (None, None);
        for (ty, v) in attrs(op, &reply[NDMSG_LEN..])? {
            match ty {
                NDA_DST => dst = Some(v),
                NDA_LLADDR => mac = <[u8; 6]>::try_from(v).ok(),
                _ => {}
            }
        }
        if dst == Some(&ip.octets()[..]) {
            return Ok(mac);
        }
    }
    Ok(None)
}

/// The current default gateway outside the tunnel (`wg0`'s index, once it exists) and its MAC. `None` without an
/// IPv4 gateway, or while its MAC is not known: the kernel resolves it with the first packet sent to it, so right
/// after joining a network it can be missing for a moment.
pub fn current_gateway(
    routes: &mut Routes,
    tunnel: Option<u32>,
) -> Result<Option<Gateway>, NetlinkError> {
    const OP: &str = "read the gateway's MAC address";
    let Some((oif, ip)) = routes.default_gateway(tunnel)? else {
        return Ok(None);
    };
    let mut header = [0u8; NDMSG_LEN];
    header[0] = AF_INET;
    let mut msg = Message::new(libc::RTM_GETNEIGH, libc::NLM_F_DUMP as u16, &header);
    let dump = routes.sock.request(OP, &mut msg)?;
    Ok(neighbour_mac(OP, &dump, oif, ip)?.map(|mac| Gateway { ip, mac }))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::netlink::Socket;
    use crate::test_util::{add_foreign, dummy, in_network_namespace};

    const NUD_FAILED: u16 = 0x20;
    const NUD_STALE: u16 = 0x04;
    const NUD_PERMANENT: u16 = 0x80;
    const MAC: [u8; 6] = [0x02, 0x00, 0x5e, 0x00, 0x53, 0x01];

    pub(crate) fn home(last: u8, ssid: Option<&str>) -> Home {
        Home {
            gateway: Gateway {
                ip: Ipv4Addr::new(192, 0, 2, last),
                mac: MAC,
            },
            ssid: ssid.map(String::from),
        }
    }

    fn ndmsg(family: u8, oif: u32, state: u16) -> [u8; NDMSG_LEN] {
        let mut header = [0u8; NDMSG_LEN];
        header[0] = family;
        header[4..8].copy_from_slice(&oif.to_ne_bytes());
        header[8..10].copy_from_slice(&state.to_ne_bytes());
        header
    }

    /// One neighbour entry of a dump: `NDA_DST`, then `NDA_LLADDR` unless `mac` is empty.
    fn neighbour(family: u8, oif: u32, state: u16, ip: u8, mac: &[u8]) -> Vec<u8> {
        let mut msg = Message::new(0, 0, &ndmsg(family, oif, state));
        msg.attr(NDA_DST, &[192, 0, 2, ip]);
        if !mac.is_empty() {
            msg.attr(NDA_LLADDR, mac);
        }
        msg.finish(1)[16..].to_vec()
    }

    #[test]
    fn gateway_mac_comes_from_a_usable_entry_on_the_uplink() {
        let gw = Ipv4Addr::new(192, 0, 2, 1);
        let find = |dump: &[Vec<u8>]| neighbour_mac("t", dump, 3, gw).unwrap();
        let other = [0x02, 0, 0, 0, 0, 9];
        let skipped = vec![
            neighbour(AF_INET, 4, NUD_STALE, 1, &other), // another link
            neighbour(AF_INET, 3, NUD_STALE, 9, &other), // another neighbour
            neighbour(AF_INET, 3, NUD_FAILED, 1, &other),
            neighbour(AF_INET, 3, 0x01, 1, &[]), // NUD_INCOMPLETE: no address yet
            neighbour(libc::AF_INET6 as u8, 3, NUD_STALE, 1, &other),
        ];
        assert_eq!(find(&skipped), None);
        for state in [0x02, NUD_STALE, 0x08, NUD_PERMANENT] {
            let usable = neighbour(AF_INET, 3, state, 1, &MAC);
            let dump = [&skipped[..], &[usable]].concat();
            assert_eq!(find(&dump), Some(MAC), "state {state:#x}");
        }
        let short_mac = neighbour(AF_INET, 3, NUD_STALE, 1, &MAC[..4]);
        assert_eq!(find(&[short_mac]), None, "not an Ethernet address");
        assert!(neighbour_mac("t", &[vec![0u8; 8]], 3, gw).is_err());
    }

    #[test]
    fn network_form_is_validated_and_canonical() {
        let network = |ip: &str, mac: &str, ssid: Option<&str>| HomeNetwork {
            gateway_ipv4: ip.into(),
            gateway_mac: mac.into(),
            ssid: ssid.map(String::from),
        };
        let parsed =
            Home::from_network(&network("192.0.2.1", "02:00:5E:00:53:01", Some("Home"))).unwrap();
        assert_eq!(parsed, home(1, Some("Home")));
        assert_eq!(
            parsed.to_network(),
            network("192.0.2.1", "02:00:5e:00:53:01", Some("Home"))
        );
        let mac = "02:00:5e:00:53:01";
        for (ip, mac, ssid) in [
            ("192.0.2", mac, None),
            ("0.0.0.0", mac, None),
            ("224.0.0.1", mac, None),
            ("192.0.2.1", "02:00:5e:00:53", None),
            ("192.0.2.1", "02:00:5e:00:53:1", None),
            ("192.0.2.1", "02-00-5e-00-53-01", None),
            ("192.0.2.1", "+2:00:5e:00:53:01", None),
            ("192.0.2.1", mac, Some("a\nb")),
            ("192.0.2.1", mac, Some(&"x".repeat(33))),
        ] {
            assert!(
                Home::from_network(&network(ip, mac, ssid)).is_err(),
                "{ip} {mac} {ssid:?}"
            );
        }
    }

    #[test]
    fn home_matches_ip_and_mac_never_the_ssid() {
        let stored = [home(1, Some("Home")), home(254, None)];
        let (at_home, mut other_router) = (home(1, None).gateway, home(1, None).gateway);
        other_router.mac[5] ^= 1;
        assert!(is_home(Some(&at_home), &stored));
        assert!(is_home(Some(&home(254, Some("Cafe")).gateway), &stored));
        assert!(
            !is_home(Some(&other_router), &stored),
            "same IP, other router"
        );
        assert!(!is_home(Some(&home(2, None).gateway), &stored));
        assert!(!is_home(None, &stored));
        assert!(!is_home(Some(&at_home), &[]));
    }

    /// Reads the gateway and its MAC from the kernel, in a network namespace of its own.
    #[test]
    fn gateway_in_network_namespace() {
        in_network_namespace("home", gateway_in_this_namespace);
    }

    fn gateway_in_this_namespace() {
        let mut sock = Socket::open(libc::NETLINK_ROUTE).unwrap();
        let up = dummy(&mut sock, c"up0", [192, 0, 2, 2], 24);
        let mut routes = Routes::open().unwrap();
        let mut current = |tunnel| current_gateway(&mut routes, tunnel).unwrap();
        assert_eq!(current(None), None, "no default route");
        add_foreign(&mut sock, [0, 0, 0, 0], 0, up, [192, 0, 2, 1]);
        assert_eq!(current(None), None, "MAC not known yet");

        // REPLACE: a dummy link is NOARP, and the kernel may already hold a NUD_NOARP entry for the gateway.
        let flags = (libc::NLM_F_CREATE | libc::NLM_F_REPLACE) as u16;
        let mut msg = Message::new(
            libc::RTM_NEWNEIGH,
            flags,
            &ndmsg(AF_INET, up, NUD_PERMANENT),
        );
        msg.attr(NDA_DST, &[192, 0, 2, 1]).attr(NDA_LLADDR, &MAC);
        sock.request("add neighbour", &mut msg).unwrap();
        assert_eq!(current(None), Some(home(1, None).gateway));
        assert_eq!(
            current(Some(up)),
            None,
            "a default route through the tunnel is no gateway"
        );
    }
}
