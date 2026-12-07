//! Home-network detection (DESIGN §7): the default gateway's IPv4 address and its MAC address from the neighbour
//! table, compared with the networks the user marked as home. Informational only: nothing here changes the VPN's
//! state (DESIGN §7a).

use std::fmt;
use std::net::Ipv4Addr;

use rm_common::ipc::HomeNetwork;

use crate::netlink::{attrs, malformed, NetlinkError};
use crate::route::Routes;

// <linux/neighbour.h>. `libc` lacks some of these on musl.
const NDA_LLADDR: u16 = 2;
/// `ndm_state` bits with a known link-layer address that the kernel still sends to: `NUD_REACHABLE`, `NUD_STALE`,
/// `NUD_DELAY`, `NUD_PROBE` (an entry in use being re-confirmed, routinely) and `NUD_PERMANENT`. `NUD_INCOMPLETE`
/// and `NUD_FAILED` have none.
const NUD_USABLE: u16 = 0x02 | 0x04 | 0x08 | 0x10 | 0x80;
/// `struct ndmsg`: family, 3 padding bytes, ifindex, state, flags, type.
const NDMSG_LEN: usize = 12;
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

/// What [`current_gateway`] sees.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GatewayState {
    /// No IPv4 default gateway outside the tunnel.
    None,
    /// A gateway whose MAC the kernel has not resolved yet: it does so with the first packet sent to it, so this is
    /// normal for a moment after joining a network. Unknown, not "not home".
    Unresolved(Ipv4Addr),
    Known(Gateway),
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
                    "SSID is empty, too long or has control characters",
                ));
            }
        }
        let mac = parse_mac(&network.gateway_mac)?;
        // A gateway's MAC is unicast (group bit clear) and not all zero, like the IP checked above.
        if mac[0] & 1 != 0 || mac == [0; 6] {
            return Err(HomeError("gateway MAC is not a unicast address"));
        }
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

/// Whether `current` is one of the `stored` home networks, matched on IP and MAC; `None` while that is not known
/// yet. For the status and the tile only: the caller must never turn the VPN on or off because of it (DESIGN §7a).
pub fn is_home(current: GatewayState, stored: &[Home]) -> Option<bool> {
    match current {
        GatewayState::None => Some(false),
        GatewayState::Unresolved(_) => None,
        GatewayState::Known(gw) => Some(stored.iter().any(|h| h.gateway == gw)),
    }
}

/// The MAC in a neighbour entry (`struct ndmsg` and its attributes). `None` when the entry is not usable, or its
/// link-layer address is not an Ethernet one.
fn neighbour_mac(op: &'static str, entry: &[u8]) -> Result<Option<[u8; 6]>, NetlinkError> {
    let header = entry
        .get(..NDMSG_LEN)
        .ok_or_else(|| malformed(op, "short neighbour message"))?;
    if u16::from_ne_bytes([header[8], header[9]]) & NUD_USABLE == 0 {
        return Ok(None);
    }
    let lladdr = attrs(op, &entry[NDMSG_LEN..])?
        .into_iter()
        .find(|(ty, _)| *ty == NDA_LLADDR);
    Ok(lladdr.and_then(|(_, v)| <[u8; 6]>::try_from(v).ok()))
}

/// The current default gateway outside the tunnel (`wg0`'s index, once it exists) and its MAC.
pub fn current_gateway(
    routes: &mut Routes,
    tunnel: Option<u32>,
) -> Result<GatewayState, NetlinkError> {
    let Some((oif, ip)) = routes.default_gateway(tunnel)? else {
        return Ok(GatewayState::None);
    };
    let mac = match routes.neighbour(oif, ip)? {
        Some(entry) => neighbour_mac("read the gateway's MAC address", &entry)?,
        None => None,
    };
    Ok(mac.map_or(GatewayState::Unresolved(ip), |mac| {
        GatewayState::Known(Gateway { ip, mac })
    }))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::netlink::{Message, Socket};
    use crate::route::NDA_DST;
    use crate::test_util::{add_foreign, dummy, in_network_namespace};

    const NUD_FAILED: u16 = 0x20;
    const AF_INET: u8 = libc::AF_INET as u8;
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

    fn ndmsg(oif: u32, state: u16) -> [u8; NDMSG_LEN] {
        let mut header = [0u8; NDMSG_LEN];
        header[0] = AF_INET;
        header[4..8].copy_from_slice(&oif.to_ne_bytes());
        header[8..10].copy_from_slice(&state.to_ne_bytes());
        header
    }

    /// One neighbour entry as the kernel sends it: `NDA_DST`, then `NDA_LLADDR` unless `mac` is empty.
    fn neighbour(state: u16, mac: &[u8]) -> Vec<u8> {
        let mut msg = Message::new(0, 0, &ndmsg(3, state));
        msg.attr(NDA_DST, &[192, 0, 2, 1]);
        if !mac.is_empty() {
            msg.attr(NDA_LLADDR, mac);
        }
        msg.finish(1)[16..].to_vec()
    }

    #[test]
    fn gateway_mac_comes_from_a_usable_entry() {
        let mac = |entry: Vec<u8>| neighbour_mac("t", &entry).unwrap();
        assert_eq!(mac(neighbour(NUD_FAILED, &MAC)), None);
        assert_eq!(mac(neighbour(0x01, &[])), None, "NUD_INCOMPLETE");
        for state in [0x02, NUD_STALE, 0x08, 0x10, NUD_PERMANENT] {
            assert_eq!(mac(neighbour(state, &MAC)), Some(MAC), "state {state:#x}");
        }
        assert_eq!(mac(neighbour(NUD_STALE, &MAC[..4])), None, "not Ethernet");
        assert!(neighbour_mac("t", &[0u8; 8]).is_err());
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
            ("0.0.0.0", mac, None),
            ("192.0.2.1", "02:00:5e:00:53:1", None),
            ("192.0.2.1", "02-00-5e-00-53-01", None),
            ("192.0.2.1", "+2:00:5e:00:53:01", None),
            ("192.0.2.1", "00:00:00:00:00:00", None),
            ("192.0.2.1", "01:00:5e:00:00:01", None),
            ("192.0.2.1", mac, Some("a\nb")),
            ("192.0.2.1", mac, Some(&"x".repeat(33))),
        ] {
            assert!(
                Home::from_network(&network(ip, mac, ssid)).is_err(),
                "{mac}"
            );
        }
    }

    #[test]
    fn home_matches_ip_and_mac_never_the_ssid() {
        use GatewayState::{Known, Unresolved};
        let stored = [home(1, Some("Home")), home(254, None)];
        let (at_home, mut other_router) = (home(1, None).gateway, home(1, None).gateway);
        other_router.mac[5] ^= 1;
        let at = |state| is_home(state, &stored);
        assert_eq!(at(Known(at_home)), Some(true));
        assert_eq!(at(Known(home(254, Some("Cafe")).gateway)), Some(true));
        assert_eq!(
            at(Known(other_router)),
            Some(false),
            "same IP, other router"
        );
        assert_eq!(at(Known(home(2, None).gateway)), Some(false));
        assert_eq!(at(GatewayState::None), Some(false));
        assert_eq!(at(Unresolved(at_home.ip)), None, "not known yet");
    }

    /// Reads the gateway and its MAC from the kernel, in a network namespace of its own.
    #[test]
    fn gateway_in_network_namespace() {
        in_network_namespace("home", gateway_in_this_namespace);
    }

    fn gateway_in_this_namespace() {
        use GatewayState::{Known, Unresolved};
        let mut sock = Socket::open(libc::NETLINK_ROUTE).unwrap();
        let up = dummy(&mut sock, c"up0", [192, 0, 2, 2], 24);
        let mut routes = Routes::open().unwrap();
        let mut current = |tunnel| current_gateway(&mut routes, tunnel).unwrap();
        assert_eq!(current(None), GatewayState::None, "no default route");
        add_foreign(&mut sock, [0, 0, 0, 0], 0, up, [192, 0, 2, 1]);
        let gw = home(1, None).gateway;
        assert_eq!(current(None), Unresolved(gw.ip), "MAC not known yet");

        // REPLACE: a dummy link is NOARP, and the kernel may already hold a NUD_NOARP entry for the gateway.
        let flags = (libc::NLM_F_CREATE | libc::NLM_F_REPLACE) as u16;
        let header = ndmsg(up, NUD_PERMANENT);
        let mut msg = Message::new(libc::RTM_NEWNEIGH, flags, &header);
        msg.attr(NDA_DST, &gw.ip.octets()).attr(NDA_LLADDR, &MAC);
        sock.request("add neighbour", &mut msg).unwrap();
        assert_eq!(current(None), Known(gw));
        assert_eq!(current(Some(up)), GatewayState::None, "through the tunnel");
    }
}
