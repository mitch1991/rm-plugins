//! Full-tunnel routes through rtnetlink (DESIGN §8): a host route to the endpoint through the current uplink, then
//! `0.0.0.0/1` + `128.0.0.0/1` on `wg0`, and `::/1` + `8000::/1` on `wg0` or, without an IPv6 tunnel address,
//! as `unreachable` so IPv6 cannot leak past the tunnel. No policy routing: `CONFIG_IP_MULTIPLE_TABLES` is not
//! confirmed on the device. `usb0` (USB SSH) is never used or changed. The optional kill switch adds `blackhole`
//! routes for the same `/1` halves at a higher metric: they do not depend on `wg0`, so traffic is dropped instead of
//! falling back to Wi-Fi when `wg0` is gone. More specific routes still win over them: the endpoint host route, the
//! connected Wi-Fi subnet and `usb0`'s own subnet.

use std::ffi::CStr;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};

use crate::netlink::{attrs, malformed, Message, NetlinkError, Socket};

// <linux/rtnetlink.h>. `libc` lacks some of these on musl.
const RTA_DST: u16 = 1;
pub(crate) const RTA_OIF: u16 = 4;
const RTA_GATEWAY: u16 = 5;
const RTA_PRIORITY: u16 = 6;
const RTA_MULTIPATH: u16 = 9;
const RTA_VIA: u16 = 18;
pub(crate) const RTA_TABLE: u16 = 15;
/// <linux/neighbour.h>
pub(crate) const NDA_DST: u16 = 1;
/// `rtm_flags` of a route whose next hop cannot be used: `RTNH_F_DEAD` and `RTNH_F_LINKDOWN`.
const RTNH_F_UNUSABLE: u32 = 0x1 | 0x10;
const RTN_UNICAST: u8 = 1;
const RTN_LOCAL: u8 = 2;
const RTN_BLACKHOLE: u8 = 6;
const RTN_UNREACHABLE: u8 = 7;
const RTN_PROHIBIT: u8 = 8;
/// `rtm_flags`: answer with the matching table entry; IPv4 reports no protocol for a plain lookup.
const RTM_F_FIB_MATCH: u32 = 0x2000;
pub(crate) const RT_TABLE_MAIN: u8 = 254;
const RT_SCOPE_UNIVERSE: u8 = 0;
const RT_SCOPE_LINK: u8 = 253;
/// Matches any scope when deleting an IPv4 route.
const RT_SCOPE_NOWHERE: u8 = 255;
/// Marks every route the daemon adds. A delete names it, and the kernel then removes only a route with this
/// protocol (IPv4 and IPv6), so undoing a journal entry whose add failed, e.g. with `EEXIST`, can never remove an
/// identical route that someone else made. 118 is unassigned in iproute2's `rt_protos`.
pub const PROTOCOL: u8 = 118;
/// Fixed, so a delete matches exactly (the kernel matches the metric). Below the usual DHCP metrics; the `/1` and
/// host routes win by prefix length anyway.
pub const METRIC: u32 = 50;
/// Higher than [`METRIC`], so the `wg0` routes win while they exist and the kill switch only takes over without them.
pub const KILL_SWITCH_METRIC: u32 = 100;
const USB_IFNAME: &CStr = c"usb0";

/// Where the kernel currently sends traffic for the endpoint: the physical uplink, before the tunnel is up.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Uplink {
    pub oif: u32,
    /// `None` when the endpoint is on the local subnet.
    pub gateway: Option<IpAddr>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum Target {
    Dev {
        oif: u32,
        gateway: Option<IpAddr>,
    },
    /// No device: the kernel answers `ENETUNREACH` at once, so applications fall back to IPv4 quickly.
    Unreachable,
    /// The kill switch: drops the packet. Added with [`KILL_SWITCH_METRIC`].
    Blackhole,
}

impl Target {
    fn metric(self) -> u32 {
        match self {
            Target::Blackhole => KILL_SWITCH_METRIC,
            Target::Dev { .. } | Target::Unreachable => METRIC,
        }
    }
}

/// One route in the main table, as written to the state journal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Route {
    pub dst: IpAddr,
    pub prefix: u8,
    pub target: Target,
}

/// The routes for one tunnel, in the order to add them. The endpoint route comes first, so the handshake never
/// goes into the tunnel itself, and it stays more specific than the IPv6 block when the endpoint is IPv6.
pub fn full_tunnel(endpoint: IpAddr, uplink: Uplink, wg0: u32, ipv6: bool) -> Vec<Route> {
    let tunnel = Target::Dev {
        oif: wg0,
        gateway: None,
    };
    let v6 = if ipv6 { tunnel } else { Target::Unreachable };
    let half = |dst: IpAddr, target| Route {
        dst,
        prefix: 1,
        target,
    };
    vec![
        endpoint_route(endpoint, uplink),
        half(Ipv4Addr::UNSPECIFIED.into(), tunnel),
        half(Ipv4Addr::new(128, 0, 0, 0).into(), tunnel),
        half(Ipv6Addr::UNSPECIFIED.into(), v6),
        half(Ipv6Addr::new(0x8000, 0, 0, 0, 0, 0, 0, 0).into(), v6),
    ]
}

/// The host route that keeps the handshake to `endpoint` on the physical `uplink`.
pub fn endpoint_route(endpoint: IpAddr, uplink: Uplink) -> Route {
    Route {
        dst: endpoint,
        prefix: if endpoint.is_ipv4() { 32 } else { 128 },
        target: Target::Dev {
            oif: uplink.oif,
            gateway: uplink.gateway,
        },
    }
}

/// The kill switch routes (DESIGN §8), added after [`full_tunnel`] and removed only when the user turns the VPN off.
pub fn kill_switch() -> [Route; 4] {
    let half = |dst: IpAddr| Route {
        dst,
        prefix: 1,
        target: Target::Blackhole,
    };
    [
        half(Ipv4Addr::UNSPECIFIED.into()),
        half(Ipv4Addr::new(128, 0, 0, 0).into()),
        half(Ipv6Addr::UNSPECIFIED.into()),
        half(Ipv6Addr::new(0x8000, 0, 0, 0, 0, 0, 0, 0).into()),
    ]
}

fn octets(ip: IpAddr) -> Vec<u8> {
    match ip {
        IpAddr::V4(a) => a.octets().to_vec(),
        IpAddr::V6(a) => a.octets().to_vec(),
    }
}

fn family(ip: IpAddr) -> u8 {
    match ip {
        IpAddr::V4(_) => libc::AF_INET as u8,
        IpAddr::V6(_) => libc::AF_INET6 as u8,
    }
}

/// `struct rtmsg`: family, dst_len, src_len, tos, table, protocol, scope, type, then 32-bit flags.
fn rtmsg(family: u8, prefix: u8, protocol: u8, scope: u8, ty: u8) -> [u8; 12] {
    let t = RT_TABLE_MAIN;
    [family, prefix, 0, 0, t, protocol, scope, ty, 0, 0, 0, 0]
}

/// `RTM_NEWROUTE` (with `NLM_F_EXCL`, so an existing route is never replaced) or `RTM_DELROUTE`.
fn route_message(route: &Route, add: bool) -> Message {
    let (ty, scope, oif, gateway) = match route.target {
        Target::Dev { oif, gateway } => {
            let scope = match gateway {
                Some(_) => RT_SCOPE_UNIVERSE,
                None => RT_SCOPE_LINK,
            };
            (RTN_UNICAST, scope, Some(oif), gateway)
        }
        Target::Unreachable => (RTN_UNREACHABLE, RT_SCOPE_UNIVERSE, None, None),
        Target::Blackhole => (RTN_BLACKHOLE, RT_SCOPE_UNIVERSE, None, None),
    };
    let (kind, flags, scope) = match add {
        true => (
            libc::RTM_NEWROUTE,
            (libc::NLM_F_CREATE | libc::NLM_F_EXCL) as u16,
            scope,
        ),
        false => (libc::RTM_DELROUTE, 0, RT_SCOPE_NOWHERE),
    };
    let header = rtmsg(family(route.dst), route.prefix, PROTOCOL, scope, ty);
    let mut msg = Message::new(kind, flags, &header);
    msg.attr(RTA_DST, &octets(route.dst))
        .attr(RTA_PRIORITY, &route.target.metric().to_ne_bytes());
    if let Some(oif) = oif {
        msg.attr(RTA_OIF, &oif.to_ne_bytes());
    }
    if let Some(gw) = gateway {
        msg.attr(RTA_GATEWAY, &octets(gw));
    }
    msg
}

/// Reads an `RTM_GETROUTE` answer (with [`RTM_F_FIB_MATCH`]). Only a unicast route of someone else, with one
/// next hop of its own family, is an uplink; every other answer is an error that says why.
fn parse_lookup(op: &'static str, reply: &[u8]) -> Result<Uplink, NetlinkError> {
    let header = reply
        .get(..12)
        .ok_or_else(|| malformed(op, "short route message"))?;
    let refuse = |reason| Err(NetlinkError::Unexpected { op, reason });
    match header[7] {
        RTN_UNICAST => {}
        RTN_LOCAL => return refuse("the endpoint is one of this device's own addresses"),
        RTN_BLACKHOLE | RTN_PROHIBIT => return refuse("the endpoint route is a blackhole"),
        RTN_UNREACHABLE => return refuse("the endpoint is unreachable (no route)"),
        _ => return refuse("the endpoint route is not a unicast route"),
    }
    // Rebuilding the endpoint route from the daemon's own one would keep a stale uplink forever.
    if header[5] == PROTOCOL {
        return refuse(
            "the endpoint route is the daemon's own; remove it before looking up the uplink",
        );
    }
    let (mut oif, mut gateway) = (None, None);
    for (ty, v) in attrs(op, &reply[12..])? {
        let bad = || malformed(op, "route attribute has the wrong size");
        match ty {
            RTA_OIF => oif = Some(u32::from_ne_bytes(v.try_into().map_err(|_| bad())?)),
            RTA_GATEWAY => {
                gateway = Some(match v.len() {
                    4 => IpAddr::from(<[u8; 4]>::try_from(v).unwrap()),
                    16 => IpAddr::from(<[u8; 16]>::try_from(v).unwrap()),
                    _ => return Err(bad()),
                })
            }
            // Without these checks the route would silently become on-link and the handshake would go nowhere.
            RTA_VIA => {
                return refuse(
                    "the uplink's next hop is of the other address family (not supported)",
                )
            }
            RTA_MULTIPATH => return refuse("the uplink is a multipath route (not supported)"),
            _ => {}
        }
    }
    let oif = oif.ok_or_else(|| malformed(op, "route without an output interface"))?;
    Ok(Uplink { oif, gateway })
}

fn contains(net: IpAddr, prefix: u8, ip: IpAddr) -> bool {
    let bits = |a: IpAddr| match a {
        IpAddr::V4(a) => (u128::from(u32::from(a)) << 96, 32),
        IpAddr::V6(a) => (u128::from(a), 128),
    };
    let ((net, len), (ip, ip_len)) = (bits(net), bits(ip));
    let mask = u128::MAX.checked_shl(128 - u32::from(prefix)).unwrap_or(0);
    len == ip_len && u32::from(prefix) <= len && net & mask == ip & mask
}

/// Picks the uplink for `dst` from a dump of the routing tables, as the kernel would without the daemon's routes:
/// the longest matching prefix, then the lowest metric, among the main table's routes of `dst`'s family that are
/// not the daemon's own, not source- or TOS-specific, not on a dead link and not through `skip` (`wg0`, `usb0`).
/// `None` when nothing matches, or when the winner cannot carry the handshake: someone else's blackhole,
/// unreachable or prohibit route (a policy the daemon must not route around), or a route without one next hop of
/// `dst`'s family. The kernel itself cannot be asked once the tunnel is up: it answers with `wg0` or a kill switch
/// blackhole.
fn pick_uplink(
    op: &'static str,
    dst: IpAddr,
    dump: &[impl AsRef<[u8]>],
    skip: &[u32],
) -> Result<Option<Uplink>, NetlinkError> {
    let mut best: Option<(u8, u32, Option<Uplink>)> = None;
    for reply in dump {
        let reply = reply.as_ref();
        let header = reply
            .get(..12)
            .ok_or_else(|| malformed(op, "short route message"))?;
        let flags = u32::from_ne_bytes(header[8..12].try_into().unwrap());
        let specific = header[2] != 0 || header[3] != 0; // rtm_src_len, rtm_tos
        let other = header[0] != family(dst) || specific;
        if other || header[5] == PROTOCOL || flags & RTNH_F_UNUSABLE != 0 {
            continue;
        }
        let (mut table, mut net, mut oif, mut gateway, mut metric) =
            (u32::from(header[4]), None, None, None, 0);
        // Not a flag reset in the loop: the kernel sends `RTA_VIA` before `RTA_OIF`.
        let mut usable = header[7] == RTN_UNICAST;
        for (ty, v) in attrs(op, &reply[12..])? {
            let bad = || malformed(op, "route attribute has the wrong size");
            let ip = |v: &[u8]| match v.len() {
                4 => Ok(IpAddr::from(<[u8; 4]>::try_from(v).unwrap())),
                16 => Ok(IpAddr::from(<[u8; 16]>::try_from(v).unwrap())),
                _ => Err(bad()),
            };
            let u32_of = |v: &[u8]| v.try_into().map(u32::from_ne_bytes).map_err(|_| bad());
            match ty {
                RTA_TABLE => table = u32_of(v)?,
                RTA_DST => net = Some(ip(v)?),
                RTA_OIF => oif = Some(u32_of(v)?),
                RTA_GATEWAY => gateway = Some(ip(v)?),
                RTA_PRIORITY => metric = u32_of(v)?,
                // No single next hop of the endpoint's family: the handshake cannot be pointed at it.
                RTA_VIA | RTA_MULTIPATH => usable = false,
                _ => {}
            }
        }
        let net = net.unwrap_or(match dst {
            IpAddr::V4(_) => Ipv4Addr::UNSPECIFIED.into(),
            IpAddr::V6(_) => Ipv6Addr::UNSPECIFIED.into(),
        });
        if oif.is_some_and(|o| skip.contains(&o)) {
            continue;
        }
        let uplink = oif.filter(|_| usable).map(|oif| Uplink { oif, gateway });
        let prefix = header[1];
        let better = best.is_none_or(|(p, m, _)| prefix > p || (prefix == p && metric < m));
        if table == u32::from(RT_TABLE_MAIN) && contains(net, prefix, dst) && better {
            best = Some((prefix, metric, uplink));
        }
    }
    Ok(best.and_then(|(_, _, uplink)| uplink))
}

/// The IPv4 default gateway from a route dump: the default route [`pick_uplink`] picks among the default routes
/// alone, so a more specific route that happens to cover `0.0.0.0` never counts. `None` without one, or when it has
/// no gateway (an on-link default route).
fn pick_default_gateway(
    op: &'static str,
    dump: &[impl AsRef<[u8]>],
    skip: &[u32],
) -> Result<Option<(u32, Ipv4Addr)>, NetlinkError> {
    // A message shorter than rtmsg stays in, so pick_uplink reports it as malformed.
    let defaults: Vec<&[u8]> = dump
        .iter()
        .map(AsRef::as_ref)
        .filter(|r| r.len() < 12 || r[1] == 0)
        .collect();
    let uplink = pick_uplink(op, Ipv4Addr::UNSPECIFIED.into(), &defaults, skip)?;
    Ok(uplink.and_then(|u| match u.gateway {
        Some(IpAddr::V4(gw)) => Some((u.oif, gw)),
        _ => None,
    }))
}

/// The route is not there. `EAFNOSUPPORT`: IPv6 is disabled (`ipv6.disable=1`), so no IPv6 route can exist; start-up
/// deletes the IPv6 kill switch routes on every kernel.
fn not_found(e: &NetlinkError) -> bool {
    matches!(e, NetlinkError::Io { source, .. }
        if matches!(source.raw_os_error(), Some(libc::ESRCH | libc::ENODEV | libc::ENOENT | libc::EAFNOSUPPORT)))
}

pub struct Routes {
    sock: Socket,
}

impl Routes {
    pub fn open() -> Result<Routes, NetlinkError> {
        Ok(Routes {
            sock: Socket::open(libc::NETLINK_ROUTE)?,
        })
    }

    /// The physical uplink the kernel would use for `dst` right now. `tunnel` is `wg0`'s index once it exists: an
    /// answer through it (or through the daemon's own endpoint route) is an error, never a new uplink.
    pub fn lookup(&mut self, dst: IpAddr, tunnel: Option<u32>) -> Result<Uplink, NetlinkError> {
        const OP: &str = "look up the endpoint route";
        let host = if dst.is_ipv4() { 32 } else { 128 };
        let mut header = rtmsg(family(dst), host, 0, 0, 0);
        header[8..12].copy_from_slice(&RTM_F_FIB_MATCH.to_ne_bytes());
        let mut msg = Message::new(libc::RTM_GETROUTE, 0, &header);
        msg.attr(RTA_DST, &octets(dst));
        let replies = self.sock.request(OP, &mut msg)?;
        let reply = replies
            .first()
            .ok_or_else(|| malformed(OP, "no route in the reply"))?;
        let uplink = parse_lookup(OP, reply)?;
        check_not_usb(OP, uplink.oif)?;
        if tunnel == Some(uplink.oif) {
            return Err(NetlinkError::Unexpected {
                op: OP,
                reason: "the endpoint is routed into the tunnel itself",
            });
        }
        Ok(uplink)
    }

    /// The physical uplink for `dst` while the tunnel (`wg0` at index `tunnel`) is up, for re-pointing the endpoint
    /// route after a gateway or link change. See [`pick_uplink`].
    pub fn uplink(&mut self, dst: IpAddr, tunnel: u32) -> Result<Uplink, NetlinkError> {
        const OP: &str = "find the uplink";
        let header = rtmsg(family(dst), 0, 0, 0, 0);
        let mut msg = Message::new(libc::RTM_GETROUTE, libc::NLM_F_DUMP as u16, &header);
        let dump = self.sock.request(OP, &mut msg)?;
        pick_uplink(OP, dst, &dump, &[tunnel, usb_index()])?.ok_or(NetlinkError::Unexpected {
            op: OP,
            reason: "no usable route to the endpoint outside the tunnel (no network?)",
        })
    }

    /// The IPv4 default gateway and its link, outside the tunnel (`wg0`'s index, once it exists) and `usb0`, for home
    /// detection (DESIGN §7). See [`pick_default_gateway`].
    pub fn default_gateway(
        &mut self,
        tunnel: Option<u32>,
    ) -> Result<Option<(u32, Ipv4Addr)>, NetlinkError> {
        const OP: &str = "find the default gateway";
        let header = rtmsg(libc::AF_INET as u8, 0, 0, 0, 0);
        let mut msg = Message::new(libc::RTM_GETROUTE, libc::NLM_F_DUMP as u16, &header);
        let dump = self.sock.request(OP, &mut msg)?;
        // Index 0 is no link, so it never matches.
        pick_default_gateway(OP, &dump, &[tunnel.unwrap_or(0), usb_index()])
    }

    /// The kernel's neighbour entry (`struct ndmsg` and its attributes) for IPv4 `ip` on link `oif`, read with a
    /// targeted `RTM_GETNEIGH` (Linux 5.0+) instead of a dump. `None` when there is none, or the link is gone.
    pub(crate) fn neighbour(
        &mut self,
        oif: u32,
        ip: Ipv4Addr,
    ) -> Result<Option<Vec<u8>>, NetlinkError> {
        let mut header = [libc::AF_INET as u8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]; // struct ndmsg
        header[4..8].copy_from_slice(&oif.to_ne_bytes());
        let mut msg = Message::new(libc::RTM_GETNEIGH, 0, &header);
        msg.attr(NDA_DST, &ip.octets());
        match self.sock.request("get neighbour", &mut msg) {
            Ok(replies) => Ok(replies.first().map(|r| r.to_vec())),
            Err(e) if not_found(&e) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Adds a route; fails with `EEXIST` if an identical one is already there. Record it in the journal first.
    pub fn add(&mut self, route: &Route) -> Result<(), NetlinkError> {
        if let Target::Dev { oif, .. } = route.target {
            check_not_usb("add route", oif)?;
        }
        let mut msg = route_message(route, true);
        self.sock.request("add route", &mut msg).map(drop)
    }

    /// Deletes a route the daemon added. `false` if it is already gone, e.g. with `wg0`, so teardown can run again.
    pub fn delete(&mut self, route: &Route) -> Result<bool, NetlinkError> {
        let mut msg = route_message(route, false);
        match self.sock.request("delete route", &mut msg) {
            Ok(_) => Ok(true),
            Err(e) if not_found(&e) => Ok(false),
            Err(e) => Err(e),
        }
    }
}

/// `usb0`'s index, 0 when there is no `usb0`.
fn usb_index() -> u32 {
    // SAFETY: a NUL-terminated name; 0 means no such interface.
    unsafe { libc::if_nametoindex(USB_IFNAME.as_ptr()) }
}

/// `usb0` carries USB SSH, the recovery path (DESIGN §9): the tunnel never routes over it.
fn check_not_usb(op: &'static str, oif: u32) -> Result<(), NetlinkError> {
    let usb = usb_index();
    match usb != 0 && oif == usb {
        true => Err(NetlinkError::Unexpected {
            op,
            reason: "the route would use usb0, which the VPN never touches",
        }),
        false => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_util::{add_foreign, dummy, in_network_namespace};

    const ENDPOINT: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 7);

    fn uplink() -> Uplink {
        Uplink {
            oif: 3,
            gateway: Some(Ipv4Addr::new(192, 0, 2, 1).into()),
        }
    }

    #[test]
    fn a_route_the_kernel_cannot_hold_is_already_gone() {
        let io = |errno| NetlinkError::Io {
            op: "t",
            source: std::io::Error::from_raw_os_error(errno),
        };
        assert!(not_found(&io(libc::ESRCH)));
        assert!(not_found(&io(libc::EAFNOSUPPORT)), "IPv6 disabled");
        assert!(!not_found(&io(libc::EPERM)));
    }

    #[test]
    fn plan_routes_everything_and_blocks_ipv6_without_a_tunnel_address() {
        let shown = |ipv6| {
            full_tunnel(ENDPOINT.into(), uplink(), 9, ipv6)
                .iter()
                .map(|r| format!("{}/{} {:?}", r.dst, r.prefix, r.target))
                .collect::<Vec<_>>()
        };
        let wg0 = "Dev { oif: 9, gateway: None }";
        assert_eq!(
            shown(true),
            [
                "198.51.100.7/32 Dev { oif: 3, gateway: Some(192.0.2.1) }".to_string(),
                format!("0.0.0.0/1 {wg0}"),
                format!("128.0.0.0/1 {wg0}"),
                format!("::/1 {wg0}"),
                format!("8000::/1 {wg0}"),
            ]
        );
        let blocked = shown(false);
        assert_eq!(&blocked[3..], ["::/1 Unreachable", "8000::/1 Unreachable"]);
        let v6 = full_tunnel("2001:db8::1".parse().unwrap(), uplink(), 9, false);
        assert_eq!((v6[0].prefix, v6[0].dst.is_ipv6()), (128, true));
    }

    fn header_and_attrs(msg: &mut Message) -> (Vec<u8>, Vec<(u16, Vec<u8>)>) {
        let bytes = msg.finish(1).to_vec();
        let parsed = attrs("t", &bytes[28..]).unwrap();
        let parsed = parsed.into_iter().map(|(t, v)| (t, v.to_vec())).collect();
        (bytes, parsed)
    }

    #[test]
    fn add_is_exclusive_and_delete_matches_protocol_and_metric() {
        let routes = full_tunnel(ENDPOINT.into(), uplink(), 9, false);
        let (add, a) = header_and_attrs(&mut route_message(&routes[0], true));
        assert_ne!(
            u16::from_ne_bytes([add[6], add[7]]) & libc::NLM_F_EXCL as u16,
            0
        );
        // family, /32, table main, our protocol, universe scope (gateway), unicast.
        assert_eq!(&add[16..24], &[2, 32, 0, 0, 254, PROTOCOL, 0, RTN_UNICAST]);
        assert_eq!(a[1], (RTA_PRIORITY, METRIC.to_ne_bytes().to_vec()));
        assert_eq!(a[2], (RTA_OIF, 3u32.to_ne_bytes().to_vec()));
        assert_eq!(a[3], (RTA_GATEWAY, vec![192, 0, 2, 1]));
        let (del, _) = header_and_attrs(&mut route_message(&routes[0], false));
        assert_eq!(u16::from_ne_bytes([del[4], del[5]]), libc::RTM_DELROUTE);
        assert_eq!((del[16 + 5], del[16 + 6]), (PROTOCOL, RT_SCOPE_NOWHERE));
        let (tunnel, _) = header_and_attrs(&mut route_message(&routes[1], true));
        assert_eq!(tunnel[16 + 6], RT_SCOPE_LINK);
        let (block, b) = header_and_attrs(&mut route_message(&routes[3], true));
        assert_eq!((block[16], block[16 + 7]), (10, RTN_UNREACHABLE));
        assert_eq!(b.len(), 2, "unreachable routes have no device");
    }

    fn lookup_reply(ty: u8, gateway: &[u8]) -> Vec<u8> {
        let mut msg = Message::new(0, 0, &rtmsg(2, 32, 0, 0, ty));
        msg.attr(RTA_DST, &ENDPOINT.octets())
            .attr(RTA_OIF, &3u32.to_ne_bytes());
        if !gateway.is_empty() {
            msg.attr(RTA_GATEWAY, gateway);
        }
        msg.finish(1)[16..].to_vec()
    }

    #[test]
    fn lookup_reads_the_uplink() {
        let parsed = parse_lookup("t", &lookup_reply(RTN_UNICAST, &[192, 0, 2, 1]));
        assert_eq!(parsed.unwrap(), uplink());
        let on_link = parse_lookup("t", &lookup_reply(RTN_UNICAST, &[])).unwrap();
        assert_eq!(on_link.gateway, None);
        let none = parse_lookup("t", &lookup_reply(RTN_UNREACHABLE, &[]));
        assert!(matches!(none, Err(NetlinkError::Unexpected { .. })));
        let bad = parse_lookup("t", &lookup_reply(RTN_UNICAST, &[1, 2, 3]));
        assert!(matches!(bad, Err(NetlinkError::Malformed { .. })));
        let reason = |reply: Vec<u8>| match parse_lookup("t", &reply) {
            Err(NetlinkError::Unexpected { reason, .. }) => reason,
            other => panic!("{other:?}"),
        };
        assert!(reason(lookup_reply(RTN_LOCAL, &[])).contains("own addresses"));
        assert!(reason(lookup_reply(RTN_BLACKHOLE, &[])).contains("blackhole"));
        let mut own = lookup_reply(RTN_UNICAST, &[]);
        own[5] = PROTOCOL;
        assert!(reason(own).contains("daemon's own"));
        let mut via = Message::new(0, 0, &rtmsg(2, 0, 0, 0, RTN_UNICAST));
        via.attr(RTA_OIF, &3u32.to_ne_bytes())
            .attr(RTA_VIA, &[10, 0]);
        assert!(reason(via.finish(1)[16..].to_vec()).contains("other address family"));
    }

    #[test]
    fn kill_switch_is_device_free_blackholes_below_the_tunnel() {
        let shown: Vec<_> = kill_switch()
            .iter()
            .map(|r| format!("{}/{}", r.dst, r.prefix))
            .collect();
        assert_eq!(shown, ["0.0.0.0/1", "128.0.0.0/1", "::/1", "8000::/1"]);
        for route in kill_switch() {
            let (add, a) = header_and_attrs(&mut route_message(&route, true));
            assert_eq!(add[16 + 7], RTN_BLACKHOLE);
            assert_eq!(a.len(), 2, "no device, so it stays without wg0");
            assert_eq!(
                a[1],
                (RTA_PRIORITY, KILL_SWITCH_METRIC.to_ne_bytes().to_vec())
            );
        }
        const { assert!(KILL_SWITCH_METRIC > METRIC) };
    }

    /// One DHCP-made (RTPROT_BOOT) route of a dump: prefix length, type, flags, table, device, gateway, metric.
    fn dumped(
        prefix: u8,
        ty: u8,
        flags: u32,
        table: u32,
        oif: u32,
        gw: u8,
        metric: u32,
    ) -> Vec<u8> {
        let mut header = rtmsg(2, prefix, 3, 0, ty);
        header[8..12].copy_from_slice(&flags.to_ne_bytes());
        let mut msg = Message::new(0, 0, &header);
        msg.attr(RTA_TABLE, &table.to_ne_bytes());
        if prefix > 0 {
            msg.attr(RTA_DST, &[198, 51, 100, 0]);
        }
        msg.attr(RTA_OIF, &oif.to_ne_bytes())
            .attr(RTA_GATEWAY, &[192, 0, 2, gw])
            .attr(RTA_PRIORITY, &metric.to_ne_bytes());
        msg.finish(1)[16..].to_vec()
    }

    #[test]
    fn uplink_is_picked_past_the_daemons_own_routes() {
        let pick = |dump: &[Vec<u8>]| pick_uplink("t", ENDPOINT.into(), dump, &[9]).unwrap();
        let up = |oif, gw| {
            Some(Uplink {
                oif,
                gateway: Some(Ipv4Addr::new(192, 0, 2, gw).into()),
            })
        };
        let default = |metric, gw| dumped(0, RTN_UNICAST, 0, 254, 3, gw, metric);
        // The lowest metric among the defaults; the daemon's own, wg0, other tables, dead links and source- or
        // TOS-specific routes never count.
        let mut dump = vec![default(600, 1), default(100, 2), default(50, 3)];
        dump[2][5] = PROTOCOL;
        dump.push(dumped(24, RTN_UNICAST, 0, 254, 9, 4, 0));
        dump.push(dumped(24, RTN_UNICAST, 0, 100, 4, 5, 0));
        dump.push(dumped(24, RTN_UNICAST, 0x10, 254, 4, 6, 0));
        for byte in [2, 3] {
            let mut specific = dumped(24, RTN_UNICAST, 0, 254, 4, 7, 0);
            specific[byte] = 8;
            dump.push(specific);
        }
        assert_eq!(pick(&dump), up(3, 2));
        // A longer prefix wins over any metric.
        dump.push(dumped(24, RTN_UNICAST, 0, 254, 4, 8, 900));
        assert_eq!(pick(&dump), up(4, 8));
        // A winner that cannot carry the handshake is no route, not a fall back to a less specific one: someone
        // else's blackhole, or a next hop of the other family (`RTA_VIA` comes before `RTA_OIF`, as the kernel
        // sends it).
        let mut via = Message::new(0, 0, &rtmsg(2, 24, 3, 0, RTN_UNICAST));
        via.attr(RTA_TABLE, &254u32.to_ne_bytes())
            .attr(RTA_DST, &[198, 51, 100, 0])
            .attr(RTA_VIA, &[10, 0, 0, 0])
            .attr(RTA_OIF, &4u32.to_ne_bytes());
        let blackhole = dumped(25, RTN_BLACKHOLE, 0, 254, 4, 9, 0);
        for refused in [via.finish(1)[16..].to_vec(), blackhole] {
            assert_eq!(pick(&[&dump[..], &[refused]].concat()), None);
        }
        let elsewhere = pick_uplink("t", [203, 0, 113, 9].into(), &dump, &[9]).unwrap();
        assert_eq!(elsewhere, up(3, 2));
        let v6 = pick_uplink("t", "2001:db8::1".parse().unwrap(), &dump, &[9]).unwrap();
        assert_eq!(v6, None, "IPv4 routes never match an IPv6 endpoint");
        assert_eq!(pick(&[]), None);
        assert!(pick_uplink("t", ENDPOINT.into(), &[vec![0; 4]], &[]).is_err());
    }

    #[test]
    fn default_gateway_is_the_best_default_route_only() {
        let pick = |dump: &[Vec<u8>]| pick_default_gateway("t", dump, &[9]).unwrap();
        let d = |oif, gw, metric| dumped(0, RTN_UNICAST, 0, 254, oif, gw, metric);
        let mut covering = dumped(8, RTN_UNICAST, 0, 254, 4, 5, 0);
        // RTA_DST 0.0.0.0/8: its value follows rtmsg, RTA_TABLE and its own attribute header.
        covering[24..28].copy_from_slice(&[0; 4]);
        let mut dump = vec![d(3, 1, 600), d(3, 2, 100), d(9, 3, 0), covering];
        assert_eq!(pick(&dump), Some((3, Ipv4Addr::new(192, 0, 2, 2))));
        let mut on_link = Message::new(0, 0, &rtmsg(2, 0, 3, 0, RTN_UNICAST));
        on_link.attr(RTA_OIF, &4u32.to_ne_bytes());
        dump.push(on_link.finish(1)[16..].to_vec());
        assert_eq!(pick(&dump), None, "an on-link default route has no gateway");
    }

    #[test]
    fn journal_form_round_trips() {
        for route in full_tunnel("2001:db8::1".parse().unwrap(), uplink(), 9, false) {
            let json = serde_json::to_string(&route).unwrap();
            assert_eq!(serde_json::from_str::<Route>(&json).unwrap(), route);
        }
        let extra = r#"{"dst":"::","prefix":1,"target":"Unreachable","metric":1}"#;
        assert!(serde_json::from_str::<Route>(extra).is_err());
    }

    /// Adds and removes the full-tunnel routes in the kernel, in a network namespace of its own: the test thread
    /// unshares it, so the host's routes are never touched and the dummy links vanish with the thread, also when an
    /// assertion fails. Needs `CAP_SYS_ADMIN`; without it the test is skipped, unless `RM_VPN_NETNS_TEST=require`
    /// (CI's netlink-test job).
    #[test]
    fn routes_in_network_namespace() {
        in_network_namespace("route", routes_in_this_namespace);
    }

    fn routes_in_this_namespace() {
        let mut routes = Routes::open().unwrap();
        let up = dummy(&mut routes.sock, c"up0", [192, 0, 2, 2], 24);
        let tun = dummy(&mut routes.sock, c"tun0", [10, 9, 0, 2], 24);
        let usb = dummy(&mut routes.sock, USB_IFNAME, [10, 11, 99, 1], 27);
        let gateway = Some(Ipv4Addr::new(192, 0, 2, 1).into());
        // The DHCP default route belongs to someone else, so it gets another protocol (RTPROT_BOOT) than ours.
        add_foreign(&mut routes.sock, [0, 0, 0, 0], 0, up, [192, 0, 2, 1]);
        let wifi = Uplink { oif: up, gateway };
        assert_eq!(routes.lookup(ENDPOINT.into(), None).unwrap(), wifi);
        let elsewhere = IpAddr::from(Ipv4Addr::new(203, 0, 113, 9));

        let plan = full_tunnel(ENDPOINT.into(), wifi, tun, false);
        for route in &plan {
            routes.add(route).unwrap();
        }
        let through = routes.lookup(elsewhere, None).unwrap_err();
        assert!(through.to_string().contains("daemon's own"), "{through}");
        let tunnel = routes.lookup([10, 9, 0, 7].into(), Some(tun)).unwrap_err();
        assert!(tunnel.to_string().contains("tunnel itself"), "{tunnel}");
        let exists = routes.add(&plan[1]).unwrap_err();
        assert!(
            matches!(&exists, NetlinkError::Io { source, .. } if source.raw_os_error() == Some(libc::EEXIST)),
            "an existing route must not be replaced: {exists}"
        );
        // Through the subnet route, usb0 is the kernel's answer; the tunnel must refuse it.
        let usb_err = routes.lookup([10, 11, 99, 2].into(), None).unwrap_err();
        let mut via_usb = plan[0];
        via_usb.target = Target::Dev {
            oif: usb,
            gateway: None,
        };
        for e in [usb_err, routes.add(&via_usb).unwrap_err()] {
            assert!(e.to_string().contains("usb0"), "{e}");
        }

        for route in plan.iter().rev() {
            assert!(routes.delete(route).unwrap(), "{route:?}");
            assert!(!routes.delete(route).unwrap(), "second delete of {route:?}");
        }
        assert_eq!(routes.lookup(elsewhere, None).unwrap(), wifi);
    }
}
