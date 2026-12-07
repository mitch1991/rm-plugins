//! Full-tunnel routes through rtnetlink (DESIGN §8): a host route to the endpoint through the current uplink, then
//! `0.0.0.0/1` + `128.0.0.0/1` on `wg0`, and `::/1` + `8000::/1` on `wg0` or, without an IPv6 tunnel address,
//! as `unreachable` so IPv6 cannot leak past the tunnel. No policy routing: `CONFIG_IP_MULTIPLE_TABLES` is not
//! confirmed on the device. `usb0` (USB SSH) is never used or changed.

use std::ffi::CStr;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};

use crate::netlink::{attrs, malformed, Message, NetlinkError, Socket};

// <linux/rtnetlink.h>. `libc` lacks some of these on musl.
const RTA_DST: u16 = 1;
const RTA_OIF: u16 = 4;
const RTA_GATEWAY: u16 = 5;
const RTA_PRIORITY: u16 = 6;
const RTA_MULTIPATH: u16 = 9;
const RTA_VIA: u16 = 18;
const RTN_UNICAST: u8 = 1;
const RTN_LOCAL: u8 = 2;
const RTN_BLACKHOLE: u8 = 6;
const RTN_UNREACHABLE: u8 = 7;
const RTN_PROHIBIT: u8 = 8;
/// `rtm_flags`: answer with the matching table entry; IPv4 reports no protocol for a plain lookup.
const RTM_F_FIB_MATCH: u32 = 0x2000;
const RT_TABLE_MAIN: u8 = 254;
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
    let host = if endpoint.is_ipv4() { 32 } else { 128 };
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
        Route {
            dst: endpoint,
            prefix: host,
            target: Target::Dev {
                oif: uplink.oif,
                gateway: uplink.gateway,
            },
        },
        half(Ipv4Addr::UNSPECIFIED.into(), tunnel),
        half(Ipv4Addr::new(128, 0, 0, 0).into(), tunnel),
        half(Ipv6Addr::UNSPECIFIED.into(), v6),
        half(Ipv6Addr::new(0x8000, 0, 0, 0, 0, 0, 0, 0).into(), v6),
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
        .attr(RTA_PRIORITY, &METRIC.to_ne_bytes());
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

fn not_found(e: &NetlinkError) -> bool {
    matches!(e, NetlinkError::Io { source, .. }
        if matches!(source.raw_os_error(), Some(libc::ESRCH | libc::ENODEV | libc::ENOENT)))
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

/// `usb0` carries USB SSH, the recovery path (DESIGN §9): the tunnel never routes over it.
fn check_not_usb(op: &'static str, oif: u32) -> Result<(), NetlinkError> {
    // SAFETY: a NUL-terminated name; 0 means no such interface.
    let usb = unsafe { libc::if_nametoindex(USB_IFNAME.as_ptr()) };
    match usb != 0 && oif == usb {
        true => Err(NetlinkError::Unexpected {
            op,
            reason: "the route would use usb0, which the VPN never touches",
        }),
        false => Ok(()),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    const ENDPOINT: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 7);

    fn uplink() -> Uplink {
        Uplink {
            oif: 3,
            gateway: Some(Ipv4Addr::new(192, 0, 2, 1).into()),
        }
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
    fn journal_form_round_trips() {
        for route in full_tunnel("2001:db8::1".parse().unwrap(), uplink(), 9, false) {
            let json = serde_json::to_string(&route).unwrap();
            assert_eq!(serde_json::from_str::<Route>(&json).unwrap(), route);
        }
        let extra = r#"{"dst":"::","prefix":1,"target":"Unreachable","metric":1}"#;
        assert!(serde_json::from_str::<Route>(extra).is_err());
    }

    /// A dummy link that is up and has one IPv4 address, made through raw rtnetlink so no `ip` binary is needed.
    pub(crate) fn dummy(sock: &mut Socket, name: &CStr, ip: [u8; 4], prefix: u8) -> u32 {
        let up = (libc::IFF_UP as u32).to_ne_bytes();
        let mut info = [0u8; 16]; // struct ifinfomsg: flags and change mask = IFF_UP
        info[8..12].copy_from_slice(&up);
        info[12..16].copy_from_slice(&up);
        let flags = (libc::NLM_F_CREATE | libc::NLM_F_EXCL) as u16;
        let mut msg = Message::new(libc::RTM_NEWLINK, flags, &info);
        msg.attr(3, name.to_bytes_with_nul()); // IFLA_IFNAME
        msg.begin(18).attr(1, b"dummy").end(); // IFLA_LINKINFO, IFLA_INFO_KIND
        sock.request("create dummy", &mut msg).unwrap();
        // SAFETY: a NUL-terminated name.
        let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
        let mut header = [libc::AF_INET as u8, prefix, 0, 0, 0, 0, 0, 0]; // struct ifaddrmsg
        header[4..8].copy_from_slice(&index.to_ne_bytes());
        let mut msg = Message::new(libc::RTM_NEWADDR, flags, &header);
        msg.attr(2, &ip).attr(1, &ip); // IFA_LOCAL, IFA_ADDRESS
        sock.request("add address", &mut msg).unwrap();
        index
    }

    /// Adds an IPv4 route of someone else, as DHCP would: another protocol (RTPROT_BOOT) than ours, but the same
    /// metric, so an add of the daemon's route for the same destination clashes with it.
    pub(crate) fn add_foreign(sock: &mut Socket, dst: [u8; 4], prefix: u8, oif: u32, gw: [u8; 4]) {
        let boot = rtmsg(2, prefix, 3, RT_SCOPE_UNIVERSE, RTN_UNICAST);
        let mut msg = Message::new(libc::RTM_NEWROUTE, libc::NLM_F_CREATE as u16, &boot);
        msg.attr(RTA_DST, &dst)
            .attr(RTA_PRIORITY, &METRIC.to_ne_bytes())
            .attr(RTA_OIF, &oif.to_ne_bytes())
            .attr(RTA_GATEWAY, &gw);
        sock.request("add foreign route", &mut msg).unwrap();
    }

    /// `RM_VPN_NETNS_TEST=require` (CI's netlink-test job): a namespace test must run, never skip.
    pub(crate) fn netns_required() -> bool {
        std::env::var("RM_VPN_NETNS_TEST").is_ok_and(|m| m == "require")
    }

    /// Runs `body` in a network namespace of its own: the thread unshares it, so the host's routes are never
    /// touched and the test's links vanish with the thread, also when an assertion fails. Needs `CAP_SYS_ADMIN`;
    /// without it the test is skipped, unless [`netns_required`].
    pub(crate) fn in_network_namespace(name: &'static str, body: fn()) {
        let require = netns_required();
        let run = std::thread::spawn(move || {
            // SAFETY: plain syscall; CLONE_NEWNET moves only this thread into a new, empty namespace.
            if unsafe { libc::unshare(libc::CLONE_NEWNET) } != 0 {
                let e = std::io::Error::last_os_error();
                assert!(!require, "cannot create a network namespace: {e}");
                return eprintln!("SKIPPED {name} netlink test: no network namespace ({e})");
            }
            body();
        });
        if let Err(panic) = run.join() {
            std::panic::resume_unwind(panic);
        }
    }

    /// Adds and removes the full-tunnel routes in the kernel.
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
