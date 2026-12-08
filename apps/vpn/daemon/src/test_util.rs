//! Helpers for the netlink tests in a network namespace of their own, through raw rtnetlink (no `ip` binary),
//! and the in-memory fakes the `teardown` and `roam` tests share.

use std::ffi::CStr;
use std::io;
use std::net::IpAddr;

use zeroize::Zeroizing;

use crate::netlink::{Message, NetlinkError, Socket};
use crate::route::{Route, Uplink, METRIC};
use crate::teardown::EndpointRoutes;

// <linux/rtnetlink.h>
const RTA_DST: u16 = 1;
const RTA_OIF: u16 = 4;
const RTA_GATEWAY: u16 = 5;
const RTA_PRIORITY: u16 = 6;
const RTM_F_FIB_MATCH: u32 = 0x2000;

/// `RM_VPN_NETNS_TEST=require` (CI's netlink-test job): a namespace test must run, never skip.
pub(crate) fn netns_required() -> bool {
    std::env::var("RM_VPN_NETNS_TEST").is_ok_and(|m| m == "require")
}

/// Runs `body` in a network namespace of its own: the thread unshares it, so the host's routes are never touched
/// and the test's links vanish with the thread, also when an assertion fails. Needs `CAP_SYS_ADMIN`; without it the
/// test is skipped, unless [`netns_required`].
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

/// A dummy link that is up and has one IPv4 address.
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

/// Adds an IPv4 route of someone else, as DHCP would: protocol RTPROT_BOOT (3) instead of the daemon's, but the
/// same metric, so an add of the daemon's route with the same destination, device and gateway clashes with it.
pub(crate) fn add_foreign(sock: &mut Socket, dst: [u8; 4], prefix: u8, oif: u32, gw: [u8; 4]) {
    // struct rtmsg: AF_INET, dst_len, src_len, tos, main table, RTPROT_BOOT, universe scope, unicast, flags.
    let header = [2, prefix, 0, 0, 254, 3, 0, 1, 0, 0, 0, 0];
    let mut msg = Message::new(libc::RTM_NEWROUTE, libc::NLM_F_CREATE as u16, &header);
    msg.attr(RTA_DST, &dst)
        .attr(RTA_PRIORITY, &METRIC.to_ne_bytes())
        .attr(RTA_OIF, &oif.to_ne_bytes())
        .attr(RTA_GATEWAY, &gw);
    sock.request("add foreign route", &mut msg).unwrap();
}

/// The table entry the kernel uses for an IPv4 `dst`: its prefix length and protocol.
pub(crate) fn fib_match(sock: &mut Socket, dst: [u8; 4]) -> (u8, u8) {
    let reply = &fib_lookup(sock, dst).unwrap()[0];
    (reply[1], reply[5])
}

/// Whether an IPv4 `dst` falls into a blackhole route. The kernel answers no route for it: an output lookup that
/// matches a blackhole fails with `EINVAL` (its `fib_props` error), so [`fib_match`] cannot report one. A malformed
/// request is also `EINVAL`: callers follow it with a [`fib_match`] of the same `dst` once the blackhole is gone.
pub(crate) fn blackholed(sock: &mut Socket, dst: [u8; 4]) -> bool {
    match fib_lookup(sock, dst) {
        Err(NetlinkError::Io { source, .. }) => source.raw_os_error() == Some(libc::EINVAL),
        Err(e) => panic!("{e}"),
        Ok(_) => false,
    }
}

fn fib_lookup(sock: &mut Socket, dst: [u8; 4]) -> Result<Vec<Zeroizing<Vec<u8>>>, NetlinkError> {
    let mut header = [2, 32, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    header[8..12].copy_from_slice(&RTM_F_FIB_MATCH.to_ne_bytes());
    let mut msg = Message::new(libc::RTM_GETROUTE, 0, &header);
    msg.attr(RTA_DST, &dst);
    sock.request("fib match", &mut msg)
}

/// A routing table: the uplink per family (`None`: no route, as `Routes::uplink` reports it), the routes in
/// place, and route adds that fail with `EBUSY`: the in-memory `EndpointRoutes` fake for the `teardown` and `roam` tests.
#[derive(Default)]
pub(crate) struct Table {
    pub(crate) uplink: Option<Uplink>,
    pub(crate) uplink6: Option<Uplink>,
    pub(crate) routes: Vec<Route>,
    pub(crate) refuse: Vec<Route>,
}

pub(crate) fn errno(e: i32) -> NetlinkError {
    let source = io::Error::from_raw_os_error(e);
    NetlinkError::Io { op: "t", source }
}

impl EndpointRoutes for Table {
    fn uplink(&mut self, dst: IpAddr, _: u32) -> Result<Uplink, NetlinkError> {
        let uplink = [self.uplink, self.uplink6][usize::from(dst.is_ipv6())];
        let (op, reason) = ("t", "no route");
        uplink.ok_or(NetlinkError::Unexpected { op, reason })
    }
    fn add(&mut self, route: &Route) -> Result<(), NetlinkError> {
        match (self.refuse.contains(route), self.routes.contains(route)) {
            (true, _) => Err(errno(libc::EBUSY)),
            (_, true) => Err(errno(libc::EEXIST)),
            _ => {
                self.routes.push(*route);
                Ok(())
            }
        }
    }
    fn delete(&mut self, route: &Route) -> Result<bool, NetlinkError> {
        let before = self.routes.len();
        self.routes.retain(|r| r != route);
        Ok(self.routes.len() < before)
    }
}
