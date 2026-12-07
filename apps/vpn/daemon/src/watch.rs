//! The rtnetlink watcher (DESIGN §8): wakes the daemon when a link or a main-table route changes, so it can
//! re-point the endpoint route and look up a hostname endpoint again. Event-driven: the kernel multicasts the
//! changes and the daemon sleeps in poll(2) until one arrives.

use std::io;
use std::mem;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd};

use crate::netlink::{attrs, malformed, messages, retry, NetlinkError};
use crate::route::{PROTOCOL, RTA_OIF, RTA_TABLE, RT_TABLE_MAIN};

const OP: &str = "watch links and routes";
// <linux/rtnetlink.h> multicast groups as `nl_groups` bits; `libc` lacks some of these on musl.
const RTMGRP_LINK: u32 = 0x1;
const RTMGRP_IPV4_ROUTE: u32 = 0x40;
const RTMGRP_IPV6_ROUTE: u32 = 0x400;
const RTM_NEWLINK: u16 = 16;
const RTM_DELLINK: u16 = 17;
const RTM_NEWROUTE: u16 = 24;
const RTM_DELROUTE: u16 = 25;
const IFINFOMSG_LEN: usize = 16;
const RTMSG_LEN: usize = 12;
const IFLA_WIRELESS: u16 = 11;
/// `rtm_flags` of an IPv6 cache entry (e.g. a learned path MTU), not a table change.
const RTM_F_CLONED: u32 = 0x200;
/// A link message with all its statistics fits easily; a larger one is not parsed but still counts as a change.
const RECV_BUF: usize = 32 * 1024;
/// Socket receive queue, as `ip monitor` sizes it: a roam or the `wg0` setup sends a burst of link and route events,
/// and an overrun, though handled, costs an extra wake-up. The kernel caps it at `rmem_max`.
const RECV_QUEUE: libc::c_int = 256 * 1024;

pub struct Watcher {
    fd: OwnedFd,
    buf: Vec<u8>,
    tunnel: Option<u32>,
}

impl Watcher {
    /// Subscribes to link, IPv4 route and IPv6 route changes. Needs no privileges.
    pub fn open() -> Result<Watcher, NetlinkError> {
        let io_err = |op| move |source| NetlinkError::Io { op, source };
        let flags = libc::SOCK_RAW | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK;
        // SAFETY: plain socket(2) call; the result is checked before it is owned.
        let fd = retry(|| unsafe {
            libc::socket(libc::AF_NETLINK, flags, libc::NETLINK_ROUTE) as isize
        })
        .map_err(io_err("socket"))?;
        // SAFETY: `fd` is a fresh descriptor that nothing else owns.
        let fd = unsafe { OwnedFd::from_raw_fd(fd as libc::c_int) };
        let queue = (&RECV_QUEUE as *const libc::c_int).cast();
        // SAFETY: `queue` points to a c_int.
        retry(|| unsafe {
            let len = mem::size_of::<libc::c_int>() as libc::socklen_t;
            libc::setsockopt(
                fd.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_RCVBUF,
                queue,
                len,
            ) as isize
        })
        .map_err(io_err("set receive queue"))?;
        // SAFETY: zeroed sockaddr_nl is a valid value.
        let mut addr: libc::sockaddr_nl = unsafe { mem::zeroed() };
        addr.nl_family = libc::AF_NETLINK as libc::sa_family_t;
        addr.nl_groups = RTMGRP_LINK | RTMGRP_IPV4_ROUTE | RTMGRP_IPV6_ROUTE;
        let (ptr, len) = (
            (&addr as *const libc::sockaddr_nl).cast(),
            mem::size_of_val(&addr),
        );
        // SAFETY: `ptr` points to a sockaddr_nl of `len` bytes.
        retry(|| unsafe { libc::bind(fd.as_raw_fd(), ptr, len as _) as isize })
            .map_err(io_err("subscribe"))?;
        Ok(Watcher {
            fd,
            buf: vec![0; RECV_BUF],
            tunnel: None,
        })
    }

    /// Ignores the events of the daemon's own `wg0` (index `tunnel`) from now on: its creation, MTU, state and
    /// routes do not move the endpoint's uplink, which is never `wg0`.
    pub fn set_tunnel(&mut self, tunnel: Option<u32>) {
        self.tunnel = tunnel;
    }

    /// Blocks until a relevant change arrives. Changes that arrive together come back as one.
    pub fn wait(&mut self) -> Result<(), NetlinkError> {
        loop {
            let mut poll = libc::pollfd {
                fd: self.fd.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: one valid pollfd.
            retry(|| unsafe { libc::poll(&mut poll, 1, -1) as isize })
                .map_err(|source| NetlinkError::Io { op: OP, source })?;
            if self.drain()? {
                return Ok(());
            }
        }
    }

    /// Reads every queued event without blocking and tells whether one is relevant, for a caller that polls
    /// [`Watcher::as_fd`] itself. Only a failing socket is an error; an event that cannot be read is a change.
    pub fn drain(&mut self) -> Result<bool, NetlinkError> {
        let mut changed = false;
        loop {
            // SAFETY: zeroed sockaddr_nl is a valid value; the buffers are valid for the lengths passed.
            let mut from: libc::sockaddr_nl = unsafe { mem::zeroed() };
            let addr = (&mut from as *mut libc::sockaddr_nl).cast();
            let (buf, cap) = (self.buf.as_mut_ptr().cast(), self.buf.len());
            let flags = libc::MSG_TRUNC | libc::MSG_DONTWAIT;
            let n = retry(|| unsafe {
                let mut from_len = mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t;
                libc::recvfrom(self.fd.as_raw_fd(), buf, cap, flags, addr, &mut from_len)
            });
            match n {
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(changed),
                // The receive queue overflowed and events were lost: assume one of them mattered.
                Err(e) if e.raw_os_error() == Some(libc::ENOBUFS) => changed = true,
                Err(source) => return Err(NetlinkError::Io { op: OP, source }),
                // Only the kernel (port 0) is trusted; another process may send to our port id.
                Ok(_) if from.nl_pid != 0 => {}
                // Truncated, or not understood: like a lost event, it may have mattered. Re-pointing is idempotent,
                // so a spurious change costs one pass, while a missed one would leave the endpoint route stale.
                Ok(n) if n > cap => changed = true,
                Ok(n) => changed |= relevant(&self.buf[..n], self.tunnel).unwrap_or(true),
            }
        }
    }
}

impl AsFd for Watcher {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.fd.as_fd()
    }
}

/// Whether a datagram of events can move the endpoint's uplink: any link change except wireless extension events
/// (scan results and the like, sent as `RTM_NEWLINK` with `IFLA_WIRELESS`), and any main-table route change except
/// the daemon's own. Without that last exception, every re-pointing would wake the watcher again, forever. Events
/// of the `tunnel` link and its routes do not count either.
pub(crate) fn relevant(datagram: &[u8], tunnel: Option<u32>) -> Result<bool, NetlinkError> {
    for (ty, _, payload) in messages(OP, datagram)? {
        let hit = match ty {
            RTM_NEWLINK | RTM_DELLINK => {
                let rest = payload
                    .get(IFINFOMSG_LEN..)
                    .ok_or_else(|| malformed(OP, "short link message"))?;
                let index = u32::from_ne_bytes(payload[4..8].try_into().unwrap());
                tunnel != Some(index) && !attrs(OP, rest)?.iter().any(|&(t, _)| t == IFLA_WIRELESS)
            }
            RTM_NEWROUTE | RTM_DELROUTE => route_changed(payload, tunnel)?,
            _ => false,
        };
        if hit {
            return Ok(true);
        }
    }
    Ok(false)
}

fn route_changed(payload: &[u8], tunnel: Option<u32>) -> Result<bool, NetlinkError> {
    let header = payload
        .get(..RTMSG_LEN)
        .ok_or_else(|| malformed(OP, "short route message"))?;
    let flags = u32::from_ne_bytes(header[8..12].try_into().unwrap());
    if header[5] == PROTOCOL || flags & RTM_F_CLONED != 0 {
        return Ok(false);
    }
    // Tables above 255 are only in `RTA_TABLE`; the header then says `RT_TABLE_UNSPEC`.
    let (mut table, mut oif) = (u32::from(header[4]), None);
    for (ty, v) in attrs(OP, &payload[RTMSG_LEN..])? {
        let u32_of = |v: &[u8]| {
            v.try_into()
                .map(u32::from_ne_bytes)
                .map_err(|_| malformed(OP, "route attribute has the wrong size"))
        };
        match ty {
            RTA_TABLE => table = u32_of(v)?,
            RTA_OIF => oif = Some(u32_of(v)?),
            _ => {}
        }
    }
    Ok(table == u32::from(RT_TABLE_MAIN) && (oif.is_none() || oif != tunnel))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::netlink::Message;

    /// One event as the kernel multicasts it: header, family header and attributes.
    fn event(ty: u16, family_header: &[u8], attrs: &[(u16, &[u8])]) -> Vec<u8> {
        let mut msg = Message::new(ty, 0, family_header);
        for (t, v) in attrs {
            msg.attr(*t, v);
        }
        msg.finish(0).to_vec()
    }

    fn route(protocol: u8, table: u8, flags: u32, attrs: &[(u16, &[u8])]) -> Vec<u8> {
        let mut header = [2, 0, 0, 0, table, protocol, 0, 1, 0, 0, 0, 0];
        header[8..12].copy_from_slice(&flags.to_ne_bytes());
        event(RTM_NEWROUTE, &header, attrs)
    }

    #[test]
    fn link_events_count_except_wireless_extensions() {
        let ifinfo = [0; IFINFOMSG_LEN];
        assert!(relevant(&event(RTM_NEWLINK, &ifinfo, &[(3, b"wlan0\0")]), None).unwrap());
        assert!(relevant(&event(RTM_DELLINK, &ifinfo, &[]), None).unwrap());
        let scan = event(
            RTM_NEWLINK,
            &ifinfo,
            &[(3, b"wlan0\0"), (IFLA_WIRELESS, &[0; 8])],
        );
        assert!(!relevant(&scan, None).unwrap());
        assert!(relevant(&event(RTM_NEWLINK, &[0; 8], &[]), None).is_err());
    }

    #[test]
    fn route_events_count_in_the_main_table_except_the_daemons_own() {
        let main = RT_TABLE_MAIN;
        assert!(
            relevant(&route(3, main, 0, &[]), None).unwrap(),
            "e.g. a new DHCP default route"
        );
        assert!(
            !relevant(&route(PROTOCOL, main, 0, &[]), None).unwrap(),
            "re-pointing must not loop"
        );
        assert!(
            !relevant(&route(2, 255, 0, &[]), None).unwrap(),
            "local table"
        );
        assert!(
            !relevant(&route(2, main, RTM_F_CLONED, &[]), None).unwrap(),
            "IPv6 cache"
        );
        let big_table = 1000u32.to_ne_bytes();
        assert!(!relevant(&route(3, 0, 0, &[(RTA_TABLE, &big_table)]), None).unwrap());
        let main_attr = u32::from(main).to_ne_bytes();
        assert!(relevant(&route(3, 0, 0, &[(RTA_TABLE, &main_attr)]), None).unwrap());
        assert!(relevant(&route(3, 0, 0, &[(RTA_TABLE, &[1])]), None).is_err());
        assert!(relevant(&event(RTM_DELROUTE, &[0; 8], &[]), None).is_err());
    }

    #[test]
    fn one_relevant_event_in_a_datagram_is_enough() {
        let mut datagram = route(PROTOCOL, RT_TABLE_MAIN, 0, &[]);
        datagram.extend(event(20, &[0; 8], &[])); // RTM_NEWADDR: not subscribed, ignored
        assert!(!relevant(&datagram, None).unwrap());
        datagram.extend(route(4, RT_TABLE_MAIN, 0, &[]));
        assert!(relevant(&datagram, None).unwrap());
    }

    #[test]
    fn the_tunnels_own_link_and_routes_do_not_count() {
        let mut ifinfo = [0; IFINFOMSG_LEN];
        ifinfo[4..8].copy_from_slice(&9u32.to_ne_bytes());
        let wg0 = event(RTM_NEWLINK, &ifinfo, &[]);
        assert!(!relevant(&wg0, Some(9)).unwrap());
        assert!(relevant(&wg0, Some(3)).unwrap());
        // E.g. the kernel's own `fe80::/64` on `wg0`.
        let on_wg0 = route(2, RT_TABLE_MAIN, 0, &[(RTA_OIF, &9u32.to_ne_bytes())]);
        assert!(!relevant(&on_wg0, Some(9)).unwrap());
        assert!(relevant(&on_wg0, None).unwrap());
        assert!(relevant(&route(2, RT_TABLE_MAIN, 0, &[]), Some(9)).unwrap());
    }

    /// Subscribing needs no privileges, so this runs everywhere; nothing has changed yet in a fresh socket.
    #[test]
    fn subscribes_and_drains_without_blocking() {
        let mut watcher = Watcher::open().unwrap();
        watcher.drain().unwrap();
    }
}
