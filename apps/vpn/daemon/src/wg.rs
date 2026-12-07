//! The WireGuard interface (DESIGN §3): `wg0`, its addresses and its MTU through rtnetlink. No `wg` or `wg-quick`
//! binary is used.

use std::ffi::CStr;
use std::net::IpAddr;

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

pub struct WireGuard {
    route: Socket,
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
    pub fn open() -> Result<WireGuard, NetlinkError> {
        let route = Socket::open(libc::NETLINK_ROUTE)?;
        Ok(WireGuard { route })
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
}

#[cfg(test)]
mod tests {
    use super::*;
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

    /// Printed when the network namespace test cannot run, so a skip is visible in the output.
    fn skip(reason: &str) {
        eprintln!("SKIPPED wireguard netlink test: {reason}");
    }

    /// Creates a real `wg0`, checks its MTU, adds addresses and brings it up. Runs only where it cannot touch the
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
        let mut wg = WireGuard::open().unwrap();
        // Never delete an existing wg0: one here means this is not an isolated namespace.
        assert_eq!(
            wg.link().unwrap(),
            None,
            "wg0 already exists; not running in an isolated netns?"
        );
        let link = match wg.create(1380) {
            Ok(link) => link,
            // "Unknown device type": the wireguard module is not loaded.
            Err(NetlinkError::Io { source, .. })
                if source.raw_os_error() == Some(libc::EOPNOTSUPP) && mode != "require" =>
            {
                return skip("wireguard module not loaded");
            }
            Err(e) => panic!("{e}"),
        };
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
