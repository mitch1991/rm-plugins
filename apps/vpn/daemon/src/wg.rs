//! The WireGuard interface (DESIGN §3): `wg0`, its addresses and its MTU through rtnetlink. No `wg` or `wg-quick`
//! binary is used.

use std::ffi::CString;
use std::net::IpAddr;

use crate::netlink::{malformed, Message, NetlinkError, Socket};
use crate::profile::Cidr;

pub const IFNAME: &str = "wg0";

// rtnetlink, <linux/if_link.h> and <linux/if_addr.h>. `libc` lacks some of these on musl.
const IFLA_IFNAME: u16 = 3;
const IFLA_MTU: u16 = 4;
const IFLA_LINKINFO: u16 = 18;
const IFLA_INFO_KIND: u16 = 1;
const IFA_ADDRESS: u16 = 1;
const IFA_LOCAL: u16 = 2;
const ACK: u16 = libc::NLM_F_ACK as u16;

pub struct WireGuard {
    route: Socket,
}

fn ifinfomsg(index: i32, flags: u32, change: u32) -> [u8; 16] {
    let mut h = [0u8; 16]; // family AF_UNSPEC, type 0
    h[4..8].copy_from_slice(&index.to_ne_bytes());
    h[8..12].copy_from_slice(&flags.to_ne_bytes());
    h[12..16].copy_from_slice(&change.to_ne_bytes());
    h
}

fn ifname() -> Vec<u8> {
    CString::new(IFNAME).unwrap().into_bytes_with_nul()
}

/// The interface index of `wg0`, or `None` if it does not exist.
pub fn ifindex() -> Option<u32> {
    let name = CString::new(IFNAME).unwrap();
    // SAFETY: a valid NUL-terminated string.
    match unsafe { libc::if_nametoindex(name.as_ptr()) } {
        0 => None,
        i => Some(i),
    }
}

impl WireGuard {
    pub fn open() -> Result<WireGuard, NetlinkError> {
        let route = Socket::open(libc::NETLINK_ROUTE)?;
        Ok(WireGuard { route })
    }

    /// Creates `wg0` (down) with the given MTU. Fails if it already exists.
    pub fn create(&mut self, mtu: u16) -> Result<u32, NetlinkError> {
        let flags = ACK | (libc::NLM_F_CREATE | libc::NLM_F_EXCL) as u16;
        let mut msg = Message::new(libc::RTM_NEWLINK, flags, &ifinfomsg(0, 0, 0));
        msg.attr(IFLA_IFNAME, &ifname())
            .attr(IFLA_MTU, &u32::from(mtu).to_ne_bytes());
        msg.begin(IFLA_LINKINFO)
            .attr(IFLA_INFO_KIND, b"wireguard")
            .end();
        self.route.request("create wg0", &mut msg)?;
        ifindex().ok_or_else(|| malformed("create wg0", "interface missing after creation"))
    }

    /// Deletes `wg0`. `false` if it did not exist, so teardown can run more than once.
    pub fn delete(&mut self) -> Result<bool, NetlinkError> {
        let mut msg = Message::new(libc::RTM_DELLINK, ACK, &ifinfomsg(0, 0, 0));
        msg.attr(IFLA_IFNAME, &ifname());
        match self.route.request("delete wg0", &mut msg) {
            Ok(_) => Ok(true),
            Err(NetlinkError::Io { source, .. }) if source.raw_os_error() == Some(libc::ENODEV) => {
                Ok(false)
            }
            Err(e) => Err(e),
        }
    }

    pub fn add_address(&mut self, index: u32, cidr: Cidr) -> Result<(), NetlinkError> {
        // struct ifaddrmsg: family, prefix length, flags, scope (universe), index.
        let (family, ip) = match cidr.addr {
            IpAddr::V4(a) => (libc::AF_INET, a.octets().to_vec()),
            IpAddr::V6(a) => (libc::AF_INET6, a.octets().to_vec()),
        };
        let mut header = [family as u8, cidr.prefix, 0, 0, 0, 0, 0, 0];
        header[4..8].copy_from_slice(&index.to_ne_bytes());
        let flags = ACK | (libc::NLM_F_CREATE | libc::NLM_F_REPLACE) as u16;
        let mut msg = Message::new(libc::RTM_NEWADDR, flags, &header);
        msg.attr(IFA_LOCAL, &ip).attr(IFA_ADDRESS, &ip);
        self.route.request("add address", &mut msg).map(drop)
    }

    pub fn set_up(&mut self, index: u32) -> Result<(), NetlinkError> {
        let up = libc::IFF_UP as u32;
        let mut msg = Message::new(libc::RTM_NEWLINK, ACK, &ifinfomsg(index as i32, up, up));
        self.route.request("set wg0 up", &mut msg).map(drop)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The MTU of `wg0`, read back through the `SIOCGIFMTU` ioctl.
    fn mtu() -> i32 {
        let sock = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
        // SAFETY: a zeroed ifreq is valid; the name fits and stays NUL-terminated.
        let mut req: libc::ifreq = unsafe { std::mem::zeroed() };
        for (dst, src) in req.ifr_name.iter_mut().zip(IFNAME.bytes()) {
            *dst = src as libc::c_char;
        }
        let fd = std::os::fd::AsRawFd::as_raw_fd(&sock);
        // SAFETY: SIOCGIFMTU fills `ifru_mtu` of the ifreq passed.
        assert_eq!(unsafe { libc::ioctl(fd, libc::SIOCGIFMTU, &mut req) }, 0);
        unsafe { req.ifr_ifru.ifru_mtu }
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
        if mode.is_empty() {
            let exe = std::env::current_exe().unwrap();
            let status = std::process::Command::new("unshare")
                .args(["-rn", "--"])
                .arg(exe)
                .args([
                    "--exact",
                    "wg::tests::wireguard_in_network_namespace",
                    "--nocapture",
                ])
                .env("RM_VPN_NETNS_TEST", "1")
                .status();
            match status {
                Ok(s) if s.success() => {}
                // Exit code 1 from `unshare` itself means namespaces are not permitted; a failed test exits 101.
                Ok(s) if s.code() == Some(101) => panic!("network namespace test failed"),
                Ok(_) => skip("unshare -rn not permitted here"),
                Err(e) => skip(&format!("unshare not available: {e}")),
            }
            return;
        }
        let mut wg = WireGuard::open().unwrap();
        assert!(!wg.delete().unwrap());
        let index = match wg.create(1380) {
            Ok(index) => index,
            // "Unknown device type": the wireguard module is not loaded.
            Err(NetlinkError::Io { source, .. })
                if source.raw_os_error() == Some(libc::EOPNOTSUPP) && mode != "require" =>
            {
                return skip("wireguard module not loaded");
            }
            Err(e) => panic!("{e}"),
        };
        assert_eq!(mtu(), 1380);
        assert!(
            wg.create(1380).is_err(),
            "create must not reuse an existing wg0"
        );
        for cidr in ["10.8.0.2/24", "fd00:8::2/64"] {
            let (addr, prefix) = cidr.split_once('/').unwrap();
            wg.add_address(
                index,
                Cidr {
                    addr: addr.parse().unwrap(),
                    prefix: prefix.parse().unwrap(),
                },
            )
            .unwrap();
        }
        wg.set_up(index).unwrap();
        assert!(wg.delete().unwrap());
        assert_eq!(ifindex(), None);
    }
}
