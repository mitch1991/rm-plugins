//! Profile DNS on `wg0` through systemd-resolved's D-Bus API (DESIGN §8): the servers, the routing domain `~.` so
//! every lookup goes to them, and the DNS default route. `RevertLink` undoes all of it; no other link is changed.

use std::net::IpAddr;
use std::path::PathBuf;

use crate::dbus::{Bus, Call, DbusError, Writer, SYSTEM_BUS};

/// Answers to `RevertLink` that mean there is nothing to revert: resolved does not know the link (e.g. `wg0` was
/// deleted, which also drops its DNS), or resolved is not running. In the second case, resolved reloads the saved
/// settings only for links that still exist when it starts, and teardown deletes `wg0` right after.
const NOTHING_TO_REVERT: [&str; 3] = [
    "org.freedesktop.resolve1.NoSuchLink",
    "org.freedesktop.DBus.Error.ServiceUnknown",
    "org.freedesktop.DBus.Error.NameHasNoOwner",
];

pub struct Resolved {
    socket: PathBuf,
    bus: Option<Bus>,
}

/// Connects on first use, and again after a broken connection, so a restarted bus needs no daemon restart.
impl Default for Resolved {
    fn default() -> Self {
        let socket = SYSTEM_BUS.into();
        Resolved { socket, bus: None }
    }
}

impl Resolved {
    fn call(
        &mut self,
        member: &str,
        signature: &str,
        body: impl FnOnce(&mut Writer),
    ) -> Result<(), DbusError> {
        let bus = match &mut self.bus {
            Some(bus) => bus,
            None => self.bus.insert(Bus::connect(&self.socket)?),
        };
        let call = Call {
            destination: "org.freedesktop.resolve1",
            path: "/org/freedesktop/resolve1",
            interface: "org.freedesktop.resolve1.Manager",
            member,
        };
        let result = bus.call(&call, signature, body).map(drop);
        // After an I/O error or a garbled message the stream position is unknown: start over next time.
        if matches!(result, Err(DbusError::Io { .. } | DbusError::Malformed(_))) {
            self.bus = None;
        }
        result
    }

    /// Sends all lookups on the system to `servers` through the link `ifindex`.
    pub fn set_link(&mut self, ifindex: u32, servers: &[IpAddr]) -> Result<(), DbusError> {
        let ifindex = link(ifindex)?;
        // `~.` and the default route on a link without servers would break every lookup.
        if servers.is_empty() {
            return Err(DbusError::InvalidArgument("no DNS servers"));
        }
        self.call("SetLinkDNS", "ia(iay)", |w| {
            w.i32(ifindex);
            w.array(8, |w| {
                for server in servers {
                    let (family, octets) = match server {
                        IpAddr::V4(a) => (libc::AF_INET, a.octets().to_vec()),
                        IpAddr::V6(a) => (libc::AF_INET6, a.octets().to_vec()),
                    };
                    w.align(8);
                    w.i32(family);
                    w.bytes(&octets);
                }
            })
        })?;
        // `~.` is the root domain as a routing-only domain (not a search domain).
        self.call("SetLinkDomains", "ia(sb)", |w| {
            w.i32(ifindex);
            w.array(8, |w| {
                w.align(8);
                w.str(".");
                w.bool(true);
            })
        })?;
        self.call("SetLinkDefaultRoute", "ib", |w| {
            w.i32(ifindex);
            w.bool(true);
        })
    }

    /// Drops everything set on the link. See [`NOTHING_TO_REVERT`] for the errors that count as done.
    pub fn revert(&mut self, ifindex: u32) -> Result<(), DbusError> {
        let ifindex = link(ifindex)?;
        match self.call("RevertLink", "i", |w| w.i32(ifindex)) {
            Err(DbusError::Remote { name, .. }) if NOTHING_TO_REVERT.contains(&name.as_str()) => {
                Ok(())
            }
            result => result,
        }
    }
}

/// D-Bus takes the index as `int32`; the kernel's are positive `int`s, so 0 or a larger one is a bug, not a link.
fn link(ifindex: u32) -> Result<i32, DbusError> {
    i32::try_from(ifindex)
        .ok()
        .filter(|&i| i > 0)
        .ok_or(DbusError::InvalidArgument("interface index"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dbus::tests::{error_reply, fake_bus, ok_reply};
    use crate::dbus::Reader;
    use std::os::unix::net::UnixStream;

    fn resolved(
        answer: impl FnMut(&str, u32, &[u8]) -> Vec<u8> + Send + 'static,
    ) -> (Resolved, impl FnOnce() -> Vec<String>) {
        let (client, server) = UnixStream::pair().unwrap();
        let bus = fake_bus(server, answer);
        let resolved = Resolved {
            socket: PathBuf::new(),
            bus: Some(Bus::open(client).unwrap()),
        };
        (resolved, move || bus.join().unwrap())
    }

    #[test]
    fn set_link_sends_servers_routing_domain_and_default_route() {
        let (mut resolved, members) = resolved(|member, serial, body| {
            let mut r = Reader::new(body);
            assert_eq!(r.i32().unwrap(), 9);
            match member {
                "SetLinkDNS" => {
                    let mut servers = r.array(8).unwrap();
                    for (family, len) in [(libc::AF_INET, 4), (libc::AF_INET6, 16)] {
                        servers.align(8).unwrap();
                        assert_eq!(servers.i32().unwrap(), family);
                        assert_eq!(servers.bytes().unwrap().len(), len);
                    }
                    assert!(servers.is_empty());
                }
                "SetLinkDomains" => {
                    let mut domains = r.array(8).unwrap();
                    domains.align(8).unwrap();
                    assert_eq!(domains.str().unwrap(), ".");
                    assert!(domains.bool().unwrap());
                    assert!(domains.is_empty());
                }
                _ => assert!(r.bool().unwrap()),
            }
            assert!(r.is_empty());
            ok_reply(serial)
        });
        let servers = ["10.99.0.1".parse().unwrap(), "fd00::1".parse().unwrap()];
        resolved.set_link(9, &servers).unwrap();
        let empty = resolved.set_link(9, &[]);
        assert!(
            matches!(empty, Err(DbusError::InvalidArgument(_))),
            "nothing sent"
        );
        drop(resolved);
        let want = "Hello SetLinkDNS SetLinkDomains SetLinkDefaultRoute";
        assert_eq!(members().join(" "), want);
    }

    #[test]
    fn revert_accepts_an_unknown_link_and_reports_other_errors() {
        let (mut resolved, members) =
            resolved(|_, serial, body| match Reader::new(body).i32().unwrap() {
                9 => error_reply(serial, NOTHING_TO_REVERT[0], "Link 9 not known"),
                8 => error_reply(serial, NOTHING_TO_REVERT[1], "resolved is not running"),
                _ => error_reply(serial, "org.freedesktop.DBus.Error.AccessDenied", "denied"),
            });
        resolved.revert(9).unwrap();
        resolved.revert(8).unwrap();
        let err = resolved.revert(4).unwrap_err();
        assert!(matches!(&err, DbusError::Remote { name, .. } if name.ends_with("AccessDenied")));
        assert!(
            resolved.bus.is_some(),
            "a service error keeps the connection"
        );
        for bad in [0, u32::MAX] {
            let err = resolved.revert(bad);
            assert!(matches!(err, Err(DbusError::InvalidArgument(_))));
        }
        assert!(
            resolved.bus.is_some(),
            "a bad argument keeps the connection"
        );
        drop(resolved);
        assert_eq!(
            members().join(" "),
            "Hello RevertLink RevertLink RevertLink"
        );
    }
}
