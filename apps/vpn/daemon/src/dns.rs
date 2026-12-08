//! Profile DNS on `wg0` through systemd-resolved's D-Bus API (DESIGN §8): the servers, the routing domain `~.` so
//! every lookup goes to them, and the DNS default route. `RevertLink` undoes all of it; no other link is changed.

use std::net::IpAddr;
use std::path::PathBuf;

use crate::dbus::{Bus, Call, DbusError, Reply, Writer, SYSTEM_BUS};

/// Answers to `RevertLink` that mean there is nothing to revert: resolved does not know the link (e.g. `wg0` was
/// deleted, which also drops its DNS), or resolved is not running. In the second case, resolved reloads the saved
/// settings only for links that still exist when it starts, and teardown deletes `wg0` right after.
const NOTHING_TO_REVERT: [&str; 3] = [
    "org.freedesktop.resolve1.NoSuchLink",
    "org.freedesktop.DBus.Error.ServiceUnknown",
    "org.freedesktop.DBus.Error.NameHasNoOwner",
];
/// `ResolveHostname` flags: unicast DNS only (`SD_RESOLVED_DNS`). The endpoint is a public name; LLMNR or mDNS on
/// the uplink would let any host on that network answer for it.
const RESOLVE_FLAGS: u64 = 1;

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
    /// A client for the bus at `socket`; tests point it at a path with no bus, so any contact fails.
    #[cfg(test)]
    pub(crate) fn at(socket: PathBuf) -> Self {
        Resolved { socket, bus: None }
    }

    fn call(
        &mut self,
        member: &str,
        signature: &str,
        body: impl FnOnce(&mut Writer),
    ) -> Result<Reply, DbusError> {
        let bus = match &mut self.bus {
            Some(bus) => bus,
            None => self.bus.insert(Bus::connect(&self.socket)?),
        };
        let call = Call {
            destination: "org.freedesktop.resolve1",
            path: "/org/freedesktop/resolve1",
            interface: "org.freedesktop.resolve1.Manager",
            member,
            // Only `RevertLink` can run without resolved, and then there is nothing to revert: don't start it.
            no_auto_start: member == "RevertLink",
        };
        let result = bus.call(&call, signature, body);
        // After an I/O error or a garbled message the stream position is unknown: start over next time.
        if matches!(result, Err(DbusError::Io { .. } | DbusError::Malformed(_))) {
            self.bus = None;
        }
        result
    }

    /// Sends all lookups on the system to `servers` through the link `ifindex`.
    pub fn set_link(&mut self, ifindex: u32, servers: &[IpAddr]) -> Result<(), DbusError> {
        let ifindex = check(ifindex, servers).map_err(DbusError::InvalidArgument)?;
        self.call("SetLinkDNS", "ia(iay)", |w| {
            w.i32(ifindex);
            w.array(8, |w| {
                for server in servers {
                    w.align(8);
                    match server {
                        IpAddr::V4(a) => {
                            w.i32(libc::AF_INET);
                            w.bytes(&a.octets());
                        }
                        IpAddr::V6(a) => {
                            w.i32(libc::AF_INET6);
                            w.bytes(&a.octets());
                        }
                    }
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
        .map(drop)
    }

    /// Drops everything set on the link. See [`NOTHING_TO_REVERT`] for the errors that count as done.
    pub fn revert(&mut self, ifindex: u32) -> Result<(), DbusError> {
        let ifindex = link(ifindex).map_err(DbusError::InvalidArgument)?;
        match self.call("RevertLink", "i", |w| w.i32(ifindex)).map(drop) {
            Err(DbusError::Remote { name, .. }) if NOTHING_TO_REVERT.contains(&name.as_str()) => {
                Ok(())
            }
            result => result,
        }
    }

    /// Looks up `name` on link `ifindex` only, the physical uplink (DESIGN §8): the tunnel's DNS is not asked, and
    /// the answer is the one that network gives. Returns at least one address, of either family in resolved's
    /// order: the caller picks one its uplink can reach.
    ///
    /// Known limits (DESIGN §8): resolved then uses only that link's servers, never the global ones, so a network
    /// manager that puts the DHCP servers in the global scope makes every lookup fail. While the kill switch is on,
    /// a server outside the local subnet matches its `blackhole` `/1` routes and the query is dropped. Either way
    /// the error is not fatal: the last known address stays in use. A lookup that outlasts the bus deadline is an
    /// `Io` timeout and reconnects the bus next time, because the stream may stop mid-message.
    pub fn resolve_hostname(&mut self, ifindex: u32, name: &str) -> Result<Vec<IpAddr>, DbusError> {
        let ifindex = link(ifindex).map_err(DbusError::InvalidArgument)?;
        let reply = self.call("ResolveHostname", "isit", |w| {
            w.i32(ifindex);
            w.str(name);
            w.i32(libc::AF_UNSPEC);
            w.u64(RESOLVE_FLAGS);
        })?;
        addresses(&reply)
    }
}

/// The `a(iiay)` addresses of a `ResolveHostname` reply; the canonical name and flags that follow are not needed.
fn addresses(reply: &Reply) -> Result<Vec<IpAddr>, DbusError> {
    if reply.signature != "a(iiay)st" {
        return Err(DbusError::Malformed(
            "unexpected ResolveHostname reply signature",
        ));
    }
    let mut entries = reply.reader().array(8)?;
    let mut out = Vec::new();
    while !entries.is_empty() {
        entries.align(8)?;
        entries.i32()?; // the link it was found on
        let family = entries.i32()?;
        let ip = match (family, entries.bytes()?) {
            (libc::AF_INET, &[a, b, c, d]) => IpAddr::from([a, b, c, d]),
            (libc::AF_INET6, bytes) if bytes.len() == 16 => {
                IpAddr::from(<[u8; 16]>::try_from(bytes).unwrap())
            }
            _ => return Err(DbusError::Malformed("address of the wrong family or size")),
        };
        out.push(ip);
    }
    // resolved answers a name without addresses with an error; an empty success would be a misread reply.
    match out.is_empty() {
        true => Err(DbusError::Malformed(
            "ResolveHostname reply without addresses",
        )),
        false => Ok(out),
    }
}

/// The arguments of [`Resolved::set_link`], checked before anything is sent (or journaled) and returned as the
/// D-Bus index. The error names the bad argument.
pub(crate) fn check(ifindex: u32, servers: &[IpAddr]) -> Result<i32, &'static str> {
    // `~.` and the default route on a link without servers would break every lookup.
    if servers.is_empty() {
        return Err("no DNS servers");
    }
    link(ifindex)
}

/// D-Bus takes the index as `int32`; the kernel's are positive `int`s, so 0 or a larger one is a bug, not a link.
fn link(ifindex: u32) -> Result<i32, &'static str> {
    i32::try_from(ifindex)
        .ok()
        .filter(|&i| i > 0)
        .ok_or("interface index")
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::dbus::tests::{error_reply, fake_bus, ok_reply, reply};
    use crate::dbus::Reader;
    use std::os::unix::net::UnixStream;

    pub(crate) fn resolved(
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

    /// The reply body resolved sends: `a(iiay)st` with the given `(family, address)` entries.
    pub(crate) fn addresses_body(entries: &[(i32, &[u8])]) -> Vec<u8> {
        let mut w = Writer::default();
        w.array(8, |w| {
            for (family, bytes) in entries {
                w.align(8);
                w.i32(3);
                w.i32(*family);
                w.bytes(bytes);
            }
        });
        w.str("vpn.example.org");
        w.u64(1);
        w.finish().unwrap()
    }

    #[test]
    fn resolve_hostname_asks_the_uplink_and_reads_the_addresses() {
        let (mut resolved, members) = resolved(|member, serial, body| {
            assert_eq!(member, "ResolveHostname");
            let mut r = Reader::new(body);
            assert_eq!(r.i32().unwrap(), 3, "the uplink's index");
            let name = r.str().unwrap();
            assert_eq!(r.i32().unwrap(), libc::AF_UNSPEC);
            assert_eq!(r.u64().unwrap(), RESOLVE_FLAGS);
            assert!(r.is_empty());
            match name {
                "vpn.example.org" => {
                    let v6 = [0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
                    let entries = [
                        (libc::AF_INET, &[198, 51, 100, 7][..]),
                        (libc::AF_INET6, &v6),
                    ];
                    reply(serial, None, "a(iiay)st", &addresses_body(&entries))
                }
                "short.example.org" => {
                    let entries = [(libc::AF_INET, &[198, 51, 100][..])];
                    reply(serial, None, "a(iiay)st", &addresses_body(&entries))
                }
                "empty.example.org" => reply(serial, None, "a(iiay)st", &addresses_body(&[])),
                "odd.example.org" => reply(serial, None, "s", &addresses_body(&[])[4..]),
                _ => error_reply(serial, "org.freedesktop.resolve1.NoSuchRR", "no such name"),
            }
        });
        let found = resolved.resolve_hostname(3, "vpn.example.org").unwrap();
        let want: [IpAddr; 2] = [
            "198.51.100.7".parse().unwrap(),
            "2001:db8::1".parse().unwrap(),
        ];
        assert_eq!(found, want);
        for name in ["short.example.org", "empty.example.org", "odd.example.org"] {
            let err = resolved.resolve_hostname(3, name).unwrap_err();
            assert!(matches!(err, DbusError::Malformed(_)), "{name}: {err}");
        }
        let err = resolved
            .resolve_hostname(3, "gone.example.org")
            .unwrap_err();
        assert!(matches!(&err, DbusError::Remote { name, .. } if name.ends_with("NoSuchRR")));
        let bad = resolved.resolve_hostname(0, "vpn.example.org");
        assert!(
            matches!(bad, Err(DbusError::InvalidArgument(_))),
            "nothing sent"
        );
        drop(resolved);
        assert_eq!(members().len(), 6, "Hello and five lookups");
    }
}
