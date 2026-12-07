//! Roaming (DESIGN §8): after the [watcher](crate::watch) reports a gateway or link change, the endpoint host route
//! follows the new uplink, and a hostname endpoint is looked up again through that uplink.
//!
//! The caller's event loop (T13) calls [`Watcher::set_tunnel`](crate::watch::Watcher::set_tunnel) with `wg0`'s
//! index as soon as `wg0` exists, so the tunnel's own events do not trigger a change. [`on_network_change`] can
//! block for the whole D-Bus deadline (10 s) in the lookup, so it runs on the watcher's thread, never on the IPC
//! control path. Any lookup error, an `Io` timeout included, only means "try again on the next change".

use std::fmt;
use std::net::{IpAddr, SocketAddr};

use rm_common::journal::Journal;

use crate::dbus::DbusError;
use crate::dns::Resolved;
use crate::keys::PublicKey;
use crate::netlink::NetlinkError;
use crate::route::Route;
use crate::teardown::{repoint_endpoint, EndpointRoutes, Error};
use crate::wg::WireGuard;

/// The hostname lookup; [`Resolved`] in the daemon, a fake in tests.
pub trait HostLookup {
    fn resolve(&mut self, ifindex: u32, name: &str) -> Result<Vec<IpAddr>, DbusError>;
}

impl HostLookup for Resolved {
    fn resolve(&mut self, ifindex: u32, name: &str) -> Result<Vec<IpAddr>, DbusError> {
        self.resolve_hostname(ifindex, name)
    }
}

/// Moves the WireGuard peer to a new address; [`WireGuard`] in the daemon, a fake in tests.
pub trait PeerEndpoint {
    fn set_endpoint(&mut self, peer: &PublicKey, endpoint: SocketAddr) -> Result<(), NetlinkError>;
}

impl PeerEndpoint for WireGuard {
    fn set_endpoint(&mut self, peer: &PublicKey, endpoint: SocketAddr) -> Result<(), NetlinkError> {
        WireGuard::set_endpoint(self, peer, endpoint)
    }
}

/// The endpoint while the tunnel is up.
#[derive(Debug)]
pub struct Endpoint {
    /// Set for a hostname endpoint, which is looked up again on every change.
    pub name: Option<String>,
    pub port: u16,
    /// The address WireGuard uses: for a hostname, the last one a lookup gave, kept until a new lookup succeeds.
    pub ip: IpAddr,
    /// The endpoint host route in place, kept up to date by [`repoint_endpoint`].
    pub route: Option<Route>,
}

/// Why a hostname lookup gave no new address. Not fatal: the last known address stays in use.
#[derive(Debug)]
pub enum LookupError {
    Dbus(DbusError),
    NoUsableAddress,
}

impl fmt::Display for LookupError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LookupError::Dbus(e) => write!(f, "endpoint lookup: {e}"),
            LookupError::NoUsableAddress => write!(f, "endpoint lookup: no usable address"),
        }
    }
}

impl std::error::Error for LookupError {}

#[derive(Debug, Default)]
pub struct Outcome {
    /// The kernel's routing table changed.
    pub route_changed: bool,
    /// The hostname lookup failed; the route was re-pointed for the last known address.
    pub lookup: Option<LookupError>,
}

/// Handles one gateway or link change. A hostname endpoint is looked up through the uplink first; a new address is
/// given to WireGuard before its route is re-pointed. If that re-pointing fails (no uplink yet), `endpoint.ip` is
/// already the new address, so the next change adds its route and replaces the old one.
pub fn on_network_change(
    journal: &mut Journal,
    routes: &mut impl EndpointRoutes,
    lookup: &mut impl HostLookup,
    wg: &mut impl PeerEndpoint,
    peer: &PublicKey,
    endpoint: &mut Endpoint,
    tunnel: u32,
) -> Result<Outcome, Error> {
    let mut outcome = Outcome::default();
    if let Some(name) = &endpoint.name {
        // The uplink for the current address is the one for any public address: the main table's default route.
        let uplink = routes.uplink(endpoint.ip, tunnel)?;
        let found = lookup.resolve(uplink.oif, name).map_err(LookupError::Dbus);
        match found.and_then(|found| pick(&found, endpoint.ip).ok_or(LookupError::NoUsableAddress))
        {
            Ok(ip) if ip != endpoint.ip => {
                wg.set_endpoint(peer, SocketAddr::new(ip, endpoint.port))?;
                endpoint.ip = ip;
            }
            Ok(_) => {}
            Err(e) => outcome.lookup = Some(e),
        }
    }
    outcome.route_changed =
        repoint_endpoint(journal, routes, &mut endpoint.route, endpoint.ip, tunnel)?;
    Ok(outcome)
}

/// The address to use from a lookup: the current one while the name still has it, so round-robin answers do not
/// move the tunnel on every change; else the first usable one of the current family, whose uplink is known, or of
/// the other family.
fn pick(found: &[IpAddr], current: IpAddr) -> Option<IpAddr> {
    if found.contains(&current) {
        return Some(current);
    }
    let mut candidates = found.iter().copied().filter(|&ip| usable(ip));
    let same_family = candidates
        .clone()
        .find(|ip| ip.is_ipv4() == current.is_ipv4());
    same_family.or_else(|| candidates.next())
}

/// A WireGuard peer address: not loopback, broadcast, multicast or unspecified, and not IPv6 link-local, which
/// would need a scope the endpoint route does not carry.
fn usable(ip: IpAddr) -> bool {
    let special = match ip {
        IpAddr::V4(v4) => v4.is_broadcast(),
        IpAddr::V6(v6) => v6.is_unicast_link_local(),
    };
    !special && !ip.is_loopback() && !ip.is_multicast() && !ip.is_unspecified()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::PrivateKey;
    use crate::route::{endpoint_route, Uplink};
    use crate::store::tests::TempDir;
    use crate::teardown::tests::{errno, Table};
    use crate::teardown::Change;
    use std::net::Ipv4Addr;

    const OLD: IpAddr = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7));
    const NEW: IpAddr = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 8));

    /// Answers each lookup with the next result and records the interface it was asked on.
    struct Lookups(Vec<Result<Vec<IpAddr>, DbusError>>, Vec<u32>);

    impl HostLookup for Lookups {
        fn resolve(&mut self, ifindex: u32, name: &str) -> Result<Vec<IpAddr>, DbusError> {
            assert_eq!(name, "vpn.example.org");
            self.1.push(ifindex);
            self.0.remove(0)
        }
    }

    /// The endpoints set, and whether setting one fails.
    #[derive(Default)]
    struct Peer(Vec<SocketAddr>, bool);

    impl PeerEndpoint for Peer {
        fn set_endpoint(
            &mut self,
            _: &PublicKey,
            endpoint: SocketAddr,
        ) -> Result<(), NetlinkError> {
            if self.1 {
                return Err(errno(libc::ENODEV));
            }
            self.0.push(endpoint);
            Ok(())
        }
    }

    #[test]
    fn a_new_address_moves_the_peer_and_its_route_and_a_failed_lookup_keeps_the_old_one() {
        let tmp = TempDir::new("roam");
        let mut journal = Journal::open(&tmp.0.join("journal")).unwrap();
        let uplink = Uplink {
            oif: 3,
            gateway: Some(Ipv4Addr::new(192, 0, 2, 1).into()),
        };
        let mut table = Table {
            uplink: Some(uplink),
            ..Table::default()
        };
        let not_found = DbusError::Remote {
            name: "org.freedesktop.resolve1.NoSuchRR".into(),
            message: String::new(),
        };
        let link_local = "fe80::1".parse().unwrap();
        let mut lookups = Lookups(
            vec![
                Ok(vec![link_local, "2001:db8::1".parse().unwrap(), NEW, OLD]),
                Err(not_found),
                Ok(vec![link_local]),
                Ok(vec!["2001:db8::1".parse().unwrap(), NEW]),
                Ok(vec![OLD]),
            ],
            Vec::new(),
        );
        let (mut peer, server) = (
            Peer::default(),
            PrivateKey::generate().unwrap().public_key(),
        );
        let mut endpoint = Endpoint {
            name: Some("vpn.example.org".into()),
            port: 51820,
            ip: OLD,
            route: None,
        };
        let mut change = |table: &mut Table, peer: &mut Peer, endpoint: &mut Endpoint| {
            on_network_change(
                &mut journal,
                table,
                &mut lookups,
                peer,
                &server,
                endpoint,
                9,
            )
        };
        // Still listed: kept, even after other addresses.
        let outcome = change(&mut table, &mut peer, &mut endpoint).unwrap();
        assert!(outcome.route_changed && outcome.lookup.is_none());
        assert_eq!(table.routes, [endpoint_route(OLD, uplink)]);
        // Failed lookups: the route is still re-pointed for the last known address.
        for _ in 0..2 {
            let outcome = change(&mut table, &mut peer, &mut endpoint).unwrap();
            assert!(!outcome.route_changed && outcome.lookup.is_some());
        }
        // A new address, the IPv4 one like the old: the peer and the route move to it.
        let outcome = change(&mut table, &mut peer, &mut endpoint).unwrap();
        assert!(outcome.route_changed && outcome.lookup.is_none());
        assert_eq!(peer.0, [SocketAddr::new(NEW, 51820)]);
        assert_eq!(
            (endpoint.ip, &table.routes[..]),
            (NEW, &[endpoint_route(NEW, uplink)][..])
        );
        // WireGuard refuses: nothing moves, the next change tries again.
        peer.1 = true;
        assert!(change(&mut table, &mut peer, &mut endpoint).is_err());
        assert_eq!(
            (endpoint.ip, &table.routes[..]),
            (NEW, &[endpoint_route(NEW, uplink)][..])
        );
        drop(change);
        assert_eq!(lookups.1, [3; 5], "always through the uplink");
        let journaled = journal.read_for_undo::<Change>().unwrap();
        assert_eq!(journaled.len(), 2, "each route once");
    }

    #[test]
    fn an_address_endpoint_is_only_re_pointed() {
        let tmp = TempDir::new("roam-ip");
        let mut journal = Journal::open(&tmp.0.join("journal")).unwrap();
        let mut table = Table::default();
        // An empty `Lookups` panics if asked.
        let (mut lookups, mut peer) = (Lookups(Vec::new(), Vec::new()), Peer::default());
        let server = PrivateKey::generate().unwrap().public_key();
        let mut endpoint = Endpoint {
            name: None,
            port: 51820,
            ip: OLD,
            route: None,
        };
        let mut change = |table: &mut Table| {
            let (lookups, peer) = (&mut lookups, &mut peer);
            on_network_change(
                &mut journal,
                table,
                lookups,
                peer,
                &server,
                &mut endpoint,
                9,
            )
        };
        assert!(change(&mut table).is_err(), "no uplink yet");
        table.uplink = Some(Uplink {
            oif: 3,
            gateway: None,
        });
        assert!(change(&mut table).unwrap().route_changed);
        drop(change);
        assert_eq!(table.routes.len(), 1);
        assert!(peer.0.is_empty());
    }

    #[test]
    fn pick_prefers_the_current_then_the_same_family() {
        let v6: IpAddr = "2001:db8::1".parse().unwrap();
        assert_eq!(pick(&[v6, NEW, OLD], OLD), Some(OLD));
        assert_eq!(pick(&[v6, NEW], OLD), Some(NEW));
        assert_eq!(pick(&[v6], OLD), Some(v6));
        let unusable = ["fe80::1", "127.0.0.1", "255.255.255.255", "224.0.0.1", "::"];
        let unusable: Vec<IpAddr> = unusable.iter().map(|s| s.parse().unwrap()).collect();
        assert_eq!(pick(&unusable, OLD), None);
    }
}
