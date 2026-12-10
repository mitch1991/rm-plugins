//! Roaming (DESIGN §8): after the [watcher](crate::watch) reports a gateway or link change, the endpoint host route
//! follows the new uplink, and a hostname endpoint is looked up again through that uplink.
//!
//! The caller's event loop (T13) calls [`Watcher::set_tunnel`](crate::watch::Watcher::set_tunnel) with `wg0`'s
//! index as soon as `wg0` exists, so the tunnel's own events do not trigger a change. [`on_network_change`] can
//! block for the whole D-Bus deadline (10 s) in the lookup, so it runs on the watcher's thread, never on the IPC
//! control path. Any lookup error, an `Io` timeout included, only means "try again on the next change".

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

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

impl std::error::Error for LookupError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            LookupError::Dbus(e) => Some(e),
            LookupError::NoUsableAddress => None,
        }
    }
}

#[derive(Debug, Default)]
pub struct Outcome {
    /// The kernel's routing table changed.
    pub route_changed: bool,
    /// The hostname lookup failed or gave no routable address; the route was re-pointed for the last known one.
    pub lookup: Option<LookupError>,
}

/// Handles one gateway or link change. A hostname endpoint is looked up through the uplink first. A new address is
/// taken only if an uplink can reach it; WireGuard moves to it, then its route is re-pointed, and if that fails
/// WireGuard goes back to the old address, whose route is still in place.
///
/// An `Err` (no uplink at all, a refused route, WireGuard refusing) leaves `endpoint.ip` on the address WireGuard
/// uses. A stable network sends no further change, so the caller retries after a back-off rather than waiting for
/// the next event.
pub fn on_network_change(
    journal: &mut Journal,
    routes: &mut impl EndpointRoutes,
    lookup: &mut impl HostLookup,
    wg: &mut impl PeerEndpoint,
    peer: &PublicKey,
    endpoint: &mut Endpoint,
    tunnel: u32,
) -> Result<Outcome, Error> {
    let (mut outcome, mut ip) = (Outcome::default(), endpoint.ip);
    if let Some(name) = &endpoint.name {
        // Without an uplink for the current family (an IPv6 endpoint on IPv4-only Wi-Fi), the name is asked on the
        // other family's, so it can still move back.
        let other: IpAddr = match ip {
            IpAddr::V4(_) => Ipv6Addr::UNSPECIFIED.into(),
            IpAddr::V6(_) => Ipv4Addr::UNSPECIFIED.into(),
        };
        let oif = match routes.uplink(ip, tunnel) {
            Err(NetlinkError::Unexpected { .. }) => routes.uplink(other, tunnel)?.oif,
            uplink => uplink?.oif,
        };
        match lookup.resolve(oif, name).map_err(LookupError::Dbus) {
            Ok(found) => match pick(routes, &found, ip, tunnel)? {
                Some(new) => ip = new,
                None => outcome.lookup = Some(LookupError::NoUsableAddress),
            },
            Err(e) => outcome.lookup = Some(e),
        }
    }
    if ip != endpoint.ip {
        wg.set_endpoint(peer, SocketAddr::new(ip, endpoint.port))?;
    }
    match repoint_endpoint(journal, routes, &mut endpoint.route, ip, tunnel) {
        Ok(changed) => {
            (endpoint.ip, outcome.route_changed) = (ip, changed);
            Ok(outcome)
        }
        Err(e) if ip == endpoint.ip => Err(e),
        Err(e) => match wg.set_endpoint(peer, SocketAddr::new(endpoint.ip, endpoint.port)) {
            Ok(()) => Err(e),
            Err(back) => {
                // WireGuard stays on the new address: the retry re-points the route for it.
                endpoint.ip = ip;
                Err(back.into())
            }
        },
    }
}

/// The address to use from a lookup, the first one an uplink can reach in this order: the current one while the
/// name still has it, so round-robin answers do not move the tunnel on every change; then the current family; then
/// the other family. `None` keeps the last known address.
pub(crate) fn pick(
    routes: &mut impl EndpointRoutes,
    found: &[IpAddr],
    current: IpAddr,
    tunnel: u32,
) -> Result<Option<IpAddr>, NetlinkError> {
    // An IPv4-mapped IPv6 address is reached over IPv4, so its route must be an IPv4 one.
    let mut found: Vec<IpAddr> = found
        .iter()
        .map(|ip| ip.to_canonical())
        .filter(|&ip| usable(ip))
        .collect();
    found.sort_by_key(|&ip| (ip != current, ip.is_ipv4() != current.is_ipv4()));
    for ip in found {
        match routes.uplink(ip, tunnel) {
            Ok(_) => return Ok(Some(ip)),
            // No route outside the tunnel for this one (its family has no default route, for example).
            Err(NetlinkError::Unexpected { .. }) => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(None)
}

/// A WireGuard peer address: not loopback, broadcast, multicast, unspecified or link-local (which would need a
/// scope the endpoint route does not carry).
fn usable(ip: IpAddr) -> bool {
    let special = match ip {
        IpAddr::V4(v4) => v4.is_broadcast() || v4.is_link_local(),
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
    use crate::teardown::Change;
    use crate::test_util::{errno, Table};

    const OLD: IpAddr = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7));
    const NEW: IpAddr = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 8));
    const V6: IpAddr = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1));
    const WIFI: Uplink = Uplink {
        oif: 3,
        gateway: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))),
    };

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
        fn set_endpoint(&mut self, _: &PublicKey, to: SocketAddr) -> Result<(), NetlinkError> {
            if self.1 {
                return Err(errno(libc::ENODEV));
            }
            self.0.push(to);
            Ok(())
        }
    }

    fn named(ip: IpAddr) -> Endpoint {
        let name = Some("vpn.example.org".into());
        Endpoint {
            name,
            port: 51820,
            ip,
            route: None,
        }
    }

    fn at(ip: IpAddr) -> SocketAddr {
        SocketAddr::new(ip, 51820)
    }

    fn wifi() -> Table {
        Table {
            uplink: Some(WIFI),
            ..Table::default()
        }
    }

    fn state(endpoint: &Endpoint, table: &Table) -> (IpAddr, Vec<Route>) {
        (endpoint.ip, table.routes.clone())
    }

    /// Runs one change per lookup result; returns the outcomes and the interfaces asked on.
    fn run(
        dir: &str,
        table: &mut Table,
        peer: &mut Peer,
        endpoint: &mut Endpoint,
        lookups: Vec<Result<Vec<IpAddr>, DbusError>>,
    ) -> (Vec<Result<Outcome, Error>>, Vec<u32>) {
        let tmp = TempDir::new(dir);
        let mut journal = Journal::open(&tmp.0.join("journal")).unwrap();
        let server = PrivateKey::generate().unwrap().public_key();
        let (n, mut lookups) = (lookups.len(), Lookups(lookups, Vec::new()));
        let mut change = || {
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
        let outcomes = (0..n).map(|_| change()).collect();
        assert!(
            journal.read_for_undo::<Change>().unwrap().len() <= 2,
            "each route journaled once"
        );
        (outcomes, lookups.1)
    }

    #[test]
    fn a_new_address_moves_the_peer_and_its_route_and_a_failed_lookup_keeps_the_old_one() {
        let (mut table, mut peer, mut endpoint) = (wifi(), Peer::default(), named(OLD));
        let not_found = DbusError::Remote {
            name: "org.freedesktop.resolve1.NoSuchRR".into(),
            message: String::new(),
        };
        let link_local = "fe80::1".parse().unwrap();
        let lookups = vec![
            Ok(vec![link_local, V6, NEW, OLD]), // still listed: kept
            Err(not_found),
            Ok(vec![link_local]),
            Ok(vec![V6, NEW]), // the IPv4 one, like the old, and IPv6 has no uplink anyway
        ];
        let (outcomes, asked) = run("roam-1", &mut table, &mut peer, &mut endpoint, lookups);
        let flags: Vec<(bool, bool)> = outcomes
            .into_iter()
            .map(|o| o.map(|o| (o.route_changed, o.lookup.is_some())).unwrap())
            .collect();
        assert_eq!(
            flags,
            [(true, false), (false, true), (false, true), (true, false)]
        );
        assert_eq!(peer.0, [at(NEW)]);
        assert_eq!(
            state(&endpoint, &table),
            (NEW, vec![endpoint_route(NEW, WIFI)])
        );
        assert_eq!(asked, [3; 4], "always through the uplink");
    }

    #[test]
    fn wireguard_stays_where_its_route_is() {
        // WireGuard refuses: nothing moves.
        let (mut table, mut peer, mut endpoint) = (wifi(), Peer(Vec::new(), true), named(OLD));
        let lookups = vec![Ok(vec![OLD]), Ok(vec![NEW])];
        let (outcomes, _) = run("roam-2", &mut table, &mut peer, &mut endpoint, lookups);
        assert!(outcomes[1].is_err());
        assert_eq!(
            state(&endpoint, &table),
            (OLD, vec![endpoint_route(OLD, WIFI)])
        );
        // The new route is refused: WireGuard goes back to the old address, whose route is put back.
        (table.refuse, peer.1) = (vec![endpoint_route(NEW, WIFI)], false);
        let (outcomes, _) = run(
            "roam-3",
            &mut table,
            &mut peer,
            &mut endpoint,
            vec![Ok(vec![NEW])],
        );
        assert!(outcomes[0].is_err());
        assert_eq!(peer.0, [at(NEW), at(OLD)]);
        assert_eq!(
            state(&endpoint, &table),
            (OLD, vec![endpoint_route(OLD, WIFI)])
        );
    }

    #[test]
    fn an_endpoint_without_an_uplink_for_its_family_moves_back_to_one_with() {
        // IPv4-only Wi-Fi: the IPv6 endpoint's name is asked on the IPv4 uplink and moves to an IPv4 address.
        let (mut table, mut peer, mut endpoint) = (wifi(), Peer::default(), named(V6));
        let (outcomes, asked) = run(
            "roam-4",
            &mut table,
            &mut peer,
            &mut endpoint,
            vec![Ok(vec![V6, NEW])],
        );
        assert!(outcomes[0].as_ref().unwrap().route_changed);
        assert_eq!((asked, endpoint.ip, peer.0), (vec![3], NEW, vec![at(NEW)]));
        // Only IPv6 answers and there is no IPv6 uplink: the last address stays.
        let (outcomes, _) = run(
            "roam-5",
            &mut table,
            &mut Peer::default(),
            &mut endpoint,
            vec![Ok(vec![V6])],
        );
        assert!(matches!(
            outcomes[0].as_ref().unwrap().lookup,
            Some(LookupError::NoUsableAddress)
        ));
        assert_eq!(endpoint.ip, NEW);
    }

    #[test]
    fn an_address_endpoint_is_only_re_pointed() {
        let (mut table, mut peer, mut endpoint) = (Table::default(), Peer::default(), named(OLD));
        endpoint.name = None;
        // Lookup results that are never asked for.
        let lookups = || vec![Ok(vec![NEW])];
        let (outcomes, asked) = run("roam-6", &mut table, &mut peer, &mut endpoint, lookups());
        assert!(outcomes[0].is_err(), "no uplink yet");
        table.uplink = Some(WIFI);
        let (outcomes, _) = run("roam-7", &mut table, &mut peer, &mut endpoint, lookups());
        assert!(outcomes[0].as_ref().unwrap().route_changed);
        assert_eq!((asked, peer.0, table.routes.len()), (vec![], vec![], 1));
    }

    #[test]
    fn pick_prefers_the_current_then_the_same_family_among_routable_ones() {
        let mut table = Table {
            uplink6: Some(WIFI),
            ..wifi()
        };
        let mut pick = |found: &[IpAddr], current| pick(&mut table, found, current, 9).unwrap();
        assert_eq!(pick(&[V6, NEW, OLD], OLD), Some(OLD));
        assert_eq!(pick(&[V6, NEW], OLD), Some(NEW));
        assert_eq!(pick(&[V6], OLD), Some(V6));
        let mapped = "::ffff:198.51.100.8".parse().unwrap();
        assert_eq!(
            pick(&[mapped], V6),
            Some(NEW),
            "an IPv4-mapped address is IPv4"
        );
        let unusable = [
            "fe80::1",
            "169.254.1.1",
            "127.0.0.1",
            "255.255.255.255",
            "224.0.0.1",
            "::",
        ];
        let unusable: Vec<IpAddr> = unusable.iter().map(|s| s.parse().unwrap()).collect();
        assert_eq!(pick(&unusable, OLD), None);
    }
}
