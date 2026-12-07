//! Journaled network changes (DESIGN §8). Every change is written to [`rm_common::journal`] before it is applied,
//! and [`teardown`] undoes the journal newest first, also after a crash, so the tablet gets back exactly the
//! routes and links it had. The daemon only adds things (`wg0`, routes), so undoing means deleting them.

use std::fmt;
use std::path::Path;

use rm_common::journal::{self, read_for_undo, Journal};
use serde::{Deserialize, Serialize};

use crate::netlink::NetlinkError;
use crate::route::{Route, Routes};
use crate::wg::{Link, WireGuard};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum Change {
    /// The daemon created `wg0`.
    Link,
    Route(Route),
}

#[derive(Debug)]
pub enum Error {
    Journal(journal::Error),
    Netlink(NetlinkError),
    /// Some changes could not be undone. The journal is kept, so a later teardown tries them again.
    Undo {
        failed: usize,
        first: NetlinkError,
    },
}

impl From<journal::Error> for Error {
    fn from(e: journal::Error) -> Self {
        Error::Journal(e)
    }
}

impl From<NetlinkError> for Error {
    fn from(e: NetlinkError) -> Self {
        Error::Netlink(e)
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Journal(e) => write!(f, "{e}"),
            Error::Netlink(e) => write!(f, "{e}"),
            Error::Undo { failed, first } => {
                write!(f, "teardown: {failed} change(s) not undone, first: {first}")
            }
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Journal(e) => Some(e),
            Error::Netlink(e) | Error::Undo { first: e, .. } => Some(e),
        }
    }
}

/// Reverts one journaled change. Must treat "already gone" as success: teardown may run more than once.
pub trait Undo {
    fn undo(&mut self, change: &Change) -> Result<(), NetlinkError>;
}

/// The real system. `wg` is `None` when the `wireguard` module is not loaded; then no WireGuard `wg0` can exist.
pub struct System<'a> {
    pub wg: Option<&'a mut WireGuard>,
    pub routes: &'a mut Routes,
}

impl Undo for System<'_> {
    fn undo(&mut self, change: &Change) -> Result<(), NetlinkError> {
        match (change, self.wg.as_deref_mut()) {
            (Change::Link, Some(wg)) => wg.delete().map(drop),
            (Change::Link, None) => Ok(()),
            (Change::Route(route), _) => self.routes.delete(route).map(drop),
        }
    }
}

/// Creates `wg0` after journaling it. If creation fails half-way, teardown deletes what is there.
///
/// A `wg0` that already exists is refused before anything is recorded: teardown deletes the WireGuard `wg0` a
/// `Link` entry names, and one made by another tool must not be taken for the daemon's. Run [`teardown`] first on
/// start, so the daemon's own `wg0` from before a crash is gone by then.
pub fn create_link(journal: &mut Journal, wg: &mut WireGuard, mtu: u16) -> Result<Link, Error> {
    if wg.link()?.is_some() {
        return Err(Error::Netlink(NetlinkError::Unexpected {
            op: "create wg0",
            reason: "wg0 already exists and was not created by the daemon",
        }));
    }
    journal.record(&Change::Link)?;
    Ok(wg.create(mtu)?)
}

/// Adds the routes in order, each after its journal entry. On an error the caller runs [`teardown`]; an entry
/// whose add failed is harmless there, because a delete only matches a route with the daemon's protocol.
pub fn add_routes(journal: &mut Journal, routes: &mut Routes, plan: &[Route]) -> Result<(), Error> {
    for route in plan {
        journal.record(&Change::Route(*route))?;
        routes.add(route)?;
    }
    Ok(())
}

/// Undoes every journaled change, newest first. It keeps going after a failure, so as much as possible is
/// restored, and clears the journal only when everything was undone.
pub fn teardown(journal: &mut Journal, path: &Path, undo: &mut impl Undo) -> Result<(), Error> {
    let (mut failed, mut first) = (0, None);
    for change in read_for_undo::<Change>(path)? {
        if let Err(e) = undo.undo(&change) {
            failed += 1;
            first.get_or_insert(e);
        }
    }
    match first {
        None => Ok(journal.clear()?),
        Some(first) => Err(Error::Undo { failed, first }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::netlink::Socket;
    use crate::route::tests::{add_foreign, dummy, in_network_namespace, netns_required};
    use crate::route::{full_tunnel, Uplink};
    use crate::store::tests::TempDir;
    use std::io;
    use std::net::{IpAddr, Ipv4Addr};

    struct Fake {
        undone: Vec<Change>,
        fail: Option<Change>,
    }

    impl Undo for Fake {
        fn undo(&mut self, change: &Change) -> Result<(), NetlinkError> {
            if self.fail == Some(*change) {
                let source = io::Error::from_raw_os_error(libc::EBUSY);
                return Err(NetlinkError::Io { op: "t", source });
            }
            self.undone.push(*change);
            Ok(())
        }
    }

    const ENDPOINT: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 7);

    fn plan() -> Vec<Route> {
        let gateway = Some(Ipv4Addr::new(192, 0, 2, 1).into());
        full_tunnel(ENDPOINT.into(), Uplink { oif: 3, gateway }, 9, true)
    }

    #[test]
    fn teardown_undoes_newest_first_and_keeps_the_journal_on_failure() {
        let tmp = TempDir::new("teardown");
        let path = tmp.0.join("journal");
        let mut journal = Journal::open(&path).unwrap();
        journal.record(&Change::Link).unwrap();
        for route in plan() {
            journal.record(&Change::Route(route)).unwrap();
        }
        // A restarted daemon reads what the crashed one wrote.
        drop(journal);
        let mut journal = Journal::open(&path).unwrap();
        let mut fake = Fake {
            undone: vec![],
            fail: Some(Change::Route(plan()[0])),
        };
        let err = teardown(&mut journal, &path, &mut fake).unwrap_err();
        assert!(matches!(err, Error::Undo { failed: 1, .. }), "{err}");
        let mut want: Vec<_> = plan()[1..]
            .iter()
            .rev()
            .map(|r| Change::Route(*r))
            .collect();
        want.push(Change::Link);
        assert_eq!(fake.undone, want, "kept going after the failure");
        assert_eq!(read_for_undo::<Change>(&path).unwrap().len(), 6);

        fake.fail = None;
        fake.undone.clear();
        teardown(&mut journal, &path, &mut fake).unwrap();
        assert_eq!(fake.undone.len(), 6);
        assert!(read_for_undo::<Change>(&path).unwrap().is_empty());
    }

    #[test]
    fn journal_form_is_strict() {
        let json = serde_json::to_string(&Change::Route(plan()[3])).unwrap();
        assert_eq!(
            serde_json::from_str::<Change>(&json).unwrap(),
            Change::Route(plan()[3])
        );
        assert_eq!(serde_json::to_string(&Change::Link).unwrap(), r#""Link""#);
        assert!(serde_json::from_str::<Change>(r#""Dns""#).is_err());
    }

    /// Creates a real `wg0` and the full-tunnel routes through the journal, "crashes", and tears everything down
    /// from the journal, in a network namespace of its own. Then an add that clashes with someone else's route must
    /// leave that route alone on teardown. Needs `CAP_SYS_ADMIN` and the `wireguard` module (CI's netlink-test job).
    #[test]
    fn teardown_in_network_namespace() {
        in_network_namespace("teardown", teardown_in_this_namespace);
    }

    fn teardown_in_this_namespace() {
        let Ok(mut wg) = WireGuard::open() else {
            assert!(!netns_required(), "the wireguard module is not loaded");
            return eprintln!("SKIPPED teardown netlink test: the wireguard module is not loaded");
        };
        let mut sock = Socket::open(libc::NETLINK_ROUTE).unwrap();
        let up = dummy(&mut sock, c"up0", [192, 0, 2, 2], 24);
        add_foreign(&mut sock, [0, 0, 0, 0], 0, up, [192, 0, 2, 1]);
        let mut routes = Routes::open().unwrap();
        let wifi = routes.lookup(ENDPOINT.into(), None).unwrap();
        let tmp = TempDir::new("netns-teardown");
        let path = tmp.0.join("journal");
        let mut journal = Journal::open(&path).unwrap();

        let link = create_link(&mut journal, &mut wg, 1420).unwrap();
        wg.set_up(link.index).unwrap();
        let plan = full_tunnel(ENDPOINT.into(), wifi, link.index, false);
        add_routes(&mut journal, &mut routes, &plan).unwrap();
        let elsewhere = IpAddr::from(Ipv4Addr::new(203, 0, 113, 9));
        assert!(routes.lookup(elsewhere, None).is_err(), "routed into wg0");
        assert!(create_link(&mut journal, &mut wg, 1420).is_err());
        assert_eq!(read_for_undo::<Change>(&path).unwrap().len(), 6);

        drop(journal);
        let mut journal = Journal::open(&path).unwrap();
        let mut system = System {
            wg: Some(&mut wg),
            routes: &mut routes,
        };
        teardown(&mut journal, &path, &mut system).unwrap();
        assert_eq!(wg.link().unwrap(), None);
        assert_eq!(routes.lookup(elsewhere, None).unwrap(), wifi);
        assert!(read_for_undo::<Change>(&path).unwrap().is_empty());

        // Someone else's endpoint route with the same metric: the add fails, and teardown must keep their route.
        add_foreign(&mut sock, ENDPOINT.octets(), 32, up, [192, 0, 2, 254]);
        assert!(add_routes(&mut journal, &mut routes, &plan).is_err());
        let mut system = System {
            wg: None,
            routes: &mut routes,
        };
        teardown(&mut journal, &path, &mut system).unwrap();
        let kept = routes.lookup(ENDPOINT.into(), None).unwrap();
        assert_eq!(kept.gateway, Some(Ipv4Addr::new(192, 0, 2, 254).into()));
    }
}
