//! Journaled network changes (DESIGN §8). Every change is written to [`rm_common::journal`] before it is applied,
//! and [`teardown`] undoes the journal newest first, also after a crash, so the tablet gets back exactly the
//! routes, links and DNS it had. The daemon only adds things (`wg0`, routes, DNS on `wg0`), so undoing means deleting them.

use std::fmt;
use std::net::IpAddr;

use rm_common::journal::{self, Journal};
use serde::{Deserialize, Serialize};

use crate::dbus::DbusError;
use crate::dns::Resolved;
use crate::netlink::NetlinkError;
use crate::route::{endpoint_route, kill_switch, Route, Routes, Uplink};
use crate::wg::{Link, WireGuard};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum Change {
    /// The daemon created `wg0`.
    Link,
    /// The create after the `Link` entry before it found a `wg0` that someone else made in the meantime: that
    /// entry is void, and teardown leaves this `wg0` alone.
    LinkExisted,
    Route(Route),
    /// DNS set through systemd-resolved on `wg0`, which had this index. Indexes are reused (after a reboot this one
    /// may be `wlan0`), so teardown reverts it only while it is still `wg0`'s.
    Dns {
        ifindex: u32,
    },
    /// The user turned the kill switch off while the tunnel stayed up: the kill switch entries before it are void
    /// for [`recover`]. Nothing to undo.
    KillSwitchOff,
}

impl Change {
    /// For error messages: names the kind only, since a route holds the endpoint address.
    fn kind(&self) -> &'static str {
        match self {
            Change::Link | Change::LinkExisted => "wg0",
            Change::Route(_) => "route",
            Change::Dns { .. } => "DNS",
            Change::KillSwitchOff => "kill switch",
        }
    }
}

#[derive(Debug)]
pub enum Error {
    Journal(journal::Error),
    Netlink(NetlinkError),
    Dbus(DbusError),
    /// A caller passed something that cannot be applied (it names what); nothing was journaled.
    InvalidArgument(&'static str),
    /// `wg0` exists and was not created by the daemon; it is left alone and nothing was recorded for it.
    LinkExists,
    /// These changes (newest first, never empty) could not be undone. The journal is kept, so a later teardown
    /// tries them again.
    Undo(Vec<(Change, UndoError)>),
}

/// Why one change could not be undone.
#[derive(Debug)]
pub enum UndoError {
    Netlink(NetlinkError),
    Dbus(DbusError),
}

impl From<NetlinkError> for UndoError {
    fn from(e: NetlinkError) -> Self {
        UndoError::Netlink(e)
    }
}

impl From<DbusError> for UndoError {
    fn from(e: DbusError) -> Self {
        UndoError::Dbus(e)
    }
}

impl fmt::Display for UndoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            UndoError::Netlink(e) => write!(f, "{e}"),
            UndoError::Dbus(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for UndoError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            UndoError::Netlink(e) => Some(e),
            UndoError::Dbus(e) => Some(e),
        }
    }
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

impl From<DbusError> for Error {
    fn from(e: DbusError) -> Self {
        Error::Dbus(e)
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Journal(e) => write!(f, "{e}"),
            Error::Netlink(e) => write!(f, "{e}"),
            Error::Dbus(e) => write!(f, "{e}"),
            Error::InvalidArgument(what) => write!(f, "invalid argument: {what}"),
            Error::LinkExists => write!(f, "wg0 already exists and was not created by the VPN"),
            Error::Undo(failed) => {
                write!(f, "teardown: {} change(s) not undone", failed.len())?;
                failed
                    .iter()
                    .try_for_each(|(c, e)| write!(f, "; {}: {e}", c.kind()))
            }
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Journal(e) => Some(e),
            Error::Netlink(e) => Some(e),
            Error::Dbus(e) => Some(e),
            Error::InvalidArgument(_) | Error::LinkExists => None,
            Error::Undo(failed) => failed.first().map(|(_, e)| e as _),
        }
    }
}

/// Reverts one journaled change. Must treat "already gone" as success: teardown may run more than once.
pub trait Undo {
    fn undo(&mut self, change: &Change) -> Result<(), UndoError>;
    /// Adds a route [`recover`] keeps; one that is already there counts as added.
    fn add_route(&mut self, route: &Route) -> Result<(), NetlinkError>;
}

/// The real system. `wg` is `None` when the `wireguard` module is not loaded; then no WireGuard `wg0` can exist.
pub struct System<'a> {
    pub wg: Option<&'a mut WireGuard>,
    pub routes: &'a mut Routes,
    pub resolved: &'a mut Resolved,
}

impl Undo for System<'_> {
    fn undo(&mut self, change: &Change) -> Result<(), UndoError> {
        match (change, self.wg.as_deref_mut()) {
            (Change::Link, Some(wg)) => Ok(wg.delete().map(drop)?),
            (Change::Link | Change::LinkExisted, _) => Ok(()),
            (Change::Route(route), _) => Ok(self.routes.delete(route).map(drop)?),
            // Without that `wg0` its DNS is gone too: deleting a link drops resolved's settings for it.
            (Change::Dns { ifindex }, Some(wg)) => match wg.link()? {
                Some(link) if link.index == *ifindex && link.wireguard => {
                    Ok(self.resolved.revert(*ifindex)?)
                }
                _ => Ok(()),
            },
            (Change::Dns { .. }, None) | (Change::KillSwitchOff, _) => Ok(()),
        }
    }

    fn add_route(&mut self, route: &Route) -> Result<(), NetlinkError> {
        match self.routes.add(route) {
            Err(e) if exists(&e) => Ok(()),
            added => added,
        }
    }
}

fn exists(e: &NetlinkError) -> bool {
    matches!(e, NetlinkError::Io { source, .. } if source.raw_os_error() == Some(libc::EEXIST))
}

/// Creates `wg0` after journaling it. If creation fails half-way, teardown deletes what is there.
///
/// Teardown deletes the WireGuard `wg0` a `Link` entry names, so one made by another tool must never be taken for
/// the daemon's: an existing `wg0` is refused before anything is recorded, and one that appears between that check
/// and the create (`EEXIST`) voids the entry with [`Change::LinkExisted`]. Run [`teardown`] first on start, so the
/// daemon's own `wg0` from before a crash is gone by then.
pub fn create_link(journal: &mut Journal, wg: &mut WireGuard, mtu: u16) -> Result<Link, Error> {
    if wg.link()?.is_some() {
        return Err(Error::LinkExists);
    }
    journal.record(&Change::Link)?;
    match wg.create(mtu) {
        Err(e) if exists(&e) => {
            // If even this record fails, the journal error is returned and the `Link` entry stays: the daemon then
            // stops, as with any journal failure, before a teardown could act on it.
            journal.record(&Change::LinkExisted)?;
            Err(Error::LinkExists)
        }
        created => Ok(created?),
    }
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

/// The route operations [`repoint_endpoint`] needs; [`Routes`] in the daemon, a fake in tests.
pub trait EndpointRoutes {
    fn uplink(&mut self, dst: IpAddr, tunnel: u32) -> Result<Uplink, NetlinkError>;
    fn add(&mut self, route: &Route) -> Result<(), NetlinkError>;
    fn delete(&mut self, route: &Route) -> Result<bool, NetlinkError>;
}

impl EndpointRoutes for Routes {
    fn uplink(&mut self, dst: IpAddr, tunnel: u32) -> Result<Uplink, NetlinkError> {
        Routes::uplink(self, dst, tunnel)
    }
    fn add(&mut self, route: &Route) -> Result<(), NetlinkError> {
        Routes::add(self, route)
    }
    fn delete(&mut self, route: &Route) -> Result<bool, NetlinkError> {
        Routes::delete(self, route)
    }
}

/// Re-points the endpoint host route after a gateway or link change, or at a new `endpoint` address after a
/// hostname lookup (DESIGN §8). `current` is the endpoint route the daemon put in place and is kept up to date.
/// Returns whether the kernel's table changed. On any error the old route is still in place (or put back), except
/// when the kernel itself dropped it, e.g. with Wi-Fi gone and no new uplink yet.
///
/// An unchanged route is added again anyway: IPv4 flushes it when its link goes down, so after the same network
/// comes back it may be missing; `EEXIST` means it is there. A changed one replaces the old route, which is deleted
/// first, because the kernel takes a route with the same destination and metric for the same one (`EEXIST`). In
/// that short gap endpoint packets go into `wg0` (which drops them) or the kill switch, never past the tunnel.
/// Each distinct route is journaled once, so roaming between a few networks does not grow the journal without
/// bound; an entry for a route that is already gone is harmless on teardown.
pub fn repoint_endpoint(
    journal: &mut Journal,
    routes: &mut impl EndpointRoutes,
    current: &mut Option<Route>,
    endpoint: IpAddr,
    tunnel: u32,
) -> Result<bool, Error> {
    let new = endpoint_route(endpoint, routes.uplink(endpoint, tunnel)?);
    if *current == Some(new) {
        return match routes.add(&new) {
            Ok(()) => Ok(true),
            Err(e) if exists(&e) => Ok(false),
            Err(e) => Err(e.into()),
        };
    }
    if !journal
        .read_for_undo::<Change>()?
        .contains(&Change::Route(new))
    {
        journal.record(&Change::Route(new))?;
    }
    if let Some(old) = current {
        routes.delete(old)?;
    }
    match routes.add(&new) {
        Ok(()) => {
            *current = Some(new);
            Ok(true)
        }
        Err(e) => {
            // Put the old route back. If even that fails, there is none: the next re-point adds one again.
            if let Some(old) = current {
                if routes.add(old).is_err_and(|e| !exists(&e)) {
                    *current = None;
                }
            }
            Err(e.into())
        }
    }
}

/// The DNS operation [`set_dns`] needs; [`Resolved`] in the daemon, a fake in tests.
pub trait LinkDns {
    fn set_link(&mut self, ifindex: u32, servers: &[IpAddr]) -> Result<(), DbusError>;
}

impl LinkDns for Resolved {
    fn set_link(&mut self, ifindex: u32, servers: &[IpAddr]) -> Result<(), DbusError> {
        Resolved::set_link(self, ifindex, servers)
    }
}

/// Adds the kill switch routes after journaling them. Routes journaled before (turned off and on while up) are not
/// recorded again, except the first: one entry newer than `KillSwitchOff` tells [`recover`] it is on.
pub fn add_kill_switch(
    journal: &mut Journal,
    routes: &mut impl EndpointRoutes,
) -> Result<(), Error> {
    let entries = journal.read_for_undo::<Change>()?;
    for (i, route) in kill_switch().iter().enumerate() {
        if i == 0 || !entries.contains(&Change::Route(*route)) {
            journal.record(&Change::Route(*route))?;
        }
        routes.add(route)?;
    }
    Ok(())
}

/// Takes the kill switch away while the tunnel stays up. The marker is recorded first, so [`recover`] after a crash
/// never brings back a kill switch the user turned off. Its route entries stay: deleting a gone route is harmless.
pub fn remove_kill_switch(
    journal: &mut Journal,
    routes: &mut impl EndpointRoutes,
) -> Result<(), Error> {
    journal.record(&Change::KillSwitchOff)?;
    for route in kill_switch() {
        routes.delete(&route)?;
    }
    Ok(())
}

/// Points all DNS lookups at the profile's `servers` through `wg0` (`ifindex`), after journaling it. On an error
/// the caller runs [`teardown`], which reverts the link whether or not resolved took part of it. Setting it again
/// (after a resume) adds no second entry while one for this index is journaled.
pub fn set_dns(
    journal: &mut Journal,
    resolved: &mut impl LinkDns,
    ifindex: u32,
    servers: &[IpAddr],
) -> Result<(), Error> {
    // Checked before journaling, so a call that cannot apply leaves no entry.
    crate::dns::check(ifindex, servers).map_err(Error::InvalidArgument)?;
    let entry = Change::Dns { ifindex };
    if !journal.read_for_undo::<Change>()?.contains(&entry) {
        journal.record(&entry)?;
    }
    Ok(resolved.set_link(ifindex, servers)?)
}

/// Undoes every journaled change, newest first. It keeps going after a failure, so as much as possible is
/// restored, and clears the journal only when everything was undone.
pub fn teardown(journal: &mut Journal, undo: &mut impl Undo) -> Result<(), Error> {
    match undo_all(journal.read_for_undo::<Change>()?, undo) {
        failed if failed.is_empty() => Ok(journal.clear()?),
        failed => Err(Error::Undo(failed)),
    }
}

/// Start-up (DESIGN §7a, §8). The journal lives on `/run`, so entries at start mean an earlier daemon died in this
/// boot: a reboot drops the journal together with every change it describes. The VPN is then off, so everything is
/// undone except the kill switch, which only the user removes (turning the VPN off, or `rm-vpn down`): until then
/// traffic keeps going into its blackhole rather than past the tunnel.
///
/// The returned state always matches the kernel, also after a crash half-way through adding the kill switch or
/// half-way through this function (between clearing the journal and recording the kill switch again):
/// - any kill switch entry: all of its routes are recorded and added again, so a partial one is completed;
/// - none: its routes are deleted anyway, so an orphan left in that gap neither blocks traffic while the VPN is
///   reported off nor makes the next connect fail with `EEXIST`. A delete only matches the daemon's protocol.
///
/// Returns whether the kill switch is in place. On an undo failure the journal is kept whole, as with [`teardown`].
pub fn recover(journal: &mut Journal, undo: &mut impl Undo) -> Result<bool, Error> {
    let entries = journal.read_for_undo::<Change>()?;
    let kill = kill_switch().map(Change::Route);
    let held = kill_switch_held(&entries);
    let rest = entries.into_iter().filter(|c| !kill.contains(c));
    let failed = match held {
        true => undo_all(rest, undo),
        false => undo_all(rest.chain(kill), undo),
    };
    if !failed.is_empty() {
        return Err(Error::Undo(failed));
    }
    journal.clear()?;
    if held {
        for route in kill_switch() {
            journal.record(&Change::Route(route))?;
            undo.add_route(&route)?;
        }
    }
    Ok(held)
}

/// Whether journal `entries` (newest first, as `read_for_undo` returns them) leave the kill switch on: the newer of
/// any of its routes and a `KillSwitchOff` marker decides.
pub(crate) fn kill_switch_held(entries: &[Change]) -> bool {
    let kill = kill_switch().map(Change::Route);
    entries
        .iter()
        .find(|c| kill.contains(c) || **c == Change::KillSwitchOff)
        .is_some_and(|c| *c != Change::KillSwitchOff)
}

/// Undoes `changes` (newest first) and returns those that failed.
fn undo_all(
    changes: impl IntoIterator<Item = Change>,
    undo: &mut impl Undo,
) -> Vec<(Change, UndoError)> {
    let mut failed: Vec<(Change, UndoError)> = Vec::new();
    let mut void_link = false;
    for change in changes {
        let skip = match change {
            Change::LinkExisted => {
                void_link = true;
                true
            }
            // Newest first, so the void marker comes right before the `Link` entry it cancels.
            Change::Link => std::mem::take(&mut void_link),
            Change::Route(_) | Change::Dns { .. } => false,
            Change::KillSwitchOff => true,
        };
        if skip {
            continue;
        }
        match undo.undo(&change) {
            // Deleting `wg0` drops resolved's settings for it, so a DNS revert that failed before (no bus, a
            // timeout) is done now and must not keep the journal and block the next connect.
            Ok(()) if change == Change::Link => {
                failed.retain(|(c, _)| !matches!(c, Change::Dns { .. }))
            }
            Ok(()) => {}
            Err(e) => failed.push((change, e)),
        }
    }
    failed
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::netlink::Socket;
    use crate::route::{full_tunnel, kill_switch, Uplink, PROTOCOL};
    use crate::store::tests::TempDir;
    use crate::test_util::{
        add_foreign, dummy, fib_match, in_network_namespace, netns_required, Table,
    };
    use std::io;
    use std::net::{IpAddr, Ipv4Addr};

    #[derive(Default)]
    struct Fake {
        undone: Vec<Change>,
        fail: Vec<Change>,
        added: Vec<Route>,
    }

    impl Undo for Fake {
        fn undo(&mut self, change: &Change) -> Result<(), UndoError> {
            if self.fail.contains(change) {
                let source = io::Error::from_raw_os_error(libc::EBUSY);
                return Err(NetlinkError::Io { op: "t", source }.into());
            }
            self.undone.push(*change);
            Ok(())
        }

        fn add_route(&mut self, route: &Route) -> Result<(), NetlinkError> {
            self.added.push(*route);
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
        journal.record(&Change::Dns { ifindex: 9 }).unwrap();
        // A restarted daemon reads what the crashed one wrote.
        drop(journal);
        let mut journal = Journal::open(&path).unwrap();
        let fail = vec![Change::Route(plan()[0]), Change::Link];
        let mut fake = Fake {
            fail: fail.clone(),
            ..Fake::default()
        };
        let err = teardown(&mut journal, &mut fake).unwrap_err();
        // Every failure, newest first, named by kind only: a route would show the endpoint address.
        let shown = err.to_string();
        let e = format!("netlink: t: {}", io::Error::from_raw_os_error(libc::EBUSY));
        assert!(shown.ends_with(&format!("2 change(s) not undone; route: {e}; wg0: {e}")));
        let Error::Undo(failed) = err else { panic!() };
        assert_eq!(failed.iter().map(|f| f.0).collect::<Vec<_>>(), fail);
        let routes = [plan()[4], plan()[3], plan()[2], plan()[1]].map(Change::Route);
        let want = [&[Change::Dns { ifindex: 9 }][..], &routes].concat();
        assert_eq!(fake.undone, want, "kept going after a failure");
        assert_eq!(journal.read_for_undo::<Change>().unwrap().len(), 7);

        fake.fail.clear();
        fake.undone.clear();
        teardown(&mut journal, &mut fake).unwrap();
        assert_eq!(fake.undone.len(), 7);
        assert!(journal.read_for_undo::<Change>().unwrap().is_empty());
    }

    #[test]
    fn a_failed_dns_revert_is_done_once_wg0_is_deleted() {
        let tmp = TempDir::new("teardown-dns");
        let mut journal = Journal::open(&tmp.0.join("journal")).unwrap();
        // A call that cannot apply leaves no entry (and never reaches the bus, which does not exist here).
        let mut resolved = Resolved::at(tmp.0.join("no-bus"));
        let server = [IpAddr::from([10, 99, 0, 1])];
        for (ifindex, servers) in [(9, &[][..]), (0, &server[..])] {
            let err = set_dns(&mut journal, &mut resolved, ifindex, servers).unwrap_err();
            assert!(matches!(err, Error::InvalidArgument(_)), "{err:?}");
        }
        assert!(journal.read_for_undo::<Change>().unwrap().is_empty());

        journal.record(&Change::Link).unwrap();
        journal.record(&Change::Dns { ifindex: 9 }).unwrap();
        let mut fake = Fake {
            fail: vec![Change::Dns { ifindex: 9 }],
            ..Fake::default()
        };
        teardown(&mut journal, &mut fake).unwrap();
        assert_eq!(fake.undone, [Change::Link]);
        assert!(journal.read_for_undo::<Change>().unwrap().is_empty());
    }

    #[test]
    fn repoint_keeps_an_endpoint_route_in_place() {
        let tmp = TempDir::new("repoint");
        let mut journal = Journal::open(&tmp.0.join("journal")).unwrap();
        let via = |oif| Uplink {
            oif,
            gateway: Some(Ipv4Addr::new(192, 0, 2, 1).into()),
        };
        let route = |oif| endpoint_route(ENDPOINT.into(), via(oif));
        let mut table = Table {
            uplink: Some(via(3)),
            ..Table::default()
        };
        let mut current = None;
        let mut repoint = |table: &mut Table, current: &mut Option<Route>| {
            repoint_endpoint(&mut journal, table, current, ENDPOINT.into(), 9)
        };
        assert!(repoint(&mut table, &mut current).unwrap());
        assert!(!repoint(&mut table, &mut current).unwrap(), "already there");
        // The kernel flushed it with its link; the same uplink is back.
        table.routes.clear();
        assert!(repoint(&mut table, &mut current).unwrap());
        assert_eq!(table.routes, [route(3)]);

        // No uplink, or the new route cannot be added: the old route stays in place.
        table.uplink = None;
        assert!(repoint(&mut table, &mut current).is_err());
        (table.uplink, table.refuse) = (Some(via(4)), vec![route(4)]);
        assert!(repoint(&mut table, &mut current).is_err());
        assert_eq!(
            (table.routes.clone(), current),
            (vec![route(3)], Some(route(3)))
        );

        table.refuse.clear();
        assert!(repoint(&mut table, &mut current).unwrap());
        table.uplink = Some(via(3));
        assert!(repoint(&mut table, &mut current).unwrap());
        assert_eq!(
            (table.routes.clone(), current),
            (vec![route(3)], Some(route(3)))
        );
        drop(repoint);
        // Roaming back and forth journals each distinct route once.
        let journaled = journal.read_for_undo::<Change>().unwrap();
        assert_eq!(
            journaled,
            [Change::Route(route(4)), Change::Route(route(3))]
        );
    }

    #[test]
    fn a_link_entry_voided_by_link_existed_is_not_undone() {
        let tmp = TempDir::new("teardown-void");
        let mut journal = Journal::open(&tmp.0.join("journal")).unwrap();
        // An older session's wg0 (still to delete), then a create that lost the race to another tool.
        for change in [Change::Link, Change::Link, Change::LinkExisted] {
            journal.record(&change).unwrap();
        }
        let mut fake = Fake::default();
        teardown(&mut journal, &mut fake).unwrap();
        assert_eq!(fake.undone, [Change::Link]);
    }

    #[test]
    fn a_crash_restart_keeps_only_the_kill_switch() {
        let tmp = TempDir::new("recover");
        let path = tmp.0.join("journal");
        let mut journal = Journal::open(&path).unwrap();
        let held = kill_switch().map(Change::Route);
        // Nothing journaled (a fresh boot, a clean stop, or a crash in recover's own gap): no kill switch, and an
        // orphan one is deleted. A failed delete is reported, never taken for "off".
        let mut fake = Fake {
            fail: vec![held[3]],
            ..Fake::default()
        };
        assert!(matches!(recover(&mut journal, &mut fake), Err(Error::Undo(f)) if f.len() == 1));
        fake.fail.clear();
        fake.undone.clear();
        assert!(!recover(&mut journal, &mut fake).unwrap());
        assert_eq!(fake.undone, held);
        assert!(fake.added.is_empty());

        // A crash half-way through adding the kill switch: only its first route was journaled.
        journal.record(&Change::Link).unwrap();
        for route in plan().into_iter().chain([kill_switch()[0]]) {
            journal.record(&Change::Route(route)).unwrap();
        }
        journal.record(&Change::Dns { ifindex: 9 }).unwrap();
        drop(journal);
        let mut journal = Journal::open(&path).unwrap();

        // A failed undo keeps the whole journal for the next try, and adds nothing.
        let mut fake = Fake {
            fail: vec![Change::Link],
            ..Fake::default()
        };
        assert!(matches!(
            recover(&mut journal, &mut fake),
            Err(Error::Undo(_))
        ));
        assert_eq!(journal.read_for_undo::<Change>().unwrap().len(), 8);
        assert!(fake.added.is_empty());

        let mut fake = Fake::default();
        assert!(recover(&mut journal, &mut fake).unwrap());
        assert!(
            fake.undone.iter().all(|c| !held.contains(c)),
            "kill switch undone"
        );
        assert_eq!(fake.undone.len(), 7);
        assert_eq!(
            fake.added,
            kill_switch(),
            "the whole kill switch, completed"
        );
        let mut left = journal.read_for_undo::<Change>().unwrap();
        left.reverse();
        assert_eq!(left, held, "kill switch journaled, in order");

        // A second crash restart keeps it as well; only turning the VPN off removes it.
        let mut fake = Fake::default();
        assert!(recover(&mut journal, &mut fake).unwrap());
        assert!(fake.undone.is_empty());
        teardown(&mut journal, &mut fake).unwrap();
        let mut undone = fake.undone.clone();
        undone.reverse();
        assert_eq!(undone, held);
        assert!(journal.read_for_undo::<Change>().unwrap().is_empty());
    }

    #[test]
    fn a_kill_switch_toggled_while_up_is_journaled_once_and_recovered_as_last_set() {
        let tmp = TempDir::new("recover-off");
        let mut journal = Journal::open(&tmp.0.join("journal")).unwrap();
        let mut table = Table::default();
        let kill = kill_switch();
        add_kill_switch(&mut journal, &mut table).unwrap();
        assert_eq!(table.routes, kill);
        remove_kill_switch(&mut journal, &mut table).unwrap();
        assert!(table.routes.is_empty(), "removed at once");
        add_kill_switch(&mut journal, &mut table).unwrap();
        assert_eq!(table.routes, kill);
        let entries = journal.read_for_undo::<Change>().unwrap();
        assert_eq!(entries.len(), 6, "a second on adds one entry: {entries:?}");
        assert!(recover(&mut journal, &mut Fake::default()).unwrap());
        // recover journaled the kill switch again; turned off, a crash restart leaves it off and deletes it.
        remove_kill_switch(&mut journal, &mut table).unwrap();
        let mut fake = Fake::default();
        assert!(!recover(&mut journal, &mut fake).unwrap());
        assert!(kill
            .iter()
            .all(|r| fake.undone.contains(&Change::Route(*r))));
        assert!(fake.added.is_empty());
    }

    #[test]
    fn journal_form_is_strict() {
        let route = Change::Route(plan()[3]);
        let json = serde_json::to_string(&route).unwrap();
        assert_eq!(serde_json::from_str::<Change>(&json).unwrap(), route);
        assert_eq!(serde_json::to_string(&Change::Link).unwrap(), r#""Link""#);
        let dns = Change::Dns { ifindex: 9 };
        assert_eq!(
            serde_json::to_string(&dns).unwrap(),
            r#"{"Dns":{"ifindex":9}}"#
        );
        assert!(serde_json::from_str::<Change>(r#""Dns""#).is_err());
        assert!(serde_json::from_str::<Change>(r#"{"Dns":{"ifindex":9,"x":1}}"#).is_err());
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
        let again = create_link(&mut journal, &mut wg, 1420);
        assert!(matches!(again, Err(Error::LinkExists)), "{again:?}");

        // Roaming: a more specific route through another uplink appears. The kernel can no longer be asked (it
        // answers with wg0), but the endpoint route still follows the uplink, once.
        let up1 = dummy(&mut sock, c"up1", [100, 64, 0, 2], 24);
        add_foreign(&mut sock, [198, 51, 100, 0], 24, up1, [100, 64, 0, 1]);
        let mut endpoint = Some(plan[0]);
        let target = (ENDPOINT.into(), link.index);
        let mut repoint = |routes: &mut Routes, current: &mut Option<Route>| {
            repoint_endpoint(&mut journal, routes, current, target.0, target.1)
        };
        assert!(repoint(&mut routes, &mut endpoint).unwrap());
        let gateway = Some(Ipv4Addr::new(100, 64, 0, 1).into());
        let roamed = endpoint_route(ENDPOINT.into(), Uplink { oif: up1, gateway });
        assert_eq!(endpoint, Some(roamed));
        let same = repoint(&mut routes, &mut endpoint).unwrap();
        assert!(!same, "same uplink, no change");
        assert_eq!(fib_match(&mut sock, ENDPOINT.octets()), (32, PROTOCOL));
        // As when the link went down and came back: the kernel flushed the route; the same uplink re-adds it.
        assert!(routes.delete(&roamed).unwrap());
        assert!(repoint(&mut routes, &mut endpoint).unwrap());
        assert_eq!(fib_match(&mut sock, ENDPOINT.octets()), (32, PROTOCOL));

        // The kill switch outlives wg0: traffic then hits a blackhole instead of the Wi-Fi default route.
        add_routes(&mut journal, &mut routes, &kill_switch()).unwrap();
        assert!(wg.delete().unwrap());
        match routes.lookup(elsewhere, None) {
            Err(NetlinkError::Io { source, .. }) if source.raw_os_error() == Some(libc::EINVAL) => {
            }
            Err(e) if e.to_string().contains("blackhole") => {}
            other => panic!("kill switch not in place: {other:?}"),
        }
        assert_eq!(routes.uplink(elsewhere, link.index).unwrap(), wifi);
        // As after a reboot: the index the DNS entry names now belongs to another link, which keeps its DNS. The
        // bus is never contacted: it is a path with no bus, so contacting it would fail the teardown.
        journal.record(&Change::Dns { ifindex: up }).unwrap();
        assert_eq!(
            journal.read_for_undo::<Change>().unwrap().len(),
            12,
            "no duplicate entries"
        );

        drop(journal);
        let mut journal = Journal::open(&path).unwrap();
        let mut resolved = Resolved::at(tmp.0.join("no-bus"));
        let mut system = System {
            wg: Some(&mut wg),
            routes: &mut routes,
            resolved: &mut resolved,
        };
        // A crash restart undoes everything but the kill switch, which still blackholes traffic.
        assert!(recover(&mut journal, &mut system).unwrap());
        assert_eq!(journal.read_for_undo::<Change>().unwrap().len(), 4);
        assert!(
            system.routes.lookup(elsewhere, None).is_err(),
            "kill switch gone"
        );
        // The roamed endpoint route is gone: the foreign /24 through up1 matches again.
        assert_eq!(fib_match(&mut sock, ENDPOINT.octets()), (24, 3));
        teardown(&mut journal, &mut system).unwrap();
        assert_eq!(wg.link().unwrap(), None);
        assert_eq!(routes.lookup(elsewhere, None).unwrap(), wifi);
        assert!(journal.read_for_undo::<Change>().unwrap().is_empty());

        // Someone else's endpoint route that equals the daemon's in everything but the protocol (device, gateway,
        // metric): the add clashes, and teardown's delete, which names the daemon's protocol, must not remove it.
        let foreign = (32, 3); // prefix length, RTPROT_BOOT
        add_foreign(&mut sock, ENDPOINT.octets(), 32, up, [192, 0, 2, 1]);
        assert_eq!(fib_match(&mut sock, ENDPOINT.octets()), foreign);
        let clash = add_routes(&mut journal, &mut routes, &plan);
        assert!(
            matches!(&clash, Err(Error::Netlink(e)) if exists(e)),
            "{clash:?}"
        );
        let mut system = System {
            wg: None,
            routes: &mut routes,
            resolved: &mut resolved,
        };
        teardown(&mut journal, &mut system).unwrap();
        assert_eq!(fib_match(&mut sock, ENDPOINT.octets()), foreign);
    }
}
