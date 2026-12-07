//! Sleep and resume (DESIGN §7a, §8). logind sends `PrepareForSleep(true)` before the tablet sleeps and
//! `PrepareForSleep(false)` after it wakes up. Wi-Fi goes down in sleep, which can drop the endpoint host route and
//! the DNS resolved had on the tunnel, so [`on_resume`] puts both back. It never turns the VPN on or off: the
//! caller's event loop (T13) calls it only while the tunnel is up.

use std::net::IpAddr;
use std::os::fd::{AsFd, BorrowedFd};
use std::path::Path;

use rm_common::journal::Journal;

use crate::dbus::{Bus, DbusError, Signal};
use crate::roam::Endpoint;
use crate::teardown::{repoint_endpoint, set_dns, EndpointRoutes, Error, LinkDns};

const LOGIN1_PATH: &str = "/org/freedesktop/login1";
const LOGIN1_MANAGER: &str = "org.freedesktop.login1.Manager";
const PREPARE_FOR_SLEEP: &str = "PrepareForSleep";
/// Broadcast signals reach the daemon only from the owner of `org.freedesktop.login1`: the bus checks the `sender`
/// match. It checks no match for a unicast signal, which any local client may send with any path, interface and
/// member, so [`prepare_for_sleep`] ignores every signal that has a destination. logind broadcasts this one.
pub const MATCH_RULE: &str = concat!(
    "type='signal',sender='org.freedesktop.login1',path='/org/freedesktop/login1',",
    "interface='org.freedesktop.login1.Manager',member='PrepareForSleep'"
);

/// A system bus connection of its own that receives logind's sleep signal.
pub struct SleepWatch {
    bus: Bus,
}

impl SleepWatch {
    pub fn connect(socket: &Path) -> Result<SleepWatch, DbusError> {
        SleepWatch::open(Bus::connect(socket)?)
    }

    fn open(mut bus: Bus) -> Result<SleepWatch, DbusError> {
        bus.add_match(MATCH_RULE)?;
        Ok(SleepWatch { bus })
    }

    /// Reads one message: `Some(true)` before sleep, `Some(false)` after resume, `None` for any other message (the
    /// bus's own signals, such as `NameAcquired`, come without a match). Blocks until a message starts, so call it
    /// when [`AsFd`] polls readable. After an `Io` or `Malformed` error, connect again.
    pub fn receive(&mut self) -> Result<Option<bool>, DbusError> {
        match self.bus.receive_signal()? {
            Some(signal) => prepare_for_sleep(&signal),
            None => Ok(None),
        }
    }
}

impl AsFd for SleepWatch {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.bus.as_fd()
    }
}

/// The argument of a `PrepareForSleep(b)` signal; `None` for any other signal.
fn prepare_for_sleep(signal: &Signal) -> Result<Option<bool>, DbusError> {
    let ours = signal.destination.is_none()
        && signal.path == LOGIN1_PATH
        && signal.interface == LOGIN1_MANAGER
        && signal.member == PREPARE_FOR_SLEEP
        && signal.signature == "b";
    if !ours {
        return Ok(None);
    }
    let mut r = signal.reader();
    let start = r.bool()?;
    match r.is_empty() {
        true => Ok(Some(start)),
        false => Err(DbusError::Malformed(
            "PrepareForSleep body longer than its signature",
        )),
    }
}

/// What [`on_resume`] re-applied. Each part is tried even when the other failed, and either error is reported.
#[derive(Debug)]
pub struct Resumed {
    /// Whether the kernel's routing table changed, as [`repoint_endpoint`] returns it.
    pub route: Result<bool, Error>,
    pub dns: Result<(), Error>,
}

/// After a resume: re-points the endpoint host route through the current uplink and sets the profile's DNS
/// `servers` on `wg0` (`tunnel`) again. Both are journaled at most once, so sleeping often does not grow the
/// journal. A route that cannot be added yet (Wi-Fi not back) is put in place by the next network change.
///
/// The route follows the last known `endpoint.ip`. A hostname endpoint is looked up again by
/// [`roam::on_network_change`](crate::roam::on_network_change), which the caller (T13) runs when the watcher
/// reports the uplink back after the wakeup, as for any other network change.
pub fn on_resume(
    journal: &mut Journal,
    routes: &mut impl EndpointRoutes,
    dns: &mut impl LinkDns,
    endpoint: &mut Endpoint,
    tunnel: u32,
    servers: &[IpAddr],
) -> Resumed {
    let route = repoint_endpoint(journal, routes, &mut endpoint.route, endpoint.ip, tunnel);
    let dns = set_dns(journal, dns, tunnel, servers);
    Resumed { route, dns }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dbus::tests::{fake_bus, ok_reply, signal, unicast_resume};
    use crate::dbus::Reader;
    use crate::route::{endpoint_route, Uplink};
    use crate::store::tests::TempDir;
    use crate::teardown::Change;
    use crate::test_util::Table;
    use std::net::Ipv4Addr;
    use std::os::unix::net::UnixStream;

    const ENDPOINT: IpAddr = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7));
    const WIFI: Uplink = Uplink {
        oif: 3,
        gateway: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))),
    };

    #[test]
    fn watch_adds_the_match_and_reads_only_prepare_for_sleep() {
        let (client, server) = UnixStream::pair().unwrap();
        let bus = fake_bus(server, |member, serial, body| {
            assert_eq!(member, "AddMatch");
            assert_eq!(Reader::new(body).str().unwrap(), MATCH_RULE);
            let (t, f) = (&1u32.to_le_bytes(), &0u32.to_le_bytes());
            let sent = [
                ok_reply(serial),
                signal(
                    "/org/freedesktop/DBus",
                    "org.freedesktop.DBus",
                    "NameAcquired",
                    "s",
                    &[],
                ),
                signal(LOGIN1_PATH, LOGIN1_MANAGER, PREPARE_FOR_SLEEP, "b", t),
                signal(
                    LOGIN1_PATH,
                    "org.example.Manager",
                    PREPARE_FOR_SLEEP,
                    "b",
                    f,
                ),
                signal(LOGIN1_PATH, LOGIN1_MANAGER, "PrepareForShutdown", "b", f),
                signal(LOGIN1_PATH, LOGIN1_MANAGER, PREPARE_FOR_SLEEP, "u", f),
                signal("/org/example", LOGIN1_MANAGER, PREPARE_FOR_SLEEP, "b", f),
                unicast_resume(),
                signal(LOGIN1_PATH, LOGIN1_MANAGER, PREPARE_FOR_SLEEP, "b", f),
                signal(
                    LOGIN1_PATH,
                    LOGIN1_MANAGER,
                    PREPARE_FOR_SLEEP,
                    "b",
                    &[2, 0, 0, 0],
                ),
            ];
            sent.concat()
        });
        let mut watch = SleepWatch::open(Bus::open(client).unwrap()).unwrap();
        let got: Vec<Option<bool>> = (0..8).map(|_| watch.receive().unwrap()).collect();
        let want = [None, Some(true), None, None, None, None, None, Some(false)];
        assert_eq!(got, want);
        let garbled = watch.receive();
        assert!(
            matches!(garbled, Err(DbusError::Malformed(_))),
            "{garbled:?}"
        );
        drop(watch);
        assert_eq!(bus.join().unwrap(), ["Hello", "AddMatch"]);
    }

    /// The servers each `set_link` call got, and whether it fails.
    #[derive(Default)]
    struct Dns(Vec<(u32, Vec<IpAddr>)>, bool);

    impl LinkDns for Dns {
        fn set_link(&mut self, ifindex: u32, servers: &[IpAddr]) -> Result<(), DbusError> {
            if self.1 {
                return Err(DbusError::Malformed("t"));
            }
            self.0.push((ifindex, servers.to_vec()));
            Ok(())
        }
    }

    #[test]
    fn resume_puts_back_the_route_and_dns_and_journals_each_once() {
        let tmp = TempDir::new("resume");
        let mut journal = Journal::open(&tmp.0.join("journal")).unwrap();
        let route = endpoint_route(ENDPOINT, WIFI);
        let mut endpoint = Endpoint {
            name: None,
            port: 51820,
            ip: ENDPOINT,
            route: Some(route),
        };
        // As when connected: the route and DNS are journaled. Sleep dropped the route.
        journal.record(&Change::Route(route)).unwrap();
        journal.record(&Change::Dns { ifindex: 9 }).unwrap();
        let mut table = Table {
            uplink: Some(WIFI),
            ..Table::default()
        };
        let (mut dns, servers) = (Dns::default(), [IpAddr::from([10, 99, 0, 1])]);
        for _ in 0..2 {
            let resumed = on_resume(
                &mut journal,
                &mut table,
                &mut dns,
                &mut endpoint,
                9,
                &servers,
            );
            resumed.route.unwrap();
            resumed.dns.unwrap();
        }
        assert_eq!(table.routes, [route]);
        assert_eq!(dns.0, [(9, servers.to_vec()), (9, servers.to_vec())]);
        assert_eq!(
            journal.read_for_undo::<Change>().unwrap().len(),
            2,
            "nothing new journaled"
        );

        // Wi-Fi not back yet: the route fails, DNS is still set; and a failed DNS call does not stop the route.
        table.uplink = None;
        let resumed = on_resume(
            &mut journal,
            &mut table,
            &mut dns,
            &mut endpoint,
            9,
            &servers,
        );
        assert!(resumed.route.is_err() && resumed.dns.is_ok());
        (table.uplink, table.routes, dns.1) = (Some(WIFI), Vec::new(), true);
        let resumed = on_resume(
            &mut journal,
            &mut table,
            &mut dns,
            &mut endpoint,
            9,
            &servers,
        );
        assert!(resumed.route.unwrap() && resumed.dns.is_err());
        assert_eq!(table.routes, [route]);
        assert_eq!(journal.read_for_undo::<Change>().unwrap().len(), 2);
    }
}
