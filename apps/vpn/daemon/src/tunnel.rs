//! Turning the tunnel on and off (DESIGN §8), and the kill switch setting. Every network change goes through the
//! state journal ([`crate::teardown`]), so a failure half-way, or a crash, is undone like a normal `down`.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use rm_common::ipc::{ErrorCode, VpnState};
use rm_common::journal::Journal;

use crate::dns::Resolved;
use crate::keys::{PrivateKey, PublicKey};
use crate::kmod::{self, KmodError, ModuleRoots, SystemKernel};
use crate::netlink::NetlinkError;
use crate::profile::{Host, Profile};
use crate::roam::{self, Endpoint};
use crate::route::{endpoint_route, full_tunnel, Routes};
use crate::store::{Settings, Store};
use crate::teardown::{self, System};
use crate::wg::{Peer, PeerStats, WireGuard};

/// A refused or failed change, as the client gets it.
#[derive(Debug, PartialEq)]
pub struct Failure {
    pub code: ErrorCode,
    pub message: String,
}

fn fail(code: ErrorCode, e: impl std::fmt::Display) -> Failure {
    Failure {
        code,
        message: e.to_string(),
    }
}

fn internal(e: impl std::fmt::Display) -> Failure {
    fail(ErrorCode::Internal, e)
}

/// `wg0` while the tunnel is up.
#[expect(
    dead_code,
    reason = "what roaming needs; read by the event loop (T13b3)"
)]
struct Tunnel {
    index: u32,
    peer: PublicKey,
    endpoint: Endpoint,
}

/// The daemon's network state. One change at a time: the server holds it behind a lock.
pub struct Net {
    journal: Journal,
    /// `None` until the routing socket opened: a start-up failure is the error state, and the next change retries.
    routes: Option<Routes>,
    resolved: Resolved,
    /// `None` until the `wireguard` module is loaded.
    wg: Option<WireGuard>,
    tunnel: Option<Tunnel>,
    /// The kill switch routes are in place: with the tunnel, or kept by start-up recovery after a crash.
    kill_switch: bool,
    /// Why undoing the journal failed. Shown as the error state; `up` and `down` try again.
    fault: Option<String>,
    load_modules: fn() -> Result<(), KmodError>,
}

/// The routing socket, which [`Net::open`] opened before any change.
fn opened(routes: &mut Option<Routes>) -> Result<&mut Routes, Failure> {
    routes
        .as_mut()
        .ok_or_else(|| internal("the routing socket is not open"))
}

fn load_modules() -> Result<(), KmodError> {
    kmod::load_modules(&ModuleRoots::default(), &SystemKernel).map(drop)
}

/// Without the `wireguard` module (`ENOENT`) no `wg0` can exist.
fn open_wg() -> Result<Option<WireGuard>, NetlinkError> {
    match WireGuard::open() {
        Ok(wg) => Ok(Some(wg)),
        Err(NetlinkError::Io { source, .. }) if source.raw_os_error() == Some(libc::ENOENT) => {
            Ok(None)
        }
        Err(e) => Err(e),
    }
}

impl Net {
    /// The journal must have been opened (and locked) by this daemon. Run [`Net::recover`] before serving. A socket
    /// that cannot be opened is the error state, not a failed start: the daemon still serves, and the status says so.
    pub fn new(journal: Journal) -> Net {
        let mut net = Net {
            journal,
            routes: None,
            resolved: Resolved::default(),
            wg: None,
            tunnel: None,
            kill_switch: false,
            fault: None,
            load_modules,
        };
        if let Err(e) = net.open() {
            eprintln!("start-up: {}", e.message);
            net.fault = Some(e.message);
        }
        net
    }

    /// Opens the netlink sockets that are not open yet. Without the `wireguard` module `wg` stays `None`.
    fn open(&mut self) -> Result<(), Failure> {
        if self.routes.is_none() {
            self.routes = Some(Routes::open().map_err(internal)?);
        }
        if self.wg.is_none() {
            self.wg = open_wg().map_err(internal)?;
        }
        Ok(())
    }

    /// The journal and the system it describes, borrowed together.
    fn journaled(&mut self) -> Result<(&mut Journal, System<'_>), Failure> {
        self.open()?;
        let system = System {
            wg: self.wg.as_mut(),
            routes: opened(&mut self.routes)?,
            resolved: &mut self.resolved,
        };
        Ok((&mut self.journal, system))
    }

    /// Start-up: undoes what a crashed daemon left, except its kill switch ([`teardown::recover`]).
    pub fn recover(&mut self) {
        // Whatever it undoes, `wg0` is gone or half torn down: the next up connects instead of being "already up".
        self.tunnel = None;
        let recovered = match self.journaled() {
            Ok((journal, mut system)) => {
                teardown::recover(journal, &mut system).map_err(|e| e.to_string())
            }
            Err(e) => Err(e.message),
        };
        match recovered {
            Ok(held) => (self.kill_switch, self.fault) = (held, None),
            Err(e) => {
                eprintln!("start-up recovery: {e}");
                // Kill switch routes of the crashed daemon may remain, and the status cannot tell: say so.
                let hint = "routes left by it may block traffic until a reboot";
                self.fault = Some(format!("cleanup after a crash failed: {e}; {hint}"));
            }
        }
    }

    pub fn kill_switch(&self) -> bool {
        self.kill_switch
    }

    /// The state, its reason and the peer's counters. With `wg0` up: `Connecting` until the first handshake.
    pub fn status(&mut self) -> (VpnState, Option<String>, Option<PeerStats>) {
        if let Some(fault) = &self.fault {
            return (VpnState::Error, Some(fault.clone()), None);
        }
        match (&self.tunnel, self.wg.as_mut()) {
            (Some(_), Some(wg)) => match wg.stats() {
                Ok(Some(s)) if s.last_handshake.is_some() => (VpnState::On, None, Some(s)),
                Ok(stats) => (VpnState::Connecting, None, stats),
                Err(e) => (VpnState::Error, Some(e.to_string()), None),
            },
            _ => (VpnState::Off, None, None),
        }
    }

    /// Brings the tunnel up with the stored profile and key. Already up is success.
    pub fn up(&mut self, store: &Store) -> Result<(), Failure> {
        // Checked first: after a failed undo the tunnel is gone or half torn down, never "already up".
        if self.fault.is_some() {
            self.recover();
            if let Some(fault) = &self.fault {
                return Err(internal(fault));
            }
        }
        if self.tunnel.is_some() {
            return Ok(());
        }
        let profile = store.load_profile().map_err(internal)?;
        let profile = profile.ok_or_else(|| fail(ErrorCode::NoProfile, "no profile set up"))?;
        let key = store.load_private_key().map_err(internal)?;
        let key = key.ok_or_else(|| fail(ErrorCode::NoKey, "no key generated"))?;
        let settings = store.load_settings().map_err(internal)?;
        (self.load_modules)().map_err(|e| match e {
            KmodError::NotSupported { .. } => fail(ErrorCode::KernelNotSupported, e),
            e => internal(e),
        })?;
        self.open()?;
        // A kill switch held from before (kept after a crash) is only removed by the user: kept, as recovery does.
        let held = self.kill_switch;
        let e = match self.connect(&profile, &key, settings) {
            Ok(tunnel) => {
                self.tunnel = Some(tunnel);
                return Ok(());
            }
            Err(e) if held && matches!(profile.endpoint.host, Host::Name(_)) => {
                let hint = "the kill switch may block the endpoint lookup; turn it off to connect";
                fail(e.code, format!("{}; {hint}", e.message))
            }
            Err(e) => e,
        };
        let undone = match held {
            true => {
                self.recover();
                self.fault.as_ref().map(internal).map_or(Ok(()), Err)
            }
            false => self.down(),
        };
        match undone {
            Ok(()) => Err(e),
            Err(undo) => Err(internal(format!("{}; then {}", e.message, undo.message))),
        }
    }

    fn connect(
        &mut self,
        profile: &Profile,
        key: &PrivateKey,
        settings: Settings,
    ) -> Result<Tunnel, Failure> {
        let ip = self.endpoint_ip(&profile.endpoint.host)?;
        // `wg0` does not exist yet: index 0 is no link, so no route is skipped for it.
        let uplink = opened(&mut self.routes)?.uplink(ip, 0).map_err(internal)?;
        let wg = self
            .wg
            .as_mut()
            .ok_or_else(|| internal("the wireguard module is not loaded"))?;
        let link = teardown::create_link(&mut self.journal, wg, profile.mtu).map_err(internal)?;
        // Not journaled: an address goes away with `wg0`.
        for cidr in &profile.addresses {
            wg.add_address(link.index, *cidr).map_err(internal)?;
        }
        let peer = Peer {
            public_key: &profile.server_public_key,
            preshared_key: profile.preshared_key.as_ref(),
            endpoint: SocketAddr::new(ip, profile.endpoint.port),
            persistent_keepalive: profile.persistent_keepalive,
        };
        wg.configure(key, &peer).map_err(internal)?;
        wg.set_up(link.index).map_err(internal)?;
        let ipv6 = profile.addresses.iter().any(|c| c.addr.is_ipv6());
        let plan = full_tunnel(ip, uplink, link.index, ipv6);
        let routes = opened(&mut self.routes)?;
        teardown::add_routes(&mut self.journal, routes, &plan).map_err(internal)?;
        // Held from before but turned off meanwhile (a removal that failed): the setting wins once wg0 routes are in.
        match (settings.kill_switch, self.kill_switch) {
            (true, false) => self.add_kill_switch()?,
            (false, true) => self.remove_kill_switch()?,
            _ => {}
        }
        teardown::set_dns(
            &mut self.journal,
            &mut self.resolved,
            link.index,
            &profile.dns,
        )
        .map_err(internal)?;
        let name = match &profile.endpoint.host {
            Host::Name(name) => Some(name.clone()),
            Host::Ip(_) => None,
        };
        Ok(Tunnel {
            index: link.index,
            peer: profile.server_public_key,
            endpoint: Endpoint {
                name,
                port: profile.endpoint.port,
                ip,
                route: Some(endpoint_route(ip, uplink)),
            },
        })
    }

    /// A hostname is looked up through the physical uplink (DESIGN §8), never the tunnel's DNS.
    fn endpoint_ip(&mut self, host: &Host) -> Result<IpAddr, Failure> {
        let name = match host {
            Host::Ip(ip) => return Ok(*ip),
            Host::Name(name) => name,
        };
        let v4 = IpAddr::from(Ipv4Addr::UNSPECIFIED);
        let routes = opened(&mut self.routes)?;
        let oif = match routes.uplink(v4, 0) {
            Err(NetlinkError::Unexpected { .. }) => routes.uplink(Ipv6Addr::UNSPECIFIED.into(), 0),
            uplink => uplink,
        };
        let oif = oif.map_err(internal)?.oif;
        let found = self.resolved.resolve_hostname(oif, name);
        let found = found.map_err(|e| internal(format!("endpoint lookup: {e}")))?;
        let picked = roam::pick(opened(&mut self.routes)?, &found, v4, 0).map_err(internal)?;
        picked.ok_or_else(|| internal("endpoint lookup: no usable address"))
    }

    fn add_kill_switch(&mut self) -> Result<(), Failure> {
        // Set first: a partial kill switch is journaled and must be reported, and removed, like a whole one.
        let routes = opened(&mut self.routes)?;
        self.kill_switch = true;
        teardown::add_kill_switch(&mut self.journal, routes).map_err(internal)
    }

    /// Cleared first, like the journal's marker. A failed delete may leave blackholes: the error state until `down`.
    fn remove_kill_switch(&mut self) -> Result<(), Failure> {
        let routes = opened(&mut self.routes)?;
        self.kill_switch = false;
        let removed = teardown::remove_kill_switch(&mut self.journal, routes);
        removed.map_err(|e| {
            let message = format!("turning the kill switch off failed: {e}");
            self.fault = Some(message.clone());
            internal(message)
        })
    }

    /// Undoes the whole journal, the kill switch included. Already down is success.
    pub fn down(&mut self) -> Result<(), Failure> {
        let (journal, mut system) = self.journaled()?;
        match teardown::teardown(journal, &mut system) {
            Ok(()) => {
                (self.tunnel, self.kill_switch, self.fault) = (None, false, None);
                Ok(())
            }
            Err(e) => {
                // Not "up" any more: the next `up` retries the undo instead of reporting success.
                self.tunnel = None;
                let message = format!("turning the VPN off failed: {e}");
                self.fault = Some(message.clone());
                Err(internal(message))
            }
        }
    }

    /// Applies the preference at once (on while the tunnel is up, off whenever its routes are in place), then saves
    /// it, so a change that failed is not stored as the user's choice.
    pub fn set_kill_switch(&mut self, store: &Store, enabled: bool) -> Result<(), Failure> {
        match (enabled, self.kill_switch, &self.tunnel) {
            (true, false, Some(_)) => self.add_kill_switch(),
            // Only the kill switch kept after a crash is in the journal: turning it off is turning the VPN off.
            (false, true, None) => self.down(),
            (false, true, Some(_)) => self.remove_kill_switch(),
            _ => Ok(()),
        }?;
        let settings = Settings {
            kill_switch: enabled,
        };
        store.save_settings(&settings).map_err(internal)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dbus::tests::{ok_reply, reply};
    use crate::dns::tests::{addresses_body, resolved};
    use crate::netlink::{Message, Socket};
    use crate::profile::tests::input;
    use crate::route::{kill_switch, PROTOCOL};
    use crate::store::tests::TempDir;
    use crate::teardown::Change;
    use crate::test_util::{add_foreign, dummy, fib_match, in_network_namespace, netns_required};

    /// A store with the test profile, a journal, and a bus that does not exist.
    fn setup(name: &str) -> (TempDir, Store, Net) {
        let dir = TempDir::new(name);
        let store = Store::open(&dir.0.join("data")).unwrap();
        let journal = Journal::open(&dir.0.join("journal")).unwrap();
        let mut net = Net::new(journal);
        net.resolved = Resolved::at(dir.0.join("no-bus"));
        net.load_modules = || Ok(());
        (dir, store, net)
    }

    fn code(result: Result<(), Failure>) -> ErrorCode {
        result.unwrap_err().code
    }

    #[test]
    fn up_names_what_is_missing_and_changes_nothing() {
        let (_dir, store, mut net) = setup("tunnel-missing");
        assert_eq!(code(net.up(&store)), ErrorCode::NoProfile);
        store.update_profile(&input()).unwrap();
        assert_eq!(code(net.up(&store)), ErrorCode::NoKey);
        store
            .save_private_key(&PrivateKey::generate().unwrap())
            .unwrap();
        net.load_modules = || {
            let release = "9.9.9".into();
            Err(KmodError::NotSupported { release })
        };
        assert_eq!(code(net.up(&store)), ErrorCode::KernelNotSupported);
        assert!(net.journal.read_for_undo::<Change>().unwrap().is_empty());
        assert_eq!(net.status().0, VpnState::Off);
    }

    #[test]
    fn the_kill_switch_setting_is_saved_while_down() {
        let (_dir, store, mut net) = setup("tunnel-kill-down");
        net.set_kill_switch(&store, true).unwrap();
        assert!(store.load_settings().unwrap().kill_switch);
        assert!(!net.kill_switch(), "nothing to protect while down");
        net.set_kill_switch(&store, false).unwrap();
        assert!(!store.load_settings().unwrap().kill_switch);
    }

    #[test]
    fn a_socket_that_failed_to_open_is_opened_by_the_next_change() {
        let (_dir, _store, mut net) = setup("tunnel-reopen");
        net.routes = None;
        net.down().unwrap();
        assert!(net.routes.is_some());
    }

    #[test]
    fn a_failed_recovery_is_the_error_state() {
        let (_dir, _store, mut net) = setup("tunnel-fault");
        net.fault = Some("undo failed".into());
        let (state, reason, _) = net.status();
        assert_eq!(
            (state, reason.as_deref()),
            (VpnState::Error, Some("undo failed"))
        );
    }

    /// A resolved that answers every hostname with 198.51.100.7 and accepts every link setting.
    fn bus() -> Resolved {
        resolved(move |member, serial, _| match member {
            "ResolveHostname" => {
                let found = [(libc::AF_INET, &[198, 51, 100, 7][..])];
                reply(serial, None, "a(iiay)st", &addresses_body(&found))
            }
            _ => ok_reply(serial),
        })
        .0
    }

    fn journaled_kill_switch(net: &mut Net) -> bool {
        let entries = net.journal.read_for_undo::<Change>().unwrap();
        entries.contains(&Change::Route(kill_switch()[0]))
    }

    /// Up with a hostname endpoint, the kill switch turned on and off while up, a failed down and the up that retries
    /// it, a held kill switch (kept after a crash) through a successful and a failed up, and an up that fails at DNS,
    /// against real links and routes in a network namespace of its own. Needs `CAP_SYS_ADMIN` and the `wireguard`
    /// module (CI's netlink-test job).
    #[test]
    fn up_and_down_in_network_namespace() {
        in_network_namespace("tunnel", up_and_down_in_this_namespace);
    }

    fn up_and_down_in_this_namespace() {
        let (_dir, store, mut net) = setup("netns-tunnel");
        if net.wg.is_none() {
            assert!(!netns_required(), "the wireguard module is not loaded");
            return eprintln!("SKIPPED tunnel netlink test: the wireguard module is not loaded");
        }
        let mut sock = Socket::open(libc::NETLINK_ROUTE).unwrap();
        let up = dummy(&mut sock, c"up0", [192, 0, 2, 2], 24);
        add_foreign(&mut sock, [0, 0, 0, 0], 0, up, [192, 0, 2, 1]);
        store.update_profile(&input()).unwrap();
        store
            .save_private_key(&PrivateKey::generate().unwrap())
            .unwrap();
        net.resolved = bus();
        let elsewhere = [203, 0, 113, 9];

        net.up(&store).unwrap();
        net.up(&store).unwrap();
        let (state, _, stats) = net.status();
        assert_eq!(state, VpnState::Connecting, "no handshake without a server");
        assert!(stats.is_some());
        assert_eq!(fib_match(&mut sock, elsewhere), (1, PROTOCOL), "into wg0");
        assert_eq!(fib_match(&mut sock, [198, 51, 100, 7]), (32, PROTOCOL));

        net.set_kill_switch(&store, true).unwrap();
        assert!(net.kill_switch() && journaled_kill_switch(&mut net));
        net.set_kill_switch(&store, false).unwrap();
        assert!(
            !opened(&mut net.routes)
                .unwrap()
                .delete(&kill_switch()[0])
                .unwrap(),
            "removed at once"
        );
        assert!(!net.kill_switch() && !store.load_settings().unwrap().kill_switch);
        net.set_kill_switch(&store, true).unwrap();

        // The kill switch removal failed half-way while up (marker journaled, a delete refused), so the setting stays
        // on: the next up undoes the journal and connects again instead of answering "already up" without wg0.
        net.journal.record(&Change::KillSwitchOff).unwrap();
        (net.kill_switch, net.fault) = (false, Some("turning the kill switch off failed".into()));
        net.up(&store).unwrap();
        assert!(net.wg.as_mut().unwrap().link().unwrap().is_some());
        assert_eq!(net.status().0, VpnState::Connecting);
        assert!(net.kill_switch() && journaled_kill_switch(&mut net));

        net.down().unwrap();
        assert!(net.wg.as_mut().unwrap().link().unwrap().is_none());
        assert_eq!(
            fib_match(&mut sock, elsewhere),
            (0, 3),
            "back on the Wi-Fi route"
        );
        assert!(net.journal.read_for_undo::<Change>().unwrap().is_empty());
        assert_eq!(net.status().0, VpnState::Off);

        // A `wg0` that is not WireGuard is never deleted, so the down fails and keeps the journal.
        net.up(&store).unwrap();
        net.wg.as_mut().unwrap().delete().unwrap();
        let fake = dummy(&mut sock, c"wg0", [10, 99, 0, 1], 24);
        assert_eq!(code(net.down()), ErrorCode::Internal);
        assert_eq!(net.status().0, VpnState::Error);
        let mut info = [0u8; 16]; // struct ifinfomsg: the index at 4..8
        info[4..8].copy_from_slice(&fake.to_ne_bytes());
        let mut msg = Message::new(libc::RTM_DELLINK, 0, &info);
        sock.request("delete dummy", &mut msg).unwrap();
        // The next up retries the undo, then connects.
        net.up(&store).unwrap();
        assert_eq!(net.status().0, VpnState::Connecting);
        assert!(net.kill_switch());
        net.down().unwrap();

        // Kept after a crash, then turned off while that daemon was gone: the up removes it.
        net.add_kill_switch().unwrap();
        net.recover();
        assert!(net.kill_switch(), "held by recovery");
        store
            .save_settings(&Settings { kill_switch: false })
            .unwrap();
        net.up(&store).unwrap();
        assert!(!net.kill_switch() && !journaled_kill_switch(&mut net));
        assert!(!opened(&mut net.routes)
            .unwrap()
            .delete(&kill_switch()[0])
            .unwrap());
        net.down().unwrap();

        // Held, and resolved is gone: the failed up keeps the kill switch, and says why the lookup may fail.
        net.add_kill_switch().unwrap();
        net.recover();
        net.resolved = Resolved::at("/nonexistent".into());
        let e = net.up(&store).unwrap_err();
        assert_eq!(e.code, ErrorCode::Internal);
        assert!(
            e.message.contains("turn it off to connect"),
            "{}",
            e.message
        );
        assert!(net.kill_switch() && journaled_kill_switch(&mut net));
        assert_eq!(fib_match(&mut sock, elsewhere), (1, PROTOCOL), "blackholed");
        net.set_kill_switch(&store, false).unwrap();
        assert!(!net.kill_switch());
        assert_eq!(fib_match(&mut sock, elsewhere), (0, 3));

        // An IP endpoint gets as far as DNS; the failure undoes everything, the kill switch included.
        net.set_kill_switch(&store, true).unwrap();
        let mut ip = input();
        ip.endpoint = "198.51.100.7:51820".into();
        store.update_profile(&ip).unwrap();
        assert_eq!(code(net.up(&store)), ErrorCode::Internal);
        assert!(net.wg.as_mut().unwrap().link().unwrap().is_none());
        assert!(!net.kill_switch());
        assert!(net.journal.read_for_undo::<Change>().unwrap().is_empty());
        assert_eq!(fib_match(&mut sock, elsewhere), (0, 3));
    }
}
