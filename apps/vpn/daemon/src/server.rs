//! The socket server (DESIGN §3): one thread per client, requests answered in order. Root only
//! ([`ipc::authorize_peer`]), so a client is the UI extension in xochitl or the CLI.

use std::fs;
use std::io::{self, BufReader};
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, TryLockError};
use std::thread;
use std::time::{Duration, SystemTime};

use rm_common::ipc::{self, Command, ErrorCode, HomeNetwork, Reply, Response, Status, VpnState};

use crate::conf::{self, ImportError};
use crate::home::{self, GatewayState, Home};
use crate::keys::PrivateKey;
use crate::store::{Store, StoreError, UpdateProfileError};
use crate::tunnel::{Failure, Net};
use crate::wg::PeerStats;

/// A client idle this long is dropped, so a stuck one cannot hold a thread forever.
const IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const IDLE: [io::ErrorKind; 2] = [io::ErrorKind::WouldBlock, io::ErrorKind::TimedOut];
/// More than the tile, the Settings page and a CLI need at once.
const MAX_CLIENTS: usize = 8;

/// What the daemon serves.
pub struct Daemon {
    pub store: Store,
    net: Mutex<Net>,
    /// Held for a whole up, down or kill switch change: a second one at the same time is answered `busy`.
    change: Mutex<()>,
    /// A change is running. It can take seconds (module loading, the endpoint lookup, resolved over D-Bus up to its
    /// deadline), and `status` must not wait: it answers from `last` meanwhile.
    changing: AtomicBool,
    /// The running change is an up.
    connecting: AtomicBool,
    /// What `status` last read from `net`.
    last: Mutex<Snapshot>,
    /// The public key and its QR matrix, `None` until loaded: the tile polls `status` every 5 s, so they are built
    /// once (T17f). The lock also serialises key changes (keygen, import), so clients never save different keys.
    key: Mutex<Option<KeyView>>,
    /// The default gateway as the [event loop](crate::events) last read it, `None` before its first read. Home
    /// detection reads it, so a status poll costs no netlink dump.
    gateway: Mutex<Option<GatewayState>>,
}

type KeyView = Option<(String, Vec<String>)>;

#[derive(Debug, Clone)]
struct Snapshot {
    state: VpnState,
    reason: Option<String>,
    /// Kill switch routes are in place.
    held: bool,
}

impl Snapshot {
    fn of(net: &mut Net) -> (Snapshot, Option<PeerStats>) {
        let (state, reason, stats) = net.status();
        let held = net.kill_switch();
        (
            Snapshot {
                state,
                reason,
                held,
            },
            stats,
        )
    }
}

impl Daemon {
    pub fn new(store: Store, mut net: Net) -> Self {
        let (last, _) = Snapshot::of(&mut net);
        Daemon {
            store,
            net: Mutex::new(net),
            change: Mutex::new(()),
            changing: AtomicBool::new(false),
            connecting: AtomicBool::new(false),
            last: Mutex::new(last),
            key: Mutex::new(None),
            gateway: Mutex::new(None),
        }
    }

    /// Takes the change lock and marks a change as running; `None` while another runs. The flags are cleared
    /// before the lock is released (tuple fields drop in order), so the next change's flags are never cleared.
    fn begin(&self, up: bool) -> Option<(Running<'_>, MutexGuard<'_, ()>)> {
        let guard = match self.change.try_lock() {
            Ok(guard) => guard,
            Err(TryLockError::Poisoned(e)) => e.into_inner(),
            Err(TryLockError::WouldBlock) => return None,
        };
        self.connecting.store(up, Ordering::SeqCst);
        self.changing.store(true, Ordering::SeqCst);
        Some((Running(self), guard))
    }

    /// Runs `op` for the event loop as a change, so a client's change answers `busy` meanwhile and `status` does not
    /// wait for it. `None` while a client's change runs.
    pub(crate) fn try_change<R>(&self, op: impl FnOnce(&mut Net) -> R) -> Option<R> {
        let _running = self.begin(false)?;
        let mut net = self.net.lock().unwrap_or_else(PoisonError::into_inner);
        let result = op(&mut net);
        self.read(&mut net);
        Some(result)
    }

    pub(crate) fn set_gateway(&self, gateway: Option<GatewayState>) {
        *self.gateway.lock().unwrap_or_else(PoisonError::into_inner) = gateway;
    }

    /// Reads the status again (the handshake's health) unless a change holds the network; `wg0`'s index.
    pub(crate) fn refresh(&self) -> Option<Option<u32>> {
        let mut net = match self.net.try_lock() {
            Ok(net) => net,
            Err(TryLockError::Poisoned(e)) => e.into_inner(),
            Err(TryLockError::WouldBlock) => return None,
        };
        self.read(&mut net);
        Some(net.tunnel_index())
    }

    pub(crate) fn gateway(&self) -> Option<GatewayState> {
        *self.gateway.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Reads the status from `net` and keeps it for the next change.
    fn read(&self, net: &mut Net) -> (Snapshot, Option<PeerStats>) {
        let (snapshot, stats) = Snapshot::of(net);
        *self.last.lock().unwrap_or_else(PoisonError::into_inner) = snapshot.clone();
        (snapshot, stats)
    }
}

/// Binds `path` with mode `0600` (the caller's `077` umask covers the moment before the chmod). A leftover socket is
/// replaced; anything else at the path is refused, so a misplaced file is never deleted.
pub fn bind(path: &Path) -> io::Result<UnixListener> {
    match fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_socket() => fs::remove_file(path)?,
        Ok(_) => {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!("{} exists and is not a socket", path.display()),
            ))
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let listener = UnixListener::bind(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    Ok(listener)
}

/// A client slot, freed on drop, so also when a handler panics.
struct Slot(Arc<AtomicUsize>);

impl Drop for Slot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Accepts clients for good. Accept errors (fd or memory exhaustion) are passing: a restart would mean recovery.
pub fn serve(listener: UnixListener, daemon: Arc<Daemon>) -> ! {
    let clients = Arc::new(AtomicUsize::new(0));
    loop {
        let mut stream = match listener.accept() {
            Ok((s, _)) => s,
            // A client that gave up before the accept: not worth a log line.
            Err(e) if e.raw_os_error() == Some(libc::ECONNABORTED) => continue,
            Err(e) => {
                eprintln!("accept: {e}");
                thread::sleep(Duration::from_millis(100));
                continue;
            }
        };
        if let Err(e) = ipc::authorize_peer(&stream) {
            reject(&mut stream, &e.to_response());
            continue;
        }
        let slot = Slot(Arc::clone(&clients));
        if clients.fetch_add(1, Ordering::SeqCst) >= MAX_CLIENTS {
            reject(
                &mut stream,
                &Response::error(ErrorCode::Busy, "too many clients"),
            );
            continue;
        }
        let daemon = Arc::clone(&daemon);
        let spawned = thread::Builder::new().spawn(move || {
            let _slot = slot;
            if let Err(e) = client(stream, &daemon) {
                eprintln!("client: {e}");
            }
        });
        // The closure, with the stream and the slot, is dropped: the client sees the connection close.
        if let Err(e) = spawned {
            eprintln!("cannot start a client thread: {e}");
        }
    }
}

/// Best effort: the connection is closed right after, so a failed write changes nothing. Runs on the accept thread,
/// so a peer that never reads must not hold it.
fn reject(stream: &mut UnixStream, response: &Response) {
    let sent = stream
        .set_write_timeout(Some(Duration::from_secs(1)))
        .map_err(ipc::Error::from);
    if let Err(e) = sent.and_then(|()| ipc::write_message(stream, response)) {
        eprintln!("rejecting a client: {e}");
    }
}

/// Answers requests until the client closes the connection or stays idle. A read error ends it: framing is lost then.
fn client(stream: UnixStream, daemon: &Daemon) -> Result<(), ipc::Error> {
    stream.set_read_timeout(Some(IDLE_TIMEOUT))?;
    stream.set_write_timeout(Some(IDLE_TIMEOUT))?;
    let mut writer = stream.try_clone()?;
    let mut reader = BufReader::new(stream);
    loop {
        let msg = match ipc::read_message(&mut reader) {
            Ok(Some(msg)) => msg,
            Ok(None) => return Ok(()),
            // An idle client, e.g. the Settings page left open: a normal end, not an error.
            Err(ipc::Error::Io(e)) if IDLE.contains(&e.kind()) => return Ok(()),
            Err(e) => return Err(e),
        };
        let response = match ipc::decode::<ipc::Request>(&msg) {
            Ok(request) => handle(daemon, request.cmd),
            Err(e) => e.to_response(),
        };
        ipc::write_message(&mut writer, &response)?;
    }
}

pub fn handle(daemon: &Daemon, cmd: Command) -> Response {
    match cmd {
        Command::Status => status(daemon),
        Command::GenerateKeys => generate_keys(daemon),
        Command::SetProfile(input) => match daemon.store.update_profile(&input) {
            Ok(_) => Response::ok(Reply::Done),
            Err(UpdateProfileError::Invalid(e)) => bad(e),
            Err(e) => internal(e),
        },
        Command::ImportConf { path } => match import(daemon, &path) {
            Ok(()) => Response::ok(Reply::Done),
            Err(e @ (ImportError::BadPath | ImportError::NotRegularFile(_)))
            | Err(e @ (ImportError::TooLarge | ImportError::Conf(_))) => bad(e),
            Err(e) => internal(e),
        },
        Command::ListHomes => match daemon.store.load_homes() {
            Ok(homes) => Response::ok(Reply::Homes {
                homes: homes.iter().map(Home::to_network).collect(),
            }),
            Err(e) => internal(e),
        },
        Command::RemoveHome(network) => remove_home(daemon, &network),
        Command::Up => change(daemon, true, Net::up),
        Command::Down => change(daemon, false, |net, _| net.down()),
        Command::SetKillSwitch { enabled } => change(daemon, false, |net, store| {
            net.set_kill_switch(store, enabled)
        }),
        Command::MarkHome => mark_home(daemon),
    }
}

/// Clears the change flags also when a change panics, so the status does not keep answering from the snapshot.
struct Running<'a>(&'a Daemon);

impl Drop for Running<'_> {
    fn drop(&mut self) {
        self.0.changing.store(false, Ordering::SeqCst);
        self.0.connecting.store(false, Ordering::SeqCst);
    }
}

/// Runs one network change, or answers `busy` while another runs. `up` marks an up for the status.
fn change(
    daemon: &Daemon,
    up: bool,
    op: impl FnOnce(&mut Net, &Store) -> Result<(), Failure>,
) -> Response {
    let Some(_running) = daemon.begin(up) else {
        return Response::error(ErrorCode::Busy, "another VPN change is in progress");
    };
    let mut net = daemon.net.lock().unwrap_or_else(PoisonError::into_inner);
    let result = op(&mut net, &daemon.store);
    daemon.read(&mut net);
    match result {
        Ok(()) => Response::ok(Reply::Done),
        Err(Failure { code, message }) => {
            eprintln!("request failed: {message}");
            Response::error(code, message)
        }
    }
}

/// A full replacement, key included (the user chose this file), so under the key lock and dropping the cache.
fn import(daemon: &Daemon, path: &str) -> Result<(), ImportError> {
    let mut key = daemon.key.lock().unwrap_or_else(PoisonError::into_inner);
    *key = None;
    conf::import(path, &daemon.store).map(drop)
}

fn bad(e: impl std::fmt::Display) -> Response {
    Response::error(ErrorCode::BadRequest, e.to_string())
}

/// Logged in full, answered in full: store and I/O messages name paths and steps, never key material.
fn internal(e: impl std::fmt::Display) -> Response {
    eprintln!("request failed: {e}");
    Response::error(ErrorCode::Internal, e.to_string())
}

fn status(daemon: &Daemon) -> Response {
    match current_status(daemon) {
        Ok(status) => Response::ok(Reply::Status {
            status: Box::new(status),
        }),
        Err(e) => internal(e),
    }
}

fn current_status(daemon: &Daemon) -> Result<Status, Box<dyn std::error::Error>> {
    let (public_key, public_key_qr) = match key_view(daemon)? {
        Some((key, qr)) => (Some(key), qr),
        None => (None, Vec::new()),
    };
    let setting = daemon.store.load_settings()?.kill_switch;
    let net = match daemon.net.try_lock() {
        Ok(net) => Some(net),
        Err(TryLockError::Poisoned(e)) => Some(e.into_inner()),
        Err(TryLockError::WouldBlock) if daemon.changing.load(Ordering::SeqCst) => None,
        // Another status read: quick, so waiting is fine.
        Err(TryLockError::WouldBlock) => {
            Some(daemon.net.lock().unwrap_or_else(PoisonError::into_inner))
        }
    };
    let (last, stats) = match net {
        Some(mut net) => daemon.read(&mut net),
        None => {
            let mut last = daemon
                .last
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone();
            // An up of a tunnel that is not on yet; it retries a fault, so that is not shown meanwhile.
            if daemon.connecting.load(Ordering::SeqCst) && last.state != VpnState::On {
                (last.state, last.reason) = (VpnState::Connecting, None);
            }
            (last, None)
        }
    };
    let Snapshot {
        state,
        reason,
        held,
    } = last;
    // Only a hint: an unreadable homes file must not cost the tile its state.
    let homes = daemon
        .store
        .load_homes()
        .inspect_err(|e| eprintln!("status: {e}"));
    let now = SystemTime::now();
    Ok(Status {
        state,
        reason,
        profile: daemon.store.load_profile()?.map(|p| p.summary()),
        public_key,
        public_key_qr,
        last_handshake_secs: stats
            .and_then(|s| s.handshake_age(now))
            .map(|a| a.as_secs()),
        rx_bytes: stats.map_or(0, |s| s.rx_bytes),
        tx_bytes: stats.map_or(0, |s| s.tx_bytes),
        home_network: match (daemon.gateway(), homes) {
            (Some(gateway), Ok(homes)) => home::is_home(gateway, &homes).unwrap_or(false),
            _ => false,
        },
        // The setting, or routes still in place that the user has to turn off.
        kill_switch: setting || held,
        version: crate::VERSION.into(),
    })
}

fn key_view(daemon: &Daemon) -> Result<KeyView, Box<dyn std::error::Error>> {
    let mut cache = daemon.key.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(view) = &*cache {
        return Ok(view.clone());
    }
    let view = match daemon.store.load_private_key()? {
        Some(k) => {
            let key = k.public_key().to_base64();
            let qr =
                crate::qr::rows(&key).map_err(|e| format!("QR code of the public key: {e}"))?;
            Some((key, qr))
        }
        None => None,
    };
    Ok(cache.insert(view).clone())
}

/// Keeps an existing key: replacing it would lock the tablet out of a server that already knows it.
fn generate_keys(daemon: &Daemon) -> Response {
    let mut cache = daemon.key.lock().unwrap_or_else(PoisonError::into_inner);
    let key = match daemon.store.load_private_key() {
        Ok(Some(key)) => key,
        Ok(None) => match PrivateKey::generate() {
            Ok(key) => match daemon.store.save_private_key(&key) {
                Ok(()) => {
                    *cache = None;
                    key
                }
                Err(e) => return internal(e),
            },
            Err(e) => return internal(format!("generate a key: {e}")),
        },
        Err(e) => return internal(e),
    };
    Response::ok(Reply::PublicKey {
        public_key: key.public_key().to_base64(),
    })
}

/// Stores the current gateway (DESIGN §7). The SSID is optional and not read: the daemon has no Wi-Fi API.
fn mark_home(daemon: &Daemon) -> Response {
    // Unresolved is normal for a moment after joining a network, and unread right after the daemon started.
    let Some(GatewayState::Known(gateway)) = daemon.gateway() else {
        return bad("no gateway known yet: join a network, or try again in a moment");
    };
    match daemon.store.add_home(Home {
        gateway,
        ssid: None,
    }) {
        Ok(_) => Response::ok(Reply::Done),
        Err(e @ StoreError::TooManyHomes { .. }) => bad(e),
        Err(e) => internal(e),
    }
}

/// Removing one that is already gone succeeds: another client may have removed it meanwhile.
fn remove_home(daemon: &Daemon, network: &HomeNetwork) -> Response {
    match Home::from_network(network) {
        Ok(home) => match daemon.store.remove_home(&home.gateway) {
            Ok(_) => Response::ok(Reply::Done),
            Err(e) => internal(e),
        },
        Err(e) => bad(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::tests::input;
    use crate::store::tests::TempDir;
    use rm_common::ipc::{Outcome, Request};
    use rm_common::journal::Journal;
    use std::io::Write;

    fn daemon(name: &str) -> (TempDir, Daemon) {
        let dir = TempDir::new(name);
        let store = Store::open(&dir.0.join("data")).unwrap();
        let net = Net::new(Journal::open(&dir.0.join("journal")).unwrap());
        (dir, Daemon::new(store, net))
    }

    fn code(d: &Daemon, cmd: Command) -> ErrorCode {
        match handle(d, cmd).result {
            Outcome::Error(e) => e.code,
            Outcome::Ok(reply) => panic!("expected an error, got {reply:?}"),
        }
    }

    fn status_of(d: &Daemon) -> Status {
        match handle(d, Command::Status).result {
            Outcome::Ok(Reply::Status { status }) => *status,
            other => panic!("expected a status, got {other:?}"),
        }
    }

    #[test]
    fn keygen_keeps_the_first_key_and_status_shows_it() {
        let (_dir, d) = daemon("server-keygen");
        assert_eq!(status_of(&d).public_key, None);
        let first = handle(&d, Command::GenerateKeys);
        assert_eq!(handle(&d, Command::GenerateKeys), first);
        let Outcome::Ok(Reply::PublicKey { public_key }) = first.result else {
            panic!("expected a public key");
        };
        let status = status_of(&d);
        assert_eq!(status.public_key, Some(public_key));
        assert!(!status.public_key_qr.is_empty());
        assert_eq!(status.state, VpnState::Off);
    }

    #[test]
    fn profile_is_validated_and_reported_without_secrets() {
        let (_dir, d) = daemon("server-profile");
        let mut bad = input();
        bad.endpoint = "no port".into();
        assert_eq!(code(&d, Command::SetProfile(bad)), ErrorCode::BadRequest);
        assert_eq!(
            handle(&d, Command::SetProfile(input())),
            Response::ok(Reply::Done)
        );
        let summary = status_of(&d).profile.unwrap();
        // Host names are stored in lower case.
        assert!(summary.endpoint.eq_ignore_ascii_case(&input().endpoint));
    }

    #[test]
    fn bad_input_and_commands_of_later_builds_are_bad_requests() {
        let (_dir, d) = daemon("server-bad");
        let network = HomeNetwork {
            gateway_ipv4: "not an ip".into(),
            gateway_mac: "02:00:00:00:00:01".into(),
            ssid: None,
        };
        let path = "relative.conf".into();
        let cmds = [
            Command::ImportConf { path },
            Command::RemoveHome(network),
            // The event loop has not read the gateway yet.
            Command::MarkHome,
        ];
        for cmd in cmds {
            assert_eq!(code(&d, cmd), ErrorCode::BadRequest);
        }
        assert_eq!(
            handle(&d, Command::ListHomes),
            Response::ok(Reply::Homes { homes: vec![] })
        );
    }

    #[test]
    fn mark_home_stores_the_gateway_the_event_loop_read_and_status_shows_it() {
        let (_dir, d) = daemon("server-home");
        let home = crate::home::tests::home(1, None);
        d.set_gateway(Some(GatewayState::Unresolved(home.gateway.ip)));
        assert_eq!(code(&d, Command::MarkHome), ErrorCode::BadRequest);
        d.set_gateway(Some(GatewayState::Known(home.gateway)));
        assert!(!status_of(&d).home_network);
        assert_eq!(handle(&d, Command::MarkHome), Response::ok(Reply::Done));
        assert!(status_of(&d).home_network);
        assert_eq!(d.store.load_homes().unwrap(), vec![home]);
        d.set_gateway(Some(GatewayState::None));
        assert!(!status_of(&d).home_network);
    }

    #[test]
    fn the_event_loop_waits_for_a_clients_change_and_never_blocks_it() {
        let (_dir, d) = daemon("server-try-change");
        let held = d.begin(true).unwrap();
        assert!(d.try_change(|_| ()).is_none());
        drop(held);
        assert_eq!(d.try_change(|net| net.tunnel_index()), Some(None));
        assert!(!d.changing.load(Ordering::SeqCst));
    }

    #[test]
    fn status_answers_from_the_last_read_while_a_change_holds_the_network() {
        let (_dir, d) = daemon("server-changing");
        let _net = d.net.lock().unwrap();
        d.changing.store(true, Ordering::SeqCst);
        d.last.lock().unwrap().held = true;
        let status = status_of(&d);
        assert_eq!((status.state, status.kill_switch), (VpnState::Off, true));
        d.connecting.store(true, Ordering::SeqCst);
        assert_eq!(status_of(&d).state, VpnState::Connecting);
    }

    #[test]
    fn tunnel_changes_run_one_at_a_time_and_the_kill_switch_shows_its_setting() {
        let (_dir, d) = daemon("server-tunnel");
        assert_eq!(code(&d, Command::Up), ErrorCode::NoProfile);
        let held = d.change.lock().unwrap();
        assert_eq!(code(&d, Command::Down), ErrorCode::Busy);
        drop(held);
        let kill = Command::SetKillSwitch { enabled: true };
        assert_eq!(handle(&d, kill), Response::ok(Reply::Done));
        let status = status_of(&d);
        assert_eq!((status.state, status.kill_switch), (VpnState::Off, true));
        assert_eq!(handle(&d, Command::Down), Response::ok(Reply::Done));
    }

    #[test]
    fn bind_replaces_a_stale_socket_but_never_a_file() {
        let dir = TempDir::new("server-bind");
        let sock = dir.0.join("sock");
        drop(bind(&sock).unwrap());
        let _listener = bind(&sock).unwrap();
        let mode = fs::metadata(&sock).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let file = dir.0.join("file");
        fs::write(&file, b"keep").unwrap();
        assert!(bind(&file).is_err());
        assert_eq!(fs::read(&file).unwrap(), b"keep");
    }

    #[test]
    fn a_client_gets_one_line_per_request_and_errors_keep_the_connection() {
        let (_dir, d) = daemon("server-client");
        let (ours, theirs) = UnixStream::pair().unwrap();
        let server = thread::spawn(move || client(theirs, &d));
        let mut w = ours.try_clone().unwrap();
        let mut r = io::BufReader::new(ours);
        let mut reply = || -> Response {
            let msg = ipc::read_message(&mut r).unwrap().unwrap();
            serde_json::from_slice(&msg).unwrap()
        };
        w.write_all(b"{\"v\":99,\"cmd\":{\"type\":\"status\"}}\n")
            .unwrap();
        let unsupported = ErrorCode::UnsupportedProtocol;
        assert!(matches!(reply().result, Outcome::Error(e) if e.code == unsupported));
        ipc::write_message(&mut w, &Request::new(Command::ListHomes)).unwrap();
        assert_eq!(reply(), Response::ok(Reply::Homes { homes: vec![] }));
        drop((w, r));
        server.join().unwrap().unwrap();
    }
}
