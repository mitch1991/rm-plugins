//! The socket server (DESIGN §3): one thread per client, requests answered in order. Root only
//! ([`ipc::authorize_peer`]), so a client is the UI extension in xochitl or the CLI.

use std::fs;
use std::io::{self, BufReader};
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;
use std::time::Duration;

use rm_common::ipc::{self, Command, ErrorCode, HomeNetwork, Reply, Response, Status, VpnState};

use crate::conf::{self, ImportError};
use crate::home::Home;
use crate::keys::PrivateKey;
use crate::store::{Store, UpdateProfileError};

/// A client idle this long is dropped, so a stuck one cannot hold a thread forever.
const IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const IDLE: [io::ErrorKind; 2] = [io::ErrorKind::WouldBlock, io::ErrorKind::TimedOut];
/// More than the tile, the Settings page and a CLI need at once.
const MAX_CLIENTS: usize = 8;

/// What the daemon serves. The tunnel commands come with T13b2.
pub struct Daemon {
    pub store: Store,
    /// Set at start when the kill switch of a crashed daemon was kept (`teardown::recover`).
    pub kill_switch_held: bool,
    /// Why start-up recovery failed. Shown as the error state; the journal is kept for the next start.
    pub fault: Option<String>,
    /// The public key and its QR matrix, `None` until loaded: the tile polls `status` every 5 s, so they are built
    /// once (T17f). The lock also serialises key changes (keygen, import), so clients never save different keys.
    key: Mutex<Option<KeyView>>,
}

type KeyView = Option<(String, Vec<String>)>;

impl Daemon {
    pub fn new(store: Store, kill_switch_held: bool, fault: Option<String>) -> Self {
        Daemon {
            store,
            kill_switch_held,
            fault,
            key: Mutex::new(None),
        }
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
        // Expected in this build, not a fault: the message tells the user what to do.
        Command::Up | Command::Down | Command::SetKillSwitch { .. } | Command::MarkHome => {
            bad("not available in this rm-vpnd version; install a newer release")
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
    let state = match daemon.fault {
        Some(_) => VpnState::Error,
        None => VpnState::Off,
    };
    Ok(Status {
        state,
        reason: daemon.fault.clone(),
        profile: daemon.store.load_profile()?.map(|p| p.summary()),
        public_key,
        public_key_qr,
        last_handshake_secs: None,
        rx_bytes: 0,
        tx_bytes: 0,
        // Home detection comes with the watcher (T13b3), which already follows the gateway.
        home_network: false,
        kill_switch: daemon.kill_switch_held,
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
    use std::io::Write;

    fn daemon(name: &str) -> (TempDir, Daemon) {
        let dir = TempDir::new(name);
        let store = Store::open(&dir.0.join("data")).unwrap();
        (dir, Daemon::new(store, false, None))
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
        let kill = Command::SetKillSwitch { enabled: true };
        let mut cmds = vec![
            Command::ImportConf { path },
            Command::RemoveHome(network),
            kill,
        ];
        cmds.extend([Command::Up, Command::Down, Command::MarkHome]);
        for cmd in cmds {
            assert_eq!(code(&d, cmd), ErrorCode::BadRequest);
        }
        assert_eq!(
            handle(&d, Command::ListHomes),
            Response::ok(Reply::Homes { homes: vec![] })
        );
    }

    #[test]
    fn a_failed_recovery_shows_as_the_error_state() {
        let (_dir, mut d) = daemon("server-fault");
        (d.kill_switch_held, d.fault) = (true, Some("undo failed".into()));
        let status = status_of(&d);
        assert_eq!(
            (status.state, status.reason.as_deref()),
            (VpnState::Error, Some("undo failed"))
        );
        assert!(status.kill_switch);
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
