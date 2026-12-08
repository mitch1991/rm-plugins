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
use crate::home::{self, GatewayState, Home};
use crate::keys::PrivateKey;
use crate::route::Routes;
use crate::store::{Store, StoreError, UpdateProfileError};

/// A client idle this long is dropped, so a stuck one cannot hold a thread forever.
const IDLE_TIMEOUT: Duration = Duration::from_secs(60);
/// More than the tile, the Settings page and a CLI need at once.
const MAX_CLIENTS: usize = 8;

/// What the daemon serves. The tunnel commands come with T13b2.
pub struct Daemon {
    pub store: Store,
    /// Set at start when the kill switch of a crashed daemon was kept (`teardown::recover`).
    pub kill_switch_held: bool,
    /// Why start-up recovery failed. Shown as the error state; the journal is kept for the next start.
    pub fault: Option<String>,
    /// Serialises `generate_keys`, so two clients never save different keys.
    keygen: Mutex<()>,
}

impl Daemon {
    pub fn new(store: Store, kill_switch_held: bool, fault: Option<String>) -> Self {
        Daemon {
            store,
            kill_switch_held,
            fault,
            keygen: Mutex::new(()),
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

/// Accepts clients until the listener fails.
pub fn serve(listener: UnixListener, daemon: Arc<Daemon>) -> io::Result<()> {
    let clients = Arc::new(AtomicUsize::new(0));
    for stream in listener.incoming() {
        let mut stream = match stream {
            Ok(s) => s,
            // A client that gave up before the accept: not the listener's fault.
            Err(e) if e.raw_os_error() == Some(libc::ECONNABORTED) => continue,
            Err(e) => return Err(e),
        };
        if let Err(e) = ipc::authorize_peer(&stream) {
            reject(&mut stream, &e.to_response());
            continue;
        }
        if clients.fetch_add(1, Ordering::SeqCst) >= MAX_CLIENTS {
            clients.fetch_sub(1, Ordering::SeqCst);
            reject(
                &mut stream,
                &Response::error(ErrorCode::Busy, "too many clients"),
            );
            continue;
        }
        let (daemon, slot) = (Arc::clone(&daemon), Arc::clone(&clients));
        let spawned = thread::Builder::new().spawn(move || {
            if let Err(e) = client(stream, &daemon) {
                eprintln!("client: {e}");
            }
            slot.fetch_sub(1, Ordering::SeqCst);
        });
        if let Err(e) = spawned {
            // The closure, and with it the stream, is dropped: the client sees the connection close.
            clients.fetch_sub(1, Ordering::SeqCst);
            eprintln!("cannot start a client thread: {e}");
        }
    }
    Ok(())
}

/// Best effort: the connection is closed right after, so a failed write changes nothing.
fn reject(stream: &mut UnixStream, response: &Response) {
    if let Err(e) = ipc::write_message(stream, response) {
        eprintln!("rejecting a client: {e}");
    }
}

/// Answers requests until the client closes the connection. A read error ends it: framing is lost then.
fn client(stream: UnixStream, daemon: &Daemon) -> Result<(), ipc::Error> {
    stream.set_read_timeout(Some(IDLE_TIMEOUT))?;
    stream.set_write_timeout(Some(IDLE_TIMEOUT))?;
    let mut writer = stream.try_clone()?;
    let mut reader = BufReader::new(stream);
    while let Some(msg) = ipc::read_message(&mut reader)? {
        let response = match ipc::decode::<ipc::Request>(&msg) {
            Ok(request) => handle(daemon, request.cmd),
            Err(e) => e.to_response(),
        };
        ipc::write_message(&mut writer, &response)?;
    }
    Ok(())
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
        // A full replacement, key included: the user chose this file.
        Command::ImportConf { path } => match conf::import(&path, &daemon.store) {
            Ok(_) => Response::ok(Reply::Done),
            Err(e @ (ImportError::BadPath | ImportError::NotRegularFile(_)))
            | Err(e @ (ImportError::TooLarge | ImportError::Conf(_))) => bad(e),
            Err(e) => internal(e),
        },
        Command::MarkHome => mark_home(daemon),
        Command::ListHomes => match daemon.store.load_homes() {
            Ok(homes) => Response::ok(Reply::Homes {
                homes: homes.iter().map(Home::to_network).collect(),
            }),
            Err(e) => internal(e),
        },
        Command::RemoveHome(network) => remove_home(daemon, &network),
        Command::Up | Command::Down | Command::SetKillSwitch { .. } => Response::error(
            ErrorCode::Internal,
            "this rm-vpnd cannot switch the tunnel yet; install a release that can",
        ),
    }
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
    let public_key = daemon
        .store
        .load_private_key()?
        .map(|k| k.public_key().to_base64());
    let public_key_qr = match &public_key {
        Some(key) => crate::qr::rows(key).map_err(|e| format!("QR code of the public key: {e}"))?,
        None => Vec::new(),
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
        home_network: at_home(daemon),
        kill_switch: daemon.kill_switch_held,
        version: crate::VERSION.into(),
    })
}

/// Information only (DESIGN §7a). A failure is logged and reads as "not home": the status is still useful.
fn at_home(daemon: &Daemon) -> bool {
    let homes = daemon.store.load_homes().map_err(|e| e.to_string());
    let current = Routes::open().and_then(|mut r| home::current_gateway(&mut r, None));
    match (homes, current.map_err(|e| e.to_string())) {
        (Ok(homes), Ok(current)) => home::is_home(current, &homes).unwrap_or(false),
        (Err(e), _) | (_, Err(e)) => {
            eprintln!("home network check: {e}");
            false
        }
    }
}

/// Keeps an existing key: replacing it would lock the tablet out of a server that already knows it.
fn generate_keys(daemon: &Daemon) -> Response {
    let _guard = daemon.keygen.lock().unwrap_or_else(PoisonError::into_inner);
    let key = match daemon.store.load_private_key() {
        Ok(Some(key)) => key,
        Ok(None) => match PrivateKey::generate() {
            Ok(key) => match daemon.store.save_private_key(&key) {
                Ok(()) => key,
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

fn mark_home(daemon: &Daemon) -> Response {
    let current = Routes::open().and_then(|mut r| home::current_gateway(&mut r, None));
    let gateway = match current {
        Ok(GatewayState::Known(gw)) => gw,
        Ok(GatewayState::Unresolved(_)) => {
            return Response::error(
                ErrorCode::Busy,
                "the gateway's address is not known yet, try again in a moment",
            )
        }
        Ok(GatewayState::None) => return bad("not connected to a network"),
        Err(e) => return internal(e),
    };
    // No SSID: the daemon reads none (the gateway is what is matched, DESIGN §7).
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
    let home = match Home::from_network(network) {
        Ok(h) => h,
        Err(e) => return bad(e),
    };
    match daemon.store.remove_home(&home.gateway) {
        Ok(_) => Response::ok(Reply::Done),
        Err(e) => internal(e),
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

    fn no_homes() -> Response {
        Response::ok(Reply::Homes { homes: vec![] })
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
        assert_eq!(
            (status.state, status.version.as_str()),
            (VpnState::Off, crate::VERSION)
        );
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
    fn bad_import_paths_and_home_entries_are_bad_requests() {
        let (_dir, d) = daemon("server-bad");
        let path = "relative.conf".into();
        assert_eq!(
            code(&d, Command::ImportConf { path }),
            ErrorCode::BadRequest
        );
        let network = HomeNetwork {
            gateway_ipv4: "not an ip".into(),
            gateway_mac: "02:00:00:00:00:01".into(),
            ssid: None,
        };
        assert_eq!(
            code(&d, Command::RemoveHome(network)),
            ErrorCode::BadRequest
        );
        assert_eq!(handle(&d, Command::ListHomes), no_homes());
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
    fn tunnel_commands_are_refused_until_they_exist() {
        let (_dir, d) = daemon("server-tunnel");
        let kill = Command::SetKillSwitch { enabled: true };
        for cmd in [Command::Up, Command::Down, kill] {
            assert_eq!(code(&d, cmd), ErrorCode::Internal);
        }
    }

    #[test]
    fn bind_replaces_a_stale_socket_but_never_a_file() {
        let dir = TempDir::new("server-bind");
        let sock = dir.0.join("sock");
        drop(bind(&sock).unwrap());
        let listener = bind(&sock).unwrap();
        let mode = fs::metadata(&sock).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        drop(listener);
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
        assert_eq!(reply(), no_homes());
        drop((w, r));
        server.join().unwrap().unwrap();
    }
}
