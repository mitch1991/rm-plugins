//! Versioned JSON protocol between `rm-vpnd` and its clients (CLI, `rm-vpn.so`) over [`crate::paths::SOCKET_PATH`].
//!
//! One message per line: compact JSON and `\n`, at most [`MAX_MESSAGE_SIZE`] bytes including the newline.
//! Request `{"v":1,"cmd":{"type":"up"}}` or `{"v":1,"cmd":{"type":"set_kill_switch","args":{"enabled":true}}}`, response `{"v":1,"result":{"ok":{"type":"done"}}}` or
//! `{"v":1,"result":{"error":{"code":"no_profile","message":"..."}}}`.
//!
//! No secrets in responses: [`Secret`] has no `Serialize` impl, so a response type holding one does not compile.
//! A request field in this module opts in with `serialize_with = "expose_secret"`, which is private for that reason.
//!
//! Adding a field or command needs a [`PROTOCOL_VERSION`] bump once a release has shipped; only new error codes and
//! states decode as `Unknown`. Until the first release, daemon and clients always ship together, so additions stay at
//! version 1 (for example `remove_preshared_key`).

use std::fmt;
use std::io::{self, BufRead, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;

use serde::{Deserialize, Serialize, Serializer};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub const PROTOCOL_VERSION: u32 = 1;
pub const MAX_MESSAGE_SIZE: usize = 64 * 1024;

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub v: u32,
    pub cmd: Command,
}

// Adjacent tagging (`args`) because with internal tagging serde ignores unknown keys next to a unit variant.
/// `ImportConf` takes the path of a WireGuard `.conf` the user copied to the tablet; the daemon moves its values
/// into the store.
#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "type", content = "args")]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Command {
    Status,
    Up,
    Down,
    GenerateKeys,
    SetProfile(ProfileInput),
    ImportConf { path: String },
    MarkHome,
    ListHomes,
    RemoveHome(HomeNetwork),
    SetKillSwitch { enabled: bool },
}

/// Profile as typed in Settings → VPN. Validated by the daemon, not here.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProfileInput {
    pub endpoint: String,
    pub server_public_key: String,
    /// In `set_profile`, absent or blank keeps the saved key: clients never see it, so they cannot send it back.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(serialize_with = "expose_secret")]
    pub preshared_key: Option<Secret>,
    /// Removes the saved pre-shared key; an error together with a `preshared_key`.
    #[serde(default, skip_serializing_if = "is_false")]
    pub remove_preshared_key: bool,
    pub addresses: Vec<String>,
    pub dns: Vec<String>,
    pub mtu: Option<u16>,
    pub persistent_keepalive: Option<u16>,
}

fn is_false(b: &bool) -> bool {
    !b
}

/// A secret sent by a client. `Debug` is redacted and there is deliberately no `Serialize`.
// No `PartialEq` (not constant time, invites comparisons) and no `Clone` (fewer copies in memory).
// Wiped on drop so a key does not linger in the long-running root daemon. The derive emits the `Drop` impl and the
// marker together, so they cannot drift apart.
#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(transparent)]
pub struct Secret(String);

impl Secret {
    pub fn new(value: String) -> Self {
        Secret(value)
    }

    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret(<redacted>)")
    }
}

/// For request fields only (see the module docs).
fn expose_secret<S: Serializer>(value: &Option<Secret>, s: S) -> Result<S::Ok, S::Error> {
    value.as_ref().map(Secret::expose).serialize(s)
}

#[derive(Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Response {
    pub v: u32,
    pub result: Outcome,
}

#[derive(Debug, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Outcome {
    Ok(Reply),
    Error(ErrorReply),
}

impl Request {
    pub fn new(cmd: Command) -> Self {
        Request {
            v: PROTOCOL_VERSION,
            cmd,
        }
    }
}

impl Response {
    pub fn ok(reply: Reply) -> Self {
        Response {
            v: PROTOCOL_VERSION,
            result: Outcome::Ok(reply),
        }
    }

    pub fn error(code: ErrorCode, message: impl Into<String>) -> Self {
        Response {
            v: PROTOCOL_VERSION,
            result: Outcome::Error(ErrorReply {
                code,
                message: message.into(),
            }),
        }
    }
}

#[derive(Debug, Serialize, Deserialize, PartialEq)]
#[serde(tag = "type", content = "args")]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Reply {
    Done,
    Status { status: Box<Status> },
    PublicKey { public_key: String },
    Homes { homes: Vec<HomeNetwork> },
}

#[derive(Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Status {
    pub state: VpnState,
    /// Why the state is `error`, or why the VPN cannot be turned on (for example an unsupported software version).
    pub reason: Option<String>,
    pub profile: Option<ProfileSummary>,
    pub public_key: Option<String>,
    /// QR code of `public_key` as rows of `'1'` (dark) and `'0'` (light) modules without the quiet zone; empty when
    /// there is no key. In the status rather than its own request so it can never disagree with `public_key`.
    /// Defaults (like `version`) so a client can still read the status of a daemon older than these fields.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub public_key_qr: Vec<String>,
    pub last_handshake_secs: Option<u64>,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub home_network: bool,
    pub kill_switch: bool,
    /// Version of `rm-vpnd`, empty from a daemon older than this field.
    #[serde(default)]
    pub version: String,
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq, Clone, Copy)]
#[serde(rename_all = "snake_case")]
pub enum VpnState {
    Off,
    Connecting,
    On,
    Error,
    #[serde(other)]
    Unknown,
}

/// The profile without secrets: the pre-shared key is reported as present or not.
#[derive(Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ProfileSummary {
    pub endpoint: String,
    pub server_public_key: String,
    pub has_preshared_key: bool,
    pub addresses: Vec<String>,
    pub dns: Vec<String>,
    pub mtu: u16,
    pub persistent_keepalive: Option<u16>,
}

/// `RemoveHome` sends back an entry from `ListHomes`; the daemon matches it on gateway IPv4 and MAC, not on its
/// position, so a change made meanwhile by another client cannot make it remove a different network.
#[derive(Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct HomeNetwork {
    pub gateway_ipv4: String,
    pub gateway_mac: String,
    pub ssid: Option<String>,
}

#[derive(Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ErrorReply {
    pub code: ErrorCode,
    pub message: String,
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq, Clone, Copy)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    BadRequest,
    UnsupportedProtocol,
    Forbidden,
    NoProfile,
    NoKey,
    KernelNotSupported,
    Busy,
    Internal,
    /// From a newer daemon; clients still show the `message`.
    #[serde(other)]
    Unknown,
}

#[derive(Debug)]
pub enum Error {
    Io(io::Error),
    TooLarge,
    /// The peer closed the connection in the middle of a message.
    Truncated,
    /// Malformed JSON. Only the position is kept: serde's message can quote the offending value, which may be a
    /// secret typed into the wrong field, and this error ends up in logs and responses.
    /// Holds the error class (syntax, data, eof) and position, built here and never from client input.
    Json(String),
    /// Our own message could not be encoded or is over the limit, so it is the sender's fault, not the peer's.
    Unsendable,
    UnsupportedVersion(u32),
    NotRoot(u32),
}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        Error::Io(e)
    }
}

impl From<serde_json::Error> for Error {
    fn from(e: serde_json::Error) -> Self {
        let at = format!("{}:{}", e.line(), e.column());
        match e.io_error_kind() {
            Some(kind) => Error::Io(kind.into()),
            None => Error::Json(format!("{:?} error at {at}", e.classify())),
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Io(e) => write!(f, "socket error: {e}"),
            Error::TooLarge => write!(f, "message larger than {MAX_MESSAGE_SIZE} bytes"),
            Error::Truncated => write!(f, "connection closed in the middle of a message"),
            Error::Json(detail) => write!(f, "invalid message: {detail}"),
            Error::Unsendable => write!(f, "cannot encode message in {MAX_MESSAGE_SIZE} bytes"),
            Error::UnsupportedVersion(v) => write!(
                f,
                "protocol version {v} is not supported (expected {PROTOCOL_VERSION})"
            ),
            Error::NotRoot(uid) => write!(f, "client uid {uid} is not root"),
        }
    }
}

// No `source()`: `Display` already includes the I/O error, and printing both would repeat it.
impl std::error::Error for Error {}

impl Error {
    /// The response the daemon sends when a request fails before it reaches a handler.
    pub fn to_response(&self) -> Response {
        let code = match self {
            Error::Io(_) | Error::Unsendable => ErrorCode::Internal,
            Error::TooLarge | Error::Truncated | Error::Json(_) => ErrorCode::BadRequest,
            Error::UnsupportedVersion(_) => ErrorCode::UnsupportedProtocol,
            Error::NotRoot(_) => ErrorCode::Forbidden,
        };
        Response::error(code, self.to_string())
    }
}

/// Reads one message without its newline. The buffer is wiped on drop because it may hold a pre-shared key. `Ok(None)` means the peer closed the connection between messages. After
/// any `Err` (including a read timeout) the partial line is lost and framing is out of sync: close the connection.
pub fn read_message<R: BufRead>(r: &mut R) -> Result<Option<Zeroizing<Vec<u8>>>, Error> {
    let mut buf = Zeroizing::new(Vec::new());
    let n = r
        .by_ref()
        .take(MAX_MESSAGE_SIZE as u64)
        .read_until(b'\n', &mut buf)?;
    match buf.pop() {
        _ if n == 0 => Ok(None),
        Some(b'\n') => Ok(Some(buf)),
        _ if n == MAX_MESSAGE_SIZE => Err(Error::TooLarge),
        _ => Err(Error::Truncated),
    }
}

/// Writes one message. serde_json escapes newlines inside strings, so the output is always a single line.
pub fn write_message<W: Write, T: Serialize>(w: &mut W, msg: &T) -> Result<(), Error> {
    let mut buf = Zeroizing::new(serde_json::to_vec(msg).map_err(|_| Error::Unsendable)?);
    buf.push(b'\n');
    if buf.len() > MAX_MESSAGE_SIZE {
        return Err(Error::Unsendable);
    }
    w.write_all(&buf)?;
    w.flush()?;
    Ok(())
}

/// Only `v`, read first so an old or new client gets "unsupported version" rather than "unknown command".
#[derive(Deserialize)]
struct Versioned {
    v: u32,
}

/// Decodes a [`Request`] (daemon side) or a [`Response`] (client side).
pub fn decode<'a, T: Deserialize<'a>>(msg: &'a [u8]) -> Result<T, Error> {
    let Versioned { v } = serde_json::from_slice(msg)?;
    if v != PROTOCOL_VERSION {
        return Err(Error::UnsupportedVersion(v));
    }
    Ok(serde_json::from_slice(msg)?)
}

/// The socket is created by root but reachable by any local process, so the daemon checks the peer itself.
pub fn authorize_peer(stream: &UnixStream) -> Result<(), Error> {
    check_uid(peer_uid(stream)?)
}

fn check_uid(uid: u32) -> Result<(), Error> {
    (uid == 0).then_some(()).ok_or(Error::NotRoot(uid))
}

/// `UnixStream::peer_cred` is still unstable, so this calls `getsockopt(SO_PEERCRED)` directly.
pub fn peer_uid(stream: &UnixStream) -> io::Result<u32> {
    let mut cred = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: the fd is open for the lifetime of `stream`, and `cred`/`len` are valid for writes of the size passed.
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut cred as *mut libc::ucred).cast(),
            &mut len,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    if len as usize != std::mem::size_of::<libc::ucred>() {
        return Err(io::Error::other("short SO_PEERCRED result"));
    }
    Ok(cred.uid)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_zeroize_empties_the_value() {
        let mut s = Secret::new("hunter2-psk".into());
        s.zeroize();
        assert!(s.expose().is_empty());
    }

    const PROFILE: &str = r#"{"endpoint":"vpn.example.org:51820","server_public_key":"k","preshared_key":"hunter2-psk","addresses":["10.0.0.2/32"],"dns":["10.0.0.1"],"mtu":null,"persistent_keepalive":25}"#;

    fn profile() -> ProfileInput {
        serde_json::from_str(PROFILE).unwrap()
    }

    fn line(msg: &impl Serialize) -> String {
        let mut out = Vec::new();
        write_message(&mut out, msg).unwrap();
        assert_eq!(out.pop(), Some(b'\n'));
        String::from_utf8(out).unwrap()
    }

    fn code(e: &Error) -> ErrorCode {
        let Outcome::Error(reply) = e.to_response().result else {
            panic!("{e:?} must map to an error response");
        };
        assert_eq!(reply.message, e.to_string());
        reply.code
    }

    #[test]
    fn messages_round_trip_with_stable_shape() {
        let up = Request::new(Command::Up);
        assert_eq!(line(&up), r#"{"v":1,"cmd":{"type":"up"}}"#);
        let kill = Request::new(Command::SetKillSwitch { enabled: true });
        let kill_json = r#"{"v":1,"cmd":{"type":"set_kill_switch","args":{"enabled":true}}}"#;
        assert_eq!(line(&kill), kill_json);
        let path = "/home/root/wg0.conf".into();
        for cmd in [
            Command::Status,
            Command::Down,
            Command::GenerateKeys,
            Command::SetProfile(profile()),
            Command::ImportConf { path },
            Command::MarkHome,
            Command::ListHomes,
            Command::RemoveHome(HomeNetwork {
                gateway_ipv4: "192.168.1.1".into(),
                gateway_mac: "02:00:00:00:00:01".into(),
                ssid: None,
            }),
        ] {
            let json = line(&Request::new(cmd));
            assert_eq!(line(&decode::<Request>(json.as_bytes()).unwrap()), json);
        }
        let done = Response::ok(Reply::Done);
        assert_eq!(line(&done), r#"{"v":1,"result":{"ok":{"type":"done"}}}"#);
        let status = r#"{"v":1,"result":{"ok":{"type":"status","args":{"status":{"state":"error","reason":"no handshake","profile":null,"public_key":"K","public_key_qr":["10","01"],"last_handshake_secs":180,"rx_bytes":1,"tx_bytes":2,"home_network":false,"kill_switch":true,"version":"0.1.0"}}}}}"#;
        let decoded = decode::<Response>(status.as_bytes()).unwrap();
        assert_eq!(line(&decoded), status);
        // A daemon older than `public_key_qr` and `version` still decodes, with both empty.
        let old = status
            .replace(r#","public_key_qr":["10","01"]"#, "")
            .replace(r#","version":"0.1.0""#, "");
        let Outcome::Ok(Reply::Status { status: old }) =
            decode::<Response>(old.as_bytes()).unwrap().result
        else {
            panic!("not a status");
        };
        assert!(old.public_key_qr.is_empty() && old.version.is_empty());
        let err = Response::error(ErrorCode::NoProfile, "set up a profile first");
        let err_json = r#"{"v":1,"result":{"error":{"code":"no_profile","message":"set up a profile first"}}}"#;
        assert_eq!(line(&err), err_json);
        let newer = decode::<Response>(err_json.replace("no_profile", "new_code").as_bytes());
        let unknown = Response::error(ErrorCode::Unknown, "set up a profile first");
        assert_eq!(newer.unwrap(), unknown);
    }

    #[test]
    fn preshared_key_removal_is_explicit_and_optional() {
        // Absent in older requests and in the stored profile file, so it defaults to keeping the key.
        assert!(!profile().remove_preshared_key);
        let removal = PROFILE.replace(
            r#""preshared_key":"hunter2-psk""#,
            r#""remove_preshared_key":true"#,
        );
        let input: ProfileInput = serde_json::from_str(&removal).unwrap();
        assert!(input.remove_preshared_key && input.preshared_key.is_none());
        assert_eq!(line(&input), removal);
        assert!(!line(&profile()).contains("remove_preshared_key"));
    }

    #[test]
    fn rejects_unknown_fields_commands_and_versions() {
        for bad in [
            r#"{"v":1,"cmd":{"type":"up"},"x":1}"#,
            r#"{"v":1,"cmd":{"type":"up","force":true}}"#,
            r#"{"v":1,"cmd":{"type":"up","args":{"force":true}}}"#,
            r#"{"v":1,"cmd":{"type":"set_kill_switch","args":{"enabled":true,"x":1}}}"#,
            r#"{"v":1,"cmd":{"type":"reboot"}}"#,
            r#"{"cmd":{"type":"up"}}"#,
            "not json",
        ] {
            let e = decode::<Request>(bad.as_bytes()).unwrap_err();
            assert!(matches!(e, Error::Json(_)), "{bad}: {e:?}");
            assert_eq!(code(&e), ErrorCode::BadRequest);
        }
        // The version is checked first, so a newer client with a new command learns the real reason.
        let e = decode::<Request>(br#"{"v":2,"cmd":{"type":"new_thing"}}"#).unwrap_err();
        assert!(matches!(e, Error::UnsupportedVersion(2)), "{e:?}");
        assert_eq!(code(&e), ErrorCode::UnsupportedProtocol);
    }

    #[test]
    fn secrets_stay_out_of_debug_and_errors() {
        let req = Request::new(Command::SetProfile(profile()));
        assert!(!format!("{req:?}").contains("hunter2"));
        // The request itself must carry the key to the daemon.
        let set_json = format!(r#"{{"v":1,"cmd":{{"type":"set_profile","args":{PROFILE}}}}}"#);
        assert_eq!(line(&req), set_json);
        // A secret typed into the wrong field is not echoed back in the error.
        let wrong = br#"{"v":1,"cmd":{"type":"set_profile","args":{"endpoint":"e","server_public_key":"k","addresses":[],"dns":[],"mtu":"hunter2","persistent_keepalive":null}}}"#;
        let e = decode::<Request>(wrong).unwrap_err();
        assert_eq!(e.to_string(), "invalid message: Data error at 1:121");
        assert!(!format!("{e} {e:?}").contains("hunter2"));
        assert!(!line(&e.to_response()).contains("hunter2"));
    }

    #[test]
    fn framing_enforces_the_size_limit() {
        let mut input = &b"{\"a\":1}\n{\"b\":2}\n"[..];
        assert_eq!(&*read_message(&mut input).unwrap().unwrap(), b"{\"a\":1}");
        assert_eq!(&*read_message(&mut input).unwrap().unwrap(), b"{\"b\":2}");
        assert!(read_message(&mut input).unwrap().is_none());
        let read = |bytes: &[u8]| read_message(&mut &bytes[..]);
        let mut exact = vec![b' '; MAX_MESSAGE_SIZE - 1];
        exact.push(b'\n');
        assert_eq!(read(&exact).unwrap().unwrap().len(), MAX_MESSAGE_SIZE - 1);
        assert!(matches!(read(&exact[..9]), Err(Error::Truncated)));
        let over = [b' '; MAX_MESSAGE_SIZE + 1];
        assert!(matches!(read(&over), Err(Error::TooLarge)));
        let big = "x".repeat(MAX_MESSAGE_SIZE);
        let e = write_message(&mut Vec::new(), &big).unwrap_err();
        // An oversized reply is the daemon's failure, not a bad request.
        assert_eq!(code(&e), ErrorCode::Internal);
    }

    #[test]
    fn only_root_peers_are_authorized() {
        let (a, b) = UnixStream::pair().unwrap();
        // SAFETY: getuid has no preconditions.
        let me = unsafe { libc::getuid() };
        assert_eq!(peer_uid(&a).unwrap(), me);
        assert_eq!(authorize_peer(&b).is_ok(), me == 0);
        assert!(check_uid(0).is_ok());
        let e = check_uid(1000).unwrap_err();
        assert!(matches!(e, Error::NotRoot(1000)));
        assert_eq!(code(&e), ErrorCode::Forbidden);
    }
}
