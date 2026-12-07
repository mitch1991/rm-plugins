//! A minimal blocking D-Bus system bus client: SASL `EXTERNAL` auth, `Hello`, and method calls with little-endian
//! marshalling. Enough for systemd-resolved (DESIGN §8) and logind's sleep signal (DESIGN §7a) without an async
//! stack; no fd passing.

use std::fmt;
use std::io::{self, Read, Write};
use std::num::NonZeroU32;
use std::os::fd::{AsFd, BorrowedFd};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::{Duration, Instant};

pub const SYSTEM_BUS: &str = "/run/dbus/system_bus_socket";
/// A hung bus or service must not hang the daemon's control path: the deadline for a whole call (or the auth).
const REPLY_TIMEOUT: Duration = Duration::from_secs(10);
/// Far above any reply the daemon asks for; a larger message is an error, not a large allocation.
const MAX_MESSAGE: usize = 1 << 20;
const MAX_AUTH_LINE: usize = 512;

const METHOD_CALL: u8 = 1;
const METHOD_RETURN: u8 = 2;
const ERROR: u8 = 3;
const SIGNAL: u8 = 4;
/// Header flag: do not D-Bus-activate the destination if it is not running.
const NO_AUTO_START: u8 = 2;
// Header field codes.
const PATH: u8 = 1;
const INTERFACE: u8 = 2;
const MEMBER: u8 = 3;
const ERROR_NAME: u8 = 4;
const REPLY_SERIAL: u8 = 5;
const DESTINATION: u8 = 6;
const SENDER: u8 = 7;
const SIGNATURE: u8 = 8;
const UNIX_FDS: u8 = 9;

#[derive(Debug)]
pub enum DbusError {
    /// A failed socket operation, or a timeout waiting for the reply.
    Io {
        op: &'static str,
        source: io::Error,
    },
    /// The bus did not accept `AUTH EXTERNAL`.
    Auth,
    Malformed(&'static str),
    /// A value the caller passed cannot be sent (nothing was sent, the connection is still good).
    InvalidArgument(&'static str),
    /// The called service answered with an error: its D-Bus error name and message.
    Remote {
        name: String,
        message: String,
    },
}

impl fmt::Display for DbusError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DbusError::Io { op, source } => write!(f, "D-Bus: {op}: {source}"),
            DbusError::Auth => write!(f, "D-Bus: the bus rejected authentication"),
            DbusError::Malformed(reason) => write!(f, "D-Bus: malformed message: {reason}"),
            DbusError::InvalidArgument(what) => write!(f, "D-Bus: invalid argument: {what}"),
            DbusError::Remote { name, message } => write!(f, "D-Bus: {name}: {message}"),
        }
    }
}

impl std::error::Error for DbusError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            DbusError::Io { source, .. } => Some(source),
            _ => None,
        }
    }
}

fn io_err(op: &'static str) -> impl FnOnce(io::Error) -> DbusError {
    move |source| DbusError::Io { op, source }
}

/// Marshals values. Alignment is relative to the buffer start, which is the message start for the header and the
/// (8-aligned) body start for a body, as the spec requires. The caller writes the matching signature.
#[derive(Default)]
pub struct Writer {
    buf: Vec<u8>,
    /// A string had a NUL byte (e.g. a typed host name): [`Writer::finish`] fails rather than upset the bus.
    nul: bool,
}

impl Writer {
    /// Also starts a struct (`align(8)`).
    pub fn align(&mut self, n: usize) {
        self.buf.resize(self.buf.len().next_multiple_of(n), 0);
    }

    pub fn finish(self) -> Result<Vec<u8>, DbusError> {
        match self.nul {
            true => Err(DbusError::InvalidArgument("string with a NUL byte")),
            false => Ok(self.buf),
        }
    }

    pub fn u8(&mut self, v: u8) {
        self.buf.push(v);
    }

    pub fn u32(&mut self, v: u32) {
        self.align(4);
        self.buf.extend(v.to_le_bytes());
    }

    pub fn i32(&mut self, v: i32) {
        self.u32(u32::from_le_bytes(v.to_le_bytes()));
    }

    pub fn u64(&mut self, v: u64) {
        self.align(8);
        self.buf.extend(v.to_le_bytes());
    }

    pub fn bool(&mut self, v: bool) {
        self.u32(v.into());
    }

    /// `s` and `o`.
    pub fn str(&mut self, v: &str) {
        self.nul |= v.contains('\0');
        self.u32(len32(v.len()));
        self.buf.extend(v.as_bytes());
        self.buf.push(0);
    }

    pub fn sig(&mut self, v: &str) {
        self.buf
            .push(u8::try_from(v.len()).expect("signatures are constants"));
        self.buf.extend(v.as_bytes());
        self.buf.push(0);
    }

    /// An array of elements aligned to `align` (8 for structs): length, padding, then the elements.
    pub fn array(&mut self, align: usize, elements: impl FnOnce(&mut Writer)) {
        self.u32(0);
        let at = self.buf.len() - 4;
        self.align(align);
        let start = self.buf.len();
        elements(self);
        let len = len32(self.buf.len() - start);
        self.buf[at..at + 4].copy_from_slice(&len.to_le_bytes());
    }

    /// `ay`.
    pub fn bytes(&mut self, v: &[u8]) {
        self.array(1, |w| w.buf.extend(v));
    }
}

/// The daemon only marshals constants, addresses and host names; anything near 4 GiB is a bug.
fn len32(n: usize) -> u32 {
    u32::try_from(n).expect("D-Bus values are far below 4 GiB")
}

/// Unmarshals values; positions are relative to the message (or body) start, like [`Writer`].
pub struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    pub fn new(buf: &'a [u8]) -> Self {
        Reader { buf, pos: 0 }
    }

    pub fn is_empty(&self) -> bool {
        self.pos >= self.buf.len()
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], DbusError> {
        let end = self.pos.checked_add(n).filter(|&e| e <= self.buf.len());
        let end = end.ok_or(DbusError::Malformed("truncated"))?;
        let bytes = &self.buf[self.pos..end];
        self.pos = end;
        Ok(bytes)
    }

    pub fn align(&mut self, n: usize) -> Result<(), DbusError> {
        self.take(self.pos.next_multiple_of(n) - self.pos).map(drop)
    }

    pub fn u8(&mut self) -> Result<u8, DbusError> {
        Ok(self.take(1)?[0])
    }

    fn le<const N: usize>(&mut self) -> Result<[u8; N], DbusError> {
        self.align(N)?;
        Ok(self.take(N)?.try_into().expect("took N bytes"))
    }

    pub fn u32(&mut self) -> Result<u32, DbusError> {
        self.le().map(u32::from_le_bytes)
    }

    pub fn i32(&mut self) -> Result<i32, DbusError> {
        self.le().map(i32::from_le_bytes)
    }

    pub fn u64(&mut self) -> Result<u64, DbusError> {
        self.le().map(u64::from_le_bytes)
    }

    pub fn bool(&mut self) -> Result<bool, DbusError> {
        match self.u32()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(DbusError::Malformed("boolean not 0 or 1")),
        }
    }

    fn text(&mut self, len: usize) -> Result<&'a str, DbusError> {
        let bytes = self.take(len)?;
        if self.u8()? != 0 || bytes.contains(&0) {
            return Err(DbusError::Malformed("string without a single, final NUL"));
        }
        std::str::from_utf8(bytes).map_err(|_| DbusError::Malformed("string not UTF-8"))
    }

    /// `s` and `o`.
    pub fn str(&mut self) -> Result<&'a str, DbusError> {
        let len = self.u32()? as usize;
        self.text(len)
    }

    pub fn sig(&mut self) -> Result<&'a str, DbusError> {
        let len = self.u8()?.into();
        self.text(len)
    }

    /// An array of elements aligned to `align`: returns a reader over the elements, to read until it is empty.
    pub fn array(&mut self, align: usize) -> Result<Reader<'a>, DbusError> {
        let len = self.u32()? as usize;
        self.align(align)?;
        let start = self.pos;
        self.take(len)?;
        Ok(Reader {
            buf: &self.buf[..self.pos],
            pos: start,
        })
    }

    /// `ay`.
    pub fn bytes(&mut self) -> Result<&'a [u8], DbusError> {
        let elements = self.array(1)?;
        Ok(&elements.buf[elements.pos..])
    }
}

/// The method to call: bus name, object path, interface, member.
pub struct Call<'a> {
    pub destination: &'a str,
    pub path: &'a str,
    pub interface: &'a str,
    pub member: &'a str,
    /// Sets `NO_AUTO_START`: a call that only matters to a running service must not start it.
    pub no_auto_start: bool,
}

const ADD_MATCH: Call = Call {
    destination: "org.freedesktop.DBus",
    path: "/org/freedesktop/DBus",
    interface: "org.freedesktop.DBus",
    member: "AddMatch",
    no_auto_start: false,
};

/// One header field: code, signature and value, as a struct of a byte and a variant.
fn field(w: &mut Writer, code: u8, sig: &str, value: impl FnOnce(&mut Writer)) {
    w.align(8);
    w.u8(code);
    w.sig(sig);
    value(w);
}

/// The serial is non-zero: the bus disconnects a client that sends serial 0.
fn method_call(
    serial: NonZeroU32,
    call: &Call,
    signature: &str,
    body: &[u8],
) -> Result<Vec<u8>, DbusError> {
    let mut w = Writer::default();
    let flags = if call.no_auto_start { NO_AUTO_START } else { 0 };
    w.buf.extend([b'l', METHOD_CALL, flags, 1]);
    w.u32(len32(body.len()));
    w.u32(serial.get());
    w.array(8, |w| {
        field(w, PATH, "o", |w| w.str(call.path));
        field(w, INTERFACE, "s", |w| w.str(call.interface));
        field(w, MEMBER, "s", |w| w.str(call.member));
        field(w, DESTINATION, "s", |w| w.str(call.destination));
        if !signature.is_empty() {
            field(w, SIGNATURE, "g", |w| w.sig(signature));
        }
    });
    w.align(8);
    w.buf.extend(body);
    w.finish()
}

/// The header fields of a received message that a caller needs.
#[derive(Debug, Default, PartialEq)]
struct Header {
    kind: u8,
    reply_serial: Option<u32>,
    error_name: Option<String>,
    path: Option<String>,
    interface: Option<String>,
    member: Option<String>,
    destination: Option<String>,
    signature: String,
}

/// Skips a header field the spec defines but this parser does not need, or a future one (to be ignored). All are
/// basic types so far; a container-typed one is rejected rather than misread.
fn skip_basic(r: &mut Reader, sig: &str) -> Result<(), DbusError> {
    match sig {
        "y" => r.u8().map(drop),
        "n" | "q" => r.le::<2>().map(drop),
        "b" | "i" | "u" | "h" => r.le::<4>().map(drop),
        "x" | "t" | "d" => r.le::<8>().map(drop),
        "s" | "o" => r.str().map(drop),
        "g" => r.sig().map(drop),
        _ => Err(DbusError::Malformed("container-typed header field")),
    }
}

/// Total message length from the 16 fixed header bytes.
fn message_len(fixed: &[u8; 16]) -> Result<usize, DbusError> {
    if fixed[0] != b'l' || fixed[3] != 1 {
        return Err(DbusError::Malformed("not a little-endian D-Bus 1 message"));
    }
    let mut r = Reader::new(fixed);
    r.take(4)?;
    let body = r.u32()? as usize;
    r.u32()?;
    let fields = r.u32()? as usize;
    let len = (16 + fields.min(MAX_MESSAGE)).next_multiple_of(8) + body.min(MAX_MESSAGE);
    match len <= MAX_MESSAGE {
        true => Ok(len),
        false => Err(DbusError::Malformed("message too large")),
    }
}

fn parse(msg: &[u8]) -> Result<(Header, &[u8]), DbusError> {
    let fixed = msg.first_chunk().ok_or(DbusError::Malformed("truncated"))?;
    if message_len(fixed)? != msg.len() {
        return Err(DbusError::Malformed("length mismatch"));
    }
    let kind = msg[1];
    if !(METHOD_CALL..=SIGNAL).contains(&kind) {
        return Err(DbusError::Malformed("unknown message type"));
    }
    let mut header = Header {
        kind,
        ..Header::default()
    };
    let mut r = Reader::new(msg);
    r.take(12)?;
    let mut fields = r.array(8)?;
    while !fields.is_empty() {
        fields.align(8)?;
        let code = fields.u8()?;
        let sig = fields.sig()?;
        let expected = match code {
            0 => return Err(DbusError::Malformed("header field code 0")),
            PATH => Some("o"),
            INTERFACE | MEMBER | ERROR_NAME | DESTINATION | SENDER => Some("s"),
            REPLY_SERIAL | UNIX_FDS => Some("u"),
            SIGNATURE => Some("g"),
            _ => None,
        };
        if expected.is_some_and(|e| e != sig) {
            return Err(DbusError::Malformed("header field of the wrong type"));
        }
        match code {
            REPLY_SERIAL => header.reply_serial = Some(fields.u32()?),
            ERROR_NAME => header.error_name = Some(fields.str()?.to_owned()),
            PATH => header.path = Some(fields.str()?.to_owned()),
            INTERFACE => header.interface = Some(fields.str()?.to_owned()),
            MEMBER => header.member = Some(fields.str()?.to_owned()),
            DESTINATION => header.destination = Some(fields.str()?.to_owned()),
            SIGNATURE => header.signature = fields.sig()?.to_owned(),
            _ => skip_basic(&mut fields, sig)?,
        }
    }
    // What callers rely on to match a reply to its call and to report an error.
    if matches!(kind, METHOD_RETURN | ERROR) && header.reply_serial.is_none() {
        return Err(DbusError::Malformed("reply without a reply serial"));
    }
    if kind == ERROR && header.error_name.is_none() {
        return Err(DbusError::Malformed("error without a name"));
    }
    r.align(8)?;
    Ok((header, &msg[r.pos..]))
}

/// A method return's body and its signature.
#[derive(Debug)]
pub struct Reply {
    pub signature: String,
    pub body: Vec<u8>,
}

impl Reply {
    pub fn reader(&self) -> Reader<'_> {
        Reader::new(&self.body)
    }
}

/// A received signal: what tells it apart, and its body with its signature.
#[derive(Debug, Default, PartialEq)]
pub struct Signal {
    pub path: String,
    pub interface: String,
    pub member: String,
    /// Set when the signal was sent to this connection alone. The bus checks match rules (such as a `sender`)
    /// only for broadcast signals, so any client may send a unicast one with any path, interface and member.
    pub destination: Option<String>,
    pub signature: String,
    pub body: Vec<u8>,
}

impl Signal {
    pub fn reader(&self) -> Reader<'_> {
        Reader::new(&self.body)
    }
}

pub struct Bus {
    stream: UnixStream,
    /// The serial of the next call.
    serial: NonZeroU32,
}

impl Bus {
    pub fn connect(path: &Path) -> Result<Bus, DbusError> {
        Bus::open(UnixStream::connect(path).map_err(io_err("connect"))?)
    }

    /// Authenticates as this process's uid and says `Hello`, as every bus client must before its first call.
    pub fn open(mut stream: UnixStream) -> Result<Bus, DbusError> {
        stream
            .set_write_timeout(Some(REPLY_TIMEOUT))
            .map_err(io_err("set timeout"))?;
        stream.write_all(&auth_line()).map_err(io_err("auth"))?;
        let deadline = Instant::now() + REPLY_TIMEOUT;
        if !read_line(&mut stream, deadline)?.starts_with(b"OK ") {
            return Err(DbusError::Auth);
        }
        stream.write_all(b"BEGIN\r\n").map_err(io_err("auth"))?;
        let mut bus = Bus {
            stream,
            serial: NonZeroU32::MIN,
        };
        let hello = Call {
            destination: "org.freedesktop.DBus",
            path: "/org/freedesktop/DBus",
            interface: "org.freedesktop.DBus",
            member: "Hello",
            no_auto_start: false,
        };
        bus.call(&hello, "", |_| {})?;
        Ok(bus)
    }

    /// Calls a method and waits for its return or error. Other messages (e.g. the bus's `NameAcquired` signal)
    /// are skipped.
    pub fn call(
        &mut self,
        call: &Call,
        signature: &str,
        body: impl FnOnce(&mut Writer),
    ) -> Result<Reply, DbusError> {
        let serial = self.serial;
        self.serial = serial.checked_add(1).unwrap_or(NonZeroU32::MIN);
        let mut w = Writer::default();
        body(&mut w);
        let msg = method_call(serial, call, signature, &w.finish()?)?;
        self.stream.write_all(&msg).map_err(io_err("send"))?;
        // One deadline for the whole call, so neither unrelated messages nor a trickle of bytes can extend it.
        let deadline = Instant::now() + REPLY_TIMEOUT;
        loop {
            let msg = self.receive(deadline)?;
            let (header, body) = parse(&msg)?;
            if header.reply_serial != Some(serial.get()) {
                continue;
            }
            let signature = header.signature;
            match header.kind {
                METHOD_RETURN => {
                    let body = body.to_vec();
                    return Ok(Reply { signature, body });
                }
                ERROR => {
                    let name = header.error_name.expect("parse() requires an error name");
                    // The name is what callers match on; an undecodable message must not hide it.
                    let message = match signature.starts_with('s') {
                        true => Reader::new(body).str().unwrap_or_default().to_owned(),
                        false => String::new(),
                    };
                    return Err(DbusError::Remote { name, message });
                }
                _ => continue,
            }
        }
    }

    /// Asks the bus to also send this connection the signals `rule` matches. Use a connection of its own for
    /// signals: [`Bus::call`] drops every message that is not its reply.
    pub fn add_match(&mut self, rule: &str) -> Result<(), DbusError> {
        self.call(&ADD_MATCH, "s", |w| w.str(rule)).map(drop)
    }

    /// Reads one message if one has started, and returns it if it is a signal. Never waits for a message to start
    /// (`Ok(None)` then, so a spurious wakeup cannot stall the caller's poll loop on [`AsFd`]); the rest of a
    /// started one gets the usual deadline. After an `Io` or `Malformed` error the stream position is unknown:
    /// connect again.
    pub fn receive_signal(&mut self) -> Result<Option<Signal>, DbusError> {
        let Some(first) = first_byte(&mut self.stream).map_err(io_err("receive"))? else {
            return Ok(None);
        };
        let msg = self.receive_rest(first, Instant::now() + REPLY_TIMEOUT)?;
        let (header, body) = parse(&msg)?;
        if header.kind != SIGNAL {
            return Ok(None);
        }
        // Checked here, not in parse(): Bus::call skips any message that is not its reply.
        let (Some(path), Some(interface), Some(member)) =
            (header.path, header.interface, header.member)
        else {
            return Err(DbusError::Malformed(
                "signal without a path, interface or member",
            ));
        };
        Ok(Some(Signal {
            path,
            interface,
            member,
            destination: header.destination,
            signature: header.signature,
            body: body.to_vec(),
        }))
    }

    /// One whole message, at most [`MAX_MESSAGE`] bytes.
    fn receive(&mut self, deadline: Instant) -> Result<Vec<u8>, DbusError> {
        let mut first = [0];
        read_until(&mut self.stream, &mut first, deadline).map_err(io_err("receive"))?;
        self.receive_rest(first[0], deadline)
    }

    /// The message whose `first` byte was read already.
    fn receive_rest(&mut self, first: u8, deadline: Instant) -> Result<Vec<u8>, DbusError> {
        let mut fixed = [first; 16];
        read_until(&mut self.stream, &mut fixed[1..], deadline).map_err(io_err("receive"))?;
        let mut msg = vec![0; message_len(&fixed)?];
        msg[..16].copy_from_slice(&fixed);
        read_until(&mut self.stream, &mut msg[16..], deadline).map_err(io_err("receive"))?;
        Ok(msg)
    }
}

impl AsFd for Bus {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.stream.as_fd()
    }
}

/// The leading NUL byte (the credentials byte) and `AUTH EXTERNAL` with the effective uid in hex-encoded ASCII,
/// which the bus checks against the socket's peer credentials.
fn auth_line() -> Vec<u8> {
    // SAFETY: geteuid has no preconditions.
    let uid = unsafe { libc::geteuid() }.to_string();
    let hex: String = uid.bytes().map(|b| format!("{b:02x}")).collect();
    format!("\0AUTH EXTERNAL {hex}\r\n").into_bytes()
}

/// One `\r\n`-terminated auth line, read byte by byte so nothing after it is consumed.
fn read_line(stream: &mut UnixStream, deadline: Instant) -> Result<Vec<u8>, DbusError> {
    let mut line = Vec::new();
    while !line.ends_with(b"\r\n") {
        if line.len() == MAX_AUTH_LINE {
            return Err(DbusError::Malformed("auth line too long"));
        }
        let mut byte = [0];
        read_until(stream, &mut byte, deadline).map_err(io_err("auth"))?;
        line.push(byte[0]);
    }
    Ok(line)
}

/// One byte if there is one, without waiting. The stream is blocking again afterwards, as [`read_until`] needs.
fn first_byte(stream: &mut UnixStream) -> io::Result<Option<u8>> {
    stream.set_nonblocking(true)?;
    let mut byte = [0];
    let read = loop {
        match stream.read(&mut byte) {
            Ok(0) => break Err(io::ErrorKind::UnexpectedEof.into()),
            Ok(_) => break Ok(Some(byte[0])),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => break Ok(None),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => break Err(e),
        }
    };
    stream.set_nonblocking(false)?;
    read
}

/// `read_exact` that gives up at `deadline`; the socket timeout alone restarts with every partial read.
fn read_until(stream: &mut UnixStream, mut buf: &mut [u8], deadline: Instant) -> io::Result<()> {
    while !buf.is_empty() {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        stream.set_read_timeout(Some(left))?;
        match stream.read(buf) {
            Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
            Ok(n) => buf = &mut buf[n..],
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A message of type `kind` with serial 7, the header fields `fields` writes, and `body`.
    fn message(kind: u8, fields: impl FnOnce(&mut Writer), body: &[u8]) -> Vec<u8> {
        let mut w = Writer::default();
        w.buf.extend([b'l', kind, 0, 1]);
        w.u32(len32(body.len()));
        w.u32(7);
        w.array(8, fields);
        w.align(8);
        w.buf.extend(body);
        w.finish().unwrap()
    }

    /// A reply as the bus would send it; `error` makes it an error reply with that name.
    pub(crate) fn reply(
        reply_serial: u32,
        error: Option<&str>,
        signature: &str,
        body: &[u8],
    ) -> Vec<u8> {
        let kind = error.map_or(METHOD_RETURN, |_| ERROR);
        let fields = |w: &mut Writer| {
            field(w, REPLY_SERIAL, "u", |w| w.u32(reply_serial));
            if let Some(name) = error {
                field(w, ERROR_NAME, "s", |w| w.str(name));
            }
            field(w, SIGNATURE, "g", |w| w.sig(signature));
        };
        message(kind, fields, body)
    }

    /// An ERROR reply to `serial` with error `name` and a single `s` body, `message`.
    pub(crate) fn error_reply(serial: u32, name: &str, message: &str) -> Vec<u8> {
        let mut body = Writer::default();
        body.str(message);
        reply(serial, Some(name), "s", &body.finish().unwrap())
    }

    pub(crate) fn ok_reply(serial: u32) -> Vec<u8> {
        reply(serial, None, "", &[])
    }

    /// A signal as the bus would send it.
    pub(crate) fn signal(
        path: &str,
        interface: &str,
        member: &str,
        sig: &str,
        body: &[u8],
    ) -> Vec<u8> {
        let fields = |w: &mut Writer| {
            field(w, PATH, "o", |w| w.str(path));
            field(w, INTERFACE, "s", |w| w.str(interface));
            field(w, MEMBER, "s", |w| w.str(member));
            field(w, SIGNATURE, "g", |w| w.sig(sig));
        };
        message(SIGNAL, fields, body)
    }

    /// `PrepareForSleep(false)` sent to this connection alone, as any local client may.
    pub(crate) fn unicast_resume() -> Vec<u8> {
        let fields = |w: &mut Writer| {
            field(w, PATH, "o", |w| w.str("/org/freedesktop/login1"));
            field(w, INTERFACE, "s", |w| {
                w.str("org.freedesktop.login1.Manager")
            });
            field(w, MEMBER, "s", |w| w.str("PrepareForSleep"));
            field(w, DESTINATION, "s", |w| w.str(":1.42"));
            field(w, SIGNATURE, "g", |w| w.sig("b"));
        };
        message(SIGNAL, fields, &0u32.to_le_bytes())
    }

    /// A fake bus on the other end of `stream`: checks the auth, then answers each call (member, body) with
    /// `answer`, which gets the call's serial. Returns the members called.
    pub(crate) fn fake_bus(
        mut stream: UnixStream,
        mut answer: impl FnMut(&str, u32, &[u8]) -> Vec<u8> + Send + 'static,
    ) -> std::thread::JoinHandle<Vec<String>> {
        std::thread::spawn(move || {
            let mut auth = vec![0; auth_line().len()];
            stream.read_exact(&mut auth).unwrap();
            assert_eq!(auth, auth_line());
            stream.write_all(b"OK 0123456789abcdef\r\n").unwrap();
            let mut begin = [0; 7];
            stream.read_exact(&mut begin).unwrap();
            assert_eq!(&begin, b"BEGIN\r\n");
            let mut bus = Bus {
                stream,
                serial: NonZeroU32::MIN,
            };
            let mut members = Vec::new();
            while let Ok(msg) = bus.receive(Instant::now() + REPLY_TIMEOUT) {
                let (header, body) = parse(&msg).unwrap();
                let member = header.member.unwrap();
                let serial = u32::from_le_bytes(msg[8..12].try_into().unwrap());
                let out = match member.as_str() {
                    // A message for another serial first, as the real bus sends NameAcquired around Hello's return.
                    "Hello" => [ok_reply(serial + 1), reply(serial, None, "s", &[])].concat(),
                    m => answer(m, serial, body),
                };
                bus.stream.write_all(&out).unwrap();
                members.push(member);
            }
            members
        })
    }
    /// Checked against python-jeepney 0.9's `new_method_call(...).serialise(serial=1)`.
    #[test]
    fn method_call_encoding() {
        let call = Call {
            destination: "org.freedesktop.resolve1",
            path: "/org/freedesktop/resolve1",
            interface: "org.freedesktop.resolve1.Manager",
            member: "SetLinkDomains",
            no_auto_start: false,
        };
        let mut body = Writer::default();
        body.i32(5);
        body.array(8, |w| {
            w.align(8);
            w.str(".");
            w.bool(true);
        });
        let serial = NonZeroU32::new(1).unwrap();
        let msg = method_call(serial, &call, "ia(sb)", &body.finish().unwrap()).unwrap();
        let golden = concat!(
            "6c0100011400000001000000a400000001016f00190000002f6f72672f667265656465736b746f702f7265736f6c7665",
            "310000000000000002017300200000006f72672e667265656465736b746f702e7265736f6c7665312e4d616e61676572",
            "0000000000000000030173000e0000005365744c696e6b446f6d61696e73000006017300180000006f72672e66726565",
            "6465736b746f702e7265736f6c766531000000000000000008016700066961287362290000000000050000000c000000",
            "010000002e00000001000000",
        );
        assert_eq!(hex(&msg), golden);
        let (header, parsed) = parse(&msg).unwrap();
        assert_eq!(header.member.as_deref(), Some("SetLinkDomains"));
        assert_eq!(header.signature, "ia(sb)");
        let mut r = Reader::new(parsed);
        assert_eq!(r.i32().unwrap(), 5);
        let mut domains = r.array(8).unwrap();
        domains.align(8).unwrap();
        assert_eq!(domains.str().unwrap(), ".");
        assert!(domains.bool().unwrap());
        assert!(domains.is_empty() && r.is_empty());
        let quiet = Call {
            no_auto_start: true,
            ..call
        };
        let msg = method_call(serial, &quiet, "ia(sb)", &[]).unwrap();
        assert_eq!(msg[2], NO_AUTO_START);
    }

    /// Checked against python-jeepney 0.9's `new_method_call(..., 'AddMatch', 's', (rule,)).serialise(serial=2)`.
    #[test]
    fn add_match_encoding() {
        let mut body = Writer::default();
        body.str(crate::sleep::MATCH_RULE);
        let serial = NonZeroU32::new(2).unwrap();
        let msg = method_call(serial, &ADD_MATCH, "s", &body.finish().unwrap()).unwrap();
        let golden = concat!(
            "6c01000195000000020000007f00000001016f00150000002f6f72672f667265656465736b746f702f4442757300000002",
            "017300140000006f72672e667265656465736b746f702e444275730000000003017300080000004164644d6174636800",
            "0000000000000006017300140000006f72672e667265656465736b746f702e4442757300000000080167000173000090",
            "000000747970653d277369676e616c272c73656e6465723d276f72672e667265656465736b746f702e6c6f67696e3127",
            "2c706174683d272f6f72672f667265656465736b746f702f6c6f67696e31272c696e746572666163653d276f72672e66",
            "7265656465736b746f702e6c6f67696e312e4d616e61676572272c6d656d6265723d2750726570617265466f72536c65",
            "65702700",
        );
        assert_eq!(hex(&msg), golden);
    }

    #[test]
    fn receive_signal_returns_signals_and_skips_other_messages() {
        let (client, mut server) = UnixStream::pair().unwrap();
        let mut bus = Bus {
            stream: client,
            serial: NonZeroU32::MIN,
        };
        let path_only = |w: &mut Writer| field(w, PATH, "o", |w| w.str("/a"));
        let sent = [
            ok_reply(4),
            signal("/a", "org.example.I", "Changed", "u", &7u32.to_le_bytes()),
            message(SIGNAL, path_only, &[]),
        ];
        assert_eq!(bus.receive_signal().unwrap(), None, "nothing waiting");
        server.write_all(&sent.concat()).unwrap();
        assert_eq!(bus.receive_signal().unwrap(), None, "a reply is no signal");
        let got = bus.receive_signal().unwrap().unwrap();
        assert_eq!(
            (got.path.as_str(), got.interface.as_str()),
            ("/a", "org.example.I")
        );
        assert_eq!(
            (got.member.as_str(), got.signature.as_str()),
            ("Changed", "u")
        );
        assert_eq!(got.reader().u32().unwrap(), 7);
        let missing = bus.receive_signal();
        assert_eq!(
            reason(missing),
            "signal without a path, interface or member"
        );
        drop(server);
        assert!(
            matches!(bus.receive_signal(), Err(DbusError::Io { .. })),
            "bus gone"
        );
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    fn reason<T: fmt::Debug>(result: Result<T, DbusError>) -> &'static str {
        match result {
            Err(DbusError::Malformed(reason) | DbusError::InvalidArgument(reason)) => reason,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn parse_rejects_malformed_messages() {
        let good = error_reply(3, "org.example.Error", "no");
        let (header, body) = parse(&good).unwrap();
        assert_eq!((header.kind, header.reply_serial), (ERROR, Some(3)));
        assert_eq!(header.error_name.as_deref(), Some("org.example.Error"));
        assert_eq!(Reader::new(body).str().unwrap(), "no");
        let (mut big_endian, mut huge) = (good.clone(), good.clone());
        big_endian[0] = b'B';
        huge[4..8].copy_from_slice(&u32::MAX.to_le_bytes());
        let mut nul = Writer::default();
        nul.str("vpn.example.com\0.evil");
        let got = [
            reason(parse(&big_endian)),
            reason(parse(&good[..good.len() - 1])),
            reason(message_len(huge.first_chunk().unwrap())),
            reason(Reader::new(&[2, 0, 0, 0]).bool()),
            reason(Reader::new(&[1, 0, 0, 0, b'a', b'b']).str()),
            reason(Reader::new(&[1, 0, 0, 0, 0, 0]).str()),
            reason(nul.finish()),
        ];
        let want = [
            "not a little-endian D-Bus 1 message",
            "length mismatch",
            "message too large",
            "boolean not 0 or 1",
            "string without a single, final NUL",
            "string without a single, final NUL",
            "string with a NUL byte",
        ];
        assert_eq!(got, want);
    }

    #[test]
    fn parse_checks_header_fields() {
        let malformed = |kind, fields: fn(&mut Writer)| reason(parse(&message(kind, fields, &[])));
        let serial: fn(&mut Writer) = |w| field(w, REPLY_SERIAL, "u", |w| w.u32(3));
        let got = [
            malformed(0, serial),
            malformed(5, serial),
            malformed(METHOD_RETURN, |_| {}),
            malformed(ERROR, serial),
            malformed(METHOD_RETURN, |w| {
                field(w, REPLY_SERIAL, "s", |w| w.str("3"))
            }),
            malformed(ERROR, |w| field(w, ERROR_NAME, "u", |w| w.u32(1))),
            malformed(SIGNAL, |w| field(w, 0, "u", |w| w.u32(1))),
            malformed(SIGNAL, |w| field(w, 200, "ay", |w| w.bytes(&[1]))),
        ];
        let want = [
            "unknown message type",
            "unknown message type",
            "reply without a reply serial",
            "error without a name",
            "header field of the wrong type",
            "header field of the wrong type",
            "header field code 0",
            "container-typed header field",
        ];
        assert_eq!(got, want);
        // Unknown codes with basic types are skipped, as the spec asks.
        let unknown = |w: &mut Writer| {
            field(w, 200, "y", |w| w.u8(1));
            field(w, 201, "b", |w| w.bool(true));
            field(w, REPLY_SERIAL, "u", |w| w.u32(3));
        };
        let (header, _) = parse(&message(METHOD_RETURN, unknown, &[])).unwrap();
        assert_eq!(header.reply_serial, Some(3));
    }

    #[test]
    fn call_returns_the_reply_or_the_remote_error() {
        let (client, server) = UnixStream::pair().unwrap();
        let bus = fake_bus(server, |member, serial, _| match member {
            "Fail" => error_reply(serial, "org.example.Nope", "not today"),
            // An `s` body without its NUL: the error name still comes through.
            "Garbled" => reply(serial, Some("org.example.Nope"), "s", &[1, 0, 0, 0, b'x']),
            _ => [
                ok_reply(serial + 9),
                reply(serial, None, "u", &42u32.to_le_bytes()),
            ]
            .concat(),
        });
        let mut client = Bus::open(client).unwrap();
        let call = |member| Call {
            destination: "org.example",
            path: "/org/example",
            interface: "org.example.I",
            member,
            no_auto_start: false,
        };
        let reply = client.call(&call("Get"), "", |_| {}).unwrap();
        assert_eq!(reply.signature, "u");
        assert_eq!(reply.reader().u32().unwrap(), 42);
        let err = client.call(&call("Fail"), "", |_| {}).unwrap_err();
        assert_eq!(err.to_string(), "D-Bus: org.example.Nope: not today");
        let err = client
            .call(&call("Nul"), "s", |w| w.str("a\0b"))
            .unwrap_err();
        assert_eq!(reason(Err::<(), _>(err)), "string with a NUL byte");
        let err = client.call(&call("Garbled"), "", |_| {}).unwrap_err();
        let remote = matches!(&err, DbusError::Remote { name, message } if name.ends_with("Nope") && message.is_empty());
        assert!(remote, "{err:?}");
        drop(client);
        assert_eq!(bus.join().unwrap(), ["Hello", "Get", "Fail", "Garbled"]);
    }

    #[test]
    fn reads_stop_at_the_deadline() {
        let (mut client, _server) = UnixStream::pair().unwrap();
        let err = read_until(&mut client, &mut [0], Instant::now()).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
    }

    #[test]
    fn rejected_auth_is_an_error() {
        let (client, mut server) = UnixStream::pair().unwrap();
        server.write_all(b"REJECTED EXTERNAL\r\n").unwrap();
        assert!(matches!(Bus::open(client), Err(DbusError::Auth)));
    }
}
