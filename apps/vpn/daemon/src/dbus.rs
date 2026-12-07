//! The D-Bus wire format for a minimal blocking client of the system bus: little-endian marshalling, method calls,
//! and reply/error parsing. Enough for systemd-resolved (DESIGN §8) without an async stack; no signals, no fd
//! passing. The connection (SASL `EXTERNAL` auth, `Hello`, calls) builds on this in T11d.
#![cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "the bus connection that sends and receives these messages comes in T11d"
    )
)]

use std::fmt;
use std::io;

/// Far above any reply the daemon asks for; a larger message is an error, not a large allocation.
const MAX_MESSAGE: usize = 1 << 20;

const METHOD_CALL: u8 = 1;
const METHOD_RETURN: u8 = 2;
const ERROR: u8 = 3;
// Header field codes.
const PATH: u8 = 1;
const INTERFACE: u8 = 2;
const MEMBER: u8 = 3;
const ERROR_NAME: u8 = 4;
const REPLY_SERIAL: u8 = 5;
const DESTINATION: u8 = 6;
const SIGNATURE: u8 = 8;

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

/// Marshals values. Alignment is relative to the buffer start, which is the message start for the header and the
/// (8-aligned) body start for a body, as the spec requires. The caller writes the matching signature.
#[derive(Default)]
pub struct Writer(Vec<u8>);

impl Writer {
    /// Also starts a struct (`align(8)`).
    pub fn align(&mut self, n: usize) {
        self.0.resize(self.0.len().next_multiple_of(n), 0);
    }

    pub fn u8(&mut self, v: u8) {
        self.0.push(v);
    }

    pub fn u32(&mut self, v: u32) {
        self.align(4);
        self.0.extend(v.to_le_bytes());
    }

    pub fn i32(&mut self, v: i32) {
        self.align(4);
        self.0.extend(v.to_le_bytes());
    }

    pub fn u64(&mut self, v: u64) {
        self.align(8);
        self.0.extend(v.to_le_bytes());
    }

    pub fn bool(&mut self, v: bool) {
        self.u32(v.into());
    }

    /// `s` and `o`.
    pub fn str(&mut self, v: &str) {
        self.u32(len32(v.len()));
        self.0.extend(v.as_bytes());
        self.0.push(0);
    }

    pub fn sig(&mut self, v: &str) {
        self.0
            .push(u8::try_from(v.len()).expect("signatures are constants"));
        self.0.extend(v.as_bytes());
        self.0.push(0);
    }

    /// An array of elements aligned to `align` (8 for structs): length, padding, then the elements.
    pub fn array(&mut self, align: usize, elements: impl FnOnce(&mut Writer)) {
        self.u32(0);
        let at = self.0.len() - 4;
        self.align(align);
        let start = self.0.len();
        elements(self);
        let len = len32(self.0.len() - start);
        self.0[at..at + 4].copy_from_slice(&len.to_le_bytes());
    }

    /// `ay`.
    pub fn bytes(&mut self, v: &[u8]) {
        self.array(1, |w| w.0.extend(v));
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
        if self.u8()? != 0 {
            return Err(DbusError::Malformed("string without NUL"));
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
}

fn method_call(serial: u32, call: &Call, signature: &str, body: &[u8]) -> Vec<u8> {
    fn field(w: &mut Writer, code: u8, sig: &str, value: impl FnOnce(&mut Writer)) {
        w.align(8);
        w.u8(code);
        w.sig(sig);
        value(w);
    }
    let mut w = Writer(vec![b'l', METHOD_CALL, 0, 1]);
    w.u32(len32(body.len()));
    w.u32(serial);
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
    w.0.extend(body);
    w.0
}

/// The header fields of a received message that a caller needs.
#[derive(Debug, Default, PartialEq)]
struct Header {
    kind: u8,
    reply_serial: Option<u32>,
    error_name: Option<String>,
    member: Option<String>,
    signature: String,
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
    let mut header = Header {
        kind: msg[1],
        ..Header::default()
    };
    let mut r = Reader::new(msg);
    r.take(12)?;
    let mut fields = r.array(8)?;
    while !fields.is_empty() {
        fields.align(8)?;
        let code = fields.u8()?;
        match (code, fields.sig()?) {
            (REPLY_SERIAL, "u") => header.reply_serial = Some(fields.u32()?),
            (ERROR_NAME, "s") => header.error_name = Some(fields.str()?.to_owned()),
            (MEMBER, "s") => header.member = Some(fields.str()?.to_owned()),
            (SIGNATURE, "g") => header.signature = fields.sig()?.to_owned(),
            (_, "s" | "o") => drop(fields.str()?),
            (_, "g") => drop(fields.sig()?),
            (_, "u") => drop(fields.u32()?),
            _ => return Err(DbusError::Malformed("unknown header field type")),
        }
    }
    r.align(8)?;
    Ok((header, &msg[r.pos..]))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A reply as the bus would send it; `error` makes it an error reply with that name.
    fn reply(reply_serial: u32, error: Option<&str>, signature: &str, body: &[u8]) -> Vec<u8> {
        let kind = if error.is_some() {
            ERROR
        } else {
            METHOD_RETURN
        };
        let mut w = Writer(vec![b'l', kind, 0, 1]);
        w.u32(len32(body.len()));
        w.u32(7);
        w.array(8, |w| {
            w.align(8);
            w.u8(REPLY_SERIAL);
            w.sig("u");
            w.u32(reply_serial);
            if let Some(name) = error {
                w.align(8);
                w.u8(ERROR_NAME);
                w.sig("s");
                w.str(name);
            }
            w.align(8);
            w.u8(SIGNATURE);
            w.sig("g");
            w.sig(signature);
        });
        w.align(8);
        w.0.extend(body);
        w.0
    }

    /// A fake bus on the other end of `stream`: checks the auth, then answers each call (member, body) with
    /// `answer`, which gets the call's serial. Returns the members called.
    pub(crate) fn error_reply(serial: u32, name: &str, message: &str) -> Vec<u8> {
        let mut body = Writer::default();
        body.str(message);
        reply(serial, Some(name), "s", &body.0)
    }
    /// Checked against python-jeepney 0.9's `new_method_call(...).serialise(serial=1)`.
    #[test]
    fn method_call_encoding() {
        let call = Call {
            destination: "org.freedesktop.resolve1",
            path: "/org/freedesktop/resolve1",
            interface: "org.freedesktop.resolve1.Manager",
            member: "SetLinkDomains",
        };
        let mut body = Writer::default();
        body.i32(5);
        body.array(8, |w| {
            w.align(8);
            w.str(".");
            w.bool(true);
        });
        let msg = method_call(1, &call, "ia(sb)", &body.0);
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
        assert_eq!(
            (domains.str().unwrap(), domains.bool().unwrap()),
            (".", true)
        );
        assert!(domains.is_empty() && r.is_empty());
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn parse_rejects_malformed_messages() {
        let good = error_reply(3, "org.example.Error", "no");
        let (header, _) = parse(&good).unwrap();
        assert_eq!(header.error_name.as_deref(), Some("org.example.Error"));
        let mut big_endian = good.clone();
        big_endian[0] = b'B';
        assert!(matches!(parse(&big_endian), Err(DbusError::Malformed(_))));
        assert!(matches!(
            parse(&good[..good.len() - 1]),
            Err(DbusError::Malformed(_))
        ));
        let mut huge = good.clone();
        huge[4..8].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(matches!(
            message_len(huge.first_chunk().unwrap()),
            Err(DbusError::Malformed(_))
        ));
        assert!(matches!(
            Reader::new(&[2, 0, 0, 0]).bool(),
            Err(DbusError::Malformed(_))
        ));
        assert!(matches!(
            Reader::new(&[1, 0, 0, 0, b'a', b'b']).str(),
            Err(DbusError::Malformed(_))
        ));
    }
}
