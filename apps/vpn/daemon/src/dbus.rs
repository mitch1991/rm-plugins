//! D-Bus wire format (little-endian marshalling, method calls, reply parsing) for a minimal blocking system bus
//! client, enough for systemd-resolved (DESIGN §8) without an async stack. The connection comes in T11d.
#![cfg_attr(
    not(test),
    expect(dead_code, reason = "used by the bus connection in T11d")
)]

use std::fmt;
use std::num::NonZeroU32;

/// Far above any reply the daemon asks for; a larger message is an error, not a large allocation.
const MAX_MESSAGE: usize = 1 << 20;

const METHOD_CALL: u8 = 1;
const METHOD_RETURN: u8 = 2;
const ERROR: u8 = 3;
const SIGNAL: u8 = 4;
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

/// The other errors (I/O, auth, the service's error reply) come with the bus connection in T11d.
#[derive(Debug)]
pub enum DbusError {
    Malformed(&'static str),
}

impl fmt::Display for DbusError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let DbusError::Malformed(reason) = self;
        write!(f, "D-Bus: malformed message: {reason}")
    }
}

impl std::error::Error for DbusError {}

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
            true => Err(DbusError::Malformed("string with a NUL byte")),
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
}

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
    w.buf.extend([b'l', METHOD_CALL, 0, 1]);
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
    member: Option<String>,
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
            MEMBER => header.member = Some(fields.str()?.to_owned()),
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
    fn reply(reply_serial: u32, error: Option<&str>, signature: &str, body: &[u8]) -> Vec<u8> {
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
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    fn reason<T: fmt::Debug>(result: Result<T, DbusError>) -> &'static str {
        match result {
            Err(DbusError::Malformed(reason)) => reason,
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
}
