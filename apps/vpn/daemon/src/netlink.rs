//! A minimal netlink client: request/reply over `AF_NETLINK` with attribute encoding and decoding, for rtnetlink
//! and generic netlink. Buffers are wiped because WireGuard requests and replies carry the private key.

use std::fmt;
use std::io;
use std::mem;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd};

use zeroize::{Zeroize, Zeroizing};

pub(crate) const NLA_F_NESTED: u16 = 0x8000;
const NLMSG_HDRLEN: usize = 16;
const NLA_HDRLEN: usize = 4;
/// Types below this are netlink control messages, not data.
const NLMSG_MIN_TYPE: u16 = 0x10;
/// Big enough for any reply the daemon asks for (one device with one peer). A larger datagram is an error, not
/// silently truncated.
const RECV_BUF: usize = 32 * 1024;
/// Every request is a few hundred bytes. Reserved up front so the buffer never reallocates and leaves an unwiped
/// copy of a key behind.
const SEND_BUF: usize = 4096;
/// A lost reply (e.g. a receive buffer overrun) must not hang the daemon's control path.
const REPLY_TIMEOUT_SECS: libc::time_t = 5;

#[derive(Debug)]
pub enum NetlinkError {
    /// A failed syscall, the kernel's error reply to a request, or a timeout waiting for the reply.
    Io { op: &'static str, source: io::Error },
    Malformed {
        op: &'static str,
        reason: &'static str,
    },
    /// A well-formed answer that does not fit the request, e.g. `wg0` is not a WireGuard link.
    Unexpected {
        op: &'static str,
        reason: &'static str,
    },
}

impl fmt::Display for NetlinkError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            NetlinkError::Io { op, source } => write!(f, "netlink: {op}: {source}"),
            NetlinkError::Malformed { op, reason } => {
                write!(f, "netlink: {op}: malformed reply: {reason}")
            }
            NetlinkError::Unexpected { op, reason } => write!(f, "netlink: {op}: {reason}"),
        }
    }
}

impl std::error::Error for NetlinkError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            NetlinkError::Io { source, .. } => Some(source),
            _ => None,
        }
    }
}

pub(crate) fn malformed(op: &'static str, reason: &'static str) -> NetlinkError {
    NetlinkError::Malformed { op, reason }
}

fn align4(n: usize) -> usize {
    (n + 3) & !3
}

/// One request: `nlmsghdr`, the family header, then attributes.
pub(crate) struct Message {
    buf: Zeroizing<Vec<u8>>,
    nests: Vec<usize>,
}

impl Message {
    /// Every request that is not a dump gets `NLM_F_ACK`: [`Socket::request`] reads until the acknowledgement or
    /// `NLMSG_DONE`, so a request with neither would wait for a message that never comes.
    pub(crate) fn new(ty: u16, flags: u16, family_header: &[u8]) -> Message {
        let dump = libc::NLM_F_DUMP as u16;
        let ack = if flags & dump == dump {
            0
        } else {
            libc::NLM_F_ACK as u16
        };
        let mut buf = Zeroizing::new(Vec::with_capacity(SEND_BUF));
        buf.extend_from_slice(&[0; 4]); // length, set by `finish`
        buf.extend_from_slice(&ty.to_ne_bytes());
        buf.extend_from_slice(&(flags | ack | libc::NLM_F_REQUEST as u16).to_ne_bytes());
        buf.extend_from_slice(&[0; 8]); // sequence number (set by `finish`) and port id (the kernel fills it in)
        buf.extend_from_slice(family_header);
        let padded = align4(buf.len());
        buf.resize(padded, 0);
        Message {
            buf,
            nests: Vec::new(),
        }
    }

    pub(crate) fn attr(&mut self, ty: u16, data: &[u8]) -> &mut Self {
        assert!(
            self.buf.len() + NLA_HDRLEN + data.len() + 3 <= SEND_BUF,
            "netlink request too large"
        );
        self.buf
            .extend_from_slice(&((NLA_HDRLEN + data.len()) as u16).to_ne_bytes());
        self.buf.extend_from_slice(&ty.to_ne_bytes());
        self.buf.extend_from_slice(data);
        let padded = align4(self.buf.len());
        self.buf.resize(padded, 0);
        self
    }

    /// Starts a nested attribute; the kernel's strict parsing requires `NLA_F_NESTED`.
    pub(crate) fn begin(&mut self, ty: u16) -> &mut Self {
        self.nests.push(self.buf.len());
        self.attr(ty | NLA_F_NESTED, &[])
    }

    pub(crate) fn end(&mut self) -> &mut Self {
        let start = self.nests.pop().expect("end() without begin()");
        let len = (self.buf.len() - start) as u16;
        self.buf[start..start + 2].copy_from_slice(&len.to_ne_bytes());
        self
    }

    pub(crate) fn finish(&mut self, seq: u32) -> &[u8] {
        assert!(self.nests.is_empty(), "unclosed nested attribute");
        let len = self.buf.len() as u32;
        self.buf[0..4].copy_from_slice(&len.to_ne_bytes());
        self.buf[8..12].copy_from_slice(&seq.to_ne_bytes());
        &self.buf
    }
}

/// Splits an attribute stream into `(type without flags, payload)`. Rejects lengths that run past the end.
pub(crate) fn attrs<'a>(
    op: &'static str,
    mut data: &'a [u8],
) -> Result<Vec<(u16, &'a [u8])>, NetlinkError> {
    let mut out = Vec::new();
    while data.len() >= NLA_HDRLEN {
        let len = u16::from_ne_bytes([data[0], data[1]]) as usize;
        let ty = u16::from_ne_bytes([data[2], data[3]]) & !(NLA_F_NESTED | 0x4000);
        if len < NLA_HDRLEN || len > data.len() {
            return Err(malformed(op, "attribute length out of range"));
        }
        out.push((ty, &data[NLA_HDRLEN..len]));
        data = &data[align4(len).min(data.len())..];
    }
    match data.is_empty() {
        true => Ok(out),
        false => Err(malformed(op, "trailing bytes after attributes")),
    }
}

/// One message of a datagram: type, sequence number and the payload after `nlmsghdr`.
pub(crate) type Received<'a> = (u16, u32, &'a [u8]);

/// Splits a datagram into its messages. Rejects lengths that run past the end.
pub(crate) fn messages<'a>(
    op: &'static str,
    mut rest: &'a [u8],
) -> Result<Vec<Received<'a>>, NetlinkError> {
    let mut out = Vec::new();
    while rest.len() >= NLMSG_HDRLEN {
        let len = u32::from_ne_bytes(rest[0..4].try_into().unwrap()) as usize;
        let ty = u16::from_ne_bytes([rest[4], rest[5]]);
        let seq = u32::from_ne_bytes(rest[8..12].try_into().unwrap());
        if len < NLMSG_HDRLEN || len > rest.len() {
            return Err(malformed(op, "message length out of range"));
        }
        out.push((ty, seq, &rest[NLMSG_HDRLEN..len]));
        rest = &rest[align4(len).min(rest.len())..];
    }
    Ok(out)
}

/// Retries a syscall returning `-1` on `EINTR`: the daemon handles signals (SIGTERM, SIGHUP).
pub(crate) fn retry(mut call: impl FnMut() -> isize) -> io::Result<usize> {
    loop {
        match call() {
            n if n >= 0 => return Ok(n as usize),
            _ => match io::Error::last_os_error() {
                e if e.kind() == io::ErrorKind::Interrupted => continue,
                e => return Err(e),
            },
        }
    }
}

/// Reads the messages of one datagram that answer request `seq` into `replies`. `Ok(true)` once the request is
/// complete (acknowledged, or the dump is done).
fn parse_datagram(
    op: &'static str,
    seq: u32,
    datagram: &[u8],
    replies: &mut Vec<Zeroizing<Vec<u8>>>,
) -> Result<bool, NetlinkError> {
    for (ty, reply_seq, payload) in messages(op, datagram)? {
        if reply_seq != seq {
            continue; // a late reply to an earlier request
        }
        match ty as libc::c_int {
            libc::NLMSG_ERROR | libc::NLMSG_DONE => {
                // Both start with an int: 0 or a negative errno. NLMSG_DONE may have no payload.
                let code = match payload.get(0..4) {
                    Some(b) => i32::from_ne_bytes(b.try_into().unwrap()),
                    None if ty as libc::c_int == libc::NLMSG_DONE => 0,
                    None => return Err(malformed(op, "short error message")),
                };
                return match code {
                    0 => Ok(true),
                    c if c < 0 => Err(NetlinkError::Io {
                        op,
                        source: io::Error::from_raw_os_error(c.wrapping_neg()),
                    }),
                    _ => Err(malformed(op, "positive error code")),
                };
            }
            libc::NLMSG_OVERRUN => return Err(malformed(op, "overrun: data was lost")),
            _ if ty < NLMSG_MIN_TYPE => {} // NLMSG_NOOP and other control messages
            _ => replies.push(Zeroizing::new(payload.to_vec())),
        }
    }
    Ok(false)
}

pub(crate) struct Socket {
    fd: OwnedFd,
    seq: u32,
    /// Reused for every reply; the received bytes are wiped after each datagram.
    buf: Zeroizing<Vec<u8>>,
}

impl Socket {
    /// `protocol` is `NETLINK_ROUTE` or `NETLINK_GENERIC`.
    pub(crate) fn open(protocol: libc::c_int) -> Result<Socket, NetlinkError> {
        let fd = open_raw(protocol, 0, 0, 0)?;
        let timeout = libc::timeval {
            tv_sec: REPLY_TIMEOUT_SECS,
            tv_usec: 0,
        };
        set_option(
            fd.as_fd(),
            libc::SO_RCVTIMEO,
            &timeout,
            "set receive timeout",
        )?;
        Ok(Socket {
            fd,
            seq: 0,
            buf: Zeroizing::new(vec![0u8; RECV_BUF]),
        })
    }

    /// Sends `msg` and returns the payload (after `nlmsghdr`) of every reply, until the kernel's acknowledgement
    /// or `NLMSG_DONE` (dumps). An error reply becomes [`NetlinkError::Io`].
    pub(crate) fn request(
        &mut self,
        op: &'static str,
        msg: &mut Message,
    ) -> Result<Vec<Zeroizing<Vec<u8>>>, NetlinkError> {
        self.seq = self.seq.wrapping_add(1);
        let (seq, fd) = (self.seq, self.fd.as_raw_fd());
        let io_err = |source| NetlinkError::Io { op, source };
        let data = msg.finish(seq);
        // SAFETY: `data` is valid for its length; a netlink socket needs no destination address for the kernel.
        retry(|| unsafe { libc::send(fd, data.as_ptr().cast(), data.len(), 0) }).map_err(io_err)?;
        let mut replies = Vec::new();
        loop {
            let cap = self.buf.len();
            let n = recv_from_kernel(self.fd.as_fd(), &mut self.buf, 0).map_err(|e| {
                match e.kind() {
                    io::ErrorKind::WouldBlock => io_err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "no reply from the kernel",
                    )),
                    _ => io_err(e),
                }
            })?;
            let Some(n) = n else { continue };
            let done = match n > cap {
                true => Err(malformed(op, "reply larger than the receive buffer")),
                false => parse_datagram(op, seq, &self.buf[..n], &mut replies),
            };
            self.buf[..n.min(cap)].zeroize();
            if done? {
                return Ok(replies);
            }
        }
    }
}

/// A raw netlink socket of `protocol` with extra socket `flags` (e.g. `SOCK_NONBLOCK`), subscribed to the multicast
/// `groups` (`nl_groups` bits; 0 for none, and then the kernel binds it on the first send). A non-zero
/// `rcvbuf` sets `SO_RCVBUF` before the bind, so no event is ever queued under the default size.
pub(crate) fn open_raw(
    protocol: libc::c_int,
    flags: libc::c_int,
    groups: u32,
    rcvbuf: libc::c_int,
) -> Result<OwnedFd, NetlinkError> {
    let io_err = |op| move |source| NetlinkError::Io { op, source };
    let flags = libc::SOCK_RAW | libc::SOCK_CLOEXEC | flags;
    // SAFETY: plain socket(2) call; the result is checked before it is owned.
    let fd = retry(|| unsafe { libc::socket(libc::AF_NETLINK, flags, protocol) as isize })
        .map_err(io_err("socket"))?;
    // SAFETY: `fd` is a fresh descriptor that nothing else owns.
    let fd = unsafe { OwnedFd::from_raw_fd(fd as libc::c_int) };
    if rcvbuf != 0 {
        set_option(fd.as_fd(), libc::SO_RCVBUF, &rcvbuf, "set receive queue")?;
    }
    if groups != 0 {
        // SAFETY: zeroed sockaddr_nl is a valid value.
        let mut addr: libc::sockaddr_nl = unsafe { mem::zeroed() };
        addr.nl_family = libc::AF_NETLINK as libc::sa_family_t;
        addr.nl_groups = groups;
        let (ptr, len) = (
            (&addr as *const libc::sockaddr_nl).cast(),
            mem::size_of_val(&addr),
        );
        // SAFETY: `ptr` points to a sockaddr_nl of `len` bytes.
        retry(|| unsafe { libc::bind(fd.as_raw_fd(), ptr, len as _) as isize })
            .map_err(io_err("subscribe"))?;
    }
    Ok(fd)
}

/// Plain-data option values `setsockopt` may be given; sealed so a reference or a type with padding cannot be
/// passed by mistake.
pub(crate) trait OptionValue: Copy {}
impl OptionValue for libc::c_int {}
impl OptionValue for libc::timeval {}

/// `setsockopt(SOL_SOCKET, name, value)`.
pub(crate) fn set_option<T: OptionValue>(
    fd: BorrowedFd,
    name: libc::c_int,
    value: &T,
    op: &'static str,
) -> Result<(), NetlinkError> {
    let (ptr, len) = ((value as *const T).cast(), mem::size_of::<T>());
    // SAFETY: `ptr` points to a `T` of `len` bytes.
    retry(|| unsafe {
        libc::setsockopt(fd.as_raw_fd(), libc::SOL_SOCKET, name, ptr, len as _) as isize
    })
    .map(drop)
    .map_err(|source| NetlinkError::Io { op, source })
}

/// Receives one datagram into `buf` and returns its full length, which is larger than `buf` when it was truncated
/// (`MSG_TRUNC`). Only the kernel (port 0) is trusted: another process may send to our port id, and its datagram
/// is wiped and comes back as `None`.
pub(crate) fn recv_from_kernel(
    fd: BorrowedFd,
    buf: &mut [u8],
    flags: libc::c_int,
) -> io::Result<Option<usize>> {
    // SAFETY: zeroed sockaddr_nl is a valid value; the buffers are valid for the lengths passed.
    let mut from: libc::sockaddr_nl = unsafe { mem::zeroed() };
    let addr = (&mut from as *mut libc::sockaddr_nl).cast();
    let (ptr, cap) = (buf.as_mut_ptr().cast(), buf.len());
    let n = retry(|| unsafe {
        let mut from_len = mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t;
        libc::recvfrom(
            fd.as_raw_fd(),
            ptr,
            cap,
            flags | libc::MSG_TRUNC,
            addr,
            &mut from_len,
        )
    })?;
    if from.nl_pid != 0 {
        buf[..n.min(cap)].zeroize();
        return Ok(None);
    }
    Ok(Some(n))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header(ty: libc::c_int, seq: u32, payload: &[u8]) -> Vec<u8> {
        let mut out = ((NLMSG_HDRLEN + payload.len()) as u32)
            .to_ne_bytes()
            .to_vec();
        out.extend_from_slice(&(ty as u16).to_ne_bytes());
        out.extend_from_slice(&[0, 0]);
        out.extend_from_slice(&seq.to_ne_bytes());
        out.extend_from_slice(&[0; 4]);
        out.extend_from_slice(payload);
        out
    }

    #[test]
    fn message_layout_pads_attributes_and_sizes_nests() {
        let mut msg = Message::new(16, 0, &[1, 2, 3]);
        msg.begin(7).attr(1, b"abcde").end().attr(2, &[9]);
        let bytes = msg.finish(42).to_vec();
        assert_eq!(bytes.len(), 16 + 4 + (4 + 12) + 8);
        assert_eq!(
            u32::from_ne_bytes(bytes[0..4].try_into().unwrap()) as usize,
            bytes.len()
        );
        let flags = u16::from_ne_bytes([bytes[6], bytes[7]]);
        assert_eq!(flags, (libc::NLM_F_REQUEST | libc::NLM_F_ACK) as u16);
        assert_eq!(u32::from_ne_bytes(bytes[8..12].try_into().unwrap()), 42);
        let parsed = attrs("t", &bytes[20..]).unwrap();
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].0, 7);
        assert_eq!(u16::from_ne_bytes([bytes[22], bytes[23]]), 7 | NLA_F_NESTED);
        assert_eq!(attrs("t", parsed[0].1).unwrap(), vec![(1, &b"abcde"[..])]);
        assert_eq!(parsed[1], (2, &[9u8][..]));
        let dump = Message::new(16, libc::NLM_F_DUMP as u16, &[])
            .finish(1)
            .to_vec();
        let flags = u16::from_ne_bytes([dump[6], dump[7]]);
        assert_eq!(flags, (libc::NLM_F_REQUEST | libc::NLM_F_DUMP) as u16);
    }

    /// A real round trip that needs no privileges: every network namespace has `lo`.
    #[test]
    fn kernel_answers_link_requests() {
        let mut sock = Socket::open(libc::NETLINK_ROUTE).unwrap();
        let get = |name: &[u8]| {
            let mut msg = Message::new(libc::RTM_GETLINK, 0, &[0; 16]);
            msg.attr(3, name); // IFLA_IFNAME
            msg
        };
        let replies = sock.request("get lo", &mut get(b"lo\0")).unwrap();
        let index = u32::from_ne_bytes(replies[0][4..8].try_into().unwrap());
        // SAFETY: a NUL-terminated name.
        assert_eq!(index, unsafe { libc::if_nametoindex(c"lo".as_ptr()) });
        let err = sock
            .request("get missing", &mut get(b"rmvpn-none\0"))
            .unwrap_err();
        assert!(
            matches!(err, NetlinkError::Io { source, .. } if source.raw_os_error() == Some(libc::ENODEV))
        );
    }

    #[test]
    fn attrs_rejects_bad_lengths() {
        assert!(attrs("t", &[3, 0, 1, 0]).is_err());
        assert!(attrs("t", &[8, 0, 1, 0, 0]).is_err());
        assert!(attrs("t", &[4, 0, 1, 0, 0]).is_err());
        assert_eq!(attrs("t", &[]).unwrap(), vec![]);
    }

    #[test]
    fn datagram_types_and_error_codes() {
        let parse = |data: Vec<u8>| parse_datagram("t", 5, &data, &mut Vec::new());
        let mut data = header(libc::NLMSG_NOOP, 5, &[]);
        data.extend(header(20, 4, b"late")); // another request's reply
        data.extend(header(20, 5, b"data"));
        let mut replies = Vec::new();
        assert!(!parse_datagram("t", 5, &data, &mut replies).unwrap());
        assert_eq!(
            replies.iter().map(|r| &r[..]).collect::<Vec<_>>(),
            [b"data"]
        );
        assert!(parse(header(libc::NLMSG_DONE, 5, &[])).unwrap());
        let errno = |code: i32| parse(header(libc::NLMSG_ERROR, 5, &code.to_ne_bytes()));
        assert!(errno(0).unwrap());
        let err = errno(-libc::ENODEV).unwrap_err();
        assert!(
            matches!(err, NetlinkError::Io { source, .. } if source.raw_os_error() == Some(libc::ENODEV))
        );
        assert!(matches!(errno(1), Err(NetlinkError::Malformed { .. })));
        assert!(errno(i32::MIN).is_err());
        assert!(parse(header(libc::NLMSG_OVERRUN, 5, &[])).is_err());
    }

    /// Sending to another socket's port id needs `CAP_NET_ADMIN`, so this runs in a namespace of its own and is
    /// skipped without one (CI's netlink-test job requires it).
    #[test]
    fn datagrams_from_other_processes_are_dropped_and_wiped() {
        crate::test_util::in_network_namespace("recv_from_kernel", other_process_datagram);
    }

    fn other_process_datagram() {
        let rx = open_raw(libc::NETLINK_ROUTE, libc::SOCK_NONBLOCK, 0, 0).unwrap();
        // SAFETY: zeroed sockaddr_nl is valid; bind and getsockname get a sockaddr_nl of the stated size.
        let mut addr: libc::sockaddr_nl = unsafe { mem::zeroed() };
        addr.nl_family = libc::AF_NETLINK as libc::sa_family_t;
        let size = mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t;
        let mut len = size;
        let p = (&mut addr as *mut libc::sockaddr_nl).cast::<libc::sockaddr>();
        // SAFETY: see above; nl_pid 0 lets the kernel pick a port id.
        unsafe {
            assert_eq!(libc::bind(rx.as_raw_fd(), p, size), 0);
            assert_eq!(libc::getsockname(rx.as_raw_fd(), p, &mut len), 0);
        }
        assert_ne!(addr.nl_pid, 0);
        let tx = open_raw(libc::NETLINK_ROUTE, 0, 0, 0).unwrap();
        // SAFETY: `addr` is a valid sockaddr_nl naming the receiver; the payload is valid for its length.
        let sent = unsafe { libc::sendto(tx.as_raw_fd(), [7u8; 8].as_ptr().cast(), 8, 0, p, size) };
        assert_eq!(sent, 8, "{}", io::Error::last_os_error());
        let mut buf = [0xAAu8; 4]; // smaller than the datagram: also covers the truncated case
        let got = recv_from_kernel(rx.as_fd(), &mut buf, 0).unwrap();
        assert_eq!(got, None);
        assert_eq!(buf, [0; 4]);
    }
}
