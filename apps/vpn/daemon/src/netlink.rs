//! A minimal netlink client: request/reply over `AF_NETLINK` with attribute encoding and decoding, used by
//! [`crate::wg`] for rtnetlink and generic netlink. Buffers are wiped on drop because WireGuard requests and replies
//! carry the private key.

use std::fmt;
use std::io;
use std::mem;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

use zeroize::Zeroizing;

pub const NLA_F_NESTED: u16 = 0x8000;
const NLMSG_HDRLEN: usize = 16;
const NLA_HDRLEN: usize = 4;
/// Big enough for any reply the daemon asks for (one device with one peer). A larger datagram is an error, not
/// silently truncated.
const RECV_BUF: usize = 32 * 1024;
/// Every request is a few hundred bytes. Reserved up front so the buffer never reallocates and leaves an unwiped
/// copy of a key behind.
const SEND_BUF: usize = 4096;

#[derive(Debug)]
pub enum NetlinkError {
    /// A failed syscall, or the kernel's error reply to a request.
    Io { op: &'static str, source: io::Error },
    Malformed {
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
        }
    }
}

impl std::error::Error for NetlinkError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            NetlinkError::Io { source, .. } => Some(source),
            NetlinkError::Malformed { .. } => None,
        }
    }
}

pub fn malformed(op: &'static str, reason: &'static str) -> NetlinkError {
    NetlinkError::Malformed { op, reason }
}

fn align4(n: usize) -> usize {
    (n + 3) & !3
}

/// One request: `nlmsghdr`, the family header, then attributes.
pub struct Message {
    buf: Zeroizing<Vec<u8>>,
    nests: Vec<usize>,
}

impl Message {
    pub fn new(ty: u16, flags: u16, family_header: &[u8]) -> Message {
        let mut buf = Zeroizing::new(Vec::with_capacity(SEND_BUF));
        buf.extend_from_slice(&[0; 4]); // length, set by `finish`
        buf.extend_from_slice(&ty.to_ne_bytes());
        buf.extend_from_slice(&(flags | libc::NLM_F_REQUEST as u16).to_ne_bytes());
        buf.extend_from_slice(&[0; 8]); // sequence number (set by `finish`) and port id (the kernel fills it in)
        buf.extend_from_slice(family_header);
        let padded = align4(buf.len());
        buf.resize(padded, 0);
        Message {
            buf,
            nests: Vec::new(),
        }
    }

    pub fn attr(&mut self, ty: u16, data: &[u8]) -> &mut Self {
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
    pub fn begin(&mut self, ty: u16) -> &mut Self {
        self.nests.push(self.buf.len());
        self.attr(ty | NLA_F_NESTED, &[])
    }

    pub fn end(&mut self) -> &mut Self {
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
pub fn attrs<'a>(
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

pub struct Socket {
    fd: OwnedFd,
    seq: u32,
}

impl Socket {
    /// `protocol` is `NETLINK_ROUTE` or `NETLINK_GENERIC`.
    pub fn open(protocol: libc::c_int) -> Result<Socket, NetlinkError> {
        // SAFETY: plain socket(2) call; the result is checked before it is owned.
        let fd = unsafe {
            libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_RAW | libc::SOCK_CLOEXEC,
                protocol,
            )
        };
        if fd < 0 {
            let source = io::Error::last_os_error();
            return Err(NetlinkError::Io {
                op: "socket",
                source,
            });
        }
        // SAFETY: `fd` is a fresh descriptor that nothing else owns.
        Ok(Socket {
            fd: unsafe { OwnedFd::from_raw_fd(fd) },
            seq: 0,
        })
    }

    /// Sends `msg` and returns the payload (after `nlmsghdr`) of every reply, until the kernel's acknowledgement
    /// (`NLM_F_ACK` requests) or `NLMSG_DONE` (dumps). An error reply becomes [`NetlinkError::Io`].
    pub fn request(
        &mut self,
        op: &'static str,
        msg: &mut Message,
    ) -> Result<Vec<Zeroizing<Vec<u8>>>, NetlinkError> {
        self.seq = self.seq.wrapping_add(1);
        let seq = self.seq;
        let io_err = |source| NetlinkError::Io { op, source };
        let data = msg.finish(seq);
        // SAFETY: `data` is valid for its length; a netlink socket needs no destination address for the kernel.
        let sent = unsafe { libc::send(self.fd.as_raw_fd(), data.as_ptr().cast(), data.len(), 0) };
        if sent < 0 {
            return Err(io_err(io::Error::last_os_error()));
        }
        let mut buf = Zeroizing::new(vec![0u8; RECV_BUF]);
        let mut replies = Vec::new();
        loop {
            // SAFETY: zeroed sockaddr_nl is a valid value; the buffers are valid for the lengths passed.
            let mut from: libc::sockaddr_nl = unsafe { mem::zeroed() };
            let mut from_len = mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t;
            let n = unsafe {
                let addr = (&mut from as *mut libc::sockaddr_nl).cast();
                libc::recvfrom(
                    self.fd.as_raw_fd(),
                    buf.as_mut_ptr().cast(),
                    buf.len(),
                    libc::MSG_TRUNC,
                    addr,
                    &mut from_len,
                )
            };
            if n < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(io_err(err));
            }
            if n as usize > buf.len() {
                return Err(malformed(op, "reply larger than the receive buffer"));
            }
            // Another process may send to our port id; only the kernel (port 0) is trusted.
            if from.nl_pid != 0 {
                continue;
            }
            let mut rest = &buf[..n as usize];
            while rest.len() >= NLMSG_HDRLEN {
                let len = u32::from_ne_bytes(rest[0..4].try_into().unwrap()) as usize;
                let ty = u16::from_ne_bytes([rest[4], rest[5]]);
                let reply_seq = u32::from_ne_bytes(rest[8..12].try_into().unwrap());
                if len < NLMSG_HDRLEN || len > rest.len() {
                    return Err(malformed(op, "message length out of range"));
                }
                let payload = &rest[NLMSG_HDRLEN..len];
                rest = &rest[align4(len).min(rest.len())..];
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
                            0 => Ok(replies),
                            _ => Err(io_err(io::Error::from_raw_os_error(-code))),
                        };
                    }
                    _ => replies.push(Zeroizing::new(payload.to_vec())),
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
        assert_eq!(
            u16::from_ne_bytes([bytes[6], bytes[7]]),
            libc::NLM_F_REQUEST as u16
        );
        assert_eq!(u32::from_ne_bytes(bytes[8..12].try_into().unwrap()), 42);
        let parsed = attrs("t", &bytes[20..]).unwrap();
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].0, 7);
        assert_eq!(u16::from_ne_bytes([bytes[22], bytes[23]]), 7 | NLA_F_NESTED);
        assert_eq!(attrs("t", parsed[0].1).unwrap(), vec![(1, &b"abcde"[..])]);
        assert_eq!(parsed[1], (2, &[9u8][..]));
    }

    #[test]
    fn attrs_rejects_bad_lengths() {
        assert!(attrs("t", &[3, 0, 1, 0]).is_err());
        assert!(attrs("t", &[8, 0, 1, 0, 0]).is_err());
        assert!(attrs("t", &[4, 0, 1, 0, 0]).is_err());
        assert_eq!(attrs("t", &[]).unwrap(), vec![]);
    }
}
