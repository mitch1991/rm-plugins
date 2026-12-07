//! WireGuard keys: X25519 generation and the base64 text form used by `wg` and `.conf` files.

use std::fmt;
use std::io;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use zeroize::{Zeroize, Zeroizing};

pub const KEY_LEN: usize = 32;
/// 32 bytes in padded base64: 43 characters and one `=`.
pub const KEY_BASE64_LEN: usize = 44;

/// A private key or pre-shared key. `Debug` is redacted and the bytes are wiped on drop.
// No `Clone` and no `PartialEq`, like `rm_common::ipc::Secret`.
pub struct SecretKey(Zeroizing<[u8; KEY_LEN]>);

/// A public key. Not secret: shown in the UI and sent to the server admin.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct PublicKey([u8; KEY_LEN]);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyError {
    Length,
    Alphabet,
}

impl fmt::Display for KeyError {
    // Never includes the input: it may be a private key typed into the wrong field.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            KeyError::Length => "must be 44 base64 characters ending in '='",
            KeyError::Alphabet => {
                "must contain only A-Z, a-z, 0-9, '+' and '/' before the final '='"
            }
        })
    }
}

impl std::error::Error for KeyError {}

/// Strict decoding of a 32-byte key: exactly 44 characters, standard alphabet, canonical trailing bits.
fn decode(text: &str) -> Result<Zeroizing<[u8; KEY_LEN]>, KeyError> {
    let text = text.trim();
    if text.len() != KEY_BASE64_LEN || !text.ends_with('=') || text.ends_with("==") {
        return Err(KeyError::Length);
    }
    let mut out = Zeroizing::new([0u8; KEY_LEN]);
    match STANDARD.decode_slice(text, out.as_mut()) {
        Ok(KEY_LEN) => Ok(out),
        Ok(_) => Err(KeyError::Length),
        Err(_) => Err(KeyError::Alphabet),
    }
}

impl SecretKey {
    /// A new private key from the kernel's random generator, clamped like `wg genkey` output.
    pub fn generate() -> io::Result<Self> {
        let mut bytes = Zeroizing::new([0u8; KEY_LEN]);
        let mut filled = 0;
        while filled < KEY_LEN {
            // SAFETY: the pointer and length describe the unfilled tail of `bytes`.
            let n = unsafe {
                libc::getrandom(bytes[filled..].as_mut_ptr().cast(), KEY_LEN - filled, 0)
            };
            if n < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err);
            }
            filled += n as usize;
        }
        bytes[0] &= 248;
        bytes[31] = (bytes[31] & 127) | 64;
        Ok(SecretKey(bytes))
    }

    pub fn from_base64(text: &str) -> Result<Self, KeyError> {
        decode(text).map(SecretKey)
    }

    pub fn to_base64(&self) -> Zeroizing<String> {
        Zeroizing::new(STANDARD.encode(self.0.as_ref()))
    }

    /// The matching public key, when this is a private key.
    pub fn public_key(&self) -> PublicKey {
        let mut scalar = *self.0;
        let public = x25519_dalek::x25519(scalar, x25519_dalek::X25519_BASEPOINT_BYTES);
        scalar.zeroize();
        PublicKey(public)
    }
}

impl fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretKey(<redacted>)")
    }
}

impl PublicKey {
    pub fn from_base64(text: &str) -> Result<Self, KeyError> {
        decode(text).map(|bytes| PublicKey(*bytes))
    }

    pub fn to_base64(&self) -> String {
        STANDARD.encode(self.0)
    }

    pub fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.0
    }
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PublicKey({})", self.to_base64())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_keys_agree_on_a_shared_secret() {
        let (a, b) = (
            SecretKey::generate().unwrap(),
            SecretKey::generate().unwrap(),
        );
        assert_ne!(a.public_key(), b.public_key());
        let shared_a = x25519_dalek::x25519(*a.0, *b.public_key().as_bytes());
        let shared_b = x25519_dalek::x25519(*b.0, *a.public_key().as_bytes());
        assert_eq!(shared_a, shared_b);
    }

    #[test]
    fn generated_key_is_clamped() {
        let key = SecretKey::generate().unwrap();
        assert_eq!(key.0[0] & 7, 0);
        assert_eq!(key.0[31] & 0xc0, 0x40);
    }

    #[test]
    fn base64_round_trip() {
        let key = SecretKey::generate().unwrap();
        let text = key.to_base64();
        assert_eq!(text.len(), KEY_BASE64_LEN);
        let again = SecretKey::from_base64(&text).unwrap();
        assert_eq!(again.public_key(), key.public_key());
        let public = key.public_key();
        assert_eq!(PublicKey::from_base64(&public.to_base64()).unwrap(), public);
    }

    #[test]
    fn rejects_malformed_keys() {
        let good = SecretKey::generate().unwrap().public_key().to_base64();
        let cases = [
            (String::new(), KeyError::Length),
            (good[..43].to_string(), KeyError::Length),
            (format!("{good}A"), KeyError::Length),
            (format!("{}==", &good[..42]), KeyError::Length),
            (format!("{}A", &good[..43]), KeyError::Length),
            (format!("-{}", &good[1..]), KeyError::Alphabet),
            (format!("{}_=", &good[..42]), KeyError::Alphabet),
            // 'B' in the last position sets trailing bits that a 32-byte key never has.
            (format!("{}B=", &good[..42]), KeyError::Alphabet),
        ];
        for (text, want) in cases {
            assert_eq!(PublicKey::from_base64(&text).unwrap_err(), want, "{text:?}");
        }
    }

    #[test]
    fn debug_and_errors_never_show_the_private_key() {
        let key = SecretKey::generate().unwrap();
        let text = key.to_base64();
        assert!(!format!("{key:?}").contains(text.as_str()));
        assert!(!format!("{key:?}").contains(&text[..20]));
        let mangled = format!("{}!", &text[..43]);
        let err = SecretKey::from_base64(&mangled).unwrap_err();
        assert!(!format!("{err} {err:?}").contains(&text[..20]));
    }
}
