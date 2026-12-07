//! WireGuard keys: X25519 generation and the base64 text form used by `wg` and `.conf` files.

use std::fmt;
use std::io;

use base64::engine::general_purpose::STANDARD;
use base64::{DecodeError, DecodeSliceError, Engine};
use zeroize::{Zeroize, Zeroizing};

pub const KEY_LEN: usize = 32;
/// 32 bytes in padded base64: 43 characters and one `=`.
pub const KEY_BASE64_LEN: usize = 44;

/// Secret key bytes, wiped on drop. Boxed so the bytes are written once on the heap and moving a key only moves
/// the pointer, leaving no unwiped copies in old stack slots.
// No `Clone` and no `PartialEq`, like `rm_common::ipc::Secret`.
struct KeyBytes(Box<Zeroizing<[u8; KEY_LEN]>>);

impl KeyBytes {
    fn zeroed() -> Self {
        KeyBytes(Box::new(Zeroizing::new([0u8; KEY_LEN])))
    }

    /// 32 bytes from the kernel's random generator, filled in place.
    fn random() -> io::Result<Self> {
        let mut key = KeyBytes::zeroed();
        let bytes: &mut [u8; KEY_LEN] = &mut key.0;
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
        Ok(key)
    }

    fn to_base64(&self) -> Zeroizing<String> {
        Zeroizing::new(STANDARD.encode(&self.0[..]))
    }
}

/// The tablet's WireGuard private key. `Debug` is redacted.
pub struct PrivateKey(KeyBytes);

/// An optional WireGuard pre-shared key: 32 random bytes like `wg genpsk`, not clamped and with no public key.
/// `Debug` is redacted.
pub struct PresharedKey(KeyBytes);

/// A public key. Not secret: shown in the UI and sent to the server admin.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct PublicKey([u8; KEY_LEN]);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyError {
    Length,
    Alphabet,
    /// Every character is valid, but the last one sets bits that a 32-byte key never has.
    NotCanonical,
}

impl fmt::Display for KeyError {
    // Never includes the input: it may be a private key typed into the wrong field.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            KeyError::Length => "must be 44 base64 characters ending in '='",
            KeyError::Alphabet => {
                "must contain only A-Z, a-z, 0-9, '+' and '/' before the final '='"
            }
            KeyError::NotCanonical => "is not a valid key (check the last characters)",
        })
    }
}

impl std::error::Error for KeyError {}

/// Strict decoding of a 32-byte key: exactly 44 characters, standard alphabet, canonical trailing bits.
fn decode(text: &str) -> Result<KeyBytes, KeyError> {
    let text = text.trim();
    if text.len() != KEY_BASE64_LEN || !text.ends_with('=') || text.ends_with("==") {
        return Err(KeyError::Length);
    }
    let mut key = KeyBytes::zeroed();
    match STANDARD.decode_slice(text, &mut key.0[..]) {
        Ok(KEY_LEN) => Ok(key),
        // Not reachable: 43 data characters and one '=' always decode to 32 bytes. Kept so a change to the checks
        // above fails closed instead of accepting a short key.
        Ok(_) => Err(KeyError::Length),
        Err(DecodeSliceError::DecodeError(DecodeError::InvalidByte(..))) => Err(KeyError::Alphabet),
        Err(DecodeSliceError::DecodeError(
            DecodeError::InvalidLastSymbol { .. } | DecodeError::InvalidPadding,
        )) => Err(KeyError::NotCanonical),
        Err(_) => Err(KeyError::Length),
    }
}

impl PrivateKey {
    /// A new private key, clamped like `wg genkey` output.
    pub fn generate() -> io::Result<Self> {
        let mut key = KeyBytes::random()?;
        key.0[0] &= 248;
        key.0[31] = (key.0[31] & 127) | 64;
        Ok(PrivateKey(key))
    }

    pub fn from_base64(text: &str) -> Result<Self, KeyError> {
        decode(text).map(PrivateKey)
    }

    pub fn to_base64(&self) -> Zeroizing<String> {
        self.0.to_base64()
    }

    /// The raw bytes, for the WireGuard netlink request only.
    pub(crate) fn expose(&self) -> &[u8; KEY_LEN] {
        &self.0 .0
    }

    pub fn public_key(&self) -> PublicKey {
        // Known limit: `x25519()` takes the scalar by value, and the clamped copy inside curve25519-dalek has no
        // zeroize-on-drop even with its `zeroize` feature on. This local copy is wiped; those stack copies are not.
        let mut scalar = **self.0 .0;
        let public = x25519_dalek::x25519(scalar, x25519_dalek::X25519_BASEPOINT_BYTES);
        scalar.zeroize();
        PublicKey(public)
    }
}

impl PresharedKey {
    pub fn generate() -> io::Result<Self> {
        KeyBytes::random().map(PresharedKey)
    }

    pub fn from_base64(text: &str) -> Result<Self, KeyError> {
        decode(text).map(PresharedKey)
    }

    /// The raw bytes, for the WireGuard netlink request only.
    pub(crate) fn expose(&self) -> &[u8; KEY_LEN] {
        &self.0 .0
    }

    pub fn to_base64(&self) -> Zeroizing<String> {
        self.0.to_base64()
    }
}

impl fmt::Debug for PrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PrivateKey(<redacted>)")
    }
}

impl fmt::Debug for PresharedKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PresharedKey(<redacted>)")
    }
}

impl PublicKey {
    /// A key the kernel reported, e.g. the peer in a WireGuard dump.
    pub(crate) fn from_bytes(bytes: [u8; KEY_LEN]) -> Self {
        PublicKey(bytes)
    }

    pub fn from_base64(text: &str) -> Result<Self, KeyError> {
        decode(text).map(|key| PublicKey(**key.0))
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
            PrivateKey::generate().unwrap(),
            PrivateKey::generate().unwrap(),
        );
        assert_ne!(a.public_key(), b.public_key());
        let shared_a = x25519_dalek::x25519(**a.0 .0, *b.public_key().as_bytes());
        let shared_b = x25519_dalek::x25519(**b.0 .0, *a.public_key().as_bytes());
        assert_eq!(shared_a, shared_b);
    }

    #[test]
    fn private_key_is_clamped() {
        let key = PrivateKey::generate().unwrap();
        assert_eq!(key.0 .0[0] & 7, 0);
        assert_eq!(key.0 .0[31] & 0xc0, 0x40);
    }

    #[test]
    fn preshared_key_is_not_clamped() {
        // Each clamped bit is 0 or 1 by chance in a raw key; 64 keys all matching the clamp pattern has odds 2^-320.
        let clamped = (0..64).all(|_| {
            let key = PresharedKey::generate().unwrap();
            key.0 .0[0] & 7 == 0 && key.0 .0[31] & 0xc0 == 0x40
        });
        assert!(!clamped);
    }

    #[test]
    fn base64_round_trip() {
        let key = PrivateKey::generate().unwrap();
        let text = key.to_base64();
        assert_eq!(text.len(), KEY_BASE64_LEN);
        let again = PrivateKey::from_base64(&text).unwrap();
        assert_eq!(again.public_key(), key.public_key());
        let public = key.public_key();
        assert_eq!(PublicKey::from_base64(&public.to_base64()).unwrap(), public);
        let psk = PresharedKey::generate().unwrap();
        let psk_again = PresharedKey::from_base64(&psk.to_base64()).unwrap();
        assert_eq!(**psk.0 .0, **psk_again.0 .0);
    }

    #[test]
    fn rejects_malformed_keys() {
        let good = PrivateKey::generate().unwrap().public_key().to_base64();
        let cases = [
            (String::new(), KeyError::Length),
            (good[..43].to_string(), KeyError::Length),
            (format!("{good}A"), KeyError::Length),
            (format!("{}==", &good[..42]), KeyError::Length),
            (format!("{}A", &good[..43]), KeyError::Length),
            (format!("-{}", &good[1..]), KeyError::Alphabet),
            (format!("{}_=", &good[..42]), KeyError::Alphabet),
            // 'B' in the last position sets trailing bits that a 32-byte key never has.
            (format!("{}B=", &good[..42]), KeyError::NotCanonical),
        ];
        for (text, want) in cases {
            assert_eq!(PublicKey::from_base64(&text).unwrap_err(), want, "{text:?}");
        }
    }

    #[test]
    fn debug_and_errors_never_show_the_private_key() {
        let key = PrivateKey::generate().unwrap();
        let psk = PresharedKey::generate().unwrap();
        let text = key.to_base64();
        let shown = format!("{key:?} {psk:?}");
        assert!(!shown.contains(&text[..20]), "{shown}");
        assert!(!shown.contains(&psk.to_base64()[..20]), "{shown}");

        // One bad input per error kind, each reaching a different check, including the base64 decoder itself.
        // A real key's last data character is always one of A, E, I, ... (low two bits zero), so 'B' never is.
        let mangled = [
            format!("{}!", &text[..43]),
            format!("{}-{}", &text[..10], &text[11..]),
            format!("{}B=", &text[..42]),
        ];
        let mut kinds = Vec::new();
        for input in &mangled {
            let err = PrivateKey::from_base64(input).unwrap_err();
            let shown = format!("{err} {err:?}");
            assert!(!shown.contains(&text[..10]), "{shown}");
            assert!(!shown.contains(&text[11..31]), "{shown}");
            kinds.push(err);
        }
        assert_eq!(
            kinds,
            [KeyError::Length, KeyError::Alphabet, KeyError::NotCanonical]
        );
    }
}
