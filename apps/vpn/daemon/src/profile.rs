//! The validated VPN profile (DESIGN §5.2, §6), built from what the user typed in Settings → VPN.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::ops::RangeInclusive;

use rm_common::ipc::{ProfileInput, ProfileSummary};

use crate::keys::{PresharedKey, PublicKey};

pub const DEFAULT_MTU: u16 = 1420;
/// IPv6 needs at least 1280. Above 1420 a WireGuard packet no longer fits a 1500-byte Wi-Fi MTU.
pub const MTU_RANGE: RangeInclusive<u16> = 1280..=1420;
/// Bounds lists from a client, enough for one IPv4 and one IPv6 entry with room to spare.
pub const MAX_ENTRIES: usize = 8;

/// `Debug` is safe to log: the pre-shared key is a [`PresharedKey`], whose `Debug` is redacted.
#[derive(Debug)]
pub struct Profile {
    pub endpoint: Endpoint,
    pub server_public_key: PublicKey,
    pub preshared_key: Option<PresharedKey>,
    pub addresses: Vec<Cidr>,
    pub dns: Vec<IpAddr>,
    pub mtu: u16,
    pub persistent_keepalive: Option<u16>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Host {
    Ip(IpAddr),
    /// Resolved through the physical uplink before the tunnel comes up (DESIGN §8). Stored in lower case.
    Name(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Endpoint {
    pub host: Host,
    pub port: u16,
}

/// A tunnel address with its prefix length. Host bits may be set (`10.0.0.2/24`), as in `.conf` files.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cidr {
    pub addr: IpAddr,
    pub prefix: u8,
}

/// Names the field and the rule it broke. Never includes the value: it may be a key typed into the wrong field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfileError {
    pub field: &'static str,
    pub reason: String,
}

impl fmt::Display for ProfileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.field, self.reason)
    }
}

impl std::error::Error for ProfileError {}

impl fmt::Display for Endpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.host {
            Host::Ip(IpAddr::V6(ip)) => write!(f, "[{ip}]:{}", self.port),
            Host::Ip(IpAddr::V4(ip)) => write!(f, "{ip}:{}", self.port),
            Host::Name(name) => write!(f, "{name}:{}", self.port),
        }
    }
}

impl fmt::Display for Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.prefix)
    }
}

fn invalid(field: &'static str, reason: impl Into<String>) -> ProfileError {
    ProfileError {
        field,
        reason: reason.into(),
    }
}

/// `u16`/`u8` parsing also takes a leading `+`; a profile field must be plain digits.
fn digits<T: std::str::FromStr>(text: &str) -> Option<T> {
    let plain = !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit());
    plain.then(|| text.parse().ok()).flatten()
}

/// An address a peer or DNS server can have: not `0.0.0.0`/`::`, multicast or the IPv4 broadcast address.
fn is_unicast(ip: IpAddr) -> bool {
    let broadcast = matches!(ip, IpAddr::V4(v4) if v4.is_broadcast());
    !ip.is_unspecified() && !ip.is_multicast() && !broadcast
}

/// RFC 1123 host name. An all-digit last label is refused so that a mistyped IPv4 address is not taken as a name.
fn is_host_name(name: &str) -> bool {
    let label_ok = |l: &str| {
        (1..=63).contains(&l.len())
            && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            && !l.starts_with('-')
            && !l.ends_with('-')
    };
    let last_has_letter = name
        .rsplit('.')
        .next()
        .is_some_and(|l| !l.bytes().all(|b| b.is_ascii_digit()));
    name.len() <= 253 && name.split('.').all(label_ok) && last_has_letter
}

pub fn parse_endpoint(text: &str) -> Result<Endpoint, ProfileError> {
    let field = "endpoint";
    let text = text.trim();
    let (host, port) = if let Some(rest) = text.strip_prefix('[') {
        let (ip, port) = rest
            .split_once("]:")
            .ok_or_else(|| invalid(field, "use [IPv6 address]:port"))?;
        let ip: Ipv6Addr = ip
            .parse()
            .map_err(|_| invalid(field, "invalid IPv6 address"))?;
        (Host::Ip(IpAddr::V6(ip)), port)
    } else {
        let (host, port) = text
            .rsplit_once(':')
            .ok_or_else(|| invalid(field, "use host:port, for example vpn.example.org:51820"))?;
        if host.contains(':') {
            return Err(invalid(
                field,
                "put an IPv6 address in brackets: [2001:db8::1]:51820",
            ));
        }
        // A fully qualified name may end in '.', as DNS tools print it; the dot does not change the name.
        let name = host.strip_suffix('.').unwrap_or(host);
        let host = match host.parse::<Ipv4Addr>() {
            Ok(ip) => Host::Ip(IpAddr::V4(ip)),
            Err(_) if is_host_name(name) => Host::Name(name.to_ascii_lowercase()),
            Err(_) => return Err(invalid(field, "invalid host name or IPv4 address")),
        };
        (host, port)
    };
    if matches!(host, Host::Ip(ip) if !is_unicast(ip)) {
        return Err(invalid(field, "must be a unicast address"));
    }
    let port = digits::<u16>(port)
        .filter(|&p| p != 0)
        .ok_or_else(|| invalid(field, "port must be 1-65535"))?;
    Ok(Endpoint { host, port })
}

/// `addr/prefix`, or a bare address meaning a single host (`/32` or `/128`). Prefix 0 is refused: on the tunnel
/// interface it would add an on-link route for the whole address family, including the endpoint.
fn parse_cidr(field: &'static str, text: &str) -> Result<Cidr, ProfileError> {
    let text = text.trim();
    let (addr, prefix) = match text.split_once('/') {
        Some((addr, prefix)) => (addr, Some(prefix)),
        None => (text, None),
    };
    let addr: IpAddr = addr
        .parse()
        .map_err(|_| invalid(field, "invalid IP address"))?;
    let max = if addr.is_ipv4() { 32 } else { 128 };
    let prefix = match prefix {
        None => max,
        Some(p) => digits::<u8>(p)
            .filter(|&p| (1..=max).contains(&p))
            .ok_or_else(|| invalid(field, format!("prefix length must be 1-{max}")))?,
    };
    Ok(Cidr { addr, prefix })
}

/// Errors give the 1-based entry number (not secret, unlike the value). Duplicates are refused: `ip addr add` and
/// the resolver configuration would fail on them later.
fn list<T: PartialEq>(
    field: &'static str,
    items: &[String],
    parse: impl Fn(&str) -> Result<T, ProfileError>,
) -> Result<Vec<T>, ProfileError> {
    if items.is_empty() {
        return Err(invalid(field, "at least one entry is required"));
    }
    if items.len() > MAX_ENTRIES {
        return Err(invalid(field, format!("at most {MAX_ENTRIES} entries")));
    }
    let mut parsed: Vec<T> = Vec::with_capacity(items.len());
    for (n, item) in (1..).zip(items) {
        let value = parse(item).map_err(|e| invalid(field, format!("entry {n}: {}", e.reason)))?;
        if parsed.contains(&value) {
            return Err(invalid(field, format!("entry {n}: duplicate")));
        }
        parsed.push(value);
    }
    Ok(parsed)
}

impl Profile {
    pub fn from_input(input: &ProfileInput) -> Result<Profile, ProfileError> {
        let key_error = |field| move |e| invalid(field, format!("{e}"));
        let mtu = input.mtu.unwrap_or(DEFAULT_MTU);
        if !MTU_RANGE.contains(&mtu) {
            let (lo, hi) = (MTU_RANGE.start(), MTU_RANGE.end());
            return Err(invalid("mtu", format!("must be {lo}-{hi}")));
        }
        Ok(Profile {
            endpoint: parse_endpoint(&input.endpoint)?,
            server_public_key: PublicKey::from_base64(&input.server_public_key)
                .map_err(key_error("server_public_key"))?,
            preshared_key: input
                .preshared_key
                .as_ref()
                // A cleared field in the UI arrives as "": no pre-shared key, not an invalid one.
                .filter(|psk| !psk.expose().trim().is_empty())
                .map(|psk| PresharedKey::from_base64(psk.expose()))
                .transpose()
                .map_err(key_error("preshared_key"))?,
            addresses: list("addresses", &input.addresses, |s| {
                parse_cidr("addresses", s)
            })?,
            // Required: DNS is routed into the tunnel with `~.` (DESIGN §8); without a server lookups would fail.
            dns: list("dns", &input.dns, |s| {
                s.trim()
                    .parse()
                    .ok()
                    .filter(|&ip| is_unicast(ip))
                    .ok_or_else(|| invalid("dns", "must be a unicast IP address"))
            })?,
            mtu,
            // 0 means off, as in `wg` and `.conf` files.
            persistent_keepalive: input.persistent_keepalive.filter(|&k| k != 0),
        })
    }

    /// Whether `input` relies on the saved pre-shared key: it gives none and does not ask to remove it.
    pub fn keeps_saved_preshared_key(input: &ProfileInput) -> bool {
        let given = input.preshared_key.as_ref();
        !input.remove_preshared_key && given.is_none_or(|psk| psk.expose().trim().is_empty())
    }

    /// The profile `set_profile` stores, given the one saved now; reached through
    /// [`crate::store::Store::update_profile`]. Clients never get the pre-shared key back, so one that is absent (or
    /// blank) keeps the saved key; only `remove_preshared_key` removes it. A `.conf` import replaces the whole profile
    /// instead and uses [`Profile::from_input`].
    pub(crate) fn update(
        input: &ProfileInput,
        saved: Option<Profile>,
    ) -> Result<Profile, ProfileError> {
        let mut profile = Profile::from_input(input)?;
        if input.remove_preshared_key && profile.preshared_key.is_some() {
            return Err(invalid(
                "preshared_key",
                "cannot be set and removed at once",
            ));
        }
        let saved = saved.filter(|_| Profile::keeps_saved_preshared_key(input));
        if let Some(saved) = saved.filter(|s| s.preshared_key.is_some()) {
            // A pre-shared key belongs to one peer pair; carried over to another server it only breaks the handshake.
            if saved.server_public_key != profile.server_public_key {
                return Err(invalid(
                    "preshared_key",
                    "the server public key changed: give the new server's pre-shared key or remove the saved one",
                ));
            }
            profile.preshared_key = saved.preshared_key;
        }
        Ok(profile)
    }

    /// What the UI and CLI may see (DESIGN §6): the pre-shared key only as present or not.
    pub fn summary(&self) -> ProfileSummary {
        ProfileSummary {
            endpoint: self.endpoint.to_string(),
            server_public_key: self.server_public_key.to_base64(),
            has_preshared_key: self.preshared_key.is_some(),
            addresses: self.addresses.iter().map(Cidr::to_string).collect(),
            dns: self.dns.iter().map(IpAddr::to_string).collect(),
            mtu: self.mtu,
            persistent_keepalive: self.persistent_keepalive,
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::keys::PrivateKey;
    use rm_common::ipc::Secret;

    /// A valid profile with throwaway keys, also used by the store tests.
    pub(crate) fn input() -> ProfileInput {
        ProfileInput {
            endpoint: "VPN.Example.org:51820".into(),
            server_public_key: PrivateKey::generate().unwrap().public_key().to_base64(),
            preshared_key: Some(Secret::new(
                PresharedKey::generate().unwrap().to_base64().to_string(),
            )),
            remove_preshared_key: false,
            addresses: vec!["10.8.0.2/24".into(), "fd00:8::2".into()],
            dns: vec!["10.8.0.1".into()],
            mtu: None,
            persistent_keepalive: Some(0),
        }
    }

    #[test]
    fn valid_input_and_summary() {
        let profile = Profile::from_input(&input()).unwrap();
        let summary = profile.summary();
        assert_eq!(summary.endpoint, "vpn.example.org:51820");
        assert!(summary.has_preshared_key);
        assert_eq!(summary.addresses, ["10.8.0.2/24", "fd00:8::2/128"]);
        assert_eq!(summary.dns, ["10.8.0.1"]);
        assert_eq!(summary.mtu, DEFAULT_MTU);
        assert_eq!(summary.persistent_keepalive, None);
    }

    #[test]
    fn endpoints() {
        let ok = [
            ("203.0.113.5:51820", "203.0.113.5:51820"),
            ("[2001:db8::1]:443", "[2001:db8::1]:443"),
            ("host-1.example:1", "host-1.example:1"),
            ("VPN.example.org.:51820", "vpn.example.org:51820"),
        ];
        for (text, want) in ok {
            assert_eq!(parse_endpoint(text).unwrap().to_string(), want);
        }
        let bad = [
            "",
            "example.org",
            "example.org:0",
            "example.org:65536",
            "example.org:+1",
            "2001:db8::1:51820",
            "[2001:db8::1]51820",
            "[nope]:1",
            "-bad.example:1",
            "a..b:1",
            "256.1.1.1:1",
            "ex ample.org:1",
            "example.org..:1",
            "0.0.0.0:1",
            "255.255.255.255:1",
            "224.0.0.1:1",
            "[::]:1",
            "[ff02::1]:1",
        ];
        for text in bad {
            assert_eq!(
                parse_endpoint(text).unwrap_err().field,
                "endpoint",
                "{text:?}"
            );
        }
    }

    #[test]
    fn cidrs() {
        assert_eq!(parse_cidr("addresses", "10.0.0.2/1").unwrap().prefix, 1);
        assert_eq!(parse_cidr("addresses", "fd00::2/64").unwrap().prefix, 64);
        for text in [
            "10.0.0.2/0",
            "fd00::2/0",
            "10.0.0.2/33",
            "fd00::2/129",
            "10.0.0.2/",
            "10.0.0.2/-1",
            "10.0.0/24",
            "x/8",
        ] {
            assert!(parse_cidr("addresses", text).is_err(), "{text:?}");
        }
    }

    #[test]
    fn rejects_each_invalid_field() {
        type Mutate = fn(&mut ProfileInput);
        let cases: [(&str, Mutate); 11] = [
            ("server_public_key", |i| i.server_public_key.push('A')),
            ("preshared_key", |i| {
                i.preshared_key = Some(Secret::new("short=".into()))
            }),
            ("addresses", |i| i.addresses.clear()),
            ("addresses", |i| {
                i.addresses = vec!["10.0.0.1/8".into(); MAX_ENTRIES + 1]
            }),
            ("dns", |i| i.dns.clear()),
            ("dns", |i| i.dns = vec!["dns.example".into()]),
            ("dns", |i| i.dns = vec!["0.0.0.0".into()]),
            ("dns", |i| {
                i.dns = vec!["10.8.0.1".into(), " 10.8.0.1".into()]
            }),
            ("addresses", |i| i.addresses.push("fd00:8::2/128".into())),
            ("mtu", |i| i.mtu = Some(1279)),
            ("mtu", |i| i.mtu = Some(1421)),
        ];
        for (field, mutate) in cases {
            let mut bad = input();
            mutate(&mut bad);
            assert_eq!(Profile::from_input(&bad).unwrap_err().field, field);
        }
    }

    #[test]
    fn list_errors_name_the_entry() {
        let mut bad = input();
        bad.dns = vec!["10.8.0.1".into(), "10.8.0.2".into(), "nope".into()];
        let err = Profile::from_input(&bad).unwrap_err();
        assert_eq!(
            err.to_string(),
            "dns: entry 3: must be a unicast IP address"
        );
    }

    #[test]
    fn blank_preshared_key_means_none_in_a_full_profile() {
        let mut typed = input();
        typed.preshared_key = Some(Secret::new("  ".into()));
        assert!(Profile::from_input(&typed).unwrap().preshared_key.is_none());
    }

    fn psk(profile: &Profile) -> Option<String> {
        let key = profile.preshared_key.as_ref()?;
        Some(key.to_base64().to_string())
    }

    #[test]
    fn update_keeps_the_saved_preshared_key_unless_removed() {
        // `input()` makes new keys on each call, so the saved profile is built from one fixed input.
        let stored = input();
        let saved = || Some(Profile::from_input(&stored).unwrap());
        let saved_psk = psk(&saved().unwrap());
        // Changing the DNS without typing the key again, with the field left out or left empty.
        for blank in [None, Some("")] {
            let mut typed = input();
            typed.server_public_key = stored.server_public_key.clone();
            typed.preshared_key = blank.map(|b| Secret::new(b.into()));
            typed.dns = vec!["10.8.0.53".into()];
            let updated = Profile::update(&typed, saved()).unwrap();
            assert_eq!(psk(&updated), saved_psk, "{blank:?}");
            assert_eq!(updated.summary().dns, ["10.8.0.53"]);
        }
        // A newly typed key replaces it.
        let typed = input();
        let new_psk = typed.preshared_key.as_ref().unwrap().expose().to_string();
        assert_eq!(
            psk(&Profile::update(&typed, saved()).unwrap()),
            Some(new_psk)
        );
        // Only the explicit removal drops it.
        let mut removal = input();
        removal.preshared_key = None;
        removal.remove_preshared_key = true;
        assert_eq!(psk(&Profile::update(&removal, saved()).unwrap()), None);
        // Nothing saved yet: no key, and removal is harmless.
        assert_eq!(psk(&Profile::update(&removal, None).unwrap()), None);
        removal.remove_preshared_key = false;
        assert_eq!(psk(&Profile::update(&removal, None).unwrap()), None);
    }

    #[test]
    fn update_rejects_a_key_with_its_removal() {
        let mut typed = input();
        typed.remove_preshared_key = true;
        let err = Profile::update(&typed, None).unwrap_err();
        assert_eq!(err.field, "preshared_key");
        // A blank field with the removal is a plain removal.
        typed.preshared_key = Some(Secret::new(" ".into()));
        assert!(Profile::update(&typed, None)
            .unwrap()
            .preshared_key
            .is_none());
        // An invalid profile is reported as such, and the saved key does not hide it.
        typed.mtu = Some(1);
        let saved = Some(Profile::from_input(&input()).unwrap());
        assert_eq!(Profile::update(&typed, saved).unwrap_err().field, "mtu");
    }

    #[test]
    fn update_does_not_carry_the_key_to_another_server() {
        let saved = || Some(Profile::from_input(&input()).unwrap());
        // `input()` has a new server key on each call: a different peer.
        let mut typed = input();
        typed.preshared_key = None;
        let err = Profile::update(&typed, saved()).unwrap_err();
        assert_eq!(err.field, "preshared_key");
        assert!(err.reason.contains("server public key changed"), "{err}");
        // The new server's key, or the removal, is accepted.
        let with_key = input();
        assert!(Profile::update(&with_key, saved())
            .unwrap()
            .preshared_key
            .is_some());
        typed.remove_preshared_key = true;
        assert!(Profile::update(&typed, saved())
            .unwrap()
            .preshared_key
            .is_none());
        // Nothing to carry over: a saved profile without a key does not stand in the way.
        let mut keyless = input();
        keyless.preshared_key = None;
        let keyless = Some(Profile::from_input(&keyless).unwrap());
        typed.remove_preshared_key = false;
        assert!(Profile::update(&typed, keyless)
            .unwrap()
            .preshared_key
            .is_none());
    }

    #[test]
    fn secrets_stay_out_of_debug_and_errors() {
        let typed = input();
        let private = PrivateKey::generate().unwrap().to_base64();
        let psk = typed.preshared_key.as_ref().unwrap().expose().to_string();
        let profile = Profile::from_input(&typed).unwrap();
        let shown = format!("{profile:?} {:?}", profile.summary());
        assert!(!shown.contains(&psk[..20]), "{shown}");

        // A private key pasted into a wrong field, with one character too many, must not be echoed. One field at a
        // time, so each field's own parser produces the error.
        let pasted = format!("{}A", private.as_str());
        type Paste = fn(&mut ProfileInput, String);
        let cases: [(&str, Paste); 3] = [
            ("endpoint", |i, k| i.endpoint = format!("{k}:1")),
            ("server_public_key", |i, k| i.server_public_key = k),
            ("preshared_key", |i, k| {
                i.preshared_key = Some(Secret::new(k))
            }),
        ];
        for (field, paste) in cases {
            let mut bad = input();
            paste(&mut bad, pasted.clone());
            let err = Profile::from_input(&bad).unwrap_err();
            assert_eq!(err.field, field);
            assert!(
                !format!("{err} {err:?}").contains(&private[..20]),
                "{field}"
            );
        }
    }
}
