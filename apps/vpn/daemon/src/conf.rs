//! Import of a standard WireGuard `.conf` (DESIGN §6): its values are moved into the [`Store`], then the file is
//! deleted. Only what a full-tunnel client needs is accepted; `PostUp` and the like are errors, not ignored.

use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{self, Read};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use rm_common::ipc::{ProfileInput, Secret};
use zeroize::Zeroizing;

use crate::keys::PrivateKey;
use crate::profile::Profile;
use crate::store::{Store, StoreError};

pub const MAX_CONF_SIZE: u64 = 64 * 1024;

/// Every key `wg` and `wg-quick` know. Errors name a key only through this list, never as typed: a line without a
/// key, like a lone base64 key ending in `=`, would otherwise be echoed.
const KNOWN_KEYS: [&str; 17] = [
    "PrivateKey",
    "ListenPort",
    "FwMark",
    "Address",
    "DNS",
    "MTU",
    "Table",
    "PreUp",
    "PostUp",
    "PreDown",
    "PostDown",
    "SaveConfig",
    "PublicKey",
    "PresharedKey",
    "AllowedIPs",
    "Endpoint",
    "PersistentKeepalive",
];

/// A parse or validation error: line (when known) and key, never the value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfError {
    pub line: Option<usize>,
    pub key: Option<&'static str>,
    pub reason: String,
}

impl fmt::Display for ConfError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(line) = self.line {
            write!(f, "line {line}: ")?;
        }
        if let Some(key) = self.key {
            write!(f, "{key}: ")?;
        }
        f.write_str(&self.reason)
    }
}

#[derive(Debug)]
pub enum ImportError {
    /// Only an absolute path to a `.conf` file is accepted.
    BadPath,
    NotRegularFile(PathBuf),
    TooLarge,
    Io {
        op: &'static str,
        path: PathBuf,
        source: io::Error,
    },
    Conf(ConfError),
    Store(StoreError),
    /// The import succeeded, but the file with the private key is still on disk.
    NotDeleted {
        path: PathBuf,
        source: io::Error,
    },
}

impl fmt::Display for ImportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ImportError::BadPath => f.write_str("import: give the absolute path of a .conf file"),
            ImportError::NotRegularFile(p) => {
                write!(f, "import: {} is not a regular file (symlinks are refused)", p.display())
            }
            ImportError::TooLarge => write!(f, "import: file is larger than {MAX_CONF_SIZE} bytes"),
            ImportError::Io { op, path, source } => {
                write!(f, "import: {op} {}: {source}", path.display())
            }
            ImportError::Conf(e) => write!(f, "import: {e}"),
            ImportError::Store(e) => write!(f, "import: {e}"),
            ImportError::NotDeleted { path, source } => write!(
                f,
                "import: the values were imported, but {} could not be deleted ({source}); it still holds the \
                 private key, delete it by hand",
                path.display()
            ),
        }
    }
}

impl std::error::Error for ImportError {}

/// `Debug` is redacted through the key types.
#[derive(Debug)]
pub struct Imported {
    pub private_key: PrivateKey,
    pub profile: Profile,
}

fn err(line: Option<usize>, key: Option<&'static str>, reason: &str) -> ConfError {
    ConfError {
        line,
        key,
        reason: reason.into(),
    }
}

fn number(text: &str) -> Option<u16> {
    let plain = !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit());
    plain.then(|| text.parse().ok()).flatten()
}

#[derive(Clone, Copy, PartialEq)]
enum Section {
    Interface,
    Peer,
}

pub fn parse(text: &str) -> Result<Imported, ConfError> {
    let mut section = None;
    let (mut interfaces, mut peers) = (0, 0);
    // Value and line of each key seen; values borrow `text`, so no unwiped copies until the input is built.
    let mut seen: Vec<(&'static str, usize, &str)> = Vec::new();
    for (n, raw) in (1..).zip(text.lines()) {
        let line = raw.split('#').next().unwrap_or("").trim();
        let at = Some(n);
        if line.is_empty() {
            continue;
        }
        if let Some(name) = line.strip_prefix('[') {
            let name = name
                .strip_suffix(']')
                .ok_or_else(|| err(at, None, "malformed section header"))?;
            let (next, count) = match name.trim().to_ascii_lowercase().as_str() {
                "interface" => (Section::Interface, &mut interfaces),
                "peer" => (Section::Peer, &mut peers),
                _ => return Err(err(at, None, "unknown section")),
            };
            *count += 1;
            if *count > 1 {
                return Err(err(
                    at,
                    None,
                    "exactly one [Interface] and one [Peer] section are supported",
                ));
            }
            section = Some(next);
            continue;
        }
        let (key, value) = line
            .split_once('=')
            .ok_or_else(|| err(at, None, "expected Key = Value"))?;
        let key = KNOWN_KEYS
            .into_iter()
            .find(|k| k.eq_ignore_ascii_case(key.trim()))
            .ok_or_else(|| err(at, None, "unknown key"))?;
        let expected = match key {
            "PrivateKey" | "ListenPort" | "Address" | "DNS" | "MTU" => Section::Interface,
            "PublicKey" | "PresharedKey" | "AllowedIPs" | "Endpoint" | "PersistentKeepalive" => {
                Section::Peer
            }
            _ => return Err(err(at, Some(key), "not supported by this client")),
        };
        let section = section.ok_or_else(|| err(at, Some(key), "outside a section"))?;
        if section != expected {
            return Err(err(at, Some(key), "in the wrong section"));
        }
        let repeats = matches!(key, "Address" | "DNS");
        if !repeats && seen.iter().any(|&(k, ..)| k == key) {
            return Err(err(at, Some(key), "given more than once"));
        }
        // The tunnel is always full (DESIGN §7) and the client never listens on a fixed port.
        if !matches!(key, "AllowedIPs" | "ListenPort") {
            seen.push((key, n, value.trim()));
        }
    }
    if interfaces == 0 || peers == 0 {
        return Err(err(
            None,
            None,
            "exactly one [Interface] and one [Peer] section are required",
        ));
    }

    let line_of = |key| seen.iter().find(|&&(k, ..)| k == key).map(|&(_, n, _)| n);
    let one = |key| seen.iter().find(|&&(k, ..)| k == key).map(|&(_, _, v)| v);
    let many = |key| {
        let values = seen
            .iter()
            .filter(|&&(k, ..)| k == key)
            .flat_map(|&(_, _, v)| v.split(','));
        values.map(|v| v.trim().to_string()).collect::<Vec<_>>()
    };
    let required = |key| one(key).ok_or_else(|| err(None, Some(key), "is required"));
    let number_of = |key, off: bool| {
        one(key)
            .map(|v| match v {
                v if off && v.eq_ignore_ascii_case("off") => Ok(0),
                v => number(v)
                    .ok_or_else(|| err(line_of(key), Some(key), "must be a number 0-65535")),
            })
            .transpose()
    };

    let private_key = PrivateKey::from_base64(required("PrivateKey")?)
        .map_err(|e| err(line_of("PrivateKey"), Some("PrivateKey"), &e.to_string()))?;
    let input = ProfileInput {
        endpoint: required("Endpoint")?.to_string(),
        server_public_key: required("PublicKey")?.to_string(),
        // Known limit: `Secret` is not wiped on drop. It lives only until validation below returns.
        preshared_key: one("PresharedKey").map(|v| Secret::new(v.to_string())),
        addresses: many("Address"),
        dns: many("DNS"),
        mtu: number_of("MTU", false)?,
        persistent_keepalive: number_of("PersistentKeepalive", true)?,
    };
    let profile = Profile::from_input(&input).map_err(|e| {
        let key = match e.field {
            "endpoint" => "Endpoint",
            "server_public_key" => "PublicKey",
            "preshared_key" => "PresharedKey",
            "addresses" => "Address",
            "dns" => "DNS",
            _ => "MTU",
        };
        ConfError {
            line: line_of(key),
            key: Some(key),
            reason: e.reason,
        }
    })?;
    Ok(Imported {
        private_key,
        profile,
    })
}

/// Reads and parses `path`, stores its values, then deletes it.
pub fn import(path: &str, store: &Store) -> Result<Imported, ImportError> {
    let path = Path::new(path);
    if !path.is_absolute() || path.extension().is_none_or(|e| e != "conf") {
        return Err(ImportError::BadPath);
    }
    let io_err = |op| {
        move |source| ImportError::Io {
            op,
            path: path.to_path_buf(),
            source,
        }
    };
    let not_regular = || ImportError::NotRegularFile(path.to_path_buf());
    if !fs::symlink_metadata(path)
        .map_err(io_err("stat"))?
        .is_file()
    {
        return Err(not_regular());
    }
    // Checked again on the open descriptor, in case the path was swapped since; O_NONBLOCK so a FIFO put there
    // cannot block the daemon.
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|e| match e.raw_os_error() {
            Some(libc::ELOOP) => not_regular(),
            _ => io_err("open")(e),
        })?;
    let meta = file.metadata().map_err(io_err("stat"))?;
    if !meta.is_file() {
        return Err(not_regular());
    }
    if meta.len() > MAX_CONF_SIZE {
        return Err(ImportError::TooLarge);
    }
    let mut data = Zeroizing::new(Vec::with_capacity(meta.len() as usize + 1));
    (&mut file)
        .take(MAX_CONF_SIZE + 1)
        .read_to_end(&mut data)
        .map_err(io_err("read"))?;
    if data.len() as u64 > MAX_CONF_SIZE {
        return Err(ImportError::TooLarge);
    }
    let text = std::str::from_utf8(&data)
        .map_err(|_| ImportError::Conf(err(None, None, "file is not UTF-8 text")))?;
    let imported = parse(text).map_err(ImportError::Conf)?;
    store
        .save_private_key(&imported.private_key)
        .map_err(ImportError::Store)?;
    store
        .save_profile(&imported.profile)
        .map_err(ImportError::Store)?;
    fs::remove_file(path).map_err(|source| ImportError::NotDeleted {
        path: path.to_path_buf(),
        source,
    })?;
    Ok(imported)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::PresharedKey;
    use crate::store::tests::TempDir;
    use std::os::unix::fs::{symlink, PermissionsExt};

    fn conf(private: &str) -> String {
        let server = PrivateKey::generate().unwrap().public_key().to_base64();
        let psk = PresharedKey::generate().unwrap().to_base64();
        format!(
            "# exported by a server\n[interface]\nprivatekey = {private}\nAddress = 10.8.0.2/24, fd00:8::2/64\n\
             ListenPort = 51820\nDNS = 10.8.0.1\ndns = fd00:8::1 # second\nMTU = 1380\n\n[Peer]\n\
             PublicKey = {server}\nPresharedKey = {}\nAllowedIPs = 10.8.0.0/24\nEndpoint = vpn.example.org:51820\n\
             PersistentKeepalive = off\n",
            *psk
        )
    }

    #[test]
    fn parses_a_standard_conf() {
        let key = PrivateKey::generate().unwrap();
        let imported = parse(&conf(&key.to_base64())).unwrap();
        assert_eq!(imported.private_key.public_key(), key.public_key());
        let summary = imported.profile.summary();
        assert_eq!(summary.addresses, ["10.8.0.2/24", "fd00:8::2/64"]);
        assert_eq!(summary.dns, ["10.8.0.1", "fd00:8::1"]);
        assert_eq!((summary.mtu, summary.persistent_keepalive), (1380, None));
        assert!(summary.has_preshared_key);
    }

    #[test]
    fn malformed_confs_name_line_and_key_only() {
        let private = PrivateKey::generate().unwrap().to_base64().to_string();
        let good = conf(&private);
        let cases: [(&str, String, Option<usize>, Option<&str>); 10] = [
            (
                "no peer",
                good.split("[Peer]").next().unwrap().into(),
                None,
                None,
            ),
            ("two peers", format!("{good}[Peer]\n"), Some(16), None),
            ("unknown section", format!("[Wat]\n{good}"), Some(1), None),
            ("unknown key", good.replace("MTU", "Mtux"), Some(8), None),
            (
                "PostUp",
                format!("{good}PostUp = {private}\n"),
                Some(16),
                Some("PostUp"),
            ),
            ("no '='", good.replace("privatekey = ", ""), Some(3), None),
            (
                "duplicate",
                format!("{good}Endpoint = a.example:1\n"),
                Some(16),
                Some("Endpoint"),
            ),
            (
                "wrong section",
                good.replace("MTU = 1380", "Endpoint = a.example:1"),
                Some(8),
                Some("Endpoint"),
            ),
            (
                "bad key",
                good.replace(&private[..43], &format!("{}!", &private[..42])),
                Some(3),
                Some("PrivateKey"),
            ),
            (
                "bad dns",
                good.replace("10.8.0.1", "dns.example"),
                Some(6),
                Some("DNS"),
            ),
        ];
        for (name, text, line, key) in cases {
            let e = parse(&text).unwrap_err();
            assert_eq!((e.line, e.key), (line, key), "{name}: {e}");
            assert!(
                !format!("{e} {e:?}").contains(&private[..20]),
                "{name}: {e}"
            );
        }
    }

    #[test]
    fn import_stores_values_and_deletes_the_file() {
        let tmp = TempDir::new("conf-import");
        let store = Store::open(&tmp.0.join("store")).unwrap();
        let key = PrivateKey::generate().unwrap();
        let path = tmp.0.join("wg0.conf");
        fs::write(&path, conf(&key.to_base64())).unwrap();
        let imported = import(path.to_str().unwrap(), &store).unwrap();
        assert!(!path.exists());
        assert_eq!(
            store.load_private_key().unwrap().unwrap().public_key(),
            key.public_key()
        );
        assert_eq!(
            store.load_profile().unwrap().unwrap().summary(),
            imported.profile.summary()
        );
        assert!(!format!("{imported:?}").contains(&key.to_base64()[..20]));
    }

    #[test]
    fn import_refuses_bad_paths_and_files() {
        let tmp = TempDir::new("conf-paths");
        let store = Store::open(&tmp.0.join("store")).unwrap();
        let real = tmp.0.join("real.conf");
        fs::write(&real, conf(&PrivateKey::generate().unwrap().to_base64())).unwrap();
        let link = tmp.0.join("link.conf");
        symlink(&real, &link).unwrap();
        let big = tmp.0.join("big.conf");
        fs::write(&big, vec![b'#'; MAX_CONF_SIZE as usize + 1]).unwrap();
        fs::create_dir(tmp.0.join("dir.conf")).unwrap();

        assert!(matches!(
            import("real.conf", &store),
            Err(ImportError::BadPath)
        ));
        assert!(matches!(
            import(tmp.0.join("x.txt").to_str().unwrap(), &store),
            Err(ImportError::BadPath)
        ));
        for name in ["link.conf", "dir.conf"] {
            let r = import(tmp.0.join(name).to_str().unwrap(), &store);
            assert!(matches!(r, Err(ImportError::NotRegularFile(_))), "{name}");
        }
        assert!(matches!(
            import(big.to_str().unwrap(), &store),
            Err(ImportError::TooLarge)
        ));
        assert!(real.exists() && store.load_private_key().unwrap().is_none());
    }

    #[test]
    fn undeletable_file_is_an_explicit_error() {
        // SAFETY: geteuid has no preconditions.
        if unsafe { libc::geteuid() } == 0 {
            eprintln!("skipped: root ignores the read-only directory this test relies on");
            return;
        }
        let tmp = TempDir::new("conf-undeletable");
        let store = Store::open(&tmp.0.join("store")).unwrap();
        let locked = tmp.0.join("locked");
        fs::create_dir(&locked).unwrap();
        let path = locked.join("wg0.conf");
        fs::write(&path, conf(&PrivateKey::generate().unwrap().to_base64())).unwrap();
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o500)).unwrap();
        let result = import(path.to_str().unwrap(), &store);
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o700)).unwrap();
        let e = result.unwrap_err();
        assert!(matches!(e, ImportError::NotDeleted { .. }), "{e:?}");
        assert!(e.to_string().contains("were imported"), "{e}");
        assert!(store.load_profile().unwrap().is_some());
    }
}
