//! Import of a standard WireGuard `.conf` (DESIGN §6): its values are moved into the [`Store`], then the file is
//! deleted. Only what a full-tunnel client needs is accepted; `PostUp` and the like are errors, not ignored.

use std::ffi::CString;
use std::fmt;
use std::fs::{File, OpenOptions};
use std::io::{self, Read};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use rm_common::ipc::{ProfileInput, Secret};
use zeroize::Zeroizing;

use crate::keys::PrivateKey;
use crate::profile::Profile;
use crate::store::{cvt, Store, StoreError};

pub const MAX_CONF_SIZE: u64 = 64 * 1024;
const ONE_EACH: &str = "exactly one [Interface] and one [Peer] section are required";

/// Every key `wg` and `wg-quick` know. Errors name a key only through this list, never as typed: a line without a
/// key, like a lone base64 key ending in `=`, would otherwise be echoed.
const KNOWN_KEYS: &str = "PrivateKey ListenPort FwMark Address DNS MTU Table PreUp PostUp PreDown PostDown \
                          SaveConfig PublicKey PresharedKey AllowedIPs Endpoint PersistentKeepalive";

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
    /// The private key was saved, the profile was not. `key_restored`: the previous key was put back.
    ProfileNotSaved {
        key_restored: bool,
        source: StoreError,
    },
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
                write!(f, "import: {} is not a regular file (a symlink as the file itself is refused)", p.display())
            }
            ImportError::TooLarge => write!(f, "import: file is larger than {MAX_CONF_SIZE} bytes"),
            ImportError::Io { op, path, source } => {
                write!(f, "import: {op} {}: {source}", path.display())
            }
            ImportError::Conf(e) => write!(f, "import: {e}"),
            ImportError::Store(e) => write!(f, "import: {e}"),
            ImportError::ProfileNotSaved { key_restored: true, source } => {
                write!(f, "import: {source}; the previous private key was put back, nothing changed")
            }
            ImportError::ProfileNotSaved { source, .. } => {
                write!(f, "import: {source}; the new private key WAS saved without its profile, import again")
            }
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
    // Some Windows editors and exporters start the file with a byte order mark.
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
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
                return Err(err(at, None, ONE_EACH));
            }
            section = Some(next);
            continue;
        }
        let (key, value) = line
            .split_once('=')
            .ok_or_else(|| err(at, None, "expected Key = Value"))?;
        let key = KNOWN_KEYS
            .split(' ')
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
        // Recorded for the duplicate check only: AllowedIPs and ListenPort are never read, because the tunnel is
        // always full (DESIGN §7) and the client never listens on a fixed port.
        seen.push((key, n, value.trim()));
    }
    if interfaces == 0 || peers == 0 {
        return Err(err(None, None, ONE_EACH));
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
        preshared_key: one("PresharedKey").map(|v| Secret::new(v.to_string())),
        // Unused: an import is a whole profile, so a file without a key has none.
        remove_preshared_key: false,
        addresses: many("Address"),
        dns: many("DNS"),
        mtu: number_of("MTU", false)?,
        persistent_keepalive: number_of("PersistentKeepalive", true)?,
    };
    let profile = Profile::from_input(&input).map_err(|e| {
        let key = match e.field {
            "endpoint" => Some("Endpoint"),
            "server_public_key" => Some("PublicKey"),
            "preshared_key" => Some("PresharedKey"),
            "addresses" => Some("Address"),
            "dns" => Some("DNS"),
            "mtu" => Some("MTU"),
            "persistent_keepalive" => Some("PersistentKeepalive"),
            // A field added later: better no key than a wrong one.
            _ => None,
        };
        err(key.and_then(line_of), key, &e.reason)
    })?;
    Ok(Imported {
        private_key,
        profile,
    })
}

/// Reads and parses `path`, stores its values, then deletes it. Callers are root only
/// (`rm_common::ipc::authorize_peer`), so the daemon reads and deletes nothing its caller could not.
pub fn import(path: &str, store: &Store) -> Result<Imported, ImportError> {
    let path = Path::new(path);
    let conf = path.is_absolute() && path.extension().is_some_and(|e| e == "conf");
    let (Some(parent), Some(name), true) = (path.parent(), path.file_name(), conf) else {
        return Err(ImportError::BadPath);
    };
    let name = CString::new(name.as_bytes()).map_err(|_| ImportError::BadPath)?;
    let io_err = |op| {
        move |source| ImportError::Io {
            op,
            path: path.to_path_buf(),
            source,
        }
    };
    let not_regular = || ImportError::NotRegularFile(path.to_path_buf());
    // The file is opened, checked and later deleted relative to this descriptor, so a directory swapped in the
    // path after this point is never used.
    let dir = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY)
        .open(parent)
        .map_err(io_err("open directory of"))?;
    // O_NOFOLLOW refuses a symlink as the file itself; O_NONBLOCK so a FIFO put there cannot block the daemon.
    let flags =
        libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY | libc::O_CLOEXEC;
    // SAFETY: a valid directory descriptor and a NUL-terminated name.
    let opened = cvt(unsafe { libc::openat(dir.as_raw_fd(), name.as_ptr(), flags) });
    let fd = opened.map_err(|e| match e.raw_os_error() {
        Some(libc::ELOOP) => not_regular(),
        _ => io_err("open")(e),
    })?;
    // SAFETY: the descriptor was just opened and is owned by the File from here on.
    let mut file = unsafe { File::from_raw_fd(fd) };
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
    // Deliberately not an error: a corrupt old key is no use to restore, and the import replaces it anyway.
    let previous = store.load_private_key().unwrap_or(None);
    store
        .save_private_key(&imported.private_key)
        .map_err(ImportError::Store)?;
    // Two files cannot be replaced atomically together; a new key next to the old profile would not match the
    // server, so the old key is put back.
    if let Err(source) = store.save_profile(&imported.profile) {
        let key_restored = previous.is_some_and(|old| store.save_private_key(&old).is_ok());
        return Err(ImportError::ProfileNotSaved {
            key_restored,
            source,
        });
    }
    let not_deleted = |source| ImportError::NotDeleted {
        path: path.to_path_buf(),
        source,
    };
    // Only the file that was read is deleted, not one renamed over it since. Someone who can write to the
    // directory could still swap it between this check and the unlink, but could delete that name anyway.
    // SAFETY: zeroed is a valid `stat`; a valid directory descriptor and a NUL-terminated name.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    let (dir, at) = (dir.as_raw_fd(), libc::AT_SYMLINK_NOFOLLOW);
    cvt(unsafe { libc::fstatat(dir, name.as_ptr(), &mut st, at) }).map_err(not_deleted)?;
    if (st.st_dev, st.st_ino) != (meta.dev(), meta.ino()) {
        return Err(not_deleted(io::Error::other("replaced after it was read")));
    }
    // SAFETY: a valid directory descriptor and a NUL-terminated name.
    cvt(unsafe { libc::unlinkat(dir, name.as_ptr(), 0) }).map_err(not_deleted)?;
    Ok(imported)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::PresharedKey;
    use crate::store::tests::TempDir;
    use std::fs;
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
        let imported = parse(&format!("\u{feff}{}", conf(&key.to_base64()))).unwrap();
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

        let bad = |name: &str| import(tmp.0.join(name).to_str().unwrap(), &store).unwrap_err();
        assert!(matches!(
            import("real.conf", &store),
            Err(ImportError::BadPath)
        ));
        assert!(matches!(bad("x.txt"), ImportError::BadPath));
        for name in ["link.conf", "dir.conf"] {
            assert!(
                matches!(bad(name), ImportError::NotRegularFile(_)),
                "{name}"
            );
        }
        assert!(matches!(bad("big.conf"), ImportError::TooLarge));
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
        /// Makes the directory writable again even if the test panics, so TempDir can remove it.
        struct Unlock<'a>(&'a Path);
        impl Drop for Unlock<'_> {
            fn drop(&mut self) {
                let _ = fs::set_permissions(self.0, fs::Permissions::from_mode(0o700));
            }
        }
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o500)).unwrap();
        let _unlock = Unlock(&locked);
        let e = import(path.to_str().unwrap(), &store).unwrap_err();
        assert!(matches!(e, ImportError::NotDeleted { .. }), "{e:?}");
        assert!(e.to_string().contains("were imported"), "{e}");
        assert!(store.load_profile().unwrap().is_some());
    }
}
