//! The protected store (DESIGN §6): the private key and the profile, `0600` files in a `0700` directory under
//! [`rm_common::paths::DATA_DIR`].

use std::fmt;
use std::fs::{self, DirBuilder, File, OpenOptions, Permissions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use rm_common::ipc::ProfileInput;
use serde::Serialize;
use zeroize::Zeroizing;

use crate::keys::{KeyError, PrivateKey};
use crate::profile::{Cidr, Profile, ProfileError};

pub const PRIVATE_KEY_FILE: &str = "private.key";
pub const PROFILE_FILE: &str = "profile.json";
/// Both files are far smaller; a bigger one was not written by the daemon and is not read into memory.
const MAX_FILE_SIZE: u64 = 64 * 1024;

#[derive(Debug)]
pub enum StoreError {
    Io {
        op: &'static str,
        path: PathBuf,
        source: io::Error,
    },
    /// The directory (or a file in it) is a symlink or not of the expected type.
    NotPlain(PathBuf),
    /// A file exists but does not hold what the daemon wrote. Never includes the content.
    Corrupt { path: PathBuf, reason: String },
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StoreError::Io { op, path, source } => {
                write!(f, "store: {op} {}: {source}", path.display())
            }
            StoreError::NotPlain(path) => write!(
                f,
                "store: {} is a symlink or of the wrong file type; refusing to use it",
                path.display()
            ),
            StoreError::Corrupt { path, reason } => {
                write!(f, "store: {} is invalid: {reason}", path.display())
            }
        }
    }
}

impl std::error::Error for StoreError {}

fn io_err<'a>(op: &'static str, path: &'a Path) -> impl FnOnce(io::Error) -> StoreError + 'a {
    move |source| match source.raw_os_error() {
        // O_NOFOLLOW on a symlink, O_DIRECTORY on a file.
        Some(libc::ELOOP | libc::ENOTDIR) => StoreError::NotPlain(path.to_path_buf()),
        _ => StoreError::Io {
            op,
            path: path.to_path_buf(),
            source,
        },
    }
}

/// The profile file, in the [`ProfileInput`] shape so loading reuses its parser and [`Profile::from_input`]. Built
/// from a validated [`Profile`], so the values are canonical and bounded, and the pre-shared key is borrowed from a
/// [`Zeroizing`] buffer instead of being copied into a `Secret` that is not wiped.
#[derive(Serialize)]
struct StoredProfile<'a> {
    endpoint: String,
    server_public_key: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    preshared_key: Option<&'a str>,
    addresses: Vec<String>,
    dns: Vec<String>,
    mtu: Option<u16>,
    persistent_keepalive: Option<u16>,
}

pub struct Store {
    dir: PathBuf,
}

impl Store {
    /// The device store at [`rm_common::paths::DATA_DIR`].
    pub fn open_default() -> Result<Store, StoreError> {
        Store::open(Path::new(rm_common::paths::DATA_DIR))
    }

    /// Creates `dir` if needed and sets it to `0700`: an existing directory keeps its mode, and creation modes
    /// are reduced by the umask. The mode is set through a descriptor opened with `O_NOFOLLOW`, so a symlink
    /// swapped in for the directory is refused, not followed.
    pub fn open(dir: &Path) -> Result<Store, StoreError> {
        match fs::symlink_metadata(dir) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(dir)
                .map_err(io_err("create", dir))?,
            Err(e) => return Err(io_err("stat", dir)(e)),
            Ok(_) => {}
        }
        let handle = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(dir)
            .map_err(io_err("open", dir))?;
        handle
            .set_permissions(Permissions::from_mode(0o700))
            .map_err(io_err("chmod", dir))?;
        Ok(Store {
            dir: dir.to_path_buf(),
        })
    }

    pub fn save_private_key(&self, key: &PrivateKey) -> Result<(), StoreError> {
        let mut text = Zeroizing::new(Vec::with_capacity(64));
        text.extend_from_slice(key.to_base64().as_bytes());
        text.push(b'\n');
        self.write(PRIVATE_KEY_FILE, &text)
    }

    /// `None` when no key was stored yet.
    pub fn load_private_key(&self) -> Result<Option<PrivateKey>, StoreError> {
        let Some(text) = self.read(PRIVATE_KEY_FILE)? else {
            return Ok(None);
        };
        let corrupt = |reason: String| self.corrupt(PRIVATE_KEY_FILE, reason);
        let text = std::str::from_utf8(&text).map_err(|_| corrupt("not UTF-8".into()))?;
        PrivateKey::from_base64(text)
            .map(Some)
            .map_err(|e: KeyError| corrupt(format!("private key {e}")))
    }

    pub fn save_profile(&self, profile: &Profile) -> Result<(), StoreError> {
        let psk = profile.preshared_key.as_ref().map(|k| k.to_base64());
        let stored = StoredProfile {
            endpoint: profile.endpoint.to_string(),
            server_public_key: profile.server_public_key.to_base64(),
            preshared_key: psk.as_ref().map(|k| k.as_str()),
            addresses: profile.addresses.iter().map(Cidr::to_string).collect(),
            dns: profile.dns.iter().map(|ip| ip.to_string()).collect(),
            mtu: Some(profile.mtu),
            persistent_keepalive: profile.persistent_keepalive,
        };
        // Reserved up front so the buffer never reallocates and leaves an unwiped copy of the key behind; the
        // canonical profile is well under this size.
        let mut json = Zeroizing::new(Vec::with_capacity(MAX_FILE_SIZE as usize));
        serde_json::to_writer(&mut *json, &stored).map_err(|e| StoreError::Io {
            op: "encode",
            path: self.dir.join(PROFILE_FILE),
            source: e.into(),
        })?;
        self.write(PROFILE_FILE, &json)
    }

    /// `None` when no profile was stored yet. The file is validated again, as if typed in Settings → VPN.
    pub fn load_profile(&self) -> Result<Option<Profile>, StoreError> {
        let Some(json) = self.read(PROFILE_FILE)? else {
            return Ok(None);
        };
        // Only line and column: serde messages quote the offending value, which may be the pre-shared key.
        let input: ProfileInput = serde_json::from_slice(&json).map_err(|e| {
            let at = format!("not a profile (line {}, column {})", e.line(), e.column());
            self.corrupt(PROFILE_FILE, at)
        })?;
        Profile::from_input(&input)
            .map(Some)
            .map_err(|e: ProfileError| self.corrupt(PROFILE_FILE, e.to_string()))
    }

    fn corrupt(&self, name: &str, reason: String) -> StoreError {
        StoreError::Corrupt {
            path: self.dir.join(name),
            reason,
        }
    }

    fn read(&self, name: &str) -> Result<Option<Zeroizing<Vec<u8>>>, StoreError> {
        let path = self.dir.join(name);
        let mut file = match OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&path)
        {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            other => other.map_err(io_err("open", &path))?,
        };
        let meta = file.metadata().map_err(io_err("stat", &path))?;
        if !meta.is_file() {
            return Err(StoreError::NotPlain(path));
        }
        if meta.len() > MAX_FILE_SIZE {
            return Err(self.corrupt(name, "too large".into()));
        }
        let mut data = Zeroizing::new(Vec::with_capacity(meta.len() as usize + 1));
        // `take` bounds a file that grows after the size check; reaching the limit is caught below.
        (&mut file)
            .take(MAX_FILE_SIZE + 1)
            .read_to_end(&mut data)
            .map_err(io_err("read", &path))?;
        if data.len() as u64 > MAX_FILE_SIZE {
            return Err(self.corrupt(name, "too large".into()));
        }
        Ok(Some(data))
    }

    /// Atomic replace: a crash or full disk leaves the old file or the new one. Like `rm_common::unit::write`,
    /// but the temp file is created `0600` instead of being chmodded after the open, so a secret is never in a
    /// file with a wider mode, not even for a moment.
    fn write(&self, name: &str, contents: &[u8]) -> Result<(), StoreError> {
        let path = self.dir.join(name);
        let tmp = self.dir.join(format!("{name}.{}.tmp", std::process::id()));
        match fs::remove_file(&tmp) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => {
                return Err(io_err("remove stale", &tmp)(e))
            }
            _ => {}
        }
        // create_new is O_EXCL, which never follows a symlink.
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)
            .map_err(io_err("create", &tmp))?;
        let result = (|| {
            // The umask can only remove bits from 0600; set it anyway so the mode does not depend on it.
            f.set_permissions(Permissions::from_mode(0o600))
                .map_err(io_err("chmod", &tmp))?;
            f.write_all(contents).map_err(io_err("write", &tmp))?;
            f.sync_all().map_err(io_err("sync", &tmp))?;
            fs::rename(&tmp, &path).map_err(io_err("rename to", &path))
        })();
        if let Err(e) = result {
            // Best effort: the original error is what the caller needs.
            let _ = fs::remove_file(&tmp);
            return Err(e);
        }
        File::open(&self.dir)
            .and_then(|d| d.sync_all())
            .map_err(io_err("sync", &self.dir))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::PresharedKey;
    use crate::test_util::{input, TempDir};
    use std::os::unix::fs::symlink;

    fn mode(path: &Path) -> u32 {
        fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    #[test]
    fn creates_private_dir_and_files() {
        let tmp = TempDir::new("store-modes");
        let dir = tmp.0.join("a/vpn");
        let store = Store::open(&dir).unwrap();
        assert_eq!(mode(&dir), 0o700);
        assert!(store.load_private_key().unwrap().is_none());
        assert!(store.load_profile().unwrap().is_none());

        store
            .save_private_key(&PrivateKey::generate().unwrap())
            .unwrap();
        store
            .save_profile(&Profile::from_input(&input()).unwrap())
            .unwrap();
        assert_eq!(mode(&dir.join(PRIVATE_KEY_FILE)), 0o600);
        assert_eq!(mode(&dir.join(PROFILE_FILE)), 0o600);
        let names: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(names.len(), 2, "temp file left behind: {names:?}");
    }

    #[test]
    fn tightens_existing_dir_and_refuses_symlink() {
        let tmp = TempDir::new("store-tighten");
        let dir = tmp.0.join("vpn");
        fs::create_dir(&dir).unwrap();
        fs::set_permissions(&dir, Permissions::from_mode(0o755)).unwrap();
        Store::open(&dir).unwrap();
        assert_eq!(mode(&dir), 0o700);

        let link = tmp.0.join("link");
        symlink(&dir, &link).unwrap();
        assert!(matches!(Store::open(&link), Err(StoreError::NotPlain(_))));
        let file = tmp.0.join("file");
        fs::write(&file, "").unwrap();
        assert!(matches!(Store::open(&file), Err(StoreError::NotPlain(_))));
    }

    #[test]
    fn round_trip() {
        let tmp = TempDir::new("store-round-trip");
        let store = Store::open(&tmp.0).unwrap();
        let key = PrivateKey::generate().unwrap();
        store.save_private_key(&key).unwrap();
        let loaded = store.load_private_key().unwrap().unwrap();
        assert_eq!(loaded.public_key(), key.public_key());

        let profile = Profile::from_input(&input()).unwrap();
        store.save_profile(&profile).unwrap();
        let again = store.load_profile().unwrap().unwrap();
        assert_eq!(again.summary(), profile.summary());
        let psk = |p: &Profile| p.preshared_key.as_ref().unwrap().to_base64();
        assert_eq!(*psk(&again), *psk(&profile));
    }

    #[test]
    fn corrupt_files_are_errors_without_content() {
        let tmp = TempDir::new("store-corrupt");
        let store = Store::open(&tmp.0).unwrap();
        let psk = PresharedKey::generate().unwrap().to_base64();
        fs::write(tmp.0.join(PRIVATE_KEY_FILE), format!("{}!", &psk[..43])).unwrap();
        fs::write(
            tmp.0.join(PROFILE_FILE),
            format!("{{\"endpoint\": 1, \"x\": \"{}\"}}", *psk),
        )
        .unwrap();
        let errors = [
            store.load_private_key().unwrap_err(),
            store.load_profile().unwrap_err(),
        ];
        for err in errors {
            assert!(matches!(err, StoreError::Corrupt { .. }), "{err:?}");
            assert!(!format!("{err} {err:?}").contains(&psk[..20]), "{err}");
        }
    }
}
