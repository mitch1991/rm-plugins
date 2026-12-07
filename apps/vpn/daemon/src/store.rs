//! The protected store (DESIGN §6): the private key and the profile, `0600` files in a `0700` directory under
//! [`rm_common::paths::DATA_DIR`].

use std::ffi::{CString, OsStr};
use std::fmt;
use std::fs::{self, DirBuilder, File, OpenOptions, Permissions};
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use rm_common::ipc::ProfileInput;
use serde::Serialize;
use zeroize::Zeroizing;

use crate::keys::{KeyError, PrivateKey};
use crate::profile::{Cidr, Profile, ProfileError};

pub const PRIVATE_KEY_FILE: &str = "private.key";
pub const PROFILE_FILE: &str = "profile.json";
/// Both files are far smaller; a bigger one was not written by the daemon and is not read into memory.
const MAX_FILE_SIZE: u64 = 64 * 1024;
/// Fixed encoding buffer for the profile. The canonical profile, even with every list full, is under 2 KiB.
const PROFILE_BUF: usize = 4 * 1024;
const WRONG_TYPE: &str = "is a symlink or of the wrong file type";
const TMP_SUFFIX: &str = ".tmp";
/// Makes each temp name unique within the process, so concurrent saves never share (or unlink) a temp file.
static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

#[derive(Debug)]
pub enum StoreError {
    Io {
        op: &'static str,
        path: PathBuf,
        source: io::Error,
    },
    /// A symlink, the wrong file type, owned by another user, or a file that group or others can access.
    Unsafe { path: PathBuf, reason: &'static str },
    /// A file exists but does not hold what the daemon wrote. Never includes the content.
    Corrupt { path: PathBuf, reason: String },
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StoreError::Io { op, path, source } => {
                write!(f, "store: {op} {}: {source}", path.display())
            }
            StoreError::Unsafe { path, reason } => {
                write!(f, "store: {} {reason}; refusing to use it", path.display())
            }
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
        Some(libc::ELOOP | libc::ENOTDIR) => StoreError::Unsafe {
            path: path.to_path_buf(),
            reason: WRONG_TYPE,
        },
        _ => StoreError::Io {
            op,
            path: path.to_path_buf(),
            source,
        },
    }
}

/// Another user owning the directory or a file could replace the key or the profile, whatever its mode.
fn check_owner(meta: &fs::Metadata, path: &Path) -> Result<(), StoreError> {
    // SAFETY: geteuid has no preconditions.
    if meta.uid() != unsafe { libc::geteuid() } {
        return Err(StoreError::Unsafe {
            path: path.to_path_buf(),
            reason: "is owned by another user",
        });
    }
    Ok(())
}

fn c_name(name: &OsStr) -> CString {
    // Names are the constants above, temp names built from them, or read_dir entries: none can hold a NUL.
    CString::new(name.as_bytes()).expect("file name without NUL")
}

pub(crate) fn cvt(ret: libc::c_int) -> io::Result<libc::c_int> {
    (ret >= 0)
        .then_some(ret)
        .ok_or_else(io::Error::last_os_error)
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
    /// Only for error messages and listing leftovers.
    dir: PathBuf,
    /// Every file operation goes through this descriptor (`openat`, `renameat`, `unlinkat`), so replacing the
    /// directory path with a symlink after [`Store::open`] has no effect.
    fd: File,
}

impl Store {
    /// The device store at [`rm_common::paths::DATA_DIR`].
    pub fn open_default() -> Result<Store, StoreError> {
        Store::open(Path::new(rm_common::paths::DATA_DIR))
    }

    /// Creates `dir` if needed and sets it to `0700`: an existing directory keeps its mode, and creation modes
    /// are reduced by the umask. The directory is opened with `O_NOFOLLOW`, so a symlink is refused, not
    /// followed, and it must belong to this user. Temp files left by an interrupted save are removed.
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
        let fd = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(dir)
            .map_err(io_err("open", dir))?;
        check_owner(&fd.metadata().map_err(io_err("stat", dir))?, dir)?;
        fd.set_permissions(Permissions::from_mode(0o700))
            .map_err(io_err("chmod", dir))?;
        let store = Store {
            dir: dir.to_path_buf(),
            fd,
        };
        store.remove_leftovers()?;
        Ok(store)
    }

    /// A crash between create and rename leaves a temp file that may hold key material.
    fn remove_leftovers(&self) -> Result<(), StoreError> {
        for entry in fs::read_dir(&self.dir).map_err(io_err("list", &self.dir))? {
            let name = entry.map_err(io_err("list", &self.dir))?.file_name();
            let text = name.to_string_lossy();
            let ours = text.starts_with(PRIVATE_KEY_FILE) || text.starts_with(PROFILE_FILE);
            match (ours && text.ends_with(TMP_SUFFIX)).then(|| self.unlinkat(&name)) {
                Some(Err(e)) if e.kind() != io::ErrorKind::NotFound => {
                    return Err(io_err("remove leftover", &self.dir.join(&name))(e))
                }
                _ => {}
            }
        }
        Ok(())
    }

    fn openat(&self, name: &OsStr, flags: libc::c_int) -> io::Result<File> {
        let name = c_name(name);
        let flags = flags | libc::O_NOFOLLOW | libc::O_CLOEXEC;
        // SAFETY: a valid directory descriptor and a NUL-terminated name; the new descriptor is owned by the File.
        let fd = cvt(unsafe { libc::openat(self.fd.as_raw_fd(), name.as_ptr(), flags, 0o600) })?;
        Ok(unsafe { File::from_raw_fd(fd) })
    }

    fn renameat(&self, from: &OsStr, to: &OsStr) -> io::Result<()> {
        let (from, to) = (c_name(from), c_name(to));
        let dir = self.fd.as_raw_fd();
        // SAFETY: a valid directory descriptor and NUL-terminated names.
        cvt(unsafe { libc::renameat(dir, from.as_ptr(), dir, to.as_ptr()) }).map(drop)
    }

    fn unlinkat(&self, name: &OsStr) -> io::Result<()> {
        let name = c_name(name);
        // SAFETY: a valid directory descriptor and a NUL-terminated name.
        cvt(unsafe { libc::unlinkat(self.fd.as_raw_fd(), name.as_ptr(), 0) }).map(drop)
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
        // Encoded into a fixed slice, which fails when full instead of reallocating (a Vec would leave an unwiped
        // copy of the key behind). It is also far below MAX_FILE_SIZE, so the file can always be read back.
        let mut buf = Zeroizing::new(vec![0u8; PROFILE_BUF]);
        let mut rest = &mut buf[..];
        serde_json::to_writer(&mut rest, &stored).map_err(|e| StoreError::Io {
            op: "encode",
            path: self.dir.join(PROFILE_FILE),
            source: e.into(),
        })?;
        let len = PROFILE_BUF - rest.len();
        self.write(PROFILE_FILE, &buf[..len])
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
        // O_NONBLOCK so a FIFO put here cannot block the daemon before the type check below.
        let flags = libc::O_RDONLY | libc::O_NONBLOCK | libc::O_NOCTTY;
        let mut file = match self.openat(name.as_ref(), flags) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            other => other.map_err(io_err("open", &path))?,
        };
        let meta = file.metadata().map_err(io_err("stat", &path))?;
        if !meta.is_file() {
            return Err(StoreError::Unsafe {
                path,
                reason: WRONG_TYPE,
            });
        }
        check_owner(&meta, &path)?;
        // Refused, not fixed: a secret in a wider-mode file may already have been read by someone else.
        if meta.mode() & 0o077 != 0 {
            return Err(StoreError::Unsafe {
                path,
                reason: "is accessible to group or others (expected mode 0600)",
            });
        }
        let mut data = Zeroizing::new(Vec::with_capacity(
            meta.len().min(MAX_FILE_SIZE) as usize + 1,
        ));
        // Reading one byte past the limit shows a file that is too large, also one that grew after the stat.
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
        let count = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let tmp = format!("{name}.{}.{count}{TMP_SUFFIX}", std::process::id());
        let tmp_path = self.dir.join(&tmp);
        // O_EXCL never follows a symlink.
        let mut f = self
            .openat(tmp.as_ref(), libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL)
            .map_err(io_err("create", &tmp_path))?;
        let result = (|| {
            // The umask can only remove bits from 0600; set it anyway so the mode does not depend on it.
            f.set_permissions(Permissions::from_mode(0o600))
                .map_err(io_err("chmod", &tmp_path))?;
            f.write_all(contents).map_err(io_err("write", &tmp_path))?;
            f.sync_all().map_err(io_err("sync", &tmp_path))?;
            self.renameat(tmp.as_ref(), name.as_ref())
                .map_err(io_err("rename to", &path))
        })();
        if let Err(e) = result {
            // Best effort: the original error is what the caller needs.
            let _ = self.unlinkat(tmp.as_ref());
            return Err(e);
        }
        self.fd.sync_all().map_err(io_err("sync", &self.dir))
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::keys::PresharedKey;
    use crate::profile::tests::input;
    use std::os::unix::fs::symlink;

    /// A fresh directory under the system temp dir, removed on drop.
    pub(crate) struct TempDir(pub PathBuf);

    impl TempDir {
        pub(crate) fn new(name: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("rm-vpnd-{}-{name}", std::process::id()));
            // Left over only if an earlier run with the same pid was killed before its drop ran.
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir(&dir).unwrap();
            TempDir(dir)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn key() -> PrivateKey {
        PrivateKey::generate().unwrap()
    }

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

        store.save_private_key(&key()).unwrap();
        store
            .save_profile(&Profile::from_input(&input()).unwrap())
            .unwrap();
        assert_eq!(mode(&dir.join(PRIVATE_KEY_FILE)), 0o600);
        assert_eq!(mode(&dir.join(PROFILE_FILE)), 0o600);
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 2);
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
        assert!(matches!(Store::open(&link), Err(StoreError::Unsafe { .. })));
        let file = tmp.0.join("file");
        fs::write(&file, "").unwrap();
        assert!(matches!(Store::open(&file), Err(StoreError::Unsafe { .. })));
    }

    #[test]
    fn round_trip() {
        let tmp = TempDir::new("store-round-trip");
        let store = Store::open(&tmp.0).unwrap();
        let key = PrivateKey::generate().unwrap();
        store.save_private_key(&key).unwrap();
        let loaded = store.load_private_key().unwrap().unwrap();
        assert_eq!(loaded.public_key(), key.public_key());

        // Concurrent saves each use their own temp file, so every rename installs a complete file.
        let profile = Profile::from_input(&input()).unwrap();
        std::thread::scope(|s| {
            for _ in 0..4 {
                s.spawn(|| (0..20).for_each(|_| store.save_profile(&profile).unwrap()));
            }
        });
        assert_eq!(fs::read_dir(&tmp.0).unwrap().count(), 2);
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
        let json = format!("{{\"endpoint\": 1, \"x\": \"{}\"}}", *psk);
        fs::write(tmp.0.join(PROFILE_FILE), json).unwrap();
        for name in [PRIVATE_KEY_FILE, PROFILE_FILE] {
            fs::set_permissions(tmp.0.join(name), Permissions::from_mode(0o600)).unwrap();
        }
        let errors = [
            store.load_private_key().unwrap_err(),
            store.load_profile().unwrap_err(),
        ];
        for err in errors {
            assert!(matches!(err, StoreError::Corrupt { .. }), "{err:?}");
            assert!(!format!("{err} {err:?}").contains(&psk[..20]), "{err}");
        }
    }

    #[test]
    fn refuses_foreign_owner_wide_mode_and_fifo() {
        // SAFETY: geteuid has no preconditions.
        if unsafe { libc::geteuid() } != 0 {
            // "/" belongs to root; the owner check runs before any chmod.
            let err = Store::open(Path::new("/")).err().unwrap();
            assert!(matches!(err, StoreError::Unsafe { .. }), "{err:?}");
        }
        let tmp = TempDir::new("store-unsafe");
        let store = Store::open(&tmp.0).unwrap();
        store.save_private_key(&key()).unwrap();
        fs::set_permissions(tmp.0.join(PRIVATE_KEY_FILE), Permissions::from_mode(0o640)).unwrap();
        let err = store.load_private_key().unwrap_err();
        assert!(matches!(err, StoreError::Unsafe { .. }), "{err:?}");

        let fifo = std::ffi::CString::new(tmp.0.join(PROFILE_FILE).as_os_str().as_bytes()).unwrap();
        // SAFETY: a NUL-terminated path.
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
        let err = store.load_profile().unwrap_err();
        assert!(matches!(err, StoreError::Unsafe { .. }), "{err:?}");
    }

    #[test]
    fn uses_the_opened_dir_and_removes_leftovers() {
        let tmp = TempDir::new("store-swap");
        let (dir, moved, other) = (tmp.0.join("vpn"), tmp.0.join("moved"), tmp.0.join("other"));
        let store = Store::open(&dir).unwrap();
        fs::rename(&dir, &moved).unwrap();
        fs::create_dir(&other).unwrap();
        symlink(&other, &dir).unwrap();
        store.save_private_key(&key()).unwrap();
        assert!(moved.join(PRIVATE_KEY_FILE).exists());
        assert_eq!(fs::read_dir(&other).unwrap().count(), 0);

        let leftover = moved.join(format!("{PROFILE_FILE}.1.0{TMP_SUFFIX}"));
        fs::write(&leftover, "x").unwrap();
        Store::open(&moved).unwrap();
        assert!(!leftover.exists());
    }
}
