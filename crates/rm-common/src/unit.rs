//! The systemd unit for `rm-vpnd`. It lives in `/etc`, which software updates wipe, so `rm-vpn repair` writes it
//! again (DESIGN §9).

use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

#[derive(Debug)]
pub enum Error {
    /// `op` names the step that failed, `path` the file it failed on.
    Io {
        op: &'static str,
        path: PathBuf,
        source: io::Error,
    },
    /// The unit was replaced, but syncing the directory failed, so it may not survive a power loss. Unlike `Io`,
    /// the new unit is already in place.
    NotDurable { path: PathBuf, source: io::Error },
    /// The daemon path is not absolute or has characters systemd would interpret (spaces, quotes, `%`, `$`, ...).
    BadExecPath,
}

fn io_err(op: &'static str, path: &Path) -> impl FnOnce(io::Error) -> Error {
    let path = path.to_path_buf();
    move |source| Error::Io { op, path, source }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Io { op, path, source } => {
                write!(f, "systemd unit: {op} {}: {source}", path.display())
            }
            Error::NotDurable { path, source } => write!(
                f,
                "systemd unit: written, but syncing {} failed: {source}",
                path.display()
            ),
            Error::BadExecPath => write!(
                f,
                "systemd unit: daemon path must be an absolute path to a file, containing only [A-Za-z0-9/._+-]"
            ),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Io { source, .. } | Error::NotDurable { source, .. } => Some(source),
            Error::BadExecPath => None,
        }
    }
}

/// Unit text for the daemon at `exec`. The daemon starts at boot so the UI can reach its socket; systemd marks a
/// `Type=simple` service started before the socket is bound, so clients must retry a refused connection. The daemon
/// never turns the VPN on by itself (DESIGN §7a). `Restart=always` (still not after `systemctl stop`) lets a
/// restarted daemon undo a crashed or killed one's journal, including after a clean exit;
/// `StartLimitIntervalSec=0` keeps systemd from giving up after a few quick crashes, which would leave the
/// journalled routes and DNS in place until reboot. Hardening stops where the daemon's own work starts: it needs
/// root netlink (`CAP_NET_ADMIN`), `finit_module` (`CAP_SYS_MODULE`, so no `ProtectKernelModules`), the key store
/// in `/home` (no `ProtectHome`) and the system bus. `/home/root` stays writable (and may be missing: `-`) because
/// the daemon creates its data directory there and deletes an imported `.conf` wherever the user put it; there is
/// no `PrivateTmp`, so a `.conf` copied to `/tmp` can be imported. Without `CAP_DAC_OVERRIDE` root still owns its `0700` store.
pub fn render(exec: &str) -> Result<String, Error> {
    let plain = exec.starts_with('/')
        && exec
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/._+-".contains(&b));
    // Every component after the root must be a plain name: this rejects `/`, a trailing `/`, `//`, `.` and `..`.
    // (Path::components would silently drop `.` and empty components, so split by hand.)
    let file_path = exec
        .split('/')
        .skip(1)
        .all(|c| !c.is_empty() && c != "." && c != "..");
    if !plain || !file_path {
        return Err(Error::BadExecPath);
    }
    Ok(format!(
        "[Unit]
Description=rm-plugins WireGuard VPN daemon
After=systemd-resolved.service
StartLimitIntervalSec=0

[Service]
Type=simple
ExecStart={exec}
Restart=always
RestartSec=2
NoNewPrivileges=yes
CapabilityBoundingSet=CAP_NET_ADMIN CAP_SYS_MODULE
ProtectSystem=strict
ReadWritePaths=-/home/root /run
ProtectKernelTunables=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
RestrictAddressFamilies=AF_UNIX AF_NETLINK AF_INET AF_INET6
RestrictNamespaces=yes
RestrictRealtime=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes

[Install]
WantedBy=multi-user.target
"
    ))
}

/// Writes `contents` to `path` (`0644`) atomically: a crash or full disk leaves the old unit or the new one, never
/// half a file that systemd would reject at the next boot.
pub fn write(path: &Path, contents: &str) -> Result<(), Error> {
    let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
        return Err(Error::Io {
            op: "resolve",
            path: path.to_path_buf(),
            source: io::ErrorKind::InvalidInput.into(),
        });
    };
    // A bare file name has the empty path as parent, which cannot be opened.
    let dir = if parent.as_os_str().is_empty() {
        Path::new(".")
    } else {
        parent
    };
    // The pid keeps concurrent writers from unlinking each other's temp file.
    let mut tmp_name = name.to_owned();
    tmp_name.push(format!(".{}.tmp", std::process::id()));
    let tmp = dir.join(tmp_name);
    // A leftover of an earlier process with this pid may have another mode or be a symlink. Remove it, then
    // create_new (O_EXCL, which never follows a symlink) and set the mode explicitly, because the umask reduces
    // the creation mode.
    match fs::remove_file(&tmp) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => {
            return Err(io_err("remove stale", &tmp)(e));
        }
        _ => {}
    }
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp)
        .map_err(io_err("create", &tmp))?;
    // From here on the temp file is ours, so it is safe to remove on failure.
    let result = (|| {
        f.set_permissions(fs::Permissions::from_mode(0o644))
            .map_err(io_err("chmod", &tmp))?;
        f.write_all(contents.as_bytes())
            .map_err(io_err("write", &tmp))?;
        f.sync_all().map_err(io_err("sync", &tmp))?;
        fs::rename(&tmp, path).map_err(io_err("rename to", path))
    })();
    if let Err(e) = result {
        // Best effort: the original error is what the caller needs.
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    File::open(dir)
        .and_then(|d| d.sync_all())
        .map_err(|source| Error::NotDurable {
            path: dir.to_path_buf(),
            source,
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::paths::{DAEMON_BIN, UNIT_NAME};
    use crate::test_util::TempDir;

    #[test]
    fn renders_unit_for_daemon_path() {
        let unit = render(DAEMON_BIN).unwrap();
        assert!(unit.contains("\nExecStart=/home/root/rm-plugins/vpn/bin/rm-vpnd\n"));
        assert!(unit.contains("\nWantedBy=multi-user.target\n"));
        assert!(unit.contains("\nStartLimitIntervalSec=0\n"));
        assert!(unit.contains("\nNoNewPrivileges=yes\n"));
        assert!(unit.contains("\nCapabilityBoundingSet=CAP_NET_ADMIN CAP_SYS_MODULE\n"));
        assert!(!unit.contains("ProtectKernelModules"));
        assert!(unit.contains("\nReadWritePaths=-/home/root /run\n"));
        assert!(!unit.contains("PrivateTmp"));
        for bad in [
            "rm-vpnd",
            "/a b",
            "/a\nExecStartPre=/bin/sh",
            "/a%n",
            "/a$X",
            "/a;b",
            "/a\"",
            "/x/../y",
            "/x/..",
            "/",
            "/home/root/",
            "//",
            "/a//b",
            "/a/./b",
            "",
        ] {
            assert!(matches!(render(bad), Err(Error::BadExecPath)), "{bad:?}");
        }
    }

    #[test]
    fn writes_atomically_with_mode_0644() {
        let tmp = TempDir::new("unit-write");
        let path = tmp.0.join(UNIT_NAME);
        fs::write(&path, "old").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        // A stale temp file that is a symlink must be replaced, not followed.
        let target = tmp.0.join("target");
        std::os::unix::fs::symlink(
            &target,
            tmp.0
                .join(format!("{UNIT_NAME}.{}.tmp", std::process::id())),
        )
        .unwrap();
        let unit = render(DAEMON_BIN).unwrap();
        write(&path, &unit).unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), unit);
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o644
        );
        let names: Vec<_> = fs::read_dir(&tmp.0)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(names, [UNIT_NAME]);

        let missing_dir = tmp.0.join("no/such/dir").join(UNIT_NAME);
        assert!(matches!(write(&missing_dir, &unit), Err(Error::Io { .. })));
    }
}
