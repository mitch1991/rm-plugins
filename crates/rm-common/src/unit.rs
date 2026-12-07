//! The systemd unit for `rm-vpnd`. It lives in `/etc`, which software updates wipe, so `rm-vpn repair` writes it
//! again (DESIGN §9).

use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

#[derive(Debug)]
pub enum Error {
    Io(io::Error),
    /// The daemon path is not absolute or has characters systemd would interpret (spaces, quotes, `%`, `$`, ...).
    BadExecPath,
}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        Error::Io(e)
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Io(e) => write!(f, "systemd unit: {e}"),
            Error::BadExecPath => write!(
                f,
                "systemd unit: daemon path must be absolute and contain only [A-Za-z0-9/._+-]"
            ),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Io(e) => Some(e),
            Error::BadExecPath => None,
        }
    }
}

/// Unit text for the daemon at `exec`. The daemon starts at boot so the UI can reach its socket, but it never turns
/// the VPN on by itself (DESIGN §7a). `Restart=on-failure` lets a restarted daemon undo a crashed one's journal;
/// `StartLimitIntervalSec=0` keeps systemd from giving up after a few quick crashes, which would leave the
/// journalled routes and DNS in place until reboot.
pub fn render(exec: &str) -> Result<String, Error> {
    let plain = exec.starts_with('/')
        && exec
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/._+-".contains(&b));
    if !plain || exec.contains("/../") || exec.ends_with("/..") {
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
Restart=on-failure
RestartSec=2

[Install]
WantedBy=multi-user.target
"
    ))
}

/// Writes `contents` to `path` (`0644`) atomically: a crash or full disk leaves the old unit or the new one, never
/// half a file that systemd would reject at the next boot.
pub fn write(path: &Path, contents: &str) -> Result<(), Error> {
    let (Some(dir), Some(name)) = (path.parent(), path.file_name()) else {
        return Err(io::Error::from(io::ErrorKind::InvalidInput).into());
    };
    let mut tmp_name = name.to_owned();
    tmp_name.push(".tmp");
    let tmp = dir.join(tmp_name);
    // A leftover .tmp may have another mode or be a symlink. Remove it, then create_new (O_EXCL, which never
    // follows a symlink) and set the mode explicitly, because the umask reduces the creation mode.
    match fs::remove_file(&tmp) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e.into()),
        _ => {}
    }
    let result = (|| {
        let mut f = OpenOptions::new().write(true).create_new(true).open(&tmp)?;
        f.set_permissions(fs::Permissions::from_mode(0o644))?;
        f.write_all(contents.as_bytes())?;
        f.sync_all()?;
        fs::rename(&tmp, path)?;
        File::open(dir)?.sync_all()
    })();
    if result.is_err() {
        // Best effort: the original error is what the caller needs; a leftover .tmp is removed next time.
        let _ = fs::remove_file(&tmp);
    }
    Ok(result?)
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
        std::os::unix::fs::symlink(&target, tmp.0.join(format!("{UNIT_NAME}.tmp"))).unwrap();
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
        assert!(matches!(write(&missing_dir, &unit), Err(Error::Io(_))));
    }
}
