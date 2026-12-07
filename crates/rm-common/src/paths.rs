//! Fixed locations on the device (DESIGN §9).

use std::path::PathBuf;

/// Everything installable: binaries, kmods, UI extension, qmd patches. Survives software updates.
pub const PLUGIN_DIR: &str = "/home/root/rm-plugins/vpn";
/// User data (keys, profile, home networks), on the encrypted `/home`.
pub const DATA_DIR: &str = "/home/root/.local/share/rm-plugins/vpn";
/// Kernel modules, one sub-directory per `uname -r`.
pub const KMODS_DIR: &str = "/home/root/rm-plugins/vpn/kmods";
pub const DAEMON_BIN: &str = "/home/root/rm-plugins/vpn/bin/rm-vpnd";

/// Daemon socket (DESIGN §3).
pub const SOCKET_PATH: &str = "/run/rm-vpn.sock";
/// Kept on the `/run` tmpfs on purpose: a reboot drops every route, address and link the journal describes, so it
/// must drop the journal too, or the next teardown would try to undo changes that no longer exist.
pub const JOURNAL_PATH: &str = "/run/rm-vpnd/journal";

/// `/etc` is wiped by software updates; `rm-vpn repair` writes the unit again.
pub const UNIT_NAME: &str = "rm-vpnd.service";
pub const UNIT_PATH: &str = "/etc/systemd/system/rm-vpnd.service";

/// Whether a kernel release is a single plain path component. It comes from `uname -r` and must not be able to
/// point outside [`KMODS_DIR`].
pub fn is_plain_release(kernel_release: &str) -> bool {
    !kernel_release.is_empty()
        && !kernel_release.starts_with('.')
        && !kernel_release.contains(['/', '\\', '\0'])
}

/// Module directory for a kernel release, or `None` when it is not [`is_plain_release`].
pub fn kmods_dir_for(kernel_release: &str) -> Option<PathBuf> {
    is_plain_release(kernel_release).then(|| PathBuf::from(KMODS_DIR).join(kernel_release))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layout_follows_design() {
        assert_eq!(
            PLUGIN_DIR,
            format!("/home/root/rm-plugins/{}", crate::VPN_PLUGIN_DIR)
        );
        assert!(KMODS_DIR.starts_with(PLUGIN_DIR));
        assert!(DAEMON_BIN.starts_with(PLUGIN_DIR));
        assert!(UNIT_PATH.ends_with(UNIT_NAME));
        assert!(JOURNAL_PATH.starts_with("/run/"));
    }

    #[test]
    fn kmods_dir_accepts_only_plain_release() {
        assert_eq!(
            kmods_dir_for("6.12.49-imx").unwrap(),
            PathBuf::from("/home/root/rm-plugins/vpn/kmods/6.12.49-imx")
        );
        for bad in ["", ".", "..", "../x", "a/b", ".hidden", "a\\b", "a\0b"] {
            assert_eq!(kmods_dir_for(bad), None, "{bad:?}");
        }
    }
}
