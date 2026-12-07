//! Code shared by the rm-plugins daemons, CLIs and tools.

#[cfg(feature = "firmware")]
pub mod firmware;
pub mod ipc;
pub mod journal;
pub mod paths;
pub mod unit;

/// Name of the directory below `/home/root/rm-plugins/` that holds the VPN plugin (DESIGN §9).
pub const VPN_PLUGIN_DIR: &str = "vpn";

#[cfg(test)]
mod test_util {
    use std::fs;
    use std::path::PathBuf;

    /// A fresh directory under the system temp dir, removed on drop.
    pub(crate) struct TempDir(pub PathBuf);

    impl TempDir {
        pub(crate) fn new(name: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("rm-common-{}-{name}", std::process::id()));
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
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plugin_dir_is_a_single_path_component() {
        assert!(!VPN_PLUGIN_DIR.contains('/'));
    }
}
