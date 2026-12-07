//! `rm-vpnd`, the VPN daemon (DESIGN §3). Library part, so the CLI and tests can use the same code.

pub mod keys;
pub mod profile;
pub mod store;

#[cfg(test)]
mod test_util {
    use std::fs;
    use std::path::PathBuf;

    use rm_common::ipc::{ProfileInput, Secret};

    use crate::keys::{PresharedKey, PrivateKey};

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

    /// A valid profile with throwaway keys.
    pub(crate) fn input() -> ProfileInput {
        ProfileInput {
            endpoint: "VPN.Example.org:51820".into(),
            server_public_key: PrivateKey::generate().unwrap().public_key().to_base64(),
            preshared_key: Some(Secret::new(
                PresharedKey::generate().unwrap().to_base64().to_string(),
            )),
            addresses: vec!["10.8.0.2/24".into(), "fd00:8::2".into()],
            dns: vec!["10.8.0.1".into()],
            mtu: None,
            persistent_keepalive: Some(0),
        }
    }
}
