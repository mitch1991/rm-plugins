//! Code shared by the rm-plugins daemons, CLIs and tools.

#[cfg(feature = "firmware")]
pub mod firmware;

/// Name of the directory below `/home/root/rm-plugins/` that holds the VPN plugin (DESIGN §9).
pub const VPN_PLUGIN_DIR: &str = "vpn";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plugin_dir_is_a_single_path_component() {
        assert!(!VPN_PLUGIN_DIR.contains('/'));
    }
}
