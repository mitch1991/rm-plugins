//! `rm-vpnd`, the VPN daemon (DESIGN §3). Library part, so the CLI and tests can use the same code.

pub mod conf;
pub mod dbus;
pub mod dns;
pub mod health;
pub mod home;
pub mod keys;
pub mod kmod;
pub mod netlink;
pub mod profile;
pub mod roam;
pub mod route;
pub mod sleep;
pub mod store;
pub mod teardown;
#[cfg(test)]
pub(crate) mod test_util;
pub mod watch;
pub mod wg;
