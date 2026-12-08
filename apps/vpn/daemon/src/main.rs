//! `rm-vpnd`: undoes what a crashed daemon left, then serves [`rm_common::paths::SOCKET_PATH`]. Logs go to stderr,
//! which systemd sends to the journal. A failure to start exits non-zero and systemd restarts the daemon.

use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;

use rm_common::journal::Journal;
use rm_common::paths::{JOURNAL_PATH, SOCKET_PATH};
use rm_vpnd::dns::Resolved;
use rm_vpnd::netlink::NetlinkError;
use rm_vpnd::route::Routes;
use rm_vpnd::server::{self, Daemon};
use rm_vpnd::store::Store;
use rm_vpnd::teardown::{self, System};
use rm_vpnd::wg::WireGuard;

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("rm-vpnd: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    // Before any file or the socket exists: nothing the daemon creates is ever open to other users.
    // SAFETY: plain syscall, no memory involved.
    unsafe { libc::umask(0o077) };
    eprintln!("rm-vpnd {} starting", rm_vpnd::VERSION);
    let store = Store::open_default()?;
    // Held (and locked) for the daemon's lifetime, so a second instance fails here instead of racing this one.
    let mut journal = Journal::open(Path::new(JOURNAL_PATH))?;
    let (held, fault) = recover(&mut journal).map_or_else(
        |e| {
            eprintln!("start-up recovery: {e}");
            // Kill switch routes of the crashed daemon may remain, and the status cannot tell: say so.
            let hint = "routes left by it may block traffic until a reboot";
            (
                false,
                Some(format!("cleanup after a crash failed: {e}; {hint}")),
            )
        },
        |held| (held, None),
    );
    let listener = server::bind(Path::new(SOCKET_PATH))?;
    server::serve(listener, Arc::new(Daemon::new(store, held, fault)))
}

/// [`teardown::recover`] against the real system. Without the `wireguard` module (`ENOENT`) no `wg0` can exist.
fn recover(journal: &mut Journal) -> Result<bool, Box<dyn std::error::Error>> {
    let mut wg = match WireGuard::open() {
        Ok(wg) => Some(wg),
        Err(NetlinkError::Io { source, .. }) if source.raw_os_error() == Some(libc::ENOENT) => None,
        Err(e) => return Err(e.into()),
    };
    let mut routes = Routes::open()?;
    let mut resolved = Resolved::default();
    let mut system = System {
        wg: wg.as_mut(),
        routes: &mut routes,
        resolved: &mut resolved,
    };
    Ok(teardown::recover(journal, &mut system)?)
}
