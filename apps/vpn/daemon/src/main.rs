//! `rm-vpnd`: undoes what a crashed daemon left, then serves [`rm_common::paths::SOCKET_PATH`]. Logs go to stderr,
//! which systemd sends to the journal. A failure to start exits non-zero and systemd restarts the daemon.

use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;

use rm_common::journal::Journal;
use rm_common::paths::{JOURNAL_PATH, SOCKET_PATH};
use rm_vpnd::events;
use rm_vpnd::server::{self, Daemon};
use rm_vpnd::store::Store;
use rm_vpnd::tunnel::Net;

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
    // The journal is held (and locked) for the daemon's lifetime, so a second instance fails here instead of racing.
    let mut net = Net::new(Journal::open(Path::new(JOURNAL_PATH))?);
    net.recover();
    let listener = server::bind(Path::new(SOCKET_PATH))?;
    let daemon = Arc::new(Daemon::new(store, net));
    events::spawn(Arc::clone(&daemon))?;
    server::serve(listener, daemon)
}
