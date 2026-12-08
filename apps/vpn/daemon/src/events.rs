//! The event loop (DESIGN §7a, §8). While up it keeps the tunnel working, never turning it on or off: roaming,
//! routes and DNS after a resume, and the handshake's health. It also follows the default gateway for home detection.
//! A roam can block for the lookup's D-Bus deadline, so it runs here, never on a client's thread; a client's change
//! meanwhile answers `busy`, and a change the loop cannot make during a client's is retried shortly after.

use std::io;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd};
use std::path::Path;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use crate::dbus::SYSTEM_BUS;
use crate::home::{current_gateway, GatewayState};
use crate::netlink::retry;
use crate::route::Routes;
use crate::server::Daemon;
use crate::sleep::SleepWatch;
use crate::watch::Watcher;

/// How often the handshake's health, and a gateway whose MAC is not known yet, are read again.
const TICK: Duration = Duration::from_secs(10);
/// A roam or resume put off by a client's change.
const BUSY_RETRY: Duration = Duration::from_secs(1);
/// A failed roam is retried after this, doubling up to [`MAX_BACKOFF`]: a stable network sends no new event.
const MIN_BACKOFF: Duration = Duration::from_secs(2);
const MAX_BACKOFF: Duration = Duration::from_secs(60);
/// A socket that failed (to open) is opened again after this.
const REOPEN: Duration = Duration::from_secs(30);

/// Starts the event loop for good.
pub fn spawn(daemon: Arc<Daemon>) -> io::Result<()> {
    let spawned = thread::Builder::new().name("events".into());
    spawned
        .spawn(move || {
            let _abort = AbortOnPanic;
            Loop::new(&daemon).run()
        })
        .map(drop)
}

/// Without the loop the tunnel is not kept working: a panic ends the daemon, systemd restarts it and recovery runs.
struct AbortOnPanic;

impl Drop for AbortOnPanic {
    fn drop(&mut self) {
        if thread::panicking() {
            std::process::abort();
        }
    }
}

struct Loop<'a> {
    daemon: &'a Daemon,
    watcher: Option<Watcher>,
    /// For reading the default gateway, apart from the tunnel's socket so it never waits for a change.
    routes: Option<Routes>,
    sleep: Option<SleepWatch>,
    reopen_at: Option<Instant>,
    /// `wg0`'s index as last seen, `None` while down.
    tunnel: Option<u32>,
    /// A roam is due at this time.
    roam_at: Option<Instant>,
    backoff: Duration,
    /// Logind reported a resume; routes and DNS are put back at this time.
    resume_at: Option<Instant>,
    tick_at: Instant,
}

impl<'a> Loop<'a> {
    fn new(daemon: &'a Daemon) -> Self {
        let now = Instant::now();
        Loop {
            daemon,
            watcher: None,
            routes: None,
            sleep: None,
            reopen_at: Some(now),
            tunnel: None,
            roam_at: None,
            backoff: MIN_BACKOFF,
            resume_at: None,
            tick_at: now,
        }
    }

    fn run(mut self) -> ! {
        loop {
            self.reopen();
            let (changed, sleep) = self.wait();
            if changed {
                self.network_changed();
            }
            if sleep {
                self.receive_sleep();
            }
            self.work();
        }
    }

    /// Opens what is not open yet, once [`REOPEN`] has passed since the last failure.
    fn reopen(&mut self) {
        if self.reopen_at.is_none_or(|at| Instant::now() < at) {
            return;
        }
        let had_watcher = self.watcher.is_some();
        let bus = || SleepWatch::connect(Path::new(SYSTEM_BUS));
        let failed = open(&mut self.watcher, "watch the network", Watcher::open)
            | open(&mut self.routes, "read the gateway", Routes::open)
            | open(&mut self.sleep, "watch sleep and resume", bus);
        if !had_watcher && self.watcher.is_some() {
            // Events may have been missed while it was closed.
            self.roam_at = Some(Instant::now());
        }
        self.reopen_at = failed.then(|| Instant::now() + REOPEN);
        self.read_gateway();
    }

    /// Sleeps until an event, the next tick or a due retry; tells which sockets are readable.
    fn wait(&mut self) -> (bool, bool) {
        // Ticks also while down: that is how a client's up or down shows here even when the watcher is closed.
        let next = [self.roam_at, self.reopen_at, self.resume_at]
            .into_iter()
            .flatten();
        let timeout = next
            .fold(self.tick_at, Instant::min)
            .saturating_duration_since(Instant::now());
        let fd = |f: Option<BorrowedFd<'_>>| f.map_or(-1, |f| f.as_raw_fd());
        let mut fds = [
            fd(self.watcher.as_ref().map(AsFd::as_fd)),
            fd(self.sleep.as_ref().map(AsFd::as_fd)),
        ]
        .map(|fd| libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        });
        // SAFETY: two valid pollfds; a negative fd is ignored by poll(2).
        let polled =
            retry(|| unsafe { libc::poll(fds.as_mut_ptr(), 2, poll_ms(timeout)) as isize });
        if let Err(e) = polled {
            log("wait for events", e);
            thread::sleep(BUSY_RETRY);
            return (false, false);
        }
        // An error or hang-up is readable too: the read then fails and the socket is opened again.
        (fds[0].revents != 0, fds[1].revents != 0)
    }

    fn network_changed(&mut self) {
        match self.watcher.as_mut().map(Watcher::drain) {
            None | Some(Ok(false)) => return,
            Some(Ok(true)) => {}
            Some(Err(e)) => {
                log("watch the network", e);
                self.watcher = None;
                self.reopen_at = self.reopen_at.or(Some(Instant::now() + REOPEN));
            }
        }
        self.read_gateway();
        (self.roam_at, self.backoff) = (Some(Instant::now()), MIN_BACKOFF);
    }

    fn receive_sleep(&mut self) {
        match self.sleep.as_mut().map(SleepWatch::receive) {
            Some(Ok(Some(false))) => self.resume_at = Some(Instant::now()),
            Some(Err(e)) => {
                log("watch sleep and resume", e);
                self.sleep = None;
                self.reopen_at = self.reopen_at.or(Some(Instant::now() + REOPEN));
            }
            _ => {}
        }
    }

    fn read_gateway(&mut self) {
        let Some(routes) = self.routes.as_mut() else {
            return self.daemon.set_gateway(None);
        };
        match current_gateway(routes, self.tunnel) {
            Ok(gateway) => self.daemon.set_gateway(Some(gateway)),
            Err(e) => {
                log("read the gateway", e);
                self.daemon.set_gateway(None);
            }
        }
    }

    /// Runs a due roam or resume, or else a due tick.
    fn work(&mut self) {
        let now = Instant::now();
        let roam = self.roam_at.is_some_and(|at| at <= now);
        let resume = self.resume_at.is_some_and(|at| at <= now);
        if roam || resume {
            let done = self.daemon.try_change(|net| {
                let resumed = resume.then(|| net.resume()).flatten();
                let roamed = roam.then(|| net.roam());
                (net.tunnel_index(), resumed, roamed)
            });
            let Some((tunnel, resumed, roamed)) = done else {
                // Only what was due moves: a roam's back-off deadline is kept, and no roam is made up.
                if roam {
                    self.roam_at = Some(now + BUSY_RETRY);
                }
                if resume {
                    self.resume_at = Some(now + BUSY_RETRY);
                }
                return;
            };
            self.resume_at = self.resume_at.filter(|_| !resume);
            self.set_tunnel(tunnel);
            if let Some(resumed) = resumed {
                // A route that cannot be added yet (Wi-Fi not back) is put in place by the next network change.
                if let Err(e) = resumed.route {
                    log("re-point the endpoint after resume", e);
                }
                if let Err(e) = resumed.dns {
                    log("set DNS after resume", e);
                }
            }
            match roamed {
                Some(Err(e)) => {
                    log("re-point the endpoint", e);
                    self.roam_at = Some(now + self.backoff);
                    self.backoff = (self.backoff * 2).min(MAX_BACKOFF);
                }
                Some(Ok(outcome)) => {
                    // The last known address stays in use; the next change looks the name up again.
                    if let Some(e) = outcome.and_then(|o| o.lookup) {
                        log("roaming", e);
                    }
                    (self.roam_at, self.backoff) = (None, MIN_BACKOFF);
                }
                None => {}
            }
        } else if now >= self.tick_at {
            self.tick_at = now + TICK;
            if let Some(tunnel) = self.daemon.refresh() {
                self.set_tunnel(tunnel);
            }
            // The watcher reports no neighbour changes, so a MAC that is not resolved yet is read again here.
            if matches!(
                self.daemon.gateway(),
                None | Some(GatewayState::Unresolved(_))
            ) {
                self.read_gateway();
            }
        }
    }

    fn set_tunnel(&mut self, tunnel: Option<u32>) {
        self.tunnel = tunnel;
        if let Some(watcher) = self.watcher.as_mut() {
            watcher.set_tunnel(tunnel);
        }
    }
}

fn log(what: &str, e: impl std::fmt::Display) {
    eprintln!("event loop: {what}: {e}");
}

/// Opens `slot` unless it is open; `true` when that failed.
fn open<T, E: std::fmt::Display>(
    slot: &mut Option<T>,
    what: &str,
    open: impl FnOnce() -> Result<T, E>,
) -> bool {
    if slot.is_none() {
        match open() {
            Ok(value) => *slot = Some(value),
            Err(e) => log(what, e),
        }
    }
    slot.is_none()
}

/// poll(2)'s timeout: rounded up, so a due time is never missed by a busy loop of zero timeouts.
fn poll_ms(timeout: Duration) -> libc::c_int {
    libc::c_int::try_from(timeout.as_micros().div_ceil(1000)).unwrap_or(libc::c_int::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn poll_timeout_rounds_up() {
        assert_eq!(poll_ms(Duration::ZERO), 0);
        assert_eq!(poll_ms(Duration::from_micros(1)), 1);
        assert_eq!(poll_ms(TICK), 10_000);
        assert_eq!(poll_ms(Duration::MAX), libc::c_int::MAX);
    }
}
