//! Tunnel health from the peer's handshake (DESIGN §7a). A tunnel that stops working while on becomes **Error**
//! with the reason shown; it is never turned off for it.
//!
//! WireGuard only handshakes when it has something to send, so an old handshake on its own means nothing: an idle
//! tunnel without keepalive lets its keys expire and is still fine. The tunnel is failing when it keeps sending
//! (handshake initiations count as sent bytes) without getting a usable session. The time for that is measured
//! with [`Instant`], which stops during suspend, so a wake-up with long-expired keys is not mistaken for a failure:
//! the first send after it starts the clock, and a working server answers within seconds.
//!
//! The kernel reports the handshake in wall-clock time, which jumps (an NTP sync after boot, the user setting the
//! clock). So the wall clock only dates a handshake when it is first seen; from then on its age is counted in
//! [`boottime`], the clock WireGuard's own session expiry uses, which keeps running during suspend.

use std::time::{Duration, Instant, SystemTime};

use std::io;

use rm_common::ipc::VpnState;

use crate::wg::PeerStats;

/// WireGuard's `REJECT_AFTER_TIME`: a session older than this carries no data.
const REJECT_AFTER: Duration = Duration::from_secs(180);
/// WireGuard's `REKEY_ATTEMPT_TIME`: how long it retries a handshake before it waits for new traffic.
const ATTEMPT: Duration = Duration::from_secs(90);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Health {
    /// No handshake yet, and not failing (yet).
    Connecting,
    On,
    /// The tunnel is on but not working; the reason is shown to the user.
    Error(&'static str),
}

impl Health {
    pub fn state(self) -> VpnState {
        match self {
            Health::Connecting => VpnState::Connecting,
            Health::On => VpnState::On,
            Health::Error(_) => VpnState::Error,
        }
    }

    pub fn reason(self) -> Option<&'static str> {
        match self {
            Health::Error(reason) => Some(reason),
            Health::Connecting | Health::On => None,
        }
    }
}

/// `CLOCK_BOOTTIME`: monotonic, and unlike [`Instant`] it counts time spent in suspend.
pub fn boottime() -> io::Result<Duration> {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `ts` is a valid, writable timespec.
    if unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut ts) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let secs = u64::try_from(ts.tv_sec).map_err(|_| io::Error::other("negative boot time"))?;
    let nanos = u32::try_from(ts.tv_nsec).map_err(|_| io::Error::other("bad boot time"))?;
    Ok(Duration::new(secs, nanos))
}

/// Follows one tunnel from the moment it is up; make a new one for every connect.
#[derive(Debug, Default)]
pub struct Monitor {
    tx_bytes: u64,
    /// The first check that saw the tunnel sending without a usable session, until it has one again.
    trying_since: Option<Instant>,
    /// The handshake time last reported, to notice a new one.
    handshake: Option<SystemTime>,
    /// [`boottime`] at which that handshake's session expires; `None` if it already had when first seen.
    fresh_until: Option<Duration>,
}

impl Monitor {
    /// `stats` is `None` when `wg0` has no peer, which the daemon never leaves it with while on. `now` is the wall
    /// clock the kernel reports handshakes in, `mono` the time for measuring how long the tunnel has been failing,
    /// and `boot` the current [`boottime`].
    pub fn check(
        &mut self,
        stats: Option<&PeerStats>,
        now: SystemTime,
        mono: Instant,
        boot: Duration,
    ) -> Health {
        let Some(stats) = stats else {
            return Health::Error("the server is not configured on wg0");
        };
        // A smaller count means a new wg0 with fresh counters: anything above zero there was sent.
        let sending = stats.tx_bytes != self.tx_bytes;
        self.tx_bytes = stats.tx_bytes;
        if stats.last_handshake != self.handshake {
            self.handshake = stats.last_handshake;
            // A handshake "in the future" (the clock was set back) is taken as just made.
            self.fresh_until = stats
                .handshake_age(now)
                .and_then(|age| REJECT_AFTER.checked_sub(age))
                .filter(|left| !left.is_zero())
                .map(|left| boot + left);
        }
        if self.fresh_until.is_some_and(|until| boot < until) {
            self.trying_since = None;
            return Health::On;
        }
        if sending {
            self.trying_since.get_or_insert(mono);
        }
        let failing = self
            .trying_since
            .is_some_and(|since| mono.saturating_duration_since(since) >= ATTEMPT);
        match (failing, stats.last_handshake, self.trying_since) {
            (true, None, _) => Health::Error("no handshake with the server"),
            (true, Some(_), _) => Health::Error("the server stopped answering (handshake too old)"),
            // Sending with no usable session: no data passes until the server answers.
            (false, None, _) | (false, Some(_), Some(_)) => Health::Connecting,
            // Keys expired while idle: nothing to send, nothing wrong.
            (false, Some(_), None) => Health::On,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::PublicKey;

    fn stats(handshake: Option<SystemTime>, tx_bytes: u64) -> PeerStats {
        PeerStats {
            public_key: PublicKey::from_bytes([7; 32]),
            persistent_keepalive: 0,
            last_handshake: handshake,
            rx_bytes: 0,
            tx_bytes,
        }
    }

    /// Boot time when a test starts; the tests move it, and the wall and monotonic clocks, by hand.
    const BOOT: Duration = Duration::from_secs(1000);

    #[test]
    fn connecting_turns_into_an_error_only_after_sending_for_the_attempt_time() {
        let (now, t0) = (SystemTime::now(), Instant::now());
        let mut m = Monitor::default();
        let mut check = |s: PeerStats, mono: Instant| {
            let boot = BOOT + mono.duration_since(t0);
            m.check(Some(&s), now, mono, boot)
        };
        assert_eq!(check(stats(None, 0), t0), Health::Connecting);
        // Nothing sent yet: no clock running, however long it takes.
        let later = t0 + ATTEMPT * 10;
        assert_eq!(check(stats(None, 0), later), Health::Connecting);
        assert_eq!(check(stats(None, 148), later), Health::Connecting);
        let almost = later + ATTEMPT - Duration::from_secs(1);
        assert_eq!(check(stats(None, 296), almost), Health::Connecting);
        let failed = check(stats(None, 296), later + ATTEMPT);
        assert_eq!(failed, Health::Error("no handshake with the server"));
        assert_eq!(
            (failed.state(), failed.reason().is_some()),
            (VpnState::Error, true)
        );

        // The server answers at last: on again, and the clock starts over.
        let back = check(stats(Some(now), 444), later + ATTEMPT * 2);
        assert_eq!(
            (back, back.state(), back.reason()),
            (Health::On, VpnState::On, None)
        );
        // Its session expires; sending then is a reconnect, and an error once it fails for the attempt time.
        let t1 = later + ATTEMPT * 2 + REJECT_AFTER;
        assert_eq!(check(stats(Some(now), 600), t1), Health::Connecting);
        assert!(matches!(
            check(stats(Some(now), 700), t1 + ATTEMPT),
            Health::Error(_)
        ));
    }

    #[test]
    fn an_idle_tunnel_with_expired_keys_is_on() {
        let (now, t0) = (SystemTime::now(), Instant::now());
        let mut m = Monitor::default();
        let old = Some(now - Duration::from_secs(3600));
        assert_eq!(m.check(Some(&stats(old, 0)), now, t0, BOOT), Health::On);
        // An hour later (or after a suspend), nothing sent since: the old handshake is no failure.
        let (t1, boot) = (t0 + Duration::from_secs(3600), BOOT * 5);
        assert_eq!(m.check(Some(&stats(old, 0)), now, t1, boot), Health::On);
        // Sending again is a reconnect, and a quick answer never shows an error.
        let reconnecting = m.check(Some(&stats(old, 648)), now, t1, boot);
        assert_eq!(reconnecting, Health::Connecting);
        let t2 = t1 + Duration::from_secs(2);
        let answered = m.check(Some(&stats(Some(now), 800)), now, t2, boot);
        assert_eq!(answered, Health::On);
    }

    #[test]
    fn a_wall_clock_jump_does_not_change_the_handshake_age() {
        let (now, t0) = (SystemTime::now(), Instant::now());
        let mut m = Monitor::default();
        let handshake = Some(now - Duration::from_secs(10));
        assert_eq!(
            m.check(Some(&stats(handshake, 1)), now, t0, BOOT),
            Health::On
        );
        // NTP moves the clock an hour ahead while traffic flows: the session is still young.
        let jumped = now + Duration::from_secs(3600);
        let t1 = t0 + ATTEMPT;
        assert_eq!(
            m.check(Some(&stats(handshake, 2)), jumped, t1, BOOT + ATTEMPT),
            Health::On
        );
        // Real time (boot time) runs out the session: reconnecting, whatever the wall clock says.
        let boot = BOOT + REJECT_AFTER;
        assert_eq!(
            m.check(Some(&stats(handshake, 3)), now, t1, boot),
            Health::Connecting
        );

        // Set back an hour: a new handshake "in the future" is fresh for one session, not for an hour.
        let mut m = Monitor::default();
        let future = Some(now + Duration::from_secs(3600));
        assert_eq!(m.check(Some(&stats(future, 1)), now, t0, BOOT), Health::On);
        let boot = BOOT + REJECT_AFTER;
        assert_eq!(
            m.check(Some(&stats(future, 2)), now, t0, boot),
            Health::Connecting
        );
    }

    #[test]
    fn boottime_runs() {
        let a = boottime().unwrap();
        assert!(boottime().unwrap() >= a && !a.is_zero());
    }

    #[test]
    fn a_missing_peer_is_an_error() {
        let mut m = Monitor::default();
        let health = m.check(None, SystemTime::now(), Instant::now(), BOOT);
        assert_eq!(health.state(), VpnState::Error);
    }
}
