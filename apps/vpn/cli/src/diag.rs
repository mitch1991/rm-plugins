//! `rm-vpn diag`: a text bundle that is safe to paste into a bug report. It carries no key, endpoint, SSID or MAC:
//! the daemon's status is reduced to yes/no facts, and log lines pass through [`redact`].

use std::fmt::Write;

use rm_common::ipc::{Status, VpnState};

/// What the CLI found on the device itself, so the bundle is useful when the daemon is gone.
pub struct Local<'a> {
    pub cli_version: &'a str,
    pub kernel_release: &'a str,
    pub unit_installed: bool,
    pub daemon_binary: bool,
    pub kmods_for_kernel: bool,
}

const MARK: &str = "<redacted>";

/// Replaces what identifies the user or the server in a log line: MAC addresses, IP addresses, WireGuard keys
/// (44 base64 characters) and whole lines that mention an SSID. A host name cannot be told from other words, so
/// `host:port` pairs go too.
pub fn redact(line: &str) -> String {
    if line.to_ascii_lowercase().contains("ssid") {
        return format!("{MARK} (line mentions an SSID)");
    }
    line.split(' ')
        .map(|word| {
            let core = word.trim_matches(|c: char| {
                !(c.is_ascii_alphanumeric() || c == '=' || c == '+' || c == '/')
            });
            if is_secret_like(core) || word.contains(':') && is_host_port_or_addr(word) {
                MARK.to_owned()
            } else {
                word.to_owned()
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// A WireGuard key (32 bytes of base64 is 43 characters and a `=`).
fn is_base64_key(s: &str) -> bool {
    s.len() == 44
        && s.ends_with('=')
        && s[..43]
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/')
}

fn is_secret_like(s: &str) -> bool {
    is_base64_key(s) || is_ipv4(s)
}

fn is_ipv4(s: &str) -> bool {
    let s = s.split('/').next().unwrap_or(s);
    let parts: Vec<&str> = s.split('.').collect();
    parts.len() == 4
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.len() <= 3 && p.bytes().all(|b| b.is_ascii_digit()))
}

/// MACs, IPv6 addresses and `host:port`. Times (`12:30:01`) and plain `key:value` words are left alone: a colon
/// word counts only when it is hex groups of at most four digits (MAC or IPv6) or ends in a numeric port.
fn is_host_port_or_addr(word: &str) -> bool {
    let w =
        word.trim_matches(|c: char| matches!(c, '[' | ']' | ',' | ';' | '(' | ')' | '"' | '\''));
    let groups: Vec<&str> = w.split(':').collect();
    if groups.len() >= 3
        && groups
            .iter()
            .all(|g| g.len() <= 4 && g.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        // A clock time has exactly three groups of two digits and no letters.
        let clock = groups.len() == 3
            && groups
                .iter()
                .all(|g| g.len() == 2 && g.bytes().all(|b| b.is_ascii_digit()));
        return !clock;
    }
    match w.rsplit_once(':') {
        Some((host, port)) => {
            !host.is_empty()
                && port.len() >= 2
                && port.bytes().all(|b| b.is_ascii_digit())
                && !host.contains(' ')
        }
        None => false,
    }
}

fn yes(b: bool) -> &'static str {
    if b {
        "yes"
    } else {
        "no"
    }
}

/// The bundle. `status` is `None` when the daemon could not be reached, with the reason in `unreachable`.
pub fn render(local: &Local, status: Result<&Status, &str>, log: &[String]) -> String {
    let mut out = String::new();
    // Writing to a String cannot fail.
    let _ = writeln!(out, "rm-vpn {}", local.cli_version);
    let _ = writeln!(out, "kernel: {}", local.kernel_release);
    let _ = writeln!(out, "unit installed: {}", yes(local.unit_installed));
    let _ = writeln!(out, "daemon binary present: {}", yes(local.daemon_binary));
    let _ = writeln!(
        out,
        "kernel modules for this kernel: {}",
        yes(local.kmods_for_kernel)
    );
    match status {
        Ok(s) => {
            let state = match s.state {
                VpnState::Off => "off",
                VpnState::Connecting => "connecting",
                VpnState::On => "on",
                VpnState::Error => "error",
                VpnState::Unknown => "unknown",
            };
            let _ = writeln!(
                out,
                "daemon: reachable, version {}",
                if s.version.is_empty() {
                    "unknown"
                } else {
                    &s.version
                }
            );
            let _ = writeln!(out, "state: {state}");
            // The daemon's reason is its own text, so it passes the same filter as a log line.
            if let Some(reason) = &s.reason {
                let _ = writeln!(out, "reason: {}", redact(reason));
            }
            let _ = writeln!(out, "profile saved: {}", yes(s.profile.is_some()));
            let _ = writeln!(out, "device key present: {}", yes(s.public_key.is_some()));
            let _ = writeln!(
                out,
                "handshake seen: {}",
                yes(s.last_handshake_secs.is_some())
            );
            let _ = writeln!(
                out,
                "traffic seen: {}",
                yes(s.rx_bytes > 0 || s.tx_bytes > 0)
            );
            let _ = writeln!(out, "on a home network: {}", yes(s.home_network));
            let _ = writeln!(out, "kill switch: {}", yes(s.kill_switch));
        }
        Err(why) => {
            let _ = writeln!(out, "daemon: not reachable ({})", redact(why));
        }
    }
    if !log.is_empty() {
        let _ = writeln!(out, "--- daemon log (redacted) ---");
        for line in log {
            let _ = writeln!(out, "{}", redact(line));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use rm_common::ipc::ProfileSummary;

    const KEY: &str = "gI6EdUSYvn8ugXOt8QQD6Yc+JyiZxIhp3GInSWRfWGE=";

    #[test]
    fn redact_hides_keys_addresses_macs_endpoints_and_ssids() {
        for secret in [
            KEY,
            "203.0.113.7",
            "203.0.113.7/24",
            "203.0.113.7:51820",
            "vpn.example.org:51820",
            "[2001:db8::1]:51820",
            "2001:db8:0:1::2",
            "aa:bb:cc:dd:ee:ff",
            "AA-BB:cc:dd:ee:ff:00",
        ] {
            let out = redact(&format!("connecting to {secret} now"));
            assert!(!out.contains(secret), "{secret} -> {out}");
            assert!(
                out.contains(MARK) && out.starts_with("connecting to "),
                "{out}"
            );
        }
        assert!(!redact("joined SSID HomeNet-5G").contains("HomeNet"));
        assert!(!redact("ssid=\"Cafe Wifi\"").contains("Cafe"));
    }

    #[test]
    fn redact_keeps_ordinary_text() {
        for line in [
            "tunnel up at 12:30:01",
            "state: on",
            "handshake 12s ago",
            "route table 254",
        ] {
            assert_eq!(redact(line), line);
        }
    }

    fn secret_status() -> Status {
        Status {
            state: VpnState::Error,
            reason: Some(format!("no handshake from 203.0.113.7:51820 key {KEY}")),
            profile: Some(ProfileSummary {
                endpoint: "vpn.example.org:51820".into(),
                server_public_key: KEY.into(),
                has_preshared_key: true,
                addresses: vec![],
                dns: vec![],
                mtu: 1420,
                persistent_keepalive: None,
            }),
            public_key: Some(KEY.into()),
            public_key_qr: vec!["0101".into()],
            last_handshake_secs: Some(5),
            rx_bytes: 1,
            tx_bytes: 2,
            home_network: false,
            kill_switch: true,
            version: "0.1.0".into(),
        }
    }

    #[test]
    fn bundle_has_no_secrets_even_from_status_and_log() {
        let local = Local {
            cli_version: "0.1.0",
            kernel_release: "6.12.49-imx",
            unit_installed: true,
            daemon_binary: true,
            kmods_for_kernel: true,
        };
        let log = vec![
            format!("peer {KEY} endpoint 203.0.113.7:51820"),
            "gateway aa:bb:cc:dd:ee:ff on SSID HomeNet".to_owned(),
        ];
        let out = render(&local, Ok(&secret_status()), &log);
        for secret in [
            KEY,
            "203.0.113",
            "vpn.example",
            "aa:bb:cc",
            "HomeNet",
            "0101",
        ] {
            assert!(!out.contains(secret), "{secret} leaked:\n{out}");
        }
        assert!(out.contains("kill switch: yes") && out.contains("state: error"));
    }

    #[test]
    fn bundle_without_daemon_still_reports_local_facts() {
        let local = Local {
            cli_version: "0.1.0",
            kernel_release: "9.9.9",
            unit_installed: false,
            daemon_binary: true,
            kmods_for_kernel: false,
        };
        let out = render(
            &local,
            Err("cannot reach the daemon at /run/rm-vpn.sock"),
            &[],
        );
        assert!(out.contains("unit installed: no") && out.contains("not reachable"));
        assert!(out.contains("kernel modules for this kernel: no"));
    }
}
