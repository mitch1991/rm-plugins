//! `rm-vpn diag`: a text bundle that is safe to paste into a bug report. It carries no key, endpoint, SSID or MAC:
//! the daemon's status is reduced to yes/no facts, and log lines pass through [`redact`].

use std::fmt::Write;

use rm_common::ipc::{HomeNetwork, Status, VpnState};

/// What the CLI found on the device itself, so the bundle is useful when the daemon is gone.
pub struct Local<'a> {
    pub cli_version: &'a str,
    pub kernel_release: &'a str,
    pub unit_installed: bool,
    pub daemon_binary: bool,
    pub kmods_for_kernel: bool,
}

const MARK: &str = "<redacted>";
/// Shorter values would also match inside ordinary words.
const MIN_KNOWN_LEN: usize = 3;

/// Characters that separate tokens. `:` `.` `/` `%` `[` `]` `-` stay inside, they are part of addresses.
fn is_delimiter(c: char) -> bool {
    c.is_whitespace()
        || matches!(
            c,
            '=' | ',' | ';' | '"' | '\'' | '(' | ')' | '<' | '>' | '{' | '}'
        )
}

/// Replaces what identifies the user or the server in a log line. First every literal in `known` (values the CLI
/// got from the daemon: endpoint, keys, home gateways and SSIDs), which also catches a bare host name or an SSID
/// logged without any marker. Then, as a second layer, lines that mention an SSID and tokens that look like keys,
/// IP addresses, MACs or `host:port`.
pub fn redact(line: &str, known: &[String]) -> String {
    let mut line = line.to_owned();
    let mut known: Vec<&String> = known.iter().filter(|k| k.len() >= MIN_KNOWN_LEN).collect();
    // Longest first, so a value that contains another one is replaced whole.
    known.sort_by_key(|k| std::cmp::Reverse(k.len()));
    for k in known {
        line = line.replace(k.as_str(), MARK);
    }
    if line.to_ascii_lowercase().contains("ssid") {
        return format!("{MARK} (line mentions an SSID)");
    }
    let mut out = String::with_capacity(line.len());
    let mut token = String::new();
    let flush = |token: &mut String, out: &mut String| {
        out.push_str(if looks_secret(token) { MARK } else { token });
        token.clear();
    };
    for c in line.chars() {
        if is_delimiter(c) {
            flush(&mut token, &mut out);
            out.push(c);
        } else {
            token.push(c);
        }
    }
    flush(&mut token, &mut out);
    out
}

fn looks_secret(token: &str) -> bool {
    // A sentence's full stop is not part of the address.
    let t = token.trim_end_matches('.');
    is_bracketed_v6_port(t) || {
        let t = t.trim_matches(['[', ']']);
        // `fe80::1%wlan0` and `2001:db8::/32`: the zone and the prefix length do not change what it is.
        let t = t.split('%').next().unwrap_or(t);
        let t = t.split('/').next().unwrap_or(t);
        is_base64_key(t) || is_ipv4(t) || is_mac(t) || is_ipv6(t) || is_host_port(t)
    }
}

/// A WireGuard key is 32 bytes: 43 base64 characters and a `=`, which is a delimiter and so not in the token.
fn is_base64_key(s: &str) -> bool {
    s.len() == 43
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/')
}

fn is_ipv4(s: &str) -> bool {
    let parts: Vec<&str> = s.split('.').collect();
    parts.len() == 4
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.len() <= 3 && p.bytes().all(|b| b.is_ascii_digit()))
}

/// Six hex pairs, joined by `:` or by `-`.
fn is_mac(s: &str) -> bool {
    [':', '-'].iter().any(|sep| {
        let groups: Vec<&str> = s.split(*sep).collect();
        groups.len() == 6
            && groups
                .iter()
                .all(|g| g.len() == 2 && g.bytes().all(|b| b.is_ascii_hexdigit()))
    })
}

/// Compressed (`::`) or full (8 groups) form, optionally with a dotted-quad tail. Requiring one of the two keeps
/// clock times such as `12:30:01` out.
fn is_ipv6(s: &str) -> bool {
    let (head, tail_v4) = match s.rsplit_once(':') {
        Some((h, t)) if t.contains('.') => (h, is_ipv4(t)),
        _ => (s, true),
    };
    if !tail_v4 || !head.contains(':') {
        return false;
    }
    let groups: Vec<&str> = head.split(':').collect();
    let hex = |g: &&str| g.len() <= 4 && g.bytes().all(|b| b.is_ascii_hexdigit());
    groups.iter().all(hex) && (head.contains("::") || (groups.len() == 8 && s == head))
}

/// `[2001:db8::1]:51820`.
fn is_bracketed_v6_port(s: &str) -> bool {
    s.strip_prefix('[')
        .and_then(|r| r.split_once("]:"))
        .is_some_and(|(addr, port)| {
            is_ipv6(addr) && !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit())
        })
}

/// `203.0.113.7:51820` or `vpn.example.org:51820`. The host must contain a dot, so `12:30` and `retry:10` stay.
fn is_host_port(s: &str) -> bool {
    s.rsplit_once(':').is_some_and(|(host, port)| {
        host.contains('.')
            && host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
            && !port.is_empty()
            && port.bytes().all(|b| b.is_ascii_digit())
    })
}

/// The values the daemon knows and the bundle must not show: the profile and the home networks.
fn known_secrets(status: Option<&Status>, homes: &[HomeNetwork]) -> Vec<String> {
    let mut known = Vec::new();
    if let Some(s) = status {
        known.extend(s.public_key.clone());
        if let Some(p) = &s.profile {
            known.push(p.endpoint.clone());
            // Without the port, as a log line often names only the host.
            known.extend(
                p.endpoint
                    .rsplit_once(':')
                    .map(|(h, _)| h.trim_matches(['[', ']']).to_owned()),
            );
            known.push(p.server_public_key.clone());
            known.extend(p.addresses.iter().chain(&p.dns).cloned());
        }
    }
    for h in homes {
        known.push(h.gateway_ipv4.clone());
        known.push(h.gateway_mac.clone());
        known.extend(h.ssid.clone());
    }
    known
}

fn yes(b: bool) -> &'static str {
    if b {
        "yes"
    } else {
        "no"
    }
}

/// The bundle. `status` is `Err(reason)` when the daemon could not be reached. `homes` is empty when they could
/// not be listed; they only feed the redaction and are never printed.
pub fn render(
    local: &Local,
    status: Result<&Status, &str>,
    homes: &[HomeNetwork],
    log: &[String],
) -> String {
    let known = known_secrets(status.ok(), homes);
    let redact = |text: &str| redact(text, &known);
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
            "fd00::2/128",
            "2001:db8::/32",
            "fe80::1%wlan0",
            "::ffff:203.0.113.7",
            "aa:bb:cc:dd:ee:ff",
            "aa-bb-cc-dd-ee-ff",
        ] {
            let out = redact(&format!("connecting to {secret} now"), &[]);
            assert!(!out.contains(secret), "{secret} -> {out}");
            // A key's padding `=` is a delimiter and stays behind.
            assert!(
                out.starts_with(&format!("connecting to {MARK}")),
                "{secret} -> {out}"
            );
        }
        assert!(!redact("joined SSID HomeNet-5G", &[]).contains("HomeNet"));
        assert!(!redact("ssid=\"Cafe Wifi\"", &[]).contains("Cafe"));
    }

    #[test]
    fn redact_finds_secrets_joined_to_other_words() {
        for line in [
            "addr=203.0.113.7".to_owned(),
            format!("public_key={KEY}"),
            format!("public_key={KEY}\tnext"),
            "gateway=aa:bb:cc:dd:ee:ff".to_owned(),
            "peer(203.0.113.7:51820),up".to_owned(),
            "to 203.0.113.7.".to_owned(),
        ] {
            let out = redact(&line, &[]);
            assert!(out.contains(MARK), "{line} -> {out}");
            for leak in [KEY, "203.0", "aa:bb"] {
                assert!(!out.contains(leak), "{line} -> {out}");
            }
        }
    }

    #[test]
    fn redact_replaces_known_values_without_a_marker() {
        let known = vec![
            "vpn.example.org".to_owned(),
            "HomeNet".to_owned(),
            "ab".to_owned(),
        ];
        let out = redact(
            "resolving vpn.example.org failed; home network HomeNet matched; ab",
            &known,
        );
        assert_eq!(
            out,
            format!("resolving {MARK} failed; home network {MARK} matched; ab")
        );
    }

    #[test]
    fn redact_keeps_ordinary_text() {
        for line in [
            "tunnel up at 12:30:01",
            "state: on",
            "uptime 12:30 or 0:05",
            "retry:10",
            "handshake 12s ago",
            "route table 254",
        ] {
            assert_eq!(redact(line, &[]), line);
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
        let homes = [HomeNetwork {
            gateway_ipv4: "192.168.7.1".into(),
            gateway_mac: "aa:bb:cc:dd:ee:ff".into(),
            ssid: Some("Lakeside".into()),
        }];
        let log = [log, vec!["matched Lakeside via vpn.example.org".to_owned()]].concat();
        let out = render(&local, Ok(&secret_status()), &homes, &log);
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
            &[],
        );
        assert!(out.contains("unit installed: no") && out.contains("not reachable"));
        assert!(out.contains("kernel modules for this kernel: no"));
    }
}
