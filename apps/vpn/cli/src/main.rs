//! `rm-vpn`, the command line client of `rm-vpnd`. Everything goes through the daemon's socket except `repair`,
//! `uninstall` and `diag` (which only adds the daemon's status when it answers), which must work when the daemon is gone (a software update wipes its unit from `/etc`).

mod diag;

use std::io::{self, BufRead, BufReader, Read};
use std::os::unix::net::UnixStream;
use std::process::{Command as Process, ExitCode};
use std::time::Duration;
use std::{env, fs, thread};

use rm_common::ipc::{
    self, Command, ErrorCode, Outcome, ProfileInput, Reply, Request, Response, Secret, Status,
    VpnState,
};
use rm_common::paths::{
    kmods_dir_for, DAEMON_BIN, DATA_DIR, PLUGIN_DIR, SOCKET_PATH, UNIT_NAME, UNIT_PATH,
};
use rm_common::unit;
use zeroize::Zeroizing;

const USAGE: &str = "usage: rm-vpn <command>
  keygen                       generate the device key pair (keeps an existing one)
  show-pubkey [--qr]           print the public key to enter on the server (--qr: also as a QR code, drawn
                               for a dark terminal background)
  setup --endpoint HOST:PORT --server-key KEY --address CIDR... --dns IP...
        [--mtu N] [--keepalive SECS] [--psk-stdin | --remove-psk]
                               store the profile (a pre-shared key is read from stdin, never from arguments;
                               without either option a saved one is kept)
  import FILE.conf             import a WireGuard .conf (the file is deleted afterwards)
  up | down | status
  mark-home                    treat the current network as home (no tunnel needed there)
  homes                        list home networks
  repair                       reinstall the systemd unit and start the daemon
  diag                         print a bundle for bug reports (no keys, endpoint, SSIDs or MACs)
  uninstall [--purge]          stop the daemon and remove the plugin; keys and profile are kept unless --purge
  version                      print the versions of rm-vpn and rm-vpnd";

/// A systemd unit started at boot can still be binding its socket when the CLI runs.
const CONNECT_ATTEMPTS: u32 = 10;
const CONNECT_PAUSE: Duration = Duration::from_millis(500);
/// Turning the tunnel on resolves the endpoint, which can take the daemon's whole 10 s D-Bus deadline.
const REPLY_TIMEOUT: Duration = Duration::from_secs(30);
/// A pre-shared key is 44 characters; anything longer on stdin is a mistake.
const MAX_PSK_INPUT: u64 = 1024;

#[derive(Debug)]
enum Action {
    Ask(Command),
    /// `Status`, but only the public key is printed, with `qr` also as a QR code.
    PubKey {
        qr: bool,
    },
    /// The CLI's own version, then the daemon's from `Status`.
    Version,
    Repair,
    Diag,
    Uninstall {
        purge: bool,
    },
}

fn parse(
    args: &[String],
    read_psk: impl FnOnce() -> io::Result<Zeroizing<String>>,
) -> Result<Action, String> {
    let (name, rest) = args.split_first().ok_or("missing command")?;
    let no_args = |action| match rest {
        [] => Ok(action),
        _ => Err(format!("{name} takes no arguments")),
    };
    match name.as_str() {
        "keygen" => no_args(Action::Ask(Command::GenerateKeys)),
        "show-pubkey" => match rest {
            [] => Ok(Action::PubKey { qr: false }),
            [flag] if flag == "--qr" => Ok(Action::PubKey { qr: true }),
            _ => Err("show-pubkey takes only --qr".into()),
        },
        "version" => no_args(Action::Version),
        "status" => no_args(Action::Ask(Command::Status)),
        "up" => no_args(Action::Ask(Command::Up)),
        "down" => no_args(Action::Ask(Command::Down)),
        "mark-home" => no_args(Action::Ask(Command::MarkHome)),
        "homes" => no_args(Action::Ask(Command::ListHomes)),
        "repair" => no_args(Action::Repair),
        "diag" => no_args(Action::Diag),
        "uninstall" => match rest {
            [] => Ok(Action::Uninstall { purge: false }),
            [flag] if flag == "--purge" => Ok(Action::Uninstall { purge: true }),
            _ => Err("uninstall takes only --purge".into()),
        },
        "import" => match rest {
            // The daemon runs in another directory, so it needs an absolute path.
            [file] => {
                let path = env::current_dir()
                    .map_err(|e| format!("current directory: {e}"))?
                    .join(file);
                let path = path.to_str().ok_or("path is not valid UTF-8")?.to_owned();
                Ok(Action::Ask(Command::ImportConf { path }))
            }
            _ => Err("import takes exactly one file".into()),
        },
        "setup" => parse_setup(rest, read_psk).map(|p| Action::Ask(Command::SetProfile(p))),
        other => Err(format!("unknown command {other:?}")),
    }
}

fn parse_setup(
    args: &[String],
    read_psk: impl FnOnce() -> io::Result<Zeroizing<String>>,
) -> Result<ProfileInput, String> {
    let mut endpoint = None;
    let mut server_public_key = None;
    let mut addresses = Vec::new();
    let mut dns = Vec::new();
    let (mut mtu, mut persistent_keepalive, mut psk) = (None, None, false);
    let mut remove_preshared_key = false;
    let mut it = args.iter();
    while let Some(flag) = it.next() {
        if flag == "--psk-stdin" {
            psk = true;
            continue;
        }
        if flag == "--remove-psk" {
            remove_preshared_key = true;
            continue;
        }
        let value = it.next().ok_or(format!("{flag} needs a value"))?;
        let number = |v: &str| {
            v.parse::<u16>()
                .map_err(|_| format!("{flag}: not a number"))
        };
        match flag.as_str() {
            "--endpoint" => endpoint = Some(value.clone()),
            "--server-key" => server_public_key = Some(value.clone()),
            "--address" => addresses.push(value.clone()),
            "--dns" => dns.push(value.clone()),
            "--mtu" => mtu = Some(number(value)?),
            "--keepalive" => persistent_keepalive = Some(number(value)?),
            other => return Err(format!("setup: unknown option {other:?}")),
        }
    }
    // Checked before stdin is read, so a mistyped command does not wait for input.
    let endpoint = endpoint.ok_or("setup: --endpoint is required")?;
    let server_public_key = server_public_key.ok_or("setup: --server-key is required")?;
    if psk && remove_preshared_key {
        return Err("setup: --psk-stdin and --remove-psk cannot be used together".into());
    }
    let preshared_key = if psk {
        let key = read_psk().map_err(|e| format!("reading the pre-shared key: {e}"))?;
        Some(Secret::new(key.trim().to_owned()))
    } else {
        None
    };
    Ok(ProfileInput {
        endpoint,
        server_public_key,
        preshared_key,
        remove_preshared_key,
        addresses,
        dns,
        mtu,
        persistent_keepalive,
    })
}

fn connect() -> io::Result<UnixStream> {
    let mut attempt = 1;
    loop {
        match UnixStream::connect(SOCKET_PATH) {
            Err(e)
                if attempt < CONNECT_ATTEMPTS
                    && match e.kind() {
                        io::ErrorKind::ConnectionRefused => true,
                        // Without a unit there is nothing to wait for (for example after a software update).
                        io::ErrorKind::NotFound => fs::metadata(UNIT_PATH).is_ok(),
                        _ => false,
                    } =>
            {
                attempt += 1;
                thread::sleep(CONNECT_PAUSE);
            }
            other => return other,
        }
    }
}

fn ask(cmd: Command) -> Result<Reply, String> {
    let stream = connect().map_err(|e| match e.kind() {
        io::ErrorKind::PermissionDenied => {
            format!("{SOCKET_PATH}: {e} (rm-vpn must be run as root)")
        }
        _ => format!("cannot reach the daemon at {SOCKET_PATH}: {e} (try `rm-vpn repair`)"),
    })?;
    let timeouts = stream
        .set_read_timeout(Some(REPLY_TIMEOUT))
        .and_then(|()| stream.set_write_timeout(Some(REPLY_TIMEOUT)));
    timeouts.map_err(|e| format!("socket: {e}"))?;
    let mut writer = &stream;
    ipc::write_message(&mut writer, &Request::new(cmd)).map_err(|e| e.to_string())?;
    let mut reader = BufReader::new(&stream);
    let msg = ipc::read_message(&mut reader)
        .map_err(|e| e.to_string())?
        .ok_or("the daemon closed the connection without a reply")?;
    let response: Response = ipc::decode(&msg).map_err(|e| e.to_string())?;
    match response.result {
        Outcome::Ok(reply) => Ok(reply),
        Outcome::Error(e) => Err(match e.code {
            ErrorCode::KernelNotSupported => format!(
                "not supported on this software version: {} (your keys and profile are kept; \
                 install a plugin release for this version)",
                e.message
            ),
            _ => e.message,
        }),
    }
}

fn show(reply: &Reply, pubkey_only: bool) -> Result<(), String> {
    match reply {
        Reply::Done => {}
        Reply::PublicKey { public_key } => println!("{public_key}"),
        Reply::Status { status } if pubkey_only => println!(
            "{}",
            status
                .public_key
                .as_deref()
                .ok_or("no key yet, run `rm-vpn keygen`")?
        ),
        Reply::Status { status } => print_status(status),
        Reply::Homes { homes } if homes.is_empty() => println!("no home networks"),
        Reply::Homes { homes } => {
            for h in homes {
                println!(
                    "{} {} {}",
                    h.gateway_ipv4,
                    h.gateway_mac,
                    h.ssid.as_deref().unwrap_or("-")
                );
            }
        }
    }
    Ok(())
}

fn print_status(s: &Status) {
    let state = match s.state {
        VpnState::Off => "off",
        VpnState::Connecting => "connecting",
        VpnState::On => "on",
        VpnState::Error => "error",
        VpnState::Unknown => "unknown",
    };
    println!("state: {state}");
    if let Some(reason) = &s.reason {
        println!("reason: {reason}");
    }
    match &s.profile {
        Some(p) => println!("endpoint: {}", p.endpoint),
        None => println!("profile: none"),
    }
    if let Some(secs) = s.last_handshake_secs {
        println!("last handshake: {secs}s ago");
    }
    println!("rx: {} bytes, tx: {} bytes", s.rx_bytes, s.tx_bytes);
    println!(
        "home network: {}",
        if s.home_network { "yes" } else { "no" }
    );
    println!("kill switch: {}", if s.kill_switch { "on" } else { "off" });
    println!("daemon: rm-vpnd {}", version_text(&s.version));
}

/// A daemon older than the `version` field sends none.
fn version_text(version: &str) -> &str {
    if version.is_empty() {
        "unknown (older than this rm-vpn)"
    } else {
        version
    }
}

/// Two modules per character with half blocks, light modules drawn (terminals are usually light text on dark),
/// inside a 2-module quiet zone. The daemon's matrix is checked like rm-vpn.so does: a QR code side is 21 + 4k
/// (21..=177) modules, every row that long, only `0` and `1`.
fn qr_text(rows: &[String]) -> Result<String, String> {
    const QUIET: usize = 2;
    let side = rows.len();
    let valid = (21..=177).contains(&side)
        && (side - 21).is_multiple_of(4)
        && rows
            .iter()
            .all(|r| r.len() == side && r.bytes().all(|b| b == b'0' || b == b'1'));
    if !valid {
        return Err("the daemon sent no valid QR code (update rm-vpnd)".into());
    }
    let width = side + 2 * QUIET;
    let blank = "0".repeat(width);
    let pad = "0".repeat(QUIET);
    let mut padded: Vec<String> = vec![blank.clone(); QUIET];
    padded.extend(rows.iter().map(|r| format!("{pad}{r}{pad}")));
    padded.extend(vec![blank.clone(); QUIET + rows.len() % 2]);
    Ok(padded
        .chunks(2)
        .map(|pair| {
            let light = |row: &str, i| row.as_bytes()[i] == b'0';
            let line: String = (0..width)
                .map(|i| match (light(&pair[0], i), light(&pair[1], i)) {
                    (true, true) => '█',
                    (true, false) => '▀',
                    (false, true) => '▄',
                    (false, false) => ' ',
                })
                .collect();
            line + "\n"
        })
        .collect())
}

fn systemctl(args: &[&str]) -> Result<(), String> {
    let status = Process::new("systemctl")
        .args(args)
        .status()
        .map_err(|e| format!("systemctl: {e}"))?;
    status
        .success()
        .then_some(())
        .ok_or(format!("systemctl {} failed: {status}", args.join(" ")))
}

fn repair() -> Result<(), String> {
    let text = unit::render(DAEMON_BIN).map_err(|e| e.to_string())?;
    fs::metadata(DAEMON_BIN)
        .map_err(|e| format!("{DAEMON_BIN}: {e} (reinstall the plugin first)"))?;
    let unchanged = fs::read_to_string(UNIT_PATH).is_ok_and(|old| old == text);
    // `NotDurable` means the unit is in place, so the next steps still apply and the warning is shown.
    match unit::write(UNIT_PATH.as_ref(), &text) {
        Ok(()) => {}
        Err(e @ unit::Error::NotDurable { .. }) => eprintln!("warning: {e}"),
        Err(e) => return Err(e.to_string()),
    }
    // After a software update the kernel can be one the installed modules were not built for. Said before the
    // systemctl steps: when one of them fails, this is the likely reason, and it must not be lost.
    match kernel_release() {
        Ok(rel) if !kmods_present(&rel) => eprintln!(
            "warning: no kernel modules for kernel {rel}: install a plugin release for this software version \
             (your keys and profile are kept)"
        ),
        Ok(_) => {}
        Err(e) => eprintln!("warning: kernel release: {e}"),
    }
    systemctl(&["daemon-reload"])?;
    systemctl(&["enable", UNIT_NAME])?;
    // An unchanged unit may belong to a running tunnel, and a restart would drop it: only start (a no-op when
    // running). A changed unit needs the restart for the daemon to pick it up.
    systemctl(&[if unchanged { "start" } else { "restart" }, UNIT_NAME])
}

fn kernel_release() -> io::Result<String> {
    Ok(fs::read_to_string("/proc/sys/kernel/osrelease")?
        .trim()
        .to_owned())
}

fn kmods_present(release: &str) -> bool {
    kmods_dir_for(release).is_some_and(|dir| dir.is_dir())
}

/// Journal lines of the daemon: a failure to read them is not worth failing the bundle for.
fn daemon_log() -> Vec<String> {
    Process::new("journalctl")
        .args(["-u", UNIT_NAME, "-n", "100", "--no-pager", "-o", "cat"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| {
            String::from_utf8_lossy(&o.stdout)
                .lines()
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

fn diag() -> Result<(), String> {
    // A bundle is most needed when things are broken, so an unreadable kernel release does not stop it.
    let kernel = kernel_release().unwrap_or_else(|_| "unknown".to_owned());
    let local = diag::Local {
        cli_version: env!("CARGO_PKG_VERSION"),
        kernel_release: &kernel,
        unit_installed: fs::metadata(UNIT_PATH).is_ok(),
        daemon_binary: fs::metadata(DAEMON_BIN).is_ok(),
        kmods_for_kernel: kmods_present(&kernel),
    };
    let reply = ask(Command::Status);
    // Only used to know what to redact.
    let homes = match ask(Command::ListHomes) {
        Ok(Reply::Homes { homes }) => homes,
        _ => Vec::new(),
    };
    let text = match &reply {
        Ok(Reply::Status { status }) => diag::render(&local, Ok(status), &homes, &daemon_log()),
        Ok(other) => diag::render(
            &local,
            Err(&format!("unexpected reply {other:?}")),
            &homes,
            &daemon_log(),
        ),
        Err(e) => diag::render(&local, Err(e), &homes, &daemon_log()),
    };
    print!("{text}");
    Ok(())
}

/// What `uninstall` removes besides the plugin directory: the UI extension and patches `deploy.sh` put under xovi.
const XOVI_FILES: [&str; 2] = [
    "/home/root/xovi/extensions.d/rm-vpn.so",
    "/home/root/xovi/exthome/rm-vpn",
];
const XOVI_PATCH_DIR: &str = "/home/root/xovi/exthome/qt-resource-rebuilder";

/// Removes a file or a directory tree; a path that is already gone is fine.
fn remove_path(path: &std::path::Path) -> Result<(), String> {
    let result = match fs::symlink_metadata(path) {
        Ok(m) if m.is_dir() => fs::remove_dir_all(path),
        Ok(_) => fs::remove_file(path),
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => Err(e),
    };
    result.map_err(|e| format!("{}: {e}", path.display()))
}

/// The patches go first: if a removal fails partway, xochitl must not keep patches that point at a missing
/// extension or tile.
fn remove_installed(patch_dir: &std::path::Path, files: &[&str]) -> Result<(), String> {
    // Only this plugin's patches, never other plugins' files in the same directory.
    if let Ok(entries) = fs::read_dir(patch_dir) {
        for entry in entries {
            let entry = entry.map_err(|e| format!("{}: {e}", patch_dir.display()))?;
            if entry.file_name().to_string_lossy().starts_with("rm-vpn-") {
                remove_path(&entry.path())?;
            }
        }
    }
    for f in files {
        remove_path(f.as_ref())?;
    }
    Ok(())
}

fn uninstall(purge: bool) -> Result<(), String> {
    // The daemon undoes its network changes when it stops, so stop it first. A unit that is not installed is fine.
    if fs::metadata(UNIT_PATH).is_ok() {
        systemctl(&["disable", "--now", UNIT_NAME])?;
    }
    remove_path(UNIT_PATH.as_ref())?;
    systemctl(&["daemon-reload"])?;
    remove_installed(XOVI_PATCH_DIR.as_ref(), &XOVI_FILES)?;
    remove_path(PLUGIN_DIR.as_ref())?;
    // rm-vpn.so stays loaded in the running xochitl until it restarts.
    println!("restart xochitl (or the tablet) for the VPN tile to disappear");
    if purge {
        remove_path(DATA_DIR.as_ref())?;
        println!("plugin removed, including keys and profile");
    } else {
        println!("plugin removed; keys and profile are kept in {DATA_DIR} (use --purge to delete them too)");
    }
    Ok(())
}

/// One line from stdin, wiped on drop. More than [`MAX_PSK_INPUT`] bytes is an error, not a truncated key.
fn read_psk() -> io::Result<Zeroizing<String>> {
    let mut line = Zeroizing::new(String::new());
    io::stdin()
        .lock()
        .take(MAX_PSK_INPUT + 1)
        .read_line(&mut line)?;
    if line.len() as u64 > MAX_PSK_INPUT {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "input too long"));
    }
    Ok(line)
}

fn run(action: Action) -> Result<(), String> {
    match action {
        Action::Ask(cmd) => show(&ask(cmd)?, false),
        Action::PubKey { qr } => {
            let reply = ask(Command::Status)?;
            show(&reply, true)?;
            match reply {
                Reply::Status { status } if qr => print!("{}", qr_text(&status.public_key_qr)?),
                _ => {}
            }
            Ok(())
        }
        Action::Version => {
            println!("rm-vpn {}", env!("CARGO_PKG_VERSION"));
            match ask(Command::Status)? {
                Reply::Status { status } => println!("rm-vpnd {}", version_text(&status.version)),
                other => return Err(format!("unexpected reply {other:?}")),
            }
            Ok(())
        }
        Action::Repair => repair(),
        Action::Diag => diag(),
        Action::Uninstall { purge } => uninstall(purge),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.iter().any(|a| a == "--help" || a == "-h") {
        println!("{USAGE}");
        return ExitCode::SUCCESS;
    }
    // Every parse error is a usage error; everything after is a runtime error.
    let action = match parse(&args, read_psk) {
        Ok(action) => action,
        Err(msg) => {
            eprintln!("rm-vpn: {msg}\n{USAGE}");
            return ExitCode::FAILURE;
        }
    };
    match run(action) {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("rm-vpn: {msg}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(s: &str) -> Vec<String> {
        s.split_whitespace().map(str::to_owned).collect()
    }

    fn no_stdin() -> io::Result<Zeroizing<String>> {
        panic!("stdin must not be read")
    }

    #[test]
    fn simple_commands_map_to_ipc() {
        for (text, expect) in [
            ("keygen", "GenerateKeys"),
            ("show-pubkey", "PubKey { qr: false }"),
            ("show-pubkey --qr", "PubKey { qr: true }"),
            ("version", "Version"),
            ("status", "Status"),
            ("up", "Up"),
            ("down", "Down"),
            ("mark-home", "MarkHome"),
            ("homes", "ListHomes"),
        ] {
            let action = parse(&args(text), no_stdin).unwrap();
            assert!(format!("{action:?}").contains(expect), "{text}");
        }
        assert!(matches!(
            parse(&args("repair"), no_stdin),
            Ok(Action::Repair)
        ));
        assert!(matches!(
            parse(&args("uninstall"), no_stdin),
            Ok(Action::Uninstall { purge: false })
        ));
        assert!(matches!(
            parse(&args("uninstall --purge"), no_stdin),
            Ok(Action::Uninstall { purge: true })
        ));
        assert!(matches!(parse(&args("diag"), no_stdin), Ok(Action::Diag)));
        assert!(parse(&args("uninstall --all"), no_stdin).is_err());
        assert!(parse(&args("up now"), no_stdin).is_err());
        assert!(parse(&args("show-pubkey --svg"), no_stdin).is_err());
        assert!(parse(&args("frobnicate"), no_stdin).is_err());
        assert!(parse(&[], no_stdin).is_err());
    }

    #[test]
    fn import_sends_an_absolute_path() {
        let Ok(Action::Ask(Command::ImportConf { path })) = parse(&args("import a.conf"), no_stdin)
        else {
            panic!("not an import");
        };
        assert!(path.starts_with('/') && path.ends_with("/a.conf"));
        assert!(parse(&args("import"), no_stdin).is_err());
    }

    #[test]
    fn setup_collects_options_and_reads_the_psk_from_stdin() {
        let line = "setup --endpoint vpn.example:51820 --server-key K --address 10.0.0.2/32 \
                    --address fd00::2/128 --dns 10.0.0.1 --mtu 1380 --keepalive 25 --psk-stdin";
        let Ok(Action::Ask(Command::SetProfile(p))) =
            parse(&args(line), || Ok(Zeroizing::new("secret\n".into())))
        else {
            panic!("not a profile");
        };
        assert_eq!(p.endpoint, "vpn.example:51820");
        assert_eq!(p.addresses, ["10.0.0.2/32", "fd00::2/128"]);
        assert_eq!(p.dns, ["10.0.0.1"]);
        assert_eq!((p.mtu, p.persistent_keepalive), (Some(1380), Some(25)));
        assert_eq!(p.preshared_key.unwrap().expose(), "secret");
        assert!(!p.remove_preshared_key);
    }

    #[test]
    fn setup_keeps_or_removes_the_saved_psk() {
        let setup = |extra| {
            let line = format!("setup --endpoint E --server-key K{extra}");
            match parse(&args(&line), no_stdin) {
                Ok(Action::Ask(Command::SetProfile(p))) => p,
                other => panic!("not a profile: {other:?}"),
            }
        };
        let keep = setup("");
        assert!(keep.preshared_key.is_none() && !keep.remove_preshared_key);
        let remove = setup(" --remove-psk");
        assert!(remove.preshared_key.is_none() && remove.remove_preshared_key);
    }

    #[test]
    fn setup_rejects_bad_input_without_reading_stdin() {
        for bad in [
            "setup --server-key K --psk-stdin",
            "setup --endpoint E --psk-stdin",
            "setup --endpoint E --server-key K --mtu big",
            "setup --endpoint E --server-key K --dns",
            "setup --endpoint E --server-key K --preshared-key abc",
            "setup --endpoint E --server-key K --psk-stdin --remove-psk",
        ] {
            assert!(parse(&args(bad), no_stdin).is_err(), "{bad}");
        }
    }

    #[test]
    fn qr_text_pads_a_quiet_zone_and_halves_the_rows() {
        // Top row dark, the rest light: 21 rows + 2 × 2 quiet + 1 filler = 26 module rows → 13 lines of 25.
        let mut rows = vec!["0".repeat(21); 21];
        rows[0] = "1".repeat(21);
        let light = format!("{}\n", "█".repeat(25));
        let top = format!("██{}██\n", "▄".repeat(21));
        let expected = [light.clone(), top]
            .into_iter()
            .chain(vec![light; 11])
            .collect::<String>();
        assert_eq!(qr_text(&rows).unwrap(), expected);
    }

    #[test]
    fn qr_text_rejects_a_matrix_that_is_no_qr_code() {
        let square = |n| vec!["0".repeat(n); n];
        let mut ragged = square(21);
        ragged[5].pop();
        let mut other = square(21);
        other[0] = "2".repeat(21);
        for bad in [vec![], square(3), square(22), square(181), ragged, other] {
            assert!(qr_text(&bad).is_err(), "{}", bad.len());
        }
        assert!(qr_text(&square(177)).is_ok());
    }

    #[test]
    fn removal_takes_only_this_plugins_patches_and_ignores_missing_paths() {
        let dir = env::temp_dir().join(format!("rm-vpn-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("rm-vpn-3.29.1.0.qmd"), "x").unwrap();
        fs::write(dir.join("other-3.29.1.0.qmd"), "x").unwrap();
        let ext = dir.join("rm-vpn.so");
        fs::write(&ext, "x").unwrap();
        let gone = dir.join("missing");
        remove_installed(&dir, &[ext.to_str().unwrap(), gone.to_str().unwrap()]).unwrap();
        assert!(!ext.exists() && !dir.join("rm-vpn-3.29.1.0.qmd").exists());
        assert!(dir.join("other-3.29.1.0.qmd").exists());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn kmods_present_rejects_a_release_that_escapes_the_directory() {
        assert!(!kmods_present("../../etc"));
        assert!(!kmods_present("no-such-kernel-release"));
    }
}
