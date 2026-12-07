//! Kernel module loader (DESIGN §4). Loads the modules listed in `kmods/<uname -r>/deps.txt`, dependencies first,
//! with `finit_module`. A release without a directory is "not supported"; nothing is ever force-loaded.
//! `stock` dependencies must already be loaded for now; loading them from `/lib/modules` (with `.ko.zst`
//! decompression) is task T9b.

use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use rm_common::paths::{is_plain_release, KMODS_DIR};

pub const DEPS_FILE: &str = "deps.txt";
const OSRELEASE: &str = "/proc/sys/kernel/osrelease";
/// The real list has under ten lines.
const MAX_DEPS_SIZE: u64 = 16 * 1024;

#[derive(Debug)]
pub enum KmodError {
    /// No modules were built for this kernel release (DESIGN §4): the plugin needs an update.
    NotSupported { release: String },
    /// Includes `finit_module` refusing a module, e.g. on a version or CRC mismatch (op `load`).
    Io {
        op: &'static str,
        path: PathBuf,
        source: io::Error,
    },
    /// A malformed `deps.txt`, a stock dependency that is not loaded, or an unusable or unsafe file.
    Invalid { path: PathBuf, reason: String },
}

impl fmt::Display for KmodError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            KmodError::NotSupported { release } => {
                write!(
                    f,
                    "kernel {release:?} is not supported by this plugin version; update the plugin"
                )
            }
            KmodError::Io { op, path, source } => {
                write!(f, "kmod: {op} {}: {source}", path.display())
            }
            KmodError::Invalid { path, reason } => {
                write!(f, "kmod: {}: {reason}", path.display())
            }
        }
    }
}

impl std::error::Error for KmodError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            KmodError::Io { source, .. } => Some(source),
            _ => None,
        }
    }
}

fn io_err<'a>(op: &'static str, path: &'a Path) -> impl FnOnce(io::Error) -> KmodError + 'a {
    move |source| KmodError::Io {
        op,
        path: path.to_path_buf(),
        source,
    }
}

fn invalid(path: &Path, reason: String) -> KmodError {
    KmodError::Invalid {
        path: path.to_path_buf(),
        reason,
    }
}

/// The two kernel calls the loader makes; tests substitute a fake.
pub trait Kernel {
    /// `uname -r`.
    fn release(&self) -> io::Result<String>;
    fn finit_module(&self, module: &File) -> io::Result<()>;
}

pub struct SystemKernel;

impl Kernel for SystemKernel {
    fn release(&self) -> io::Result<String> {
        // The same value `uname -r` prints.
        Ok(fs::read_to_string(OSRELEASE)?.trim_end().to_owned())
    }

    /// Flags are always 0: `MODULE_INIT_IGNORE_MODVERSIONS` and `MODULE_INIT_IGNORE_VERMAGIC` (forcing) are
    /// never used.
    fn finit_module(&self, module: &File) -> io::Result<()> {
        // syscall() is variadic and reads each argument as a long, so the fd and flags are passed as longs.
        let fd = module.as_raw_fd() as libc::c_long;
        // SAFETY: a valid fd, an empty NUL-terminated parameter string and no flags.
        match unsafe { libc::syscall(libc::SYS_finit_module, fd, c"".as_ptr(), 0 as libc::c_long) }
        {
            0 => Ok(()),
            _ => Err(io::Error::last_os_error()),
        }
    }
}

/// Where the loader looks. [`Default`] gives the device paths.
pub struct ModuleRoots {
    pub kmods: PathBuf,
    /// `/sys/module`: a directory per loaded (and some built-in) module.
    pub sys_module: PathBuf,
}

impl Default for ModuleRoots {
    fn default() -> Self {
        ModuleRoots {
            kmods: PathBuf::from(KMODS_DIR),
            sys_module: PathBuf::from("/sys/module"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    Shipped,
    Stock,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Loaded,
    AlreadyLoaded,
}

/// The kernel treats `-` and `_` in module names as equal and shows `_` in `/sys/module`.
fn normalize(name: &str) -> String {
    name.replace('-', "_")
}

/// Root runs these files as kernel code, so whoever can write one controls the kernel. Each file and directory
/// must be owned by the daemon's user (root on the device) and not writable by group or others.
fn check_trusted(meta: &fs::Metadata, path: &Path) -> Result<(), KmodError> {
    // SAFETY: geteuid has no preconditions.
    if meta.uid() != unsafe { libc::geteuid() } || meta.mode() & 0o022 != 0 {
        return Err(invalid(
            path,
            "is owned by another user or writable by group/others".into(),
        ));
    }
    Ok(())
}

/// Opens a regular file below `root`. Every directory from `root` down is checked with lstat (a real directory,
/// trusted), so nothing on the way can be swapped; the file itself is checked through the opened fd. `O_NOFOLLOW`
/// only covers the last component; the protection is the ownership and mode checks.
fn open_trusted(root: &Path, path: &Path) -> Result<File, KmodError> {
    for dir in path.ancestors().skip(1) {
        let meta = fs::symlink_metadata(dir).map_err(io_err("stat", dir))?;
        if !meta.is_dir() {
            return Err(invalid(dir, "is not a directory".into()));
        }
        check_trusted(&meta, dir)?;
        if dir == root {
            break;
        }
    }
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(io_err("open", path))?;
    let meta = file.metadata().map_err(io_err("stat", path))?;
    if !meta.is_file() {
        return Err(invalid(path, "is not a regular file".into()));
    }
    check_trusted(&meta, path)?;
    Ok(file)
}

/// Parses `deps.txt` as written by `apps/vpn/kmods/kmods.py`: `# comment` lines and `shipped|stock <name>`.
pub fn parse_deps(text: &str, path: &Path) -> Result<Vec<(Source, String)>, KmodError> {
    let mut out: Vec<(Source, String)> = Vec::new();
    for (i, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let err = |reason: &str| invalid(path, format!("line {}: {reason}", i + 1));
        let (kind, name) = line.split_once(' ').unwrap_or((line, ""));
        let source = match kind {
            "shipped" => Source::Shipped,
            "stock" => Source::Stock,
            _ => return Err(err("expected `shipped <name>` or `stock <name>`")),
        };
        // The name becomes a file name, so only module-name characters are accepted.
        let name = name.trim();
        let valid = |b: u8| b.is_ascii_alphanumeric() || b == b'-' || b == b'_';
        if name.is_empty() || !name.bytes().all(valid) {
            return Err(err("invalid module name"));
        }
        if out.iter().any(|(_, n)| normalize(n) == normalize(name)) {
            return Err(err("module listed twice"));
        }
        out.push((source, name.to_owned()));
    }
    if out.is_empty() {
        return Err(invalid(path, "lists no modules".into()));
    }
    Ok(out)
}

/// Loads every module for the running kernel, dependencies first, and stops at the first failure. Modules that are
/// already loaded are skipped, so calling this again (e.g. after the VPN was turned off and on) is harmless.
pub fn load_modules(
    roots: &ModuleRoots,
    kernel: &impl Kernel,
) -> Result<Vec<(String, Outcome)>, KmodError> {
    let release = kernel
        .release()
        .map_err(io_err("read", Path::new(OSRELEASE)))?;
    let not_supported = || KmodError::NotSupported {
        release: release.clone(),
    };
    // A strange release must not point outside the kmods directory.
    if !is_plain_release(&release) {
        return Err(not_supported());
    }
    let dir = roots.kmods.join(&release);
    let deps_path = dir.join(DEPS_FILE);
    let file = match open_trusted(&roots.kmods, &deps_path) {
        Err(KmodError::Io { source, .. }) if source.kind() == io::ErrorKind::NotFound => {
            return Err(not_supported());
        }
        other => other?,
    };
    let mut text = String::new();
    file.take(MAX_DEPS_SIZE + 1)
        .read_to_string(&mut text)
        .map_err(io_err("read", &deps_path))?;
    if text.len() as u64 > MAX_DEPS_SIZE {
        return Err(invalid(
            &deps_path,
            format!("larger than {MAX_DEPS_SIZE} bytes"),
        ));
    }

    let mut done = Vec::new();
    for (source, name) in parse_deps(&text, &deps_path)? {
        let outcome = if fs::symlink_metadata(roots.sys_module.join(normalize(&name))).is_ok() {
            Outcome::AlreadyLoaded
        } else if source == Source::Stock {
            return Err(invalid(
                &deps_path,
                format!("stock module {name} is not loaded (load it with modprobe)"),
            ));
        } else {
            let path = dir.join(format!("{name}.ko"));
            match kernel.finit_module(&open_trusted(&roots.kmods, &path)?) {
                Ok(()) => Outcome::Loaded,
                // Loaded between the /sys/module check and the call, e.g. by a parallel modprobe.
                Err(e) if e.raw_os_error() == Some(libc::EEXIST) => Outcome::AlreadyLoaded,
                Err(e) => return Err(io_err("load", &path)(e)),
            }
        };
        done.push((name, outcome));
    }
    Ok(done)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::tests::TempDir;
    use std::cell::RefCell;
    use std::os::unix::fs::{symlink, FileExt, PermissionsExt};

    /// Records each load by the file's content; test modules contain their own name. A load creates the module's
    /// `/sys/module` entry, like the kernel.
    struct FakeKernel {
        release: String,
        fail: Option<(&'static str, i32)>,
        sys_module: PathBuf,
        calls: RefCell<Vec<String>>,
    }

    impl Kernel for FakeKernel {
        fn release(&self) -> io::Result<String> {
            Ok(self.release.clone())
        }

        fn finit_module(&self, module: &File) -> io::Result<()> {
            // Like the kernel, read from offset 0 without moving the file offset.
            let mut bytes = vec![0; module.metadata()?.len() as usize];
            module.read_exact_at(&mut bytes, 0)?;
            let content = String::from_utf8_lossy(&bytes).into_owned();
            self.calls.borrow_mut().push(content.clone());
            if let Some((_, errno)) = self.fail.filter(|(name, _)| *name == content) {
                return Err(io::Error::from_raw_os_error(errno));
            }
            fs::create_dir(self.sys_module.join(normalize(&content)))
        }
    }

    const RELEASE: &str = "6.12.49+git-imx8mm-ferrari-geadc2c7b4701";

    /// A device-like tree: kmods/<release>/ with deps.txt and shipped .ko files; the stock libchacha is loaded.
    fn tree(tmp: &TempDir) -> (ModuleRoots, FakeKernel) {
        let roots = ModuleRoots {
            kmods: tmp.0.join("kmods"),
            sys_module: tmp.0.join("sys-module"),
        };
        let kdir = roots.kmods.join(RELEASE);
        for d in [&kdir, &roots.sys_module.join("libchacha")] {
            fs::create_dir_all(d).unwrap();
        }
        let deps = "# Load order.\nstock libchacha\nshipped udp_tunnel\nshipped wireguard\n";
        fs::write(kdir.join(DEPS_FILE), deps).unwrap();
        for name in ["udp_tunnel", "wireguard", "tun"] {
            fs::write(kdir.join(format!("{name}.ko")), name).unwrap();
        }
        let kernel = FakeKernel {
            release: RELEASE.into(),
            fail: None,
            sys_module: roots.sys_module.clone(),
            calls: RefCell::new(Vec::new()),
        };
        (roots, kernel)
    }

    fn invalid_reason(err: KmodError) -> String {
        match err {
            KmodError::Invalid { reason, .. } => reason,
            other => panic!("{other}"),
        }
    }

    #[test]
    fn loads_in_order_then_skips_loaded_modules() {
        let tmp = TempDir::new("kmod-order");
        let (roots, kernel) = tree(&tmp);
        let done = load_modules(&roots, &kernel).unwrap();
        let names: Vec<_> = done.iter().map(|(n, o)| (n.as_str(), *o)).collect();
        let expected = [
            ("libchacha", Outcome::AlreadyLoaded),
            ("udp_tunnel", Outcome::Loaded),
            ("wireguard", Outcome::Loaded),
        ];
        assert_eq!(names, expected);
        assert_eq!(*kernel.calls.borrow(), ["udp_tunnel", "wireguard"]);

        let done = load_modules(&roots, &kernel).unwrap();
        assert_eq!(kernel.calls.borrow().len(), 2);
        assert!(done.iter().all(|(_, o)| *o == Outcome::AlreadyLoaded));
    }

    #[test]
    fn unknown_release_is_not_supported_and_loads_nothing() {
        let tmp = TempDir::new("kmod-unknown");
        let (roots, mut kernel) = tree(&tmp);
        for release in ["6.12.50-other", "..", "a/b", ""] {
            kernel.release = release.into();
            let err = load_modules(&roots, &kernel).unwrap_err();
            assert!(
                matches!(&err, KmodError::NotSupported { release: r } if r == release),
                "{err}"
            );
            assert!(err.to_string().contains("not supported"));
        }
        assert!(kernel.calls.borrow().is_empty());
    }

    #[test]
    fn stops_at_first_failure_and_eexist_counts_as_loaded() {
        let tmp = TempDir::new("kmod-fail");
        let (roots, mut kernel) = tree(&tmp);
        kernel.fail = Some(("udp_tunnel", libc::ENOEXEC));
        let err = load_modules(&roots, &kernel).unwrap_err();
        let ko = |p: &Path| p.ends_with("udp_tunnel.ko");
        assert!(
            matches!(&err, KmodError::Io { op: "load", path, .. } if ko(path)),
            "{err}"
        );
        assert_eq!(*kernel.calls.borrow(), ["udp_tunnel"]);

        kernel.fail = Some(("udp_tunnel", libc::EEXIST));
        let done = load_modules(&roots, &kernel).unwrap();
        assert_eq!(done[1], ("udp_tunnel".into(), Outcome::AlreadyLoaded));
    }

    #[test]
    fn stock_module_that_is_not_loaded_is_named() {
        let tmp = TempDir::new("kmod-stock");
        let (roots, kernel) = tree(&tmp);
        fs::remove_dir(roots.sys_module.join("libchacha")).unwrap();
        let reason = invalid_reason(load_modules(&roots, &kernel).unwrap_err());
        assert!(
            reason.contains("stock module libchacha is not loaded"),
            "{reason}"
        );
        assert!(kernel.calls.borrow().is_empty());
    }

    #[test]
    fn untrusted_symlinked_or_oversized_files_are_refused() {
        let tmp = TempDir::new("kmod-trust");
        let (roots, kernel) = tree(&tmp);
        let kdir = roots.kmods.join(RELEASE);
        fs::write(kdir.join(DEPS_FILE), "shipped tun\n").unwrap();
        let chmod = |p: &Path, m| fs::set_permissions(p, fs::Permissions::from_mode(m)).unwrap();
        for (path, mode) in [(kdir.join("tun.ko"), 0o644), (kdir.clone(), 0o755)] {
            chmod(&path, 0o777);
            let reason = invalid_reason(load_modules(&roots, &kernel).unwrap_err());
            assert!(reason.contains("writable by group/others"), "{reason}");
            chmod(&path, mode);
        }

        // A symlinked module is refused by O_NOFOLLOW, not followed.
        fs::remove_file(kdir.join("tun.ko")).unwrap();
        symlink(kdir.join("wireguard.ko"), kdir.join("tun.ko")).unwrap();
        let err = load_modules(&roots, &kernel).unwrap_err();
        let eloop = |e: &io::Error| e.raw_os_error() == Some(libc::ELOOP);
        assert!(
            matches!(&err, KmodError::Io { op: "open", source, .. } if eloop(source)),
            "{err}"
        );
        assert!(kernel.calls.borrow().is_empty());

        let big = format!("shipped tun\n{}", "#".repeat(MAX_DEPS_SIZE as usize));
        fs::write(kdir.join(DEPS_FILE), big).unwrap();
        let reason = invalid_reason(load_modules(&roots, &kernel).unwrap_err());
        assert!(reason.contains("larger than"), "{reason}");
    }

    #[test]
    fn deps_file_is_validated() {
        let p = Path::new("deps.txt");
        let ok = parse_deps("# c\n\nstock lib-chacha\nshipped wireguard\n", p).unwrap();
        assert_eq!(
            ok,
            [
                (Source::Stock, "lib-chacha".into()),
                (Source::Shipped, "wireguard".into())
            ]
        );
        // Empty, comment only, no name, two names, unknown kind, path, file name, `-`/`_` duplicate.
        let bad =
            "|# c|shipped|shipped a b|builtin a|shipped ../x|shipped a.ko|stock a-b\nshipped a_b";
        for text in bad.split('|') {
            assert!(
                matches!(parse_deps(text, p), Err(KmodError::Invalid { .. })),
                "{text:?}"
            );
        }
    }
}
