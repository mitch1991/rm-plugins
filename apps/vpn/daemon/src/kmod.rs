//! Kernel module loader (DESIGN §4). Loads the modules listed in `kmods/<uname -r>/deps.txt`, dependencies first,
//! with `finit_module`: `shipped` ones from that directory, `stock` ones from `/lib/modules/<uname -r>/`. A release
//! without a directory is "not supported"; nothing is ever force-loaded.

use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use rm_common::paths::{kmods_dir_for, KMODS_DIR};

pub const DEPS_FILE: &str = "deps.txt";
const OSRELEASE: &str = "/proc/sys/kernel/osrelease";
/// `finit_module` flag: the kernel decompresses the file itself. Absent from `libc`. The only flag the loader
/// ever passes: `MODULE_INIT_IGNORE_MODVERSIONS` and `MODULE_INIT_IGNORE_VERMAGIC` (forcing) are never used.
pub const MODULE_INIT_COMPRESSED_FILE: libc::c_uint = 4;
/// For `deps.txt` (a few lines) and the stock `modules.dep` (a few hundred KiB).
const MAX_INDEX_SIZE: u64 = 8 * 1024 * 1024;
/// Caps the user-space decompression; stock modules are well under 1 MiB.
const MAX_MODULE_SIZE: u64 = 64 * 1024 * 1024;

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
    /// A malformed `deps.txt` or `modules.dep`, a stock module missing from it, or an unusable module file.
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

impl std::error::Error for KmodError {}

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
    fn finit_module(&self, module: &File, flags: libc::c_uint) -> io::Result<()>;
}

pub struct SystemKernel;

impl Kernel for SystemKernel {
    fn release(&self) -> io::Result<String> {
        // The same value `uname -r` prints.
        Ok(fs::read_to_string(OSRELEASE)?.trim_end().to_owned())
    }

    fn finit_module(&self, module: &File, flags: libc::c_uint) -> io::Result<()> {
        // SAFETY: a valid fd, an empty NUL-terminated parameter string and plain flags.
        let fd = module.as_raw_fd();
        match unsafe { libc::syscall(libc::SYS_finit_module, fd, c"".as_ptr(), flags) } {
            0 => Ok(()),
            _ => Err(io::Error::last_os_error()),
        }
    }
}

/// Where the loader looks. [`Default`] gives the device paths.
pub struct ModuleRoots {
    pub kmods: PathBuf,
    pub lib_modules: PathBuf,
    /// `/sys/module`: a directory per loaded (and some built-in) module.
    pub sys_module: PathBuf,
}

impl Default for ModuleRoots {
    fn default() -> Self {
        ModuleRoots {
            kmods: PathBuf::from(KMODS_DIR),
            lib_modules: PathBuf::from("/lib/modules"),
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

/// O_NOFOLLOW: a symlink placed in the module directory must not redirect a load.
fn open_regular(path: &Path) -> Result<File, KmodError> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(io_err("open", path))?;
    if !file.metadata().map_err(io_err("stat", path))?.is_file() {
        return Err(invalid(path, "is not a regular file".into()));
    }
    Ok(file)
}

fn read_limited(path: &Path, limit: u64) -> Result<String, KmodError> {
    let mut text = String::new();
    open_regular(path)?
        .take(limit + 1)
        .read_to_string(&mut text)
        .map_err(io_err("read", path))?;
    if text.len() as u64 > limit {
        return Err(invalid(path, format!("larger than {limit} bytes")));
    }
    Ok(text)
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

/// The path of a stock module relative to `/lib/modules/<release>/`, from `modules.dep`. T3 only lists `stock`
/// modules that are `=m` in the stock config, so they are never built in.
fn find_stock(release_dir: &Path, name: &str) -> Result<PathBuf, KmodError> {
    let dep_path = release_dir.join("modules.dep");
    for line in read_limited(&dep_path, MAX_INDEX_SIZE)?.lines() {
        let module = line.split_once(':').map_or(line, |(m, _)| m);
        let file = module.rsplit('/').next().unwrap_or(module);
        let stem = file
            .strip_suffix(".ko.zst")
            .or_else(|| file.strip_suffix(".ko"));
        if stem.map(normalize) == Some(normalize(name)) {
            // modules.dep is written by depmod on the read-only root; still, stay inside the directory.
            if module.starts_with('/') || module.split('/').any(|c| c == "..") {
                return Err(invalid(
                    &dep_path,
                    format!("entry for {name} leaves the directory"),
                ));
            }
            return Ok(PathBuf::from(module));
        }
    }
    Err(invalid(
        &dep_path,
        format!("stock module {name} is not listed"),
    ))
}

/// Decompresses a `.ko.zst` into an anonymous memory file, for kernels without in-kernel module decompression.
/// Kbuild compresses with a single `zstd` call, which writes one frame.
fn decompress_to_memfd(file: &File, path: &Path) -> Result<File, KmodError> {
    let decoder = ruzstd::decoding::StreamingDecoder::new(file)
        .map_err(|e| invalid(path, format!("not a zstd file: {e}")))?;
    let mut out = Vec::new();
    decoder
        .take(MAX_MODULE_SIZE + 1)
        .read_to_end(&mut out)
        .map_err(|e| invalid(path, format!("zstd data is corrupt: {e}")))?;
    if out.len() as u64 > MAX_MODULE_SIZE {
        return Err(invalid(
            path,
            format!("decompresses to more than {MAX_MODULE_SIZE} bytes"),
        ));
    }
    // SAFETY: a NUL-terminated name and plain flags; the fd is owned by the returned File.
    let fd = unsafe { libc::memfd_create(c"rm-vpnd-kmod".as_ptr(), libc::MFD_CLOEXEC) };
    if fd < 0 {
        return Err(io_err("memfd_create for", path)(io::Error::last_os_error()));
    }
    let mut mem = unsafe { File::from_raw_fd(fd) };
    mem.write_all(&out)
        .map_err(io_err("write decompressed", path))?;
    Ok(mem)
}

fn load_file(kernel: &impl Kernel, path: &Path) -> Result<Outcome, KmodError> {
    let file = open_regular(path)?;
    let result = if path.to_string_lossy().ends_with(".zst") {
        match kernel.finit_module(&file, MODULE_INIT_COMPRESSED_FILE) {
            // The kernel was built without CONFIG_MODULE_DECOMPRESS.
            Err(e) if e.raw_os_error() == Some(libc::EOPNOTSUPP) => {
                kernel.finit_module(&decompress_to_memfd(&file, path)?, 0)
            }
            other => other,
        }
    } else {
        kernel.finit_module(&file, 0)
    };
    match result {
        Ok(()) => Ok(Outcome::Loaded),
        // Loaded between the /sys/module check and the call, e.g. by a parallel modprobe.
        Err(e) if e.raw_os_error() == Some(libc::EEXIST) => Ok(Outcome::AlreadyLoaded),
        Err(e) => Err(io_err("load", path)(e)),
    }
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
    // Same check as the device path helper, so a strange release cannot point outside the kmods directory.
    kmods_dir_for(&release).ok_or_else(not_supported)?;
    let dir = roots.kmods.join(&release);
    let deps_path = dir.join(DEPS_FILE);
    let deps = match read_limited(&deps_path, MAX_INDEX_SIZE) {
        Err(KmodError::Io { source, .. }) if source.kind() == io::ErrorKind::NotFound => {
            return Err(not_supported());
        }
        other => parse_deps(&other?, &deps_path)?,
    };
    let release_dir = roots.lib_modules.join(&release);

    let mut done = Vec::new();
    for (source, name) in deps {
        let outcome = if fs::symlink_metadata(roots.sys_module.join(normalize(&name))).is_ok() {
            Outcome::AlreadyLoaded
        } else {
            let path = match source {
                Source::Shipped => dir.join(format!("{name}.ko")),
                Source::Stock => release_dir.join(find_stock(&release_dir, &name)?),
            };
            load_file(kernel, &path)?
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
    use std::os::unix::fs::{symlink, FileExt};

    /// Records each load as (content, flags); test modules contain their own name. A load creates the module's
    /// `/sys/module` entry, like the kernel.
    struct FakeKernel {
        release: String,
        decompresses: bool,
        fail: Option<&'static str>,
        sys_module: PathBuf,
        calls: RefCell<Vec<(String, libc::c_uint)>>,
    }

    impl Kernel for FakeKernel {
        fn release(&self) -> io::Result<String> {
            Ok(self.release.clone())
        }

        fn finit_module(&self, module: &File, flags: libc::c_uint) -> io::Result<()> {
            // Like the kernel, read from offset 0 without moving the file offset.
            let mut bytes = vec![0; module.metadata()?.len() as usize];
            module.read_exact_at(&mut bytes, 0)?;
            let compressed = flags & MODULE_INIT_COMPRESSED_FILE != 0;
            if compressed && self.decompresses {
                let mut plain = Vec::new();
                ruzstd::decoding::StreamingDecoder::new(&bytes[..])
                    .map_err(io::Error::other)?
                    .read_to_end(&mut plain)?;
                bytes = plain;
            }
            let content = String::from_utf8_lossy(&bytes).into_owned();
            self.calls.borrow_mut().push((content.clone(), flags));
            if compressed && !self.decompresses {
                return Err(io::Error::from_raw_os_error(libc::EOPNOTSUPP));
            }
            if self.fail == Some(content.as_str()) {
                return Err(io::Error::from_raw_os_error(libc::ENOEXEC));
            }
            fs::create_dir(self.sys_module.join(normalize(&content)))
        }
    }

    const RELEASE: &str = "6.12.49+git-imx8mm-ferrari-geadc2c7b4701";

    /// A device-like tree: kmods/<release>/ with deps.txt and shipped .ko files, /lib/modules/<release>/ with
    /// libchacha as .ko.zst and poly1305 as a plain .ko.
    fn tree(tmp: &TempDir) -> (ModuleRoots, FakeKernel) {
        let roots = ModuleRoots {
            kmods: tmp.0.join("kmods"),
            lib_modules: tmp.0.join("lib-modules"),
            sys_module: tmp.0.join("sys-module"),
        };
        let kdir = roots.kmods.join(RELEASE);
        let crypto = roots.lib_modules.join(RELEASE).join("kernel/lib/crypto");
        for d in [&kdir, &crypto, &roots.sys_module] {
            fs::create_dir_all(d).unwrap();
        }
        let deps = "# Load order.\nstock libchacha\nstock poly1305\nshipped udp_tunnel\nshipped wireguard\n";
        fs::write(kdir.join(DEPS_FILE), deps).unwrap();
        for name in ["udp_tunnel", "wireguard", "tun"] {
            fs::write(kdir.join(format!("{name}.ko")), name).unwrap();
        }
        let level = ruzstd::encoding::CompressionLevel::Fastest;
        let zst = ruzstd::encoding::compress_to_vec(&b"libchacha"[..], level);
        fs::write(crypto.join("libchacha.ko.zst"), zst).unwrap();
        fs::write(crypto.join("poly1305.ko"), "poly1305").unwrap();
        let dep = "kernel/lib/crypto/libchacha.ko.zst:\nkernel/lib/crypto/poly1305.ko: kernel/lib/crypto/libchacha.ko.zst\n";
        fs::write(roots.lib_modules.join(RELEASE).join("modules.dep"), dep).unwrap();
        let kernel = FakeKernel {
            release: RELEASE.into(),
            decompresses: false,
            fail: None,
            sys_module: roots.sys_module.clone(),
            calls: RefCell::new(Vec::new()),
        };
        (roots, kernel)
    }

    #[test]
    fn loads_in_order_then_skips_loaded_modules() {
        let order = ["libchacha", "poly1305", "udp_tunnel", "wireguard"];
        for decompresses in [false, true] {
            let tmp = TempDir::new(&format!("kmod-order-{decompresses}"));
            let (roots, mut kernel) = tree(&tmp);
            kernel.decompresses = decompresses;
            let done = load_modules(&roots, &kernel).unwrap();
            let names: Vec<_> = done.iter().map(|(n, o)| (n.as_str(), *o)).collect();
            assert_eq!(names, order.map(|n| (n, Outcome::Loaded)));
            // The compressed file goes to the kernel first. Without in-kernel decompression it is refused and the
            // user-space decompressed copy follows. Never a force flag.
            let calls = kernel.calls.borrow().clone();
            assert_eq!(calls[0].1, MODULE_INIT_COMPRESSED_FILE);
            let plain: Vec<_> = calls[1..].iter().map(|(c, f)| (c.as_str(), *f)).collect();
            assert_eq!(
                plain,
                order[usize::from(decompresses)..]
                    .iter()
                    .map(|n| (*n, 0))
                    .collect::<Vec<_>>()
            );

            let done = load_modules(&roots, &kernel).unwrap();
            assert_eq!(kernel.calls.borrow().len(), calls.len());
            assert!(done.iter().all(|(_, o)| *o == Outcome::AlreadyLoaded));
        }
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
    fn stops_at_first_failure() {
        let tmp = TempDir::new("kmod-fail");
        let (roots, mut kernel) = tree(&tmp);
        kernel.fail = Some("udp_tunnel");
        let err = load_modules(&roots, &kernel).unwrap_err();
        assert!(
            matches!(&err, KmodError::Io { op: "load", path, .. } if path.ends_with("udp_tunnel.ko")),
            "{err}"
        );
        assert!(kernel.calls.borrow().iter().all(|(c, _)| c != "wireguard"));
    }

    #[test]
    fn missing_stock_module_and_symlinked_module_are_errors() {
        let tmp = TempDir::new("kmod-missing");
        let (roots, kernel) = tree(&tmp);
        let kdir = roots.kmods.join(RELEASE);
        fs::write(kdir.join(DEPS_FILE), "stock nosuch\n").unwrap();
        let err = load_modules(&roots, &kernel).unwrap_err();
        assert!(
            err.to_string()
                .contains("stock module nosuch is not listed"),
            "{err}"
        );

        // A shipped module that is a symlink is refused, not followed.
        fs::write(kdir.join(DEPS_FILE), "shipped tun\n").unwrap();
        fs::remove_file(kdir.join("tun.ko")).unwrap();
        symlink(kdir.join("wireguard.ko"), kdir.join("tun.ko")).unwrap();
        assert!(load_modules(&roots, &kernel).is_err());
        assert!(kernel.calls.borrow().is_empty());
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
