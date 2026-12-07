//! Kernel module loader (DESIGN §4). Loads the modules listed in `kmods/<uname -r>/deps.txt`, dependencies first,
//! with `finit_module`: `shipped` ones from that directory, `stock` ones from `/lib/modules/<uname -r>/`. A release
//! without a directory is "not supported"; nothing is ever force-loaded.

use std::collections::HashMap;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use rm_common::paths::{is_plain_release, KMODS_DIR};

pub const DEPS_FILE: &str = "deps.txt";
const OSRELEASE: &str = "/proc/sys/kernel/osrelease";
/// `finit_module` flag: the kernel decompresses the file itself. Absent from `libc`. The only flag the loader
/// ever passes: `MODULE_INIT_IGNORE_MODVERSIONS` and `MODULE_INIT_IGNORE_VERMAGIC` (forcing) are never used.
pub const MODULE_INIT_COMPRESSED_FILE: libc::c_uint = 4;
/// The real list has under ten lines.
const MAX_DEPS_SIZE: u64 = 16 * 1024;
/// The stock `modules.dep` is a few hundred KiB.
const MAX_MODULES_DEP_SIZE: u64 = 8 * 1024 * 1024;
/// A decompressed stock module; the largest on the device are a few MiB. Small in tests so the cap is exercised.
const MAX_MODULE_SIZE: u64 = if cfg!(test) { 64 } else { 64 * 1024 * 1024 };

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
    /// A malformed `deps.txt` or `modules.dep`, a missing stock module or dependency, or an unusable or unsafe file.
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

/// The kernel calls the loader makes; tests substitute a fake.
pub trait Kernel {
    /// `uname -r`.
    fn release(&self) -> io::Result<String>;
    fn finit_module(&self, module: &File, flags: libc::c_uint) -> io::Result<()>;
    /// Loads a module image from memory: the fallback for `.ko.zst` on kernels that cannot decompress.
    fn init_module(&self, image: &[u8]) -> io::Result<()>;
}

pub struct SystemKernel;

fn syscall_result(rc: libc::c_long) -> io::Result<()> {
    match rc {
        0 => Ok(()),
        _ => Err(io::Error::last_os_error()),
    }
}

impl Kernel for SystemKernel {
    fn release(&self) -> io::Result<String> {
        // The same value `uname -r` prints.
        Ok(fs::read_to_string(OSRELEASE)?.trim_end().to_owned())
    }

    fn finit_module(&self, module: &File, flags: libc::c_uint) -> io::Result<()> {
        // syscall() is variadic and reads each argument as a long, so the 32-bit values are widened explicitly.
        let (fd, flags) = (module.as_raw_fd() as libc::c_long, flags as libc::c_long);
        // SAFETY: a valid fd, an empty NUL-terminated parameter string and plain flags.
        syscall_result(unsafe { libc::syscall(libc::SYS_finit_module, fd, c"".as_ptr(), flags) })
    }

    fn init_module(&self, image: &[u8]) -> io::Result<()> {
        let len = image.len() as libc::c_long;
        // SAFETY: `image` is valid for `len` bytes during the call; an empty NUL-terminated parameter string.
        syscall_result(unsafe {
            libc::syscall(libc::SYS_init_module, image.as_ptr(), len, c"".as_ptr())
        })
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

fn read_limited(root: &Path, path: &Path, max: u64) -> Result<String, KmodError> {
    let mut text = String::new();
    open_trusted(root, path)?
        .take(max + 1)
        .read_to_string(&mut text)
        .map_err(io_err("read", path))?;
    if text.len() as u64 > max {
        return Err(invalid(path, format!("larger than {max} bytes")));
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

/// A `modules.dep` path such as `kernel/lib/crypto/libchacha.ko.zst` -> (normalized name, suffix after `.ko`).
fn dep_entry(module: &str) -> Option<(String, &str)> {
    let (stem, ext) = module.rsplit('/').next()?.split_once(".ko")?;
    Some((normalize(stem), ext))
}

/// `modules.dep`, read once: normalized module name -> (relative path, normalized names of its dependencies).
type StockIndex = HashMap<String, (String, Vec<String>)>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Compression {
    None,
    Zstd,
}

fn stock_index(lib_modules: &Path, dep_path: &Path) -> Result<StockIndex, KmodError> {
    let mut index = StockIndex::new();
    for line in read_limited(lib_modules, dep_path, MAX_MODULES_DEP_SIZE)?.lines() {
        let (module, deps) = line.split_once(':').unwrap_or((line, ""));
        if let Some((name, _)) = dep_entry(module) {
            let deps = deps
                .split_whitespace()
                .filter_map(|d| Some(dep_entry(d)?.0));
            // depmod already picks one file per name, so a duplicate means the file was not written by it.
            if index
                .insert(name.clone(), (module.to_owned(), deps.collect()))
                .is_some()
            {
                return Err(invalid(dep_path, format!("module {name} is listed twice")));
            }
        }
    }
    Ok(index)
}

/// The path of a stock module relative to `/lib/modules/<release>/`, and its compression. T3 only lists `stock`
/// modules that are `=m` in the stock config, so they are never built in. `loaded` tells whether a dependency was
/// handled earlier in `deps.txt` or is already in the kernel: a missing one would make `finit_module` fail with a
/// vague unknown-symbol error.
fn find_stock(
    index: &StockIndex,
    dep_path: &Path,
    name: &str,
    loaded: impl Fn(&str) -> bool,
) -> Result<(PathBuf, Compression), KmodError> {
    let err = |reason: String| Err(invalid(dep_path, reason));
    let Some((module, deps)) = index.get(&normalize(name)) else {
        return err(format!("stock module {name} is not listed"));
    };
    // modules.dep is written by depmod on the read-only root; still, stay inside the directory.
    if module.starts_with('/') || module.split('/').any(|c| c == "..") {
        return err(format!("entry for {name} leaves the directory"));
    }
    let compression = match dep_entry(module).map_or("", |(_, ext)| ext) {
        "" => Compression::None,
        ".zst" => Compression::Zstd,
        ext => {
            return err(format!(
                "stock module {name} uses unsupported compression {ext:?}"
            ))
        }
    };
    if let Some(dep) = deps.iter().find(|d| !loaded(d)) {
        return err(format!(
            "{name} needs {dep}, which is not loaded and deps.txt does not load before it"
        ));
    }
    Ok((PathBuf::from(module), compression))
}

/// Decompresses a `.ko.zst` (a single zstd frame) and verifies the frame checksum, which ruzstd computes but does
/// not compare itself. Reads from the start of the file whatever its offset.
fn decompress_zst(mut file: &File, path: &Path) -> Result<Vec<u8>, KmodError> {
    let bad = |reason: String| Err(invalid(path, format!("zstd: {reason}")));
    file.rewind().map_err(io_err("read", path))?;
    let mut decoder = match ruzstd::decoding::StreamingDecoder::new(file) {
        Ok(decoder) => decoder,
        Err(e) => return bad(e.to_string()),
    };
    // kbuild's `zstd` records the size in the header (0 when absent): refuse early and allocate once, since
    // doubling growth could peak near twice the image.
    let declared = decoder.decoder.content_size();
    if declared > MAX_MODULE_SIZE {
        return bad(format!("decompresses to more than {MAX_MODULE_SIZE} bytes"));
    }
    let mut image = Vec::with_capacity(declared as usize);
    if let Err(e) = (&mut decoder)
        .take(MAX_MODULE_SIZE + 1)
        .read_to_end(&mut image)
    {
        return bad(e.to_string());
    }
    if image.len() as u64 > MAX_MODULE_SIZE {
        return bad(format!("decompresses to more than {MAX_MODULE_SIZE} bytes"));
    }
    let (mut rest, frame) = decoder.into_parts();
    if !frame.is_finished() {
        return bad("truncated frame".into());
    }
    // kbuild's `zstd` always writes the checksum, so a frame without one is refused too.
    match (
        frame.get_checksum_from_data(),
        frame.get_calculated_checksum(),
    ) {
        (Some(stored), Some(computed)) if stored == computed => {}
        (None, _) => return bad("frame has no checksum".into()),
        _ => return bad("checksum mismatch".into()),
    }
    if rest.read(&mut [0]).map_err(io_err("read", path))? != 0 {
        return bad("data after the frame".into());
    }
    Ok(image)
}

fn load_file(
    kernel: &impl Kernel,
    root: &Path,
    path: &Path,
    compression: Compression,
) -> Result<Outcome, KmodError> {
    let file = open_trusted(root, path)?;
    let zst = compression == Compression::Zstd;
    let mut result = kernel.finit_module(&file, if zst { MODULE_INIT_COMPRESSED_FILE } else { 0 });
    // EOPNOTSUPP: built without CONFIG_MODULE_DECOMPRESS. EINVAL: decompression for another algorithm (bad magic)
    // or a kernel older than the flag. Decompress here and pass the image, as libkmod does; a module that is
    // really invalid fails again in init_module, whose error (with its errno) is reported. No memfd, so the image
    // never exists as a file another process could reach.
    let unsupported =
        |e: &io::Error| matches!(e.raw_os_error(), Some(libc::EOPNOTSUPP | libc::EINVAL));
    if zst && matches!(&result, Err(e) if unsupported(e)) {
        result = kernel.init_module(&decompress_zst(&file, path)?);
    }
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
    // A strange release must not point outside the kmods directory.
    if !is_plain_release(&release) {
        return Err(not_supported());
    }
    let dir = roots.kmods.join(&release);
    let deps_path = dir.join(DEPS_FILE);
    let deps = match read_limited(&roots.kmods, &deps_path, MAX_DEPS_SIZE) {
        Err(KmodError::Io { source, .. }) if source.kind() == io::ErrorKind::NotFound => {
            return Err(not_supported());
        }
        other => parse_deps(&other?, &deps_path)?,
    };
    let release_dir = roots.lib_modules.join(&release);
    let dep_path = release_dir.join("modules.dep");

    let (mut done, mut seen, mut index) = (Vec::new(), Vec::new(), None);
    for (source, name) in deps {
        let outcome = if fs::symlink_metadata(roots.sys_module.join(normalize(&name))).is_ok() {
            Outcome::AlreadyLoaded
        } else if source == Source::Shipped {
            let path = dir.join(format!("{name}.ko"));
            load_file(kernel, &roots.kmods, &path, Compression::None)?
        } else {
            let index = match index {
                Some(ref index) => index,
                None => index.insert(stock_index(&roots.lib_modules, &dep_path)?),
            };
            let loaded = |dep: &str| {
                seen.iter().any(|s| s == dep)
                    || fs::symlink_metadata(roots.sys_module.join(dep)).is_ok()
            };
            let (module, compression) = find_stock(index, &dep_path, &name, loaded)?;
            load_file(
                kernel,
                &roots.lib_modules,
                &release_dir.join(module),
                compression,
            )?
        };
        seen.push(normalize(&name));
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

    /// Records each load as (content, flags), flags `None` for `init_module`; test modules contain their own name.
    /// A load creates the module's `/sys/module` entry, like the kernel.
    struct FakeKernel {
        release: String,
        /// The error `finit_module` returns for compressed files; `None` = the kernel decompresses.
        zstd_errno: Option<i32>,
        fail: Option<(&'static str, i32)>,
        sys_module: PathBuf,
        calls: RefCell<Vec<(String, Option<libc::c_uint>)>>,
    }

    impl FakeKernel {
        fn load(&self, image: &[u8], flags: Option<libc::c_uint>) -> io::Result<()> {
            let content = String::from_utf8_lossy(image).into_owned();
            self.calls.borrow_mut().push((content.clone(), flags));
            if let Some((_, errno)) = self.fail.filter(|(name, _)| *name == content) {
                return Err(io::Error::from_raw_os_error(errno));
            }
            fs::create_dir(self.sys_module.join(normalize(&content)))
        }
    }

    impl Kernel for FakeKernel {
        fn release(&self) -> io::Result<String> {
            Ok(self.release.clone())
        }

        fn finit_module(&self, module: &File, flags: libc::c_uint) -> io::Result<()> {
            if flags & MODULE_INIT_COMPRESSED_FILE == 0 {
                // Like the kernel, read from offset 0 without moving the file offset.
                let mut bytes = vec![0; module.metadata()?.len() as usize];
                module.read_exact_at(&mut bytes, 0)?;
                self.load(&bytes, Some(flags))
            } else if let Some(errno) = self.zstd_errno {
                Err(io::Error::from_raw_os_error(errno))
            } else {
                let image = decompress_zst(module, Path::new("fake")).map_err(io::Error::other)?;
                self.load(&image, Some(flags))
            }
        }

        fn init_module(&self, image: &[u8]) -> io::Result<()> {
            self.load(image, None)
        }
    }

    fn zst(data: &[u8]) -> Vec<u8> {
        ruzstd::encoding::compress_to_vec(data, ruzstd::encoding::CompressionLevel::Fastest)
    }

    const RELEASE: &str = "6.12.49+git-imx8mm-ferrari-geadc2c7b4701";

    /// A device-like tree: kmods/<release>/ with deps.txt and shipped .ko files, /lib/modules/<release>/ with
    /// libchacha as .ko.zst and poly1305 (which needs libchacha) as a plain .ko.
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
        fs::write(crypto.join("libchacha.ko.zst"), zst(b"libchacha")).unwrap();
        fs::write(crypto.join("poly1305.ko"), "poly1305").unwrap();
        let dep = "kernel/lib/crypto/libchacha.ko.zst:\nkernel/lib/crypto/poly1305.ko: kernel/lib/crypto/libchacha.ko.zst\n";
        fs::write(roots.lib_modules.join(RELEASE).join("modules.dep"), dep).unwrap();
        let kernel = FakeKernel {
            release: RELEASE.into(),
            zstd_errno: None,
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
        let order = ["libchacha", "poly1305", "udp_tunnel", "wireguard"];
        let names: Vec<_> = done.iter().map(|(n, o)| (n.as_str(), *o)).collect();
        assert_eq!(names, order.map(|n| (n, Outcome::Loaded)));
        // Only the .ko.zst gets the decompression flag; never a force flag.
        let calls = kernel.calls.borrow().clone();
        let expected = order.map(|n| (n.to_string(), Some(if n == "libchacha" { 4 } else { 0 })));
        assert_eq!(calls, expected);

        let done = load_modules(&roots, &kernel).unwrap();
        assert_eq!(kernel.calls.borrow().len(), calls.len());
        assert!(done.iter().all(|(_, o)| *o == Outcome::AlreadyLoaded));
    }

    #[test]
    fn kernel_without_zstd_support_gets_the_image_decompressed() {
        // No CONFIG_MODULE_DECOMPRESS, and decompression built for another algorithm.
        for errno in [libc::EOPNOTSUPP, libc::EINVAL] {
            let tmp = TempDir::new("kmod-no-zstd");
            let (roots, mut kernel) = tree(&tmp);
            kernel.zstd_errno = Some(errno);
            let done = load_modules(&roots, &kernel).unwrap();
            assert!(done.iter().all(|(_, o)| *o == Outcome::Loaded));
            let calls = kernel.calls.borrow();
            let expected = [
                ("libchacha", None),
                ("poly1305", Some(0)),
                ("udp_tunnel", Some(0)),
            ];
            assert_eq!(calls[..3], expected.map(|(n, f)| (n.to_string(), f)));
        }
    }

    #[test]
    fn bad_zstd_images_are_refused() {
        let tmp = TempDir::new("kmod-bad-zstd");
        let (roots, mut kernel) = tree(&tmp);
        kernel.zstd_errno = Some(libc::EOPNOTSUPP);
        let path = roots
            .lib_modules
            .join(RELEASE)
            .join("kernel/lib/crypto/libchacha.ko.zst");
        let good = zst(b"libchacha");
        let mut corrupt = good.clone();
        *corrupt.last_mut().unwrap() ^= 1;
        let cases = [
            (b"libchacha".to_vec(), "zstd: "),
            (good[..good.len() - 6].to_vec(), "zstd: "),
            (corrupt, "checksum mismatch"),
            ([&good[..], &good[..]].concat(), "data after the frame"),
            (zst(&[b'a'; 65]), "more than 64 bytes"),
        ];
        // The cap itself is allowed.
        fs::write(&path, zst(&[b'a'; 64])).unwrap();
        let file = File::open(&path).unwrap();
        assert_eq!(decompress_zst(&file, &path).unwrap().len(), 64);
        for (data, want) in cases {
            fs::write(&path, data).unwrap();
            let reason = invalid_reason(load_modules(&roots, &kernel).unwrap_err());
            assert!(reason.contains(want), "{reason}");
        }
        assert!(kernel.calls.borrow().is_empty());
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
        assert!(
            matches!(&err, KmodError::Io { op: "load", path, .. } if path.ends_with("udp_tunnel.ko")),
            "{err}"
        );
        assert!(kernel.calls.borrow().iter().all(|(c, _)| c != "wireguard"));

        kernel.fail = Some(("udp_tunnel", libc::EEXIST));
        let done = load_modules(&roots, &kernel).unwrap();
        assert_eq!(done[2], ("udp_tunnel".into(), Outcome::AlreadyLoaded));
    }

    #[test]
    fn bad_stock_entries_are_named() {
        let tmp = TempDir::new("kmod-stock");
        let (roots, kernel) = tree(&tmp);
        let deps = roots.kmods.join(RELEASE).join(DEPS_FILE);
        let dep = roots.lib_modules.join(RELEASE).join("modules.dep");
        let cases = [
            ("nosuch", "a.ko:", "stock module nosuch is not listed"),
            (
                "poly1305",
                "k/poly1305.ko: k/libchacha.ko",
                "poly1305 needs libchacha, which",
            ),
            ("poly1305", "../k/poly1305.ko:", "leaves the directory"),
            ("poly1305", "/k/poly1305.ko:", "leaves the directory"),
            (
                "poly1305",
                "k/poly1305.ko.xz:",
                "unsupported compression \".xz\"",
            ),
            (
                "poly_1305",
                "k/poly-1305.ko:\nu/poly_1305.ko:",
                "listed twice",
            ),
        ];
        let big = "#".repeat(MAX_MODULES_DEP_SIZE as usize + 1);
        let cases = cases
            .into_iter()
            .chain([("poly1305", &big[..], "larger than")]);
        for (name, dep_text, want) in cases {
            fs::write(&deps, format!("stock {name}\n")).unwrap();
            fs::write(&dep, dep_text).unwrap();
            let reason = invalid_reason(load_modules(&roots, &kernel).unwrap_err());
            assert!(reason.contains(want), "{reason}");
        }
        assert!(kernel.calls.borrow().is_empty());
    }

    #[test]
    fn stock_dependency_already_in_the_kernel_is_accepted() {
        let tmp = TempDir::new("kmod-stock-loaded");
        let (roots, kernel) = tree(&tmp);
        let deps = roots.kmods.join(RELEASE).join(DEPS_FILE);
        fs::write(&deps, "stock poly1305\n").unwrap();
        fs::create_dir(roots.sys_module.join("libchacha")).unwrap();
        let done = load_modules(&roots, &kernel).unwrap();
        assert_eq!(done, [("poly1305".to_string(), Outcome::Loaded)]);
    }

    #[test]
    fn untrusted_symlinked_or_oversized_files_are_refused() {
        let tmp = TempDir::new("kmod-trust");
        let (roots, kernel) = tree(&tmp);
        let kdir = roots.kmods.join(RELEASE);
        let lib = roots.lib_modules.join(RELEASE);
        let chmod = |p: &Path, m| fs::set_permissions(p, fs::Permissions::from_mode(m)).unwrap();
        let untrusted = [
            (lib.join("modules.dep"), 0o644),
            (lib.join("kernel/lib/crypto/libchacha.ko.zst"), 0o644),
            (lib.clone(), 0o755),
            (roots.lib_modules.clone(), 0o755),
            (kdir.join("tun.ko"), 0o644),
            (kdir.clone(), 0o755),
        ];
        for (path, mode) in untrusted {
            let deps = if path.starts_with(&kdir) {
                "shipped tun\n"
            } else {
                "stock libchacha\n"
            };
            fs::write(kdir.join(DEPS_FILE), deps).unwrap();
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
