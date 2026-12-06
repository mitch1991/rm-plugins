//! Reader for `firmware.toml`, the list of supported reMarkable software versions.

use std::collections::HashSet;
use std::fmt;

use serde::Deserialize;

#[derive(Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Firmware {
    pub version: String,
    pub device: String,
    pub arch: String,
    pub kernel_release: String,
    pub vermagic: String,
    pub kernel_repo: String,
    pub kernel_branch: String,
    pub kernel_commit: String,
    pub kernel_tarball: String,
    pub kernel_tarball_url: String,
    pub kernel_tarball_sha256: String,
    pub sdk_installer: String,
    pub sdk_url: String,
    pub sdk_sha256: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    firmware: Vec<Firmware>,
}

/// Why a `firmware.toml` was rejected. Callers can match on the kind and `field` instead of text.
#[derive(Debug)]
pub enum Error {
    Toml(toml::de::Error),
    Empty,
    Duplicate {
        version: String,
        device: String,
    },
    Invalid {
        version: String,
        field: &'static str,
        reason: &'static str,
    },
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Toml(e) => write!(f, "invalid firmware.toml: {e}"),
            Error::Empty => write!(f, "firmware.toml has no [[firmware]] entries"),
            Error::Duplicate { version, device } => {
                write!(f, "firmware {version}: duplicate entry for device {device}")
            }
            Error::Invalid {
                version,
                field,
                reason,
            } => {
                write!(f, "firmware {version}: {field} {reason}")
            }
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Toml(e) => Some(e),
            _ => None,
        }
    }
}

fn is_hex(s: &str, len: usize) -> bool {
    // Lowercase only, because callers compare against `sha256sum` output with plain equality.
    s.len() == len && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Downloads are written to `<dir>/<file name>`, so the name must not be able to leave `<dir>`.
fn is_plain_file_name(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with('.')
        && !name.contains(['/', '\\'])
        && !name.contains("..")
}

/// The vermagic starts with the `uname -r` string. It must be exactly the kernel release or the
/// release followed by a local-version suffix, so `6.12.4` cannot match `6.12.49+git-...`.
fn vermagic_matches(vermagic: &str, kernel_release: &str) -> bool {
    let Some(uname) = vermagic.split_whitespace().next() else {
        return false;
    };
    uname == kernel_release
        || uname
            .strip_prefix(kernel_release)
            .is_some_and(|rest| rest.starts_with(['+', '-']))
}

/// Checks one entry; the first problem found is returned as `(field, reason)`.
fn check(fw: &Firmware) -> Result<(), (&'static str, &'static str)> {
    for (field, sum) in [
        ("kernel_tarball_sha256", &fw.kernel_tarball_sha256),
        ("sdk_sha256", &fw.sdk_sha256),
    ] {
        if !is_hex(sum, 64) {
            return Err((field, "must be 64 lowercase hex digits"));
        }
    }
    for (name_field, name, url_field, url) in [
        (
            "kernel_tarball",
            &fw.kernel_tarball,
            "kernel_tarball_url",
            &fw.kernel_tarball_url,
        ),
        ("sdk_installer", &fw.sdk_installer, "sdk_url", &fw.sdk_url),
    ] {
        if !is_plain_file_name(name) {
            return Err((name_field, "must be a plain file name"));
        }
        // The leading `/` stops `evil-<name>` from passing as `<name>`.
        if !url.starts_with("https://") || !url.ends_with(&format!("/{name}")) {
            return Err((url_field, "must be an https URL ending in /<file name>"));
        }
    }
    // A commit-pinned URL keeps the URL and the checksum describing the same object.
    let source = format!("/{}/{}/", fw.kernel_repo, fw.kernel_commit);
    if !is_hex(&fw.kernel_commit, 40) || !fw.kernel_tarball_url.contains(&source) {
        return Err((
            "kernel_commit",
            "must be a full commit id used in kernel_tarball_url",
        ));
    }
    if !fw.kernel_branch.contains(&fw.kernel_release) {
        return Err(("kernel_branch", "must contain kernel_release"));
    }
    if !vermagic_matches(&fw.vermagic, &fw.kernel_release) {
        return Err(("vermagic", "does not match kernel_release"));
    }
    Ok(())
}

/// Parses the contents of `firmware.toml`. Rejects unknown keys, duplicates, malformed checksums,
/// bad URLs and file names, and fields that contradict each other, so a bad entry fails here
/// instead of in the middle of a kernel build.
pub fn parse(text: &str) -> Result<Vec<Firmware>, Error> {
    let file: File = toml::from_str(text).map_err(Error::Toml)?;
    if file.firmware.is_empty() {
        return Err(Error::Empty);
    }
    let mut seen = HashSet::new();
    for fw in &file.firmware {
        let version = fw.version.clone();
        if !seen.insert((fw.version.as_str(), fw.device.as_str())) {
            return Err(Error::Duplicate {
                version,
                device: fw.device.clone(),
            });
        }
        check(fw).map_err(|(field, reason)| Error::Invalid {
            version,
            field,
            reason,
        })?;
    }
    Ok(file.firmware)
}

#[cfg(test)]
mod tests {
    use super::*;

    const REPO_FILE: &str = include_str!("../../../firmware.toml");

    /// Known-good entry with made-up values, so rejection tests do not depend on the repo file.
    const FIXTURE: &str = r#"
[[firmware]]
version = "1.2.3.4"
device = "ferrari"
arch = "aarch64"
kernel_release = "6.1.2"
vermagic = "6.1.2+git-x SMP preempt mod_unload modversions aarch64"
kernel_repo = "org/repo"
kernel_branch = "branch_6.1.2_v1"
kernel_commit = "0123456789abcdef0123456789abcdef01234567"
kernel_tarball = "kernel.tar.gz"
kernel_tarball_url = "https://example.com/media/org/repo/0123456789abcdef0123456789abcdef01234567/kernel.tar.gz"
kernel_tarball_sha256 = "1111111111111111111111111111111111111111111111111111111111111111"
sdk_installer = "sdk.sh"
sdk_url = "https://example.com/1.2.3.4/sdk.sh"
sdk_sha256 = "2222222222222222222222222222222222222222222222222222222222222222"
"#;

    /// Parses the fixture after replacing `from` with `to` and returns the rejected field. Fails
    /// if `from` is absent, so a test can never pass because its mutation did nothing.
    fn rejected(from: &str, to: &str) -> &'static str {
        assert!(FIXTURE.contains(from), "fixture text not found: {from}");
        match parse(&FIXTURE.replace(from, to)) {
            Err(Error::Invalid { field, .. }) => field,
            other => panic!("expected Invalid for {from} -> {to}, got {other:?}"),
        }
    }

    fn entry() -> &'static str {
        &FIXTURE[FIXTURE.find("[[firmware]]").unwrap()..]
    }

    #[test]
    fn fixture_and_repository_file_are_valid() {
        assert_eq!(parse(FIXTURE).unwrap().len(), 1);
        let list = parse(REPO_FILE).expect("firmware.toml must parse");
        assert!(list.iter().any(|f| f.version == "3.29.1.0"));
    }

    #[test]
    fn rejects_empty_list_and_unknown_key() {
        assert!(matches!(parse("firmware = []"), Err(Error::Empty)));
        let bad = FIXTURE.replace("arch =", "kernal_branch = \"x\"\narch =");
        assert!(matches!(parse(&bad), Err(Error::Toml(_))));
    }

    #[test]
    fn rejects_duplicate_entry_but_allows_other_device() {
        let e = parse(&format!("{FIXTURE}\n{}", entry())).unwrap_err();
        assert!(matches!(e, Error::Duplicate { .. }));
        let other = entry().replace("ferrari", "chiappa");
        assert_eq!(parse(&format!("{FIXTURE}\n{other}")).unwrap().len(), 2);
    }

    #[test]
    fn rejects_bad_checksums() {
        assert_eq!(rejected(&"1".repeat(64), "abc"), "kernel_tarball_sha256");
        assert_eq!(rejected(&"2".repeat(64), "abc"), "sdk_sha256");
        assert_eq!(
            rejected(&"1".repeat(64), &"A".repeat(64)),
            "kernel_tarball_sha256"
        );
    }

    #[test]
    fn rejects_bad_urls() {
        let (sdk, kernel) = ("sdk_url", "kernel_tarball_url");
        assert_eq!(
            rejected("https://example.com/1.2", "http://example.com/1.2"),
            sdk
        );
        assert_eq!(rejected("1.2.3.4/sdk.sh", "1.2.3.4/other.sh"), sdk);
        // Same trailing text but no path separator before the file name.
        assert_eq!(rejected("1.2.3.4/sdk.sh", "1.2.3.4/evil-sdk.sh"), sdk);
        assert_eq!(
            rejected("https://example.com/media", "http://example.com/media"),
            kernel
        );
        assert_eq!(
            rejected(
                "/kernel.tar.gz\"\nkernel_tarball_sha",
                "/x-kernel.tar.gz\"\nkernel_tarball_sha"
            ),
            kernel
        );
    }

    #[test]
    fn rejects_bad_file_names() {
        for name in ["", "../x", "a/b", "a\\\\b", ".hidden", "a..b"] {
            let sdk = format!("sdk_installer = \"{name}\"");
            assert_eq!(
                rejected("sdk_installer = \"sdk.sh\"", &sdk),
                "sdk_installer",
                "{name:?}"
            );
            let kernel = format!("kernel_tarball = \"{name}\"");
            assert_eq!(
                rejected("kernel_tarball = \"kernel.tar.gz\"", &kernel),
                "kernel_tarball"
            );
        }
    }

    #[test]
    fn rejects_inconsistent_kernel_fields() {
        assert_eq!(rejected("\"org/repo\"", "\"org/other\""), "kernel_commit");
        assert_eq!(
            rejected("kernel_commit = \"0123", "kernel_commit = \"9123"),
            "kernel_commit"
        );
        assert_eq!(
            rejected(
                "bcdef01234567\"\nkernel_tarball =",
                "bcdef0123456\"\nkernel_tarball ="
            ),
            "kernel_commit"
        );
        assert_eq!(rejected("branch_6.1.2_v1", "main"), "kernel_branch");
        // `6.1` is a prefix of `6.1.2+git-x` but is not followed by `+` or `-`.
        assert_eq!(
            rejected("kernel_release = \"6.1.2\"", "kernel_release = \"6.1\""),
            "vermagic"
        );
    }

    #[test]
    fn errors_have_readable_messages_and_sources() {
        use std::error::Error as _;
        let e = parse(&FIXTURE.replace("1.2.3.4/sdk.sh", "1.2.3.4/o.sh")).unwrap_err();
        assert!(
            e.to_string().contains("sdk_url must be an https URL"),
            "{e}"
        );
        assert!(e.source().is_none());
        assert!(parse("not toml [").unwrap_err().source().is_some());
    }
}
