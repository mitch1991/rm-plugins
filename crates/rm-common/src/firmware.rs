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

/// Why a `firmware.toml` was rejected. Callers can match on the kind instead of parsing text.
#[derive(Debug)]
pub enum Error {
    Toml(toml::de::Error),
    Empty,
    DuplicateEntry {
        version: String,
        device: String,
    },
    BadDigest {
        version: String,
        field: &'static str,
    },
    VermagicMismatch {
        version: String,
    },
    BadUrl {
        version: String,
        field: &'static str,
    },
    BadFileName {
        version: String,
        field: &'static str,
    },
    BadKernelSource {
        version: String,
        field: &'static str,
    },
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Toml(e) => write!(f, "invalid firmware.toml: {e}"),
            Error::Empty => write!(f, "firmware.toml has no [[firmware]] entries"),
            Error::DuplicateEntry { version, device } => {
                write!(f, "firmware {version}: duplicate entry for device {device}")
            }
            Error::BadDigest { version, field } => {
                write!(
                    f,
                    "firmware {version}: {field} must be 64 lowercase hex digits"
                )
            }
            Error::VermagicMismatch { version } => {
                write!(
                    f,
                    "firmware {version}: vermagic does not match kernel_release"
                )
            }
            Error::BadUrl { version, field } => {
                write!(
                    f,
                    "firmware {version}: {field} must be an https URL ending in /<file name>"
                )
            }
            Error::BadFileName { version, field } => {
                write!(f, "firmware {version}: {field} must be a plain file name")
            }
            Error::BadKernelSource { version, field } => {
                write!(
                    f,
                    "firmware {version}: {field} is inconsistent with the kernel source"
                )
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

/// Lowercase only, because callers compare against `sha256sum` output with plain string equality.
fn is_sha256(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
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
            .is_some_and(|rest| rest.starts_with('+') || rest.starts_with('-'))
}

/// Downloads are written to `<dir>/<file name>`, so the name must not be able to leave `<dir>`.
fn is_plain_file_name(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with('.')
        && !name.contains(['/', '\\'])
        && !name.contains("..")
}

fn is_commit(s: &str) -> bool {
    s.len() == 40 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Parses the contents of `firmware.toml`. Rejects unknown keys, duplicates, malformed checksums,
/// non-https URLs and a vermagic that does not belong to the kernel release, so a bad entry fails
/// here instead of in the middle of a kernel build.
pub fn parse(text: &str) -> Result<Vec<Firmware>, Error> {
    let file: File = toml::from_str(text).map_err(Error::Toml)?;
    if file.firmware.is_empty() {
        return Err(Error::Empty);
    }
    let mut seen = HashSet::new();
    for fw in &file.firmware {
        let version = || fw.version.clone();
        if !seen.insert((fw.version.as_str(), fw.device.as_str())) {
            return Err(Error::DuplicateEntry {
                version: version(),
                device: fw.device.clone(),
            });
        }
        for (field, sum) in [
            ("kernel_tarball_sha256", &fw.kernel_tarball_sha256),
            ("sdk_sha256", &fw.sdk_sha256),
        ] {
            if !is_sha256(sum) {
                return Err(Error::BadDigest {
                    version: version(),
                    field,
                });
            }
        }
        for (field, url, file_name) in [
            (
                "kernel_tarball_url",
                &fw.kernel_tarball_url,
                &fw.kernel_tarball,
            ),
            ("sdk_url", &fw.sdk_url, &fw.sdk_installer),
        ] {
            let name_field = if field == "sdk_url" {
                "sdk_installer"
            } else {
                "kernel_tarball"
            };
            if !is_plain_file_name(file_name) {
                return Err(Error::BadFileName {
                    version: version(),
                    field: name_field,
                });
            }
            // The leading `/` stops `evil-<name>` from passing as `<name>`.
            if !url.starts_with("https://") || !url.ends_with(&format!("/{file_name}")) {
                return Err(Error::BadUrl {
                    version: version(),
                    field,
                });
            }
        }
        // A commit-pinned URL keeps the URL and the checksum describing the same object.
        if !is_commit(&fw.kernel_commit)
            || !fw
                .kernel_tarball_url
                .contains(&format!("/{}/{}/", fw.kernel_repo, fw.kernel_commit))
        {
            return Err(Error::BadKernelSource {
                version: version(),
                field: "kernel_commit",
            });
        }
        if !fw.kernel_branch.contains(&fw.kernel_release) {
            return Err(Error::BadKernelSource {
                version: version(),
                field: "kernel_branch",
            });
        }
        if !vermagic_matches(&fw.vermagic, &fw.kernel_release) {
            return Err(Error::VermagicMismatch { version: version() });
        }
    }
    Ok(file.firmware)
}

#[cfg(test)]
mod tests {
    use super::*;

    const REPO_FILE: &str = include_str!("../../../firmware.toml");
    const KERNEL_SUM: &str = "0195788788e506fa2b2e7cf32112f6eee14930a8ad4d58be2b9960582c7d62bc";
    const SDK_SUM: &str = "e517362f102f77e0b140c0ed53a74bea8a3e6fe4048199ea44df7d9af2683ebb";
    const COMMIT: &str = "4e2d3d6ff9ca2db8f7fecfbcab94d82912d3f3d5";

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

    /// Parses the fixture after replacing `from` with `to`, and returns the error. Fails the test if
    /// `from` is absent, so a test can never pass because its mutation did nothing.
    fn reject(from: &str, to: &str) -> Error {
        assert!(FIXTURE.contains(from), "fixture text not found: {from}");
        parse(&FIXTURE.replace(from, to)).unwrap_err()
    }

    #[test]
    fn fixture_is_valid() {
        assert_eq!(parse(FIXTURE).unwrap().len(), 1);
    }

    #[test]
    fn repository_firmware_toml_is_valid() {
        let list = parse(REPO_FILE).expect("firmware.toml must parse");
        assert!(list.iter().any(|f| f.version == "3.29.1.0"));
    }

    #[test]
    fn repository_checksums_and_commit_are_pinned() {
        let list = parse(REPO_FILE).unwrap();
        let fw = list.iter().find(|f| f.version == "3.29.1.0").unwrap();
        assert_eq!(fw.kernel_tarball_sha256, KERNEL_SUM);
        assert_eq!(fw.sdk_sha256, SDK_SUM);
        assert_eq!(fw.kernel_commit, COMMIT);
    }

    #[test]
    fn rejects_empty_list() {
        assert!(matches!(parse("firmware = []"), Err(Error::Empty)));
    }

    #[test]
    fn rejects_bad_checksums() {
        let e = reject(&"1".repeat(64), "not-a-checksum");
        assert!(matches!(
            e,
            Error::BadDigest {
                field: "kernel_tarball_sha256",
                ..
            }
        ));
        let e = reject(&"2".repeat(64), "abc123");
        assert!(matches!(
            e,
            Error::BadDigest {
                field: "sdk_sha256",
                ..
            }
        ));
        let e = reject(&"1".repeat(64), &"A".repeat(64));
        assert!(matches!(e, Error::BadDigest { .. }));
    }

    #[test]
    fn rejects_vermagic_of_another_kernel() {
        for release in ["6.1.0", "6.1"] {
            let e = reject(
                "kernel_release = \"6.1.2\"",
                &format!("kernel_release = \"{release}\""),
            );
            // `6.1` is a prefix of the vermagic's `6.1.2+...` but not followed by `+` or `-`.
            assert!(
                matches!(
                    e,
                    Error::VermagicMismatch { .. } | Error::BadKernelSource { .. }
                ),
                "{release}"
            );
        }
        let e = reject(
            "kernel_branch = \"branch_6.1.2_v1\"",
            "kernel_branch = \"main\"",
        );
        assert!(matches!(
            e,
            Error::BadKernelSource {
                field: "kernel_branch",
                ..
            }
        ));
    }

    #[test]
    fn rejects_unknown_key() {
        let e = reject(
            "device = \"ferrari\"",
            "device = \"ferrari\"\nkernal_branch = \"x\"",
        );
        assert!(matches!(e, Error::Toml(_)));
    }

    #[test]
    fn rejects_duplicate_entry_but_allows_other_device() {
        let e = parse(&format!(
            "{FIXTURE}\n{}",
            &FIXTURE[FIXTURE.find("[[firmware]]").unwrap()..]
        ))
        .unwrap_err();
        assert!(matches!(e, Error::DuplicateEntry { .. }));
        let other = FIXTURE[FIXTURE.find("[[firmware]]").unwrap()..].replace("ferrari", "chiappa");
        assert_eq!(parse(&format!("{FIXTURE}\n{other}")).unwrap().len(), 2);
    }

    #[test]
    fn rejects_bad_urls() {
        let e = reject("https://example.com/1.2.3.4", "http://example.com/1.2.3.4");
        assert!(matches!(
            e,
            Error::BadUrl {
                field: "sdk_url",
                ..
            }
        ));
        let e = reject("1.2.3.4/sdk.sh", "1.2.3.4/other.sh");
        assert!(matches!(
            e,
            Error::BadUrl {
                field: "sdk_url",
                ..
            }
        ));
        // Same trailing text but no path separator before the file name.
        let e = reject("1.2.3.4/sdk.sh", "1.2.3.4/evil-sdk.sh");
        assert!(matches!(
            e,
            Error::BadUrl {
                field: "sdk_url",
                ..
            }
        ));
        let e = reject("https://example.com/media", "http://example.com/media");
        assert!(matches!(
            e,
            Error::BadUrl {
                field: "kernel_tarball_url",
                ..
            }
        ));
        let e = reject(
            "/kernel.tar.gz\"\nkernel_tarball_sha",
            "/evil-kernel.tar.gz\"\nkernel_tarball_sha",
        );
        assert!(matches!(
            e,
            Error::BadUrl {
                field: "kernel_tarball_url",
                ..
            }
        ));
    }

    #[test]
    fn rejects_bad_file_names() {
        for name in ["", "../x", "a/b", "a\\\\b", ".hidden", "a..b"] {
            let e = reject(
                "sdk_installer = \"sdk.sh\"",
                &format!("sdk_installer = \"{name}\""),
            );
            assert!(
                matches!(
                    e,
                    Error::BadFileName {
                        field: "sdk_installer",
                        ..
                    }
                ),
                "{name:?}"
            );
            let e = reject(
                "kernel_tarball = \"kernel.tar.gz\"",
                &format!("kernel_tarball = \"{name}\""),
            );
            assert!(
                matches!(
                    e,
                    Error::BadFileName {
                        field: "kernel_tarball",
                        ..
                    }
                ),
                "{name:?}"
            );
        }
    }

    #[test]
    fn rejects_kernel_url_not_matching_repo_and_commit() {
        let e = reject("kernel_repo = \"org/repo\"", "kernel_repo = \"org/other\"");
        assert!(matches!(
            e,
            Error::BadKernelSource {
                field: "kernel_commit",
                ..
            }
        ));
        let e = reject("kernel_commit = \"0123", "kernel_commit = \"9123");
        assert!(matches!(
            e,
            Error::BadKernelSource {
                field: "kernel_commit",
                ..
            }
        ));
        let e = reject(
            "kernel_commit = \"0123456789abcdef0123456789abcdef01234567\"",
            "kernel_commit = \"main\"",
        );
        assert!(matches!(
            e,
            Error::BadKernelSource {
                field: "kernel_commit",
                ..
            }
        ));
    }

    #[test]
    fn errors_have_readable_messages_and_sources() {
        use std::error::Error as _;
        let e = reject("1.2.3.4/sdk.sh", "1.2.3.4/other.sh");
        assert!(
            e.to_string().contains("sdk_url must be an https URL"),
            "{e}"
        );
        assert!(e.source().is_none());
        let e = parse("not toml [").unwrap_err();
        assert!(e.source().is_some());
    }
}
