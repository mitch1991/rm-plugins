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
    DuplicateVersion {
        version: String,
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
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Toml(e) => write!(f, "invalid firmware.toml: {e}"),
            Error::Empty => write!(f, "firmware.toml has no [[firmware]] entries"),
            // The remaining kinds carry the version and field, which is all a reader needs.
            other => write!(f, "invalid firmware.toml entry: {other:?}"),
        }
    }
}

impl std::error::Error for Error {}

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
        if !seen.insert(fw.version.as_str()) {
            return Err(Error::DuplicateVersion { version: version() });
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
            if !url.starts_with("https://") || !url.ends_with(file_name.as_str()) {
                return Err(Error::BadUrl {
                    version: version(),
                    field,
                });
            }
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

    /// Parses the repository file after replacing `from` with `to`, and returns the error. Fails the
    /// test if `from` is absent, so a test can never pass because its mutation did nothing.
    fn reject(from: &str, to: &str) -> Error {
        assert!(REPO_FILE.contains(from), "fixture text not found: {from}");
        parse(&REPO_FILE.replace(from, to)).unwrap_err()
    }

    #[test]
    fn repository_firmware_toml_is_valid() {
        let list = parse(REPO_FILE).expect("firmware.toml must parse");
        assert!(list.iter().any(|f| f.version == "3.29.1.0"));
    }

    #[test]
    fn rejects_empty_list() {
        assert!(matches!(parse("firmware = []"), Err(Error::Empty)));
    }

    #[test]
    fn rejects_bad_checksums() {
        let e = reject(KERNEL_SUM, "not-a-checksum");
        assert!(matches!(
            e,
            Error::BadDigest {
                field: "kernel_tarball_sha256",
                ..
            }
        ));
        let e = reject(SDK_SUM, "abc123");
        assert!(matches!(
            e,
            Error::BadDigest {
                field: "sdk_sha256",
                ..
            }
        ));
        let e = reject(KERNEL_SUM, &KERNEL_SUM.to_uppercase());
        assert!(matches!(e, Error::BadDigest { .. }));
    }

    #[test]
    fn rejects_vermagic_of_another_kernel() {
        for release in ["6.1.0", "6.12.4"] {
            let e = reject(
                "kernel_release = \"6.12.49\"",
                &format!("kernel_release = \"{release}\""),
            );
            assert!(matches!(e, Error::VermagicMismatch { .. }), "{release}");
        }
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
    fn rejects_duplicate_version() {
        let entry = &REPO_FILE[REPO_FILE.find("[[firmware]]").unwrap()..];
        let e = parse(&format!("{REPO_FILE}\n{entry}")).unwrap_err();
        assert!(matches!(e, Error::DuplicateVersion { .. }));
    }

    #[test]
    fn rejects_bad_urls() {
        let e = reject(
            "https://storage.googleapis.com",
            "http://storage.googleapis.com",
        );
        assert!(matches!(
            e,
            Error::BadUrl {
                field: "sdk_url",
                ..
            }
        ));
        let e = reject("3.29.1.0/remarkable", "3.29.1.0/other");
        assert!(matches!(
            e,
            Error::BadUrl {
                field: "sdk_url",
                ..
            }
        ));
    }
}
