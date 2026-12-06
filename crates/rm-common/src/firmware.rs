//! Reader for `firmware.toml`, the list of supported reMarkable software versions.

use serde::Deserialize;

#[derive(Debug, Deserialize, PartialEq, Eq)]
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
struct File {
    firmware: Vec<Firmware>,
}

/// Parses the contents of `firmware.toml`. Rejects empty lists and malformed checksums, so a bad
/// entry fails here instead of in the middle of a kernel build.
pub fn parse(text: &str) -> Result<Vec<Firmware>, String> {
    let file: File = toml::from_str(text).map_err(|e| format!("invalid firmware.toml: {e}"))?;
    if file.firmware.is_empty() {
        return Err("firmware.toml has no [[firmware]] entries".into());
    }
    for fw in &file.firmware {
        for (name, sum) in [
            ("kernel_tarball_sha256", &fw.kernel_tarball_sha256),
            ("sdk_sha256", &fw.sdk_sha256),
        ] {
            let valid = sum.len() == 64 && sum.bytes().all(|b| b.is_ascii_hexdigit());
            if !valid {
                return Err(format!(
                    "{}: {name} is not a SHA-256 hex digest",
                    fw.version
                ));
            }
        }
        if !fw.vermagic.starts_with(&fw.kernel_release) {
            return Err(format!(
                "{}: vermagic does not start with kernel_release",
                fw.version
            ));
        }
    }
    Ok(file.firmware)
}

#[cfg(test)]
mod tests {
    use super::*;

    const REPO_FILE: &str = include_str!("../../../firmware.toml");

    #[test]
    fn repository_firmware_toml_is_valid() {
        let list = parse(REPO_FILE).expect("firmware.toml must parse");
        assert!(list.iter().any(|f| f.version == "3.29.1.0"));
    }

    #[test]
    fn rejects_empty_list() {
        assert!(parse("firmware = []").is_err());
    }

    #[test]
    fn rejects_bad_checksum() {
        let bad = REPO_FILE.replace(
            "0195788788e506fa2b2e7cf32112f6eee14930a8ad4d58be2b9960582c7d62bc",
            "not-a-checksum",
        );
        let err = parse(&bad).unwrap_err();
        assert!(err.contains("kernel_tarball_sha256"), "{err}");
    }

    #[test]
    fn rejects_vermagic_for_other_kernel() {
        let bad = REPO_FILE.replace("kernel_release = \"6.12.49\"", "kernel_release = \"6.1.0\"");
        assert!(parse(&bad).is_err());
    }
}
