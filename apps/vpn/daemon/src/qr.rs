//! QR code of the device public key for Settings → VPN (`Status::public_key_qr`). QML cannot encode a QR code, so
//! the daemon sends the module matrix and the page only draws it.

use qrcode::{Color, EcLevel, QrCode};

pub use qrcode::types::QrError;

/// Rows of the QR code of `text`, top to bottom, `'1'` for a dark module and `'0'` for a light one, without the
/// quiet zone (the drawing adds it). Level M survives the glare and ghosting of a phone camera on e-ink; a 44
/// character key gives 33 × 33 modules.
pub fn rows(text: &str) -> Result<Vec<String>, QrError> {
    let code = QrCode::with_error_correction_level(text, EcLevel::M)?;
    let colors = code.to_colors();
    Ok(colors
        .chunks(code.width())
        .map(|row| {
            row.iter()
                .map(|c| if *c == Color::Dark { '1' } else { '0' })
                .collect()
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::PrivateKey;

    #[test]
    fn a_public_key_gives_a_square_matrix_with_finder_patterns() {
        let key = PrivateKey::generate().unwrap().public_key().to_base64();
        let rows = rows(&key).unwrap();
        assert_eq!(rows.len(), 33);
        assert!(rows
            .iter()
            .all(|r| r.len() == 33 && r.chars().all(|c| c == '0' || c == '1')));
        // Finder patterns in three corners: a solid 7-module top edge, light separator after it.
        for row in [&rows[0][..8], &rows[0][25..], &rows[26][..8]] {
            assert!(row == "11111110" || row == "01111111", "{row}");
        }
        assert_eq!(rows, super::rows(&key).unwrap());
    }

    #[test]
    fn too_much_data_is_an_error() {
        assert!(rows(&"x".repeat(3000)).is_err());
    }
}
