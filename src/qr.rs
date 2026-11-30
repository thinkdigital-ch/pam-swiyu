//! Draws a verification link as a QR code for a text terminal (research R5).
//!
//! The code is encoded with `qrcodegen` and drawn with block characters. Every line is
//! wrapped in ANSI black on bright white, so a dark terminal theme does not invert the code.

use crate::config::{Ecc, QrSettings, Scale};
use crate::log::Denial;
use qrcodegen::{QrCode, QrCodeEcc};

/// ANSI SGR that starts every line: black foreground on bright white background.
pub const LINE_START: &str = "\x1b[30;107m";
/// ANSI SGR that ends every line: reset all attributes.
pub const LINE_END: &str = "\x1b[0m";

/// Draws `text` as a QR code with the given settings.
///
/// Returns the lines joined with `\n` (no trailing newline). A text too long for a QR code
/// at the chosen error correction level is [`Denial::Malformed`].
pub fn render(text: &str, s: &QrSettings) -> Result<String, Denial> {
    let ecc = match s.ecc {
        Ecc::Low => QrCodeEcc::Low,
        Ecc::Medium => QrCodeEcc::Medium,
        Ecc::Quartile => QrCodeEcc::Quartile,
        Ecc::High => QrCodeEcc::High,
    };
    let code = QrCode::encode_text(text, ecc)
        .map_err(|_| Denial::Malformed("link too long for a QR code"))?;
    let q = i32::from(s.quiet_zone);
    let first = -q;
    let end = code.size() + q;
    // get_module answers false (light) outside the code, which draws the quiet zone.
    let dark = |x: i32, y: i32| code.get_module(x, y);

    let mut lines = Vec::new();
    match s.scale {
        Scale::Compact => {
            for y in (first..end).step_by(2) {
                let cells: String = (first..end)
                    .map(|x| match (dark(x, y), dark(x, y + 1)) {
                        (true, true) => '█',
                        (true, false) => '▀',
                        (false, true) => '▄',
                        (false, false) => ' ',
                    })
                    .collect();
                lines.push(format!("{LINE_START}{cells}{LINE_END}"));
            }
        }
        Scale::Large => {
            for y in first..end {
                let cells: String = (first..end)
                    .map(|x| if dark(x, y) { "██" } else { "  " })
                    .collect();
                lines.push(format!("{LINE_START}{cells}{LINE_END}"));
            }
        }
    }
    Ok(lines.join("\n"))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The real 336-character deeplink of the test verifier (copied from `tests/support`).
    const DEEPLINK: &str = "swiyu-verify-sandbox://?client_id=decentralized_identifier%3Adid%3Awebvh%3AQmQTi2NWzSV6aLEF97u6otJYaKX1ppxWwWMjUHJ7S7vg46%3Aidentifier-reg.trust-infra.swiyu-int.admin.ch%3Aapi%3Av1%3Adid%3A3b69a21c-0ee7-4613-af45-440bfa9fcf60&request_uri=https%3A%2F%2Flogin.test.li%2Foid4vp%2Fapi%2Frequest-object%2F5107b8dc-0483-40b7-a4e6-542f495421f5";

    fn settings(ecc: Ecc, quiet_zone: u8, scale: Scale) -> QrSettings {
        QrSettings {
            ecc,
            quiet_zone,
            scale,
        }
    }

    fn defaults() -> QrSettings {
        settings(Ecc::Low, 2, Scale::Compact)
    }

    /// The cells of each line, without the color codes.
    fn cells(drawn: &str) -> Vec<Vec<char>> {
        drawn
            .split('\n')
            .map(|line| {
                let inner = line
                    .strip_prefix(LINE_START)
                    .and_then(|l| l.strip_suffix(LINE_END))
                    .unwrap_or_else(|| panic!("line not wrapped in SGR codes: {line:?}"));
                inner.chars().collect()
            })
            .collect()
    }

    /// Turns a drawing back into a module matrix (true = dark), quiet zone included.
    fn decode(drawn: &str, scale: Scale) -> Vec<Vec<bool>> {
        let mut rows = Vec::new();
        for line in cells(drawn) {
            match scale {
                Scale::Compact => {
                    let mut top = Vec::new();
                    let mut bottom = Vec::new();
                    for c in line {
                        let (t, b) = match c {
                            '█' => (true, true),
                            '▀' => (true, false),
                            '▄' => (false, true),
                            ' ' => (false, false),
                            other => panic!("unexpected cell {other:?}"),
                        };
                        top.push(t);
                        bottom.push(b);
                    }
                    rows.push(top);
                    rows.push(bottom);
                }
                Scale::Large => {
                    let row = line
                        .chunks(2)
                        .map(|pair| match pair {
                            ['█', '█'] => true,
                            [' ', ' '] => false,
                            other => panic!("unexpected cell pair {other:?}"),
                        })
                        .collect();
                    rows.push(row);
                }
            }
        }
        rows
    }

    fn expected(text: &str, ecc: QrCodeEcc, q: i32) -> Vec<Vec<bool>> {
        let code = QrCode::encode_text(text, ecc).unwrap();
        let n = code.size();
        (-q..n + q)
            .map(|y| (-q..n + q).map(|x| code.get_module(x, y)).collect())
            .collect()
    }

    #[test]
    fn compact_matrix_matches_qrcodegen() {
        let drawn = render(DEEPLINK, &defaults()).unwrap();
        let mut got = decode(&drawn, Scale::Compact);
        let want = expected(DEEPLINK, QrCodeEcc::Low, 2);
        // An odd number of rows leaves one light padding row at the bottom.
        if got.len() == want.len() + 1 {
            assert!(got.last().unwrap().iter().all(|m| !m));
            got.pop();
        }
        assert_eq!(got, want);
    }

    #[test]
    fn large_matrix_matches_qrcodegen() {
        let drawn = render("hello", &settings(Ecc::High, 4, Scale::Large)).unwrap();
        assert_eq!(
            decode(&drawn, Scale::Large),
            expected("hello", QrCodeEcc::High, 4)
        );
    }

    #[test]
    fn compact_dimensions() {
        for q in 0..=4u8 {
            let n = QrCode::encode_text("abc", QrCodeEcc::Medium)
                .unwrap()
                .size() as usize;
            let w = n + 2 * usize::from(q);
            let drawn = render("abc", &settings(Ecc::Medium, q, Scale::Compact)).unwrap();
            let lines = cells(&drawn);
            assert_eq!(lines.len(), w.div_ceil(2), "quiet zone {q}");
            assert!(lines.iter().all(|l| l.len() == w), "quiet zone {q}");
        }
    }

    #[test]
    fn large_dimensions() {
        for q in 0..=4u8 {
            let n = QrCode::encode_text("abc", QrCodeEcc::Quartile)
                .unwrap()
                .size() as usize;
            let w = n + 2 * usize::from(q);
            let drawn = render("abc", &settings(Ecc::Quartile, q, Scale::Large)).unwrap();
            let lines = cells(&drawn);
            assert_eq!(lines.len(), w, "quiet zone {q}");
            assert!(lines.iter().all(|l| l.len() == 2 * w), "quiet zone {q}");
        }
    }

    #[test]
    fn every_line_is_colored_and_reset() {
        for scale in [Scale::Compact, Scale::Large] {
            let drawn = render("x", &settings(Ecc::Low, 1, scale)).unwrap();
            for line in drawn.split('\n') {
                assert!(line.starts_with("\x1b[30;107m"), "{line:?}");
                assert!(line.ends_with("\x1b[0m"), "{line:?}");
            }
            assert!(!drawn.ends_with('\n'));
        }
    }

    #[test]
    fn deeplink_fits_80_columns_at_defaults() {
        let drawn = render(DEEPLINK, &defaults()).unwrap();
        assert_eq!(DEEPLINK.len(), 336);
        for line in cells(&drawn) {
            assert!(line.len() <= 80, "{} columns", line.len());
        }
    }

    #[test]
    fn ecc_setting_changes_the_code() {
        let low = render(DEEPLINK, &settings(Ecc::Low, 2, Scale::Compact)).unwrap();
        let high = render(DEEPLINK, &settings(Ecc::High, 2, Scale::Compact)).unwrap();
        assert_ne!(low, high);
        assert!(cells(&high)[0].len() > cells(&low)[0].len());
    }

    #[test]
    fn too_long_is_malformed() {
        let text = "x".repeat(3000);
        assert_eq!(
            render(&text, &settings(Ecc::High, 2, Scale::Compact)),
            Err(Denial::Malformed("link too long for a QR code"))
        );
    }
}
