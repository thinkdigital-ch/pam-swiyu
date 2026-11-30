//! Draws a verification link as a QR code for a text terminal (research R5).
//!
//! The code is encoded with `qrcodegen` and drawn with block characters, which mark the light
//! modules (the quiet zone too). A line before the code sets bright white on black, and a line
//! after it resets the colors, so the code is right on any terminal theme. A client that drops
//! the escape character, such as PuTTY, shows the blocks in its own text color: on the usual
//! dark background the code is still right, and the leftover color text stays on its own lines
//! instead of shifting the rows. With `qr_colors = false` the color lines are left out: the
//! code is then right on dark themes only.

use crate::config::{Ecc, QrSettings, Scale};
use crate::log::Denial;
use qrcodegen::{QrCode, QrCodeEcc};

/// ANSI SGR on its own line before the code: bright white foreground on black background.
pub const COLORS_ON: &str = "\x1b[97;40m";
/// ANSI SGR on its own line after the code: reset all attributes.
pub const COLORS_OFF: &str = "\x1b[0m";

/// Draws `text` as a QR code with the given settings.
///
/// Returns the lines joined with `\n` (no trailing newline): [`COLORS_ON`], the rows of the
/// code, [`COLORS_OFF`]; only the rows when `s.colors` is false. A text too long for a QR code at the chosen error correction level is
/// [`Denial::Malformed`].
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
    // get_module answers false (dark = false) outside the code, which draws the quiet zone.
    let light = |x: i32, y: i32| !code.get_module(x, y);

    let mut lines = Vec::new();
    if s.colors {
        lines.push(COLORS_ON.to_string());
    }
    match s.scale {
        Scale::Compact => {
            for y in (first..end).step_by(2) {
                lines.push(
                    (first..end)
                        .map(|x| match (light(x, y), light(x, y + 1)) {
                            (true, true) => '█',
                            (true, false) => '▀',
                            (false, true) => '▄',
                            (false, false) => ' ',
                        })
                        .collect(),
                );
            }
        }
        Scale::Large => {
            for y in first..end {
                lines.push(
                    (first..end)
                        .map(|x| if light(x, y) { "██" } else { "  " })
                        .collect(),
                );
            }
        }
    }
    if s.colors {
        lines.push(COLORS_OFF.to_string());
    }
    Ok(lines.join("\n"))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A deeplink with the shape and 336-character length of a real one, with a neutral host (copied from
    /// `tests/support`).
    const DEEPLINK: &str = "swiyu-verify-sandbox://?client_id=decentralized_identifier%3Adid%3Awebvh%3AQmQTi2NWzSV6aLEF97u6otJYaKX1ppxWwWMjUHJ7S7vg46%3Aidentifier-reg.trust-infra.swiyu-int.admin.ch%3Aapi%3Av1%3Adid%3A3b69a21c-0ee7-4613-af45-440bfa9fcf60&request_uri=https%3A%2F%2Flogin.example%2Foid4vp%2Fapi%2Frequest-object%2F5107b8dc-0483-40b7-a4e6-542f495421f5";

    fn settings(ecc: Ecc, quiet_zone: u8, scale: Scale) -> QrSettings {
        QrSettings {
            ecc,
            quiet_zone,
            scale,
            colors: true,
        }
    }

    fn defaults() -> QrSettings {
        settings(Ecc::Low, 2, Scale::Compact)
    }

    /// The cells of each row of the code, without the color lines around it.
    fn cells(drawn: &str) -> Vec<Vec<char>> {
        let lines: Vec<&str> = drawn.split('\n').collect();
        assert_eq!(lines.first(), Some(&COLORS_ON), "first line");
        assert_eq!(lines.last(), Some(&COLORS_OFF), "last line");
        lines[1..lines.len() - 1]
            .iter()
            .map(|l| l.chars().collect())
            .collect()
    }

    /// Turns a drawing back into a module matrix (true = dark), quiet zone included. Block
    /// characters are the light modules.
    fn decode(drawn: &str, scale: Scale) -> Vec<Vec<bool>> {
        let mut rows = Vec::new();
        for line in cells(drawn) {
            match scale {
                Scale::Compact => {
                    let mut top = Vec::new();
                    let mut bottom = Vec::new();
                    for c in line {
                        let (t, b) = match c {
                            '█' => (false, false),
                            '▀' => (false, true),
                            '▄' => (true, false),
                            ' ' => (true, true),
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
                            ['█', '█'] => false,
                            [' ', ' '] => true,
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
    fn colors_are_set_once_on_their_own_lines() {
        for scale in [Scale::Compact, Scale::Large] {
            let drawn = render("x", &settings(Ecc::Low, 1, scale)).unwrap();
            let lines: Vec<&str> = drawn.split('\n').collect();
            assert_eq!(lines[0], "\x1b[97;40m");
            assert_eq!(lines[lines.len() - 1], "\x1b[0m");
            for row in &lines[1..lines.len() - 1] {
                assert!(!row.contains('\x1b'), "{row:?}");
            }
            assert!(!drawn.ends_with('\n'));
        }
    }

    #[test]
    fn without_colors_the_code_is_right_on_a_dark_background() {
        // A client that strips the escape character (PuTTY) shows the blocks in its light
        // text color on a dark background: blocks must be the light modules, so the quiet
        // zone is solid blocks and the finder pattern's dark border is blank.
        for scale in [Scale::Compact, Scale::Large] {
            let drawn = render(DEEPLINK, &settings(Ecc::Low, 2, scale)).unwrap();
            let rows = cells(&drawn);
            assert!(rows[0].iter().all(|c| *c == '█'), "quiet zone row");
            let border = if scale == Scale::Compact { 2 } else { 4 };
            assert!(
                rows[1..rows.len() - 1]
                    .iter()
                    .all(|r| r[..border].iter().all(|c| *c == '█'))
            );
            let corner = match scale {
                Scale::Compact => rows[1][2],
                Scale::Large => rows[2][4],
            };
            assert_eq!(corner, ' ', "finder pattern corner is dark");
        }
    }

    #[test]
    fn without_the_colors_setting_only_the_rows_are_drawn() {
        for scale in [Scale::Compact, Scale::Large] {
            let on = settings(Ecc::Low, 2, scale);
            let off = QrSettings {
                colors: false,
                ..on
            };
            let with = render(DEEPLINK, &on).unwrap();
            let without = render(DEEPLINK, &off).unwrap();
            assert!(!without.contains('\x1b'), "{without:?}");
            let rows: Vec<&str> = with.split('\n').collect();
            assert_eq!(without, rows[1..rows.len() - 1].join("\n"));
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
