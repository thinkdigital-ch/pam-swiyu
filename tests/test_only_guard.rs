//! The TEST-ONLY certificates in `tests/fixtures/test-only/` must never be trusted outside the
//! tests (constitution: committed test-only keys). This guards every file the package ships.

#![allow(clippy::expect_used, reason = "test code")]

use std::fs;
use std::path::Path;

fn root() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
}

/// The base64 body of a PEM file, without the BEGIN/END lines.
fn pem_body(name: &str) -> String {
    let pem = fs::read_to_string(root().join("tests/fixtures/test-only").join(name)).expect("pem");
    pem.lines().filter(|l| !l.starts_with("-----")).collect()
}

#[test]
fn shipped_files_never_reference_test_only_material() {
    let bodies = [
        pem_body("ca.pem"),
        pem_body("rogue-ca.pem"),
        pem_body("server.pem"),
    ];
    for shipped in fs::read_dir(root().join("config")).expect("config dir") {
        let path = shipped.expect("entry").path();
        let text = fs::read_to_string(&path).expect("read shipped file");
        let flat: String = text.split_whitespace().collect();
        assert!(
            !text.contains("test-only"),
            "{} references test-only",
            path.display()
        );
        assert!(
            !text.contains("tests/fixtures"),
            "{} references tests/fixtures",
            path.display()
        );
        for body in &bodies {
            assert!(
                !flat.contains(&body[..64]),
                "{} embeds a test certificate",
                path.display()
            );
        }
    }
}

#[test]
fn package_assets_never_include_test_fixtures() {
    let manifest = fs::read_to_string(root().join("Cargo.toml")).expect("Cargo.toml");
    let assets = manifest.split("assets = [").nth(1).expect("deb assets");
    let assets = assets.split("\n]").next().unwrap_or_default();
    assert!(!assets.contains("tests/"), "a deb asset comes from tests/");
}
