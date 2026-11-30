//! User Story 3: each setting changes behavior as the spec says (FR-002, FR-003, FR-005,
//! FR-008, FR-014). Drives `auth::run` against the stand-in verifier.

#![allow(clippy::expect_used, reason = "test code")]

mod support;

use pam_swiyu::auth;
use pam_swiyu::log::{Denial, Level};
use support::{ID, QUERY, Recorded, Reply, Setup, StandIn};

struct Outcome {
    denial: Denial,
    requests: Vec<Recorded>,
    qr: String,
    logs: Vec<(Level, String)>,
}

/// Runs a flow that polls Pending, then Success, with `extra` config lines and `base` as the
/// path of the verifier URL.
fn outcome(base: &str, extra: &str) -> Outcome {
    let s = StandIn::start(
        Reply::started(),
        vec![Reply::state("PENDING"), Reply::state("SUCCESS")],
    );
    let setup = Setup::new(
        &format!("{}{base}", s.origin),
        &format!("poll_interval = 1\n{extra}"),
    );
    let mut qr = String::new();
    let mut logs = Vec::new();
    let denial = auth::run(
        &setup.config(),
        setup.owner(),
        |code, _| {
            qr = code.to_string();
            true
        },
        |l, m| logs.push((l, m.to_string())),
    );
    Outcome {
        denial,
        requests: s.requests(),
        qr,
        logs,
    }
}

#[test]
fn access_token_is_sent_on_every_call_when_set() {
    let o = outcome("/management", "access_token = \"tok-123\"");
    assert_eq!(o.denial, Denial::VerifiedButUnbound { id: ID.into() });
    assert_eq!(o.requests.len(), 3);
    for r in &o.requests {
        assert_eq!(
            r.header("authorization"),
            Some("Bearer tok-123"),
            "{} {}",
            r.method,
            r.path
        );
    }
}

#[test]
fn no_token_is_sent_when_unset() {
    let o = outcome("/management", "");
    assert_eq!(o.requests.len(), 3);
    for r in &o.requests {
        assert_eq!(r.header("authorization"), None, "{} {}", r.method, r.path);
    }
}

#[test]
fn start_body_is_the_query_file_unchanged() {
    let o = outcome("/management", "");
    let start = &o.requests[0];
    assert_eq!(start.method, "POST");
    assert_eq!(start.body, QUERY.as_bytes());
    assert_eq!(start.header("content-type"), Some("application/json"));
}

#[test]
fn verifier_url_sets_host_and_path() {
    let o = outcome("/other/base/", "");
    assert_eq!(o.requests[0].path, "/other/base/api/verifications");
    assert_eq!(
        o.requests[1].path,
        format!("/other/base/api/verifications/{ID}")
    );
}

#[test]
fn qr_settings_change_the_drawn_code() {
    let small = outcome("/management", "");
    let large = outcome(
        "/management",
        "qr_scale = \"large\"\nqr_ecc = \"high\"\nqr_quiet_zone = 4",
    );
    // The first and last lines only set and reset the colors; the rows of the code are between.
    let width = |qr: &str| qr.lines().nth(1).map_or(0, |l| l.chars().count());
    let height = |qr: &str| qr.lines().count();
    assert!(width(&large.qr) > width(&small.qr));
    assert!(height(&large.qr) > height(&small.qr));
    // FR-008 defaults: the real 336-character deeplink fits in 80 columns, with room for a
    // client's prefix such as PuTTY's "| ", even when the client shows the color codes as text.
    let widest = small
        .qr
        .lines()
        .map(|l| l.replace('\x1b', "").chars().count())
        .max()
        .unwrap_or(0);
    assert!(widest <= 78, "default QR is {widest} columns");
}

#[test]
fn qr_colors_false_sends_no_escape_codes() {
    let on = outcome("/management", "");
    let off = outcome("/management", "qr_colors = false");
    assert!(on.qr.starts_with("\x1b[97;40m\n"));
    assert!(!off.qr.contains('\x1b'), "{:?}", off.qr);
    assert_eq!(off.qr.lines().count() + 2, on.qr.lines().count());
}

#[test]
fn debug_logs_every_poll() {
    let on = outcome("/management", "debug = true");
    let debug_lines = |o: &Outcome| o.logs.iter().filter(|(l, _)| *l == Level::Debug).count();
    assert_eq!(debug_lines(&on), 2);
    assert!(
        on.logs
            .iter()
            .any(|(l, m)| *l == Level::Info && m.contains(ID))
    );
}

#[test]
fn debug_is_off_by_default() {
    let off = outcome("/management", "");
    assert_eq!(
        off.logs.iter().filter(|(l, _)| *l == Level::Debug).count(),
        0
    );
}
