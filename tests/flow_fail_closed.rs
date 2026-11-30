//! User Story 2: every problem ends in a denial (FR-004, FR-009, FR-010, FR-015, SC-002,
//! SC-003). Drives `auth::run` against the stand-in verifier as [`support::USER`], whose gecos
//! field holds no binding value. Every config here carries an access token, and every denial
//! message is checked for it.

#![allow(clippy::expect_used, clippy::panic, reason = "test code")]

mod support;

use pam_swiyu::auth;
use pam_swiyu::log::{Denial, Level};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::time::{Duration, Instant};
use support::{BIRTH, Cert, FAMILY, GIVEN, ID, Reply, Setup, StandIn, USER};

/// The gecos field of [`USER`]: a full name and no binding value.
fn unbound_gecos(_user: &str) -> Option<String> {
    Some("Alice Example,,,".to_string())
}

const TOKEN: &str = "s3cr3t-T0KEN";

fn with_token(extra: &str) -> String {
    format!("access_token = \"{TOKEN}\"\npoll_interval = 1\n{extra}")
}

/// Runs the flow, answering the prompt with `answer`, and checks FR-015 on the result and on
/// every log line.
fn run_at(config: &Path, owner: u32, answer: bool) -> Denial {
    let mut logs: Vec<(Level, String)> = Vec::new();
    let denial = match auth::run(
        config,
        owner,
        USER,
        unbound_gecos,
        |_, _| answer,
        |l, m| logs.push((l, m.to_string())),
    ) {
        Ok(g) => panic!("granted verification {}", g.id),
        Err(d) => d,
    };
    assert!(!denial.message().contains(TOKEN), "{denial:?}");
    for (_, m) in &logs {
        assert!(!m.contains(TOKEN), "log line leaks the token: {m}");
    }
    denial
}

fn run(setup: &Setup) -> Denial {
    run_at(&setup.config(), setup.owner(), true)
}

fn flow(start: Reply, polls: Vec<Reply>) -> (StandIn, Denial) {
    let s = StandIn::start(start, polls);
    let setup = Setup::new(&s.verifier_url(), &with_token(""));
    let d = run(&setup);
    (s, d)
}

#[test]
fn unreachable_verifier_denies() {
    let setup = Setup::new(
        &format!("{}/management", support::closed_origin()),
        &with_token(""),
    );
    assert!(matches!(run(&setup), Denial::Connect { .. }));
}

#[test]
fn untrusted_certificate_denies_before_any_request() {
    let s = StandIn::with(
        Cert::Rogue,
        Reply::started(),
        vec![Reply::state("SUCCESS")],
        Duration::ZERO,
    );
    let setup = Setup::new(&s.verifier_url(), &with_token(""));
    assert!(matches!(run(&setup), Denial::Connect { .. }));
    assert!(
        s.requests().is_empty(),
        "a request reached an untrusted server"
    );
}

#[test]
fn timeout_denies_within_timeout_plus_one_interval() {
    let s = StandIn::start(Reply::started(), vec![Reply::state("PENDING")]);
    let setup = Setup::new(&s.verifier_url(), &with_token("timeout = 10"));
    let begun = Instant::now();
    let d = run(&setup);
    let took = begun.elapsed();
    assert!(
        matches!(&d, Denial::Timeout { id, .. } if id == ID),
        "{d:?}"
    );
    // SC-003: timeout (10 s) plus one poll interval (1 s), plus slack for the machine.
    assert!(took <= Duration::from_millis(11_500), "took {took:?}");
    assert!(took >= Duration::from_secs(10), "gave up early: {took:?}");
}

#[test]
fn enter_after_the_deadline_denies_without_polling() {
    let s = StandIn::start(Reply::started(), vec![Reply::state("SUCCESS")]);
    let setup = Setup::new(&s.verifier_url(), &with_token("timeout = 10"));
    let d = auth::run(
        &setup.config(),
        setup.owner(),
        USER,
        unbound_gecos,
        |_, _| {
            std::thread::sleep(Duration::from_millis(10_200));
            true
        },
        |_, _| {},
    )
    .err();
    assert!(matches!(d, Some(Denial::Timeout { .. })), "{d:?}");
    assert_eq!(s.polls(), 0);
}

#[test]
fn missing_config_denies() {
    let setup = Setup::new("https://127.0.0.1:9/management", "");
    let d = run_at(&setup.path("absent.conf"), setup.owner(), true);
    assert!(matches!(d, Denial::Config { .. }));
}

#[test]
fn unparsable_config_denies() {
    let setup = Setup::new("https://127.0.0.1:9/management", "");
    setup.write(
        "pam_swiyu.conf",
        &format!("access_token = \"{TOKEN}\nverifier_url ="),
    );
    assert!(matches!(run(&setup), Denial::Config { .. }));
}

#[test]
fn group_readable_config_denies() {
    let setup = Setup::new("https://127.0.0.1:9/management", &with_token(""));
    fs::set_permissions(setup.config(), fs::Permissions::from_mode(0o640)).expect("chmod");
    assert!(matches!(run(&setup), Denial::Config { .. }));
}

#[test]
fn config_of_another_owner_denies() {
    let setup = Setup::new("https://127.0.0.1:9/management", &with_token(""));
    let d = run_at(&setup.config(), setup.owner().wrapping_add(1), true);
    assert!(matches!(d, Denial::Config { .. }));
}

#[test]
fn start_answer_without_id_denies() {
    let start = Reply::json(200, r#"{"state":"PENDING","verification_deeplink":"x"}"#);
    let (_, d) = flow(start, vec![Reply::state("SUCCESS")]);
    assert!(matches!(d, Denial::Malformed(_)), "{d:?}");
}

#[test]
fn start_answer_with_unsafe_id_denies() {
    let start = Reply::json(
        200,
        r#"{"id":"../../admin","state":"PENDING","verification_deeplink":"x"}"#,
    );
    let (s, d) = flow(start, vec![Reply::state("SUCCESS")]);
    assert!(matches!(d, Denial::Malformed(_)), "{d:?}");
    assert_eq!(s.polls(), 0);
}

#[test]
fn poll_answer_without_state_denies() {
    let (_, d) = flow(Reply::started(), vec![Reply::json(200, "{}")]);
    assert!(matches!(d, Denial::Malformed(_)), "{d:?}");
}

#[test]
fn poll_answer_that_is_not_json_denies() {
    let (_, d) = flow(Reply::started(), vec![Reply::json(200, "not json")]);
    assert!(matches!(d, Denial::Malformed(_)), "{d:?}");
}

#[test]
fn unknown_state_denies() {
    let (_, d) = flow(Reply::started(), vec![Reply::state("WEIRD")]);
    assert!(matches!(d, Denial::Malformed(_)), "{d:?}");
}

#[test]
fn http_errors_deny() {
    let (_, d) = flow(Reply::json(401, "{}"), vec![Reply::state("SUCCESS")]);
    assert_eq!(
        d,
        Denial::Http {
            call: "start",
            status: 401
        }
    );
    let (_, d) = flow(Reply::started(), vec![Reply::json(500, "{}")]);
    assert_eq!(
        d,
        Denial::Http {
            call: "poll",
            status: 500
        }
    );
}

#[test]
fn oversized_answer_denies() {
    let big = format!(
        r#"{{"id":"{ID}","state":"PENDING","pad":"{}"}}"#,
        "x".repeat(70_000)
    );
    let (_, d) = flow(Reply::started(), vec![Reply::json(200, &big)]);
    assert!(matches!(d, Denial::Malformed(_)), "{d:?}");
}

#[test]
fn failed_conversation_denies_without_polling() {
    let s = StandIn::start(Reply::started(), vec![Reply::state("SUCCESS")]);
    let setup = Setup::new(&s.verifier_url(), &with_token(""));
    let d = run_at(&setup.config(), setup.owner(), false);
    assert!(matches!(d, Denial::NoConversation(_)), "{d:?}");
    assert_eq!(s.polls(), 0);
}

#[test]
fn rejected_verification_denies() {
    let (_, d) = flow(
        Reply::started(),
        vec![Reply::state("PENDING"), Reply::state("FAILED")],
    );
    assert_eq!(d, Denial::Rejected { id: ID.into() });
}

#[test]
fn verified_success_without_binding_is_unbound() {
    let (_, d) = flow(
        Reply::started(),
        vec![Reply::success_with(GIVEN, FAMILY, BIRTH)],
    );
    assert_eq!(d, Denial::Unbound { id: ID.into() });
}

#[test]
fn invalid_user_denies_before_any_request() {
    let s = StandIn::start(
        Reply::started(),
        vec![Reply::success_with(GIVEN, FAMILY, BIRTH)],
    );
    let setup = Setup::new(&s.verifier_url(), &with_token(""));
    for user in ["", "a:b", "a,b", "a\nb", "a\0b", &"a".repeat(257)] {
        let mut prompted = false;
        let r = auth::run(
            &setup.config(),
            setup.owner(),
            user,
            unbound_gecos,
            |_, _| {
                prompted = true;
                true
            },
            |_, _| {},
        );
        assert!(
            matches!(r, Err(Denial::NoUser(_))),
            "{user:?}: {:?}",
            r.err()
        );
        assert!(!prompted, "{user:?}: a QR code was shown");
    }
    assert!(s.requests().is_empty(), "{:?}", s.requests());
}

#[test]
fn invalid_user_denies_before_reading_the_config() {
    let setup = Setup::new("https://127.0.0.1:9/management", "");
    let r = auth::run(
        &setup.path("absent.conf"),
        setup.owner(),
        "a:b",
        unbound_gecos,
        |_, _| true,
        |_, _| {},
    );
    assert!(matches!(r, Err(Denial::NoUser(_))), "{:?}", r.err());
}

#[test]
fn deadline_during_a_slow_poll_is_a_timeout() {
    // FR-013: the deadline passing while a request is in flight is a timeout (warning), not a
    // connection failure (error).
    let s = StandIn::with(
        Cert::Trusted,
        Reply::started(),
        vec![Reply::state("PENDING")],
        Duration::from_secs(4),
    );
    let setup = Setup::new(&s.verifier_url(), &with_token("timeout = 10"));
    let begun = Instant::now();
    let d = run(&setup);
    assert!(
        matches!(&d, Denial::Timeout { id, .. } if id == ID),
        "{d:?}"
    );
    assert_eq!(d.level(), Level::Warning);
    assert!(begun.elapsed() <= Duration::from_millis(11_500));
}
