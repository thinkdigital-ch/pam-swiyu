//! Spec 006 User Story 2 (T016): changing the claims the query requests never lets a binding
//! made under another claim set through (FR-008). Drives `swiyu-enroll` and `auth::run`
//! against the stand-in verifier.

#![allow(clippy::expect_used, reason = "test code")]

mod support;

use pam_swiyu::auth;
use pam_swiyu::enroll::{self, Args};
use pam_swiyu::log::Denial;
use std::io::Cursor;
use support::{ID, Reply, Setup, StandIn, USER, query_for};

/// The person every verification below presents.
fn subject() -> serde_json::Value {
    serde_json::json!({
        "given_name": "Zoë",
        "family_name": "Müller",
        "birth_date": "1990-04-01",
        "document_number": "X1234567"
    })
}

/// A setup against a stand-in that presents [`subject`] to every poll, with the query
/// requesting `paths`.
fn setup(paths: &[&str]) -> (StandIn, Setup) {
    let s = StandIn::start(Reply::started(), vec![Reply::success_subject(subject())]);
    let setup = Setup::new(&s.verifier_url(), "poll_interval = 1");
    setup.write("query.json", &query_for(paths));
    (s, setup)
}

/// Enrolls [`USER`] under the setup's current query.
fn enroll(setup: &Setup) -> String {
    let args = Args {
        config: setup.config(),
        write: false,
        user: USER.into(),
    };
    enroll::run(
        &args,
        setup.owner(),
        &mut Vec::new(),
        &mut Cursor::new(b"\n".to_vec()),
        |_, _| {},
    )
    .expect("enrolled")
}

/// Logs in as [`USER`] with `value` in the gecos field, under the setup's current query.
fn login(setup: &Setup, value: &str) -> Result<auth::Granted, Denial> {
    let gecos = format!(",,,,{value}");
    auth::run(
        &setup.config(),
        setup.owner(),
        USER,
        |_| Some(gecos.clone()),
        |_, _| true,
        |_, _| {},
    )
}

const THREE: [&str; 3] = ["given_name", "family_name", "birth_date"];
const TWO: [&str; 2] = ["given_name", "family_name"];

#[test]
fn fewer_claims_after_enrollment_deny() {
    // US2 scenario 1: enrolled under three claims, the query now requests two of them.
    let (_s, setup) = setup(&THREE);
    let value = enroll(&setup);
    assert!(login(&setup, &value).is_ok(), "grants before the change");
    setup.write("query.json", &query_for(&TWO));
    assert_eq!(
        login(&setup, &value),
        Err(Denial::Mismatch { id: ID.into() })
    );
}

#[test]
fn more_claims_after_enrollment_deny() {
    let (_s, setup) = setup(&TWO);
    let value = enroll(&setup);
    setup.write("query.json", &query_for(&THREE));
    assert_eq!(
        login(&setup, &value),
        Err(Denial::Mismatch { id: ID.into() })
    );
}

#[test]
fn a_swapped_claim_after_enrollment_denies() {
    // Same number of claims, one replaced: the document number instead of the birth date.
    let (_s, setup) = setup(&THREE);
    let value = enroll(&setup);
    setup.write(
        "query.json",
        &query_for(&["given_name", "family_name", "document_number"]),
    );
    assert_eq!(
        login(&setup, &value),
        Err(Denial::Mismatch { id: ID.into() })
    );
}

#[test]
fn enrolling_again_under_the_new_query_grants() {
    let (_s, setup) = setup(&THREE);
    let old = enroll(&setup);
    setup.write("query.json", &query_for(&TWO));
    let new = enroll(&setup);
    assert_ne!(old, new);
    assert_eq!(login(&setup, &new).map(|g| g.id), Ok(ID.to_string()));
}
