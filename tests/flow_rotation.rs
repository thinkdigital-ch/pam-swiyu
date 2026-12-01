//! User Story 4: rotating the binding key. New enrollments use the active key; a binding made
//! with an older key works while that key is listed, and fails once it is removed.

#![allow(clippy::expect_used, reason = "test code")]

mod support;

use pam_swiyu::auth;
use pam_swiyu::enroll::{self, Args};
use pam_swiyu::log::Denial;
use std::io::Cursor;
use support::{BIRTH, FAMILY, GIVEN, ID, KEY_K1, KEY_K2, Reply, Setup, StandIn, USER};

fn standin() -> StandIn {
    StandIn::start(
        Reply::started(),
        vec![Reply::success_with(GIVEN, FAMILY, BIRTH)],
    )
}

/// Logs in as [`USER`] whose gecos "other" subfield holds `stored`.
fn login(setup: &Setup, stored: &str) -> Result<auth::Granted, Denial> {
    let gecos = format!("Alice,,,,{stored}");
    auth::run(
        &setup.config(),
        setup.owner(),
        USER,
        |_| Some(gecos.clone()),
        |_, _| true,
        |_, _| {},
    )
}

#[test]
fn enrollment_uses_the_active_key() {
    let s = standin();
    let setup = Setup::new(&s.verifier_url(), "poll_interval = 1");
    setup.keys("k2", &[("k1", KEY_K1), ("k2", KEY_K2)]);
    let args = Args {
        config: setup.config(),
        write: false,
        user: USER.into(),
    };
    let value = enroll::run(
        &args,
        setup.owner(),
        &mut Vec::new(),
        &mut Cursor::new(b"\n".to_vec()),
        |_, _| {},
    )
    .expect("enrolled");
    assert!(value.starts_with("swiyu2.k2."), "{value}");
    assert_eq!(
        value,
        support::value(USER, "k2", &KEY_K2, GIVEN, FAMILY, BIRTH)
    );
}

#[test]
fn binding_with_an_older_listed_key_still_grants() {
    let s = standin();
    let setup = Setup::new(&s.verifier_url(), "poll_interval = 1");
    setup.keys("k2", &[("k1", KEY_K1), ("k2", KEY_K2)]);
    let old = support::value(USER, "k1", &KEY_K1, GIVEN, FAMILY, BIRTH);
    let granted = login(&setup, &old).expect("granted");
    assert_eq!(granted.id, ID);
}

#[test]
fn binding_with_a_removed_key_is_denied() {
    let s = standin();
    let setup = Setup::new(&s.verifier_url(), "poll_interval = 1");
    setup.keys("k2", &[("k2", KEY_K2)]);
    let old = support::value(USER, "k1", &KEY_K1, GIVEN, FAMILY, BIRTH);
    assert_eq!(
        login(&setup, &old).map(|g| g.id),
        Err(Denial::UnknownKey {
            id: ID.into(),
            kid: "k1".into()
        })
    );
}
