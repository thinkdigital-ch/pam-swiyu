//! User Story 1 (T010): the presented claims, read from the verifier's success answer and
//! normalized before hashing (FR-002, FR-003), through `auth::run` against the stand-in.

#![allow(clippy::expect_used, clippy::panic, reason = "test code")]

mod support;

use pam_swiyu::auth;
use pam_swiyu::log::Denial;
use support::{BIRTH, FAMILY, GIVEN, ID, KEY_K1, Reply, Setup, StandIn, USER, value};

/// Logs in as [`USER`], bound to ([`GIVEN`], [`FAMILY`], [`BIRTH`]) under `k1`, with the
/// stand-in answering `success` to the poll.
fn login(success: Reply) -> Result<auth::Granted, Denial> {
    let s = StandIn::start(Reply::started(), vec![success]);
    let setup = Setup::new(&s.verifier_url(), "poll_interval = 1");
    let gecos = format!(
        "Alice,,,,{}",
        value(USER, "k1", &KEY_K1, GIVEN, FAMILY, BIRTH)
    );
    let mut lines = Vec::new();
    let r = auth::run(
        &setup.config(),
        setup.owner(),
        USER,
        |_| Some(gecos.clone()),
        |_, _| true,
        |_, m| lines.push(m.to_string()),
    );
    if let Err(d) = &r {
        lines.push(d.message());
    }
    for l in &lines {
        for f in [GIVEN, FAMILY, BIRTH, "1990-13-01", "Bob"] {
            assert!(!l.contains(f), "line leaks {f:?}: {l}");
        }
    }
    r
}

/// A success answer whose `credential_subject_data` is `data`.
fn success_data(data: serde_json::Value) -> Reply {
    let body = serde_json::json!({
        "id": ID,
        "state": "SUCCESS",
        "wallet_response": { "credential_subject_data": data }
    });
    Reply::json(200, &body.to_string())
}

fn assert_claims(r: Result<auth::Granted, Denial>, what: &str) {
    match r {
        Err(Denial::Claims { id, .. }) => assert_eq!(id, ID, "{what}"),
        other => panic!("{what}: expected Claims, got {:?}", other.map(|g| g.id)),
    }
}

#[test]
fn unicode_form_spaces_and_case_grant_against_one_value() {
    // NFD spellings of ë and ü, extra and odd whitespace, mixed case.
    let given_nfd = "Zoe\u{0308}";
    let family_nfd = "Mu\u{0308}ller-Lu\u{0308}denscheidt";
    let variants = [
        (GIVEN.to_string(), FAMILY.to_string()),
        (given_nfd.to_string(), family_nfd.to_string()),
        ("  zoË\t".to_string(), " MÜLLER-lüdenscheidt  ".to_string()),
        (format!("\u{00a0}{given_nfd} "), family_nfd.to_uppercase()),
    ];
    for (g, f) in variants {
        let r = login(Reply::success_with(&g, &f, BIRTH));
        assert!(r.is_ok(), "{g:?} {f:?}: {:?}", r.err());
    }
}

#[test]
fn inner_whitespace_runs_collapse() {
    // A two-part given name bound with one space grants when presented with a run of spaces.
    let s = StandIn::start(
        Reply::started(),
        vec![Reply::success_with("Anna  \t Maria", FAMILY, BIRTH)],
    );
    let setup = Setup::new(&s.verifier_url(), "poll_interval = 1");
    let gecos = format!(
        ",,,,{}",
        value(USER, "k1", &KEY_K1, "anna maria", FAMILY, BIRTH)
    );
    let r = auth::run(
        &setup.config(),
        setup.owner(),
        USER,
        |_| Some(gecos.clone()),
        |_, _| true,
        |_, _| {},
    );
    assert!(r.is_ok(), "{:?}", r.err());
}

#[test]
fn missing_claim_is_claims() {
    for missing in ["given_name", "family_name", "birth_date"] {
        let mut subject = serde_json::json!({
            "given_name": GIVEN, "family_name": FAMILY, "birth_date": BIRTH
        });
        subject
            .as_object_mut()
            .expect("object")
            .remove(missing)
            .expect("present");
        assert_claims(
            login(success_data(serde_json::json!({ "login": [subject] }))),
            missing,
        );
    }
}

#[test]
fn no_claims_at_all_is_claims() {
    assert_claims(login(Reply::state("SUCCESS")), "plain SUCCESS");
    assert_claims(
        login(success_data(serde_json::json!({}))),
        "empty subject data",
    );
}

#[test]
fn non_string_claim_is_claims() {
    for (name, v) in [
        ("given_name", serde_json::json!(42)),
        ("family_name", serde_json::json!(["Müller"])),
        ("birth_date", serde_json::json!(null)),
    ] {
        let mut subject = serde_json::json!({
            "given_name": GIVEN, "family_name": FAMILY, "birth_date": BIRTH
        });
        subject[name] = v;
        assert_claims(
            login(success_data(serde_json::json!({ "login": [subject] }))),
            name,
        );
    }
}

#[test]
fn two_credentials_are_claims() {
    let subject = serde_json::json!({
        "given_name": GIVEN, "family_name": FAMILY, "birth_date": BIRTH
    });
    assert_claims(
        login(success_data(
            serde_json::json!({ "login": [subject.clone(), subject.clone()] }),
        )),
        "two in one list",
    );
    assert_claims(
        login(success_data(
            serde_json::json!({ "login": [subject.clone()], "other": [subject] }),
        )),
        "two credential ids",
    );
}

#[test]
fn invalid_birth_date_is_claims() {
    for b in ["1990-13-01", "1990-02-30", "01.04.1990", "1990-4-1", ""] {
        assert_claims(login(Reply::success_with(GIVEN, FAMILY, b)), b);
    }
}

#[test]
fn empty_name_is_claims() {
    assert_claims(
        login(Reply::success_with("  ", FAMILY, BIRTH)),
        "blank given",
    );
    assert_claims(login(Reply::success_with(GIVEN, "", BIRTH)), "empty family");
}
