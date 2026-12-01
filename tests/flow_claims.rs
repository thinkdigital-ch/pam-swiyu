//! The presented claims, read from the verifier's success answer and normalized before
//! hashing, through `auth::run` against the stand-in: spec 003 User Story 1 (T010) and spec 006
//! User Story 1 (T013), the claims the query requests.

#![allow(clippy::expect_used, clippy::panic, reason = "test code")]

mod support;

use pam_swiyu::auth;
use pam_swiyu::log::Denial;
use support::{
    BIRTH, FAMILY, GIVEN, ID, KEY_K1, Reply, Setup, StandIn, USER, query_for, value, value_of,
};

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
fn list_object_or_null_claim_is_claims() {
    // Spec 006 FR-005, FR-012: a list or object cannot be bound, and null counts as missing.
    for (name, v) in [
        ("given_name", serde_json::json!({"first": "Zoë"})),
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
fn empty_name_is_claims() {
    assert_claims(
        login(Reply::success_with("  ", FAMILY, BIRTH)),
        "blank given",
    );
    assert_claims(login(Reply::success_with(GIVEN, "", BIRTH)), "empty family");
}

/// Logs in as [`USER`] with the query requesting `paths`, the stand-in presenting `subject`,
/// and the account bound to `bound` (dotted path, value) under `k1`. Returns the result and
/// every log line, the denial included.
fn login_requesting(
    paths: &[&str],
    subject: serde_json::Value,
    bound: &[(&str, serde_json::Value)],
) -> (Result<auth::Granted, Denial>, Vec<String>) {
    let s = StandIn::start(Reply::started(), vec![Reply::success_subject(subject)]);
    let setup = Setup::new(&s.verifier_url(), "poll_interval = 1");
    setup.write("query.json", &query_for(paths));
    let gecos = format!(",,,,{}", value_of(USER, "k1", &KEY_K1, bound));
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
    (r, lines)
}

/// A credential with more claims than any query below requests.
fn rich_subject() -> serde_json::Value {
    serde_json::json!({
        "given_name": GIVEN,
        "family_name": FAMILY,
        "birth_date": BIRTH,
        "document_number": "X1234567",
        "address": {"locality": "Bern", "street": "Bundesgasse 1"},
        "personal_number": 4711,
        "age_over_18": true,
        "nationalities": ["CH"]
    })
}

const CUSTOM: [&str; 3] = ["given_name", "family_name", "document_number"];

fn custom_binding() -> Vec<(&'static str, serde_json::Value)> {
    vec![
        ("given_name", serde_json::json!(GIVEN)),
        ("family_name", serde_json::json!(FAMILY)),
        ("document_number", serde_json::json!("X1234567")),
    ]
}

#[test]
fn custom_claim_set_grants_the_bound_person() {
    // Spec 006 FR-001, FR-004: the hash covers exactly the claims the query requests.
    let (r, _) = login_requesting(&CUSTOM, rich_subject(), &custom_binding());
    assert!(r.is_ok(), "{:?}", r.err());
}

#[test]
fn custom_claim_set_denies_a_difference_in_any_requested_claim() {
    // Spec 006 US1 scenario 2.
    for (name, other) in [
        ("given_name", "Anna"),
        ("family_name", "Meier"),
        ("document_number", "X7654321"),
    ] {
        let mut subject = rich_subject();
        subject[name] = serde_json::json!(other);
        let (r, _) = login_requesting(&CUSTOM, subject, &custom_binding());
        assert_eq!(r, Err(Denial::Mismatch { id: ID.into() }), "{name}");
    }
}

#[test]
fn claims_the_query_does_not_request_are_ignored() {
    // A change in the birth date, which this query does not request, still grants.
    let mut subject = rich_subject();
    subject["birth_date"] = serde_json::json!("2001-01-01");
    let (r, _) = login_requesting(&CUSTOM, subject, &custom_binding());
    assert!(r.is_ok(), "{:?}", r.err());
}

#[test]
fn query_order_does_not_matter() {
    // Spec 006 FR-003, US1 scenario 4: bound under one order, presented under the reverse.
    let reversed = ["document_number", "family_name", "given_name"];
    let (r, _) = login_requesting(&reversed, rich_subject(), &custom_binding());
    assert!(r.is_ok(), "{:?}", r.err());
}

#[test]
fn custom_claims_are_normalized() {
    // Spec 006 FR-007: case and whitespace differences in any text claim still grant.
    let mut subject = rich_subject();
    subject["document_number"] = serde_json::json!("  x1234567 ");
    subject["given_name"] = serde_json::json!("ZOË");
    let (r, _) = login_requesting(&CUSTOM, subject, &custom_binding());
    assert!(r.is_ok(), "{:?}", r.err());
}

#[test]
fn nested_number_and_boolean_claims_bind() {
    // Spec 006 FR-012: nested paths, numbers and true/false values can be bound.
    let paths = ["address.locality", "personal_number", "age_over_18"];
    let bound = [
        ("address.locality", serde_json::json!("Bern")),
        ("personal_number", serde_json::json!(4711)),
        ("age_over_18", serde_json::json!(true)),
    ];
    let (r, _) = login_requesting(&paths, rich_subject(), &bound);
    assert!(r.is_ok(), "{:?}", r.err());
    // A number is not the same as its text.
    let mut subject = rich_subject();
    subject["personal_number"] = serde_json::json!("4711");
    let (r, _) = login_requesting(&paths, subject, &bound);
    assert_eq!(r, Err(Denial::Mismatch { id: ID.into() }));
    // A decimal binds by its exact text, and a neighbouring decimal does not match it.
    let decimal = [("personal_number", serde_json::json!(4711.5))];
    let mut subject = rich_subject();
    subject["personal_number"] = serde_json::json!(4711.5);
    let (r, _) = login_requesting(&["personal_number"], subject.clone(), &decimal);
    assert!(r.is_ok(), "{:?}", r.err());
    subject["personal_number"] = serde_json::json!(4711.25);
    let (r, _) = login_requesting(&["personal_number"], subject, &decimal);
    assert_eq!(r, Err(Denial::Mismatch { id: ID.into() }));
}

#[test]
fn unusable_requested_claims_name_the_path_never_the_value() {
    // Spec 006 FR-005, FR-010, FR-012.
    for (path, reason) in [
        ("document_number", "claim document_number is missing"),
        ("address.zip", "claim address.zip is missing"),
        (
            "nationalities",
            "claim nationalities is a list or object; request a single field instead",
        ),
        (
            "address",
            "claim address is a list or object; request a single field instead",
        ),
    ] {
        let mut subject = rich_subject();
        if path == "document_number" {
            subject.as_object_mut().expect("object").remove(path);
        }
        let (r, lines) = login_requesting(
            &["given_name", path],
            subject,
            &[("given_name", serde_json::json!(GIVEN))],
        );
        assert_eq!(
            r,
            Err(Denial::Claims {
                id: ID.into(),
                reason: reason.into()
            }),
            "{path}"
        );
        for l in &lines {
            for v in [GIVEN, "X1234567", "Bern", "Bundesgasse", "CH", "4711"] {
                assert!(!l.contains(v), "line leaks {v:?}: {l}");
            }
        }
    }
}
