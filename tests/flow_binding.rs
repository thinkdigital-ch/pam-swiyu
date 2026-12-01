//! User Story 1 (T009): the binding check after a verified presentation, through `auth::run`
//! against the stand-in verifier (FR-004 to FR-007, SC-004).
//!
//! Spec 006 User Story 3 (T017): a binding value made by pam-swiyu 0.3 is refused with its
//! own reason (FR-009).

#![allow(clippy::expect_used, reason = "test code")]

mod support;

use pam_swiyu::auth::{self, Granted};
use pam_swiyu::log::{Denial, Level};
use support::{BIRTH, FAMILY, GIVEN, ID, KEY_K1, KEY_K2, Reply, Setup, StandIn, USER, value};

/// Key ids and keys for [`Setup::keys`].
type KeyList<'a> = &'a [(&'a str, [u8; 32])];

/// Outcome of one login, with the log lines and the denial message (if any).
struct Outcome {
    result: Result<Granted, Denial>,
    lines: Vec<String>,
    gecos_asked: Vec<String>,
}

/// Logs in as `user` with the stand-in presenting `presented`, the account's gecos field
/// being `gecos`, and the key file set by `keys` (if given).
fn login(
    user: &str,
    presented: (&str, &str, &str),
    gecos: Option<&str>,
    keys: Option<(&str, KeyList)>,
) -> Outcome {
    let s = StandIn::start(
        Reply::started(),
        vec![Reply::success_with(presented.0, presented.1, presented.2)],
    );
    let setup = Setup::new(&s.verifier_url(), "poll_interval = 1\ndebug = true");
    if let Some((active, list)) = keys {
        setup.keys(active, list);
    }
    let mut logs: Vec<(Level, String)> = Vec::new();
    let mut asked = Vec::new();
    let result = auth::run(
        &setup.config(),
        setup.owner(),
        user,
        |u| {
            asked.push(u.to_string());
            gecos.map(str::to_string)
        },
        |_, _| true,
        |l, m| logs.push((l, m.to_string())),
    );
    let mut lines: Vec<String> = logs.into_iter().map(|(_, m)| m).collect();
    if let Err(d) = &result {
        lines.push(d.message());
        lines.push(format!("{d:?}"));
    }
    Outcome {
        result,
        lines,
        gecos_asked: asked,
    }
}

fn gecos_with(v: &str) -> String {
    format!("Alice,Room 1,555,556,{v}")
}

fn bound() -> String {
    gecos_with(&value(USER, "k1", &KEY_K1, GIVEN, FAMILY, BIRTH))
}

/// SC-004: no line holds a name, birth date, key or hash, in raw or normalized form.
fn assert_no_personal_data(o: &Outcome, stored: &str) {
    let hash = stored.rsplit('.').next().unwrap_or(stored);
    let forbidden = [
        GIVEN,
        FAMILY,
        BIRTH,
        "zoë",
        "müller-lüdenscheidt",
        "Zoe",
        "Muller",
        "1990",
        hash,
    ];
    for line in &o.lines {
        for f in forbidden {
            assert!(
                !line.to_lowercase().contains(&f.to_lowercase()),
                "line leaks {f:?}: {line}"
            );
        }
    }
}

#[test]
fn matching_value_grants() {
    let o = login(USER, (GIVEN, FAMILY, BIRTH), Some(&bound()), None);
    let granted = o.result.as_ref().expect("granted");
    assert_eq!(granted.id, ID);
    assert_eq!(o.gecos_asked, vec![USER.to_string()]);
    assert_no_personal_data(&o, &bound());
}

#[test]
fn equivalent_spelling_grants() {
    let o = login(
        USER,
        ("  ZOË ", "müller-LÜDENSCHEIDT", BIRTH),
        Some(&bound()),
        None,
    );
    assert!(o.result.is_ok(), "{:?}", o.result.clone().err());
}

#[test]
fn value_for_another_person_is_mismatch() {
    let other = gecos_with(&value(USER, "k1", &KEY_K1, "Bob", FAMILY, BIRTH));
    let o = login(USER, (GIVEN, FAMILY, BIRTH), Some(&other), None);
    assert_eq!(
        o.result.clone().err(),
        Some(Denial::Mismatch { id: ID.into() })
    );
    assert_no_personal_data(&o, &other);
}

#[test]
fn other_birth_date_is_mismatch() {
    let o = login(USER, (GIVEN, FAMILY, "1990-04-02"), Some(&bound()), None);
    assert_eq!(
        o.result.clone().err(),
        Some(Denial::Mismatch { id: ID.into() })
    );
}

#[test]
fn same_claims_under_another_username_is_mismatch() {
    // The value was made for alice; bob presents alice's credential and stores alice's value.
    let o = login("bob", (GIVEN, FAMILY, BIRTH), Some(&bound()), None);
    assert_eq!(
        o.result.clone().err(),
        Some(Denial::Mismatch { id: ID.into() })
    );
    assert_eq!(o.gecos_asked, vec!["bob".to_string()]);
}

#[test]
fn no_fifth_subfield_is_unbound() {
    for gecos in ["", "Alice", "Alice,Room 1,555,556", "Alice,Room 1,555,556,"] {
        let o = login(USER, (GIVEN, FAMILY, BIRTH), Some(gecos), None);
        assert_eq!(
            o.result.clone().err(),
            Some(Denial::Unbound { id: ID.into() }),
            "{gecos:?}"
        );
    }
}

#[test]
fn missing_account_is_no_user() {
    let o = login(USER, (GIVEN, FAMILY, BIRTH), None, None);
    assert!(
        matches!(o.result, Err(Denial::NoUser(_))),
        "{:?}",
        o.result.clone().err()
    );
}

#[test]
fn malformed_value_is_bad_binding() {
    let good = value(USER, "k1", &KEY_K1, GIVEN, FAMILY, BIRTH);
    let bad = [
        "garbage".to_string(),
        good.replacen("swiyu2", "swiyu3", 1),
        format!("{good}x"),
        format!("{good}.extra"),
        good.replacen(".k1.", ".k 1.", 1),
    ];
    for v in bad {
        let gecos = gecos_with(&v);
        let o = login(USER, (GIVEN, FAMILY, BIRTH), Some(&gecos), None);
        assert_eq!(
            o.result.clone().err(),
            Some(Denial::BadBinding { id: ID.into() }),
            "{v}"
        );
        assert_no_personal_data(&o, &good);
    }
}

#[test]
fn kid_not_in_key_file_is_unknown_key() {
    let gecos = gecos_with(&value(USER, "k2", &KEY_K2, GIVEN, FAMILY, BIRTH));
    let o = login(USER, (GIVEN, FAMILY, BIRTH), Some(&gecos), None);
    assert_eq!(
        o.result.clone().err(),
        Some(Denial::UnknownKey {
            id: ID.into(),
            kid: "k2".into()
        })
    );
}

#[test]
fn older_listed_key_still_grants() {
    // Acceptance scenario 4: bound with k1, the active key is now k2, k1 is still listed.
    let keys: &[(&str, [u8; 32])] = &[("k1", KEY_K1), ("k2", KEY_K2)];
    let o = login(
        USER,
        (GIVEN, FAMILY, BIRTH),
        Some(&bound()),
        Some(("k2", keys)),
    );
    assert!(o.result.is_ok(), "{:?}", o.result.clone().err());
}

#[test]
fn same_kid_with_another_key_is_mismatch() {
    let keys: &[(&str, [u8; 32])] = &[("k1", KEY_K2)];
    let o = login(
        USER,
        (GIVEN, FAMILY, BIRTH),
        Some(&bound()),
        Some(("k1", keys)),
    );
    assert_eq!(
        o.result.clone().err(),
        Some(Denial::Mismatch { id: ID.into() })
    );
}

/// The value pam-swiyu 0.3 made for [`USER`] = ([`GIVEN`], [`FAMILY`], [`BIRTH`]) with `k1` =
/// [`KEY_K1`]: the fixed test vector of 0.3's binding module, `swiyu1` prefix.
const VALUE_0_3: &str = "swiyu1.k1.9oerXuesJRPAuC1V36ImYZkJfWSft8jShhPB9IuYWUk";

#[test]
fn binding_from_0_3_is_refused_as_old() {
    // Spec 006 FR-009, US3 scenario 1: denied, and the log says why.
    let o = login(
        USER,
        (GIVEN, FAMILY, BIRTH),
        Some(&gecos_with(VALUE_0_3)),
        None,
    );
    assert_eq!(o.result, Err(Denial::OldBinding { id: ID.into() }));
    assert!(
        o.lines
            .iter()
            .any(|l| l.contains("from pam-swiyu 0.3") && l.contains("enroll the account again")),
        "{:?}",
        o.lines
    );
    assert_no_personal_data(&o, VALUE_0_3);
}

#[test]
fn any_swiyu1_value_is_old_not_malformed() {
    // A 0.3 value is never parsed further, so even a broken one reads as the old format.
    for v in [
        "swiyu1.k1.x",
        "swiyu1.unknown-key.9oerXuesJRPAuC1V36ImYZkJfWSft8jShhPB9IuYWUk",
    ] {
        let o = login(USER, (GIVEN, FAMILY, BIRTH), Some(&gecos_with(v)), None);
        assert_eq!(o.result, Err(Denial::OldBinding { id: ID.into() }), "{v}");
    }
}

#[test]
fn enrolling_again_after_0_3_grants() {
    // Spec 006 US3 scenario 2: the value enrollment now makes is accepted.
    let new = value(USER, "k1", &KEY_K1, GIVEN, FAMILY, BIRTH);
    assert!(new.starts_with("swiyu2.k1."), "{new}");
    let o = login(USER, (GIVEN, FAMILY, BIRTH), Some(&gecos_with(&new)), None);
    assert_eq!(o.result.map(|g| g.id), Ok(ID.to_string()));
}
