//! User Story 3: each setting changes behavior as the spec says (FR-002, FR-003, FR-005,
//! FR-008, FR-014). Drives `auth::run` against the stand-in verifier.
//!
//! Feature 003 (T011): `binding_source` and `keys_file`, and the checks on the key file
//! (FR-001, FR-008, FR-012).
//!
//! Feature 006 (T015): queries whose claim set cannot be bound (FR-006, SC-004).

#![allow(clippy::expect_used, reason = "test code")]

mod support;

use pam_swiyu::auth;
use pam_swiyu::log::{Denial, Level};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use support::{
    BIRTH, FAMILY, GIVEN, ID, KEY_K1, KEY_K2, QUERY, Recorded, Reply, Setup, StandIn, USER, value,
};

struct Outcome {
    result: Result<auth::Granted, Denial>,
    requests: Vec<Recorded>,
    qr: String,
    logs: Vec<(Level, String)>,
}

/// The gecos field of [`USER`], bound to the presented person under `k1`.
fn bound_gecos() -> String {
    format!(
        "Alice,,,,{}",
        value(USER, "k1", &KEY_K1, GIVEN, FAMILY, BIRTH)
    )
}

/// Runs a flow that polls Pending, then Success (with the bound person's claims), with
/// `extra` config lines and `base` as the path of the verifier URL.
fn outcome(base: &str, extra: &str) -> Outcome {
    outcome_with(base, extra, |_| {})
}

/// Like [`outcome`], with `prepare` run on the setup before the login.
fn outcome_with(base: &str, extra: &str, prepare: impl FnOnce(&Setup)) -> Outcome {
    let s = StandIn::start(
        Reply::started(),
        vec![
            Reply::state("PENDING"),
            Reply::success_with(GIVEN, FAMILY, BIRTH),
        ],
    );
    let setup = Setup::new(
        &format!("{}{base}", s.origin),
        &format!("poll_interval = 1\n{extra}"),
    );
    prepare(&setup);
    let mut qr = String::new();
    let mut logs = Vec::new();
    let result = auth::run(
        &setup.config(),
        setup.owner(),
        USER,
        |_| Some(bound_gecos()),
        |code, _| {
            qr = code.to_string();
            true
        },
        |l, m| logs.push((l, m.to_string())),
    );
    Outcome {
        result,
        requests: s.requests(),
        qr,
        logs,
    }
}

#[test]
fn access_token_is_sent_on_every_call_when_set() {
    let o = outcome("/management", "access_token = \"tok-123\"");
    assert_eq!(o.result.as_ref().map(|g| g.id.as_str()), Ok(ID));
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

// --- Feature 003: binding settings and the key file -----------------------------------------

/// Asserts a config denial before any request reached the verifier.
fn assert_config_denial(o: &Outcome, what: &str) {
    assert!(
        matches!(o.result, Err(Denial::Config { .. })),
        "{what}: {:?}",
        o.result.as_ref().err()
    );
    assert!(o.requests.is_empty(), "{what}: {:?}", o.requests);
    assert!(o.qr.is_empty(), "{what}: a QR code was shown");
}

#[test]
fn binding_source_gecos_grants() {
    let o = outcome("/management", "binding_source = \"gecos\"");
    assert_eq!(o.result.as_ref().map(|g| g.id.as_str()), Ok(ID));
}

#[test]
fn other_binding_sources_deny_before_any_request() {
    for source in ["ldap", "file"] {
        let o = outcome("/management", &format!("binding_source = \"{source}\""));
        assert_config_denial(&o, source);
    }
}

#[test]
fn keys_file_names_the_key_file_used() {
    // FR-012: the config names the test key file; a key file elsewhere with another key for
    // k1 is what the check uses, so the k1 binding no longer matches.
    let o = outcome_with("/management", "", |setup| {
        let text = fs::read_to_string(setup.config()).expect("config");
        let other = setup.path("other-keys.toml");
        setup.write(
            "pam_swiyu.conf",
            &text.replace(
                &setup.keys_file().display().to_string(),
                &other.display().to_string(),
            ),
        );
        setup.keys("k1", &[("k1", KEY_K2)]);
        fs::rename(setup.keys_file(), &other).expect("move");
        setup.keys("k1", &[("k1", KEY_K1)]);
    });
    assert_eq!(o.result.err(), Some(Denial::Mismatch { id: ID.into() }));
}

#[test]
fn missing_key_file_denies_before_any_request() {
    let o = outcome_with("/management", "", |setup| {
        fs::remove_file(setup.keys_file()).expect("remove");
    });
    assert_config_denial(&o, "missing key file");
}

#[test]
fn group_readable_key_file_denies_before_any_request() {
    for mode in [0o640, 0o604, 0o660] {
        let o = outcome_with("/management", "", |setup| {
            fs::set_permissions(setup.keys_file(), fs::Permissions::from_mode(mode))
                .expect("chmod");
        });
        assert_config_denial(&o, &format!("mode {mode:o}"));
    }
}

#[test]
fn key_file_of_another_owner_denies_before_any_request() {
    // Changing the owner needs root (the container and CI run as root).
    let probe = Setup::new("https://127.0.0.1:9/management", "");
    if probe.owner() != 0 {
        eprintln!("skipped: needs root to change the key file's owner");
        return;
    }
    let o = outcome_with("/management", "", |setup| {
        std::os::unix::fs::chown(setup.keys_file(), Some(1), None).expect("chown");
    });
    assert_config_denial(&o, "owner 1");
}

#[test]
fn unparsable_key_file_denies_before_any_request() {
    let o = outcome_with("/management", "", |setup| {
        setup.write("keys.toml", "active = \"k1\"\n[keys]\nk1 = \"short\"\n");
    });
    assert_config_denial(&o, "bad key");
}

// --- Feature 006: the claim set the query requests -------------------------------------------

#[test]
fn unusable_claim_sets_deny_before_any_request() {
    // Spec 006 FR-006, SC-004: each query denies every login with a reason naming the query
    // file, before the verifier is asked anything.
    let base =
        r#"{"accepted_issuer_dids":["did:x"],"verification_purpose":{"scope":"s"},"dcql_query":"#;
    let one = r#"{"id":"login","claims":[{"path":["given_name"]}]}"#;
    for (what, dcql) in [
        (
            "no claims",
            r#"{"credentials":[{"id":"login","claims":[]}]}"#.to_string(),
        ),
        (
            "duplicate path",
            r#"{"credentials":[{"id":"login","claims":[{"path":["a"]},{"path":["a"]}]}]}"#
                .to_string(),
        ),
        (
            "two credentials",
            format!(r#"{{"credentials":[{one},{one}]}}"#),
        ),
        (
            "claim_sets",
            r#"{"credentials":[{"id":"login","claims":[{"path":["a"]}],"claim_sets":[["a"]]}]}"#
                .to_string(),
        ),
        (
            "credential_sets",
            format!(r#"{{"credentials":[{one}],"credential_sets":[{{"options":[["login"]]}}]}}"#),
        ),
        (
            "index step",
            r#"{"credentials":[{"id":"login","claims":[{"path":["nationalities",0]}]}]}"#
                .to_string(),
        ),
    ] {
        let o = outcome_with("/management", "", |setup| {
            setup.write("query.json", &format!("{base}{dcql}}}"));
        });
        assert_config_denial(&o, what);
        match &o.result {
            Err(Denial::Config { file, .. }) => assert!(file.ends_with("query.json"), "{what}"),
            other => panic!("{what}: {other:?}"),
        }
    }
}

#[test]
fn shipped_default_query_still_grants() {
    // QUERY requests the same three claims as config/query.example.json.
    let o = outcome_with("/management", "", |setup| setup.write("query.json", QUERY));
    assert_eq!(o.result.as_ref().map(|g| g.id.as_str()), Ok(ID));
}
