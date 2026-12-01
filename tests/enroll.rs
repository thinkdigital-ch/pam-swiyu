//! User Story 2: enrolling an account with `swiyu-enroll` (FR-009, FR-010, FR-011). Drives
//! `pam_swiyu::enroll` against the stand-in verifier, a scratch account file and a fake `usermod`.

#![allow(clippy::expect_used, reason = "test code")]

mod support;

use pam_swiyu::auth::PROMPT;
use pam_swiyu::enroll::{self, Args};
use pam_swiyu::log::{Denial, Level};
use std::fs;
use std::io::Cursor;
use std::os::unix::fs::PermissionsExt;
use support::{BIRTH, FAMILY, GIVEN, ID, KEY_K1, Reply, Setup, StandIn, USER};

fn args(setup: &Setup) -> Args {
    Args {
        config: setup.config(),
        write: false,
        user: USER.into(),
    }
}

/// Runs an enrollment against `polls`, pressing Enter (`input`), and returns the result and
/// everything shown to the administrator.
fn enroll_with(polls: Vec<Reply>, extra: &str, input: &str) -> (Result<String, Denial>, String) {
    let s = StandIn::start(Reply::started(), polls);
    let setup = Setup::new(&s.verifier_url(), &format!("poll_interval = 1\n{extra}"));
    let mut out = Vec::new();
    let mut logs: Vec<(Level, String)> = Vec::new();
    let r = enroll::run(
        &args(&setup),
        setup.owner(),
        &mut out,
        &mut Cursor::new(input.as_bytes().to_vec()),
        |l, m| logs.push((l, m.to_string())),
    );
    (r, String::from_utf8(out).expect("utf-8"))
}

#[test]
fn verified_credential_prints_the_value_made_with_the_active_key() {
    let (r, shown) = enroll_with(vec![Reply::success_with(GIVEN, FAMILY, BIRTH)], "", "\n");
    let want = support::value(USER, "k1", &KEY_K1, GIVEN, FAMILY, BIRTH);
    assert_eq!(r, Ok(want));
    assert!(shown.contains(PROMPT), "{shown:?}");
    assert!(
        shown.contains('\u{2580}') || shown.contains('\u{2588}'),
        "no QR code shown"
    );
}

#[test]
fn failed_verification_prints_nothing() {
    let (r, _) = enroll_with(vec![Reply::state("FAILED")], "", "\n");
    assert_eq!(r, Err(Denial::Rejected { id: ID.into() }));
}

#[test]
fn success_without_claims_prints_nothing() {
    let (r, _) = enroll_with(vec![Reply::state("SUCCESS")], "", "\n");
    assert!(matches!(r, Err(Denial::Claims { .. })), "{r:?}");
}

#[test]
fn invalid_claims_print_nothing() {
    // Spec 006 FR-005: a requested claim that is empty or missing gives no value.
    let (r, _) = enroll_with(vec![Reply::success_with(GIVEN, " ", BIRTH)], "", "\n");
    assert!(matches!(r, Err(Denial::Claims { .. })), "{r:?}");
    let (r, _) = enroll_with(
        vec![Reply::success_subject(
            serde_json::json!({"given_name": GIVEN, "family_name": FAMILY}),
        )],
        "",
        "\n",
    );
    assert_eq!(
        r,
        Err(Denial::Claims {
            id: ID.into(),
            reason: "claim birth_date is missing".into()
        })
    );
}

#[test]
fn enroll_under_a_custom_claim_set_gives_a_value_login_accepts() {
    // Spec 006 FR-004, SC-001: enroll and login derive the same claim set from one query.
    let subject = serde_json::json!({
        "given_name": GIVEN, "family_name": FAMILY, "birth_date": BIRTH,
        "document_number": "X1234567"
    });
    let query = support::query_for(&["document_number", "given_name", "family_name"]);
    let s = StandIn::start(
        Reply::started(),
        vec![Reply::success_subject(subject.clone())],
    );
    let setup = Setup::new(&s.verifier_url(), "poll_interval = 1");
    setup.write("query.json", &query);
    let value = enroll::run(
        &args(&setup),
        setup.owner(),
        &mut Vec::new(),
        &mut Cursor::new(b"\n".to_vec()),
        |_, _| {},
    )
    .expect("enrolled");
    assert!(value.starts_with("swiyu2.k1."), "{value}");
    // It is not the value for the default claim set.
    assert_ne!(
        value,
        support::value(USER, "k1", &KEY_K1, GIVEN, FAMILY, BIRTH)
    );
    let gecos = format!(",,,,{value}");
    let r = pam_swiyu::auth::run(
        &setup.config(),
        setup.owner(),
        USER,
        |_| Some(gecos.clone()),
        |_, _| true,
        |_, _| {},
    );
    assert_eq!(r.map(|g| g.id), Ok(ID.to_string()));
}

#[test]
fn timeout_prints_nothing() {
    let (r, _) = enroll_with(vec![Reply::state("PENDING")], "timeout = 10", "\n");
    assert!(matches!(r, Err(Denial::Timeout { .. })), "{r:?}");
}

#[test]
fn no_enter_prints_nothing() {
    let (r, _) = enroll_with(vec![Reply::success_with(GIVEN, FAMILY, BIRTH)], "", "");
    assert!(matches!(r, Err(Denial::NoConversation(_))), "{r:?}");
}

#[test]
fn invalid_username_is_refused_before_any_request() {
    let s = StandIn::start(
        Reply::started(),
        vec![Reply::success_with(GIVEN, FAMILY, BIRTH)],
    );
    let setup = Setup::new(&s.verifier_url(), "");
    for user in ["", "a:b", "a,b", "a\nb"] {
        let a = Args {
            user: user.into(),
            ..args(&setup)
        };
        let r = enroll::run(
            &a,
            setup.owner(),
            &mut Vec::new(),
            &mut Cursor::new(b"\n".to_vec()),
            |_, _| {},
        );
        assert!(matches!(r, Err(Denial::NoUser(_))), "{user:?}: {r:?}");
    }
    assert!(s.requests().is_empty());
}

#[test]
fn command_line_is_parsed() {
    let p = |a: &[&str]| enroll::parse_args(a.iter().map(|s| s.to_string()));
    assert_eq!(
        p(&["alice"]),
        Ok(Args {
            config: "/etc/security/pam_swiyu.conf".into(),
            write: false,
            user: "alice".into()
        })
    );
    assert_eq!(
        p(&["--write", "--config", "/x.conf", "alice"]),
        Ok(Args {
            config: "/x.conf".into(),
            write: true,
            user: "alice".into()
        })
    );
    assert_eq!(p(&["--", "-alice"]).map(|a| a.user), Ok("-alice".into()));
    for bad in [
        &[][..],
        &["--write"],
        &["alice", "bob"],
        &["--config"],
        &["--config", "/a", "--config", "/b", "alice"],
        &["--force", "alice"],
        &["--", "a", "b"],
    ] {
        assert!(p(bad).is_err(), "{bad:?} accepted");
    }
}

/// A scratch account file and a fake usermod that records its arguments and environment.
struct Accounts {
    setup: Setup,
}

impl Accounts {
    fn new(usermod_exit: u8) -> Self {
        let setup = Setup::new("https://unused.example", "");
        setup.write(
            "passwd",
            "root:x:0:0:root:/root:/bin/bash\n\
             alice:x:1000:1000:Alice Anna Example-Longname,Room 42,+41 44 000 00 00,+41 79 000 00 00:/home/alice:/bin/bash\n\
             bob:x:1001:1001:Bob:/home/bob:/bin/sh\n\
             carol:x:1002:1002::/home/carol:/bin/sh\n\
             dave:x:1003:1003:Dave,1,2,3,swiyu1.old.x,more:/home/dave:/bin/sh\n",
        );
        let record = setup.path("usermod.args");
        let env = setup.path("usermod.env");
        setup.write(
            "usermod",
            &format!(
                "#!/bin/sh\nprintf '%s\\n' \"$@\" > '{}'\nenv > '{}'\nexit {usermod_exit}\n",
                record.display(),
                env.display()
            ),
        );
        fs::set_permissions(setup.path("usermod"), fs::Permissions::from_mode(0o700))
            .expect("chmod");
        Accounts { setup }
    }
    fn write(&self, user: &str, value: &str) -> Result<(), &'static str> {
        enroll::write_gecos(
            &self.setup.path("passwd"),
            &self.setup.path("usermod"),
            user,
            value,
        )
    }
    fn args(&self) -> Option<String> {
        fs::read_to_string(self.setup.path("usermod.args")).ok()
    }
}

fn a_value() -> String {
    support::value(USER, "k1", &KEY_K1, GIVEN, FAMILY, BIRTH)
}

#[test]
fn write_sets_the_fifth_subfield_and_keeps_the_others() {
    let v = a_value();
    for (user, gecos) in [
        // Longer than the 80 characters chfn accepts.
        (
            "alice",
            format!("Alice Anna Example-Longname,Room 42,+41 44 000 00 00,+41 79 000 00 00,{v}"),
        ),
        ("bob", format!("Bob,,,,{v}")),
        ("carol", format!(",,,,{v}")),
        ("dave", format!("Dave,1,2,3,{v}")),
    ] {
        let a = Accounts::new(0);
        assert_eq!(a.write(user, &v), Ok(()), "{user}");
        assert_eq!(
            a.args(),
            Some(format!("-c\n{gecos}\n--\n{user}\n")),
            "{user}"
        );
        let env = fs::read_to_string(a.setup.path("usermod.env")).expect("env");
        assert!(
            !env.contains("HOME="),
            "usermod must run with an empty environment: {env}"
        );
    }
}

#[test]
fn write_refuses_an_account_that_is_not_local() {
    let a = Accounts::new(0);
    for user in ["erin", "alic", "ali", "a:b"] {
        assert!(a.write(user, &a_value()).is_err(), "{user}");
    }
    assert_eq!(a.args(), None, "usermod must not run");
}

#[test]
fn write_refuses_a_value_that_is_not_a_binding() {
    let a = Accounts::new(0);
    for bad in ["", "swiyu1.k1.x", "x,y", "a:b"] {
        assert!(a.write("alice", bad).is_err(), "{bad:?}");
    }
    assert_eq!(a.args(), None, "usermod must not run");
}

#[test]
fn write_names_an_old_value_and_what_to_do() {
    // Spec 006 FR-009: a 0.3 value pasted into the write path is refused with a fix.
    let a = Accounts::new(0);
    assert_eq!(
        a.write(
            "alice",
            "swiyu1.k1.9oerXuesJRPAuC1V36ImYZkJfWSft8jShhPB9IuYWUk"
        ),
        Err("the value has the pam-swiyu 0.3 format (swiyu1); run swiyu-enroll again")
    );
    assert_eq!(a.args(), None, "usermod must not run");
}

#[test]
fn failing_usermod_is_an_error() {
    let a = Accounts::new(1);
    assert_eq!(a.write("alice", &a_value()), Err("usermod failed"));
}

/// FR-010 with the real `usermod` on a scratch account database (`usermod -P <dir>`): the value
/// lands in the fifth subfield of a gecos field longer than `chfn` allows, the other subfields
/// and accounts stay as they were, and the module reads it back. Needs root and `usermod`, so
/// it runs in CI's container and is skipped elsewhere.
#[test]
fn write_with_the_real_usermod() {
    let a = Accounts::new(0);
    let real = std::path::Path::new("/usr/sbin/usermod");
    if a.setup.owner() != 0 || !real.exists() {
        eprintln!("skipped: needs root and /usr/sbin/usermod");
        return;
    }
    let root = a.setup.path("root");
    fs::create_dir_all(root.join("etc")).expect("etc");
    let passwd = fs::read_to_string(a.setup.path("passwd")).expect("passwd");
    fs::write(root.join("etc/passwd"), &passwd).expect("write passwd");
    let names = ["root", "alice", "bob", "carol", "dave"];
    let lines = |f: &str| {
        names
            .iter()
            .map(|n| f.replace("{n}", n))
            .collect::<String>()
    };
    fs::write(root.join("etc/shadow"), lines("{n}:*:20000:0:99999:7:::\n")).expect("shadow");
    fs::write(root.join("etc/group"), lines("{n}:x:1:\n")).expect("group");
    fs::write(root.join("etc/gshadow"), lines("{n}:*::\n")).expect("gshadow");
    a.setup.write(
        "usermod-prefix",
        &format!(
            "#!/bin/sh\nexec /usr/sbin/usermod -P '{}' \"$@\"\n",
            root.display()
        ),
    );
    fs::set_permissions(
        a.setup.path("usermod-prefix"),
        fs::Permissions::from_mode(0o700),
    )
    .expect("chmod");

    let v = a_value();
    enroll::write_gecos(
        &a.setup.path("passwd"),
        &a.setup.path("usermod-prefix"),
        "alice",
        &v,
    )
    .expect("written");

    let after = fs::read_to_string(root.join("etc/passwd")).expect("read passwd");
    let gecos = |text: &str, user: &str| -> String {
        text.lines()
            .find(|l| l.starts_with(&format!("{user}:")))
            .and_then(|l| l.split(':').nth(4))
            .expect("account")
            .to_string()
    };
    let new = gecos(&after, "alice");
    assert_eq!(
        new,
        format!("Alice Anna Example-Longname,Room 42,+41 44 000 00 00,+41 79 000 00 00,{v}")
    );
    assert_eq!(pam_swiyu::binding::gecos_value(&new), Some(v.as_str()));
    for other in ["root", "bob", "carol", "dave"] {
        assert_eq!(
            gecos(&after, other),
            gecos(&passwd, other),
            "{other} changed"
        );
    }
}

#[test]
fn list_claim_prints_nothing() {
    // Spec 006 FR-005, FR-012: a requested claim that is a list gives no value.
    let (r, _) = enroll_with(
        vec![Reply::success_subject(serde_json::json!({
            "given_name": GIVEN, "family_name": [FAMILY], "birth_date": BIRTH
        }))],
        "",
        "\n",
    );
    assert_eq!(
        r,
        Err(Denial::Claims {
            id: ID.into(),
            reason: "claim family_name is a list or object; request a single field instead".into()
        })
    );
}

#[test]
fn unusable_query_prints_nothing_and_asks_nothing() {
    // Spec 006 FR-006: enroll refuses the same queries login refuses, before any request.
    let s = StandIn::start(
        Reply::started(),
        vec![Reply::success_with(GIVEN, FAMILY, BIRTH)],
    );
    let setup = Setup::new(&s.verifier_url(), "poll_interval = 1");
    setup.write(
        "query.json",
        r#"{"accepted_issuer_dids":["did:x"],"verification_purpose":{},"dcql_query":{"credentials":[{"id":"login","claims":[]}]}}"#,
    );
    let r = enroll::run(
        &args(&setup),
        setup.owner(),
        &mut Vec::new(),
        &mut Cursor::new(b"\n".to_vec()),
        |_, _| {},
    );
    assert!(
        matches!(&r, Err(Denial::Config { file, .. }) if file.ends_with("query.json")),
        "{r:?}"
    );
    assert!(s.requests().is_empty());
}
