//! User Story 1: the full flow through `auth::run` against the stand-in verifier: start, QR
//! prompt, poll, verified, and granted for a bound account (FR-001, FR-007, FR-009; feature
//! 003 T015).

mod support;

use pam_swiyu::auth::{self, PROMPT};
use pam_swiyu::log::{Denial, Level};
use support::{BIRTH, FAMILY, GIVEN, KEY_K1, Reply, Setup, StandIn, USER, value};

#[test]
fn pending_pending_success_grants_a_bound_account() {
    let standin = StandIn::start(
        Reply::started(),
        vec![
            Reply::state("PENDING"),
            Reply::state("PENDING"),
            Reply::success_with(GIVEN, FAMILY, BIRTH),
        ],
    );
    let setup = Setup::new(&standin.verifier_url(), "poll_interval = 1");

    let mut prompts = Vec::new();
    let mut logs = Vec::new();
    let gecos = format!(
        "Alice Example,,,,{}",
        value(USER, "k1", &KEY_K1, GIVEN, FAMILY, BIRTH)
    );
    let mut looked_up = Vec::new();
    let result = auth::run(
        &setup.config(),
        setup.owner(),
        USER,
        |user| {
            looked_up.push(user.to_string());
            Some(gecos.clone())
        },
        |qr: &str, text: &str| {
            prompts.push((qr.to_string(), text.to_string(), standin.polls()));
            true
        },
        |level: Level, msg: &str| logs.push((level, msg.to_string())),
    );

    assert_eq!(
        result.map(|g| g.id),
        Ok::<_, Denial>(support::ID.to_string())
    );
    assert_eq!(looked_up, vec![USER.to_string()]);

    // FR-001: exactly one start request, to {verifier_url}/api/verifications.
    let requests = standin.requests();
    let posts: Vec<_> = requests.iter().filter(|r| r.method == "POST").collect();
    assert_eq!(posts.len(), 1, "{requests:?}");
    assert_eq!(posts[0].path, "/management/api/verifications");

    // FR-007, FR-009: one prompt call with the drawn QR and the prompt text, before any poll.
    assert_eq!(prompts.len(), 1);
    let (qr, text, polls_before) = &prompts[0];
    assert!(
        qr.starts_with("\x1b[97;40m\n"),
        "QR is not drawn with ANSI colors"
    );
    assert_eq!(text, PROMPT);
    assert_eq!(*polls_before, 0, "polled before the prompt returned");

    // Pending, pending, success: three polls, each to the verification's path.
    assert_eq!(standin.polls(), 3);
    for get in requests.iter().filter(|r| r.method == "GET") {
        assert_eq!(
            get.path,
            format!("/management/api/verifications/{}", support::ID)
        );
    }

    // The start is logged at info level.
    assert!(
        logs.iter()
            .any(|(l, m)| *l == Level::Info && m.contains("started") && m.contains(support::ID)),
        "{logs:?}"
    );
}
