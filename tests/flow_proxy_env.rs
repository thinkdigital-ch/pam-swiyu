//! FR-011: environment variables never configure the module. Proxy variables point at a dead
//! address here; the flow must still reach the stand-in verifier directly.
//!
//! This binary holds a single test, because changing the environment is only safe while no
//! other thread reads it.

#![allow(clippy::expect_used, reason = "test code")]

mod support;

use pam_swiyu::auth;
use pam_swiyu::log::Denial;
use support::{ID, Reply, Setup, StandIn};

#[test]
fn proxy_variables_are_ignored() {
    // SAFETY: the only test in this binary, and set before any thread of ours starts.
    unsafe {
        for var in [
            "HTTPS_PROXY",
            "https_proxy",
            "HTTP_PROXY",
            "http_proxy",
            "ALL_PROXY",
            "all_proxy",
        ] {
            std::env::set_var(var, "http://127.0.0.1:9");
        }
        std::env::remove_var("NO_PROXY");
        std::env::remove_var("no_proxy");
    }
    let s = StandIn::start(Reply::started(), vec![Reply::state("SUCCESS")]);
    let setup = Setup::new(&s.verifier_url(), "poll_interval = 1");
    let d = auth::run(&setup.config(), setup.owner(), |_, _| true, |_, _| {});
    assert_eq!(d, Denial::VerifiedButUnbound { id: ID.into() });
}
