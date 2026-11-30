//! One authentication attempt: start a verification, show its QR code, poll for the result.
//!
//! The attempt never grants access: until account binding exists, even a verified
//! presentation ends in [`Denial::VerifiedButUnbound`] (FR-012).

use crate::log::{Denial, Level};
use crate::verifier::{Client, State};
use crate::{config, qr};
use std::path::Path;
use std::time::Instant;

/// The prompt shown under the QR code.
pub const PROMPT: &str = "Scan the QR code with your swiyu wallet, then press Enter: ";

/// Runs one authentication attempt and returns why it ends without access.
///
/// * `config_path`: the configuration file; it and the files it names must be owned by
///   `owner` (root, uid 0, in production).
/// * `prompt(qr, text)`: shows the drawn QR code and the prompt `text` to the user in one
///   conversation and waits for Enter. Returns false if that failed.
/// * `log(level, message)`: writes a log line (the start, and each poll when `debug` is set).
///
/// The timeout counts from just before the start request. Polling begins only after the
/// prompt returns, and the first poll happens at once.
pub fn run(
    config_path: &Path,
    owner: u32,
    mut prompt: impl FnMut(&str, &str) -> bool,
    mut log: impl FnMut(Level, &str),
) -> Denial {
    let cfg = match config::load(config_path, owner) {
        Ok(cfg) => cfg,
        Err(d) => return d,
    };
    let client = match Client::new(&cfg) {
        Ok(client) => client,
        Err(d) => return d,
    };
    let started = Instant::now();
    let deadline = started + cfg.timeout;

    let verification = match client.start(&cfg.query, deadline) {
        Ok(v) => v,
        Err(d) => return d,
    };
    let id = verification.id;
    log(Level::Info, &format!("verification {id} started"));

    let drawn = match qr::render(&verification.link, &cfg.qr) {
        Ok(drawn) => drawn,
        Err(d) => return d,
    };
    if !prompt(&drawn, PROMPT) {
        return Denial::NoConversation("the conversation failed or was aborted");
    }

    loop {
        let now = Instant::now();
        if now >= deadline {
            return Denial::Timeout {
                id,
                elapsed_secs: now.duration_since(started).as_secs(),
            };
        }
        let state = match client.poll(&id, deadline) {
            Ok(state) => state,
            // A request cut short by the deadline is a timeout, not a connection failure.
            Err(_) if Instant::now() >= deadline => {
                return Denial::Timeout {
                    id,
                    elapsed_secs: started.elapsed().as_secs(),
                };
            }
            Err(d) => return d,
        };
        if cfg.debug {
            log(
                Level::Debug,
                &format!("verification {id} polled: {state:?}"),
            );
        }
        match state {
            State::Success => return Denial::VerifiedButUnbound { id },
            State::Failed => return Denial::Rejected { id },
            State::Unknown => return Denial::Malformed("unknown verification state"),
            State::Pending => {
                let left = deadline.saturating_duration_since(Instant::now());
                std::thread::sleep(cfg.poll_interval.min(left));
            }
        }
    }
}
