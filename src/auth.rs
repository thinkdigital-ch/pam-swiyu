//! One authentication attempt: start a verification, show its QR code, poll for the result,
//! then check the presented person against the account's binding value.
//!
//! Access is granted only when the verifier reports a success, the claims the query requests
//! are present and normalize, the account's gecos field holds a well-formed binding value
//! whose key id is in the key file, and the hash computed for this username and these claims
//! equals the stored hash (compared in constant time, FR-007). Every other outcome is a
//! [`Denial`]. No log line or denial holds a claim value, key or hash.

use crate::binding::Claims;
use crate::binding::{self, Value};
use crate::log::{Denial, Level};
use crate::verifier::{Client, State, parse_claims};
use crate::{config, keys, qr};
use std::path::Path;
use std::time::Instant;

/// The prompt shown under the QR code.
pub const PROMPT: &str = "Scan the QR code with your swiyu wallet, then press Enter: ";

/// Longest username accepted, in bytes (research R6).
pub const MAX_USER: usize = 256;

/// A granted login.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Granted {
    /// The verification id.
    pub id: String,
}

/// True for a username the module can bind (research R6): 1 to [`MAX_USER`] bytes, with no
/// NUL, `:`, `,` or newline.
pub fn valid_user(user: &str) -> bool {
    (1..=MAX_USER).contains(&user.len())
        && !user.bytes().any(|b| matches!(b, 0 | b':' | b',' | b'\n'))
}

/// Runs one verification: start it, show its QR code, poll until a final state, and on
/// success return the verification id and the presented claims.
///
/// * `prompt(qr, text)`: shows the drawn QR code and the prompt `text` to the user in one
///   conversation and waits for Enter. Returns false if that failed.
/// * `log(level, message)`: writes a log line (the start, and each poll's state when `debug`
///   is set; never the claims).
///
/// The timeout counts from just before the start request. Polling begins only after the
/// prompt returns, and the first poll happens at once. A success answer without usable
/// claims is [`Denial::Claims`].
pub fn verify(
    cfg: &config::Config,
    mut prompt: impl FnMut(&str, &str) -> bool,
    mut log: impl FnMut(Level, &str),
) -> Result<(String, Claims), Denial> {
    let client = Client::new(cfg)?;
    let started = Instant::now();
    let deadline = started + cfg.timeout;

    let verification = client.start(&cfg.query, deadline)?;
    let id = verification.id;
    log(Level::Info, &format!("verification {id} started"));

    let drawn = qr::render(&verification.link, &cfg.qr)?;
    if !prompt(&drawn, PROMPT) {
        return Err(Denial::NoConversation(
            "the conversation failed or was aborted",
        ));
    }

    loop {
        let now = Instant::now();
        if now >= deadline {
            return Err(Denial::Timeout {
                id,
                elapsed_secs: now.duration_since(started).as_secs(),
            });
        }
        let (state, body) = match client.poll(&id, deadline) {
            Ok(answer) => answer,
            // A request cut short by the deadline is a timeout, not a connection failure.
            Err(_) if Instant::now() >= deadline => {
                return Err(Denial::Timeout {
                    id,
                    elapsed_secs: started.elapsed().as_secs(),
                });
            }
            Err(d) => return Err(d),
        };
        if cfg.debug {
            log(
                Level::Debug,
                &format!("verification {id} polled: {state:?}"),
            );
        }
        match state {
            State::Success => {
                return match parse_claims(&body, &cfg.claims) {
                    Ok(claims) => Ok((id, claims)),
                    Err(reason) => Err(Denial::Claims { id, reason }),
                };
            }
            State::Failed => return Err(Denial::Rejected { id }),
            State::Unknown => return Err(Denial::Malformed("unknown verification state")),
            State::Pending => {
                let left = deadline.saturating_duration_since(Instant::now());
                std::thread::sleep(cfg.poll_interval.min(left));
            }
        }
    }
}

/// Runs one authentication attempt for `user` and returns the granted verification, or why
/// access is denied.
///
/// * `config_path`: the configuration file; it, the files it names and the key file must be
///   owned by `owner` (root, uid 0, in production).
/// * `user`: the PAM username, checked with [`valid_user`] before anything else.
/// * `gecos(user)`: the account's gecos field from NSS; `None` when there is no such account.
/// * `prompt` and `log`: as for [`verify`].
///
/// Order (research R11): the username, the config, the key file (both before any verifier
/// request), the verification, the claims, the gecos value, its parse, the key by id, and
/// the hash comparison. The binding check is local work and does not count against the
/// timeout.
pub fn run(
    config_path: &Path,
    owner: u32,
    user: &str,
    mut gecos: impl FnMut(&str) -> Option<String>,
    prompt: impl FnMut(&str, &str) -> bool,
    log: impl FnMut(Level, &str),
) -> Result<Granted, Denial> {
    if !valid_user(user) {
        return Err(Denial::NoUser(
            "the name is empty, too long, or holds NUL, ':', ',' or a newline",
        ));
    }
    let cfg = config::load(config_path, owner)?;
    let keys = keys::load(&cfg.keys_file, owner)?;
    let (id, claims) = verify(&cfg, prompt, log)?;

    let claims = match binding::normalize(&claims) {
        Ok(claims) => claims,
        Err(reason) => return Err(Denial::Claims { id, reason }),
    };
    let Some(field) = gecos(user) else {
        return Err(Denial::NoUser("no such account"));
    };
    let Some(stored) = binding::gecos_value(&field) else {
        return Err(Denial::Unbound { id });
    };
    // FR-009: a 0.3 value is named as such and never hashed or compared.
    let value = match Value::parse(stored) {
        Ok(value) => value,
        Err(binding::OLD_FORMAT) => return Err(Denial::OldBinding { id }),
        Err(_) => return Err(Denial::BadBinding { id }),
    };
    let Some(key) = keys.get(&value.kid) else {
        return Err(Denial::UnknownKey { id, kid: value.kid });
    };
    // OpenSSL refusing the HMAC is a local fault with the key, so it is reported against
    // the key file, by key id only.
    let mac = binding::mac(key.expose(), user, &claims).map_err(|reason| Denial::Config {
        file: cfg.keys_file.display().to_string(),
        reason: format!("key {}: {reason}", value.kid),
    })?;
    if value.matches(&mac) {
        Ok(Granted { id })
    } else {
        Err(Denial::Mismatch { id })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_user_accepts_ordinary_names() {
        assert!(valid_user("alice"));
        assert!(valid_user("a"));
        assert!(valid_user("svc.backup-01_x@EXAMPLE"));
        assert!(valid_user(&"x".repeat(MAX_USER)));
    }

    #[test]
    fn valid_user_rejects_unusable_names() {
        assert!(!valid_user(""));
        assert!(!valid_user(&"x".repeat(MAX_USER + 1)));
        for bad in ["a\0b", "a:b", "a,b", "a\nb", ":", ",", "\n"] {
            assert!(!valid_user(bad), "{bad:?}");
        }
    }
}
