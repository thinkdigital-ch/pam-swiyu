//! Logging through `pam_syslog(3)`, and [`Denial`]: every reason a login ends without access.
//!
//! `pam_syslog` writes to the `LOG_AUTHPRIV` facility and prefixes the PAM service and module
//! name, so administrators find the messages with `journalctl` or in `/var/log/auth.log`.

use crate::pam::PamHandle;
use core::ffi::{c_char, c_int};
use std::ffi::CString;

/// Syslog priority of a message (`syslog.h`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Level {
    /// `LOG_ERR`: configuration, connection or protocol failures.
    Error,
    /// `LOG_WARNING`: the verification was rejected or timed out.
    Warning,
    /// `LOG_NOTICE`: a granted login, or a verified presentation for an account without a
    /// binding.
    Notice,
    /// `LOG_INFO`: a verification started.
    Info,
    /// `LOG_DEBUG`: one poll and its result, only with `debug = true`.
    Debug,
}

impl Level {
    fn priority(self) -> c_int {
        match self {
            Level::Error => 3,
            Level::Warning => 4,
            Level::Notice => 5,
            Level::Info => 6,
            Level::Debug => 7,
        }
    }
}

/// Why `pam_sm_authenticate` denied access. Every variant ends in `PAM_AUTH_ERR`.
///
/// Values inside are built by this module from checked input only: file paths from the
/// root-owned configuration, fixed reason texts, and verification ids the verifier module
/// validated, key ids the binding module validated, and claim paths from the validated
/// query. Never the access token, a response body, a claim value, a key or a hash (FR-015,
/// SC-004).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Denial {
    /// A configuration, trust anchor or query file is missing or invalid.
    Config {
        /// The file concerned.
        file: String,
        /// What is wrong with it.
        reason: String,
    },
    /// The verifier could not be reached, or TLS failed.
    Connect {
        /// The verifier host.
        host: String,
        /// The kind of failure.
        reason: &'static str,
    },
    /// The verifier answered with a non-success HTTP status.
    Http {
        /// `start` or `poll`.
        call: &'static str,
        /// The HTTP status code.
        status: u16,
    },
    /// The verifier's answer could not be understood.
    Malformed(&'static str),
    /// The QR code could not be shown to the user.
    NoConversation(&'static str),
    /// The verifier reported the verification as failed.
    Rejected {
        /// The verification id.
        id: String,
    },
    /// No final answer before the timeout.
    Timeout {
        /// The verification id.
        id: String,
        /// Seconds since the verification started.
        elapsed_secs: u64,
    },
    /// The PAM user is missing or cannot be used, so no verification was started.
    NoUser(&'static str),
    /// The verification succeeded, but its answer holds no usable claims.
    Claims {
        /// The verification id.
        id: String,
        /// What is wrong with the claims. May name a claim path from the validated query,
        /// never a claim value (spec 006 FR-010).
        reason: String,
    },
    /// The presentation was verified, but the account has no binding value (FR-006).
    Unbound {
        /// The verification id.
        id: String,
    },
    /// The account's stored binding value is malformed (FR-005).
    BadBinding {
        /// The verification id.
        id: String,
    },
    /// The account's binding value names a key id the key file does not list (FR-007).
    UnknownKey {
        /// The verification id.
        id: String,
        /// The key id, already validated as `A-Z a-z 0-9 - _`.
        kid: String,
    },
    /// The presented person does not match the account's binding value (FR-007).
    Mismatch {
        /// The verification id.
        id: String,
    },
    /// The account's binding value was made by pam-swiyu 0.3 and is no longer accepted
    /// (spec 006 FR-009).
    OldBinding {
        /// The verification id.
        id: String,
    },
}

impl Denial {
    /// The syslog level this denial is logged at (FR-013).
    pub fn level(&self) -> Level {
        match self {
            Denial::Config { .. }
            | Denial::Connect { .. }
            | Denial::Http { .. }
            | Denial::Malformed(_)
            | Denial::NoConversation(_)
            | Denial::NoUser(_)
            | Denial::Claims { .. }
            | Denial::BadBinding { .. }
            | Denial::OldBinding { .. }
            | Denial::UnknownKey { .. } => Level::Error,
            Denial::Rejected { .. } | Denial::Timeout { .. } | Denial::Mismatch { .. } => {
                Level::Warning
            }
            Denial::Unbound { .. } => Level::Notice,
        }
    }

    /// The log message: one line, no control characters, at most [`MAX_MESSAGE`] bytes.
    pub fn message(&self) -> String {
        let text = match self {
            Denial::Config { file, reason } => format!("config {file}: {reason}"),
            Denial::Connect { host, reason } => format!("verifier {host}: {reason}"),
            Denial::Http { call, status } => {
                format!("verifier {call} request failed: HTTP {status}")
            }
            Denial::Malformed(what) => format!("verifier answer malformed: {what}"),
            Denial::NoConversation(why) => format!("cannot show the QR code: {why}"),
            Denial::Rejected { id } => format!("verification {id} failed: access denied"),
            Denial::Timeout { id, elapsed_secs } => {
                format!("verification {id} timed out after {elapsed_secs}s: access denied")
            }
            Denial::NoUser(why) => format!("no usable PAM user: {why}: access denied"),
            Denial::Claims { id, reason } => {
                format!(
                    "verification {id} succeeded, but its claims are unusable: {reason}: access denied"
                )
            }
            Denial::Unbound { id } => {
                format!("verification {id} succeeded, but access is denied: no account binding")
            }
            Denial::BadBinding { id } => format!(
                "verification {id} succeeded, but the account binding is malformed: access denied"
            ),
            Denial::UnknownKey { id, kid } => format!(
                "verification {id} succeeded, but binding key {kid} is not in the key file: access denied"
            ),
            Denial::Mismatch { id } => format!(
                "verification {id}: the presented person does not match the account binding: access denied"
            ),
            Denial::OldBinding { id } => format!(
                "verification {id} succeeded, but the account binding is from pam-swiyu 0.3: \
                 enroll the account again: access denied"
            ),
        };
        sanitize(&text)
    }
}

/// The log line for a granted login, logged at [`Level::Notice`]: names only the verification.
pub fn granted(id: &str) -> String {
    sanitize(&format!("verification {id}: access granted"))
}

/// Longest log message, in bytes. Longer messages are cut.
pub const MAX_MESSAGE: usize = 400;

/// Makes `text` safe for one log line: control characters become `?`, and the result is cut
/// to [`MAX_MESSAGE`] bytes on a character boundary.
pub fn sanitize(text: &str) -> String {
    let mut out = String::with_capacity(text.len().min(MAX_MESSAGE));
    for c in text.chars() {
        let c = if c.is_control() { '?' } else { c };
        if out.len() + c.len_utf8() > MAX_MESSAGE {
            break;
        }
        out.push(c);
    }
    out
}

#[link(name = "pam")]
unsafe extern "C" {
    fn pam_syslog(pamh: *const PamHandle, priority: c_int, fmt: *const c_char, ...);
}

/// Writes `msg` to the system log through `pam_syslog`. Does nothing when `pamh` is null.
pub(crate) fn write(pamh: *const PamHandle, level: Level, msg: &str) {
    if pamh.is_null() {
        return;
    }
    let Ok(msg) = CString::new(sanitize(msg)) else {
        return;
    };
    // SAFETY: pamh is the non-null handle libpam passed to the entry point; the format is a
    // static "%s" and its one argument a valid NUL-terminated string that outlives the call.
    unsafe { pam_syslog(pamh, level.priority(), c"%s".as_ptr(), msg.as_ptr()) };
}

#[cfg(test)]
mod tests {
    use super::*;

    const TOKEN: &str = "s3cr3t-T0KEN";

    fn all() -> Vec<Denial> {
        vec![
            Denial::Config {
                file: "/etc/security/pam_swiyu.conf".into(),
                reason: "line 3: invalid or unknown setting".into(),
            },
            Denial::Connect {
                host: "verifier.example".into(),
                reason: "TLS handshake failed",
            },
            Denial::Http {
                call: "start",
                status: 401,
            },
            Denial::Malformed("missing id"),
            Denial::NoConversation("PAM_SILENT is set"),
            Denial::Rejected { id: "abc".into() },
            Denial::Timeout {
                id: "abc".into(),
                elapsed_secs: 120,
            },
            Denial::Unbound { id: "abc".into() },
            Denial::NoUser("PAM user is missing"),
            Denial::Claims {
                id: "abc".into(),
                reason: "claim address.locality is missing".into(),
            },
            Denial::BadBinding { id: "abc".into() },
            Denial::UnknownKey {
                id: "abc".into(),
                kid: "k9".into(),
            },
            Denial::Mismatch { id: "abc".into() },
            Denial::OldBinding { id: "abc".into() },
        ]
    }

    #[test]
    fn levels_follow_fr013() {
        let levels: Vec<Level> = all().iter().map(Denial::level).collect();
        use Level::*;
        assert_eq!(
            levels,
            [
                Error, Error, Error, Error, Error, Warning, Warning, Notice, Error, Error, Error,
                Error, Warning, Error
            ]
        );
    }

    #[test]
    fn priorities_match_syslog_h() {
        assert_eq!(Level::Error.priority(), 3);
        assert_eq!(Level::Warning.priority(), 4);
        assert_eq!(Level::Notice.priority(), 5);
        assert_eq!(Level::Info.priority(), 6);
        assert_eq!(Level::Debug.priority(), 7);
    }

    #[test]
    fn messages_name_the_cause() {
        let msgs: Vec<String> = all().iter().map(Denial::message).collect();
        assert!(msgs[0].contains("/etc/security/pam_swiyu.conf") && msgs[0].contains("line 3"));
        assert!(msgs[1].contains("verifier.example") && msgs[1].contains("TLS"));
        assert!(msgs[2].contains("start") && msgs[2].contains("401"));
        assert!(msgs[3].contains("missing id"));
        assert!(msgs[4].contains("PAM_SILENT"));
        assert!(msgs[5].contains("abc") && msgs[5].contains("denied"));
        assert!(msgs[6].contains("abc") && msgs[6].contains("120"));
        assert!(msgs[7].contains("abc") && msgs[7].contains("binding"));
        assert!(msgs[8].contains("PAM user is missing"));
        assert!(msgs[9].contains("abc") && msgs[9].contains("address.locality"));
        assert!(msgs[10].contains("abc") && msgs[10].contains("malformed"));
        assert!(msgs[11].contains("abc") && msgs[11].contains("k9"));
        assert!(msgs[12].contains("abc") && msgs[12].contains("does not match"));
        // FR-009: the old format is named, with what to do about it.
        assert_eq!(
            msgs[13],
            "verification abc succeeded, but the account binding is from pam-swiyu 0.3: \
             enroll the account again: access denied"
        );
        for m in &msgs[7..] {
            assert!(m.contains("denied"), "{m}");
        }
    }

    #[test]
    fn granted_names_the_verification() {
        assert_eq!(granted("abc"), "verification abc: access granted");
        assert!(!granted("a\nb").contains('\n'));
    }

    #[test]
    fn no_message_holds_personal_data_or_secrets() {
        // SC-004: no variant has a field for a name, birth date, key or hash. The values below
        // stand for what a login handles; none of them can reach a message.
        const PERSONAL: [&str; 7] = [
            "Zoë",
            "Müller",
            "1990-04-01",
            "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
            "swiyu1.k1.",
            "swiyu2.k1.",
            "s3cr3t-T0KEN",
        ];
        let mut msgs: Vec<String> = all().iter().map(Denial::message).collect();
        msgs.push(granted("abc"));
        for m in msgs {
            for p in PERSONAL {
                assert!(!m.contains(p), "{m:?} holds {p:?}");
            }
        }
    }

    #[test]
    fn no_message_contains_a_token() {
        // FR-015: no variant has a field that could carry a token. The only free-text fields
        // are file paths and ids, and those never come from the token.
        for d in all() {
            assert!(!d.message().contains(TOKEN), "{d:?}");
        }
    }

    #[test]
    fn sanitize_keeps_one_line() {
        assert_eq!(sanitize("a\nb\r\x1b[31mc\0"), "a?b??[31mc?");
    }

    #[test]
    fn sanitize_caps_length_on_char_boundary() {
        let long = "é".repeat(MAX_MESSAGE);
        let out = sanitize(&long);
        assert!(out.len() <= MAX_MESSAGE);
        assert!(out.chars().all(|c| c == 'é'));
    }

    #[test]
    fn messages_are_sanitized() {
        let d = Denial::Config {
            file: "/tmp/evil\nInjected: line".into(),
            reason: "x".into(),
        };
        assert!(!d.message().contains('\n'));
    }

    #[test]
    fn write_ignores_null_handle() {
        write(core::ptr::null(), Level::Info, "nothing happens");
    }
}
