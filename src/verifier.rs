//! The HTTPS client for the swiyu verifier management API (research R1, R3).
//!
//! Trust is exactly the configured trust anchor; proxies from the environment are ignored;
//! redirects are not followed; every answer is capped at [`MAX_BODY`] bytes. No error carries
//! a response body or the access token.

use crate::binding::{Claims, path_text};
use crate::config::{ClaimSet, Config, Secret};
use crate::log::Denial;
use serde::Deserialize;
use std::sync::Arc;
use std::time::{Duration, Instant};
use ureq::Body;
use ureq::http;
use ureq::tls::{Certificate, PemItem, RootCerts, TlsConfig, TlsProvider, parse_pem};

/// Largest accepted verifier answer, in bytes.
pub const MAX_BODY: usize = 64 * 1024;
/// Longest accepted verification id.
pub const MAX_ID: usize = 128;
/// Longest accepted verification link.
pub const MAX_LINK: usize = 2048;
/// Upper bound on the time any single request may take.
pub const MAX_REQUEST: Duration = Duration::from_secs(10);

/// A started verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verification {
    /// The verification id: 1 to 128 URL-safe characters.
    pub id: String,
    /// The link the wallet opens, shown as the QR code.
    pub link: String,
}

/// The state of a verification, as reported by a poll.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    /// `PENDING`: the wallet has not answered yet.
    Pending,
    /// `SUCCESS`: the presentation was verified.
    Success,
    /// `FAILED`: the presentation was rejected.
    Failed,
    /// Any other state.
    Unknown,
}

/// A client for one verifier, built from the configuration.
pub struct Client {
    agent: ureq::Agent,
    base: String,
    host: String,
    token: Option<Secret>,
}

impl Client {
    /// Builds a client that trusts only `cfg.trust_anchor`, ignores proxy settings from the
    /// environment and follows no redirects.
    pub fn new(cfg: &Config) -> Result<Client, Denial> {
        let certs: Vec<Certificate<'static>> = parse_pem(&cfg.trust_anchor)
            .filter_map(|item| match item {
                Ok(PemItem::Certificate(cert)) => Some(cert),
                _ => None,
            })
            .collect();
        if certs.is_empty() {
            return Err(Denial::Config {
                file: "trust_anchor".into(),
                reason: "no certificate found".into(),
            });
        }
        let tls = TlsConfig::builder()
            .provider(TlsProvider::NativeTls)
            .root_certs(RootCerts::Specific(Arc::new(certs)))
            .build();
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .tls_config(tls)
            .proxy(None)
            .http_status_as_error(false)
            .max_redirects(0)
            .user_agent(format!("pam_swiyu/{}", crate::VERSION))
            .build()
            .into();
        Ok(Client {
            agent,
            base: cfg.verifier_url.trim_end_matches('/').to_string(),
            host: host_of(&cfg.verifier_url),
            token: cfg.access_token.clone(),
        })
    }

    /// Starts a verification: `POST {verifier_url}/api/verifications` with `query` as the
    /// JSON body, unchanged.
    pub fn start(&self, query: &[u8], deadline: Instant) -> Result<Verification, Denial> {
        let url = format!("{}/api/verifications", self.base);
        let mut req = self
            .agent
            .post(&url)
            .config()
            .timeout_global(Some(time_left(deadline)))
            .build()
            .header("Content-Type", "application/json");
        if let Some(token) = &self.token {
            req = req.header("Authorization", format!("Bearer {}", token.expose()));
        }
        let body = self.finish("start", req.send(query))?;
        parse_start(&body)
    }

    /// Asks for the state of verification `id`: `GET {verifier_url}/api/verifications/{id}`.
    /// Also returns the raw answer, from which [`parse_claims`] reads the claims of a
    /// [`State::Success`] answer. The body is never logged: it holds personal data.
    pub fn poll(&self, id: &str, deadline: Instant) -> Result<(State, Vec<u8>), Denial> {
        if !valid_id(id) {
            return Err(Denial::Malformed("invalid id"));
        }
        let url = format!("{}/api/verifications/{id}", self.base);
        let mut req = self
            .agent
            .get(&url)
            .config()
            .timeout_global(Some(time_left(deadline)))
            .build();
        if let Some(token) = &self.token {
            req = req.header("Authorization", format!("Bearer {}", token.expose()));
        }
        let body = self.finish("poll", req.call())?;
        let state = parse_state(&body)?;
        Ok((state, body))
    }

    /// Checks the status and reads the body, capped at [`MAX_BODY`].
    fn finish(
        &self,
        call: &'static str,
        result: Result<http::Response<Body>, ureq::Error>,
    ) -> Result<Vec<u8>, Denial> {
        let mut resp = result.map_err(|e| self.transport(e))?;
        let status = resp.status().as_u16();
        if !(200..300).contains(&status) {
            return Err(Denial::Http { call, status });
        }
        resp.body_mut()
            .with_config()
            .limit(MAX_BODY as u64)
            .read_to_vec()
            .map_err(|e| self.transport(e))
    }

    /// Maps a ureq error to a denial that never carries a body or the token.
    fn transport(&self, e: ureq::Error) -> Denial {
        let reason = match e {
            ureq::Error::BodyExceedsLimit(_) => {
                return Denial::Malformed("answer larger than 64 KiB");
            }
            ureq::Error::Timeout(_) => "timed out",
            ureq::Error::Tls(_) | ureq::Error::NativeTls(_) => {
                "TLS handshake failed (is the verifier certificate signed by trust_anchor?)"
            }
            _ => "connection failed",
        };
        Denial::Connect {
            host: self.host.clone(),
            reason,
        }
    }
}

/// Time left until `deadline`, capped at [`MAX_REQUEST`]. Never zero, so ureq does not treat
/// it as "no time"; an expired deadline gets one millisecond and fails as a timeout.
fn time_left(deadline: Instant) -> Duration {
    deadline
        .saturating_duration_since(Instant::now())
        .clamp(Duration::from_millis(1), MAX_REQUEST)
}

/// The authority part of `url` (`host[:port]`), for log messages.
fn host_of(url: &str) -> String {
    let rest = url.split_once("://").map_or(url, |(_, r)| r);
    let authority = rest.split(['/', '?', '#']).next().unwrap_or(rest);
    crate::log::sanitize(authority)
}

/// True for 1 to [`MAX_ID`] characters of `[A-Za-z0-9._-]`.
fn valid_id(id: &str) -> bool {
    (1..=MAX_ID).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// True for 1 to [`MAX_LINK`] bytes without control characters.
fn valid_link(link: &str) -> bool {
    (1..=MAX_LINK).contains(&link.len()) && !link.chars().any(char::is_control)
}

#[derive(Deserialize)]
struct StartAnswer {
    id: Option<String>,
    verification_deeplink: Option<String>,
    verification_url: Option<String>,
}

#[derive(Deserialize)]
struct StateAnswer {
    state: Option<String>,
}

fn parse_json<'a, T: Deserialize<'a>>(body: &'a [u8]) -> Result<T, Denial> {
    if body.len() > MAX_BODY {
        return Err(Denial::Malformed("answer larger than 64 KiB"));
    }
    serde_json::from_slice(body).map_err(|_| Denial::Malformed("answer is not the expected JSON"))
}

/// Parses the verifier's answer to the start request.
///
/// The link is `verification_deeplink`, or `verification_url` when there is no deeplink.
pub fn parse_start(body: &[u8]) -> Result<Verification, Denial> {
    let answer: StartAnswer = parse_json(body)?;
    let id = answer.id.ok_or(Denial::Malformed("missing id"))?;
    if !valid_id(&id) {
        return Err(Denial::Malformed("invalid id"));
    }
    let link = answer
        .verification_deeplink
        .or(answer.verification_url)
        .ok_or(Denial::Malformed("missing verification link"))?;
    if !valid_link(&link) {
        return Err(Denial::Malformed("invalid verification link"));
    }
    Ok(Verification { id, link })
}

/// Parses the verifier's answer to a poll request.
pub fn parse_state(body: &[u8]) -> Result<State, Denial> {
    let answer: StateAnswer = parse_json(body)?;
    Ok(match answer.state.as_deref() {
        None => return Err(Denial::Malformed("missing state")),
        Some("PENDING") => State::Pending,
        Some("SUCCESS") => State::Success,
        Some("FAILED") => State::Failed,
        Some(_) => State::Unknown,
    })
}

/// Reads the requested claims from a `SUCCESS` poll answer, at
/// `wallet_response.credential_subject_data` (research R1). That must hold exactly one
/// credential, under the id the query requested (spec 006 R3), whose list holds exactly one
/// object. Each path in `set` is walked through objects; a missing step, a step through a
/// non-object, or a `null` value is "missing" (FR-005). Values come back as presented:
/// [`crate::binding::normalize`] decides which kinds can be bound. Other claims and fields are
/// ignored. Reasons name a claim path at most, never a value.
pub fn parse_claims(body: &[u8], set: &ClaimSet) -> Result<Claims, String> {
    if body.len() > MAX_BODY {
        return Err("answer larger than 64 KiB".into());
    }
    let answer: serde_json::Value =
        serde_json::from_slice(body).map_err(|_| "answer is not JSON")?;
    let data = answer
        .get("wallet_response")
        .and_then(|w| w.get("credential_subject_data"))
        .and_then(serde_json::Value::as_object)
        .ok_or("no credential subject data")?;
    let mut ids = data.iter();
    let (Some((id, list)), None) = (ids.next(), ids.next()) else {
        return Err(if data.is_empty() {
            "no credential"
        } else {
            "more than one credential"
        }
        .into());
    };
    if *id != set.credential_id {
        return Err("credential id does not match the query".into());
    }
    let list = list.as_array().ok_or("credential list is not a list")?;
    let subject = match list.as_slice() {
        [one] => one,
        [] => return Err("no credential".into()),
        _ => return Err("more than one credential".into()),
    };
    if !subject.is_object() {
        return Err("credential is not an object".into());
    }
    let mut pairs = Vec::with_capacity(set.paths.len());
    for path in &set.paths {
        let value = path
            .iter()
            .try_fold(subject, |node, step| node.as_object()?.get(step))
            .filter(|v| !v.is_null())
            .ok_or_else(|| format!("claim {} is missing", path_text(path)))?;
        pairs.push((path.clone(), value.clone()));
    }
    Ok(Claims::new(pairs))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn malformed(r: Result<impl core::fmt::Debug, Denial>) {
        match r {
            Err(Denial::Malformed(_)) => {}
            other => panic!("expected Malformed, got {other:?}"),
        }
    }

    #[test]
    fn start_with_deeplink() {
        let v = parse_start(
            br#"{"id":"ab-1","state":"PENDING","verification_deeplink":"swiyu://x","verification_url":"https://v/x"}"#,
        )
        .unwrap();
        assert_eq!(
            v,
            Verification {
                id: "ab-1".into(),
                link: "swiyu://x".into()
            }
        );
    }

    #[test]
    fn start_falls_back_to_url() {
        let v = parse_start(br#"{"id":"ab_1.Z","verification_url":"https://v/x"}"#).unwrap();
        assert_eq!(v.link, "https://v/x");
        assert_eq!(v.id, "ab_1.Z");
    }

    #[test]
    fn start_missing_fields_is_malformed() {
        malformed(parse_start(br#"{"verification_deeplink":"swiyu://x"}"#));
        malformed(parse_start(br#"{"id":"abc"}"#));
        malformed(parse_start(br#"{}"#));
        malformed(parse_start(b"not json"));
        malformed(parse_start(br#"{"id":5,"verification_url":"x"}"#));
    }

    #[test]
    fn start_bad_id_is_malformed() {
        for id in ["", "a/b", "a b", "a?b", "a%2e", "ä", "a\nb"] {
            let body = serde_json::json!({"id": id, "verification_url": "https://v/x"});
            malformed(parse_start(body.to_string().as_bytes()));
        }
        let long = "a".repeat(MAX_ID + 1);
        let body = serde_json::json!({"id": long, "verification_url": "https://v/x"});
        malformed(parse_start(body.to_string().as_bytes()));
        let ok = "a".repeat(MAX_ID);
        let body = serde_json::json!({"id": ok, "verification_url": "https://v/x"});
        assert!(parse_start(body.to_string().as_bytes()).is_ok());
    }

    #[test]
    fn start_bad_link_is_malformed() {
        let long = format!("https://v/{}", "x".repeat(MAX_LINK));
        let body = serde_json::json!({"id": "a", "verification_url": long});
        malformed(parse_start(body.to_string().as_bytes()));
        let body = serde_json::json!({"id": "a", "verification_deeplink": "x\u{1b}[2J"});
        malformed(parse_start(body.to_string().as_bytes()));
        let body = serde_json::json!({"id": "a", "verification_deeplink": ""});
        malformed(parse_start(body.to_string().as_bytes()));
    }

    #[test]
    fn oversized_body_is_malformed() {
        let pad = "x".repeat(MAX_BODY);
        let body = format!(r#"{{"id":"a","verification_url":"https://v","pad":"{pad}"}}"#);
        malformed(parse_start(body.as_bytes()));
        let body = format!(r#"{{"state":"PENDING","pad":"{pad}"}}"#);
        malformed(parse_state(body.as_bytes()));
    }

    #[test]
    fn states_map() {
        assert_eq!(parse_state(br#"{"state":"PENDING"}"#), Ok(State::Pending));
        assert_eq!(parse_state(br#"{"state":"SUCCESS"}"#), Ok(State::Success));
        assert_eq!(parse_state(br#"{"state":"FAILED"}"#), Ok(State::Failed));
        assert_eq!(parse_state(br#"{"state":"EXPIRED"}"#), Ok(State::Unknown));
        assert_eq!(parse_state(br#"{"state":"pending"}"#), Ok(State::Unknown));
    }

    #[test]
    fn missing_state_is_malformed() {
        malformed(parse_state(br#"{}"#));
        malformed(parse_state(br#"{"id":"a"}"#));
        malformed(parse_state(b"[]"));
        malformed(parse_state(b""));
    }

    fn answer(data: serde_json::Value) -> Vec<u8> {
        serde_json::json!({
            "id": "a",
            "state": "SUCCESS",
            "wallet_response": {"credential_subject_data": data}
        })
        .to_string()
        .into_bytes()
    }

    fn subject() -> serde_json::Value {
        serde_json::json!({"given_name": "Zoë", "family_name": "Müller", "birth_date": "1990-04-01"})
    }

    /// The claim set of the shipped example query.
    fn default_set() -> ClaimSet {
        set("login", &["birth_date", "family_name", "given_name"])
    }

    /// A claim set with dotted paths.
    fn set(id: &str, paths: &[&str]) -> ClaimSet {
        ClaimSet {
            credential_id: id.into(),
            paths: paths
                .iter()
                .map(|p| p.split('.').map(String::from).collect())
                .collect(),
        }
    }

    fn parse(data: serde_json::Value) -> Result<Claims, String> {
        parse_claims(&answer(data), &default_set())
    }

    fn err(reason: &str) -> Result<Claims, String> {
        Err(reason.to_string())
    }

    /// The claims as `[path, value]` JSON, the order and form the hash input uses.
    fn shown(c: &Claims) -> String {
        String::from_utf8(crate::binding::canonical_json(c)).unwrap()
    }

    #[test]
    fn claims_valid() {
        let c = parse(serde_json::json!({"login": [subject()]})).unwrap();
        assert_eq!(
            shown(&c),
            r#"[[["birth_date"],"1990-04-01"],[["family_name"],"Müller"],[["given_name"],"Zoë"]]"#
        );
        assert_eq!(
            parse_state(&answer(serde_json::json!({}))),
            Ok(State::Success)
        );
    }

    #[test]
    fn claims_by_requested_paths() {
        // FR-001: exactly the requested claims, nested paths walked step by step; numbers,
        // true/false and lists come back as presented (binding decides what can be bound).
        let s = serde_json::json!({
            "address": {"locality": "Bern", "street": "Main 1"},
            "document_number": 12345,
            "age_over_18": true,
            "nationalities": ["CH"],
            "given_name": "Zoë"
        });
        let c = parse_claims(
            &answer(serde_json::json!({"cred-1": [s]})),
            &set(
                "cred-1",
                &[
                    "address.locality",
                    "age_over_18",
                    "document_number",
                    "nationalities",
                ],
            ),
        )
        .unwrap();
        assert_eq!(
            shown(&c),
            r#"[[["address","locality"],"Bern"],[["age_over_18"],true],[["document_number"],12345],[["nationalities"],["CH"]]]"#
        );
    }

    #[test]
    fn claims_extra_ignored() {
        let mut s = subject();
        s["nationality"] = "CH".into();
        s["age_over_18"] = true.into();
        let c = parse(serde_json::json!({"login": [s]})).unwrap();
        assert!(!shown(&c).contains("CH"));
    }

    #[test]
    fn claims_credential_id_must_match_the_query() {
        // Research R3: an answer for another credential than the one requested is refused.
        assert_eq!(
            parse(serde_json::json!({"other": [subject()]})),
            err("credential id does not match the query")
        );
    }

    #[test]
    fn claims_missing_subject_data() {
        let no = err("no credential subject data");
        let ds = default_set();
        assert_eq!(parse_claims(br#"{"state":"SUCCESS"}"#, &ds), no);
        assert_eq!(
            parse_claims(br#"{"state":"SUCCESS","wallet_response":{}}"#, &ds),
            no
        );
        assert_eq!(parse(serde_json::Value::Null), no);
        assert_eq!(parse(serde_json::json!([subject()])), no);
        assert_eq!(parse(serde_json::json!({})), err("no credential"));
        assert_eq!(parse_claims(b"not json", &ds), err("answer is not JSON"));
    }

    #[test]
    fn claims_two_ids() {
        let data = serde_json::json!({"login": [subject()], "b": [subject()]});
        assert_eq!(parse(data), err("more than one credential"));
    }

    #[test]
    fn claims_list_shapes() {
        let two = serde_json::json!({"login": [subject(), subject()]});
        assert_eq!(parse(two), err("more than one credential"));
        let empty = serde_json::json!({"login": []});
        assert_eq!(parse(empty), err("no credential"));
        let bare = serde_json::json!({"login": subject()});
        assert_eq!(parse(bare), err("credential list is not a list"));
        let not_obj = serde_json::json!({"login": ["x"]});
        assert_eq!(parse(not_obj), err("credential is not an object"));
    }

    #[test]
    fn claims_missing_or_null() {
        // FR-005: a missing or null claim is unusable; the reason names the path, never a value.
        for name in ["given_name", "family_name", "birth_date"] {
            let reason = format!("claim {name} is missing");
            let mut s = subject();
            s.as_object_mut().unwrap().remove(name);
            assert_eq!(
                parse(serde_json::json!({"login": [s]})),
                Err(reason.clone())
            );
            let mut s = subject();
            s[name] = serde_json::Value::Null;
            assert_eq!(parse(serde_json::json!({"login": [s]})), Err(reason));
        }
    }

    #[test]
    fn claims_nested_path_through_a_non_object_is_missing() {
        let ls = set("login", &["address.locality"]);
        for address in [
            serde_json::json!("Main 1, Bern"),
            serde_json::json!(["Bern"]),
            serde_json::json!({}),
            serde_json::json!(null),
        ] {
            let s = serde_json::json!({"address": address});
            assert_eq!(
                parse_claims(&answer(serde_json::json!({"login": [s]})), &ls),
                err("claim address.locality is missing")
            );
        }
    }

    #[test]
    fn claims_debug_is_redacted() {
        let c = parse(serde_json::json!({"login": [subject()]})).unwrap();
        assert_eq!(format!("{c:?}"), "Claims(***)");
    }

    #[test]
    fn claims_oversized() {
        let pad = "x".repeat(MAX_BODY);
        let body = format!(r#"{{"state":"SUCCESS","pad":"{pad}"}}"#);
        assert_eq!(
            parse_claims(body.as_bytes(), &default_set()),
            err("answer larger than 64 KiB")
        );
    }
}
