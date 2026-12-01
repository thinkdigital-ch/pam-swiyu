//! Account binding (specs/003-credential-account-binding, specs/006-dynamic-binding-claims):
//! ties a username to the claims the configured query requests, through a keyed hash stored
//! with the account.
//!
//! Everything here is pure: no file, network or NSS access. Errors are fixed reasons or name a
//! claim path from the validated query; they never contain a claim value, a key or a hash.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use openssl::hash::MessageDigest;
use openssl::pkey::PKey;
use openssl::sign::Signer;
use unicode_normalization::UnicodeNormalization;

/// The version prefix of a binding value.
pub const PREFIX: &str = "swiyu2";
/// The domain separator that starts the HMAC input (spec 006 research R5).
pub const DOMAIN: &[u8] = b"pam-swiyu binding v2";
/// The [`Value::parse`] error for a value made by pam-swiyu 0.3 (prefix `swiyu1`, FR-009).
pub const OLD_FORMAT: &str = "binding value is from pam-swiyu 0.3";
/// Length of the hash part of a binding value: 32 bytes as unpadded URL-safe base64.
pub const HASH_LEN: usize = 43;
/// Longest accepted key id.
pub const MAX_KID: usize = 32;

/// Presented claims: `(path, value)` pairs sorted by path. The input to the binding hash
/// after [`normalize`]. `Debug` prints `Claims(***)`: values are personal data.
#[derive(Clone, PartialEq, Eq)]
pub struct Claims(Vec<(Vec<String>, serde_json::Value)>);

impl Claims {
    /// The claims `pairs`, sorted by path (each step compared as UTF-8 bytes) so the hash
    /// does not depend on the order the query lists them in (FR-003).
    pub fn new(mut pairs: Vec<(Vec<String>, serde_json::Value)>) -> Claims {
        pairs.sort_by(|a, b| a.0.cmp(&b.0));
        Claims(pairs)
    }
}

impl core::fmt::Debug for Claims {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Claims(***)")
    }
}

/// A claim path as written in log reasons: its steps joined with `.`.
pub fn path_text(path: &[String]) -> String {
    path.join(".")
}

/// Normalizes one text value (FR-007): NFC, trim, collapse whitespace runs to one space,
/// lowercase, NFC again (lowercasing can produce decomposed sequences).
fn normalize_text(text: &str) -> String {
    let nfc: String = text.nfc().collect();
    let collapsed = nfc.split_whitespace().collect::<Vec<_>>().join(" ");
    collapsed.to_lowercase().nfc().collect()
}

/// Normalizes presented claims (FR-005, FR-007, FR-012). Text is normalized and must not end
/// up empty; numbers (exactly, without rounding) and true/false are kept. `null` counts as missing, and a
/// list or object cannot be bound. The reason names the claim path, never its value.
pub fn normalize(claims: &Claims) -> Result<Claims, String> {
    let mut out = Vec::with_capacity(claims.0.len());
    for (path, value) in &claims.0 {
        let value = match value {
            serde_json::Value::String(text) => {
                let text = normalize_text(text);
                if text.is_empty() {
                    return Err(format!("claim {} is empty", path_text(path)));
                }
                serde_json::Value::String(text)
            }
            // With `arbitrary_precision`, a number keeps its presented digits: no rounding.
            serde_json::Value::Number(_) | serde_json::Value::Bool(_) => value.clone(),
            serde_json::Value::Null => {
                return Err(format!("claim {} is missing", path_text(path)));
            }
            serde_json::Value::Array(_) | serde_json::Value::Object(_) => {
                return Err(format!(
                    "claim {} is a list or object; request a single field instead",
                    path_text(path)
                ));
            }
        };
        out.push((path.clone(), value));
    }
    Ok(Claims(out))
}

/// The canonical JSON of the claims (research R5): an array of `[path, value]` pairs in path
/// order, with no whitespace. For strings and true/false this is RFC 8785. Numbers are not
/// canonicalized: they keep the digits they were presented with (serde_json
/// `arbitrary_precision`, research R6), such as `1.50` or `-0`, and an exponent is written
/// with its sign (`1e2` as `1e+2`). The same presented number always gives the same output.
pub fn canonical_json(claims: &Claims) -> Vec<u8> {
    // Serializing strings, numbers and booleans cannot fail; fall back to an empty input,
    // which no stored value was ever computed from, rather than panicking.
    serde_json::to_vec(&claims.0).unwrap_or_default()
}

/// The binding hash (FR-002): HMAC-SHA256 with `key` over [`DOMAIN`], a zero byte, the
/// username, a zero byte and [`canonical_json`] of `claims`.
pub fn mac(key: &[u8; 32], user: &str, claims: &Claims) -> Result<[u8; 32], &'static str> {
    const FAILED: &str = "HMAC computation failed";
    let pkey = PKey::hmac(key).map_err(|_| FAILED)?;
    let mut s = Signer::new(MessageDigest::sha256(), &pkey).map_err(|_| FAILED)?;
    for part in [
        DOMAIN,
        b"\0",
        user.as_bytes(),
        b"\0",
        &canonical_json(claims),
    ] {
        s.update(part).map_err(|_| FAILED)?;
    }
    let out = s.sign_to_vec().map_err(|_| FAILED)?;
    out.try_into().map_err(|_| FAILED)
}

/// True for a key id: 1 to [`MAX_KID`] characters of `[A-Za-z0-9_-]`.
pub fn valid_kid(kid: &str) -> bool {
    (1..=MAX_KID).contains(&kid.len())
        && kid
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// A stored binding value, `swiyu2.<kid>.<hash>` (spec 003 FR-005, spec 006 FR-009).
#[derive(Clone, PartialEq, Eq)]
pub struct Value {
    /// The id of the key the hash was made with.
    pub kid: String,
    /// The HMAC-SHA256 binding hash.
    pub hash: [u8; 32],
}

impl core::fmt::Debug for Value {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Value")
            .field("kid", &self.kid)
            .field("hash", &"***")
            .finish()
    }
}

impl Value {
    /// Parses `swiyu2.<kid>.<hash>`: the exact prefix, a valid key id and a hash of
    /// [`HASH_LEN`] unpadded URL-safe base64 characters that decode to 32 bytes. A value
    /// with the 0.3 prefix `swiyu1` is [`OLD_FORMAT`] and never parsed further (FR-009).
    pub fn parse(s: &str) -> Result<Value, &'static str> {
        if s.starts_with("swiyu1.") {
            return Err(OLD_FORMAT);
        }
        let mut parts = s.split('.');
        let (Some(prefix), Some(kid), Some(hash), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err("binding value is not prefix.kid.hash");
        };
        if prefix != PREFIX {
            return Err("binding value has an unknown prefix");
        }
        if !valid_kid(kid) {
            return Err("binding value has an invalid key id");
        }
        if hash.len() != HASH_LEN {
            return Err("binding hash has the wrong length");
        }
        let bytes = URL_SAFE_NO_PAD
            .decode(hash)
            .map_err(|_| "binding hash is not URL-safe base64")?;
        let hash: [u8; 32] = bytes
            .try_into()
            .map_err(|_| "binding hash has the wrong length")?;
        Ok(Value {
            kid: kid.to_string(),
            hash,
        })
    }

    /// True when `mac` equals the stored hash, compared in constant time.
    pub fn matches(&self, mac: &[u8; 32]) -> bool {
        openssl::memcmp::eq(&self.hash, mac)
    }
}

impl core::fmt::Display for Value {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "{PREFIX}.{}.{}",
            self.kid,
            URL_SAFE_NO_PAD.encode(self.hash)
        )
    }
}

/// The binding value in a gecos field (FR-006): everything after the fourth comma. `None`
/// when there are fewer than four commas or nothing follows the fourth.
pub fn gecos_value(gecos: &str) -> Option<&str> {
    gecos.splitn(5, ',').nth(4).filter(|v| !v.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const KEY: [u8; 32] = [1; 32];
    /// HMAC-SHA256 over `pam-swiyu binding v2\0alice\0` and
    /// `[[["birth_date"],"1990-04-01"],[["family_name"],"müller-lüdenscheidt"],[["given_name"],"zoë"]]`
    /// with 32 bytes of 0x01, computed independently with Python's `hmac` module.
    const VECTOR: &str = "51220042329c737e192407ed33c0e28185e53e23b0f28d0d3b630c687b180ef0";
    const VECTOR_B64: &str = "USIAQjKcc34ZJAftM8DigYXlPiOw8o0NO2MMaHsYDvA";
    /// As [`VECTOR`], over
    /// `[[["address","locality"],"bern"],[["age_over_18"],true],[["document_number"],12345]]`.
    const VECTOR_MIXED: &str = "cda91dc0ede668efa21d69326b35c53fac73e82fcab6be423dcb4fd473a225b9";

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    /// Claims from `(dotted path, value)` pairs, normalized.
    fn claims(pairs: &[(&str, serde_json::Value)]) -> Claims {
        normalize(&raw(pairs)).unwrap()
    }

    fn raw(pairs: &[(&str, serde_json::Value)]) -> Claims {
        Claims::new(
            pairs
                .iter()
                .map(|(p, v)| (p.split('.').map(String::from).collect(), v.clone()))
                .collect(),
        )
    }

    fn person(g: &str, f: &str) -> Claims {
        claims(&[
            ("given_name", json!(g)),
            ("family_name", json!(f)),
            ("birth_date", json!("1990-04-01")),
        ])
    }

    fn json_of(c: &Claims) -> String {
        String::from_utf8(canonical_json(c)).unwrap()
    }

    #[test]
    fn nfc_and_nfd_normalize_alike() {
        // FR-007: "Zoë" precomposed vs. "e" + combining diaeresis.
        assert_eq!(
            person("Zo\u{eb}", "M\u{fc}ller"),
            person("Zoe\u{308}", "Mu\u{308}ller")
        );
        assert!(json_of(&person("Zo\u{eb}", "M\u{fc}ller")).contains("\"zo\u{eb}\""));
    }

    #[test]
    fn whitespace_is_trimmed_and_collapsed() {
        let a = person("  Anna   Maria\t", "\u{a0}von  der\nAu ");
        assert!(json_of(&a).contains("\"anna maria\"") && json_of(&a).contains("\"von der au\""));
        assert_eq!(a, person("Anna Maria", "von der Au"));
    }

    #[test]
    fn case_is_folded() {
        assert_eq!(person("ZOË", "MÜLLER"), person("zoë", "müller"));
    }

    #[test]
    fn lowercase_result_is_nfc() {
        // U+0130 lowercases to "i" + combining dot above; the result must equal its own NFC.
        let s = normalize_text("\u{130}lker");
        let renormalized: String = s.nfc().collect();
        assert_eq!(s, renormalized);
    }

    #[test]
    fn whole_numbers_and_booleans_are_kept() {
        let c = claims(&[
            ("n", json!(12345)),
            ("neg", json!(-7)),
            ("big", json!(u64::MAX)),
            ("b", json!(true)),
        ]);
        assert_eq!(
            json_of(&c),
            r#"[[["b"],true],[["big"],18446744073709551615],[["n"],12345],[["neg"],-7]]"#
        );
    }

    #[test]
    fn numbers_keep_their_exact_text() {
        // FR-012: decimals and numbers beyond 64 bits are bound exactly, without rounding, so
        // two different numbers never hash alike through rounding.
        let parsed = |text: &str| -> serde_json::Value { serde_json::from_str(text).unwrap() };
        for (text, bound) in [
            ("1.5", "1.5"),
            ("1.0", "1.0"),
            ("-0.25", "-0.25"),
            ("18446744073709551616", "18446744073709551616"),
            ("-9223372036854775809", "-9223372036854775809"),
            // serde_json writes the exponent's sign; the value stays exact.
            ("1e2", "1e+2"),
        ] {
            let c = claims(&[("n", parsed(text))]);
            assert_eq!(json_of(&c), format!(r#"[[["n"],{bound}]]"#), "{text}");
        }
        for (a, b) in [
            ("18446744073709551616", "18446744073709551617"),
            ("0.1", "0.10000000000000000001"),
            ("1", "1.0"),
        ] {
            assert_ne!(
                mac(&KEY, "alice", &claims(&[("n", parsed(a))])),
                mac(&KEY, "alice", &claims(&[("n", parsed(b))])),
                "{a} {b}"
            );
        }
    }

    #[test]
    fn empty_text_is_unusable() {
        // FR-005
        for empty in ["", " \t ", "\u{a0}"] {
            assert_eq!(
                normalize(&raw(&[("given_name", json!(empty))])),
                Err("claim given_name is empty".to_string())
            );
        }
    }

    #[test]
    fn lists_objects_and_null_are_unusable() {
        // FR-012: only text, numbers and true/false can be bound; the reason names the path.
        for bad in [json!(["CH"]), json!({"locality": "Bern"}), json!([])] {
            assert_eq!(
                normalize(&raw(&[("address.home", bad)])),
                Err(
                    "claim address.home is a list or object; request a single field instead"
                        .to_string()
                )
            );
        }
        assert_eq!(
            normalize(&raw(&[("x", json!(null))])),
            Err("claim x is missing".to_string())
        );
    }

    #[test]
    fn reasons_never_hold_a_value() {
        // FR-010
        let r = normalize(&raw(&[("a", json!("Zoë")), ("b", json!(["Secret"]))])).unwrap_err();
        assert!(!r.contains("Secret") && !r.contains("Zoë"), "{r}");
    }

    #[test]
    fn canonical_json_pairs_sorted_by_path() {
        // FR-002, FR-003: each value sits next to its path, sorted by path.
        let c = person("Zoë", "Müller-Lüdenscheidt");
        assert_eq!(
            json_of(&c),
            r#"[[["birth_date"],"1990-04-01"],[["family_name"],"müller-lüdenscheidt"],[["given_name"],"zoë"]]"#
        );
    }

    #[test]
    fn canonical_json_rfc8785_strings() {
        let c = raw(&[
            ("a", json!("\"\\")),
            ("b", json!("\u{8}\t\n\u{c}\r")),
            ("c", json!("\u{0}\u{1f}\u{7f}")),
            ("d", json!("€\u{1f600}\u{2028}")),
        ]);
        assert_eq!(
            json_of(&c),
            "[[[\"a\"],\"\\\"\\\\\"],[[\"b\"],\"\\b\\t\\n\\f\\r\"],[[\"c\"],\"\\u0000\\u001f\u{7f}\"],[[\"d\"],\"€\u{1f600}\u{2028}\"]]"
        );
    }

    #[test]
    fn mac_fixed_vectors() {
        let m = mac(&KEY, "alice", &person("Zoë", "Müller-Lüdenscheidt")).unwrap();
        assert_eq!(hex(&m), VECTOR);
        assert_eq!(URL_SAFE_NO_PAD.encode(m), VECTOR_B64);
        let mixed = claims(&[
            ("document_number", json!(12345)),
            ("address.locality", json!("Bern")),
            ("age_over_18", json!(true)),
        ]);
        assert_eq!(hex(&mac(&KEY, "alice", &mixed).unwrap()), VECTOR_MIXED);
    }

    #[test]
    fn order_does_not_matter() {
        // FR-003
        let a = claims(&[("a", json!("x")), ("b", json!("y")), ("c.d", json!(1))]);
        let b = claims(&[("c.d", json!(1)), ("b", json!("y")), ("a", json!("x"))]);
        assert_eq!(mac(&KEY, "alice", &a), mac(&KEY, "alice", &b));
    }

    #[test]
    fn mac_depends_on_every_input() {
        // FR-002, FR-008
        let base_claims = person("Zoë", "Müller");
        let base = mac(&KEY, "alice", &base_claims).unwrap();
        let differs =
            |c: &Claims| assert_ne!(base, mac(&KEY, "alice", c).unwrap(), "{}", json_of(c));
        assert_ne!(base, mac(&[2; 32], "alice", &base_claims).unwrap());
        assert_ne!(base, mac(&KEY, "alicf", &base_claims).unwrap());
        differs(&person("Zoe", "Müller"));
        // The same value under another path.
        differs(&claims(&[
            ("first_name", json!("Zoë")),
            ("family_name", json!("Müller")),
            ("birth_date", json!("1990-04-01")),
        ]));
        // A value shifted into the neighbouring claim.
        let ab = claims(&[("a", json!("x y")), ("b", json!("z"))]);
        let shifted = claims(&[("a", json!("x")), ("b", json!("y z"))]);
        assert_ne!(mac(&KEY, "alice", &ab), mac(&KEY, "alice", &shifted));
        // A subset of the claims.
        differs(&claims(&[
            ("given_name", json!("Zoë")),
            ("family_name", json!("Müller")),
        ]));
        // Text "1" and number 1.
        assert_ne!(
            mac(&KEY, "alice", &claims(&[("n", json!("1"))])),
            mac(&KEY, "alice", &claims(&[("n", json!(1))]))
        );
        // A nested path and a flat one with the same names.
        assert_ne!(
            mac(&KEY, "alice", &claims(&[("a.b", json!("x"))])),
            mac(
                &KEY,
                "alice",
                &normalize(&Claims::new(vec![(vec!["a.b".into()], json!("x"))])).unwrap()
            )
        );
    }

    #[test]
    fn path_text_joins_with_dots() {
        assert_eq!(
            path_text(&["address".into(), "locality".into()]),
            "address.locality"
        );
    }

    #[test]
    fn kids() {
        for ok in ["k1", "K-1_a", &"a".repeat(MAX_KID)] {
            assert!(valid_kid(ok), "{ok}");
        }
        for bad in ["", "k.1", "k 1", "kä", "k=1", &"a".repeat(MAX_KID + 1)] {
            assert!(!valid_kid(bad), "{bad}");
        }
    }

    #[test]
    fn value_round_trip() {
        let s = format!("swiyu2.k1.{VECTOR_B64}");
        let v = Value::parse(&s).unwrap();
        assert_eq!(v.kid, "k1");
        assert_eq!(hex(&v.hash), VECTOR);
        assert_eq!(v.to_string(), s);
        let dbg = format!("{v:?}");
        assert!(!dbg.contains(VECTOR_B64) && !dbg.contains(VECTOR), "{dbg}");
        assert!(dbg.contains("k1"));
    }

    #[test]
    fn old_format_has_its_own_error() {
        // FR-009: a 0.3 value is recognized only to be refused.
        let old = format!("swiyu1.k1.{VECTOR_B64}");
        assert_eq!(Value::parse(&old), Err(OLD_FORMAT));
        assert_eq!(Value::parse("swiyu1.anything"), Err(OLD_FORMAT));
        assert_ne!(
            Value::parse(&format!("swiyu3.k1.{VECTOR_B64}")),
            Err(OLD_FORMAT)
        );
    }

    #[test]
    fn value_parse_rejects() {
        let h = VECTOR_B64;
        for bad in [
            String::new(),
            format!("swiyu3.k1.{h}"),
            format!("SWIYU2.k1.{h}"),
            format!("swiyu2..{h}"),
            format!("swiyu2.k=1.{h}"),
            format!("swiyu2.{}.{h}", "a".repeat(MAX_KID + 1)),
            format!("swiyu2.k1.{h}="),
            format!("swiyu2.k1.{}", &h[..42]),
            format!("swiyu2.k1.{h}A"),
            // Standard alphabet characters are not URL-safe.
            format!("swiyu2.k1.+{}", &h[1..]),
            format!("swiyu2.k1./{}", &h[1..]),
            // Non-canonical last character (trailing bits set).
            format!("swiyu2.k1.{}B", &h[..42]),
            format!("swiyu2.k1.{h}.x"),
            "swiyu2.k1".to_string(),
            format!(" swiyu2.k1.{h}"),
        ] {
            assert!(Value::parse(&bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn matches_is_exact() {
        let v = Value::parse(&format!("swiyu2.k1.{VECTOR_B64}")).unwrap();
        let c = person("ZOË ", "müller-lüdenscheidt");
        assert!(v.matches(&mac(&KEY, "alice", &c).unwrap()));
        let mut other = v.hash;
        other[31] ^= 1;
        assert!(!v.matches(&other));
        assert!(!v.matches(&[0; 32]));
    }

    #[test]
    fn gecos() {
        assert_eq!(gecos_value("Alice,,,,swiyu2.k1.x"), Some("swiyu2.k1.x"));
        assert_eq!(
            gecos_value("A,Room,1,2,v,with,commas"),
            Some("v,with,commas")
        );
        assert_eq!(gecos_value("Alice,,,,"), None);
        assert_eq!(gecos_value("Alice,,,"), None);
        assert_eq!(gecos_value("Alice"), None);
        assert_eq!(gecos_value(""), None);
    }

    #[test]
    fn claims_debug_is_redacted() {
        assert_eq!(format!("{:?}", person("Zoë", "Müller")), "Claims(***)");
    }
}
