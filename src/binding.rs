//! Account binding (specs/003-credential-account-binding): ties a username to the given name,
//! family name and birth date of one person, through a keyed hash stored with the account.
//!
//! Everything here is pure: no file, network or NSS access. Errors are fixed reasons that
//! never contain a name, a birth date, a key or a hash.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use openssl::hash::MessageDigest;
use openssl::pkey::PKey;
use openssl::sign::Signer;
use unicode_normalization::UnicodeNormalization;

/// The version prefix of a binding value.
pub const PREFIX: &str = "swiyu1";
/// The domain separator that starts the HMAC input (FR-004).
pub const DOMAIN: &[u8] = b"pam-swiyu binding v1";
/// Length of the hash part of a binding value: 32 bytes as unpadded URL-safe base64.
pub const HASH_LEN: usize = 43;
/// Longest accepted key id.
pub const MAX_KID: usize = 32;

/// A person's identity after normalization (research R4): the input to the binding hash.
#[derive(Clone, PartialEq, Eq)]
pub struct Identity {
    /// The given name: NFC, trimmed, inner whitespace collapsed, lowercase.
    pub given: String,
    /// The family name, normalized like `given`.
    pub family: String,
    /// The birth date, `YYYY-MM-DD`, unchanged.
    pub birth_date: String,
}

impl core::fmt::Debug for Identity {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Identity(***)")
    }
}

/// Normalizes one name (R4): NFC, trim, collapse whitespace runs to one space, lowercase, NFC.
fn normalize_name(name: &str) -> String {
    let nfc: String = name.nfc().collect();
    let collapsed = nfc.split_whitespace().collect::<Vec<_>>().join(" ");
    collapsed.to_lowercase().nfc().collect()
}

/// True when `y` is a leap year in the Gregorian calendar.
fn leap(y: u32) -> bool {
    (y.is_multiple_of(4) && !y.is_multiple_of(100)) || y.is_multiple_of(400)
}

/// True for a `YYYY-MM-DD` date with a month from 01 to 12 and a day valid for that month.
pub fn valid_birth_date(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 10 || b[4] != b'-' || b[7] != b'-' {
        return false;
    }
    let digits = |r: core::ops::Range<usize>| -> Option<u32> {
        let part = s.get(r)?;
        if part.bytes().all(|c| c.is_ascii_digit()) {
            part.parse().ok()
        } else {
            None
        }
    };
    let (Some(y), Some(m), Some(d)) = (digits(0..4), digits(5..7), digits(8..10)) else {
        return false;
    };
    let days = match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap(y) => 29,
        2 => 28,
        _ => return false,
    };
    (1..=days).contains(&d)
}

/// Normalizes the presented claims (FR-003). A name that is empty after normalization, or a
/// birth date that is not a valid `YYYY-MM-DD` date, is rejected with a fixed reason.
pub fn normalize(given: &str, family: &str, birth_date: &str) -> Result<Identity, &'static str> {
    let given = normalize_name(given);
    if given.is_empty() {
        return Err("given_name is empty");
    }
    let family = normalize_name(family);
    if family.is_empty() {
        return Err("family_name is empty");
    }
    if !valid_birth_date(birth_date) {
        return Err("birth_date is not a valid YYYY-MM-DD date");
    }
    Ok(Identity {
        given,
        family,
        birth_date: birth_date.to_string(),
    })
}

/// The canonical JSON (RFC 8785, research R5) of `[given, family, birth_date]`.
pub fn canonical_json(id: &Identity) -> Vec<u8> {
    // Serializing a slice of strings cannot fail; fall back to an empty input, which no
    // stored value was ever computed from, rather than panicking.
    serde_json::to_vec(&[&id.given, &id.family, &id.birth_date]).unwrap_or_default()
}

/// The binding hash (FR-004): HMAC-SHA256 with `key` over [`DOMAIN`], a zero byte, the
/// username, a zero byte and [`canonical_json`] of `id`.
pub fn mac(key: &[u8; 32], user: &str, id: &Identity) -> Result<[u8; 32], &'static str> {
    const FAILED: &str = "HMAC computation failed";
    let pkey = PKey::hmac(key).map_err(|_| FAILED)?;
    let mut s = Signer::new(MessageDigest::sha256(), &pkey).map_err(|_| FAILED)?;
    for part in [DOMAIN, b"\0", user.as_bytes(), b"\0", &canonical_json(id)] {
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

/// A stored binding value, `swiyu1.<kid>.<hash>` (FR-005).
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
    /// Parses `swiyu1.<kid>.<hash>`: the exact prefix, a valid key id and a hash of
    /// [`HASH_LEN`] unpadded URL-safe base64 characters that decode to 32 bytes.
    pub fn parse(s: &str) -> Result<Value, &'static str> {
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

    const KEY: [u8; 32] = [1; 32];
    /// HMAC-SHA256 over `pam-swiyu binding v1\0alice\0["zoë","müller-lüdenscheidt","1990-04-01"]`
    /// with 32 bytes of 0x01, computed independently with Python's `hmac` module.
    const VECTOR: &str = "f687ab5ee7ac2513c0b82d55dfa2266199097d649fb7c8d28613c1f48b985949";
    const VECTOR_B64: &str = "9oerXuesJRPAuC1V36ImYZkJfWSft8jShhPB9IuYWUk";

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    fn id(g: &str, f: &str) -> Identity {
        normalize(g, f, "1990-04-01").unwrap()
    }

    #[test]
    fn nfc_and_nfd_normalize_alike() {
        // "Zoë" precomposed vs. "e" + combining diaeresis.
        let a = id("Zo\u{eb}", "M\u{fc}ller");
        let b = id("Zoe\u{308}", "Mu\u{308}ller");
        assert_eq!(a, b);
        assert_eq!(a.given, "zo\u{eb}");
        assert_eq!(a.family, "m\u{fc}ller");
    }

    #[test]
    fn whitespace_is_trimmed_and_collapsed() {
        let a = id("  Anna   Maria\t", "\u{a0}von  der\nAu ");
        assert_eq!(a.given, "anna maria");
        assert_eq!(a.family, "von der au");
        assert_eq!(a, id("Anna Maria", "von der Au"));
    }

    #[test]
    fn case_is_folded() {
        assert_eq!(id("ZOË", "MÜLLER"), id("zoë", "müller"));
        assert_eq!(id("ÉMILE", "X").given, "émile");
    }

    #[test]
    fn lowercase_result_is_nfc() {
        // U+0130 lowercases to "i" + combining dot above; NFC keeps that as two characters,
        // but the result must equal the NFC of itself.
        let a = id("\u{130}lker", "X");
        let renormalized: String = a.given.nfc().collect();
        assert_eq!(a.given, renormalized);
    }

    #[test]
    fn empty_names_rejected() {
        assert_eq!(normalize("", "X", "1990-04-01"), Err("given_name is empty"));
        assert_eq!(
            normalize(" \t ", "X", "1990-04-01"),
            Err("given_name is empty")
        );
        assert_eq!(
            normalize("X", "\u{a0}", "1990-04-01"),
            Err("family_name is empty")
        );
    }

    #[test]
    fn birth_dates() {
        for ok in [
            "1990-04-01",
            "2024-02-29",
            "2000-02-29",
            "1999-12-31",
            "0001-01-01",
        ] {
            assert!(valid_birth_date(ok), "{ok}");
        }
        for bad in [
            "2023-02-29",
            "1900-02-29",
            "1990-13-01",
            "1990-00-10",
            "1990-04-31",
            "1990-04-00",
            "1990-4-01",
            "1990/04/01",
            "19900401",
            "1990-04-01 ",
            "+990-04-01",
            "1990-04-0\u{661}",
            "",
        ] {
            assert!(!valid_birth_date(bad), "{bad}");
        }
        assert_eq!(
            normalize("A", "B", "2023-02-29"),
            Err("birth_date is not a valid YYYY-MM-DD date")
        );
        assert_eq!(
            normalize("A", "B", "2024-02-29").unwrap().birth_date,
            "2024-02-29"
        );
    }

    fn json(g: &str, f: &str, b: &str) -> String {
        let i = Identity {
            given: g.into(),
            family: f.into(),
            birth_date: b.into(),
        };
        String::from_utf8(canonical_json(&i)).unwrap()
    }

    #[test]
    fn canonical_json_rfc8785_strings() {
        assert_eq!(json("a", "b", "c"), r#"["a","b","c"]"#);
        // Short escapes and the quote and backslash.
        assert_eq!(
            json("\"\\", "\u{8}\t\n\u{c}\r", "/"),
            r#"["\"\\","\b\t\n\f\r","/"]"#
        );
        // Other control characters as lowercase \u00xx; DEL is not escaped.
        assert_eq!(
            json("\u{0}\u{1f}", "\u{7f}", "\u{1}"),
            "[\"\\u0000\\u001f\",\"\u{7f}\",\"\\u0001\"]"
        );
        // Non-ASCII stays raw UTF-8, including outside the BMP and U+2028.
        assert_eq!(
            json("zoë", "€\u{1f600}", "\u{2028}"),
            "[\"zoë\",\"€\u{1f600}\",\"\u{2028}\"]"
        );
    }

    #[test]
    fn mac_fixed_vector() {
        let i = normalize("Zoë", "Müller-Lüdenscheidt", "1990-04-01").unwrap();
        let m = mac(&KEY, "alice", &i).unwrap();
        assert_eq!(hex(&m), VECTOR);
        assert_eq!(URL_SAFE_NO_PAD.encode(m), VECTOR_B64);
    }

    #[test]
    fn mac_depends_on_every_input() {
        let i = id("Zoë", "Müller");
        let base = mac(&KEY, "alice", &i).unwrap();
        assert_ne!(base, mac(&[2; 32], "alice", &i).unwrap());
        assert_ne!(base, mac(&KEY, "alicf", &i).unwrap());
        assert_ne!(base, mac(&KEY, "alice", &id("Zoe", "Müller")).unwrap());
        assert_ne!(
            base,
            mac(
                &KEY,
                "alice",
                &normalize("Zoë", "Müller", "1990-04-02").unwrap()
            )
            .unwrap()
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
        let s = format!("swiyu1.k1.{VECTOR_B64}");
        let v = Value::parse(&s).unwrap();
        assert_eq!(v.kid, "k1");
        assert_eq!(hex(&v.hash), VECTOR);
        assert_eq!(v.to_string(), s);
        let dbg = format!("{v:?}");
        assert!(!dbg.contains(VECTOR_B64) && !dbg.contains(VECTOR), "{dbg}");
        assert!(dbg.contains("k1"));
    }

    #[test]
    fn value_parse_rejects() {
        let h = VECTOR_B64;
        for bad in [
            String::new(),
            format!("swiyu2.k1.{h}"),
            format!("SWIYU1.k1.{h}"),
            format!("swiyu1..{h}"),
            format!("swiyu1.k=1.{h}"),
            format!("swiyu1.{}.{h}", "a".repeat(MAX_KID + 1)),
            format!("swiyu1.k1.{h}="),
            format!("swiyu1.k1.{}", &h[..42]),
            format!("swiyu1.k1.{h}A"),
            // Standard alphabet characters are not URL-safe.
            format!("swiyu1.k1.+{}", &h[1..]),
            format!("swiyu1.k1./{}", &h[1..]),
            // Non-canonical last character (trailing bits set).
            format!("swiyu1.k1.{}l", &h[..42]),
            format!("swiyu1.k1.{h}.x"),
            "swiyu1.k1".to_string(),
            format!(" swiyu1.k1.{h}"),
        ] {
            assert!(Value::parse(&bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn matches_is_exact() {
        let v = Value::parse(&format!("swiyu1.k1.{VECTOR_B64}")).unwrap();
        let i = normalize("ZOË ", "müller-lüdenscheidt", "1990-04-01").unwrap();
        assert!(v.matches(&mac(&KEY, "alice", &i).unwrap()));
        let mut other = v.hash;
        other[31] ^= 1;
        assert!(!v.matches(&other));
        assert!(!v.matches(&[0; 32]));
    }

    #[test]
    fn gecos() {
        assert_eq!(gecos_value("Alice,,,,swiyu1.k1.x"), Some("swiyu1.k1.x"));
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
    fn identity_debug_is_redacted() {
        let dbg = format!("{:?}", id("Zoë", "Müller"));
        assert_eq!(dbg, "Identity(***)");
    }
}
