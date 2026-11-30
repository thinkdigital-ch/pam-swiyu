//! The binding key file (specs/003-credential-account-binding FR-008): one active key for new
//! bindings, and every listed key accepted when checking one.
//!
//! ```toml
//! active = "k2"
//!
//! [keys]
//! k1 = "<base64 of 32 random bytes>"
//! k2 = "<base64 of 32 random bytes>"
//! ```
//!
//! The file is read like the configuration: owned by root, no group or other access, and a
//! parse error names only the line. No error ever contains a key.

use crate::binding::valid_kid;
use crate::config::{invalid, read_secret_toml};
use crate::log::Denial;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde::Deserialize;
use std::collections::BTreeMap;
use std::path::Path;

/// Default key file, created by the package at installation.
pub const DEFAULT_PATH: &str = crate::config::DEFAULT_KEYS_FILE;

/// A 32-byte binding key. `Debug` never shows it.
#[derive(Clone, PartialEq, Eq)]
pub struct Key([u8; 32]);

impl Key {
    /// The key bytes, for the HMAC.
    pub fn expose(&self) -> &[u8; 32] {
        &self.0
    }
}

impl core::fmt::Debug for Key {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("***")
    }
}

/// A loaded key file: at least one key, and the active one among them.
#[derive(Debug, Clone)]
pub struct Keys {
    active: (String, Key),
    keys: BTreeMap<String, Key>,
}

impl Keys {
    /// The id and key that new bindings are made with.
    pub fn active(&self) -> (&str, &Key) {
        (&self.active.0, &self.active.1)
    }

    /// The key with id `kid`, if the file lists it.
    pub fn get(&self, kid: &str) -> Option<&Key> {
        self.keys.get(kid)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Raw {
    active: String,
    keys: BTreeMap<String, String>,
}

/// Loads and checks the key file at `path`, which must be owned by `owner` (root, uid 0, in
/// production) and have no group or other permissions.
pub fn load(path: &Path, owner: u32) -> Result<Keys, Denial> {
    let raw: Raw = read_secret_toml(path, owner)?;
    let mut keys = BTreeMap::new();
    for (kid, text) in raw.keys {
        if !valid_kid(&kid) {
            return Err(invalid(
                path,
                "a key id must be 1 to 32 characters of A-Z a-z 0-9 _ -",
            ));
        }
        let bytes: [u8; 32] = STANDARD
            .decode(text.trim())
            .ok()
            .and_then(|b| b.try_into().ok())
            .ok_or_else(|| invalid(path, &format!("key {kid} is not 32 bytes of base64")))?;
        keys.insert(kid, Key(bytes));
    }
    let active = keys
        .get(&raw.active)
        .cloned()
        .ok_or_else(|| invalid(path, "active must name a key listed in [keys]"))?;
    Ok(Keys {
        active: (raw.active, active),
        keys,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// base64 of [7; 32].
    const K7: &str = "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=";
    /// base64 of [9; 32].
    const K9: &str = "CQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQk=";

    struct Dir(PathBuf);

    impl Dir {
        fn new() -> Self {
            static N: AtomicUsize = AtomicUsize::new(0);
            let p = std::env::temp_dir().join(format!(
                "pam_swiyu_keys_{}_{}",
                std::process::id(),
                N.fetch_add(1, Ordering::Relaxed)
            ));
            let _ = fs::remove_dir_all(&p);
            fs::create_dir_all(&p).unwrap();
            Dir(p)
        }
        fn file(&self, content: &str, mode: u32) -> PathBuf {
            let p = self.0.join("keys.toml");
            fs::write(&p, content).unwrap();
            fs::set_permissions(&p, fs::Permissions::from_mode(mode)).unwrap();
            p
        }
        fn uid(&self) -> u32 {
            fs::metadata(&self.0).unwrap().uid()
        }
        fn load(&self, content: &str) -> Result<Keys, Denial> {
            load(&self.file(content, 0o600), self.uid())
        }
        fn reason(&self, content: &str) -> String {
            match self.load(content) {
                Err(Denial::Config { reason, .. }) => reason,
                other => panic!("expected a config denial for {content:?}, got {other:?}"),
            }
        }
    }

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn two_keys() -> String {
        format!("active = \"k2\"\n\n[keys]\nk1 = \"{K7}\"\nk2 = \"{K9}\"\n")
    }

    #[test]
    fn valid_file_loads_every_key() {
        let d = Dir::new();
        let keys = d.load(&two_keys()).unwrap();
        let (kid, key) = keys.active();
        assert_eq!(kid, "k2");
        assert_eq!(key.expose(), &[9; 32]);
        assert_eq!(keys.get("k1").map(Key::expose), Some(&[7; 32]));
        assert_eq!(keys.get("k3"), None);
    }

    #[test]
    fn default_path_is_the_spec_path() {
        assert_eq!(DEFAULT_PATH, "/etc/security/swiyu-keys.toml");
    }

    #[test]
    fn group_or_other_access_is_rejected() {
        let d = Dir::new();
        for mode in [0o640, 0o604, 0o620, 0o660, 0o644] {
            let p = d.file(&two_keys(), mode);
            assert!(
                matches!(load(&p, d.uid()), Err(Denial::Config { .. })),
                "mode {mode:o} accepted"
            );
        }
        let p = d.file(&two_keys(), 0o400);
        assert!(load(&p, d.uid()).is_ok());
    }

    #[test]
    fn wrong_owner_or_missing_file_is_rejected() {
        let d = Dir::new();
        let p = d.file(&two_keys(), 0o600);
        assert!(matches!(
            load(&p, d.uid().wrapping_add(1)),
            Err(Denial::Config { .. })
        ));
        assert!(matches!(
            load(&d.0.join("absent.toml"), d.uid()),
            Err(Denial::Config { .. })
        ));
    }

    #[test]
    fn bad_content_is_rejected() {
        let d = Dir::new();
        for bad in [
            String::new(),
            format!("[keys]\nk1 = \"{K7}\"\n"),
            "active = \"k1\"\n".to_string(),
            "active = \"k1\"\n[keys]\n".to_string(),
            format!("active = \"k3\"\n[keys]\nk1 = \"{K7}\"\n"),
            format!("active = \"k1\"\n[keys]\nk1 = \"{K7}\"\nextra = 1\n"),
            format!("active = \"k1\"\nother = 1\n[keys]\nk1 = \"{K7}\"\n"),
            format!("active = \"k.1\"\n[keys]\n\"k.1\" = \"{K7}\"\n"),
            format!("active = \"k1\"\n[keys]\n\"\" = \"{K7}\"\nk1 = \"{K7}\"\n"),
            format!(
                "active = \"k1\"\n[keys]\n{} = \"{K7}\"\nk1 = \"{K7}\"\n",
                "k".repeat(33)
            ),
        ] {
            d.reason(&bad);
        }
    }

    #[test]
    fn short_long_or_invalid_keys_are_rejected() {
        let d = Dir::new();
        for key in [
            "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBw==", // 31 bytes
            "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcH", // 33 bytes
            "not base64!",
            "",
        ] {
            let r = d.reason(&format!("active = \"k1\"\n[keys]\nk1 = \"{key}\"\n"));
            assert!(r.contains("k1"), "{r}");
        }
    }

    #[test]
    fn keys_never_appear_in_reasons_or_debug() {
        let d = Dir::new();
        let keys = d.load(&two_keys()).unwrap();
        let shown = format!("{keys:?}");
        assert!(!shown.contains(K7) && !shown.contains(K9), "{shown}");
        assert!(!shown.contains("[7, 7"), "{shown}");
        // A parse error names the line, never the value.
        let r = d.reason(&format!("active = \"k1\"\n[keys]\nk1 = \"{K7}"));
        assert!(r.contains("line 3"), "{r}");
        assert!(!r.contains(K7), "{r}");
        let r = d.reason(&format!("active = \"k1\"\n[keys]\nk1 = \"{K7}x\"\n"));
        assert!(!r.contains(K7), "{r}");
    }
}
