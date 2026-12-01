//! The module configuration: `/etc/security/pam_swiyu.conf` (TOML) and the two files it names.
//! The binding key file it names is loaded by [`crate::keys`].
//!
//! Every file is opened first and then checked through the open handle (owner, mode, type), so
//! a file cannot be swapped between the check and the read. Keys and limits are documented in
//! `specs/002-swiyu-verifier-integration/data-model.md` and in the shipped config file.

use crate::log::Denial;
use serde::Deserialize;
use std::fs::File;
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Default configuration file.
pub const DEFAULT_PATH: &str = "/etc/security/pam_swiyu.conf";

/// Default binding key file (`keys_file`, FR-012).
pub const DEFAULT_KEYS_FILE: &str = "/etc/security/swiyu-keys.toml";

/// Largest accepted size of each file: config, trust anchor, query.
pub const MAX_FILE: u64 = 64 * 1024;

/// Longest accepted step of a claim path, in characters (spec 006 research R2).
pub const MAX_STEP: usize = 64;

/// Why a claim path step is refused: a step must name a field (FR-006).
const STEP_REASON: &str = "a claim path step must be a name of 1 to 64 characters without \
                           control characters (no index or wildcard)";

/// QR error correction level (`qr_ecc`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Ecc {
    /// About 7 % recoverable. Default: keeps a 336-character link within 80 columns.
    #[default]
    Low,
    /// About 15 % recoverable.
    Medium,
    /// About 25 % recoverable.
    Quartile,
    /// About 30 % recoverable.
    High,
}

/// How large the QR code is drawn (`qr_scale`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Scale {
    /// Two modules per character cell, using half blocks.
    #[default]
    Compact,
    /// One module per two character cells, using full blocks.
    Large,
}

/// How the QR code is drawn.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QrSettings {
    /// Error correction level.
    pub ecc: Ecc,
    /// Light border around the code, in modules (0 to 4).
    pub quiet_zone: u8,
    /// Drawing size.
    pub scale: Scale,
    /// Wrap the code in ANSI color codes (white on black).
    pub colors: bool,
}

/// A secret value whose `Debug` output never shows it.
#[derive(Clone, PartialEq, Eq)]
pub struct Secret(String);

impl Secret {
    /// The secret itself, for the one place that sends it.
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl core::fmt::Debug for Secret {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("***")
    }
}

/// The claims the query requests (spec 006 FR-001): the input to the binding hash.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClaimSet {
    /// The DCQL id of the query's single credential; the verifier's answer must use it.
    pub credential_id: String,
    /// The requested claim paths, sorted, without duplicates. Every step is a field name of
    /// 1 to [`MAX_STEP`] characters with no control characters, so a path is safe to log.
    pub paths: Vec<Vec<String>>,
}

/// A loaded and validated configuration.
#[derive(Debug, Clone)]
pub struct Config {
    /// Verifier management base, `https://…`, without a trailing slash.
    pub verifier_url: String,
    /// Bearer token for the verifier, if configured.
    pub access_token: Option<Secret>,
    /// PEM content of the trust anchor file: the CA that must sign the verifier's certificate.
    pub trust_anchor: Vec<u8>,
    /// Content of the query file: the JSON body sent to start a verification.
    pub query: Vec<u8>,
    /// The claims the query requests.
    pub claims: ClaimSet,
    /// Overall time limit, from the start of the verification.
    pub timeout: Duration,
    /// Pause between two polls.
    pub poll_interval: Duration,
    /// Log every poll at debug level.
    pub debug: bool,
    /// QR drawing settings.
    pub qr: QrSettings,
    /// Absolute path of the binding key file. Not read here: see [`crate::keys`].
    pub keys_file: PathBuf,
}

/// Loads the configuration at `path`. Every file must be owned by `owner` (root, uid 0, in
/// production). The config file must have no group or other permissions; the trust anchor
/// and query file must not be writable by group or other.
pub fn load(path: &Path, owner: u32) -> Result<Config, Denial> {
    let raw: Raw = read_secret_toml(path, owner)?;
    raw.validate(path, owner)
}

/// Reads a TOML file that may hold secrets: owned by `owner`, no group or other permissions,
/// UTF-8. A parse error names only the line, because the parser's message can quote the
/// offending value, such as a token or a key.
pub(crate) fn read_secret_toml<T: serde::de::DeserializeOwned>(
    path: &Path,
    owner: u32,
) -> Result<T, Denial> {
    let text = read_checked(path, owner, 0o077)?;
    let text = String::from_utf8(text).map_err(|_| invalid(path, "not UTF-8"))?;
    toml::from_str(&text).map_err(|e| {
        let line = e.span().map_or(0, |s| {
            text.as_bytes()[..s.start.min(text.len())]
                .iter()
                .filter(|&&b| b == b'\n')
                .count()
                + 1
        });
        invalid(path, &format!("line {line}: invalid or unknown setting"))
    })
}

/// The file as written, before validation.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Raw {
    verifier_url: String,
    access_token: Option<String>,
    trust_anchor: PathBuf,
    query_file: PathBuf,
    #[serde(default = "default_timeout")]
    timeout: u64,
    #[serde(default = "default_poll_interval")]
    poll_interval: u64,
    #[serde(default)]
    debug: bool,
    #[serde(default)]
    qr_ecc: Ecc,
    #[serde(default = "default_quiet_zone")]
    qr_quiet_zone: u8,
    #[serde(default)]
    qr_scale: Scale,
    #[serde(default = "default_colors")]
    qr_colors: bool,
    #[serde(default = "default_binding_source")]
    binding_source: String,
    #[serde(default = "default_keys_file")]
    keys_file: PathBuf,
}

fn default_timeout() -> u64 {
    120
}

fn default_poll_interval() -> u64 {
    2
}

fn default_quiet_zone() -> u8 {
    2
}

fn default_colors() -> bool {
    true
}

fn default_binding_source() -> String {
    "gecos".to_string()
}

fn default_keys_file() -> PathBuf {
    PathBuf::from(DEFAULT_KEYS_FILE)
}

impl Raw {
    fn validate(self, path: &Path, owner: u32) -> Result<Config, Denial> {
        let verifier_url = check_url(&self.verifier_url).ok_or_else(|| {
            invalid(
                path,
                "verifier_url must be https://host[/path], without query or fragment",
            )
        })?;
        let access_token = match self.access_token {
            None => None,
            Some(t) if !t.is_empty() && t.bytes().all(|b| b.is_ascii_graphic()) => Some(Secret(t)),
            Some(_) => {
                return Err(invalid(
                    path,
                    "access_token must be visible ASCII, not empty",
                ));
            }
        };
        if !(10..=600).contains(&self.timeout) {
            return Err(invalid(path, "timeout must be 10 to 600 seconds"));
        }
        if !(1..=30).contains(&self.poll_interval) || self.poll_interval >= self.timeout {
            return Err(invalid(
                path,
                "poll_interval must be 1 to 30 seconds and less than timeout",
            ));
        }
        if self.qr_quiet_zone > 4 {
            return Err(invalid(path, "qr_quiet_zone must be 0 to 4"));
        }
        // FR-001: the account's gecos field is the only binding source implemented.
        if self.binding_source != "gecos" {
            return Err(invalid(path, "binding_source: only gecos is supported"));
        }
        if !self.keys_file.is_absolute() {
            return Err(invalid(path, "keys_file must be an absolute path"));
        }
        let trust_anchor = read_absolute(path, "trust_anchor", &self.trust_anchor, owner)?;
        let has_cert = ureq::tls::parse_pem(&trust_anchor)
            .any(|item| matches!(item, Ok(ureq::tls::PemItem::Certificate(_))));
        if !has_cert {
            return Err(invalid(&self.trust_anchor, "no PEM certificate found"));
        }
        let query = read_absolute(path, "query_file", &self.query_file, owner)?;
        let json = serde_json::from_slice::<serde_json::Value>(&query)
            .ok()
            .filter(is_query)
            .ok_or_else(|| {
                invalid(
                    &self.query_file,
                    "must be a JSON object with an object dcql_query, a non-empty \
                     accepted_issuer_dids list of strings and an object verification_purpose",
                )
            })?;
        // FR-004: login and enroll both load the claim set here, so they cannot disagree.
        let claims = claim_set(&json).map_err(|reason| invalid(&self.query_file, reason))?;
        Ok(Config {
            verifier_url,
            access_token,
            trust_anchor,
            query,
            claims,
            timeout: Duration::from_secs(self.timeout),
            poll_interval: Duration::from_secs(self.poll_interval),
            debug: self.debug,
            qr: QrSettings {
                ecc: self.qr_ecc,
                quiet_zone: self.qr_quiet_zone,
                scale: self.qr_scale,
                colors: self.qr_colors,
            },
            keys_file: self.keys_file,
        })
    }
}

/// FR-005: the verifier request must name what to ask for, whose credentials to accept, and
/// the purpose shown to the user.
fn is_query(v: &serde_json::Value) -> bool {
    let issuers = v
        .get("accepted_issuer_dids")
        .and_then(serde_json::Value::as_array);
    v.get("dcql_query")
        .is_some_and(serde_json::Value::is_object)
        && v.get("verification_purpose")
            .is_some_and(serde_json::Value::is_object)
        && issuers
            .is_some_and(|list| !list.is_empty() && list.iter().all(serde_json::Value::is_string))
}

/// The claim set of a query that passed [`is_query`] (spec 006 FR-006, research R2): exactly
/// one credential with a string id, no `credential_sets` or `claim_sets`, and at least one
/// claim, each with a path of field names, no path twice and none inside another. Other claim
/// keys (`id`, `values`)
/// are left to the verifier.
fn claim_set(query: &serde_json::Value) -> Result<ClaimSet, &'static str> {
    let dcql = &query["dcql_query"];
    if dcql.get("credential_sets").is_some() {
        return Err("dcql_query must not use credential_sets");
    }
    let credential = match dcql
        .get("credentials")
        .and_then(serde_json::Value::as_array)
    {
        Some(list) if list.len() == 1 => &list[0],
        _ => return Err("dcql_query must request exactly one credential"),
    };
    let credential = credential
        .as_object()
        .ok_or("the credential must be an object")?;
    let credential_id = credential
        .get("id")
        .and_then(serde_json::Value::as_str)
        .filter(|id| !id.is_empty())
        .ok_or("the credential needs a non-empty string id")?;
    if credential.contains_key("claim_sets") {
        return Err("the credential must not use claim_sets");
    }
    let claims = credential
        .get("claims")
        .and_then(serde_json::Value::as_array)
        .filter(|claims| !claims.is_empty())
        .ok_or("the credential must request at least one claim")?;
    let mut paths = Vec::with_capacity(claims.len());
    for claim in claims {
        let steps = claim
            .get("path")
            .and_then(serde_json::Value::as_array)
            .filter(|steps| !steps.is_empty())
            .ok_or("each claim needs a non-empty path list")?;
        let path = steps
            .iter()
            .map(|step| {
                step.as_str()
                    .filter(|s| {
                        (1..=MAX_STEP).contains(&s.chars().count())
                            && !s.chars().any(char::is_control)
                    })
                    .map(str::to_string)
                    .ok_or(STEP_REASON)
            })
            .collect::<Result<Vec<String>, _>>()?;
        paths.push(path);
    }
    paths.sort();
    if paths.windows(2).any(|w| w[0] == w[1]) {
        return Err("a claim path is listed twice");
    }
    // Sorted, a path comes right before every path that extends it. The shorter path would
    // name an object, which can never be bound, so every login would be denied.
    if paths.windows(2).any(|w| w[1].starts_with(&w[0])) {
        return Err("a claim path lies inside another requested claim path");
    }
    Ok(ClaimSet {
        credential_id: credential_id.to_string(),
        paths,
    })
}

/// `https://host[/path]` without user info, query, fragment, whitespace or control characters, and
/// without a trailing slash. `None` if `url` is not of that form.
fn check_url(url: &str) -> Option<String> {
    let rest = url.strip_prefix("https://")?;
    let host = rest.split('/').next().unwrap_or_default();
    let clean = url.len() <= 2048
        && !host.is_empty()
        && url.bytes().all(|b| b.is_ascii_graphic())
        && !url.contains(['?', '#', '@']);
    clean.then(|| url.trim_end_matches('/').to_string())
}

/// Reads the file a config key names: it must be absolute, owned by `owner`, and not
/// writable by group or other.
fn read_absolute(config: &Path, key: &str, file: &Path, owner: u32) -> Result<Vec<u8>, Denial> {
    if !file.is_absolute() {
        return Err(invalid(config, &format!("{key} must be an absolute path")));
    }
    read_checked(file, owner, 0o022)
}

/// Opens `path`, checks the open file (regular file, owned by `owner`, no `forbidden` mode
/// bits, at most [`MAX_FILE`] bytes) and returns its content.
fn read_checked(path: &Path, owner: u32, forbidden: u32) -> Result<Vec<u8>, Denial> {
    let file = File::open(path).map_err(|_| invalid(path, "cannot be opened"))?;
    let meta = file
        .metadata()
        .map_err(|_| invalid(path, "cannot be inspected"))?;
    if !meta.is_file() {
        return Err(invalid(path, "is not a regular file"));
    }
    if meta.uid() != owner {
        return Err(invalid(path, &format!("must be owned by uid {owner}")));
    }
    if meta.mode() & forbidden != 0 {
        return Err(invalid(
            path,
            &format!(
                "mode {:o} is too open (mask {forbidden:03o})",
                meta.mode() & 0o777
            ),
        ));
    }
    let mut content = Vec::new();
    file.take(MAX_FILE + 1)
        .read_to_end(&mut content)
        .map_err(|_| invalid(path, "cannot be read"))?;
    if content.len() as u64 > MAX_FILE {
        return Err(invalid(path, "is larger than 64 KiB"));
    }
    Ok(content)
}

pub(crate) fn invalid(file: &Path, reason: &str) -> Denial {
    Denial::Config {
        file: file.display().to_string(),
        reason: reason.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::atomic::{AtomicUsize, Ordering};

    const QUERY: &str = r#"{"dcql_query":{"credentials":[{"id":"login","claims":[{"path":["given_name"]}]}]},"accepted_issuer_dids":["did:x"],"verification_purpose":{"scope":"s"}}"#;

    /// A query file whose single credential is `credential`.
    fn query_with(credential: &str) -> String {
        format!(
            r#"{{"dcql_query":{{"credentials":[{credential}]}},"accepted_issuer_dids":["did:x"],"verification_purpose":{{"scope":"s"}}}}"#
        )
    }

    fn strings(paths: &[&[&str]]) -> Vec<Vec<String>> {
        paths
            .iter()
            .map(|p| p.iter().map(|s| s.to_string()).collect())
            .collect()
    }
    const PEM: &str = include_str!("../tests/fixtures/test-only/ca.pem");

    /// A temp dir with a valid trust anchor and query file, all mode 0600.
    struct Dir(PathBuf);

    impl Dir {
        fn new() -> Self {
            static N: AtomicUsize = AtomicUsize::new(0);
            let p = std::env::temp_dir().join(format!(
                "pam_swiyu_cfg_{}_{}",
                std::process::id(),
                N.fetch_add(1, Ordering::Relaxed)
            ));
            let _ = fs::remove_dir_all(&p);
            fs::create_dir_all(&p).unwrap();
            let d = Dir(p);
            d.file("ca.pem", PEM, 0o600);
            d.file("query.json", QUERY, 0o600);
            d
        }
        fn path(&self, name: &str) -> PathBuf {
            self.0.join(name)
        }
        fn file(&self, name: &str, content: &str, mode: u32) -> PathBuf {
            let p = self.path(name);
            fs::write(&p, content).unwrap();
            fs::set_permissions(&p, fs::Permissions::from_mode(mode)).unwrap();
            p
        }
        /// Writes pam_swiyu.conf with the required keys plus `extra` lines.
        fn config(&self, extra: &str) -> PathBuf {
            let text = format!(
                "verifier_url = \"https://verifier.example/management/\"\n\
                 trust_anchor = \"{}\"\nquery_file = \"{}\"\n{extra}\n",
                self.path("ca.pem").display(),
                self.path("query.json").display()
            );
            self.file("pam_swiyu.conf", &text, 0o600)
        }
        fn uid(&self) -> u32 {
            fs::metadata(&self.0).unwrap().uid()
        }
        fn load(&self, extra: &str) -> Result<Config, Denial> {
            load(&self.config(extra), self.uid())
        }
        fn reason(&self, extra: &str) -> String {
            match self.load(extra) {
                Err(Denial::Config { reason, .. }) => reason,
                other => panic!("expected a config denial for {extra:?}, got {other:?}"),
            }
        }
    }

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn defaults_are_applied() {
        let d = Dir::new();
        let c = d.load("").unwrap();
        assert_eq!(c.verifier_url, "https://verifier.example/management");
        assert_eq!(c.access_token, None);
        assert_eq!(c.timeout, Duration::from_secs(120));
        assert_eq!(c.poll_interval, Duration::from_secs(2));
        assert!(!c.debug);
        assert_eq!(
            c.qr,
            QrSettings {
                ecc: Ecc::Low,
                quiet_zone: 2,
                scale: Scale::Compact,
                colors: true,
            }
        );
        assert_eq!(c.query, QUERY.as_bytes());
        assert_eq!(c.trust_anchor, PEM.as_bytes());
        assert_eq!(c.keys_file, PathBuf::from("/etc/security/swiyu-keys.toml"));
    }

    #[test]
    fn binding_settings_are_read() {
        // FR-001, FR-012: gecos is the one source; the key file path is configurable.
        let d = Dir::new();
        let c = d
            .load("binding_source = \"gecos\"\nkeys_file = \"/srv/keys/swiyu.toml\"")
            .unwrap();
        assert_eq!(c.keys_file, PathBuf::from("/srv/keys/swiyu.toml"));
    }

    #[test]
    fn other_binding_sources_are_rejected() {
        // FR-001: only gecos is implemented.
        let d = Dir::new();
        for source in ["ldap", "file", "", "GECOS"] {
            let r = d.reason(&format!("binding_source = \"{source}\""));
            assert_eq!(r, "binding_source: only gecos is supported", "{source}");
        }
    }

    #[test]
    fn relative_keys_file_is_rejected() {
        // FR-012: like the other files, the key file path must be absolute.
        let d = Dir::new();
        for path in ["swiyu-keys.toml", "./keys.toml", ""] {
            let r = d.reason(&format!("keys_file = \"{path}\""));
            assert!(r.contains("keys_file"), "{path}: {r}");
        }
    }

    #[test]
    fn all_keys_are_read() {
        let d = Dir::new();
        let c = d
            .load(
                "access_token = \"tok-123\"\ntimeout = 30\npoll_interval = 5\ndebug = true\n\
                 qr_ecc = \"high\"\nqr_quiet_zone = 4\nqr_scale = \"large\"\nqr_colors = false",
            )
            .unwrap();
        assert_eq!(c.access_token.as_ref().map(Secret::expose), Some("tok-123"));
        assert_eq!(c.timeout, Duration::from_secs(30));
        assert_eq!(c.poll_interval, Duration::from_secs(5));
        assert!(c.debug);
        assert_eq!(
            c.qr,
            QrSettings {
                ecc: Ecc::High,
                quiet_zone: 4,
                scale: Scale::Large,
                colors: false,
            }
        );
    }

    #[test]
    fn values_out_of_range_are_rejected() {
        let d = Dir::new();
        for bad in [
            "timeout = 9",
            "timeout = 601",
            "poll_interval = 0",
            "poll_interval = 31",
            "timeout = 10\npoll_interval = 10",
            "qr_quiet_zone = 5",
            "qr_ecc = \"ultra\"",
            "qr_scale = \"huge\"",
            "timeout = \"long\"",
            "debug = 1",
            "qr_colors = \"no\"",
        ] {
            d.reason(bad);
        }
    }

    #[test]
    fn unknown_key_is_rejected() {
        let d = Dir::new();
        let r = d.reason("colour = \"blue\"");
        assert!(r.contains("line 4"), "{r}");
    }

    #[test]
    fn invalid_toml_reports_only_a_line() {
        let d = Dir::new();
        let reason = d.reason("access_token = \"s3cr3t-T0KEN");
        assert!(reason.contains("line 4"), "{reason}");
        assert!(!reason.contains("s3cr3t"), "{reason}");
    }

    #[test]
    fn wrong_type_never_echoes_the_value() {
        let d = Dir::new();
        let reason = d.reason("access_token = 424242");
        assert!(!reason.contains("424242"), "{reason}");
    }

    #[test]
    fn verifier_url_must_be_plain_https() {
        let d = Dir::new();
        for url in [
            "http://verifier.example/management",
            "https://",
            "https:///x",
            "https://verifier.example/m?x=1",
            "https://verifier.example/m#frag",
            "https://verifier.example/m x",
            "https://user:secret@verifier.example/m",
            "https://verifier.example@evil.example/m",
            "ftp://verifier.example",
        ] {
            let p = d.file(
                "pam_swiyu.conf",
                &format!(
                    "verifier_url = \"{url}\"\ntrust_anchor = \"{}\"\nquery_file = \"{}\"\n",
                    d.path("ca.pem").display(),
                    d.path("query.json").display()
                ),
                0o600,
            );
            assert!(
                matches!(load(&p, d.uid()), Err(Denial::Config { .. })),
                "{url} accepted"
            );
        }
    }

    #[test]
    fn required_keys_must_be_present() {
        let d = Dir::new();
        let p = d.file(
            "pam_swiyu.conf",
            "verifier_url = \"https://v.example\"\n",
            0o600,
        );
        assert!(matches!(load(&p, d.uid()), Err(Denial::Config { .. })));
    }

    #[test]
    fn token_must_be_visible_ascii() {
        let d = Dir::new();
        d.reason("access_token = \"\"");
        d.reason("access_token = \"a b\"");
        d.reason("access_token = \"a\\nb\"");
    }

    #[test]
    fn token_is_never_shown_by_debug() {
        let d = Dir::new();
        let c = d.load("access_token = \"s3cr3t-T0KEN\"").unwrap();
        assert!(!format!("{c:?}").contains("s3cr3t"));
    }

    #[test]
    fn missing_config_file_is_rejected() {
        let d = Dir::new();
        assert!(matches!(
            load(&d.path("absent.conf"), d.uid()),
            Err(Denial::Config { .. })
        ));
    }

    #[test]
    fn config_file_with_group_or_other_access_is_rejected() {
        let d = Dir::new();
        let p = d.config("");
        for mode in [0o640, 0o604, 0o620, 0o660] {
            fs::set_permissions(&p, fs::Permissions::from_mode(mode)).unwrap();
            assert!(
                matches!(load(&p, d.uid()), Err(Denial::Config { .. })),
                "mode {mode:o} accepted"
            );
        }
        fs::set_permissions(&p, fs::Permissions::from_mode(0o400)).unwrap();
        assert!(load(&p, d.uid()).is_ok());
    }

    #[test]
    fn wrong_owner_is_rejected_for_every_file() {
        let d = Dir::new();
        let p = d.config("");
        let other = d.uid().wrapping_add(1);
        match load(&p, other) {
            Err(Denial::Config { file, .. }) => assert_eq!(file, p.display().to_string()),
            r => panic!("{r:?}"),
        }
    }

    #[test]
    fn writable_trust_anchor_or_query_is_rejected() {
        for (name, mode) in [("ca.pem", 0o620), ("ca.pem", 0o602), ("query.json", 0o660)] {
            let d = Dir::new();
            let p = d.config("");
            fs::set_permissions(d.path(name), fs::Permissions::from_mode(mode)).unwrap();
            match load(&p, d.uid()) {
                Err(Denial::Config { file, .. }) => assert!(file.ends_with(name), "{file}"),
                r => panic!("{name} {mode:o}: {r:?}"),
            }
        }
    }

    #[test]
    fn readable_trust_anchor_and_query_are_fine() {
        let d = Dir::new();
        let p = d.config("");
        fs::set_permissions(d.path("ca.pem"), fs::Permissions::from_mode(0o644)).unwrap();
        fs::set_permissions(d.path("query.json"), fs::Permissions::from_mode(0o644)).unwrap();
        assert!(load(&p, d.uid()).is_ok());
    }

    #[test]
    fn relative_paths_are_rejected() {
        let d = Dir::new();
        let p = d.file(
            "pam_swiyu.conf",
            "verifier_url = \"https://v.example\"\ntrust_anchor = \"ca.pem\"\nquery_file = \"q.json\"\n",
            0o600,
        );
        assert!(matches!(load(&p, d.uid()), Err(Denial::Config { .. })));
    }

    #[test]
    fn trust_anchor_without_certificate_is_rejected() {
        let d = Dir::new();
        d.file("ca.pem", "not a certificate\n", 0o600);
        assert!(d.reason("").contains("certificate"));
    }

    #[test]
    fn bad_query_files_are_rejected() {
        let big = format!(
            "{{\"dcql_query\":{{}},\"pad\":\"{}\"}}",
            "x".repeat(MAX_FILE as usize)
        );
        for bad in [
            "",
            "not json",
            "[1,2]",
            "{}",
            r#"{"dcql_query":"x"}"#,
            r#"{"dcql_query":[]}"#,
            // FR-005: accepted issuers and the purpose are required.
            r#"{"dcql_query":{},"verification_purpose":{}}"#,
            r#"{"dcql_query":{},"accepted_issuer_dids":[],"verification_purpose":{}}"#,
            r#"{"dcql_query":{},"accepted_issuer_dids":[1],"verification_purpose":{}}"#,
            r#"{"dcql_query":{},"accepted_issuer_dids":["did:x"]}"#,
            r#"{"dcql_query":{},"accepted_issuer_dids":["did:x"],"verification_purpose":"x"}"#,
            big.as_str(),
        ] {
            let d = Dir::new();
            d.file("query.json", bad, 0o600);
            match d.load("") {
                Err(Denial::Config { file, .. }) => assert!(file.ends_with("query.json")),
                r => panic!("{:.40}: {r:?}", bad),
            }
        }
    }

    #[test]
    fn shipped_example_query_is_valid() {
        let d = Dir::new();
        d.file(
            "query.json",
            include_str!("../config/query.example.json"),
            0o600,
        );
        let c = d.load("").unwrap();
        assert_eq!(c.claims.credential_id, "login");
        assert_eq!(
            c.claims.paths,
            strings(&[&["birth_date"], &["family_name"], &["given_name"]])
        );
    }

    #[test]
    fn claim_set_is_sorted_and_nested_paths_kept() {
        // FR-001, FR-003: the claim set is exactly what the query requests, in one order.
        let d = Dir::new();
        d.file(
            "query.json",
            &query_with(
                r#"{"id":"cred-1","format":"dc+sd-jwt","claims":[
                    {"path":["given_name"]},
                    {"id":"loc","path":["address","locality"],"values":["Bern"]},
                    {"path":["document_number"]}]}"#,
            ),
            0o600,
        );
        let c = d.load("").unwrap();
        assert_eq!(c.claims.credential_id, "cred-1");
        assert_eq!(
            c.claims.paths,
            strings(&[
                &["address", "locality"],
                &["document_number"],
                &["given_name"]
            ])
        );
    }

    #[test]
    fn unusable_claim_sets_are_rejected() {
        // FR-006: each rule has its own reason, and the denial names the query file.
        let one = r#"{"id":"login","claims":[{"path":["given_name"]}]}"#;
        let long = "x".repeat(MAX_STEP + 1);
        let cases: Vec<(String, &str)> = vec![
            (
                r#"{"dcql_query":{"credentials":[]},"accepted_issuer_dids":["did:x"],"verification_purpose":{}}"#.into(),
                "dcql_query must request exactly one credential",
            ),
            (
                format!(r#"{{"dcql_query":{{"credentials":[{one},{one}]}},"accepted_issuer_dids":["did:x"],"verification_purpose":{{}}}}"#),
                "dcql_query must request exactly one credential",
            ),
            (
                r#"{"dcql_query":{},"accepted_issuer_dids":["did:x"],"verification_purpose":{}}"#.into(),
                "dcql_query must request exactly one credential",
            ),
            (
                format!(r#"{{"dcql_query":{{"credentials":[{one}],"credential_sets":[]}},"accepted_issuer_dids":["did:x"],"verification_purpose":{{}}}}"#),
                "dcql_query must not use credential_sets",
            ),
            (query_with(r#""login""#), "the credential must be an object"),
            (
                query_with(r#"{"claims":[{"path":["a"]}]}"#),
                "the credential needs a non-empty string id",
            ),
            (
                query_with(r#"{"id":"","claims":[{"path":["a"]}]}"#),
                "the credential needs a non-empty string id",
            ),
            (
                query_with(r#"{"id":"login","claims":[{"path":["a"]}],"claim_sets":[["a"]]}"#),
                "the credential must not use claim_sets",
            ),
            (
                query_with(r#"{"id":"login"}"#),
                "the credential must request at least one claim",
            ),
            (
                query_with(r#"{"id":"login","claims":[]}"#),
                "the credential must request at least one claim",
            ),
            (
                query_with(r#"{"id":"login","claims":["a"]}"#),
                "each claim needs a non-empty path list",
            ),
            (
                query_with(r#"{"id":"login","claims":[{"id":"a"}]}"#),
                "each claim needs a non-empty path list",
            ),
            (
                query_with(r#"{"id":"login","claims":[{"path":"a"}]}"#),
                "each claim needs a non-empty path list",
            ),
            (
                query_with(r#"{"id":"login","claims":[{"path":[]}]}"#),
                "each claim needs a non-empty path list",
            ),
            (
                query_with(r#"{"id":"login","claims":[{"path":["nationalities",0]}]}"#),
                STEP_REASON,
            ),
            (
                query_with(r#"{"id":"login","claims":[{"path":["nationalities",null]}]}"#),
                STEP_REASON,
            ),
            (
                query_with(r#"{"id":"login","claims":[{"path":[""]}]}"#),
                STEP_REASON,
            ),
            (
                query_with(r#"{"id":"login","claims":[{"path":["a\u0001b"]}]}"#),
                STEP_REASON,
            ),
            (
                query_with(&format!(r#"{{"id":"login","claims":[{{"path":["{long}"]}}]}}"#)),
                STEP_REASON,
            ),
            (
                query_with(
                    r#"{"id":"login","claims":[{"path":["a","b"]},{"path":["c"]},{"path":["a","b"]}]}"#,
                ),
                "a claim path is listed twice",
            ),
            (
                query_with(
                    r#"{"id":"login","claims":[{"path":["address","locality"]},{"path":["given_name"]},{"path":["address"]}]}"#,
                ),
                "a claim path lies inside another requested claim path",
            ),
        ];
        for (query, reason) in cases {
            let d = Dir::new();
            d.file("query.json", &query, 0o600);
            match d.load("") {
                Err(Denial::Config { file, reason: r }) => {
                    assert!(file.ends_with("query.json"), "{file}");
                    assert_eq!(r, reason, "{query}");
                }
                other => panic!("{query}: {other:?}"),
            }
        }
        // The longest accepted step.
        let d = Dir::new();
        let ok = "x".repeat(MAX_STEP);
        d.file(
            "query.json",
            &query_with(&format!(
                r#"{{"id":"login","claims":[{{"path":["{ok}"]}}]}}"#
            )),
            0o600,
        );
        assert!(d.load("").is_ok());
    }

    #[test]
    fn shipped_example_query_asks_for_an_encrypted_response() {
        // The swiyu sandbox wallet rejects a request with plain `direct_post` as invalid.
        let v: serde_json::Value =
            serde_json::from_str(include_str!("../config/query.example.json")).expect("json");
        assert_eq!(v["response_mode"], "direct_post.jwt");
    }

    #[test]
    fn directory_instead_of_file_is_rejected() {
        let d = Dir::new();
        let sub = d.path("sub");
        fs::create_dir(&sub).unwrap();
        fs::set_permissions(&sub, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(matches!(load(&sub, d.uid()), Err(Denial::Config { .. })));
    }
}
