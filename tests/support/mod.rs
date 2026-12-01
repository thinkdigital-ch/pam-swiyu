//! Shared by the flow tests: a stand-in swiyu verifier over TLS on 127.0.0.1, a helper that
//! writes a configuration and a binding key file pointing at it, and the expected binding
//! value for a person. Uses the TEST-ONLY certificates in `tests/fixtures/test-only/` and
//! TEST-ONLY keys.

#![allow(
    dead_code,
    reason = "each test binary uses a different part of this module"
)]
#![allow(
    clippy::expect_used,
    reason = "test support: a failed setup step aborts the test"
)]

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use core::ffi::{c_char, c_int, c_void};
use native_tls::{Identity, TlsAcceptor};
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

/// `struct pam_conv`: the conversation function libpam calls, and its data pointer.
#[repr(C)]
pub struct PamConv {
    /// The conversation function.
    pub conv: extern "C" fn(c_int, *mut *const c_void, *mut *mut c_void, *mut c_void) -> c_int,
    /// Passed back to `conv` unchanged.
    pub appdata_ptr: *mut c_void,
}

#[link(name = "pam")]
unsafe extern "C" {
    /// Starts a PAM transaction whose service files are read from `confdir`.
    pub fn pam_start_confdir(
        service: *const c_char,
        user: *const c_char,
        conv: *const PamConv,
        confdir: *const c_char,
        pamh: *mut *mut c_void,
    ) -> c_int;
    /// Runs the service's auth stack.
    pub fn pam_authenticate(pamh: *mut c_void, flags: c_int) -> c_int;
    /// Runs the service's setcred stack.
    pub fn pam_setcred(pamh: *mut c_void, flags: c_int) -> c_int;
    /// Ends the transaction; libpam unloads the modules it loaded.
    pub fn pam_end(pamh: *mut c_void, status: c_int) -> c_int;
}

unsafe extern "C" {
    /// libc `calloc`: libpam frees conversation responses with `free`.
    pub fn calloc(n: usize, size: usize) -> *mut c_void;
    /// libc `strdup`.
    pub fn strdup(s: *const c_char) -> *mut c_char;
}

/// `struct pam_response`.
#[repr(C)]
pub struct PamResponse {
    /// The answer, malloc'd.
    pub resp: *mut c_char,
    /// Unused, 0.
    pub retcode: c_int,
}

/// `PAM_SUCCESS`.
pub const PAM_SUCCESS: c_int = 0;
/// `PAM_ESTABLISH_CRED`: the flag sshd passes to `pam_setcred` after a login.
pub const PAM_ESTABLISH_CRED: c_int = 0x2;

/// `PAM_AUTH_ERR`: authentication denied.
pub const PAM_AUTH_ERR: c_int = 7;
/// `PAM_CONV_ERR`: the conversation failed.
pub const PAM_CONV_ERR: c_int = 19;

/// A conversation function that refuses every prompt.
pub extern "C" fn refuse_conversation(
    _num_msg: c_int,
    _msg: *mut *const c_void,
    _resp: *mut *mut c_void,
    _appdata: *mut c_void,
) -> c_int {
    PAM_CONV_ERR
}

/// A conversation that answers every prompt with an empty line (Enter) and records nothing.
pub extern "C" fn press_enter(
    num_msg: c_int,
    _msg: *mut *const c_void,
    resp: *mut *mut c_void,
    _appdata: *mut c_void,
) -> c_int {
    let n = usize::try_from(num_msg).expect("num_msg");
    // SAFETY: libpam passes a valid out pointer for the responses; they are malloc'd, as libpam
    // requires, and libpam frees them.
    unsafe {
        let answers = calloc(n, size_of::<PamResponse>()).cast::<PamResponse>();
        for i in 0..n {
            (*answers.add(i)).resp = strdup(c"".as_ptr());
        }
        *resp = answers.cast();
    }
    PAM_SUCCESS
}

/// The cdylib that `cargo build` puts in `target/<profile>/libpam_swiyu.so`, found by walking up
/// from this test binary. Older cargo puts tests in `target/<profile>/deps/`, newer cargo deeper
/// under `target/<profile>/build/`.
#[allow(
    clippy::panic,
    reason = "test support: a missing module aborts the test"
)]
pub fn module_path() -> PathBuf {
    let exe = std::env::current_exe().expect("test binary path");
    // `cargo test` builds only the rlib, never the cdylib, so the module must be built first:
    // `make test` runs `cargo build` before `cargo test`.
    exe.ancestors()
        .map(|dir| dir.join("libpam_swiyu.so"))
        .find(|module| module.is_file())
        .unwrap_or_else(|| {
            panic!(
                "module not built near {} (run `cargo build` first, or use `make test`)",
                exe.display()
            )
        })
}

/// The fixtures directory.
pub fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/test-only")
}

/// A deeplink with the shape and 336-character length of a real one, with a neutral host.
pub const DEEPLINK: &str = "swiyu-verify-sandbox://?client_id=decentralized_identifier%3Adid%3Awebvh%3AQmQTi2NWzSV6aLEF97u6otJYaKX1ppxWwWMjUHJ7S7vg46%3Aidentifier-reg.trust-infra.swiyu-int.admin.ch%3Aapi%3Av1%3Adid%3A3b69a21c-0ee7-4613-af45-440bfa9fcf60&request_uri=https%3A%2F%2Flogin.example%2Foid4vp%2Fapi%2Frequest-object%2F5107b8dc-0483-40b7-a4e6-542f495421f5";

/// The verification id the stand-in hands out by default.
pub const ID: &str = "5107b8dc-0483-40b7-a4e6-542f495421f5";

/// TEST-ONLY binding key `k1`, the active key of every [`Setup`].
pub const KEY_K1: [u8; 32] = [1; 32];
/// TEST-ONLY binding key `k2`, for rotation tests.
pub const KEY_K2: [u8; 32] = [2; 32];
/// The account the flow tests log in as.
pub const USER: &str = "alice";
/// The presented given name.
pub const GIVEN: &str = "Zoë";
/// The presented family name.
pub const FAMILY: &str = "Müller-Lüdenscheidt";
/// The presented birth date.
pub const BIRTH: &str = "1990-04-01";

/// A query file shaped like the shipped example: credential `login`, requesting the given
/// name, family name and birth date.
pub const QUERY: &str = r#"{
  "accepted_issuer_dids": ["did:webvh:example"],
  "dcql_query": {"credentials": [{"id": "login", "format": "dc+sd-jwt",
    "meta": {"vct_values": ["urn:vct:ch.admin.bcs.betaid"]},
    "claims": [{"path": ["given_name"]}, {"path": ["family_name"]}, {"path": ["birth_date"]}]}]},
  "verification_purpose": {"scope": "example.login.v1", "purpose_name": {"default": "Server login"}}
}"#;

/// A query file like [`QUERY`] whose credential `login` requests `paths`, dotted for nesting
/// (`address.locality`), in the order given.
pub fn query_for(paths: &[&str]) -> String {
    let claims: Vec<serde_json::Value> = paths
        .iter()
        .map(|p| serde_json::json!({"path": p.split('.').collect::<Vec<_>>()}))
        .collect();
    serde_json::json!({
        "accepted_issuer_dids": ["did:webvh:example"],
        "dcql_query": {"credentials": [{"id": "login", "format": "dc+sd-jwt", "claims": claims}]},
        "verification_purpose": {"scope": "example.login.v1"}
    })
    .to_string()
}

/// One HTTP answer of the stand-in.
#[derive(Clone, Debug)]
pub struct Reply {
    /// HTTP status.
    pub status: u16,
    /// Body bytes.
    pub body: Vec<u8>,
}

impl Reply {
    /// A JSON answer.
    pub fn json(status: u16, body: &str) -> Self {
        Reply {
            status,
            body: body.as_bytes().to_vec(),
        }
    }
    /// A successful start answer, like the real verifier's.
    pub fn started() -> Self {
        Reply::json(
            200,
            &format!(
                r#"{{"id":"{ID}","request_nonce":"n","state":"PENDING","verification_deeplink":"{DEEPLINK}","verification_url":"https://login.example/oid4vp/api/request-object/{ID}"}}"#
            ),
        )
    }
    /// A poll answer with the given state.
    pub fn state(state: &str) -> Self {
        Reply::json(200, &format!(r#"{{"id":"{ID}","state":"{state}"}}"#))
    }
    /// A `SUCCESS` poll answer whose `wallet_response.credential_subject_data` holds one
    /// credential (DCQL id `login`) with these claims, like the real verifier's (R1).
    pub fn success_with(given: &str, family: &str, birth_date: &str) -> Self {
        Reply::success_subject(serde_json::json!({
            "given_name": given,
            "family_name": family,
            "birth_date": birth_date,
        }))
    }
    /// A `SUCCESS` poll answer whose credential `login` holds the claim object `subject`.
    pub fn success_subject(subject: serde_json::Value) -> Self {
        let body = serde_json::json!({
            "id": ID,
            "state": "SUCCESS",
            "wallet_response": {"credential_subject_data": {"login": [subject]}}
        });
        Reply::json(200, &body.to_string())
    }
}

/// One request the stand-in received.
#[derive(Clone, Debug)]
pub struct Recorded {
    /// HTTP method.
    pub method: String,
    /// Request path.
    pub path: String,
    /// Header names (lower case) and values.
    pub headers: Vec<(String, String)>,
    /// Body bytes.
    pub body: Vec<u8>,
}

impl Recorded {
    /// The value of header `name` (lower case), if present.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    }
}

/// Which certificate the stand-in presents.
#[derive(Clone, Copy)]
pub enum Cert {
    /// Signed by the test CA, which the test config trusts.
    Trusted,
    /// Signed by the rogue CA, which nothing trusts.
    Rogue,
}

struct Script {
    start: Reply,
    polls: Vec<Reply>,
    next_poll: usize,
    delay: Duration,
}

/// A running stand-in verifier. It stops when the test process ends.
pub struct StandIn {
    /// `https://127.0.0.1:<port>`.
    pub origin: String,
    requests: Arc<Mutex<Vec<Recorded>>>,
}

impl StandIn {
    /// Starts a stand-in that answers `start` to the start request, then `polls` in order to
    /// each poll, repeating the last one.
    pub fn start(start: Reply, polls: Vec<Reply>) -> Self {
        Self::with(Cert::Trusted, start, polls, Duration::ZERO)
    }

    /// Like [`StandIn::start`], with a certificate choice and a delay before every answer.
    pub fn with(cert: Cert, start: Reply, polls: Vec<Reply>, delay: Duration) -> Self {
        let p12 = match cert {
            Cert::Trusted => "server.p12",
            Cert::Rogue => "rogue-server.p12",
        };
        let der = fs::read(fixtures().join(p12)).expect("read p12");
        let identity = Identity::from_pkcs12(&der, "test-only").expect("p12 identity");
        let acceptor = Arc::new(TlsAcceptor::new(identity).expect("tls acceptor"));
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let origin = format!(
            "https://127.0.0.1:{}",
            listener.local_addr().expect("addr").port()
        );
        let requests = Arc::new(Mutex::new(Vec::new()));
        let script = Arc::new(Mutex::new(Script {
            start,
            polls,
            next_poll: 0,
            delay,
        }));
        let recorded = Arc::clone(&requests);
        thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let acceptor = Arc::clone(&acceptor);
                let script = Arc::clone(&script);
                let recorded = Arc::clone(&recorded);
                thread::spawn(move || {
                    if let Ok(mut tls) = acceptor.accept(stream) {
                        serve(&mut tls, &script, &recorded);
                    }
                });
            }
        });
        StandIn { origin, requests }
    }

    /// The verifier base to configure: `<origin>/management`.
    pub fn verifier_url(&self) -> String {
        format!("{}/management", self.origin)
    }

    /// Every request received so far.
    pub fn requests(&self) -> Vec<Recorded> {
        self.requests.lock().expect("lock").clone()
    }

    /// Number of poll requests received so far.
    pub fn polls(&self) -> usize {
        self.requests().iter().filter(|r| r.method == "GET").count()
    }
}

fn serve(
    tls: &mut native_tls::TlsStream<TcpStream>,
    script: &Mutex<Script>,
    recorded: &Mutex<Vec<Recorded>>,
) {
    let Some(req) = read_request(tls) else { return };
    let (reply, delay) = {
        let mut s = script.lock().expect("lock");
        let reply = if req.method == "POST" && req.path.ends_with("/api/verifications") {
            s.start.clone()
        } else if req.method == "GET" && req.path.contains("/api/verifications/") {
            let i = s.next_poll.min(s.polls.len().saturating_sub(1));
            s.next_poll += 1;
            s.polls
                .get(i)
                .cloned()
                .unwrap_or_else(|| Reply::json(404, "{}"))
        } else {
            Reply::json(404, "{}")
        };
        (reply, s.delay)
    };
    recorded.lock().expect("lock").push(req);
    thread::sleep(delay);
    let head = format!(
        "HTTP/1.1 {} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        reply.status,
        reply.body.len()
    );
    let _ = tls.write_all(head.as_bytes());
    let _ = tls.write_all(&reply.body);
    let _ = tls.flush();
    let _ = tls.shutdown();
}

fn read_request(tls: &mut impl Read) -> Option<Recorded> {
    let mut buf = Vec::new();
    let mut byte = [0u8; 1];
    while !buf.ends_with(b"\r\n\r\n") {
        if tls.read(&mut byte).ok()? == 0 {
            return None;
        }
        buf.push(byte[0]);
    }
    let head = String::from_utf8(buf).ok()?;
    let mut lines = head.split("\r\n");
    let mut first = lines.next()?.split(' ');
    let method = first.next()?.to_string();
    let path = first.next()?.to_string();
    let headers: Vec<(String, String)> = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(n, v)| (n.trim().to_ascii_lowercase(), v.trim().to_string()))
        .collect();
    let len: usize = headers
        .iter()
        .find(|(n, _)| n == "content-length")
        .and_then(|(_, v)| v.parse().ok())
        .unwrap_or(0);
    let mut body = vec![0u8; len];
    tls.read_exact(&mut body).ok()?;
    Some(Recorded {
        method,
        path,
        headers,
        body,
    })
}

/// A temp dir with pam_swiyu.conf, the test CA as trust anchor, [`QUERY`] and `keys.toml`
/// (active `k1` = [`KEY_K1`]), all mode 0600 and owned by the test user. The config names
/// `keys.toml` as `keys_file`.
pub struct Setup {
    /// The directory.
    pub dir: PathBuf,
}

impl Setup {
    /// Writes a config for `verifier_url` plus `extra` TOML lines, and the key file.
    pub fn new(verifier_url: &str, extra: &str) -> Self {
        static N: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "pam_swiyu_flow_{}_{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("temp dir");
        let s = Setup { dir };
        s.write(
            "ca.pem",
            &fs::read_to_string(fixtures().join("ca.pem")).expect("ca"),
        );
        s.write("query.json", QUERY);
        s.keys("k1", &[("k1", KEY_K1)]);
        s.write(
            "pam_swiyu.conf",
            &format!(
                "verifier_url = \"{verifier_url}\"\ntrust_anchor = \"{}\"\nquery_file = \"{}\"\n\
                 keys_file = \"{}\"\n{extra}\n",
                s.path("ca.pem").display(),
                s.path("query.json").display(),
                s.keys_file().display()
            ),
        );
        s
    }

    /// Rewrites the key file (mode 0600) with `active` and the listed keys, standard base64.
    pub fn keys(&self, active: &str, keys: &[(&str, [u8; 32])]) {
        let mut text = format!("active = \"{active}\"\n\n[keys]\n");
        for (kid, key) in keys {
            text.push_str(&format!("{kid} = \"{}\"\n", STANDARD.encode(key)));
        }
        self.write("keys.toml", &text);
    }

    /// The key file the config names.
    pub fn keys_file(&self) -> PathBuf {
        self.path("keys.toml")
    }

    /// Writes `name` in the dir with mode 0600.
    pub fn write(&self, name: &str, content: &str) {
        let p = self.path(name);
        fs::write(&p, content).expect("write");
        fs::set_permissions(&p, fs::Permissions::from_mode(0o600)).expect("chmod");
    }

    /// Writes the executable script `name` in the dir with mode 0700.
    ///
    /// A child `sh` writes it, so this process never holds a writable descriptor to the file.
    /// Otherwise another test thread that forks while the descriptor is open would keep a copy
    /// until its exec, and running the script in that window fails with ETXTBSY.
    pub fn write_script(&self, name: &str, content: &str) {
        let p = self.path(name);
        let mut child = std::process::Command::new("/bin/sh")
            .args(["-c", "umask 077 && cat > \"$1\" && chmod 700 \"$1\"", "sh"])
            .arg(&p)
            .stdin(std::process::Stdio::piped())
            .spawn()
            .expect("spawn sh");
        child
            .stdin
            .take()
            .expect("stdin")
            .write_all(content.as_bytes())
            .expect("write script");
        assert!(child.wait().expect("wait sh").success(), "write {name}");
    }

    /// A path inside the dir.
    pub fn path(&self, name: &str) -> PathBuf {
        self.dir.join(name)
    }

    /// The config file.
    pub fn config(&self) -> PathBuf {
        self.path("pam_swiyu.conf")
    }

    /// The uid that owns the files: the owner to require in tests.
    pub fn owner(&self) -> u32 {
        fs::metadata(&self.dir).expect("meta").uid()
    }
}

impl Drop for Setup {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

/// The binding value an administrator stores for `user` under [`QUERY`] (given name, family
/// name, birth date), made through the public `pam_swiyu::binding` API with key `kid` = `key`.
pub fn value(
    user: &str,
    kid: &str,
    key: &[u8; 32],
    given: &str,
    family: &str,
    birth: &str,
) -> String {
    value_of(
        user,
        kid,
        key,
        &[
            ("given_name", serde_json::json!(given)),
            ("family_name", serde_json::json!(family)),
            ("birth_date", serde_json::json!(birth)),
        ],
    )
}

/// The binding value for `user` over the claims `pairs` (dotted path, presented value), made
/// through the public `pam_swiyu::binding` API with key `kid` = `key`.
pub fn value_of(
    user: &str,
    kid: &str,
    key: &[u8; 32],
    pairs: &[(&str, serde_json::Value)],
) -> String {
    let claims = pam_swiyu::binding::Claims::new(
        pairs
            .iter()
            .map(|(p, v)| (p.split('.').map(String::from).collect(), v.clone()))
            .collect(),
    );
    let claims = pam_swiyu::binding::normalize(&claims).expect("valid claims");
    let hash = pam_swiyu::binding::mac(key, user, &claims).expect("hmac");
    pam_swiyu::binding::Value {
        kid: kid.to_string(),
        hash,
    }
    .to_string()
}

/// An origin on 127.0.0.1 where nothing listens.
pub fn closed_origin() -> String {
    let l = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = l.local_addr().expect("addr").port();
    drop(l);
    format!("https://127.0.0.1:{port}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn setup_writes_a_private_key_file_named_by_the_config() {
        let s = Setup::new("https://verifier.example", "");
        let meta = fs::metadata(s.keys_file()).expect("keys.toml");
        assert_eq!(meta.mode() & 0o777, 0o600);
        let conf = fs::read_to_string(s.config()).expect("config");
        assert!(conf.contains(&format!("keys_file = \"{}\"", s.keys_file().display())));
        let keys = fs::read_to_string(s.keys_file()).expect("keys");
        assert_eq!(
            keys,
            format!(
                "active = \"k1\"\n\n[keys]\nk1 = \"{}\"\n",
                STANDARD.encode(KEY_K1)
            )
        );
    }

    #[test]
    fn keys_rewrites_the_key_file() {
        let s = Setup::new("https://verifier.example", "");
        s.keys("k2", &[("k1", KEY_K1), ("k2", KEY_K2)]);
        let keys = fs::read_to_string(s.keys_file()).expect("keys");
        assert!(keys.starts_with("active = \"k2\"\n"));
        assert!(keys.contains(&format!("k2 = \"{}\"", STANDARD.encode(KEY_K2))));
        assert_eq!(
            fs::metadata(s.keys_file()).expect("meta").mode() & 0o777,
            0o600
        );
    }

    #[test]
    fn success_with_carries_the_claims() {
        let r = Reply::success_with(GIVEN, FAMILY, BIRTH);
        let v: serde_json::Value = serde_json::from_slice(&r.body).expect("json");
        assert_eq!(v["state"], "SUCCESS");
        let c = &v["wallet_response"]["credential_subject_data"]["login"][0];
        assert_eq!(c["given_name"], GIVEN);
        assert_eq!(c["family_name"], FAMILY);
        assert_eq!(c["birth_date"], BIRTH);
    }

    #[test]
    fn value_is_a_parseable_binding_for_the_key() {
        let v = value(USER, "k1", &KEY_K1, GIVEN, FAMILY, BIRTH);
        assert!(v.starts_with("swiyu2.k1."), "{v}");
        let parsed = pam_swiyu::binding::Value::parse(&v).expect("parse");
        assert_eq!(parsed.to_string(), v);
        assert_ne!(v, value(USER, "k1", &KEY_K2, GIVEN, FAMILY, BIRTH));
        assert_ne!(v, value("bob", "k1", &KEY_K1, GIVEN, FAMILY, BIRTH));
        // Equivalent spellings give the same value (spec 006 FR-007).
        assert_eq!(v, value(USER, "k1", &KEY_K1, "  ZOË ", FAMILY, BIRTH));
        // The claim order does not matter (spec 006 FR-003).
        assert_eq!(
            v,
            value_of(
                USER,
                "k1",
                &KEY_K1,
                &[
                    ("birth_date", serde_json::json!(BIRTH)),
                    ("given_name", serde_json::json!(GIVEN)),
                    ("family_name", serde_json::json!(FAMILY)),
                ]
            )
        );
    }
}
