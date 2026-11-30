//! Shared by the flow tests: a stand-in swiyu verifier over TLS on 127.0.0.1, and a helper that
//! writes a configuration pointing at it. Uses the TEST-ONLY certificates in
//! `tests/fixtures/test-only/`.

#![allow(
    dead_code,
    reason = "each test binary uses a different part of this module"
)]
#![allow(
    clippy::expect_used,
    reason = "test support: a failed setup step aborts the test"
)]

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

/// The fixtures directory.
pub fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/test-only")
}

/// The real 336-character deeplink the test verifier returned on 2026-11-30.
pub const DEEPLINK: &str = "swiyu-verify-sandbox://?client_id=decentralized_identifier%3Adid%3Awebvh%3AQmQTi2NWzSV6aLEF97u6otJYaKX1ppxWwWMjUHJ7S7vg46%3Aidentifier-reg.trust-infra.swiyu-int.admin.ch%3Aapi%3Av1%3Adid%3A3b69a21c-0ee7-4613-af45-440bfa9fcf60&request_uri=https%3A%2F%2Flogin.test.li%2Foid4vp%2Fapi%2Frequest-object%2F5107b8dc-0483-40b7-a4e6-542f495421f5";

/// The verification id the stand-in hands out by default.
pub const ID: &str = "5107b8dc-0483-40b7-a4e6-542f495421f5";

/// A query file like the one that works against the test verifier.
pub const QUERY: &str = r#"{
  "accepted_issuer_dids": ["did:webvh:example"],
  "dcql_query": {"credentials": [{"id": "login", "format": "dc+sd-jwt",
    "meta": {"vct_values": ["urn:vct:ch.admin.bcs.betaid"]},
    "claims": [{"path": ["given_name"]}]}]},
  "verification_purpose": {"scope": "li.test.login.v1", "purpose_name": {"default": "Server login"}}
}"#;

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
                r#"{{"id":"{ID}","request_nonce":"n","state":"PENDING","verification_deeplink":"{DEEPLINK}","verification_url":"https://login.test.li/oid4vp/api/request-object/{ID}"}}"#
            ),
        )
    }
    /// A poll answer with the given state.
    pub fn state(state: &str) -> Self {
        Reply::json(200, &format!(r#"{{"id":"{ID}","state":"{state}"}}"#))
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

/// A temp dir with pam_swiyu.conf, the test CA as trust anchor and [`QUERY`], all mode 0600
/// and owned by the test user.
pub struct Setup {
    /// The directory.
    pub dir: PathBuf,
}

impl Setup {
    /// Writes a config for `verifier_url` plus `extra` TOML lines.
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
        s.write(
            "pam_swiyu.conf",
            &format!(
                "verifier_url = \"{verifier_url}\"\ntrust_anchor = \"{}\"\nquery_file = \"{}\"\n{extra}\n",
                s.path("ca.pem").display(),
                s.path("query.json").display()
            ),
        );
        s
    }

    /// Writes `name` in the dir with mode 0600.
    pub fn write(&self, name: &str, content: &str) {
        let p = self.path(name);
        fs::write(&p, content).expect("write");
        fs::set_permissions(&p, fs::Permissions::from_mode(0o600)).expect("chmod");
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

/// An origin on 127.0.0.1 where nothing listens.
pub fn closed_origin() -> String {
    let l = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = l.local_addr().expect("addr").port();
    drop(l);
    format!("https://127.0.0.1:{port}")
}
