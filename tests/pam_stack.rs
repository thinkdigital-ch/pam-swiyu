//! Integration test (SC-004): load the built module through the real Linux-PAM library and
//! check that a PAM stack using it denies every request, without crashing this process.
//!
//! Needs `libpam0g-dev` (the `libpam.so` link library) and a prior `cargo build` (see `make test`). Writes only to a temporary directory;
//! never touches `/etc/pam.d/`.

#![allow(
    clippy::expect_used,
    clippy::panic,
    reason = "test code: a failed setup step should abort the test with a message"
)]

use core::ffi::{c_char, c_int, c_void};
use std::ffi::CString;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

const PAM_SUCCESS: c_int = 0;
const PAM_AUTH_ERR: c_int = 7;
const PAM_CONV_ERR: c_int = 19;
const PAM_IGNORE: c_int = 25;
const PAM_ESTABLISH_CRED: c_int = 0x2;
const PAM_UPDATE_AUTHTOK: c_int = 0x2000;

/// `struct pam_conv`.
#[repr(C)]
struct PamConv {
    conv: extern "C" fn(c_int, *mut *const c_void, *mut *mut c_void, *mut c_void) -> c_int,
    appdata_ptr: *mut c_void,
}

/// A conversation function that refuses every prompt.
extern "C" fn refuse_conversation(
    _num_msg: c_int,
    _msg: *mut *const c_void,
    _resp: *mut *mut c_void,
    _appdata: *mut c_void,
) -> c_int {
    PAM_CONV_ERR
}

#[link(name = "pam")]
unsafe extern "C" {
    fn pam_start_confdir(
        service: *const c_char,
        user: *const c_char,
        conv: *const PamConv,
        confdir: *const c_char,
        pamh: *mut *mut c_void,
    ) -> c_int;
    fn pam_authenticate(pamh: *mut c_void, flags: c_int) -> c_int;
    fn pam_setcred(pamh: *mut c_void, flags: c_int) -> c_int;
    fn pam_acct_mgmt(pamh: *mut c_void, flags: c_int) -> c_int;
    fn pam_open_session(pamh: *mut c_void, flags: c_int) -> c_int;
    fn pam_close_session(pamh: *mut c_void, flags: c_int) -> c_int;
    fn pam_chauthtok(pamh: *mut c_void, flags: c_int) -> c_int;
    fn pam_end(pamh: *mut c_void, status: c_int) -> c_int;
}

/// The cdylib that `cargo build` puts in `target/<profile>/libpam_swiyu.so`, found by walking up
/// from this test binary. Older cargo puts tests in `target/<profile>/deps/`, newer cargo deeper
/// under `target/<profile>/build/`.
fn module_path() -> PathBuf {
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

/// A fresh, unique temporary directory holding a PAM service file that uses the module, with
/// `args`, for every management group.
fn write_service(service: &str, module: &Path, args: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("pam-swiyu-test-{}-{nanos}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("create temp dir");
    let m = format!("{} {args}", module.display());
    let config = format!(
        "auth required {m}\naccount required {m}\npassword required {m}\nsession required {m}\n"
    );
    std::fs::write(dir.join(service), config).expect("write service file");
    dir
}

fn assert_failure(call: &str, got: c_int) {
    assert_ne!(got, PAM_SUCCESS, "{call} must not succeed");
    assert_ne!(got, PAM_IGNORE, "{call} must not return PAM_IGNORE");
}

#[test]
fn pam_stack_with_module_denies_everything() {
    let module = module_path();
    let service = "pam-swiyu-test";
    let confdir = write_service(service, &module, "");

    let c_service = CString::new(service).expect("service name");
    let c_user = CString::new("nobody").expect("user name");
    let c_confdir = CString::new(confdir.to_str().expect("utf-8 temp path")).expect("confdir");
    let conv = PamConv {
        conv: refuse_conversation,
        appdata_ptr: core::ptr::null_mut(),
    };
    let mut pamh: *mut c_void = core::ptr::null_mut();

    // SAFETY: all pointers point to live, NUL-terminated strings or initialised structs that
    // outlive the PAM transaction; `pamh` is a valid out-pointer.
    let started = unsafe {
        pam_start_confdir(
            c_service.as_ptr(),
            c_user.as_ptr(),
            &conv,
            c_confdir.as_ptr(),
            &mut pamh,
        )
    };
    assert_eq!(started, PAM_SUCCESS, "pam_start_confdir failed");
    assert!(!pamh.is_null());

    // SAFETY: `pamh` is the live handle returned by pam_start_confdir and ended only below.
    let results = unsafe {
        [
            ("pam_authenticate", pam_authenticate(pamh, 0)),
            ("pam_setcred", pam_setcred(pamh, PAM_ESTABLISH_CRED)),
            ("pam_acct_mgmt", pam_acct_mgmt(pamh, 0)),
            ("pam_open_session", pam_open_session(pamh, 0)),
            ("pam_close_session", pam_close_session(pamh, 0)),
            ("pam_chauthtok", pam_chauthtok(pamh, PAM_UPDATE_AUTHTOK)),
        ]
    };
    // SAFETY: `pamh` is live and is not used after this call.
    unsafe { pam_end(pamh, results[0].1) };
    std::fs::remove_dir_all(&confdir).expect("remove temp dir");

    assert_eq!(
        results[0].1, PAM_AUTH_ERR,
        "pam_authenticate must return PAM_AUTH_ERR"
    );
    for (call, got) in results {
        assert_failure(call, got);
    }
}

/// T024: through the real libpam, a `config=` argument naming an unsafe file is refused, and
/// authentication denies without crashing this process. The file is mode 0644, and owned by
/// the test user: refused when not root (owner) and when root (mode).
#[test]
fn unsafe_config_file_denies() {
    let module = module_path();
    let service = "pam-swiyu-test-config";
    let config = std::env::temp_dir().join(format!("pam-swiyu-test-{}.conf", std::process::id()));
    std::fs::write(
        &config,
        "verifier_url = \"https://127.0.0.1:9/management\"\n",
    )
    .expect("write config");
    std::fs::set_permissions(&config, std::os::unix::fs::PermissionsExt::from_mode(0o644))
        .expect("chmod config");
    let confdir = write_service(service, &module, &format!("config={}", config.display()));

    let c_service = CString::new(service).expect("service name");
    let c_user = CString::new("nobody").expect("user name");
    let c_confdir = CString::new(confdir.to_str().expect("utf-8 temp path")).expect("confdir");
    let conv = PamConv {
        conv: refuse_conversation,
        appdata_ptr: core::ptr::null_mut(),
    };
    let mut pamh: *mut c_void = core::ptr::null_mut();
    // SAFETY: as in pam_stack_with_module_denies_everything.
    let started = unsafe {
        pam_start_confdir(
            c_service.as_ptr(),
            c_user.as_ptr(),
            &conv,
            c_confdir.as_ptr(),
            &mut pamh,
        )
    };
    assert_eq!(started, PAM_SUCCESS, "pam_start_confdir failed");
    // SAFETY: `pamh` is the live handle returned above and ended right after.
    let got = unsafe { pam_authenticate(pamh, 0) };
    // SAFETY: `pamh` is live and is not used after this call.
    unsafe { pam_end(pamh, got) };
    std::fs::remove_dir_all(&confdir).expect("remove temp dir");
    std::fs::remove_file(&config).expect("remove config");
    assert_eq!(
        got, PAM_AUTH_ERR,
        "pam_authenticate must return PAM_AUTH_ERR"
    );
}

mod support;

/// `struct pam_message`.
#[repr(C)]
struct PamMessage {
    style: c_int,
    text: *const c_char,
}

/// `struct pam_response`.
#[repr(C)]
struct PamResponse {
    resp: *mut c_char,
    retcode: c_int,
}

unsafe extern "C" {
    fn calloc(n: usize, size: usize) -> *mut c_void;
    fn strdup(s: *const c_char) -> *mut c_char;
}

/// Every conversation call: its messages as (style, text).
static CALLS: std::sync::Mutex<Vec<Vec<(c_int, String)>>> = std::sync::Mutex::new(Vec::new());

/// A conversation that records the messages and answers every prompt with an empty line, as a
/// user pressing Enter would. The responses are malloc'd, as libpam requires.
extern "C" fn enter_conversation(
    num_msg: c_int,
    msg: *mut *const c_void,
    resp: *mut *mut c_void,
    _appdata: *mut c_void,
) -> c_int {
    let n = usize::try_from(num_msg).expect("num_msg");
    let mut seen = Vec::new();
    // SAFETY: libpam passes num_msg pointers to struct pam_message with NUL-terminated text,
    // and a valid out pointer for the responses.
    unsafe {
        for i in 0..n {
            let m = &*(*msg.add(i)).cast::<PamMessage>();
            let text = std::ffi::CStr::from_ptr(m.text)
                .to_string_lossy()
                .into_owned();
            seen.push((m.style, text));
        }
        let answers = calloc(n, size_of::<PamResponse>()).cast::<PamResponse>();
        for i in 0..n {
            (*answers.add(i)).resp = strdup(c"".as_ptr());
        }
        *resp = answers.cast();
    }
    CALLS.lock().expect("lock").push(seen);
    PAM_SUCCESS
}

/// FR-007 through the real libpam conversation: the QR code (PAM_TEXT_INFO) and the Enter
/// prompt (PAM_PROMPT_ECHO_OFF) arrive in one call, then the module polls, logs a verified
/// success, and still denies. The config must be root-owned, so this runs only as root (CI).
#[test]
fn qr_and_prompt_arrive_in_one_conversation_call() {
    let s = support::StandIn::start(
        support::Reply::started(),
        vec![support::Reply::state("SUCCESS")],
    );
    let setup = support::Setup::new(&s.verifier_url(), "poll_interval = 1");
    if setup.owner() != 0 {
        eprintln!("skipped: needs root, because the module requires a root-owned config");
        return;
    }
    let module = module_path();
    let service = "pam-swiyu-test-conv";
    let confdir = write_service(
        service,
        &module,
        &format!("config={}", setup.config().display()),
    );
    let c_service = CString::new(service).expect("service name");
    let c_user = CString::new("nobody").expect("user name");
    let c_confdir = CString::new(confdir.to_str().expect("utf-8 temp path")).expect("confdir");
    let conv = PamConv {
        conv: enter_conversation,
        appdata_ptr: core::ptr::null_mut(),
    };
    let mut pamh: *mut c_void = core::ptr::null_mut();
    // SAFETY: as in pam_stack_with_module_denies_everything.
    let started = unsafe {
        pam_start_confdir(
            c_service.as_ptr(),
            c_user.as_ptr(),
            &conv,
            c_confdir.as_ptr(),
            &mut pamh,
        )
    };
    assert_eq!(started, PAM_SUCCESS, "pam_start_confdir failed");
    // SAFETY: `pamh` is the live handle returned above and ended right after.
    let got = unsafe { pam_authenticate(pamh, 0) };
    // SAFETY: `pamh` is live and is not used after this call.
    unsafe { pam_end(pamh, got) };
    std::fs::remove_dir_all(&confdir).expect("remove temp dir");

    assert_eq!(got, PAM_AUTH_ERR, "a verified success must still deny");
    let calls = CALLS.lock().expect("lock").clone();
    assert_eq!(calls.len(), 1, "one conversation call: {calls:?}");
    let call = &calls[0];
    assert_eq!(call.len(), 2);
    assert_eq!(call[0].0, 4, "first message is PAM_TEXT_INFO");
    assert!(call[0].1.starts_with("\x1b[97;40m\n"), "the QR code");
    assert_eq!(call[1], (1, pam_swiyu::auth::PROMPT.to_string()));
    assert_eq!(s.polls(), 1);
}
