//! Feature 005: a login through the real libpam must never let the module be unloaded while
//! code inside it is still due to run.
//!
//! Rust std inside `pam_swiyu.so` registers a thread-exit cleanup through a `pthread_key` whose
//! destructor lives in the module. glibc keeps a loaded object mapped for C++-style thread-local
//! destructors, but not for `pthread_key` destructors, and at thread exit it runs the first kind
//! before the second. So when a thread that used the module exits after its `pam_end`, a
//! `dlclose` on another thread (every `pam_end` does one) can unmap the module just before that
//! thread runs the module's key destructor: SIGSEGV in the host process. Linking the module with
//! `-z nodelete` (`build.rs`) keeps it mapped. A crash here kills this test binary, which
//! `cargo test` reports as a failure.
//!
//! The module refuses a config file not owned by root, so these tests run only as root (CI).
//! They live in their own binary: no other test may load the module before the first one creates
//! its key, and the two must not overlap.

#![allow(
    clippy::expect_used,
    clippy::panic,
    reason = "test code: a failed setup step should abort the test with a message"
)]

use core::ffi::{c_int, c_void};
use std::ffi::CString;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};
use support::{
    PAM_AUTH_ERR, PAM_ESTABLISH_CRED, PamConv, module_path, pam_authenticate, pam_end, pam_setcred,
    pam_start_confdir, press_enter, refuse_conversation,
};

mod support;

unsafe extern "C" {
    fn pthread_key_create(key: *mut u32, dtor: Option<unsafe extern "C" fn(*mut c_void)>) -> c_int;
    fn pthread_setspecific(key: u32, value: *const c_void) -> c_int;
}

/// The tests run one at a time: each must control every load and unload of the module.
static SERIAL: Mutex<()> = Mutex::new(());
/// Set by [`hold`] once an exiting thread has reached its `pthread_key` destructors.
static IN_KEY_DTORS: AtomicBool = AtomicBool::new(false);
/// Set by the main thread once the unrelated PAM call is done.
static UNLOAD_DONE: AtomicBool = AtomicBool::new(false);

/// This test's `pthread_key`, created before anything in this process loads the module. glibc
/// runs key destructors in key order, so [`hold`] runs before the module's own destructor.
fn hold_key() -> u32 {
    static KEY: OnceLock<u32> = OnceLock::new();
    *KEY.get_or_init(|| {
        let mut key = 0;
        // SAFETY: a valid out pointer and a destructor with the C signature glibc expects.
        assert_eq!(unsafe { pthread_key_create(&mut key, Some(hold)) }, 0);
        key
    })
}

/// Key destructor: holds the exiting thread after glibc ran its thread-local destructors (the
/// module is no longer pinned) and before the module's key destructor, until the main thread
/// has made an unrelated PAM call, or for 10 s at most.
unsafe extern "C" fn hold(_value: *mut c_void) {
    IN_KEY_DTORS.store(true, Ordering::SeqCst);
    let start = Instant::now();
    while !UNLOAD_DONE.load(Ordering::SeqCst) && start.elapsed() < Duration::from_secs(10) {
        std::hint::spin_loop();
    }
}

/// A temporary PAM config directory with two services: `swiyu` uses the module with `config`,
/// `other` uses only `pam_permit.so`, so its `pam_end` unloads nothing but sweeps unused objects.
fn services(config: &Path) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("pam-swiyu-unload-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("create temp dir");
    std::fs::write(
        dir.join("swiyu"),
        format!(
            "auth required {} config={}\n",
            module_path().display(),
            config.display()
        ),
    )
    .expect("swiyu service file");
    std::fs::write(dir.join("other"), "auth required pam_permit.so\n").expect("other service");
    dir
}

/// A conversation function, as libpam calls it.
type Conv = extern "C" fn(c_int, *mut *const c_void, *mut *mut c_void, *mut c_void) -> c_int;

/// One full transaction for `nobody`: start, authenticate, set credentials, end. Returns the
/// authenticate result.
fn login(service: &str, dir: &Path, conv: Conv) -> c_int {
    let c_service = CString::new(service).expect("service name");
    let c_user = CString::new("nobody").expect("user name");
    let c_dir = CString::new(dir.to_str().expect("utf-8 temp path")).expect("confdir");
    let conv = PamConv {
        conv,
        appdata_ptr: core::ptr::null_mut(),
    };
    let mut pamh: *mut c_void = core::ptr::null_mut();
    // SAFETY: valid NUL-terminated strings and conversation that outlive the call; `pamh` is a
    // valid out pointer.
    let started = unsafe {
        pam_start_confdir(
            c_service.as_ptr(),
            c_user.as_ptr(),
            &conv,
            c_dir.as_ptr(),
            &mut pamh,
        )
    };
    assert_eq!(started, 0, "pam_start_confdir failed");
    // SAFETY: `pamh` is the live handle returned above.
    let got = unsafe { pam_authenticate(pamh, 0) };
    // SAFETY: as above. Its result does not matter here, only that it runs the module.
    unsafe { pam_setcred(pamh, PAM_ESTABLISH_CRED) };
    // SAFETY: `pamh` is live and is not used after this call.
    unsafe { pam_end(pamh, got) };
    got
}

/// Whether the module is mapped into this process.
fn module_mapped() -> bool {
    std::fs::read_to_string("/proc/self/maps")
        .expect("read /proc/self/maps")
        .contains("libpam_swiyu.so")
}

/// The guided race: a login thread that used the module exits while the main thread makes an
/// unrelated PAM call. On a module that can be unloaded, the call unmaps it and the exiting
/// thread then runs the module's key destructor in unmapped memory. Asserts the module is still
/// mapped after the unrelated call. Returns the login's authenticate result, or `None` when not
/// run as root.
fn exit_during_unload(verifier_url: &str, extra: &str, conv: Conv) -> Option<c_int> {
    let key = hold_key();
    let setup = support::Setup::new(verifier_url, extra);
    if setup.owner() != 0 {
        eprintln!(
            "skipped: the module refuses a config not owned by root, so this runs only as root"
        );
        return None;
    }
    let dir = services(&setup.config());
    IN_KEY_DTORS.store(false, Ordering::SeqCst);
    UNLOAD_DONE.store(false, Ordering::SeqCst);

    let d = dir.clone();
    let thread = std::thread::spawn(move || {
        // SAFETY: the key is live; a non-null value makes glibc call `hold` when this thread exits.
        assert_eq!(
            unsafe { pthread_setspecific(key, core::ptr::dangling::<c_void>()) },
            0
        );
        login("swiyu", &d, conv)
    });
    // The login itself may take up to its timeout before the thread exits.
    let start = Instant::now();
    while !IN_KEY_DTORS.load(Ordering::SeqCst) && start.elapsed() < Duration::from_secs(30) {
        std::thread::yield_now();
    }
    assert!(
        IN_KEY_DTORS.load(Ordering::SeqCst),
        "the login thread never reached its key destructors"
    );
    login("other", &dir, refuse_conversation);
    let mapped = module_mapped();
    UNLOAD_DONE.store(true, Ordering::SeqCst);
    let got = thread.join().expect("login thread");
    std::fs::remove_dir_all(&dir).expect("remove temp dir");
    assert!(mapped, "the module must stay mapped after its pam_end");
    Some(got)
}

/// FR-002, FR-003: the guided race with a verifier that cannot be reached (crashed 10 of 10 runs
/// before the fix).
#[test]
fn thread_exit_after_unload_does_not_crash() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(got) = exit_during_unload(&support::closed_origin(), "", refuse_conversation) {
        assert_eq!(got, PAM_AUTH_ERR, "an unreachable verifier must deny");
    }
}

/// FR-003: the guided race after a login that timed out (the verifier stays pending).
#[test]
fn thread_exit_after_timed_out_login_does_not_crash() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let s = support::StandIn::start(
        support::Reply::started(),
        vec![support::Reply::state("PENDING")],
    );
    if let Some(got) = exit_during_unload(&s.verifier_url(), "timeout = 10", press_enter) {
        assert_eq!(got, PAM_AUTH_ERR, "a timed-out login must deny");
        assert!(
            s.polls() > 0,
            "the login must have polled before timing out"
        );
    }
}

/// FR-003, FR-004, FR-006: many short-lived threads log in and exit while the main thread keeps
/// making unrelated PAM calls. No crash, and every login is denied. A stress test, not the
/// regression guard: the unguided race is too narrow to hit on demand, so it passes on a module
/// that can be unloaded too; `thread_exit_after_unload_does_not_crash` is the guard.
#[test]
fn concurrent_login_threads_do_not_crash() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    hold_key();
    let setup = support::Setup::new(&support::closed_origin(), "");
    if setup.owner() != 0 {
        eprintln!(
            "skipped: the module refuses a config not owned by root, so this runs only as root"
        );
        return;
    }
    let dir = services(&setup.config());
    for _ in 0..50 {
        let threads: Vec<_> = (0..8)
            .map(|_| {
                let d = dir.clone();
                std::thread::spawn(move || login("swiyu", &d, refuse_conversation))
            })
            .collect();
        login("other", &dir, refuse_conversation);
        for t in threads {
            assert_eq!(
                t.join().expect("login thread"),
                PAM_AUTH_ERR,
                "an unreachable verifier must deny"
            );
        }
    }
    std::fs::remove_dir_all(&dir).expect("remove temp dir");
}
