//! PAM service-module ABI (Linux-PAM), as described in `contracts/pam-abi.md`.
//!
//! Return codes are copied from Linux-PAM's `security/_pam_types.h`. Only the codes this
//! module uses or must never return are defined.

use core::ffi::{c_char, c_int};

/// Opaque PAM handle (`pam_handle_t`). Only ever used behind a raw pointer, never dereferenced.
#[repr(C)]
pub struct PamHandle {
    _private: [u8; 0],
    _marker: core::marker::PhantomData<(*mut u8, core::marker::PhantomPinned)>,
}

/// `PAM_SUCCESS`: the request is granted. The placeholder module never returns it.
pub const PAM_SUCCESS: c_int = 0;
/// `PAM_PERM_DENIED`: permission denied (account management).
pub const PAM_PERM_DENIED: c_int = 6;
/// `PAM_AUTH_ERR`: authentication failure.
pub const PAM_AUTH_ERR: c_int = 7;
/// `PAM_SESSION_ERR`: the session cannot be opened or closed.
pub const PAM_SESSION_ERR: c_int = 14;
/// `PAM_CRED_ERR`: credentials cannot be set.
pub const PAM_CRED_ERR: c_int = 17;
/// `PAM_AUTHTOK_ERR`: the authentication token cannot be changed.
pub const PAM_AUTHTOK_ERR: c_int = 20;
/// `PAM_IGNORE`: "ignore this module". Not a failure, so the module never returns it.
pub const PAM_IGNORE: c_int = 25;

// Test-only switch that makes the placeholder body panic, so tests can prove that no entry
// point lets a panic escape (FR-008). It does not exist in non-test builds.
#[cfg(test)]
thread_local! {
    pub(crate) static PANIC_INJECTION: core::cell::Cell<bool> = const { core::cell::Cell::new(false) };
}

/// Runs `body`, catching any panic so it never unwinds into the C caller (constitution: no
/// panic across the PAM boundary). Returns `body`'s result, or `fail` if `body` panicked.
fn guard<F: FnOnce() -> c_int + std::panic::UnwindSafe>(fail: c_int, body: F) -> c_int {
    std::panic::catch_unwind(body).unwrap_or(fail)
}

/// Placeholder body of every entry point until credential verification exists: denies by
/// returning the entry point's failure `code` (fail closed, FR-007).
fn deny(code: c_int) -> c_int {
    #[cfg(test)]
    if PANIC_INJECTION.get() {
        #[allow(clippy::panic, reason = "test-only panic injection")]
        {
            panic!("injected test panic");
        }
    }
    code
}

/// PAM authentication (`pam_sm_authenticate`). Always returns `PAM_AUTH_ERR`; never lets a
/// panic cross the C boundary.
#[unsafe(no_mangle)]
pub extern "C" fn pam_sm_authenticate(
    _pamh: *mut PamHandle,
    _flags: c_int,
    _argc: c_int,
    _argv: *const *const c_char,
) -> c_int {
    guard(PAM_AUTH_ERR, || deny(PAM_AUTH_ERR))
}

/// PAM credential setting (`pam_sm_setcred`). Always returns `PAM_CRED_ERR`; never lets a
/// panic cross the C boundary.
#[unsafe(no_mangle)]
pub extern "C" fn pam_sm_setcred(
    _pamh: *mut PamHandle,
    _flags: c_int,
    _argc: c_int,
    _argv: *const *const c_char,
) -> c_int {
    guard(PAM_CRED_ERR, || deny(PAM_CRED_ERR))
}

/// PAM account management (`pam_sm_acct_mgmt`). Always returns `PAM_PERM_DENIED`; never lets
/// a panic cross the C boundary.
#[unsafe(no_mangle)]
pub extern "C" fn pam_sm_acct_mgmt(
    _pamh: *mut PamHandle,
    _flags: c_int,
    _argc: c_int,
    _argv: *const *const c_char,
) -> c_int {
    guard(PAM_PERM_DENIED, || deny(PAM_PERM_DENIED))
}

/// PAM session opening (`pam_sm_open_session`). Always returns `PAM_SESSION_ERR`; never lets
/// a panic cross the C boundary.
#[unsafe(no_mangle)]
pub extern "C" fn pam_sm_open_session(
    _pamh: *mut PamHandle,
    _flags: c_int,
    _argc: c_int,
    _argv: *const *const c_char,
) -> c_int {
    guard(PAM_SESSION_ERR, || deny(PAM_SESSION_ERR))
}

/// PAM session closing (`pam_sm_close_session`). Always returns `PAM_SESSION_ERR`; never lets
/// a panic cross the C boundary.
#[unsafe(no_mangle)]
pub extern "C" fn pam_sm_close_session(
    _pamh: *mut PamHandle,
    _flags: c_int,
    _argc: c_int,
    _argv: *const *const c_char,
) -> c_int {
    guard(PAM_SESSION_ERR, || deny(PAM_SESSION_ERR))
}

/// PAM password change (`pam_sm_chauthtok`). Always returns `PAM_AUTHTOK_ERR`; never lets a
/// panic cross the C boundary.
#[unsafe(no_mangle)]
pub extern "C" fn pam_sm_chauthtok(
    _pamh: *mut PamHandle,
    _flags: c_int,
    _argc: c_int,
    _argv: *const *const c_char,
) -> c_int {
    guard(PAM_AUTHTOK_ERR, || deny(PAM_AUTHTOK_ERR))
}

#[cfg(test)]
mod tests {
    use super::*;

    type EntryPoint = extern "C" fn(*mut PamHandle, c_int, c_int, *const *const c_char) -> c_int;

    /// Every exported entry point with the failure code it must always return.
    const ENTRY_POINTS: [(&str, EntryPoint, c_int); 6] = [
        ("pam_sm_authenticate", pam_sm_authenticate, PAM_AUTH_ERR),
        ("pam_sm_setcred", pam_sm_setcred, PAM_CRED_ERR),
        ("pam_sm_acct_mgmt", pam_sm_acct_mgmt, PAM_PERM_DENIED),
        ("pam_sm_open_session", pam_sm_open_session, PAM_SESSION_ERR),
        (
            "pam_sm_close_session",
            pam_sm_close_session,
            PAM_SESSION_ERR,
        ),
        ("pam_sm_chauthtok", pam_sm_chauthtok, PAM_AUTHTOK_ERR),
    ];

    fn assert_fails_closed(name: &str, got: c_int, want: c_int) {
        assert_eq!(got, want, "{name} returned {got}, expected {want}");
        assert_ne!(got, PAM_SUCCESS, "{name} must never return PAM_SUCCESS");
        assert_ne!(got, PAM_IGNORE, "{name} must never return PAM_IGNORE");
    }

    /// Calls one entry point with null handle and no arguments.
    fn call_plain(f: EntryPoint) -> c_int {
        f(core::ptr::null_mut(), 0, 0, core::ptr::null())
    }

    /// Calls one entry point with odd flags and a non-null but dangling argv.
    fn call_odd(f: EntryPoint) -> c_int {
        let argv: *const *const c_char = core::ptr::NonNull::dangling().as_ptr();
        f(core::ptr::null_mut(), -1, 3, argv)
    }

    // --- FR-007: fail closed, one test per entry point -------------------------------------

    #[test]
    fn authenticate_fails_closed() {
        assert_fails_closed(
            "pam_sm_authenticate",
            call_plain(pam_sm_authenticate),
            PAM_AUTH_ERR,
        );
        assert_fails_closed(
            "pam_sm_authenticate",
            call_odd(pam_sm_authenticate),
            PAM_AUTH_ERR,
        );
    }

    #[test]
    fn setcred_fails_closed() {
        assert_fails_closed("pam_sm_setcred", call_plain(pam_sm_setcred), PAM_CRED_ERR);
        assert_fails_closed("pam_sm_setcred", call_odd(pam_sm_setcred), PAM_CRED_ERR);
    }

    #[test]
    fn acct_mgmt_fails_closed() {
        assert_fails_closed(
            "pam_sm_acct_mgmt",
            call_plain(pam_sm_acct_mgmt),
            PAM_PERM_DENIED,
        );
        assert_fails_closed(
            "pam_sm_acct_mgmt",
            call_odd(pam_sm_acct_mgmt),
            PAM_PERM_DENIED,
        );
    }

    #[test]
    fn open_session_fails_closed() {
        assert_fails_closed(
            "pam_sm_open_session",
            call_plain(pam_sm_open_session),
            PAM_SESSION_ERR,
        );
        assert_fails_closed(
            "pam_sm_open_session",
            call_odd(pam_sm_open_session),
            PAM_SESSION_ERR,
        );
    }

    #[test]
    fn close_session_fails_closed() {
        assert_fails_closed(
            "pam_sm_close_session",
            call_plain(pam_sm_close_session),
            PAM_SESSION_ERR,
        );
        assert_fails_closed(
            "pam_sm_close_session",
            call_odd(pam_sm_close_session),
            PAM_SESSION_ERR,
        );
    }

    #[test]
    fn chauthtok_fails_closed() {
        assert_fails_closed(
            "pam_sm_chauthtok",
            call_plain(pam_sm_chauthtok),
            PAM_AUTHTOK_ERR,
        );
        assert_fails_closed(
            "pam_sm_chauthtok",
            call_odd(pam_sm_chauthtok),
            PAM_AUTHTOK_ERR,
        );
    }

    // --- FR-008: no panic crosses the boundary ---------------------------------------------

    /// Turns panic injection on for its lifetime; turns it off again on drop, even when an
    /// assertion fails.
    struct InjectPanic;

    impl InjectPanic {
        fn on() -> Self {
            PANIC_INJECTION.set(true);
            InjectPanic
        }
    }

    impl Drop for InjectPanic {
        fn drop(&mut self) {
            PANIC_INJECTION.set(false);
        }
    }

    #[test]
    fn guard_returns_fail_code_on_panic() {
        assert_eq!(guard(PAM_AUTH_ERR, || panic!("boom")), PAM_AUTH_ERR);
    }

    #[test]
    fn guard_passes_through_body_result() {
        assert_eq!(guard(PAM_AUTH_ERR, || PAM_SESSION_ERR), PAM_SESSION_ERR);
    }

    #[test]
    fn every_entry_point_catches_panic() {
        for (name, f, want) in ENTRY_POINTS {
            let _inject = InjectPanic::on();
            assert_fails_closed(name, call_plain(f), want);
        }
    }

    #[test]
    fn panic_injection_is_off_by_default() {
        assert!(!PANIC_INJECTION.get());
    }
}
