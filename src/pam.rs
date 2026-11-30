//! PAM service-module ABI (Linux-PAM), as described in `contracts/pam-abi.md`.
//!
//! Return codes and constants are copied from Linux-PAM's `security/_pam_types.h`. Only the
//! codes this module uses or must never return are defined.
//!
//! `pam_sm_authenticate` reads the PAM user, runs one verification (see [`crate::auth`]):
//! it shows the QR code through the application's conversation function, polls the verifier,
//! checks the presented person against the account's binding value (read from its gecos
//! field through NSS) and logs the outcome. It returns `PAM_SUCCESS` only for a granted
//! login. Every other entry point denies every request.

use crate::log::{self, Denial, Level};
use crate::{auth, config};
use core::ffi::{CStr, c_char, c_int, c_void};
use std::ffi::CString;
use std::path::PathBuf;

/// Opaque PAM handle (`pam_handle_t`). Only ever used behind a raw pointer, never dereferenced.
#[repr(C)]
pub struct PamHandle {
    _private: [u8; 0],
    _marker: core::marker::PhantomData<(*mut u8, core::marker::PhantomPinned)>,
}

/// `PAM_SUCCESS`: the request is granted. Only `pam_sm_authenticate` returns it, and only
/// for a login whose presented person matches the account's binding value.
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

/// `PAM_SILENT`: the application asked for no messages, so the QR code cannot be shown.
pub const PAM_SILENT: c_int = 0x8000;

/// `PAM_CONV`: the item type of the application's conversation function.
const PAM_CONV: c_int = 5;
/// `PAM_PROMPT_ECHO_OFF`: a prompt whose answer is not echoed.
const PAM_PROMPT_ECHO_OFF: c_int = 1;
/// `PAM_TEXT_INFO`: an informational message.
const PAM_TEXT_INFO: c_int = 4;

/// Module argument that names the configuration file: `config=<path>`.
const CONFIG_ARG: &[u8] = b"config=";

/// `struct pam_message`.
#[repr(C)]
struct PamMessage {
    msg_style: c_int,
    msg: *const c_char,
}

/// `struct pam_response`.
#[repr(C)]
struct PamResponse {
    resp: *mut c_char,
    resp_retcode: c_int,
}

/// The conversation function: `int (*conv)(int, const struct pam_message **,
/// struct pam_response **, void *)`.
type ConvFn = unsafe extern "C" fn(
    c_int,
    *mut *const PamMessage,
    *mut *mut PamResponse,
    *mut c_void,
) -> c_int;

/// `struct pam_conv`.
#[repr(C)]
struct PamConv {
    conv: Option<ConvFn>,
    appdata_ptr: *mut c_void,
}

#[link(name = "pam")]
unsafe extern "C" {
    fn pam_get_item(pamh: *const PamHandle, item_type: c_int, item: *mut *const c_void) -> c_int;
    fn pam_get_user(pamh: *mut PamHandle, user: *mut *const c_char, prompt: *const c_char)
    -> c_int;
}

/// glibc's `struct passwd` (`<pwd.h>`) on Linux, where `uid_t` and `gid_t` are 32 bits.
#[repr(C)]
struct Passwd {
    pw_name: *mut c_char,
    pw_passwd: *mut c_char,
    pw_uid: u32,
    pw_gid: u32,
    pw_gecos: *mut c_char,
    pw_dir: *mut c_char,
    pw_shell: *mut c_char,
}

/// `ERANGE`: the buffer given to `getpwnam_r` is too small.
const ERANGE: c_int = 34;
/// First buffer size for `getpwnam_r`.
const PW_BUF_START: usize = 1024;
/// Largest buffer `getpwnam_r` gets before the lookup is given up.
const PW_BUF_MAX: usize = 1 << 20;

unsafe extern "C" {
    fn free(p: *mut c_void);
    fn getpwnam_r(
        name: *const c_char,
        pwd: *mut Passwd,
        buf: *mut c_char,
        buflen: usize,
        result: *mut *mut Passwd,
    ) -> c_int;
}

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

/// Returns `code`: the whole body of every entry point but `pam_sm_authenticate` (a failure
/// code, fail closed, FR-007; `PAM_SUCCESS` for `pam_sm_setcred`), and the failure code that
/// one starts from. In test builds it panics when `PANIC_INJECTION` is on.
fn answer(code: c_int) -> c_int {
    #[cfg(test)]
    if PANIC_INJECTION.get() {
        #[allow(clippy::panic, reason = "test-only panic injection")]
        {
            panic!("injected test panic");
        }
    }
    code
}

/// PAM authentication (`pam_sm_authenticate`).
///
/// Reads an optional `config=<path>` module argument (default
/// `/etc/security/pam_swiyu.conf`), starts a verification at the configured verifier, shows
/// its QR code through the conversation function and polls for the result. The outcome is
/// logged through `pam_syslog`. Returns `PAM_SUCCESS` only when the presented person matches
/// the binding value of the PAM user's account, and `PAM_AUTH_ERR` for every other outcome,
/// including a missing or unusable PAM user; never lets a panic cross the C boundary.
#[unsafe(no_mangle)]
pub extern "C" fn pam_sm_authenticate(
    pamh: *mut PamHandle,
    flags: c_int,
    argc: c_int,
    argv: *const *const c_char,
) -> c_int {
    guard(PAM_AUTH_ERR, || authenticate(pamh, flags, argc, argv))
}

/// Body of [`pam_sm_authenticate`].
fn authenticate(
    pamh: *mut PamHandle,
    flags: c_int,
    argc: c_int,
    argv: *const *const c_char,
) -> c_int {
    // Every failure below returns this code; answer() is also where tests inject a panic.
    let code = answer(PAM_AUTH_ERR);
    if pamh.is_null() {
        return code;
    }
    // SAFETY: libpam passes argc entries of argv, each a NUL-terminated string or null, and
    // keeps them alive for the duration of this call.
    let path = unsafe { config_arg(argc, argv) }.unwrap_or_else(|| config::DEFAULT_PATH.into());
    let result = if flags & PAM_SILENT != 0 {
        Err(Denial::NoConversation("PAM_SILENT is set"))
    } else {
        user(pamh).and_then(|user| {
            auth::run(
                &path,
                0,
                &user,
                gecos,
                |qr, text| converse(pamh, qr, text),
                |level, msg| log::write(pamh, level, msg),
            )
        })
    };
    match result {
        Ok(granted) => {
            log::write(pamh, Level::Notice, &log::granted(&granted.id));
            PAM_SUCCESS
        }
        Err(denial) => {
            log::write(pamh, denial.level(), &denial.message());
            code
        }
    }
}

/// The PAM user, from `pam_get_user` with libpam's default prompt. A failure, a null name or
/// a name that is not UTF-8 is [`Denial::NoUser`]; [`auth::run`] checks the rest (R6).
fn user(pamh: *mut PamHandle) -> Result<String, Denial> {
    let mut name: *const c_char = core::ptr::null();
    // SAFETY: pamh is the non-null handle libpam passed to the entry point; name is a valid
    // out pointer, and a null prompt asks libpam to use its default.
    let rc = unsafe { pam_get_user(pamh, &mut name, core::ptr::null()) };
    if rc != PAM_SUCCESS {
        return Err(Denial::NoUser("pam_get_user failed"));
    }
    if name.is_null() {
        return Err(Denial::NoUser("pam_get_user returned no name"));
    }
    // SAFETY: on success, name points to a NUL-terminated string that libpam owns and keeps
    // alive for the transaction; it is copied before this function returns.
    let name = unsafe { CStr::from_ptr(name) };
    name.to_str()
        .map(str::to_string)
        .map_err(|_| Denial::NoUser("the name is not UTF-8"))
}

/// The gecos field of account `user`, looked up through NSS with `getpwnam_r`. `None` when
/// there is no such account or the lookup fails. Bytes that are not UTF-8 are replaced, which
/// keeps the commas, so a binding value with such bytes fails to parse.
fn gecos(user: &str) -> Option<String> {
    let name = CString::new(user).ok()?;
    let mut size = PW_BUF_START;
    loop {
        let mut buf: Vec<c_char> = vec![0; size];
        let mut pwd = Passwd {
            pw_name: core::ptr::null_mut(),
            pw_passwd: core::ptr::null_mut(),
            pw_uid: 0,
            pw_gid: 0,
            pw_gecos: core::ptr::null_mut(),
            pw_dir: core::ptr::null_mut(),
            pw_shell: core::ptr::null_mut(),
        };
        let mut result: *mut Passwd = core::ptr::null_mut();
        // SAFETY: name is a NUL-terminated string; pwd, buf (of buf.len() bytes) and result
        // are valid for writes and outlive the call.
        let rc = unsafe {
            getpwnam_r(
                name.as_ptr(),
                &mut pwd,
                buf.as_mut_ptr(),
                buf.len(),
                &mut result,
            )
        };
        if rc == ERANGE && size < PW_BUF_MAX {
            size *= 2;
            continue;
        }
        if rc != 0 || result.is_null() || pwd.pw_gecos.is_null() {
            return None;
        }
        // SAFETY: on success, pw_gecos points to a NUL-terminated string inside buf, which is
        // still alive here; it is copied before buf is dropped.
        let field = unsafe { CStr::from_ptr(pwd.pw_gecos) };
        return Some(field.to_string_lossy().into_owned());
    }
}

/// Returns the path of the last `config=<path>` argument, if any.
///
/// # Safety
///
/// `argv` must be null or point to `argc` entries, each null or a valid NUL-terminated
/// string.
unsafe fn config_arg(argc: c_int, argv: *const *const c_char) -> Option<PathBuf> {
    use std::os::unix::ffi::OsStrExt;
    let count = usize::try_from(argc).ok()?;
    if argv.is_null() {
        return None;
    }
    let mut found = None;
    for i in 0..count {
        // SAFETY: argv has argc entries (caller contract) and i < argc.
        let arg = unsafe { *argv.add(i) };
        if arg.is_null() {
            continue;
        }
        // SAFETY: a non-null entry is a valid NUL-terminated string (caller contract).
        let bytes = unsafe { CStr::from_ptr(arg) }.to_bytes();
        if let Some(path) = bytes.strip_prefix(CONFIG_ARG) {
            found = Some(PathBuf::from(std::ffi::OsStr::from_bytes(path)));
        }
    }
    found
}

/// Sends the QR code as `PAM_TEXT_INFO` and `text` as `PAM_PROMPT_ECHO_OFF` in one call to
/// the application's conversation function. Returns true only if the call succeeded.
fn converse(pamh: *mut PamHandle, qr: &str, text: &str) -> bool {
    let (Ok(qr), Ok(text)) = (CString::new(qr), CString::new(text)) else {
        return false;
    };
    let mut item: *const c_void = core::ptr::null();
    // SAFETY: pamh is the non-null handle libpam passed to the entry point; item is a valid
    // out pointer.
    let rc = unsafe { pam_get_item(pamh, PAM_CONV, &mut item) };
    if rc != PAM_SUCCESS || item.is_null() {
        return false;
    }
    // SAFETY: for PAM_CONV, libpam stores a pointer to the application's struct pam_conv,
    // which lives at least as long as the PAM transaction.
    let conv = unsafe { &*item.cast::<PamConv>() };
    let Some(func) = conv.conv else {
        return false;
    };
    let messages = [
        PamMessage {
            msg_style: PAM_TEXT_INFO,
            msg: qr.as_ptr(),
        },
        PamMessage {
            msg_style: PAM_PROMPT_ECHO_OFF,
            msg: text.as_ptr(),
        },
    ];
    let mut pointers: [*const PamMessage; 2] = [&messages[0], &messages[1]];
    let mut responses: *mut PamResponse = core::ptr::null_mut();
    // SAFETY: the conversation function comes from the application; the message array and
    // the strings it points to outlive the call, and responses is a valid out pointer.
    let rc = unsafe { func(2, pointers.as_mut_ptr(), &mut responses, conv.appdata_ptr) };
    if !responses.is_null() {
        for i in 0..2 {
            // SAFETY: on return the application hands over an array of num_msg responses,
            // allocated with malloc, whose resp strings are malloc'd or null.
            unsafe {
                let r = responses.add(i);
                if !(*r).resp.is_null() {
                    free((*r).resp.cast());
                }
            }
        }
        // SAFETY: the array itself was allocated with malloc and is now ours to free.
        unsafe { free(responses.cast()) };
    }
    rc == PAM_SUCCESS
}

/// PAM credential setting (`pam_sm_setcred`). Sets no credentials and returns `PAM_SUCCESS`,
/// like other authentication-only modules (`pam_unix`).
///
/// It must not fail: for `pam_setcred` libpam replays the auth chain as `pam_authenticate`
/// left it, so after a login this module granted as `sufficient`, `pam_setcred` returns this
/// module's answer, and `sshd` ends the session when that is an error. It grants nothing by
/// itself: applications call it only after `pam_authenticate` succeeded. A panic still maps to
/// `PAM_CRED_ERR`.
#[unsafe(no_mangle)]
pub extern "C" fn pam_sm_setcred(
    _pamh: *mut PamHandle,
    _flags: c_int,
    _argc: c_int,
    _argv: *const *const c_char,
) -> c_int {
    guard(PAM_CRED_ERR, || answer(PAM_SUCCESS))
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
    guard(PAM_PERM_DENIED, || answer(PAM_PERM_DENIED))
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
    guard(PAM_SESSION_ERR, || answer(PAM_SESSION_ERR))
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
    guard(PAM_SESSION_ERR, || answer(PAM_SESSION_ERR))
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
    guard(PAM_AUTHTOK_ERR, || answer(PAM_AUTHTOK_ERR))
}

#[cfg(test)]
mod tests {
    use super::*;

    type EntryPoint = extern "C" fn(*mut PamHandle, c_int, c_int, *const *const c_char) -> c_int;

    /// Every exported entry point with the failure code it returns on a panic. All but
    /// `pam_sm_authenticate` and `pam_sm_setcred` always return it.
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
    fn setcred_sets_nothing_and_succeeds() {
        // A failing setcred would end every session sshd granted through this module.
        assert_eq!(call_plain(pam_sm_setcred), PAM_SUCCESS);
        assert_eq!(call_odd(pam_sm_setcred), PAM_SUCCESS);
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
    fn config_arg_takes_the_last_config_entry() {
        let args = [c"debug", c"config=/a.conf", c"x=y", c"config=/b.conf"];
        let mut ptrs: Vec<*const c_char> = args.iter().map(|a| a.as_ptr()).collect();
        ptrs.insert(1, core::ptr::null());
        let argc = c_int::try_from(ptrs.len()).unwrap();
        // SAFETY: ptrs holds argc entries, each null or a static C string.
        let got = unsafe { config_arg(argc, ptrs.as_ptr()) };
        assert_eq!(got, Some(PathBuf::from("/b.conf")));
    }

    #[test]
    fn config_arg_handles_missing_arguments() {
        let ptrs = [c"debug".as_ptr()];
        // SAFETY: null argv, negative or zero argc, or one valid entry.
        unsafe {
            assert_eq!(config_arg(0, core::ptr::null()), None);
            assert_eq!(config_arg(3, core::ptr::null()), None);
            assert_eq!(config_arg(-1, ptrs.as_ptr()), None);
            assert_eq!(config_arg(1, ptrs.as_ptr()), None);
        }
    }

    #[test]
    fn gecos_reads_an_existing_account() {
        // root exists on every Linux system; its gecos field is often "root" or empty.
        assert!(gecos("root").is_some());
    }

    #[test]
    fn gecos_of_a_missing_account_is_none() {
        assert_eq!(gecos("pam-swiyu-no-such-user-x9"), None);
        assert_eq!(gecos("bad\0name"), None);
        assert_eq!(gecos(""), None);
    }

    #[test]
    fn panic_injection_is_off_by_default() {
        assert!(!PANIC_INJECTION.get());
    }
}
