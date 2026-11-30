//! PAM service-module ABI (Linux-PAM), as described in `contracts/pam-abi.md`.
//!
//! Return codes are copied from Linux-PAM's `security/_pam_types.h`. Only the codes this
//! module uses or must never return are defined.

use core::ffi::c_int;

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
