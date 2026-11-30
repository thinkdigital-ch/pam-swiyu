//! The swiyu PAM module (`pam_swiyu.so`).
//!
//! It authenticates users with swiyu verifiable credentials: the Swiss e-ID, or other
//! credentials issued through swiyu, including ones an organisation issues itself.
//!
//! Authentication starts a verification at a swiyu verifier, shows its link as a QR code and
//! polls for the result. A verified presentation grants access only when its given name, family
//! name and birth date match the binding stored for the account (see [`binding`]); every other
//! outcome, and every other PAM entry point, denies. Neither the module nor its package ever
//! edits `/etc/pam.d/`; turning the module on is a deliberate, manual step by the administrator.

/// The PAM service-module ABI: the `pam_sm_*` entry points that `libpam` calls.
pub mod pam;

/// The configuration file and the trust anchor and query files it names.
pub mod config;

/// Logging through `pam_syslog`, and the reasons a login is denied.
pub mod log;

/// One authentication attempt: start, QR prompt, poll, and the resulting denial.
pub mod auth;

/// Drawing a verification link as a QR code for a text terminal.
pub mod qr;

/// The HTTPS client for the swiyu verifier management API.
pub mod verifier;

/// Account binding: normalizing the presented claims, the keyed hash and the stored value.
pub mod binding;

/// The binding key file, `/etc/security/swiyu-keys.toml`.
pub mod keys;

/// The `swiyu-enroll` command: verify a user's credential and create their binding value.
pub mod enroll;

/// The module version, `MAJOR.MINOR.PATCH`, taken from `version` in `Cargo.toml`, the only
/// place it is written.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// [`VERSION`] as a NUL-terminated C string, checked at compile time.
const VERSION_C: &core::ffi::CStr =
    match core::ffi::CStr::from_bytes_with_nul(concat!(env!("CARGO_PKG_VERSION"), "\0").as_bytes())
    {
        Ok(version) => version,
        #[allow(clippy::panic, reason = "const-eval only; fails the build, never runs")]
        Err(_) => panic!("crate version contains a NUL byte"),
    };

/// Returns the module version (for example `"0.1.0"`) as a NUL-terminated C string.
///
/// The pointer refers to static memory that lives as long as the module is loaded; the
/// caller must not free it.
#[unsafe(no_mangle)]
pub extern "C" fn pam_swiyu_version() -> *const core::ffi::c_char {
    VERSION_C.as_ptr()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_is_semver() {
        let parts: Vec<&str> = VERSION.split('.').collect();
        assert_eq!(parts.len(), 3, "{VERSION} is not MAJOR.MINOR.PATCH");
        for part in parts {
            assert!(
                !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()),
                "{VERSION} has a non-numeric part: {part:?}"
            );
        }
    }

    #[test]
    fn c_version_matches() {
        // SAFETY: pam_swiyu_version returns a pointer to a static NUL-terminated string.
        let c = unsafe { core::ffi::CStr::from_ptr(pam_swiyu_version()) };
        assert_eq!(c.to_str().unwrap(), VERSION);
    }

    #[test]
    fn version_matches_manifest() {
        assert_eq!(VERSION, env!("CARGO_PKG_VERSION"));
    }
}
