//! The swiyu PAM module (`pam_swiyu.so`).
//!
//! It will authenticate users with swiyu verifiable credentials: the Swiss e-ID, or other
//! credentials issued through swiyu, including ones an organisation issues itself.
//!
//! This release is a fail-closed placeholder: every PAM entry point denies every request.
//! Neither the module nor its package ever edits `/etc/pam.d/`; turning the module on is a
//! deliberate, manual step by the administrator.

/// The PAM service-module ABI: the `pam_sm_*` entry points that `libpam` calls.
pub mod pam;
