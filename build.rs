//! Links `pam_swiyu.so` with `-z nodelete`, so the dynamic loader never unmaps it once loaded.
//!
//! Rust std inside the module registers a thread-exit cleanup through a `pthread_key` whose
//! destructor lives in the module. glibc does not count that as a reason to keep the module
//! loaded, so a `pam_end` on one thread could unmap it just before an exiting thread runs that
//! destructor, crashing the host process (sshd, login, sudo). Feature 005,
//! `specs/005-pam-stack-segfault/research.md` R1 and R2; guarded by `tests/pam_unload.rs`.

fn main() {
    println!("cargo:rustc-cdylib-link-arg=-Wl,-z,nodelete");
}
