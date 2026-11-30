//! `swiyu-enroll [--config <path>] [--write] <username>`: verifies the account owner's swiyu
//! credential and prints the account's binding value (specs/003-credential-account-binding
//! User Story 2). See [`pam_swiyu::enroll`].
//!
//! The QR code, the prompt and every message go to standard error, so standard output holds
//! only the value. Exit codes: 0 done, 1 denied or failed, 2 usage error.

use pam_swiyu::enroll::{self, USAGE};
use std::io::Write;
use std::path::Path;
use std::process::ExitCode;

fn main() -> ExitCode {
    let args = match enroll::parse_args(std::env::args().skip(1)) {
        Ok(args) => args,
        Err(reason) => {
            eprintln!("swiyu-enroll: {reason}\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    let mut err = std::io::stderr().lock();
    let mut input = std::io::stdin().lock();
    let result = enroll::run(&args, 0, &mut err, &mut input, |_, msg| {
        eprintln!("swiyu-enroll: {msg}");
    });
    let value = match result {
        Ok(value) => value,
        Err(denial) => {
            eprintln!("swiyu-enroll: {}", denial.message());
            return ExitCode::from(1);
        }
    };
    let mut out = std::io::stdout().lock();
    if writeln!(out, "{value}").and_then(|()| out.flush()).is_err() {
        return ExitCode::from(1);
    }
    if args.write {
        if let Err(reason) = enroll::write_gecos(
            Path::new("/etc/passwd"),
            Path::new("/usr/sbin/usermod"),
            &args.user,
            &value,
        ) {
            eprintln!("swiyu-enroll: not written: {reason}");
            return ExitCode::from(1);
        }
        eprintln!("swiyu-enroll: written to the gecos field of {}", args.user);
    }
    ExitCode::SUCCESS
}
