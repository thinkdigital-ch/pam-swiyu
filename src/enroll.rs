//! The `swiyu-enroll` command (specs/003-credential-account-binding User Story 2, research R8).
//!
//! `swiyu-enroll [--config <path>] [--write] <username>` runs one verification with the module
//! configuration, shows the QR code, and prints the binding value for `username`, made with the
//! active key. With `--write` it also stores the value in the fifth gecos subfield of a local
//! account through `usermod -c`, which locks and rewrites `/etc/passwd`; the other four
//! subfields are kept. (`chfn -o` would set the subfield directly, but it refuses a gecos field
//! longer than 80 characters, and the value alone is 53.) The library holds the logic so it can be tested; `src/bin/swiyu-enroll.rs` only
//! wires it to the real files and the terminal.

use crate::auth;
use crate::binding::{self, Value};
use crate::log::{Denial, Level};
use crate::{config, keys};
use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// The usage line.
pub const USAGE: &str = "usage: swiyu-enroll [--config <path>] [--write] <username>";

/// Parsed command line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Args {
    /// The module configuration file (default `/etc/security/pam_swiyu.conf`).
    pub config: PathBuf,
    /// Store the value in the account's gecos field.
    pub write: bool,
    /// The account to enroll.
    pub user: String,
}

/// Parses the arguments after the program name. The error is the reason, to print with
/// [`USAGE`].
pub fn parse_args(args: impl IntoIterator<Item = String>) -> Result<Args, &'static str> {
    let mut config = None;
    let mut write = false;
    let mut user = None;
    let mut args = args.into_iter();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--config" => match args.next() {
                Some(path) if config.is_none() => config = Some(PathBuf::from(path)),
                Some(_) => return Err("--config given twice"),
                None => return Err("--config needs a path"),
            },
            "--write" => write = true,
            "--" => {
                let rest: Vec<String> = args.by_ref().collect();
                match (user.is_none(), rest.as_slice()) {
                    (true, [name]) => user = Some(name.clone()),
                    _ => return Err("exactly one username is needed"),
                }
            }
            a if a.starts_with('-') => return Err("unknown option"),
            _ if user.is_some() => return Err("exactly one username is needed"),
            _ => user = Some(arg),
        }
    }
    Ok(Args {
        config: config.unwrap_or_else(|| config::DEFAULT_PATH.into()),
        write,
        user: user.ok_or("a username is needed")?,
    })
}

/// Runs one enrollment and returns the binding value for `args.user` (FR-009).
///
/// The configuration and the key file must be owned by `owner` (root, uid 0, in production).
/// The QR code and the prompt go to `out`; one line read from `input` stands for Enter. Nothing
/// is returned unless the verification succeeds with usable claims (FR-011).
pub fn run(
    args: &Args,
    owner: u32,
    out: &mut impl Write,
    input: &mut impl BufRead,
    log: impl FnMut(Level, &str),
) -> Result<String, Denial> {
    if !auth::valid_user(&args.user) {
        return Err(Denial::NoUser("invalid username"));
    }
    let cfg = config::load(&args.config, owner)?;
    let keys = keys::load(&cfg.keys_file, owner)?;
    let prompt = |qr: &str, text: &str| {
        let shown = writeln!(out, "{qr}")
            .and_then(|()| write!(out, "{text}"))
            .and_then(|()| out.flush());
        let mut line = String::new();
        shown.is_ok() && input.read_line(&mut line).is_ok_and(|n| n > 0)
    };
    let (id, claims) = auth::verify(&cfg, prompt, log)?;
    let claims = binding::normalize(&claims).map_err(|reason| Denial::Claims {
        id: id.clone(),
        reason,
    })?;
    let (kid, key) = keys.active();
    // As in auth::run: OpenSSL refusing the HMAC is a fault with the key, not the claims.
    let hash =
        binding::mac(key.expose(), &args.user, &claims).map_err(|reason| Denial::Config {
            file: cfg.keys_file.display().to_string(),
            reason: format!("key {kid}: {reason}"),
        })?;
    Ok(Value {
        kid: kid.to_string(),
        hash,
    }
    .to_string())
}

/// Stores `value` as the "other" gecos subfield of `user` (FR-010). Only for an account with a
/// line in `passwd`: its first four subfields are kept (missing ones empty), anything after
/// the fourth comma is replaced, and the new field is set with `usermod -c <gecos> -- <user>`,
/// run with an empty environment.
pub fn write_gecos(
    passwd: &Path,
    usermod: &Path,
    user: &str,
    value: &str,
) -> Result<(), &'static str> {
    if !auth::valid_user(user) {
        return Err("invalid username");
    }
    Value::parse(value).map_err(|reason| {
        // The value is the one being written, not one read from the account.
        if reason == binding::OLD_FORMAT {
            "the value has the pam-swiyu 0.3 format (swiyu1); run swiyu-enroll again"
        } else {
            reason
        }
    })?;
    let accounts = std::fs::read_to_string(passwd).map_err(|_| "cannot read the account file")?;
    let prefix = format!("{user}:");
    let gecos = accounts
        .lines()
        .find(|line| line.starts_with(&prefix))
        .and_then(|line| line.split(':').nth(4))
        .ok_or(
            "the account is not in the local account file; set the value in its directory instead",
        )?;
    let status = Command::new(usermod)
        .arg("-c")
        .arg(with_value(gecos, value))
        .arg("--")
        .arg(user)
        .env_clear()
        .stdin(Stdio::null())
        .status()
        .map_err(|_| "cannot run usermod")?;
    if status.success() {
        Ok(())
    } else {
        Err("usermod failed")
    }
}

/// `gecos` with its fifth subfield set to `value`: the first four subfields kept, missing ones
/// empty, anything after the fourth comma replaced.
fn with_value(gecos: &str, value: &str) -> String {
    let mut fields: Vec<&str> = gecos.splitn(5, ',').take(4).collect();
    fields.resize(4, "");
    fields.push(value);
    fields.join(",")
}
