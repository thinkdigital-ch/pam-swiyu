# pam-swiyu

A PAM module (`pam_swiyu.so`) that authenticates users with **swiyu verifiable credentials**: the Swiss e-ID, or other credentials issued through swiyu, including ones an organisation issues itself.

## Status and safety

Authentication runs the whole swiyu flow: it starts a verification at the configured verifier, shows the verifier's link as a QR code, and polls for the result. **It still always denies access**, even when the verifier accepts the credential, because the module cannot yet tell which account a credential belongs to (account binding comes later). Every PAM entry point returns a PAM failure code and never `PAM_SUCCESS`. A panic inside the module is caught and also turned into a failure code, so it can never crash `sshd`, `login` or `sudo`.

Installing the package **never edits `/etc/pam.d/`**. Turning the module on in a PAM stack is a deliberate, manual step.

## How a login looks

The module sends the QR code and one prompt together: *Scan the QR code with your swiyu wallet, then press Enter:*. Both arrive together, because `sshd` holds back info messages until the next prompt. After Enter, the module asks the verifier for the result every `poll_interval` seconds until it gets a final answer or `timeout` passes. The timeout counts from the start of the verification. Ctrl+C at the prompt ends the login with a denial. A PAM module cannot interrupt a prompt, so the wait for Enter itself has no limit; Enter after `timeout` denies at once, and `sshd` ends idle logins after `LoginGraceTime`. With the `PAM_SILENT` flag the module cannot show the code, so it denies at once.

**SSH clients.** The code is drawn with Unicode block characters, white on black. OpenSSH on Linux and macOS shows it correctly on any terminal theme. PuTTY drops the color codes (their leftover text appears on its own line above and below the code; `qr_colors = false` removes it) and shows the blocks in its own text color, which works on its default dark background. Windows' own OpenSSH (`ssh.exe`, also in Git for Windows) escapes every non-ASCII character in login prompts, so the code cannot be shown there; Windows users can use PuTTY or `ssh` in WSL.

## Configuration

The module reads `/etc/security/pam_swiyu.conf` (TOML). The shipped file documents every key, all commented out, so a fresh install denies every login with a configuration error. To use another file, add `config=<path>` to the module's line in the PAM service file.

| Key | Required | Default | Meaning |
|---|---|---|---|
| `verifier_url` | yes | | Management base of the swiyu verifier, `https://` only, for example `https://login.auth.test.li/management` |
| `access_token` | no | none | Bearer token sent on every call |
| `trust_anchor` | yes | | PEM file with the CA that must sign the verifier's TLS certificate. Only this CA is trusted, not the system store |
| `query_file` | yes | | JSON sent unchanged as the start request body (see below) |
| `timeout` | no | `120` | Seconds, 10 to 600 |
| `poll_interval` | no | `2` | Seconds, 1 to 30, less than `timeout` |
| `debug` | no | `false` | Also log every poll |
| `qr_ecc` | no | `low` | `low`, `medium`, `quartile` or `high` |
| `qr_quiet_zone` | no | `2` | Border in modules, 0 to 4 |
| `qr_scale` | no | `compact` | `compact` or `large` |
| `qr_colors` | no | `true` | Draw the code white on black with ANSI color codes; `false` leaves them out (right on dark themes only) |

**File ownership.** All three files must be owned by root. The config file must have no group or other access (`0600` or stricter), because it holds the token. The trust anchor and the query file must not be writable by group or other. The module checks this on every login and denies otherwise. Environment variables never configure the module, and proxy variables such as `HTTPS_PROXY` are ignored.

**Query file.** It holds `accepted_issuer_dids`, `dcql_query`, `verification_purpose` and `response_mode`, exactly as the verifier's `POST /api/verifications` expects them. Set `response_mode` to `direct_post.jwt`: the swiyu wallet rejects a request with an unencrypted response (`direct_post`) as invalid. The verifier only accepts a query that matches a purpose registered on it exactly. Otherwise it answers `no valid vqPS for dcql_query`, and the module denies with `HTTP 400`. A working example for the test verifier is installed as `/usr/share/doc/libpam-swiyu/examples/query.example.json`.

## Logging

Each login writes to the system authentication log through `pam_syslog` (facility `LOG_AUTHPRIV`), tagged with the service and the module, for example `sshd(pam_swiyu)`. The journal names the process, not the service: with OpenSSH 10 that is `sshd-session`, so `journalctl -t sshd` finds nothing. On Ubuntu 26.04, read it with:

```bash
journalctl -g pam_swiyu               # or: grep pam_swiyu /var/log/auth.log (with rsyslog)
```

| Level | When |
|---|---|
| info | A verification started (with its id) |
| notice | The verifier accepted the credential; access is still denied (no account binding yet) |
| warning | The verification failed or timed out |
| error | Configuration, connection, TLS or protocol problems, with the reason |
| debug | Each poll and its result, only with `debug = true` |

Log messages never contain the access token or data from the presented credential.

## Supported targets

Ubuntu 26.04 LTS on `amd64` only. Older Ubuntu releases, other architectures and other distributions are not supported.

## Prerequisites

On Ubuntu 26.04:

```bash
sudo apt-get install -y rustc cargo rustfmt rust-clippy build-essential libpam0g-dev \
  pkg-config libssl-dev lintian
make tools      # installs the pinned cargo-deb, needed only for `make deb`
```

- **Rust**: the minimum supported version is 1.93, the `rustc` that Ubuntu 26.04 ships. Ubuntu's own packages are the reference toolchain; rustup works too. An older toolchain stops the build with `pam_swiyu@0.2.2 requires rustc 1.93`.
- **`libpam0g-dev`**: the module logs through `pam_syslog` and talks to the login program through the PAM conversation, so it links against the system PAM library.
- **`pkg-config`** and **`libssl-dev`**: HTTPS to the verifier uses the system OpenSSL, so Ubuntu's security updates cover it. The package depends on `libssl3t64`.
- **`cargo-deb`** and **`lintian`**: needed only to build and check the `.deb`. `make tools` installs the `cargo-deb` version pinned in the `Makefile` (`CARGO_DEB_VERSION`); add `~/.cargo/bin` to your `PATH`.

## Commands

Run each command from the repository root. It exits non-zero on failure.

| Command | Does |
|---|---|
| `make build` | Release build; also gives the module its PAM name, `target/release/pam_swiyu.so` |
| `make test` | `cargo build`, then all unit and integration tests (the integration test loads the module through the real `libpam`) |
| `make lint` | `cargo clippy --all-targets -- -D warnings` |
| `make fmt-check` | Checks formatting |
| `make fmt` | Formats all files in place |
| `make deb` | Builds `target/debian/libpam-swiyu_<version>_amd64.deb` and checks it with `lintian` |
| `make clean` | Removes `target/` |
| `make tools` | Installs the pinned `cargo-deb` |

Cargo commands take `CARGO_FLAGS`, which is empty by default. CI runs `make <target> CARGO_FLAGS=--locked`, so a stale `Cargo.lock` fails the pipeline.

## Repository layout

| Path | Purpose |
|---|---|
| `src/` | Module source code: `lib.rs` (crate root, version), `pam.rs` (PAM entry points, conversation), `auth.rs` (the login flow), `config.rs`, `verifier.rs` (HTTPS client), `qr.rs`, `log.rs` (`pam_syslog`, denial reasons) |
| `tests/` | Integration tests: `pam_stack.rs` runs a real PAM stack against the built module; `flow_*.rs` run the login flow against a stand-in verifier (`support/`), secured by the TEST-ONLY certificates in `fixtures/test-only/` |
| `config/` | The default configuration file, installed as `/etc/security/pam_swiyu.conf` (TOML, `root:root`, `0600`), and `query.example.json`, installed under `/usr/share/doc/libpam-swiyu/examples/` |
| `packaging/` | Debian packaging: copyright file, changelog template, lintian overrides, install smoke test |
| `docs/` | Documentation, such as `packaging.md` |
| `.github/` | CI pipeline (GitHub Actions) |
| `Cargo.toml` | Crate manifest, lints, `.deb` metadata, and the **only** place the version is set |
| `Cargo.lock` | Locked dependency versions (committed) |
| `Makefile` | The documented commands above |
| `clippy.toml` | Clippy settings: tests may `unwrap`, `expect` and `panic`; production code may not |
| `LICENSE` | Apache License 2.0 |
| `.gitignore` | Keeps build outputs (`target/`, `*.deb`) and local scratch files (`tmp/`) out of git |

## Versioning

The project uses semantic versioning (`MAJOR.MINOR.PATCH`). The version is set in exactly one place, `version` in `Cargo.toml`. The package version, the package file name and the version the module reports (`pam_swiyu_version()`) all come from it. To release, change that one line and run `make deb`.

## License

Apache-2.0. See [LICENSE](LICENSE).
