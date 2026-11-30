# pam-swiyu

A PAM module (`pam_swiyu.so`) that authenticates users with **swiyu verifiable credentials**: the Swiss e-ID, or other credentials issued through swiyu, including ones an organisation issues itself.

## Status and safety

This release is a **placeholder that always denies access**. Every PAM entry point (authentication, credential setting, account management, session open and close, password change) returns a PAM failure code and never `PAM_SUCCESS`. A panic inside the module is caught and also turned into a failure code, so it can never crash `sshd`, `login` or `sudo`.

Installing the package **never edits `/etc/pam.d/`**. Turning the module on in a PAM stack is a deliberate, manual step that a later release will document.

## Supported targets

Ubuntu 26.04 LTS on `amd64` only. Older Ubuntu releases, other architectures and other distributions are not supported.

## Prerequisites

On Ubuntu 26.04:

```bash
sudo apt-get install -y rustc cargo rustfmt rust-clippy build-essential libpam0g-dev lintian
make tools      # installs the pinned cargo-deb, needed only for `make deb`
```

- **Rust**: the minimum supported version is 1.93, the `rustc` that Ubuntu 26.04 ships. Ubuntu's own packages are the reference toolchain; rustup works too. An older toolchain stops the build with `pam_swiyu@0.1.0 requires rustc 1.93`.
- **`libpam0g-dev`**: the integration test links against the system PAM library.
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
| `src/` | Module source code: `lib.rs` (crate root, version) and `pam.rs` (the PAM entry points and their unit tests) |
| `tests/` | Integration tests: `pam_stack.rs` runs a real PAM stack against the built module |
| `config/` | The default configuration file, installed as `/etc/security/pam_swiyu.conf` (TOML, `root:root`, `0600`) |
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
