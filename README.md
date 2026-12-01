# pam-swiyu

A PAM module (`pam_swiyu.so`) that authenticates users with **swiyu verifiable credentials**: the Swiss e-ID, or other credentials issued through swiyu, including ones an organisation issues itself.

## Status and safety

Authentication runs the whole swiyu flow: it starts a verification at the configured verifier, shows the verifier's link as a QR code, and polls for the result. **Access is granted only when the verified credential matches the account's binding** (see [Account binding](#account-binding)). Every other outcome denies: no binding, another person's credential, a rejected or timed-out verification, and any configuration or protocol error. Only authentication can grant access. Setting credentials sets nothing and succeeds, as with `pam_unix`, because `sshd` ends a session whose credentials fail. The account, session and password entry points always return a failure code. A panic inside the module is caught and turned into a failure code, so it can never crash `sshd`, `login` or `sudo`.

Installing the package **never edits `/etc/pam.d/`**. Turning the module on in a PAM stack is a deliberate, manual step. [`docs/packaging.md`](docs/packaging.md#turning-the-module-on) describes the two SSH setups: `auth sufficient`, with the password as fallback (recommended), and public key plus swiyu as two factors.

## How a login looks

The module sends the QR code and one prompt together: *Scan the QR code with your swiyu wallet, then press Enter:*. Both arrive together, because `sshd` holds back info messages until the next prompt. After Enter, the module asks the verifier for the result every `poll_interval` seconds until it gets a final answer or `timeout` passes. The timeout counts from the start of the verification. Ctrl+C at the prompt ends the login with a denial. A PAM module cannot interrupt a prompt, so the wait for Enter itself has no limit; Enter after `timeout` denies at once, and `sshd` ends idle logins after `LoginGraceTime`. With the `PAM_SILENT` flag the module cannot show the code, so it denies at once.

**SSH clients.** The code is drawn with Unicode block characters, white on black. OpenSSH on Linux and macOS shows it correctly on any terminal theme. PuTTY drops the color codes (their leftover text appears on its own line above and below the code; `qr_colors = false` removes it) and shows the blocks in its own text color, which works on its default dark background. Windows' own OpenSSH (`ssh.exe`, also in Git for Windows) escapes every non-ASCII character in login prompts, so the code cannot be shown there; Windows users can use PuTTY or `ssh` in WSL.

## Configuration

The module reads `/etc/security/pam_swiyu.conf` (TOML). The shipped file documents every key, all commented out, so a fresh install denies every login with a configuration error. To use another file, add `config=<path>` to the module's line in the PAM service file.

| Key | Required | Default | Meaning |
|---|---|---|---|
| `verifier_url` | yes | | Management base of the swiyu verifier, `https://` only, for example `https://verifier.example/management` |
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
| `binding_source` | no | `gecos` | Where the binding is stored. Only `gecos` is supported |
| `keys_file` | no | `/etc/security/swiyu-keys.toml` | Binding key file, absolute path |

**File ownership.** All three files must be owned by root. The config file must have no group or other access (`0600` or stricter), because it holds the token. The trust anchor and the query file must not be writable by group or other. The module checks this on every login and denies otherwise. Environment variables never configure the module, and proxy variables such as `HTTPS_PROXY` are ignored.

**Query file.** It holds `accepted_issuer_dids`, `dcql_query`, `verification_purpose` and `response_mode`, exactly as the verifier's `POST /api/verifications` expects them. Set `response_mode` to `direct_post.jwt`: the swiyu wallet rejects a request with an unencrypted response (`direct_post`) as invalid. The verifier only accepts a query that matches a purpose registered on it exactly. Otherwise it answers `no valid vqPS for dcql_query`, and the module denies with `HTTP 400`. A template is installed as `/usr/share/doc/libpam-swiyu/examples/query.example.json`. Its `verification_purpose` scope must match a purpose registered on your own verifier.

## Account binding

A login is granted only when the presented credential belongs to the account. The module computes

```
HMAC-SHA256(key, "pam-swiyu binding v2" || 0x00 || username || 0x00 || canonical_json(claims))
```

and compares it with the value stored after the fourth comma of the account's gecos field (the "other" subfield), in the form `swiyu2.<key id>.<hash>`. The gecos field is world-readable, but the hash is useless without the key.

**Which claims are bound.** `claims` holds exactly the claims the query file requests, as a JSON array of `[path, value]` pairs sorted by path, for example:

```json
[[["birth_date"],"1990-04-01"],[["family_name"],"müller"],[["given_name"],"zoë"]]
```

The order of the claims in the query does not matter. Text values are normalized first (Unicode NFC, trimmed, inner spaces collapsed, lowercase), so spelling variants match. Numbers are bound exactly, with the digits presented and no rounding, and true/false values as presented. A claim that is missing, empty, a list or an object denies the login; request a single field instead, such as `["address", "locality"]`.

The query must request exactly one credential, without `credential_sets` or `claim_sets`, and at least one claim. Each claim path is a list of field names (no index or wildcard). No path may appear twice or lie inside another requested path, such as `["address"]` next to `["address", "locality"]`. Any other query denies every login with a configuration error.

**Choose claims that identify one person.** The binding is only as strong as the claims it covers: anyone whose credential carries the same values can log in to the account. A query that requests only `age_over_18` or `nationality` lets every adult, or every citizen, in. Request claims that together single out one person, such as the given name, family name and birth date, or a document or personal number.

**Text claims are compared loosely.** Every text claim gets the same normalization as names: case and Unicode form do not matter, leading and trailing spaces are dropped, and a run of spaces counts as one. For identifiers this means `AB123` and ` ab123 ` match, while `AB 123` and `AB123` do not. Values are not checked further: a birth date is not validated as a calendar date, because the issuer signs it.

**Issuers and credential types are not part of the hash.** A binding matches any credential from an accepted issuer that carries the same claim values. Accept only issuers that verify those values before issuing, and enroll every account again when you add an issuer or change the requested credential type (`vct_values`). Never accept an issuer that lets people choose their own names or numbers.

**Changing the requested claims** changes every hash: each account must be enrolled again, and until then its login is denied as a mismatch.

**Upgrading from 0.3** (see also [CHANGELOG.md](CHANGELOG.md)). Version 0.4 binds the claims the query requests and uses the new `swiyu2` format. Values made by 0.3 (`swiyu1.…`) are no longer accepted: the login is denied and the log says the binding is from pam-swiyu 0.3. Enroll every account again after the upgrade.

**Verifier setting.** The module reads the claims from `wallet_response.credential_subject_data` in the verifier's result, under the credential id the query requests. The swiyu verifier returns them by default (`ADDITIONAL_AUDIT_INFORMATION_CREDENTIAL_SUBJECT_DATA_ENABLED`); keep that on.

**Enrolling an account.** Run as root:

```bash
swiyu-enroll alice            # shows the QR code; the account owner scans it; prints the value
swiyu-enroll --write alice    # also stores it with usermod -c (accounts in /etc/passwd only)
```

The QR code and messages go to standard error, the value to standard output. `--config <path>` uses another configuration file. For accounts from a directory service, store the printed value in the directory yourself; `--write` refuses them.

**The key file.** `/etc/security/swiyu-keys.toml` (or `keys_file`) holds the keys, owned by root with mode `0600`:

```toml
active = "k2"

[keys]
k1 = "q1Jx...base64 of 32 random bytes..."
k2 = "Zt8m...base64 of 32 random bytes..."
```

The package creates it at installation with one random key `k1`, only when it does not exist, and never deletes it, not even on purge. **If the file or a key in it is lost, every account bound with that key must be enrolled again.** Back it up.

**Rotating keys.** Add a new key (for example `head -c 32 /dev/urandom | base64`), make it `active`, and enroll accounts again over time. Bindings made with an older key keep working as long as that key stays listed; remove it once no account uses it.

## Logging

Each login writes to the system authentication log through `pam_syslog` (facility `LOG_AUTHPRIV`), tagged with the service and the module, for example `sshd(pam_swiyu)`. The journal names the process, not the service: with OpenSSH 10 that is `sshd-session`, so `journalctl -t sshd` finds nothing. On Ubuntu 26.04, read it with:

```bash
journalctl -g pam_swiyu               # or: grep pam_swiyu /var/log/auth.log (with rsyslog)
```

| Level | When |
|---|---|
| info | A verification started (with its id) |
| notice | Access granted, or the credential was verified but the account has no binding |
| warning | The credential does not match the account's binding |
| warning | The verification failed or timed out |
| error | Configuration, key file, connection, TLS or protocol problems, unusable claims, a malformed binding, a binding from pam-swiyu 0.3 or an unknown key id, with the reason |
| debug | Each poll and its result, only with `debug = true` |

Log messages never contain the access token, a key, a binding hash or a value from the presented credential. A reason for unusable claims names the claim path from the query file, such as `claim address.locality is missing`.

## Supported targets

Ubuntu 26.04 LTS on `amd64` only. Older Ubuntu releases, other architectures and other distributions are not supported.

The package for each version, `libpam-swiyu_<version>_amd64.deb`, is attached to the GitHub Release `v<version>`.

## Prerequisites

On Ubuntu 26.04:

```bash
sudo apt-get install -y rustc cargo rustfmt rust-clippy build-essential libpam0g-dev \
  pkg-config libssl-dev lintian
make tools      # installs the pinned cargo-deb, needed only for `make deb`
```

- **Rust**: the minimum supported version is 1.93, the `rustc` that Ubuntu 26.04 ships. Ubuntu's own packages are the reference toolchain; rustup works too. An older toolchain stops the build with `pam_swiyu@0.4.1 requires rustc 1.93`.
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
| `src/` | Module source code: `lib.rs` (crate root, version), `pam.rs` (PAM entry points, conversation), `auth.rs` (the login flow), `config.rs`, `verifier.rs` (HTTPS client), `qr.rs`, `log.rs` (`pam_syslog`, denial reasons), `binding.rs` (normalization, binding hash and value), `keys.rs` (key file), `enroll.rs` and `bin/swiyu-enroll.rs` (the enroll command) |
| `tests/` | Integration tests: `pam_stack.rs` runs a real PAM stack against the built module; `flow_*.rs` and `enroll.rs` run the login and enroll flows against a stand-in verifier (`support/`), secured by the TEST-ONLY certificates in `fixtures/test-only/` |
| `config/` | The default configuration file, installed as `/etc/security/pam_swiyu.conf` (TOML, `root:root`, `0600`), and `query.example.json`, installed under `/usr/share/doc/libpam-swiyu/examples/` |
| `packaging/` | Debian packaging: copyright file, changelog template, `swiyu-enroll(8)` man page, `postinst` (creates the binding key), lintian overrides, install smoke test |
| `docs/` | Documentation, such as `packaging.md` |
| `.github/` | CI pipeline (GitHub Actions) |
| `Cargo.toml` | Crate manifest, lints, `.deb` metadata, and the **only** place the version is set |
| `Cargo.lock` | Locked dependency versions (committed) |
| `Makefile` | The documented commands above |
| `clippy.toml` | Clippy settings: tests may `unwrap`, `expect` and `panic`; production code may not |
| `CHANGELOG.md` | Release notes, with what to do when upgrading |
| `LICENSE` | Apache License 2.0 |
| `.gitignore` | Keeps build outputs (`target/`, `*.deb`) and local scratch files (`tmp/`) out of git |

## Versioning

The project uses semantic versioning (`MAJOR.MINOR.PATCH`). The version is set in exactly one place, `version` in `Cargo.toml`. The package version, the package file name and the version the module reports (`pam_swiyu_version()`) all come from it. To release, change that one line and merge to `main`. When CI passes, it publishes the package it built and smoke-tested on the GitHub Release `v<version>`, with that version's CHANGELOG section as notes. It reuses an existing `v<version>` tag and never changes a release that already exists, so a push that keeps the version publishes nothing.

## License

Apache-2.0. See [LICENSE](LICENSE).
