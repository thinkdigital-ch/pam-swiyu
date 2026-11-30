# Packaging

pam-swiyu ships as one Debian package, `libpam-swiyu`, for Ubuntu 26.04 LTS on `amd64`.

## Building the package

```bash
make tools   # once: installs the cargo-deb version pinned in the Makefile (CARGO_DEB_VERSION)
make deb     # builds target/debian/libpam-swiyu_<version>_amd64.deb and runs lintian
```

`make deb` does three things:

1. It generates the Debian changelog from `packaging/debian/changelog.in`, and the `swiyu-enroll(8)` man page from `packaging/man/swiyu-enroll.8`. The version comes from `Cargo.toml` and the maintainer from `[package.metadata.deb]`, so neither is written anywhere else. The result is `target/debian-changelog.gz`.
2. It runs `cargo deb`, which builds the release library and packs the files listed under `assets` in `[package.metadata.deb]` in `Cargo.toml`. The package version is exactly the crate version, with no Debian revision (`0.1.0`, not `0.1.0-1`).
3. It runs `lintian --fail-on error` on the result. Intentional deviations are listed, each with its reason, in `packaging/lintian/libpam-swiyu`.

## What the package installs

| Path | Owner | Mode | Conffile |
|---|---|---|---|
| `/usr/lib/x86_64-linux-gnu/security/pam_swiyu.so` | root:root | 0644 | no |
| `/usr/sbin/swiyu-enroll` | root:root | 0755 | no |
| `/usr/share/man/man8/swiyu-enroll.8.gz` | root:root | 0644 | no |
| `/etc/security/pam_swiyu.conf` | root:root | 0600 | yes |
| `/usr/share/doc/libpam-swiyu/copyright` | root:root | 0644 | no |
| `/usr/share/doc/libpam-swiyu/changelog.gz` | root:root | 0644 | no |
| `/usr/share/doc/libpam-swiyu/examples/query.example.json` | root:root | 0644 | no |
| `/usr/share/lintian/overrides/libpam-swiyu` | root:root | 0644 | no |

**Upgrades and long-running programs.** The module is never unloaded from a process once it is loaded (feature 005: unloading it while a thread was exiting could crash the host). `sshd`, `login`, `sudo`, `su` and `cron` start a fresh process for each login and pick up a new version at once. A program that keeps PAM loaded and authenticates many times, such as a screen locker, keeps running the old version until it is restarted. `needrestart` lists such programs after an upgrade.

The package has one maintainer script, `postinst`, which only creates the binding key file (below). Installing, upgrading or removing the package **never touches `/etc/pam.d/`**. It depends on `libc6`, `libpam0g` and `libssl3t64` (detected from the module's shared libraries) and on `libpam-runtime`.

## The configuration file

`/etc/security/pam_swiyu.conf` is a dpkg conffile:

- **Upgrade or reinstall** after you edit it: dpkg asks before replacing it. The default answer keeps your version.
- **First install over a file you created by hand**: dpkg asks as well, so your file is never silently overwritten.
- **`apt remove`**: the module is removed and the configuration file is kept.
- **`apt purge`**: the configuration file is deleted too.

The file must stay `root:root` with mode `0600`, because later releases may store secrets in it.

## The binding key file

On `configure`, `postinst` creates `/etc/security/swiyu-keys.toml` with one random key `k1` (32 bytes from `/dev/urandom`), owned by root with mode `0600`, **only when the file does not exist**. It never changes an existing file, even an invalid one, and **no script ever deletes it**, not even `apt purge`: every account binding depends on it, and a new key would mean enrolling every account again. The file is not part of the package, so every host gets its own key.

## Testing an install

`packaging/tests/install-smoke.sh` checks install, conffile handling, the key file (created once, kept on reinstall, upgrade, remove and purge), remove and purge, and that `/etc/pam.d/` never changes. It installs packages and changes files under `/etc`, so run it only in a throwaway container:

```bash
docker run --rm -v "$PWD:/src:ro" -w /src ubuntu:26.04 \
  bash packaging/tests/install-smoke.sh target/debian/libpam-swiyu_0.3.1_amd64.deb
```

CI runs the same script in a fresh `ubuntu:26.04` container for every pull request.

## Turning the module on

The package only installs the module. Adding `pam_swiyu.so` to a PAM stack in `/etc/pam.d/` is a deliberate, manual step. Enroll the accounts first (`swiyu-enroll`, see the README). Keep a root shell open while you change a PAM stack or the sshd configuration, and test from a second terminal.

The QR code needs keyboard-interactive login, which Ubuntu turns off. Both setups below turn it on in `/etc/ssh/sshd_config.d/10-swiyu.conf`. Use a low number, because sshd keeps the first value it reads for each setting. Follow the log on the server while you test:

```bash
journalctl -g pam_swiyu -f
```

### Recommended: swiyu or password

The account logs in with its swiyu credential. Anyone it does not let in (not enrolled, another person's credential, a timeout, a configuration error) gets the normal password prompt. In `/etc/pam.d/sshd`:

```
auth sufficient pam_swiyu.so
@include common-auth
```

`sufficient` ends the auth stack when the module grants access, so no password is asked. Any other outcome falls through to the password, so a broken setup never locks anyone out. With `optional`, the module would show the QR code and log the outcome, but the password prompt would still follow, even after `access granted`.

```bash
echo 'KbdInteractiveAuthentication yes' > /etc/ssh/sshd_config.d/10-swiyu.conf
sshd -t && systemctl restart ssh
```

Public-key login still succeeds before PAM runs. To test the swiyu login, turn it off on the client:

```bash
ssh -o PubkeyAuthentication=no -o PreferredAuthentications=keyboard-interactive user@host
```

### Two factors: public key and swiyu

sshd first checks the SSH key, then runs the PAM stack, where swiyu is the only check. Both must pass, and there is no password fallback. In `/etc/pam.d/sshd`, make the module required and comment out the password check:

```
auth required pam_swiyu.so
# @include common-auth
```

Then require both methods:

```bash
cat > /etc/ssh/sshd_config.d/10-swiyu.conf <<'CONF'
KbdInteractiveAuthentication yes
AuthenticationMethods publickey,keyboard-interactive
PasswordAuthentication no
CONF
sshd -t && systemctl restart ssh
```

This applies to every account that logs in over SSH. An account without a binding, or an outage of the verifier, means no SSH login, so enroll every SSH user first and keep console access. A normal `ssh user@host` offers the key first, then shows the QR code.

### Undo

Restore `/etc/pam.d/sshd` (remove the `pam_swiyu.so` line, and uncomment `@include common-auth` if you commented it out), delete `/etc/ssh/sshd_config.d/10-swiyu.conf`, then run `sshd -t && systemctl restart ssh`.
