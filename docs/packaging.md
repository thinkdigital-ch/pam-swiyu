# Packaging

pam-swiyu ships as one Debian package, `libpam-swiyu`, for Ubuntu 26.04 LTS on `amd64`.

## Building the package

```bash
make tools   # once: installs the cargo-deb version pinned in the Makefile (CARGO_DEB_VERSION)
make deb     # builds target/debian/libpam-swiyu_<version>_amd64.deb and runs lintian
```

`make deb` does three things:

1. It generates the Debian changelog from `packaging/debian/changelog.in`. The version comes from `Cargo.toml` and the maintainer from `[package.metadata.deb]`, so neither is written anywhere else. The result is `target/debian-changelog.gz`.
2. It runs `cargo deb`, which builds the release library and packs the files listed under `assets` in `[package.metadata.deb]` in `Cargo.toml`. The package version is exactly the crate version, with no Debian revision (`0.1.0`, not `0.1.0-1`).
3. It runs `lintian --fail-on error` on the result. Intentional deviations are listed, each with its reason, in `packaging/lintian/libpam-swiyu`.

## What the package installs

| Path | Owner | Mode | Conffile |
|---|---|---|---|
| `/usr/lib/x86_64-linux-gnu/security/pam_swiyu.so` | root:root | 0644 | no |
| `/etc/security/pam_swiyu.conf` | root:root | 0600 | yes |
| `/usr/share/doc/libpam-swiyu/copyright` | root:root | 0644 | no |
| `/usr/share/doc/libpam-swiyu/changelog.gz` | root:root | 0644 | no |
| `/usr/share/doc/libpam-swiyu/examples/query.example.json` | root:root | 0644 | no |
| `/usr/share/lintian/overrides/libpam-swiyu` | root:root | 0644 | no |

The package has **no maintainer scripts** (`preinst`, `postinst`, `prerm`, `postrm`), so installing, upgrading or removing it **never touches `/etc/pam.d/`**. It depends on `libc6`, `libpam0g` and `libssl3t64` (detected from the module's shared libraries) and on `libpam-runtime`.

## The configuration file

`/etc/security/pam_swiyu.conf` is a dpkg conffile:

- **Upgrade or reinstall** after you edit it: dpkg asks before replacing it. The default answer keeps your version.
- **First install over a file you created by hand**: dpkg asks as well, so your file is never silently overwritten.
- **`apt remove`**: the module is removed and the configuration file is kept.
- **`apt purge`**: the configuration file is deleted too.

The file must stay `root:root` with mode `0600`, because later releases may store secrets in it.

## Testing an install

`packaging/tests/install-smoke.sh` checks install, conffile handling, remove and purge, and that `/etc/pam.d/` never changes. It installs packages and changes files under `/etc`, so run it only in a throwaway container:

```bash
docker run --rm -v "$PWD:/src:ro" -w /src ubuntu:26.04 \
  bash packaging/tests/install-smoke.sh target/debian/libpam-swiyu_0.2.2_amd64.deb
```

CI runs the same script in a fresh `ubuntu:26.04` container for every pull request.

## Turning the module on

The package only installs the module. Adding `pam_swiyu.so` to a PAM stack in `/etc/pam.d/` is a deliberate, manual step. This release denies every request, even a verified one, so never add it as `required` or `sufficient` to a stack you log in with.

To try it out, add it as `optional` in front of the normal password check. It shows the QR code and logs the outcome, and the password prompt follows as before. For SSH, in `/etc/pam.d/sshd`:

```
auth optional pam_swiyu.so
@include common-auth
```

The QR code needs keyboard-interactive login, which Ubuntu turns off. Turn it on with a low-numbered file, because sshd keeps the first value it reads:

```bash
echo 'KbdInteractiveAuthentication yes' > /etc/ssh/sshd_config.d/10-swiyu.conf
sshd -t && systemctl restart ssh
```

Log in without public-key login, which would otherwise succeed before PAM runs, and follow the log on the server:

```bash
ssh -o PubkeyAuthentication=no -o PreferredAuthentications=keyboard-interactive user@host
journalctl -g pam_swiyu -f
```

To undo it, remove the `pam_swiyu.so` line and `10-swiyu.conf`, then restart ssh.
