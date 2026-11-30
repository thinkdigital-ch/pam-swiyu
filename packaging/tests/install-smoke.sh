#!/usr/bin/env bash
# Install smoke test for the libpam-swiyu package (contracts/debian-package.md).
#
# Run as root in a THROWAWAY Ubuntu 26.04 container or VM, never on a machine you depend on:
#   docker run --rm -v "$PWD:/src" -w /src ubuntu:26.04 \
#     bash packaging/tests/install-smoke.sh target/debian/libpam-swiyu_<version>_amd64.deb
#
# Checks install, conffile handling, remove and purge, and that /etc/pam.d is never changed.
# Exits non-zero on the first failure.
set -euo pipefail

PKG=libpam-swiyu
MODULE=/usr/lib/x86_64-linux-gnu/security/pam_swiyu.so
CONF=/etc/security/pam_swiyu.conf
PACKAGE_FILES=(
  "$MODULE"
  "$CONF"
  /usr/share/doc/libpam-swiyu/copyright
  /usr/share/doc/libpam-swiyu/changelog.gz
  /usr/share/doc/libpam-swiyu/examples/query.example.json
  /usr/share/lintian/overrides/libpam-swiyu
)

pass() { echo "PASS: $*"; }
fail() { echo "FAIL: $*" >&2; exit 1; }

[[ $# -eq 1 ]] || fail "usage: $0 <path-to-${PKG}.deb>"
[[ -f $1 ]] || fail "no such package file: $1"
DEB=$(realpath "$1")
[[ $(id -u) -eq 0 ]] || fail "must run as root (in a throwaway container)"

export DEBIAN_FRONTEND=noninteractive
BASELINE=$(mktemp)

pam_d_sums() { find /etc/pam.d -type f -print0 | sort -z | xargs -0 sha256sum; }
check_pam_d_unchanged() {
  diff -u "$BASELINE" <(pam_d_sums) >/dev/null || fail "/etc/pam.d changed ($1)"
  pass "/etc/pam.d unchanged ($1)"
}
owner_mode() { stat -c '%U:%G %a' "$1"; }

# 1. Tools for the checks.
apt-get update -qq
command -v python3 >/dev/null || apt-get install -y -qq python3 >/dev/null
pass "test tools ready"

# 2. Baseline of the PAM service configuration.
pam_d_sums >"$BASELINE"
pass "baseline of /etc/pam.d recorded ($(wc -l <"$BASELINE") files)"

# 3. No maintainer scripts; install without prompts.
for script in preinst postinst prerm postrm; do
  if dpkg-deb --info "$DEB" "$script" >/dev/null 2>&1; then
    fail "package contains maintainer script: $script"
  fi
done
pass "no maintainer scripts"
apt-get install -y -qq "$DEB" >/dev/null || fail "apt-get install failed"
pass "installed $(dpkg-query -W -f='${Package} ${Version}' "$PKG")"

# 4. Installed files: paths, owners, modes, TOML, conffile registration.
[[ -f $MODULE ]] || fail "module missing: $MODULE"
[[ $(owner_mode "$MODULE") == "root:root 644" ]] || fail "module is $(owner_mode "$MODULE"), want root:root 644"
pass "module at $MODULE (root:root 644)"
[[ -f $CONF ]] || fail "config missing: $CONF"
[[ $(owner_mode "$CONF") == "root:root 600" ]] || fail "config is $(owner_mode "$CONF"), want root:root 600"
pass "config at $CONF (root:root 600)"
python3 -c 'import sys, tomllib; tomllib.load(open(sys.argv[1], "rb"))' "$CONF" || fail "config is not valid TOML"
pass "config is valid TOML"
dpkg-query -W -f='${Conffiles}\n' "$PKG" | grep -q " $CONF " || fail "config is not a registered conffile"
pass "config is a registered conffile"
EXAMPLE=/usr/share/doc/libpam-swiyu/examples/query.example.json
dpkg-deb -c "$DEB" | grep -q " \.$EXAMPLE\$" || fail "package lacks $EXAMPLE"
if [[ -e $EXAMPLE ]]; then
  [[ $(owner_mode "$EXAMPLE") == "root:root 644" ]] || fail "example query is $(owner_mode "$EXAMPLE"), want root:root 644"
  python3 -c 'import sys, json; json.load(open(sys.argv[1]))' "$EXAMPLE" || fail "example query is not valid JSON"
  pass "example query at $EXAMPLE (root:root 644, valid JSON)"
else
  # Minimized images (such as the ubuntu Docker image) exclude /usr/share/doc with dpkg path-exclude.
  pass "example query in the package; not installed here (dpkg excludes /usr/share/doc)"
fi

# 5. PAM stack untouched by install.
check_pam_d_unchanged "after install"

# 6. An admin edit survives a reinstall.
echo "# admin edit" >>"$CONF"
apt-get install -y -qq --reinstall -o Dpkg::Options::=--force-confold "$DEB" >/dev/null || fail "reinstall failed"
grep -qx "# admin edit" "$CONF" || fail "admin edit lost on reinstall"
pass "admin edit kept on reinstall"

# 7. Remove: module gone, conffile kept.
apt-get remove -y -qq "$PKG" >/dev/null || fail "apt-get remove failed"
[[ ! -e $MODULE ]] || fail "module still present after remove"
[[ -f $CONF ]] || fail "config deleted by remove (must be kept)"
pass "remove: module gone, config kept"
check_pam_d_unchanged "after remove"

# 8. Purge: nothing left.
apt-get purge -y -qq "$PKG" >/dev/null || fail "apt-get purge failed"
if dpkg -L "$PKG" >/dev/null 2>&1; then fail "dpkg still knows $PKG after purge"; fi
for f in "${PACKAGE_FILES[@]}"; do
  [[ ! -e $f ]] || fail "still present after purge: $f"
done
pass "purge: no package file left"
check_pam_d_unchanged "after purge"

echo "ALL CHECKS PASSED"
