#!/usr/bin/env bash
# Install smoke test for the libpam-swiyu package (contracts/debian-package.md).
#
# Run as root in a THROWAWAY Ubuntu 26.04 container or VM, never on a machine you depend on:
#   docker run --rm -v "$PWD:/src" -w /src ubuntu:26.04 \
#     bash packaging/tests/install-smoke.sh target/debian/libpam-swiyu_<version>_amd64.deb
#
# Checks install, conffile handling, the binding key file, remove and purge, and that /etc/pam.d
# is never changed.
# Exits non-zero on the first failure.
set -euo pipefail

PKG=libpam-swiyu
MODULE=/usr/lib/x86_64-linux-gnu/security/pam_swiyu.so
CONF=/etc/security/pam_swiyu.conf
ENROLL=/usr/sbin/swiyu-enroll
KEYS=/etc/security/swiyu-keys.toml
PACKAGE_FILES=(
  "$MODULE"
  "$ENROLL"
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
key_sum() { sha256sum "$KEYS" | cut -d' ' -f1; }
check_key_kept() {
  [[ -f $KEYS ]] || fail "key file gone ($1)"
  [[ $(key_sum) == "$KEY_SUM" ]] || fail "key file changed ($1)"
  pass "key file unchanged ($1)"
}
# FR-013: root:root 0600, active = "k1", and k1 decodes to exactly 32 bytes.
check_key_file() {
  [[ $(owner_mode "$KEYS") == "root:root 600" ]] || fail "key file is $(owner_mode "$KEYS"), want root:root 600"
  python3 - "$KEYS" <<'PY' || fail "key file content is not valid"
import base64, sys, tomllib
d = tomllib.load(open(sys.argv[1], "rb"))
assert d["active"] == "k1", d["active"]
assert list(d["keys"]) == ["k1"], list(d["keys"])
assert len(base64.b64decode(d["keys"]["k1"], validate=True)) == 32
PY
  pass "key file valid: root:root 600, active k1, 32-byte key"
}

# 1. Tools for the checks.
apt-get update -qq
command -v python3 >/dev/null || apt-get install -y -qq python3 >/dev/null
pass "test tools ready"

# 2. Baseline of the PAM service configuration.
pam_d_sums >"$BASELINE"
pass "baseline of /etc/pam.d recorded ($(wc -l <"$BASELINE") files)"

# 3. Only the postinst that creates the key file; install without prompts.
for script in preinst prerm postrm; do
  if dpkg-deb --info "$DEB" "$script" >/dev/null 2>&1; then
    fail "package contains maintainer script: $script"
  fi
done
dpkg-deb --info "$DEB" postinst >/dev/null 2>&1 || fail "package lacks its postinst"
# Read the listing once: `grep -q` on a pipe would cut it short (SIGPIPE under pipefail).
LISTING=$(dpkg-deb -c "$DEB")
grep -q " \.$KEYS\$" <<<"$LISTING" && fail "package ships the key file (it must be generated)"
pass "only a postinst, and no shipped key"
[[ ! -e $KEYS ]] || fail "key file exists before install"
apt-get install -y -qq "$DEB" >/dev/null || fail "apt-get install failed"
pass "installed $(dpkg-query -W -f='${Package} ${Version}' "$PKG")"

# 4. Installed files: paths, owners, modes, TOML, conffile registration.
[[ -f $MODULE ]] || fail "module missing: $MODULE"
[[ $(owner_mode "$MODULE") == "root:root 644" ]] || fail "module is $(owner_mode "$MODULE"), want root:root 644"
pass "module at $MODULE (root:root 644)"
# Feature 005: the shipped module must carry DF_1_NODELETE (build.rs), so libpam never unmaps it.
python3 - "$MODULE" <<'PY' || fail "module is not marked NODELETE"
import struct, sys
data = open(sys.argv[1], "rb").read()
phoff, = struct.unpack_from("<Q", data, 0x20)
phentsize, phnum = struct.unpack_from("<HH", data, 0x36)
for i in range(phnum):
    p_type, _, p_offset, _, _, p_filesz = struct.unpack_from("<IIQQQQ", data, phoff + i * phentsize)
    if p_type == 2:  # PT_DYNAMIC
        for off in range(p_offset, p_offset + p_filesz, 16):
            tag, val = struct.unpack_from("<qQ", data, off)
            if tag == 0x6FFFFFFB and val & 0x8:  # DT_FLAGS_1 has DF_1_NODELETE
                sys.exit(0)
sys.exit(1)
PY
pass "module is marked NODELETE"
[[ -f $CONF ]] || fail "config missing: $CONF"
[[ $(owner_mode "$CONF") == "root:root 600" ]] || fail "config is $(owner_mode "$CONF"), want root:root 600"
pass "config at $CONF (root:root 600)"
python3 -c 'import sys, tomllib; tomllib.load(open(sys.argv[1], "rb"))' "$CONF" || fail "config is not valid TOML"
pass "config is valid TOML"
dpkg-query -W -f='${Conffiles}\n' "$PKG" | grep -q " $CONF " || fail "config is not a registered conffile"
pass "config is a registered conffile"
[[ -f $ENROLL ]] || fail "enroll command missing: $ENROLL"
[[ $(owner_mode "$ENROLL") == "root:root 755" ]] || fail "enroll is $(owner_mode "$ENROLL"), want root:root 755"
pass "enroll command at $ENROLL (root:root 755)"
grep -q " \./usr/share/man/man8/swiyu-enroll\.8\.gz\$" <<<"$LISTING" || fail "package lacks the swiyu-enroll man page"
pass "swiyu-enroll man page in the package"
check_key_file
KEY_SUM=$(key_sum)
EXAMPLE=/usr/share/doc/libpam-swiyu/examples/query.example.json
grep -q " \.$EXAMPLE\$" <<<"$LISTING" || fail "package lacks $EXAMPLE"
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
check_key_kept "after reinstall"
# An upgrade runs the same postinst (configure with the old version).
dpkg -i --force-confold "$DEB" >/dev/null || fail "dpkg -i over the installed package failed"
check_key_kept "after upgrade"

# 7. Remove: module gone, conffile kept.
apt-get remove -y -qq "$PKG" >/dev/null || fail "apt-get remove failed"
[[ ! -e $MODULE ]] || fail "module still present after remove"
[[ -f $CONF ]] || fail "config deleted by remove (must be kept)"
pass "remove: module gone, config kept"
check_key_kept "after remove"
check_pam_d_unchanged "after remove"

# 8. Purge: nothing left.
apt-get purge -y -qq "$PKG" >/dev/null || fail "apt-get purge failed"
if dpkg -L "$PKG" >/dev/null 2>&1; then fail "dpkg still knows $PKG after purge"; fi
for f in "${PACKAGE_FILES[@]}"; do
  [[ ! -e $f ]] || fail "still present after purge: $f"
done
pass "purge: no package file left"
check_key_kept "after purge"
check_pam_d_unchanged "after purge"

# 9. A purge and a new install keep the key: existing bindings stay valid.
apt-get install -y -qq "$DEB" >/dev/null || fail "install after purge failed"
check_key_kept "after purge and install"

# 10. A key file deleted by hand is created again, with a new key.
rm -f "$KEYS"
apt-get install -y -qq --reinstall "$DEB" >/dev/null || fail "reinstall without key file failed"
check_key_file
[[ $(key_sum) != "$KEY_SUM" ]] || fail "new key file has the same content"
pass "deleted key file recreated with a new key"

# 11. A key file the administrator made is never touched, even an invalid one.
apt-get purge -y -qq "$PKG" >/dev/null || fail "purge failed"
printf 'not a key file\n' >"$KEYS"
chmod 644 "$KEYS"
KEY_SUM=$(key_sum)
apt-get install -y -qq "$DEB" >/dev/null || fail "install over an invalid key file failed"
check_key_kept "invalid admin key file"
[[ $(owner_mode "$KEYS") == "root:root 644" ]] || fail "admin key file mode changed"
apt-get purge -y -qq "$PKG" >/dev/null || fail "final purge failed"
check_pam_d_unchanged "at the end"

echo "ALL CHECKS PASSED"
