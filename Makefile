# One documented command per task. See README.md, "Commands".
#
# CARGO_FLAGS is empty by default. CI runs `make <target> CARGO_FLAGS=--locked`,
# so a stale Cargo.lock fails the pipeline.

CARGO ?= cargo
CARGO_FLAGS ?=
# Newest cargo-deb release that builds with Ubuntu 26.04's cargo 1.93 (its rust-version is 1.85).
CARGO_DEB_VERSION ?= 3.8.0

.DEFAULT_GOAL := build
.PHONY: build test lint fmt-check fmt clean tools

## build: release build; also provides the module under its PAM name, target/release/pam_swiyu.so
build:
	$(CARGO) build --release $(CARGO_FLAGS)
	cp target/release/libpam_swiyu.so target/release/pam_swiyu.so

## test: unit and integration tests. `cargo test` builds only the rlib, so the cdylib that
## tests/pam_stack.rs loads through libpam is built first.
test:
	$(CARGO) build $(CARGO_FLAGS)
	$(CARGO) test $(CARGO_FLAGS)

## lint: clippy on all targets, warnings are errors
lint:
	$(CARGO) clippy --all-targets $(CARGO_FLAGS) -- -D warnings

## fmt-check: fail if any file is not rustfmt-formatted
fmt-check:
	$(CARGO) fmt --all -- --check

## fmt: format all files in place
fmt:
	$(CARGO) fmt --all

## clean: remove build outputs
clean:
	$(CARGO) clean

## tools: install the pinned cargo-deb (needed by `make deb`)
tools:
	$(CARGO) install cargo-deb --locked --version $(CARGO_DEB_VERSION)

# Version from Cargo.toml (the single source), e.g. "0.1.0".
VERSION = $(shell $(CARGO) pkgid | sed 's/.*[@#]//')
MAINTAINER = $(shell sed -n 's/^maintainer = "\(.*\)"/\1/p' Cargo.toml)
DEB = target/debian/libpam-swiyu_$(VERSION)_amd64.deb

.PHONY: deb
## deb: build the Debian package and check it with lintian
deb:
	mkdir -p target
	sed -e 's/@VERSION@/$(VERSION)/g' -e 's/@MAINTAINER@/$(MAINTAINER)/g' \
	    -e "s/@DATE@/$$(date -R)/g" packaging/debian/changelog.in | gzip -9n > target/debian-changelog.gz
	sed -e 's/@VERSION@/$(VERSION)/g' -e "s/@DATE@/$$(date +%Y-%m-%d)/g" \
	    packaging/man/swiyu-enroll.8 | gzip -9n > target/swiyu-enroll.8.gz
	$(CARGO) deb $(CARGO_FLAGS)
	lintian --fail-on error $(DEB)
	@deb_version=$$(dpkg-deb -f $(DEB) Version); \
	if [ "$$deb_version" != "$(VERSION)" ]; then \
	  echo "package version $$deb_version != Cargo.toml version $(VERSION)" >&2; exit 1; \
	fi; \
	echo "package version $$deb_version matches Cargo.toml"
