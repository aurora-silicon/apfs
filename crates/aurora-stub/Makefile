# SPDX-License-Identifier: MIT OR GPL-2.0-only
# Build the helper and stage the matching first-boot service for a Linux image.
CARGO ?= cargo
CARGO_TARGET_DIR ?= $(CURDIR)/../../target
AURORA_STUB ?= $(CARGO_TARGET_DIR)/release/aurora-stub
DESTDIR ?=
UNIT := aurora-stub-finish.service
UNITDIR := $(DESTDIR)/usr/lib/systemd/system

.PHONY: all install install-image
all:
	$(CARGO) build --locked --release --target-dir "$(CARGO_TARGET_DIR)" -p aurora-stub

# Package builds can supply a target-specific AURORA_STUB. Never invoke the
# target binary or the build machine's service manager during installation.
install:
	install -Dm0755 "$(AURORA_STUB)" "$(DESTDIR)/usr/bin/aurora-stub"
	install -Dm0644 "systemd/$(UNIT)" "$(UNITDIR)/$(UNIT)"

# Enable only in a staged image. Ordinary package installation leaves the
# distribution's service policy and the user's existing choices alone.
install-image:
	@test -d "$(DESTDIR)" && ! test "$(DESTDIR)" -ef / || { echo 'Set DESTDIR to an existing image root' >&2; exit 1; }
	$(MAKE) install
	systemctl --root="$(DESTDIR)" enable "$(UNIT)"
	systemctl --root="$(DESTDIR)" is-enabled --quiet "$(UNIT)"
