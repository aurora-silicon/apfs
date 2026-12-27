# SPDX-License-Identifier: MIT OR GPL-2.0-only
# Build the helper and stage the matching first-boot service for a Linux image.
CARGO ?= cargo
CARGO_TARGET_DIR ?= $(CURDIR)/../../target
AURORA_STUB ?= $(CARGO_TARGET_DIR)/release/aurora-stub
DESTDIR ?=
STAGE1_KEYS := root-ed25519.der root-mldsa87.der root-pins.sha384 beta.pub beta-mldsa65.der \
    beta-subkey-cert.txt beta-subkey-cert.root-ed25519.sig beta-subkey-cert.root-mldsa87.sig \
    revoked-subkeys.txt revoked-subkeys.root-ed25519.sig revoked-subkeys.root-mldsa87.sig
UNIT := aurora-stub-finish.service
UNITDIR := $(DESTDIR)/usr/lib/systemd/system
RELOCATE_HOOK := ../../harness/linux/aurora-relocate-initramfs.sh
RELOCATE_INSTALL := ../../harness/linux/aurora-relocate.install

.PHONY: all install install-beta install-image
all:
	$(CARGO) build --locked --release --target-dir "$(CARGO_TARGET_DIR)" -p aurora-stub

# Package builds can supply a target-specific AURORA_STUB. Never invoke the
# target binary or the build machine's service manager during installation.
# The mkinitcpio hook and helper are strictly opt-in: installing them never
# modifies mkinitcpio.conf or activates recovery on a normal OS image; only an
# independent recovery image that lists aurora-relocate in HOOKS uses them.
install:
	install -Dm0755 "$(AURORA_STUB)" "$(DESTDIR)/usr/bin/aurora-stub"
	install -Dm0644 "systemd/$(UNIT)" "$(UNITDIR)/$(UNIT)"
	install -Dm0755 "$(RELOCATE_HOOK)" "$(DESTDIR)/usr/lib/aurora/aurora-relocate-initramfs.sh"
	install -Dm0644 "$(RELOCATE_INSTALL)" "$(DESTDIR)/usr/lib/initcpio/install/aurora-relocate"

# Stage only into beta package roots. Never change the host's channel.
install-beta: $(addprefix data/stage1-metadata/,$(STAGE1_KEYS))
	@test -d "$(DESTDIR)" && ! test "$(DESTDIR)" -ef / || { echo 'Set DESTDIR to an existing beta package root' >&2; exit 1; }
	$(MAKE) install
	install -Dm0644 -t "$(DESTDIR)/usr/share/aurora-stub/keys/stage1-metadata" $^
	install -Dm0644 data/stage1-metadata/channel "$(DESTDIR)/etc/aurora/channel"

# Enable only in a staged image. Ordinary package installation leaves the
# distribution's service policy and the user's existing choices alone.
install-image:
	@test -d "$(DESTDIR)" && ! test "$(DESTDIR)" -ef / || { echo 'Set DESTDIR to an existing image root' >&2; exit 1; }
	$(MAKE) install
	systemctl --root="$(DESTDIR)" enable "$(UNIT)"
	systemctl --root="$(DESTDIR)" is-enabled --quiet "$(UNIT)"
