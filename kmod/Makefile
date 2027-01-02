# SPDX-License-Identifier: GPL-2.0-only
#
# Build the apfs module: cargo builds the Rust engine as libapfs_kmod.a, and
# Kbuild (see ./Kbuild) compiles the C glue and links the two. The kernel must
# have been built with clang:
#
#	make -C kmod LLVM=1 [KDIR=/path/to/kernel/build]
#
# `make engine` builds the library alone; harness/kvm/build-module.sh builds
# the whole module on another machine.

KDIR ?= /lib/modules/$(shell uname -r)/build
CARGO ?= cargo
DESTDIR ?=
SBINDIR ?= /sbin
INITCPIODIR ?= /usr/lib/initcpio
DRACUTDIR ?= /usr/lib/dracut/modules.d/90apfs

ifeq ($(APFS_OWN_KEYS),0)
ENGINE_FEATURES := --no-default-features
else ifeq ($(APFS_OWN_KEYS),1)
ENGINE_FEATURES := --features own-keys
endif

ENGINE := $(CURDIR)/../crates/apfs-kmod
ENGINE_LIB := $(ENGINE)/target/aarch64-unknown-none-softfloat/release/libapfs_kmod.a

all: modules mount.apfs

# The engine's build uses unstable code-generation flags to match the
# kernel's, hence RUSTC_BOOTSTRAP. The copy is kept only when it changed, so
# an unchanged engine does not relink the module.
# Distribution RUSTFLAGS override Cargo's target configuration. Build the
# freestanding archive with the engine's own kernel flags instead.
engine:
	cd $(ENGINE) && env -u RUSTFLAGS -u CARGO_ENCODED_RUSTFLAGS \
		RUSTC_BOOTSTRAP=1 $(CARGO) build --release $(ENGINE_FEATURES) --target-dir $(ENGINE)/target
	cmp -s $(ENGINE_LIB) libapfs_kmod.a || cp $(ENGINE_LIB) libapfs_kmod.a

modules: engine
	$(MAKE) -C $(KDIR) M=$(CURDIR) modules

mount.apfs: mount.apfs.c
	$(CC) -O2 -Wall -Wextra -Werror -o $@ $<

install-mount: mount.apfs
	install -D -m 0755 mount.apfs $(DESTDIR)$(SBINDIR)/mount.apfs

install: all install-mount
	$(MAKE) -C $(KDIR) M=$(CURDIR) modules_install INSTALL_MOD_PATH=$(DESTDIR)

install-initcpio:
	install -D -m 0644 initcpio/install/apfs $(DESTDIR)$(INITCPIODIR)/install/apfs
	install -D -m 0644 initcpio/hooks/apfs $(DESTDIR)$(INITCPIODIR)/hooks/apfs

install-dracut:
	install -D -m 0755 dracut/90apfs/module-setup.sh $(DESTDIR)$(DRACUTDIR)/module-setup.sh

clean:
	$(MAKE) -C $(KDIR) M=$(CURDIR) clean
	$(RM) mount.apfs libapfs_kmod.a

.PHONY: all engine modules install-mount install install-initcpio install-dracut clean
