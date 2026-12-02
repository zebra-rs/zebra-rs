.PHONY: zebra

zebra:
	RUSTFLAGS="--cfg tokio_unstable" cargo build --release

all:
	cargo build --release
	$(MAKE) -C vty

console:
	RUSTFLAGS="--cfg tokio_unstable" cargo run --bin zebra --release

install:
	cargo build --release
	sudo cp target/release/zebra-rs /usr/bin/zebra-rs
	sudo cp target/release/vtyctl /usr/bin/vtyctl
	sudo cp target/release/vtyhelper /usr/bin/vtyhelper
	sudo setcap 'cap_net_bind_service=ep cap_net_admin=ep cap_net_bind_service=ep cap_net_broadcast=ep cap_net_raw=ep' /usr/bin/zebra-rs
	# The PAM helper, for the same lockstep reason as the YANG schemas
	# below: the daemon we just installed spawns /usr/sbin/vtypam on every
	# vty authentication (config/serve.rs, unless ZEBRA_VTYPAM_BIN
	# overrides), and the .deb ships it at that path. Installing the daemon
	# without it leaves a fresh binary calling a stale helper.
	$(MAKE) install-vtypam
	# Refresh the system-wide YANG schema the daemon loads at runtime.
	# A daemon started without --yang-path and under sudo (HOME=/root)
	# resolves to /usr/share/zebra-rs/yang, so a stale copy here silently
	# rejects newly-added config (e.g. a new neighbor knob) even though
	# the binary supports it. Keep this in lockstep with the binaries.
	sudo mkdir -p /usr/share/zebra-rs/yang
	sudo cp zebra-rs/yang/*.yang /usr/share/zebra-rs/yang/

# System-wide installation of vtypam to /usr/sbin with file caps. `install`
# runs this itself, so it is rarely needed on its own; it stays a separate
# target so the helper can be refreshed without reinstalling the suite.
# Assumes a prior `cargo build --release` (which `install` has done).
.PHONY: install-vtypam
install-vtypam:
	sudo install -m 0755 -o root -g root target/release/vtypam /usr/sbin/vtypam
	sudo setcap cap_dac_read_search,cap_audit_write=ep /usr/sbin/vtypam
	@echo '[vtypam installed to /usr/sbin/vtypam with file caps]'
	@echo '[Copy etc/pam.d/zebra-rs.example to /etc/pam.d/zebra-rs and adjust for your distro]'

doc:
	rustdoc

.PHONY: book read

book:
	(cd book; mdbook build)

book-po:
	(cd book; MDBOOK_OUTPUT='{"xgettext": {}}' mdbook build -d po)

read:
	(cd book; open book/index.html)

cap:
	sudo setcap 'cap_net_bind_service=ep cap_net_admin=ep cap_net_bind_service=ep cap_net_broadcast=ep cap_net_raw=ep' target/debug/zebra

# What `run` gives the daemon on its command line. Empty by default;
# `make run RUN_ARGS="--no-nhid"` passes any other flag.
RUN_ARGS ?=

.PHONY: run insomnia

run:
	@mkdir -p /tmp/ipc/pair
	@mkdir -p /tmp/ipc/sync
	@sudo rm -f /tmp/ipc/pair/config-ng_isisd
	@sudo rm -f /tmp/ipc/pair/config-ng_bgpd
	@RUSTFLAGS="--cfg tokio_unstable" cargo build --bin zebra-rs --release
	@sudo setcap 'cap_net_bind_service=ep cap_net_admin=ep cap_net_bind_service=ep cap_net_broadcast=ep cap_net_raw=ep' target/release/zebra-rs
	@target/release/zebra-rs $(RUN_ARGS)
	#target/release/zebra-rs --no-nhid
	#target/release/zebra-rs --log-format elasticsearch
	#target/release/zebra-rs --log-output file

# `run` with `--feature insomnia`: the daemon has the trees the insomnia
# daemon enforces (firewall, vpn, vrrp, service) and takes its show
# providers.
insomnia: RUN_ARGS += --feature insomnia
insomnia: run

clean:
	cargo cache --remove-dir all
	rm -rf target
	rm -f Cargo.lock
	make -C vty clean

perf:
	sudo perf record -g --call-graph dwarf ./target/release/zebra-rs

# Integration tests (cucumber/bdd) live in bdd/Makefile. Run them
# from there, e.g. `make -C bdd run`, `make -C bdd ibgp`,
# `make -C bdd open`.
