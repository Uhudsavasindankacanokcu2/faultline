.PHONY: build test selftest bench install clean

build:
	cargo build --release

test:
	cargo fmt --check
	cargo clippy --all-targets -- -D warnings
	cargo test

selftest: build
	./target/release/faultline selftest

bench: build
	./target/release/faultline bench

install: build
	install -m 755 target/release/faultline $${HOME}/.local/bin/faultline

clean:
	cargo clean
