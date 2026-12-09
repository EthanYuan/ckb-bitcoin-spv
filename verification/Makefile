.PHONY: check
check:
	cargo fmt --all -- --check
	cargo clippy --locked --offline --workspace --all-targets -- -D warnings
	cargo test --locked --offline --workspace
	cargo build --locked --offline --release --target riscv64imac-unknown-none-elf --lib -p btc-tx -p btc-ckb-commit
