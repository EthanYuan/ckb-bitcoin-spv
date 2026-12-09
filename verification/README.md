# Bitcoin inclusion in CKB contracts

From this directory install clang, Python 3 and the pinned Rust toolchain with the riscv64imac-unknown-none-elf target. Run `cargo fetch --locked` once and `make check` offline. The nested workspace keeps contract flags and native test dependencies out of the base verifier build. The test contracts are examples, not deployments.
