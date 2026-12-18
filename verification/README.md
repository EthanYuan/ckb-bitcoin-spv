# Bitcoin inclusion in CKB contracts

Use only the crates your script needs. The base verifier requires none of these helpers.

- **btc-tx** reads witness-stripped bytes, rejects 64-byte ambiguity, computes the txid and derives a native P2WPKH SIGHASH_ALL digest from the previous output.
- **btc-ckb-spv** checks a live dependency against a pinned type hash. Load one Client and call verify on that same value for every transaction. Check the returned height, index and depth against application policy. Depth counts blocks above the transaction. For freshness, load the Info creation header independently.
- **btc-ckb-commit** implements the optional [BTCC v0 specification](docs/cell-commitment.md) and [vectors](vectors/cell-commitment-v0.json). Choose a context to commit to any bytes. See the spec for compact layouts and Race and Pay examples.
- **btc-ckb-cell-rules** provides optional CKB input, output and timestamp checks. The host-only **btc-ckb-offchain** crate provides RPC, proof selection, PSBT construction and block scanning. Keep **btc-ckb-testkit** in dev-dependencies.

Start with the [minimal contract](tests/contracts/spv-check/src/main.rs) and [VM harness](crates/testkit/tests/ckb_vm.rs). They use archived coinbases without an application server. The caller chooses the SPV instance and checks chain identity before trusting a deployment. Never treat a missing proof as a negative result.

From this directory install clang, Python 3 and the pinned Rust toolchain with the riscv64imac-unknown-none-elf target. Run `cargo fetch --locked` once and `make check` offline. The nested workspace keeps contract flags and native test dependencies out of the base verifier build. The test contracts are examples, not deployments.
