# 在 CKB 合约核验 Bitcoin 交易

按需选用各 crate。基础验证器本身不依赖这些扩展。

- **btc-tx** 读取去掉 witness 的交易，拒绝 64 字节歧义，复算 txid，用前序输出计算原生 P2WPKH 的 SIGHASH_ALL 摘要。
- **btc-ckb-spv** 按登记的 type hash 核对存活依赖。多笔交易均在同一个 Client 上调用 verify，业务脚本另行检查高度、序号和深度。深度只算其后的块。另读 Info 生成区块头检查更新时间。
- **btc-ckb-commit** 实现可选的 [BTCC v0 规范](docs/cell-commitment.zh-CN.md)及[向量](vectors/cell-commitment-v0.json)。自选上下文即可承诺任意字节。固定格式和 Race、Pay 使用示例见规范。
- **btc-ckb-cell-rules** 提供输入、输出和时间检查。链下的 **btc-ckb-offchain** 提供 RPC、选取证明、构造 PSBT 和扫描区块。**btc-ckb-testkit** 只用于测试。

从[最小合约](tests/contracts/spv-check/src/main.rs)和 [VM 测试](crates/testkit/tests/ckb_vm.rs)开始。示例直接使用归档的 coinbase。调用方选择 SPV 实例并核实网络。缺少证明时不能据此判断交易不存在。

在本目录安装 clang、Python 3、指定的 Rust 版本与 riscv64imac-unknown-none-elf 目标。首次运行 `cargo fetch --locked`，之后离线执行 `make check`。独立工作区隔离合约编译参数和测试依赖。测试合约仅供参考。
