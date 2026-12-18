# Bitcoin 交易通用承诺协议

[English](cell-commitment.md) | 简体中文

> BTCC v0 · 2026-12-18

开发者可以通过 Bitcoin 交易承诺任意字节，在 CKB 上复验。应用自定上下文和正文，不必登记编号或引用 Cell。

## 1. 编码与验证

```text
domain       = ASCII("ckb-btc/commit/v0")
context      = 00 ‖ u16LE(len(name)) ‖ name
commit       = ckbhash(domain ‖ context ‖ payload)
scriptPubKey = 6a 24 42 54 43 43 ‖ commit[32]
```

`name` 是 1 至 65,535 字节的命名空间，建议含动作和版本。`00` 为一个零字节，长度按字节计算，超限拒绝。`payload` 是余下的全部原始字节，可以为空。应用负责内部字段边界和网络隔离。`BTCC` 标记后只放摘要。先核对指定 SPV 实例中的交易收录、位置和深度，再匹配同一交易的完整输出脚本。签名、唯一性和防重放由调用方另验。

`ckbhash` 使用 BLAKE2b，输出长度参数为 32，personalization 为 16 字节 ASCII `ckb-default-hash`，无密钥。所有哈希都对二进制原文计算。[CKB 哈希实现](https://docs.rs/ckb-hash/1.0.1/src/ckb_hash/lib.rs.html) · [CKB 交易和 Script 结构](https://github.com/nervosnetwork/rfcs/blob/master/rfcs/0022-transaction-structure/0022-transaction-structure.md)

```rust
let digest = btc_ckb_commit::commitment(b"org.example/log/v1", b"abc").unwrap();
let script = btc_ckb_commit::output_script(&digest);
assert_eq!(script.len(), 38);
```

上述示例的摘要为 `1faabfbb510a9b8e312a4b7368de23438f277aaf29e756558e4964cb5944167b`。在已核实的交易上调用 `has_matching_output`。`build_psbt` 和 `find_commitments` 接收摘要和调用方指定的 `OutputRule`。

### 固定格式

以下单字节 context 直接替换上式的整个 context。`ref` 为序列化 outpoint（32 字节交易哈希和 u32LE 序号）以及创建区块头哈希。`0x01` 为 `ref`，`0x02` 追加 u32LE 序号，`0x03` 再追加 32 字节摘要，分别用 `digest` 和 `CellSuffix` 编码。相同字节跨应用产生相同承诺。需要独立隔离时自定义上下文。

### 应用示例

[Race](https://github.com/EthanYuan/btc-mining-pool-race) 复用引用格式。[Pay](https://github.com/EthanYuan/btc-ckb-pay) 用序号表示卖家收款输出，使用完整 Molecule 收件 Script 的 CKB 哈希约束交货。公开预签卖单成交沿用后一种格式。下表列出每种应用在 `ref` 后追加的字段。

| 示例 | 追加字段 | 业务合约接受什么 |
| --- | --- | --- |
| `0x01`　赛马封盘 | 空，0 字节 | 存在一个逐字节匹配原封盘 Cell 的输出即可。允许同一交易承诺别局。只读封盘方案无需这笔交易。 |
| `0x02`　固定收件人付款 | `pay_vout:u32LE`，4 字节 | 匹配本订单，整笔交易恰有一个带标记输出。收件 lock 已在订单内。 |
| `0x03`　付款时指定收件人 | `pay_vout:u32LE ‖ recipient_lock_hash[32]`，36 字节 | 与固定收件人付款同样核对唯一性，另验登记付款人的签名和实际交货输出。 |

**两种检查要分开实现。** 匹配要比较全部 38 字节。付款还要遍历所有输出，数出以 `6a2442544343` 开头的脚本，包括有此前缀但长度错误的脚本。计数须为 1。这让一笔付款只能结一张订单。封盘允许多个匹配项，因为每局只需证明自己的封盘记录及时上了 Bitcoin。

合约从正在消费的输入取得 outpoint，按输入读取生成区块头并复算哈希，该头须列入 `header_deps`。封盘后申请整局退款时，合约从原封盘 Cell 核验并写入 `seal_ref`。等待期内结算仍使用这份引用。第三方漏单报告不消费或改写封盘 Cell。若同一 Cell 创建交易在 CKB 重组后进了另一个块，原承诺失配。客户端在发封盘承诺或付款前等 24 个 CKB 确认，并复查生成区块仍在主链上。封盘可按新区块重新承诺，须在 Bitcoin 高度 `H − lead_blocks` 或更早入块，错过则按退款规则处理。已确认的 Bitcoin 付款仍归卖家，旧承诺无法从重新上链的订单交货。Bitcoin 收录、高度和深度由绑定的 SPV 实例另验。[CKB Header Deps](https://github.com/nervosnetwork/rfcs/blob/master/rfcs/0022-transaction-structure/0022-transaction-structure.md#header-deps)

## 2. 甲怎样签准 17 号作品的收件人

1. **卖家开单。** 订单锁住 17 号，写定卖家收款脚本、20 万聪净价、付款截止高度、最低确认深度和 SPV 实例。选择 `mode = 1`，登记甲的非零 `payer_pkh`，收件 lock 留空。甲在 Bitcoin 上可选登记公钥控制的另一个原生 P2WPKH UTXO 付款。
2. **甲检查并签名。** 钱包向甲展示作品、卖家收款额和冷钱包，将冷钱包完整 `Script` 序列化。离线样例中，甲花 205,000 聪，输出 0 找零 4,500 聪，输出 1 给卖家 200,000 聪，输出 2 携带 `0x03` 承诺，矿工费 500 聪。钱包在广播前保存完整收件 Script，让接手续办的人也能取得原文。
3. **CKB 合约验付款和签名。** 任何人都可提交去掉 witness 的付款交易、SPV 证明、前序交易、`auth_vin`、`pay_vout` 和买家的授权材料（完整收件 Script、33 字节压缩公钥、DER 签名及类型字节）。合约按下表验证。
4. **合约交货。** 若订单是 CKB 输入 `i`，作品必须出现在输出 `i`，lock 等于甲签准的完整 Script。有效的第三方能代交，无法改收件人。

| 合约核对什么 | 省掉这一步会怎样 |
| --- | --- |
| 对付款原文算 txid，用订单固定的 SPV 实例证明收录，高度不晚于截止且达到约定深度。`pay_vout` 处脚本等于卖家收款脚本，金额不低于净价。 | 单有承诺或签名，卖家可能没有按时收到足额 BTC。 |
| 付款交易和前序交易去 witness 后的长度都不能是 64 字节。`auth_vin` 引用的 txid 与去 witness 前序交易的 txid 一致，按前序输出序号取金额和脚本。脚本必须是 `0014 ‖ payer_pkh`，公钥 HASH160 必须等于 `payer_pkh`。 | 其他付款人可能取得选收件人的权利，或提交者可替换验签使用的前序金额。 |
| 精确匹配唯一 `BTCC` 标记，按订单输入、生成区块、`pay_vout` 及完整收件 Script 的哈希复算 `0x03`。签名末字节严格等于 `01`。用真实前序金额、序列化 scriptCode `1976a914 ‖ payer_pkh ‖ 88ac` 按 BIP143 为该输入重算 `SIGHASH_ALL` 并验 secp256k1 ECDSA。 | 只证明甲花过某个输入，不能证明甲签准了这笔卖家付款和这个收件人。该签名覆盖全部输出，包含承诺。 |
| 订单脚本组恰有一个输入，其他输入不带 type。输出 `i` 的 lock 与许可一致，type 和 data 与订单输入相同，容量至少保留输入容量减去订单约定的 `max_fee` 与合约硬上限中较小的金额。 | 即使 Bitcoin 付款正确，作品仍可能被改投、替换或扣去过多容量。 |

SPV 证明的是去 witness 交易的 txid。合约独立验证提交的签名对这笔已收录交易有效，无需证明它就是区块内那份 witness。本用途的授权输入限原生 P2WPKH。改用 P2TR 或 P2SH 作为授权输入需要另订验签规则。[BIP141](https://bips.dev/141/) · [BIP143](https://bips.dev/143/)

**出了问题，钱和作品分别归谁？** 甲付两次并指定不同收件人，两笔 BTC 都进卖家钱包，先在 CKB 消费订单的有效交货只转出一次作品。若只留存哈希、无人能提供完整收件 Script，或证明迟到让卖家按订单条款先取回作品，卖家可能同时拿到货款和作品。签准收件人解决的是交给谁，BTC 退款仍须另行处理。

## 3. 与 RGB++ 哪一层可以共用

持有人想用 BTC 输入 B 操作资产时，普通 `RGBPP_lock` 若绑定 UTXO A，转移时仍须花 A。本协议的订单已受 CKB 业务 lock 约束，甲可用自己登记公钥下的 B 签准收件人。已经由 `RGBPP_lock` 控制的资产要先满足原锁条件，例如经 Leap 把资产交给 CKB 业务合约，再按该合约授权。[RGB++ 绑定与 Leap 设计](https://github.com/utxostack/RGBPlusPlus-design/blob/main/docs/lockscript-design-prd-en.md)

| 比较项 | RGB++ 标准转移 | 本协议 |
| --- | --- | --- |
| Bitcoin 的输出 | 参考合约只取第一个 `OP_RETURN`，要求全长 34 字节，即 `6a20 ‖ digest[32]`。 | `6a24 ‖ "BTCC" ‖ commit[32]`，全长 38 字节。付款统计带 `BTCC` 标记的输出。 |
| 摘要约束谁 | SHA256d 覆盖 `RGB++` 域、版本、输入输出数量、所选前缀的 CKB 输入 outpoint 和按规则归一化的输出及 data。原锁另验绑定 UTXO 的花费。 | CKB 哈希覆盖用途、指定 Cell 及其生成区块、该用途的参数。订单另验登记身份和实际交货输出。 |

两个验证器不能互认对方的单个输出。RGB++ 设计规范要求交易只有一个 `OP_RETURN`。参考合约提取承诺时只取第一个 `OP_RETURN`，忽略其后的同类输出。即使两种标记分别上链，把 `BTCC` 排在第二个也不构成符合 RGB++ 规范的联合交易。可以共用 Bitcoin 原始交易解析、txid 和 SPV 收录证明。[RGB++ 解锁规范](https://github.com/utxostack/RGBPlusPlus-design/blob/main/docs/lockscript-design-prd-en.md#cell-unlock-validation-process) ·[RGB++ 提取输出的源码](https://github.com/RGBPlusPlus/rgbpp/blob/0c30420bab9e3ce3b7008bcac3cf254adc20df42/crates/core/src/bitcoin/utils.rs#L13-L25) · [RGB++ 复算承诺的源码](https://github.com/RGBPlusPlus/rgbpp/blob/0c30420bab9e3ce3b7008bcac3cf254adc20df42/contracts/rgbpp-lock/src/main.rs#L155-L258)

## 4. 测试向量

下面的离线向量中，CKB 交易哈希依次为字节 `00…1f`，输出序号为 1，生成区块哈希为 `20…3f`。收件 Script 的 `code_hash` 为 32 个 `44`，`hash_type` 为 `01`，`args` 为 20 个 `55`。两种付款用途均取 `pay_vout = 1`。同一输入在 v0 下应得以下十六进制摘要。

```text
purpose  commit
01  67b6ce3319d4a46945f9edf354f3a2ff6e176073e19b7cf0952206310b4a478b
02  2214884f134ae1d04b4ad14b837f84479c875e3499b477e60e39432d00fe7d8e
03  5d2d2d85c1d2a827b852a3fde2d93c417409ee09c1faba64fc52d9ec5eab5016
```

逐字节向量附有完整 Molecule Script、三个示例摘要及对应的输出脚本、付款与前序交易、压缩公钥、签名和 BIP143 摘要。三种用途都附有同一 outpoint 在新区块重新上链前后的摘要，可以离线核对。链上收录、截止高度、CKB 交货及卖家取回须在各自合约中验收。[下载 JSON 向量](../vectors/cell-commitment-v0.json)
