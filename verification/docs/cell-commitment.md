# Bitcoin commitments to CKB cells

English | [简体中文](cell-commitment.zh-CN.md)

> Protocol v0 · 2026-12-04

A seller locks Spore #17 on CKB for a registered buyer at 200,000 satoshis. The buyer chooses a cold wallet as the recipient when paying. The seller and the delivery contract need to know which order the BTC paid for and who authorized delivery to that wallet. The commitment identifies the order. The buyer's signature over the Bitcoin transaction authorizes the recipient.

The three purposes cover sealing a round, paying an order with a fixed recipient, and choosing a recipient at payment time.

## 1. Bytes committed by a Bitcoin output

```text
body = out_point ‖ block_hash ‖ payload
commit = ckbhash(domain ‖ purpose ‖ body)
scriptPubKey = 6a 24 42 54 43 43 ‖ commit[32]
```

`6a` is `OP_RETURN`, `24` directly pushes 36 bytes, and `42 54 43 43` is ASCII `BTCC`. The script is exactly 38 bytes. `BTCC` stands for BTC Commitment. `BTC` identifies the carrier transaction and the final `C` stands for commitment. The `purpose` field selects the operation. The output carries the marker and digest. The wallet and contract recompute the digest for the purpose required by the application cell.

| Field | Encoding |
| --- | --- |
| `domain` | The fixed ASCII bytes `ckb-btc/commit/v0`, with no quotes, length prefix, separator or terminating zero. |
| `purpose` | One byte. Accept only the purpose required by the application branch. |
| `out_point` | The cell's CKB transaction hash, 32 bytes in its serialized order, followed by its output index as `u32LE`. Total 36 bytes. |
| `block_hash` | The raw 32-byte hash of the CKB header of the block that created the cell. |
| `payload` | The three bodies are 68, 72 and 104 bytes respectively. Append the fields below after the outpoint and creation block hash. `pay_vout` is the zero-based index of the **output paying the seller**. `recipient_lock_hash` is the CKB hash of the entire Molecule `Script` including its `code_hash`, `hash_type` and `args`. |

`ckbhash` is unkeyed BLAKE2b configured for a 32-byte digest with the 16 ASCII personalization bytes `ckb-default-hash`. Hash binary input. [CKB hash implementation](https://docs.rs/ckb-hash/1.0.1/src/ckb_hash/lib.rs.html) · [CKB transaction and Script structures](https://github.com/nervosnetwork/rfcs/blob/master/rfcs/0022-transaction-structure/0022-transaction-structure.md)

| Purpose | `payload` | Acceptance by the application |
| --- | --- | --- |
| `0x01` · Seal a round | Empty, 0 bytes | At least one output must match the original sealed cell exactly. Other rounds may share the transaction. A read-only seal needs no such transaction. |
| `0x02` · Pay a fixed recipient order | `pay_vout:u32LE`, 4 bytes | An exact match to this order and exactly one marked output in the transaction. The order already fixes the delivery lock. |
| `0x03` · Choose the recipient when paying | `pay_vout:u32LE ‖ recipient_lock_hash[32]`, 36 bytes | The same uniqueness rule, plus the registered payer's signature and an actual CKB delivery output paying the authorized lock. |

**Matching and counting are separate checks.** Exact matching compares all 38 bytes. For a payment, also count every output script starting with `6a2442544343`, including one with that prefix and the wrong length. Require a count of one. A payment can then settle only one order. A round only needs evidence that its own commitment was in Bitcoin by its deadline.

Read the outpoint from the consumed CKB input. Load and hash its creation header through that input and include the header in `header_deps`. When a sealed round enters RefundPending, the contract derives `seal_ref` from the original sealed cell. A settlement during the waiting period uses that same reference. Public omission reports never consume or replace the sealed cell. If a CKB reorganization includes the same creation transaction in a different block, the old commitment no longer matches. Before sending the Bitcoin commitment or payment, clients wait for 24 CKB confirmations and check that the creation block is still canonical. A round can recommit to the new block by Bitcoin height `H − lead_blocks`. If it misses the deadline it follows the refund rules. A confirmed Bitcoin payment still pays the seller, but its old commitment cannot deliver the asset from the re-included order. The pinned SPV instance separately verifies Bitcoin inclusion, height and depth. [CKB Header Deps](https://github.com/nervosnetwork/rfcs/blob/master/rfcs/0022-transaction-structure/0022-transaction-structure.md#header-deps)

## 2. Authorizing delivery of Spore #17

1. **The seller creates the order.** It locks #17 and fixes the seller's payment script, the 200,000-satoshi price, payment deadline in blocks, minimum depth and SPV instance. Set `mode = 1`, register the buyer's nonzero `payer_pkh` and leave the recipient lock empty. The buyer may fund the authorization input from another native P2WPKH UTXO controlled by the registered key.
2. **The buyer checks and signs.** The wallet shows the asset, payment and cold-wallet recipient and serializes the complete recipient `Script`. In the offline example, the input spends 205,000 satoshis. Output 0 returns 4,500 in change, output 1 pays the seller 200,000, and output 2 carries the `0x03` commitment. The miner fee is 500 satoshis. Before broadcast, save the full recipient Script where a party completing delivery can recover it.
3. **The CKB contract verifies payment and authorization.** Anyone can submit the witness-stripped payment, its SPV proof, the previous transaction, `auth_vin`, `pay_vout` and the buyer's authorization evidence (full recipient Script, compressed 33-byte public key and DER signature with hash-type byte). The contract checks the rules below.
4. **Deliver the asset.** An order at CKB input `i` must deliver the same asset at output `i` under the full lock signed by the buyer. Anyone with the evidence can submit delivery. The recipient is fixed.

| What the contract checks | Why it matters |
| --- | --- |
| Hash the stripped payment to its txid. Verify inclusion by the deadline and minimum depth against the pinned SPV instance. At `pay_vout` check the exact seller script and at least the agreed price. | A signature and commitment alone do not establish that the seller received the required BTC on time. |
| Reject a 64-byte witness-stripped payment or previous transaction. Match the previous stripped txid to the outpoint at `auth_vin`. Read the referenced output's amount and script. Require `0014 ‖ payer_pkh` and `HASH160(pubkey) = payer_pkh`. | An unrelated payer could otherwise claim the right to choose the recipient, or the submitter could substitute a previous amount for signature verification. |
| Require the unique `BTCC` marker and exact `0x03` match for this order, creation block, `pay_vout` and full recipient Script hash. Require signature suffix `01` exactly. Recompute BIP143 `SIGHASH_ALL` for this input using its authenticated amount and serialized scriptCode `1976a914 ‖ payer_pkh ‖ 88ac`. Verify the secp256k1 ECDSA signature. | Spending from the registered key alone does not establish which outputs the buyer authorized. This signature covers every output, including the seller payment and recipient commitment. |
| Require a single input in the order's script group. Other inputs have no type. At output `i` require the authorized lock, identical type and data, and at least the input capacity less the smaller of the order's `max_fee` and the contract's hard cap. | Correct BTC payment alone cannot ensure the asset was preserved, delivered to the right lock or charged at most the specified capacity fee. |

The SPV proof authenticates the txid of the stripped transaction. The contract independently checks that the submitted signature is valid for that transaction. It need not prove that the signature bytes appeared in the block witness. This authorization profile supports a native P2WPKH input. P2TR and P2SH authorization inputs need separately specified rules. [BIP141](https://bips.dev/141/) · [BIP143](https://bips.dev/143/)

**Who ends up with the BTC and the asset?** If the buyer pays twice and picks different recipients, both payments go to the seller. Only the first valid CKB delivery that spends the live order can transfer the asset. If nobody has the full recipient Script, or proof arrives late and the seller reclaims first under the order terms, the seller can end up with both the asset and the BTC. Recovering the BTC requires a separate refund.

## 3. RGB++ compatibility

Consider spending BTC input B when the asset is controlled by a standard `RGBPP_lock` bound to UTXO A. A standard transfer still has to spend A. For an order already controlled by a CKB application lock, a buyer may authorize the recipient by spending B under the registered key. An already RGB++-bound asset must satisfy its existing lock first. For example, Leap can place the asset under a CKB application contract, whose rules then govern subsequent authorization. [RGB++ transfers and Leap](https://github.com/utxostack/RGBPlusPlus-design/blob/main/docs/lockscript-design-prd-en.md)

| Compared feature | RGB++ standard transfer | This protocol |
| --- | --- | --- |
| Bitcoin output | The reference contract takes the first `OP_RETURN` only and requires exactly 34 bytes, `6a20 ‖ digest[32]`. | `6a24 ‖ "BTCC" ‖ commit[32]`, exactly 38 bytes. Payments count outputs with the `BTCC` marker. |
| What the digest binds | SHA256d over the `RGB++` tag, version, input/output counts, selected leading CKB input outpoints and normalized output structures and data. The existing lock also checks consumption of its bound UTXO. | The CKB hash commits to a purpose, a specific cell and its creation block, and that purpose's parameters. The order independently checks the payer and delivery output. |

A single output cannot satisfy both encodings. The RGB++ design requires exactly one `OP_RETURN` in the transaction. When extracting its commitment, the reference contract takes the first `OP_RETURN` and ignores subsequent `OP_RETURN` outputs. Carrying `BTCC` in a second output therefore does not define a combined transaction conforming to the RGB++ specification. Both designs can use the same Bitcoin transaction parser, txid calculation and SPV inclusion proofs. [RGB++ unlock specification](https://github.com/utxostack/RGBPlusPlus-design/blob/main/docs/lockscript-design-prd-en.md#cell-unlock-validation-process) · [RGB++ output extraction](https://github.com/RGBPlusPlus/rgbpp/blob/0c30420bab9e3ce3b7008bcac3cf254adc20df42/crates/core/src/bitcoin/utils.rs#L13-L25) · [RGB++ commitment verification](https://github.com/RGBPlusPlus/rgbpp/blob/0c30420bab9e3ce3b7008bcac3cf254adc20df42/contracts/rgbpp-lock/src/main.rs#L155-L258)

## 4. Test vectors

In the offline vectors the CKB transaction hash consists of bytes `00…1f` in order, its output index is 1, and the creation block hash is `20…3f`. The recipient Script uses 32 bytes of `44` for `code_hash`, byte `01` for `hash_type`, and 20 bytes of `55` for `args`. Both payment cases select `pay_vout = 1`. The following are the expected v0 digests.

```text
purpose  commit
01  67b6ce3319d4a46945f9edf354f3a2ff6e176073e19b7cf0952206310b4a478b
02  2214884f134ae1d04b4ad14b837f84479c875e3499b477e60e39432d00fe7d8e
03  5d2d2d85c1d2a827b852a3fde2d93c417409ee09c1faba64fc52d9ec5eab5016
```

The file includes the full Molecule Script, the three v0 digests and output scripts, the payment and previous transaction, compressed public key, signature and BIP143 digest. For each purpose it also gives both digests when the same outpoint reappears in another CKB block. The vectors can be checked offline. Inclusion, deadlines, CKB delivery and seller reclaim require separate contract tests. [JSON test vectors](../vectors/cell-commitment-v0.json)
