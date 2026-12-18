use bitcoin::{
    blockdata::constants::genesis_block,
    consensus::{deserialize, serialize},
    hashes::Hash,
    Amount, Block, BlockHash, Network, ScriptBuf, Transaction, TxOut,
};
use btc_ckb_commit::{digest, output_script, CellReference, CellSuffix};
use btc_ckb_offchain::{
    commitment::{find_commitments, OutputRule, ScanError},
    rpc::{Rpc, RpcError},
};
use serde_json::{json, Value};
use std::{cell::Cell, collections::BTreeMap, ops::RangeInclusive};

fn reference() -> CellReference {
    CellReference {
        tx_hash: core::array::from_fn(|i| i as u8),
        output_index: 1,
        creation_block_hash: core::array::from_fn(|i| 32 + i as u8),
    }
}

fn signed() -> (Transaction, Vec<u8>, CellSuffix) {
    let v: Value =
        serde_json::from_str(include_str!("../../../vectors/cell-commitment-v0.json")).unwrap();
    let fixture = &v["buyer_authorization"];
    let tx =
        deserialize(&hex::decode(fixture["signed_tx_hex"].as_str().unwrap()).unwrap()).unwrap();
    let stripped = hex::decode(fixture["stripped_tx_hex"].as_str().unwrap()).unwrap();
    let recipient_lock_hash = hex::decode(v["ckb"]["recipient_lock_hash_hex"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    (
        tx,
        stripped,
        CellSuffix::IndexHash {
            index: 1,
            hash: recipient_lock_hash,
        },
    )
}

fn block(parent: BlockHash, transactions: Vec<Transaction>) -> Block {
    let mut block = genesis_block(Network::Regtest);
    block.header.prev_blockhash = parent;
    block.txdata.extend(transactions);
    block.header.merkle_root = block.compute_merkle_root().unwrap();
    block
}

struct Blocks {
    hashes: BTreeMap<u32, BlockHash>,
    raw: BTreeMap<String, String>,
    anchor_height: u32,
    anchor_reads: Cell<u32>,
    replace_anchor: bool,
}

impl Blocks {
    fn new(first: u32, blocks: &[Block]) -> Self {
        let hashes = blocks
            .iter()
            .enumerate()
            .map(|(i, b)| (first + i as u32, b.block_hash()))
            .collect();
        let raw = blocks
            .iter()
            .map(|b| (b.block_hash().to_string(), hex::encode(serialize(b))))
            .collect();
        Self {
            hashes,
            raw,
            anchor_height: first + u32::try_from(blocks.len() - 1).unwrap(),
            anchor_reads: Cell::new(0),
            replace_anchor: false,
        }
    }
    fn scan(
        &self,
        range: RangeInclusive<u32>,
        purpose: CellSuffix,
    ) -> Result<Vec<btc_ckb_offchain::commitment::CommitmentMatch>, ScanError> {
        find_commitments(
            self,
            range,
            &digest(&reference(), purpose),
            if purpose == CellSuffix::Empty {
                OutputRule::Any
            } else {
                OutputRule::SingleWithOutput(1)
            },
        )
    }
}

impl Rpc for Blocks {
    fn call(&self, method: &str, params: Value) -> Result<Value, RpcError> {
        match method {
            "getblockhash" => {
                let height: u32 = serde_json::from_value(params[0].clone()).unwrap();
                assert_eq!(params, json!([height]));
                if height == self.anchor_height {
                    self.anchor_reads.set(self.anchor_reads.get() + 1);
                    if self.replace_anchor && self.anchor_reads.get() > 1 {
                        return Ok(json!(BlockHash::all_zeros().to_string()));
                    }
                }
                self.hashes
                    .get(&height)
                    .map(|h| json!(h.to_string()))
                    .ok_or(RpcError::Protocol("height unavailable"))
            }
            "getblock" => {
                let hash = params[0].as_str().unwrap();
                assert_eq!(params, json!([hash, 0]));
                self.raw
                    .get(hash)
                    .map(|v| json!(v))
                    .ok_or(RpcError::Protocol("block unavailable"))
            }
            _ => panic!("unexpected method {method}"),
        }
    }
}

fn marked_tx(template: &Transaction, scripts: Vec<Vec<u8>>) -> Transaction {
    let mut tx = template.clone();
    tx.output.extend(scripts.into_iter().map(|bytes| TxOut {
        value: Amount::ZERO,
        script_pubkey: ScriptBuf::from_bytes(bytes),
    }));
    tx
}

#[test]
fn section_5_returns_every_candidate_in_chain_order_with_stripped_witness_bytes() {
    let (payment, stripped, purpose) = signed();
    let mut later = payment.clone();
    later.input[0].sequence = bitcoin::Sequence::MAX;
    let first = block(BlockHash::all_zeros(), vec![payment.clone(), later.clone()]);
    let middle = block(first.block_hash(), vec![]);
    let last = block(middle.block_hash(), vec![later.clone()]);
    let node = Blocks::new(20, &[first.clone(), middle, last.clone()]);
    let matches = node.scan(20..=22, purpose).unwrap();
    assert_eq!(
        matches
            .iter()
            .map(|m| (m.height, m.tx_index))
            .collect::<Vec<_>>(),
        vec![(20, 1), (20, 2), (22, 1)]
    );
    assert_eq!(matches[0].txid, payment.txid());
    assert_eq!(matches[0].block_hash, first.block_hash());
    assert_eq!(matches[0].stripped_transaction, stripped);
    assert!(matches.iter().all(|m| m.output_indices == [2]));
    assert_eq!(matches[2].block_hash, last.block_hash());
    let node = Blocks::new(u32::MAX, &[last]);
    assert_eq!(node.scan(u32::MAX..=u32::MAX, purpose).unwrap().len(), 1);
}

#[test]
fn section_5_seal_matches_the_entire_script_and_reports_all_matching_outputs() {
    let (payment, _, _) = signed();
    let script = output_script(&digest(&reference(), CellSuffix::Empty)).to_vec();
    let mut wrong = script.clone();
    wrong[37] ^= 1;
    let malformed = [script.clone(), vec![0]].concat();
    let other = marked_tx(&payment, vec![wrong.clone(), malformed.clone()]);
    let batch = marked_tx(&payment, vec![wrong, script.clone(), malformed, script]);
    let b = block(BlockHash::all_zeros(), vec![other, batch]);
    let found = Blocks::new(4, &[b]).scan(4..=4, CellSuffix::Empty).unwrap();
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].tx_index, 2);
    assert_eq!(found[0].output_indices, vec![4, 6]);
}

#[test]
fn section_5_payment_candidates_require_one_marker_and_a_separate_payment_output() {
    let (payment, _, purpose) = signed();
    let mark = payment.output[2].script_pubkey.as_bytes().to_vec();
    let second = marked_tx(&payment, vec![mark[..6].to_vec()]);
    let mut absent_vout = payment.clone();
    absent_vout.output = vec![payment.output[2].clone()];
    let mut same_vout = payment.clone();
    same_vout.output.remove(0);
    let b = block(
        BlockHash::all_zeros(),
        vec![absent_vout, second, same_vout, payment.clone()],
    );
    let found = Blocks::new(8, &[b]).scan(8..=8, purpose).unwrap();
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].txid, payment.txid());
    assert_eq!(found[0].tx_index, 4);
}

#[test]
fn range_scan_fails_atomically_on_reorg_missing_blocks_and_invalid_bodies() {
    let (payment, _, purpose) = signed();
    let first = block(BlockHash::all_zeros(), vec![payment]);
    let last = block(first.block_hash(), vec![]);
    let mut node = Blocks::new(30, &[first.clone(), last.clone()]);
    node.replace_anchor = true;
    assert!(matches!(
        node.scan(30..=31, purpose),
        Err(ScanError::ChainChanged)
    ));
    let broken_link = block(BlockHash::all_zeros(), vec![]);
    assert!(matches!(
        Blocks::new(30, &[first.clone(), broken_link]).scan(30..=31, purpose),
        Err(ScanError::ChainChanged)
    ));
    let mut node = Blocks::new(30, &[first.clone(), last.clone()]);
    node.raw.remove(&last.block_hash().to_string());
    assert!(matches!(
        node.scan(30..=31, purpose),
        Err(ScanError::Rpc(_))
    ));
    node.raw.insert(
        last.block_hash().to_string(),
        hex::encode(serialize(&first)),
    );
    assert!(matches!(
        node.scan(30..=31, purpose),
        Err(ScanError::InvalidBlock)
    ));
    let mut bad_body = last.clone();
    bad_body.txdata[0].output.clear();
    node.raw.insert(
        last.block_hash().to_string(),
        hex::encode(serialize(&bad_body)),
    );
    assert!(matches!(
        node.scan(30..=31, purpose),
        Err(ScanError::InvalidBlock)
    ));
    node.raw
        .insert(last.block_hash().to_string(), "0102".into());
    assert!(matches!(
        node.scan(30..=31, purpose),
        Err(ScanError::InvalidBlock)
    ));
    assert!(matches!(
        node.scan(RangeInclusive::new(31, 30), purpose),
        Err(ScanError::Range)
    ));
}

#[test]
fn section_5_finds_the_mined_seal_used_by_the_ckb_vm_fixture() {
    let archive = include_str!("../../../vectors/spv-regtest/2017.block.hex");
    let block: Block = deserialize(&hex::decode(archive.trim()).unwrap()).unwrap();
    let cell = CellReference {
        tx_hash: hex::decode("aa69177a5ca8fd1698bf12d7b0b2236a5982d4e318417190f904a3147b72e4c2")
            .unwrap()
            .try_into()
            .unwrap(),
        output_index: 1,
        creation_block_hash: hex::decode(
            "8c03ee322365cef08f6241e16c1296e4822ba4e25e3ec93a015fef0dc612f0c6",
        )
        .unwrap()
        .try_into()
        .unwrap(),
    };
    let expected_txid = block.txdata[1].txid();
    let node = Blocks::new(2017, &[block]);
    let found = find_commitments(
        &node,
        2017..=2017,
        &digest(&cell, CellSuffix::Empty),
        OutputRule::Any,
    )
    .unwrap();
    assert_eq!(found.len(), 1);
    assert_eq!((found[0].tx_index, found[0].txid), (1, expected_txid));
    assert_eq!(
        found[0].stripped_transaction,
        btc_ckb_testkit::regtest_commitment().transaction
    );
}
