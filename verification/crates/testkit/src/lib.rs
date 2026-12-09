//! Native, offline fixtures built from historical Bitcoin blocks for testing CKB consumers.

use bitcoin::consensus::{deserialize, serialize};
use ckb_bitcoin_spv_prover::{BlockProofGenerator, DummyService};
use ckb_bitcoin_spv_verifier::types::{core, packed, prelude::*};

/// Witness-stripped transaction, inclusion proof and the specific client that verifies it.
pub struct SpvFixture {
    pub transaction: Vec<u8>,
    pub proof: packed::TransactionProof,
    pub client: packed::SpvClient,
}

/// Build the coinbase (index 0) or ordinary spend (index 1) at mainnet height 100801.
/// The client covers heights 100800 through 100803, giving both transactions depth 2.
///
/// # Panics
/// Panics on any other index or if the archived block or headers fail validation.
pub fn mainnet_100801(tx_index: u32) -> SpvFixture {
    const HEADERS: &str = include_str!("../../../vectors/spv-mainnet/100800-100803.headers.hex");
    const BLOCK: &str = include_str!("../../../vectors/spv-mainnet/100801.block.hex");
    archived_block(100_800, 100_801, HEADERS, BLOCK, tx_index)
}

/// Build the mainnet coinbase immediately following the 100801 fixtures.
/// The archived block shares their four-header client and has depth one.
///
/// # Panics
/// Panics if the block, Merkle root or archived header chain fails validation.
pub fn mainnet_100802_coinbase() -> SpvFixture {
    const HEADERS: &str = include_str!("../../../vectors/spv-mainnet/100800-100803.headers.hex");
    const BLOCK: &str = include_str!("../../../vectors/spv-mainnet/100802.block.hex");
    archived_block(100_800, 100_802, HEADERS, BLOCK, 0)
}

/// The ordinary spend mined by Bitcoin Core regtest at height 2017. It commits to
/// output 1 of the CKB cell-creation fixture using the fixed v0 commitment domain.
pub fn regtest_commitment() -> SpvFixture {
    const HEADERS: &str = include_str!("../../../vectors/spv-regtest/2016-2018.headers.hex");
    const BLOCK: &str = include_str!("../../../vectors/spv-regtest/2017.block.hex");
    archived_block(2016, 2017, HEADERS, BLOCK, 1)
}

fn archived_block(
    start: u32,
    height: u32,
    header_lines: &str,
    block_hex: &str,
    tx_index: u32,
) -> SpvFixture {
    let headers: Vec<core::Header> = header_lines
        .lines()
        .map(|line| deserialize(&hex::decode(line).expect("hex header")).expect("Bitcoin header"))
        .collect();
    let block = BlockProofGenerator::from_slice(&hex::decode(block_hex.trim()).expect("hex block"))
        .expect("Bitcoin block");
    assert_eq!(block.as_ref().header, headers[(height - start) as usize]);
    assert!(block.as_ref().check_merkle_root());
    headers[0]
        .validate_pow(headers[0].target())
        .expect("bootstrap PoW");

    let mut service = DummyService::bootstrap(start, headers[0]).expect("bootstrap client");
    let initial: packed::SpvClient = service.tip_client().pack();
    let update = service
        .update(headers[1..].to_vec())
        .expect("append headers");
    let client = service.tip_client().pack();
    initial
        .verify_new_client(&client, update, 0)
        .map_err(|error| error as i8)
        .expect("verified header update");

    let header_proof = service
        .generate_header_proof(height)
        .expect("MMR proof")
        .expect("covered height");
    let merkle_block = block
        .generate_txoutproof_via_indexes(&[tx_index])
        .expect("archived transaction index");
    let proof = packed::TransactionProof::new_builder()
        .height(height.pack())
        .tx_index(tx_index.pack())
        .header_proof(header_proof.pack())
        .transaction_proof(core::Bytes::from(merkle_block).pack())
        .build();
    let transaction = serialize_stripped(
        block
            .get_transaction(tx_index as usize)
            .expect("included transaction"),
    );
    SpvFixture {
        transaction,
        proof,
        client,
    }
}

fn serialize_stripped(tx: &bitcoin::Transaction) -> Vec<u8> {
    let mut stripped = tx.clone();
    for input in &mut stripped.input {
        input.witness.clear();
    }
    serialize(&stripped)
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::hashes::Hash;
    use btc_tx::StrippedTransaction;

    #[test]
    fn section_4_1_proof_transaction_omits_every_inputs_witness() {
        let full =
            hex::decode(include_str!("../../../vectors/481824-12.witness.hex").trim()).unwrap();
        let expected =
            hex::decode(include_str!("../../../vectors/481824-12.stripped.hex").trim()).unwrap();
        let mut tx: bitcoin::Transaction = deserialize(&full).unwrap();
        assert_eq!(serialize_stripped(&tx), expected);
        assert_ne!(serialize(&tx), expected);

        // Exercise more than one witness-bearing input as well.
        tx.input.push(tx.input[0].clone());
        let stripped = serialize_stripped(&tx);
        assert_eq!(
            StrippedTransaction::parse(&stripped).unwrap().txid(),
            tx.txid().to_byte_array()
        );
    }
}
