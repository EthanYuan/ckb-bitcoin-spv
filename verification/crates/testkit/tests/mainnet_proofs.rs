use btc_ckb_testkit::mainnet_100801;
use btc_tx::StrippedTransaction;
use ckb_bitcoin_spv_verifier::types::{core, prelude::*};

#[test]
fn section_4_1_both_mined_transactions_verify_against_the_same_client() {
    let mut expected_client = None;
    for (index, display_txid) in [
        (
            0,
            "63b30f166749a0d9878984dcdf23135f4baf8e610cf1dce4b4f77f654f614b3a",
        ),
        (
            1,
            "ec07e969399b19fa9638715cb2c8c597add2604419b9027d35d9b49c7e5b147e",
        ),
    ] {
        let fixture = mainnet_100801(index);
        let tx = StrippedTransaction::parse(&fixture.transaction).unwrap();
        let mut display = tx.txid();
        display.reverse();
        assert_eq!(hex::encode(display), display_txid);
        assert_eq!(fixture.proof.height().unpack(), 100_801_u32);
        assert_eq!(fixture.proof.tx_index().unpack(), index);
        assert_eq!(
            fixture.client.headers_mmr_root().min_height().unpack(),
            100_800_u32
        );
        assert_eq!(
            fixture.client.headers_mmr_root().max_height().unpack(),
            100_803_u32
        );
        let header = fixture
            .client
            .verify_transaction(&tx.txid(), fixture.proof.as_reader(), 2)
            .map_err(|error| error as i8)
            .unwrap();
        assert_eq!(
            header.block_hash().to_string(),
            "000000000001cc8b34e984092a1eb4b51fe0b9b991b7283f6c859467a662230d"
        );
        assert_eq!(
            fixture.client.unpack().tip_block_hash.to_string(),
            "00000000000206a961a5f77c14f0e9b4c94b9fff4122e82e3cc9d44773d0df02"
        );
        assert_eq!(
            expected_client.get_or_insert_with(|| fixture.client.as_bytes()),
            &fixture.client.as_bytes()
        );
    }
}

#[test]
fn section_4_1_rejects_a_changed_header_in_the_mined_proof() {
    let fixture = mainnet_100801(1);
    let tx = StrippedTransaction::parse(&fixture.transaction).unwrap();
    let mut merkle_block = fixture.proof.transaction_proof().raw_data().to_vec();
    merkle_block[76] ^= 1; // First byte of the serialized header nonce.
    let proof = fixture
        .proof
        .as_builder()
        .transaction_proof(core::Bytes::from(merkle_block).pack())
        .build();
    assert!(fixture
        .client
        .verify_transaction(&tx.txid(), proof.as_reader(), 0)
        .is_err());
}

#[test]
fn section_4_2_requires_the_proven_txid_position_and_minimum_depth() {
    let fixture = mainnet_100801(1);
    let txid = StrippedTransaction::parse(&fixture.transaction)
        .unwrap()
        .txid();
    assert!(fixture
        .client
        .verify_transaction(&txid, fixture.proof.as_reader(), 3)
        .is_err());
    let mut other_id = txid;
    other_id[0] ^= 1;
    assert!(fixture
        .client
        .verify_transaction(&other_id, fixture.proof.as_reader(), 0)
        .is_err());
    let wrong_position = fixture.proof.as_builder().tx_index(0_u32.pack()).build();
    assert!(fixture
        .client
        .verify_transaction(&txid, wrong_position.as_reader(), 0)
        .is_err());
}
