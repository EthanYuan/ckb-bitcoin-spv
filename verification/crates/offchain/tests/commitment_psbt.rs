use bitcoin::{
    absolute::LockTime,
    consensus::{deserialize, serialize},
    psbt::Psbt,
    Amount, ScriptBuf, Sequence, Transaction, TxOut,
};
use btc_ckb_commit::{digest, output_script, CellReference, CellSuffix};
use btc_ckb_offchain::commitment::{build_psbt, BuildError, FundingInput, OutputRule};
use serde_json::Value;

fn vectors() -> Value {
    serde_json::from_str(include_str!("../../../vectors/cell-commitment-v0.json")).unwrap()
}

fn transaction(v: &Value, key: &str) -> Transaction {
    deserialize(&hex::decode(v["buyer_authorization"][key].as_str().unwrap()).unwrap()).unwrap()
}

fn bytes32(v: &Value) -> [u8; 32] {
    hex::decode(v.as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap()
}

fn cell(v: &Value) -> CellReference {
    CellReference {
        tx_hash: bytes32(&v["ckb"]["tx_hash_hex"]),
        output_index: v["ckb"]["output_index"].as_u64().unwrap() as u32,
        creation_block_hash: bytes32(&v["ckb"]["creation_block_hash_hex"]),
    }
}

fn funding(tx: &Transaction, vout: u32) -> FundingInput<'_> {
    FundingInput {
        previous_transaction: tx,
        vout,
        sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
    }
}

fn output(sats: u64, script: Vec<u8>) -> TxOut {
    TxOut {
        value: Amount::from_sat(sats),
        script_pubkey: ScriptBuf::from_bytes(script),
    }
}

#[test]
fn section_5_builds_the_published_payment_without_moving_seller_or_change() {
    let v = vectors();
    let previous = transaction(&v, "previous_tx_stripped_hex");
    let signed = transaction(&v, "signed_tx_hex");
    let purpose = CellSuffix::IndexHash {
        index: 1,
        hash: bytes32(&v["ckb"]["recipient_lock_hash_hex"]),
    };
    let psbt = build_psbt(
        &[funding(&previous, 0)],
        signed.output[..2].to_vec(),
        &digest(&cell(&v), purpose),
        OutputRule::SingleWithOutput(1),
        Amount::from_sat(500),
        LockTime::ZERO,
    )
    .unwrap();
    let expected = &v["buyer_authorization"];
    assert_eq!(
        hex::encode(serialize(&psbt.unsigned_tx)),
        expected["stripped_tx_hex"].as_str().unwrap()
    );
    assert_eq!(
        psbt.unsigned_tx.txid().to_string(),
        expected["txid_display_hex"].as_str().unwrap()
    );
    assert_eq!(psbt.fee().unwrap(), Amount::from_sat(500));
    assert_eq!(psbt.inputs[0].non_witness_utxo.as_ref(), Some(&previous));
    assert_eq!(
        psbt.inputs[0].witness_utxo.as_ref(),
        Some(&previous.output[0])
    );
    assert_eq!(Psbt::deserialize(&psbt.serialize()).unwrap(), psbt);
}

#[test]
fn section_5_uses_the_requested_purpose_and_preserves_lock_time_and_sequence() {
    let v = vectors();
    let mut previous = transaction(&v, "previous_tx_stripped_hex");
    previous.output[0].script_pubkey = ScriptBuf::from_bytes(vec![0x51]);
    let reference = cell(&v);
    let input = FundingInput {
        previous_transaction: &previous,
        vout: 0,
        sequence: Sequence::from_consensus(3),
    };
    let time = LockTime::from_height(17).unwrap();
    for purpose in [CellSuffix::Empty, CellSuffix::Index { index: 0 }] {
        let psbt = build_psbt(
            &[input],
            vec![output(204_999, vec![0x51])],
            &digest(&reference, purpose),
            OutputRule::SingleWithOutput(0),
            Amount::from_sat(1),
            time,
        )
        .unwrap();
        assert_eq!(
            psbt.unsigned_tx.output[1],
            output(0, output_script(&digest(&reference, purpose)).to_vec())
        );
        assert_eq!(psbt.unsigned_tx.lock_time, time);
        assert_eq!(psbt.unsigned_tx.input[0].sequence, input.sequence);
        assert_eq!(psbt.inputs[0].non_witness_utxo.as_ref(), Some(&previous));
        assert!(psbt.inputs[0].witness_utxo.is_none());
    }
}

#[test]
fn section_5_seals_can_batch_but_payments_require_a_single_marked_output() {
    let v = vectors();
    let previous = transaction(&v, "previous_tx_stripped_hex");
    let reference = cell(&v);
    let marked = output_script(&digest(&reference, CellSuffix::Empty)).to_vec();
    for script in [
        marked.clone(),
        marked[..6].to_vec(),
        [marked, vec![0]].concat(),
    ] {
        let outputs = vec![output(204_500, vec![0x51]), output(0, script)];
        for purpose in [
            CellSuffix::Index { index: 0 },
            CellSuffix::IndexHash {
                index: 0,
                hash: [7; 32],
            },
        ] {
            assert!(matches!(
                build_psbt(
                    &[funding(&previous, 0)],
                    outputs.clone(),
                    &digest(&reference, purpose),
                    OutputRule::SingleWithOutput(0),
                    Amount::from_sat(500),
                    LockTime::ZERO
                ),
                Err(BuildError::MultipleMarkers)
            ));
        }
        assert!(build_psbt(
            &[funding(&previous, 0)],
            outputs,
            &digest(&reference, CellSuffix::Empty),
            OutputRule::Any,
            Amount::from_sat(500),
            LockTime::ZERO
        )
        .is_ok());
    }
}

#[test]
fn section_5_payment_index_names_an_existing_output_before_the_marker_is_added() {
    let v = vectors();
    let previous = transaction(&v, "previous_tx_stripped_hex");
    for pay_vout in [1, u32::MAX] {
        assert!(matches!(
            build_psbt(
                &[funding(&previous, 0)],
                vec![output(204_500, vec![0x51])],
                &digest(&cell(&v), CellSuffix::Index { index: pay_vout }),
                OutputRule::SingleWithOutput(pay_vout),
                Amount::from_sat(500),
                LockTime::ZERO
            ),
            Err(BuildError::MissingOutput)
        ));
    }
}

#[test]
fn funding_requires_distinct_existing_prevouts_and_the_exact_fee_in_range() {
    let v = vectors();
    let previous = transaction(&v, "previous_tx_stripped_hex");
    let reference = cell(&v);
    let build = |inputs: &[FundingInput<'_>], outputs: Vec<TxOut>, fee: u64| {
        build_psbt(
            inputs,
            outputs,
            &digest(&reference, CellSuffix::Empty),
            OutputRule::Any,
            Amount::from_sat(fee),
            LockTime::ZERO,
        )
    };
    let input = funding(&previous, 0);
    assert!(matches!(build(&[], vec![], 0), Err(BuildError::NoInputs)));
    assert!(matches!(
        build(&[funding(&previous, 1)], vec![], 0),
        Err(BuildError::PreviousOutput)
    ));
    assert!(matches!(
        build(&[input, input], vec![], 410_000),
        Err(BuildError::DuplicateInput)
    ));
    for (amount, fee) in [(204_500, 499), (204_500, 501), (205_001, 0)] {
        assert!(matches!(
            build(&[input], vec![output(amount, vec![0x51])], fee),
            Err(BuildError::Fee)
        ));
    }
    assert!(matches!(
        build(&[input], vec![output(u64::MAX, vec![])], 0),
        Err(BuildError::Amount)
    ));
    let mut large = previous.clone();
    large.output[0].value = Amount::MAX_MONEY;
    large.output.push(output(1, vec![0x51]));
    assert!(matches!(
        build(&[funding(&large, 0), funding(&large, 1)], vec![], 0),
        Err(BuildError::Amount)
    ));
    let psbt = build(&[input], vec![], 205_000).unwrap();
    assert_eq!(psbt.unsigned_tx.output.len(), 1);
}

#[test]
fn each_psbt_input_references_its_own_funding_output_in_caller_order() {
    let v = vectors();
    let mut previous = transaction(&v, "previous_tx_stripped_hex");
    previous.output.push(output(1_000, vec![0x51]));
    let psbt = build_psbt(
        &[funding(&previous, 1), funding(&previous, 0)],
        vec![output(205_500, vec![0x51])],
        &digest(&cell(&v), CellSuffix::Empty),
        OutputRule::Any,
        Amount::from_sat(500),
        LockTime::ZERO,
    )
    .unwrap();
    assert_eq!(
        psbt.unsigned_tx
            .input
            .iter()
            .map(|i| i.previous_output.vout)
            .collect::<Vec<_>>(),
        [1, 0]
    );
    assert!(psbt.inputs[0].witness_utxo.is_none());
    assert_eq!(
        psbt.inputs[1].witness_utxo.as_ref(),
        Some(&previous.output[0])
    );
    assert_eq!(psbt.fee().unwrap(), Amount::from_sat(500));
}

#[test]
fn custom_commitment_preserves_the_outputs() {
    let v = vectors();
    let previous = transaction(&v, "previous_tx_stripped_hex");
    let d = btc_ckb_commit::commitment(b"org.example/log/v1", b"abc").unwrap();
    let psbt = build_psbt(
        &[funding(&previous, 0)],
        vec![output(204_500, vec![0x51])],
        &d,
        OutputRule::Single,
        Amount::from_sat(500),
        LockTime::ZERO,
    )
    .unwrap();
    assert_eq!(
        psbt.unsigned_tx.output[1],
        output(0, output_script(&d).to_vec())
    );
}
