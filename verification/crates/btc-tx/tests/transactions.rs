use btc_tx::{ParseError, StrippedTransaction};

const GENESIS: &str = include_str!("../../../vectors/genesis.hex");
const MULTI_INPUT: &str = include_str!("../../../vectors/481824-10.hex");
const SEGWIT_STRIPPED: &str = include_str!("../../../vectors/481824-12.stripped.hex");
const SEGWIT_FULL: &str = include_str!("../../../vectors/481824-12.witness.hex");

fn bytes(fixture: &str) -> Vec<u8> {
    hex::decode(fixture.trim()).unwrap()
}

#[test]
fn section_4_2_rule_2_txids_match_three_mined_transactions() {
    for (fixture, displayed_txid) in [
        (
            GENESIS,
            "4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b",
        ),
        (
            MULTI_INPUT,
            "3ce0530d0ff1ae9ed5eeb1cbf6b8fcdb0031de84c9efaaf83b3b365ef5466eb7",
        ),
        (
            SEGWIT_STRIPPED,
            "8f907925d2ebe48765103e6845c06f1f2bb77c6adc1cc002865865eb5cfd5c1c",
        ),
    ] {
        let raw = bytes(fixture);
        let mut txid = StrippedTransaction::parse(&raw).unwrap().txid();
        txid.reverse();
        assert_eq!(hex::encode(txid), displayed_txid);
    }
}

#[test]
fn section_4_2_rule_2_rejects_the_witness_serialization_of_the_same_spend() {
    let raw = bytes(SEGWIT_FULL);
    assert_eq!(
        StrippedTransaction::parse(&raw).unwrap_err(),
        ParseError::MissingInputs
    );
}

fn single_input_prefix() -> Vec<u8> {
    let mut tx = 1_i32.to_le_bytes().to_vec();
    tx.push(1);
    tx.extend([0x11; 32]);
    tx.extend(0_u32.to_le_bytes());
    tx.push(0); // Empty scriptSig.
    tx.extend(u32::MAX.to_le_bytes());
    tx
}

fn with_output_script(length_prefix: &[u8], script_len: usize) -> Vec<u8> {
    let mut tx = single_input_prefix();
    tx.push(1);
    tx.extend(1_u64.to_le_bytes());
    tx.extend(length_prefix);
    tx.resize(tx.len() + script_len, 0x51);
    tx.extend(0_u32.to_le_bytes());
    tx
}

#[test]
fn section_4_2_rule_3_checks_the_exact_64_byte_boundary() {
    for length in [3, 4, 5] {
        let tx = with_output_script(&[length], usize::from(length));
        assert_eq!(tx.len(), 60 + usize::from(length));
        let parsed = StrippedTransaction::parse(&tx);
        if tx.len() == 64 {
            assert_eq!(parsed.unwrap_err(), ParseError::MerkleNodeLength);
        } else {
            parsed.unwrap();
        }
    }
}

#[test]
fn section_4_2_rule_2_rejects_every_truncated_prefix_of_the_vectors() {
    for fixture in [GENESIS, MULTI_INPUT, SEGWIT_STRIPPED] {
        let raw = bytes(fixture);
        for end in 0..raw.len() {
            assert!(
                StrippedTransaction::parse(&raw[..end]).is_err(),
                "accepted {end} bytes"
            );
        }
    }
}

#[test]
fn section_4_2_rule_2_requires_the_end_of_the_transaction() {
    let mut raw = bytes(GENESIS);
    raw.push(0);
    assert_eq!(
        StrippedTransaction::parse(&raw).unwrap_err(),
        ParseError::TrailingBytes
    );
}

#[test]
fn section_4_2_rule_2_requires_inputs_and_outputs() {
    let no_inputs = [1, 0, 0, 0, 0, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    assert_eq!(
        StrippedTransaction::parse(&no_inputs).unwrap_err(),
        ParseError::MissingInputs
    );

    let mut no_outputs = single_input_prefix();
    no_outputs.push(0);
    no_outputs.extend(0_u32.to_le_bytes());
    assert_eq!(
        StrippedTransaction::parse(&no_outputs).unwrap_err(),
        ParseError::MissingOutputs
    );
}

#[test]
fn section_4_2_rule_2_requires_minimal_compact_size_encodings() {
    for prefix in [
        &[0xfd, 7, 0][..],
        &[0xfe, 7, 0, 0, 0],
        &[0xff, 7, 0, 0, 0, 0, 0, 0, 0],
        &[0xfd, 0xfc, 0],
        &[0xfe, 0xff, 0xff, 0, 0],
        &[0xff, 0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0],
    ] {
        let tx = with_output_script(prefix, 7);
        assert_eq!(
            StrippedTransaction::parse(&tx).unwrap_err(),
            ParseError::NonMinimalCompactSize
        );
    }
}

#[test]
fn section_4_2_rule_2_reads_canonical_multibyte_script_lengths() {
    for (prefix, length) in [
        (&[0xfc][..], 252),
        (&[0xfd, 0xfd, 0x00], 253),
        (&[0xfd, 0xff, 0xff], 65_535),
        (&[0xfe, 0x00, 0x00, 0x01, 0x00], 65_536),
    ] {
        StrippedTransaction::parse(&with_output_script(prefix, length)).unwrap();
    }
}

#[test]
fn section_4_2_rule_2_rejects_counts_and_lengths_larger_than_the_buffer() {
    let huge = [0xff; 9];
    let mut count = 1_i32.to_le_bytes().to_vec();
    count.extend(huge);
    assert_eq!(
        StrippedTransaction::parse(&count).unwrap_err(),
        ParseError::Truncated
    );
    let script = with_output_script(&huge, 0);
    assert_eq!(
        StrippedTransaction::parse(&script).unwrap_err(),
        ParseError::Truncated
    );
}

const NATIVE_P2WPKH: &str = include_str!("../../../vectors/650000-21.stripped.hex");

#[test]
fn section_4_3_reads_every_outpoint_in_wire_order() {
    let raw = bytes(MULTI_INPUT);
    let tx = StrippedTransaction::parse(&raw).unwrap();
    let prev_txids = [
        "3da9247b2e39e70546591e561577f2c4a2d362bc138d11c9b3fe4ac3aff3cfaa",
        "06520366554e60d959c3ee0ea1d4fd7d0f9cd4fec285722fad39c0ed14cbd35c",
        "07f06cbb05ad5255edd72dd4c6c8cf62e4744d9cccabdb727a08601639da8890",
    ];
    let outpoints: Vec<_> = tx.input_outpoints().collect();
    assert_eq!(outpoints.len(), prev_txids.len());
    for (point, displayed_txid) in outpoints.iter().zip(prev_txids) {
        let mut expected = hex::decode(displayed_txid).unwrap();
        expected.reverse();
        assert_eq!(point.txid.as_slice(), expected);
        assert_eq!(point.vout, 0);
    }
    assert_eq!(tx.input_outpoints().nth(2), Some(outpoints[2]));

    let raw = bytes(NATIVE_P2WPKH);
    let tx = StrippedTransaction::parse(&raw).unwrap();
    let mut displayed = tx.txid();
    displayed.reverse();
    assert_eq!(
        hex::encode(displayed),
        "55cb1060faf3ed84b597a603e12b6d1e1cd70abee533986a29a5066840c7eb8d"
    );
    assert_eq!(tx.input_outpoints().next().unwrap().vout, 1);
}

#[test]
fn section_4_3_reads_satoshis_and_script_at_each_vout() {
    let raw = bytes(MULTI_INPUT);
    let tx = StrippedTransaction::parse(&raw).unwrap();
    let outs: Vec<_> = tx.outputs().collect();
    assert_eq!(outs.len(), 2);
    assert_eq!(outs[0].value_sats, 1_025_965);
    assert_eq!(outs[1].value_sats, 95_034_594);
    assert_eq!(
        hex::encode(outs[0].script_pubkey),
        "76a91466de42e91e1678d1438e06f12fe3d715a65acce388ac"
    );
    assert_eq!(
        hex::encode(outs[1].script_pubkey),
        "76a9141d581b8b099b74fa8548b8ac04bfdf32d6b7b24b88ac"
    );
    assert_eq!(tx.outputs().nth(1), Some(outs[1]));
    assert!(tx.outputs().nth(2).is_none());
}

#[test]
fn section_4_3_extracts_only_native_v0_twenty_byte_key_hashes() {
    let raw = bytes(NATIVE_P2WPKH);
    let tx = StrippedTransaction::parse(&raw).unwrap();
    let mut outs = tx.outputs();
    assert!(outs.next().unwrap().p2wpkh_key_hash().is_none());
    let native = outs.next().unwrap();
    assert_eq!(native.value_sats, 511_665_824);
    assert_eq!(
        hex::encode(native.p2wpkh_key_hash().unwrap()),
        "419dd066bb2ec816fbeb73a912323f21af84cee2"
    );

    let canonical = native.script_pubkey;
    let mut wrong_version = canonical.to_vec();
    wrong_version[0] = 0x51;
    let mut wrong_push = canonical.to_vec();
    wrong_push[1] = 0x13;
    let mut indirect_push = vec![0x00, 0x4c];
    indirect_push.extend(&canonical[1..]);
    let mut trailing = canonical.to_vec();
    trailing.push(0);
    let mut p2wsh = vec![0, 32];
    p2wsh.extend([0x11; 32]);
    for script in [
        &canonical[..21],
        &trailing,
        &wrong_version,
        &wrong_push,
        &indirect_push,
        &p2wsh,
    ] {
        let output = btc_tx::TxOut {
            value_sats: 0,
            script_pubkey: script,
        };
        assert!(output.p2wpkh_key_hash().is_none(), "{script:x?}");
    }
}

#[test]
fn section_4_3_identifies_only_a_leading_op_return() {
    let raw = bytes(SEGWIT_STRIPPED);
    let tx = StrippedTransaction::parse(&raw).unwrap();
    let mut outputs = tx.outputs();
    let first = outputs.next().unwrap();
    assert!(!first.is_op_return());
    assert!(first.p2wpkh_key_hash().is_none()); // P2SH
    let data = outputs.next().unwrap();
    assert!(data.is_op_return());
    assert_eq!(data.value_sats, 0);
    assert_eq!(&data.script_pubkey[..8], b"\x6a\x4bBIP141");
    for (script, expected) in [(&[0x6a][..], true), (&[0x51, 0x6a], false), (&[], false)] {
        assert_eq!(
            btc_tx::TxOut {
                value_sats: 0,
                script_pubkey: script
            }
            .is_op_return(),
            expected
        );
    }
}

#[test]
fn section_4_3_coinbase_requires_one_null_outpoint() {
    let raw = bytes(GENESIS);
    assert!(StrippedTransaction::parse(&raw).unwrap().is_coinbase());
    let raw = bytes(MULTI_INPUT);
    assert!(!StrippedTransaction::parse(&raw).unwrap().is_coinbase());

    // Each input is an outpoint, an empty scriptSig, and a sequence.
    let mut null = [0_u8; 41];
    null[32..36].copy_from_slice(&u32::MAX.to_le_bytes());
    let mut nonzero_hash = null;
    nonzero_hash[31] = 1;
    let mut other_vout = null;
    other_vout[32..36].copy_from_slice(&0x0102_0304_u32.to_le_bytes());
    for (inputs, expected) in [
        (vec![null], true),
        (vec![nonzero_hash], false),
        (vec![other_vout], false),
        (vec![null, nonzero_hash], false),
        (vec![nonzero_hash, null], false),
    ] {
        let mut raw = vec![1, 0, 0, 0, inputs.len() as u8];
        for input in &inputs {
            raw.extend(input);
        }
        raw.extend([1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]); // one output and locktime
        let tx = StrippedTransaction::parse(&raw).unwrap();
        if inputs == [other_vout] {
            assert_eq!(tx.input_outpoints().next().unwrap().vout, 0x0102_0304);
        }
        assert_eq!(tx.is_coinbase(), expected);
    }
}
