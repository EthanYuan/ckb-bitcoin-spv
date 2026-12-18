use btc_ckb_commit::{
    digest, has_exactly_one_marked_output, has_matching_output, output_script, CellReference,
    CellSuffix,
};
use btc_tx::StrippedTransaction;
use serde::Deserialize;

#[derive(Deserialize)]
struct Vectors {
    ckb_tx_hash: String,
    cell_index: u32,
    creation_block_hash: String,
    pay_vout: u32,
    recipient_lock_hash: String,
    seal: String,
    payment: String,
    payment_to: String,
}

fn hash(s: &str) -> [u8; 32] {
    hex::decode(s).unwrap().try_into().unwrap()
}

#[test]
fn section_5_all_three_purposes_match_independent_ckb_hashes() {
    let v: Vectors =
        serde_json::from_str(include_str!("../../../vectors/cell-commitments.json")).unwrap();
    let cell = CellReference {
        tx_hash: hash(&v.ckb_tx_hash),
        output_index: v.cell_index,
        creation_block_hash: hash(&v.creation_block_hash),
    };
    for (purpose, expected) in [
        (CellSuffix::Empty, v.seal),
        (CellSuffix::Index { index: v.pay_vout }, v.payment),
        (
            CellSuffix::IndexHash {
                index: v.pay_vout,
                hash: hash(&v.recipient_lock_hash),
            },
            v.payment_to,
        ),
    ] {
        assert_eq!(digest(&cell, purpose), hash(&expected));
    }
}

#[test]
fn section_5_each_reference_and_payload_field_is_bound() {
    let cell = CellReference {
        tx_hash: [0x15; 32],
        output_index: 0x0102_0304,
        creation_block_hash: [0x27; 32],
    };
    let purpose = CellSuffix::IndexHash {
        index: 0x1020_3040,
        hash: [0x39; 32],
    };
    let expected = digest(&cell, purpose);
    for changed in [
        CellReference {
            tx_hash: [0x16; 32],
            ..cell
        },
        CellReference {
            output_index: cell.output_index + 1,
            ..cell
        },
        CellReference {
            creation_block_hash: [0x28; 32],
            ..cell
        },
    ] {
        assert_ne!(digest(&changed, purpose), expected);
    }
    assert_ne!(
        digest(
            &cell,
            CellSuffix::IndexHash {
                index: 0x1020_3041,
                hash: [0x39; 32]
            }
        ),
        expected
    );
    assert_ne!(
        digest(
            &cell,
            CellSuffix::IndexHash {
                index: 0x1020_3040,
                hash: [0x40; 32]
            }
        ),
        expected
    );
}

fn tx_with_outputs(scripts: &[&[u8]]) -> Vec<u8> {
    let mut raw = vec![1, 0, 0, 0, 1];
    raw.extend([0x51; 32]);
    raw.extend([0; 4]); // vout
    raw.push(0); // scriptSig
    raw.extend(u32::MAX.to_le_bytes());
    raw.push(u8::try_from(scripts.len()).unwrap());
    for script in scripts {
        raw.extend(0_u64.to_le_bytes());
        raw.push(u8::try_from(script.len()).unwrap());
        raw.extend(*script);
    }
    raw.extend(0_u32.to_le_bytes());
    raw
}

#[test]
fn section_5_matching_and_counting_markers_are_independent() {
    let wanted = [0x19; 32];
    let a = output_script(&wanted);
    assert_eq!(&a[..6], b"\x6a\x24BTCC");
    assert_eq!(&a[6..], &wanted);
    let b = output_script(&[0x20; 32]);
    let simple = &[0x51][..];
    for (scripts, matches, exactly_one) in [
        (vec![simple], false, false),
        (vec![simple, &a], true, true),
        (vec![&b, simple], false, true),
        (vec![&b, simple, &a], true, false),
        (vec![&a, &a], true, false),
        (vec![&b, &b], false, false),
    ] {
        let raw = tx_with_outputs(&scripts);
        let tx = StrippedTransaction::parse(&raw).unwrap();
        assert_eq!(has_matching_output(&tx, &wanted), matches);
        assert_eq!(has_exactly_one_marked_output(&tx), exactly_one);
    }
}

#[test]
fn section_5_exact_script_match_and_marker_prefix_have_distinct_boundaries() {
    let expected = [0x10; 32];
    let script = output_script(&expected);
    let mut trailing = script.to_vec();
    trailing.push(0);
    let mut indirect = vec![0x6a, 0x4c, 36];
    indirect.extend(&script[2..]);
    let mut wrong_marker = script;
    wrong_marker[5] ^= 1;
    for (candidate, counted) in [
        (&trailing[..], true),
        (&script[..6], true),
        (&script[..5], false),
        (&indirect, false),
        (&wrong_marker, false),
    ] {
        let raw = tx_with_outputs(&[candidate]);
        let tx = StrippedTransaction::parse(&raw).unwrap();
        assert!(!has_matching_output(&tx, &expected));
        assert_eq!(has_exactly_one_marked_output(&tx), counted);
    }
}

#[derive(Deserialize)]
struct ProtocolVectors {
    ckb: ProtocolCell,
    cases: [ProtocolCase; 3],
    buyer_authorization: PaymentVector,
    reorg_same_outpoint: ReorgVector,
}

#[derive(Deserialize)]
struct ProtocolCell {
    tx_hash_hex: String,
    output_index: u32,
    creation_block_hash_hex: String,
    recipient_script_molecule_hex: String,
    recipient_lock_hash_hex: String,
}

#[derive(Deserialize)]
struct ProtocolCase {
    purpose_hex: String,
    commit_hex: String,
    script_pubkey_hex: String,
}

#[derive(Deserialize)]
struct ReorgVector {
    new_creation_block_hash_hex: String,
    cases: [ReorgCase; 3],
}

#[derive(Deserialize)]
struct ReorgCase {
    purpose_hex: String,
    commit_after_hex: String,
}

#[derive(Deserialize)]
struct PaymentVector {
    pay_vout: u32,
    stripped_tx_hex: String,
}

#[test]
fn protocol_v0_matches_the_published_scripts_and_the_buyers_payment() {
    let vectors: ProtocolVectors =
        serde_json::from_str(include_str!("../../../vectors/cell-commitment-v0.json")).unwrap();
    let cell = CellReference {
        tx_hash: hash(&vectors.ckb.tx_hash_hex),
        output_index: vectors.ckb.output_index,
        creation_block_hash: hash(&vectors.ckb.creation_block_hash_hex),
    };
    let pay_vout = vectors.buyer_authorization.pay_vout;
    let recipient_script = hex::decode(&vectors.ckb.recipient_script_molecule_hex).unwrap();
    let recipient_lock_hash = ckb_hash::blake2b_256(&recipient_script);
    assert_eq!(
        recipient_lock_hash,
        hash(&vectors.ckb.recipient_lock_hash_hex)
    );
    let payment_to = CellSuffix::IndexHash {
        index: pay_vout,
        hash: recipient_lock_hash,
    };
    let purposes = [
        ("01", CellSuffix::Empty),
        ("02", CellSuffix::Index { index: pay_vout }),
        ("03", payment_to),
    ];
    let reorg = vectors.reorg_same_outpoint;
    let re_included = CellReference {
        creation_block_hash: hash(&reorg.new_creation_block_hash_hex),
        ..cell
    };
    for (((tag, purpose), case), changed) in
        purposes.into_iter().zip(vectors.cases).zip(reorg.cases)
    {
        assert_eq!(tag, case.purpose_hex);
        let commitment = digest(&cell, purpose);
        assert_eq!(commitment, hash(&case.commit_hex));
        assert_eq!(tag, changed.purpose_hex);
        let after = digest(&re_included, purpose);
        assert_eq!(after, hash(&changed.commit_after_hex));
        assert_ne!(commitment, after);
        assert_eq!(
            hex::encode(output_script(&commitment)),
            case.script_pubkey_hex
        );
    }

    let raw = hex::decode(&vectors.buyer_authorization.stripped_tx_hex).unwrap();
    let tx = StrippedTransaction::parse(&raw).unwrap();
    assert!(has_exactly_one_marked_output(&tx));
    assert!(has_matching_output(&tx, &digest(&cell, payment_to)));
    assert!(!has_matching_output(
        &tx,
        &digest(&cell, CellSuffix::Index { index: pay_vout })
    ));
}

#[test]
fn arbitrary_bytes_and_hashes_need_no_cell() {
    use btc_ckb_commit::commitment;
    assert_eq!(
        commitment(b"org.example/log/v1", b"abc"),
        Some(hash(
            "1faabfbb510a9b8e312a4b7368de23438f277aaf29e756558e4964cb5944167b"
        ))
    );
    assert_ne!(commitment(b"a", b"bc"), commitment(b"ab", b"c"));
    assert_ne!(commitment(b"x", b"abc"), commitment(b"x", b"abd"));
    assert!(commitment(b"", b"a").is_none());
    assert!(commitment(&vec![0; 65535], b"").is_some());
    assert!(commitment(&vec![0; 65536], b"").is_none());
}
