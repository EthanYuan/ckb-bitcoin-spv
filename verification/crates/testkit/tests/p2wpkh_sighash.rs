mod support;

use bitcoin::{
    absolute::LockTime,
    consensus::{deserialize, serialize},
    hashes::{hash160, Hash},
    secp256k1::{ecdsa::Signature, Message, PublicKey, Secp256k1},
    sighash::{EcdsaSighashType, SighashCache},
    ScriptBuf, Sequence, Transaction,
};
use btc_tx::{SighashError, StrippedTransaction};
use ckb_testtool::{
    ckb_types::{
        bytes::Bytes,
        core::{ScriptHashType, TransactionBuilder},
        packed::*,
        prelude::*,
    },
    context::Context,
};

fn decode(hex_tx: &str) -> Transaction {
    deserialize(&hex::decode(hex_tx.trim()).unwrap()).unwrap()
}

struct Spend {
    tx: Transaction,
    previous: Transaction,
    vin: u32,
    key_hash: [u8; 20],
}

impl Spend {
    fn mined() -> Self {
        Self {
            tx: decode(include_str!("../../../vectors/650000-21.stripped.hex")),
            previous: decode(include_str!(
                "../../../vectors/650000-21.previous.stripped.hex"
            )),
            vin: 0,
            key_hash: hex::decode("e82755bdd070446c540ab18b98bc3722899ae18d")
                .unwrap()
                .try_into()
                .unwrap(),
        }
    }

    fn digest(&self) -> Result<[u8; 32], SighashError> {
        let tx = serialize(&self.tx);
        let previous = serialize(&self.previous);
        StrippedTransaction::parse(&tx).unwrap().p2wpkh_sighash_all(
            self.vin,
            &StrippedTransaction::parse(&previous).unwrap(),
            &self.key_hash,
        )
    }

    fn reference(&self) -> [u8; 32] {
        let index = self.vin as usize;
        let vout = self.tx.input[index].previous_output.vout;
        let spent = &self.previous.output[vout as usize];
        SighashCache::new(&self.tx)
            .p2wpkh_signature_hash(
                index,
                &spent.script_pubkey,
                spent.value,
                EcdsaSighashType::All,
            )
            .unwrap()
            .to_byte_array()
    }

    fn in_vm(&self, expected: [u8; 32]) -> Result<u64, i8> {
        let mut context = Context::default();
        let code = context.deploy_cell(support::contract("BTC_CKB_SIGHASH_TEST_ELF"));
        let mut args = self.key_hash.to_vec();
        args.extend(expected);
        let lock = context
            .build_script_with_hash_type(&code, ScriptHashType::Data2, args.into())
            .unwrap();
        let input = context.create_cell(
            CellOutput::new_builder()
                .capacity(100_000_000_000u64.pack())
                .lock(lock.clone())
                .build(),
            Bytes::new(),
        );
        let witness = WitnessArgs::new_builder()
            .lock(Some(Bytes::copy_from_slice(&self.vin.to_le_bytes())).pack())
            .input_type(Some(Bytes::from(serialize(&self.tx))).pack())
            .output_type(Some(Bytes::from(serialize(&self.previous))).pack())
            .build();
        let tx = TransactionBuilder::default()
            .input(CellInput::new_builder().previous_output(input).build())
            .output(
                CellOutput::new_builder()
                    .capacity(90_000_000_000u64.pack())
                    .lock(lock)
                    .build(),
            )
            .output_data(Bytes::new().pack())
            .witness(witness.as_bytes().pack())
            .build();
        let tx = context.complete_tx(tx);
        support::verify(&context, &tx)
    }

    fn check_signed(&self, mut signed: Transaction, expected: [u8; 32]) {
        let witness = std::mem::take(&mut signed.input[self.vin as usize].witness);
        assert_eq!(signed, self.tx);
        let signature = witness.nth(0).unwrap();
        let public_key = witness.nth(1).unwrap();
        assert_eq!(
            hash160::Hash::hash(public_key).to_byte_array(),
            self.key_hash
        );
        let (&flag, der) = signature.split_last().unwrap();
        assert_eq!(flag, 1);
        let digest = self.digest().unwrap();
        assert_eq!(digest, expected);
        assert_eq!(digest, self.reference());
        Secp256k1::verification_only()
            .verify_ecdsa(
                &Message::from_digest_slice(&digest).unwrap(),
                &Signature::from_der(der).unwrap(),
                &PublicKey::from_slice(public_key).unwrap(),
            )
            .unwrap();
        assert!(self.in_vm(expected).is_ok());
    }
}

#[test]
fn bip143_native_and_vm_match_a_mined_p2wpkh_signature() {
    let spend = Spend::mined();
    let signed = decode(include_str!("../../../vectors/650000-21.witness.hex"));
    let expected = hex::decode("5f390b7fe5e57a99e7af5042f4fbdf90a429fd0a9bc596ec709cbcb76e2d148a")
        .unwrap()
        .try_into()
        .unwrap();
    spend.check_signed(signed, expected);
}

#[test]
fn bip143_all_binds_the_recipient_commitment_and_every_other_output() {
    let vectors: serde_json::Value =
        serde_json::from_str(include_str!("../../../vectors/cell-commitment-v0.json")).unwrap();
    let auth = &vectors["buyer_authorization"];
    let field = |key: &str| auth[key].as_str().unwrap();
    let spend = Spend {
        tx: decode(field("stripped_tx_hex")),
        previous: decode(field("previous_tx_stripped_hex")),
        vin: auth["auth_vin"].as_u64().unwrap().try_into().unwrap(),
        key_hash: hex::decode(field("payer_pkh_hex"))
            .unwrap()
            .try_into()
            .unwrap(),
    };
    let expected = hex::decode(field("bip143_sighash_all_hex"))
        .unwrap()
        .try_into()
        .unwrap();
    spend.check_signed(decode(field("signed_tx_hex")), expected);
    for index in 0..spend.tx.output.len() {
        let mut tx = spend.tx.clone();
        let script = &mut tx.output[index].script_pubkey;
        let mut bytes = script.to_bytes();
        *bytes.last_mut().unwrap() ^= 1;
        *script = ScriptBuf::from_bytes(bytes);
        let changed = Spend {
            tx,
            previous: spend.previous.clone(),
            ..spend
        };
        assert_ne!(changed.digest().unwrap(), expected);
        assert_eq!(changed.in_vm(expected), Err(4));
    }
}

#[test]
fn bip143_all_covers_other_outpoints_and_sequences_and_excludes_script_sigs() {
    let mut spend = Spend::mined();
    let mut extra = spend.tx.input[0].clone();
    extra.previous_output.vout = 0;
    extra.sequence = Sequence::from_consensus(42);
    extra.script_sig = ScriptBuf::from_bytes(vec![1; 253]);
    spend.tx.input.insert(0, extra);
    spend.vin = 1;
    spend.tx.lock_time = LockTime::from_height(654_321).unwrap();
    spend.tx.output[0].script_pubkey = ScriptBuf::from_bytes(vec![0x51; 253]);
    let expected = spend.reference();
    assert_eq!(spend.digest(), Ok(expected));
    assert!(spend.in_vm(expected).is_ok());
    spend.tx.input[0].script_sig = ScriptBuf::new();
    assert_eq!(spend.digest(), Ok(expected));
    spend.tx.input[0].sequence = Sequence::MAX;
    assert_ne!(spend.digest(), Ok(expected));
    spend.tx.input[0].sequence = Sequence::from_consensus(42);
    spend.tx.input[0].previous_output.vout = 3;
    assert_ne!(spend.digest(), Ok(expected));
}

#[test]
fn bip143_checks_input_index_previous_transaction_output_and_key() {
    let mut spend = Spend::mined();
    let expected = spend.digest().unwrap();
    spend.vin = u32::MAX;
    assert_eq!(spend.digest(), Err(SighashError::InputIndex));
    spend.vin = 0;
    spend.key_hash[0] ^= 1;
    assert_eq!(spend.digest(), Err(SighashError::KeyHashMismatch));
    spend.key_hash[0] ^= 1;
    spend.tx.input[0].previous_output.vout = u32::MAX;
    assert_eq!(spend.digest(), Err(SighashError::OutputIndex));
    spend.tx.input[0].previous_output.vout = 0;
    assert_eq!(spend.digest(), Err(SighashError::NotP2wpkh));
    spend.tx.input[0].previous_output.vout = 1;
    spend.previous.output[1].value += bitcoin::Amount::from_sat(1);
    assert_eq!(spend.digest(), Err(SighashError::PreviousTxid));
    assert_eq!(spend.in_vm(expected), Err(3));
    spend.tx.input[0].previous_output.txid = spend.previous.txid();
    assert_eq!(spend.digest(), Ok(spend.reference()));
    assert_ne!(spend.digest(), Ok(expected));
}
