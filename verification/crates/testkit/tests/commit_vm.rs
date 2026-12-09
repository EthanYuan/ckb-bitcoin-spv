mod support;

use btc_ckb_testkit::regtest_commitment;
use ckb_bitcoin_spv_verifier::types::prelude::Entity as SpvEntity;
use ckb_testtool::{
    builtin::ALWAYS_SUCCESS,
    ckb_types::{
        bytes::Bytes,
        core::{BlockBuilder, ScriptHashType, TransactionBuilder},
        packed::*,
        prelude::*,
    },
    context::Context,
};

struct Case {
    cell_index: u32,
    creation_nonce: u128,
    include_creation_header: bool,
    change_transaction: bool,
    creation_header_first: bool,
}

impl Default for Case {
    fn default() -> Self {
        Self {
            cell_index: 1,
            creation_nonce: 7,
            include_creation_header: true,
            change_transaction: false,
            creation_header_first: false,
        }
    }
}

impl Case {
    fn run(self) -> Result<u64, i8> {
        let mut fixture = regtest_commitment();
        let mut context = Context::default();
        let success = context.deploy_cell(ALWAYS_SUCCESS.clone());
        let lock = context
            .build_script_with_hash_type(&success, ScriptHashType::Data2, Bytes::new())
            .unwrap();
        let cell = CellOutput::new_builder()
            .capacity(10_000_000_000u64.pack())
            .lock(lock)
            .build();
        let creation = TransactionBuilder::default()
            .input(CellInput::new_cellbase_input(0))
            .output(cell.clone())
            .output(cell.clone())
            .outputs_data([Bytes::new(), Bytes::from_static(b"reference")].pack())
            .build();
        let block = BlockBuilder::default()
            .timestamp(1_700_000_000_000u64.pack())
            .nonce(self.creation_nonce.pack())
            .transaction(creation.clone())
            .build();
        assert_eq!(
            hex::encode(creation.hash().as_slice()),
            "aa69177a5ca8fd1698bf12d7b0b2236a5982d4e318417190f904a3147b72e4c2"
        );
        if self.creation_nonce == 7 {
            assert_eq!(
                hex::encode(block.hash().as_slice()),
                "8c03ee322365cef08f6241e16c1296e4822ba4e25e3ec93a015fef0dc612f0c6"
            );
        }
        let subject = OutPoint::new_builder()
            .tx_hash(creation.hash())
            .index(self.cell_index.pack())
            .build();
        let data = creation
            .outputs_data()
            .get(self.cell_index as usize)
            .unwrap()
            .raw_data();
        context.create_cell_with_out_point(subject.clone(), cell, data);
        context.insert_header(block.header());
        context.link_cell_with_block(subject.clone(), block.hash(), 0);
        let unrelated = block
            .header()
            .as_advanced_builder()
            .nonce(
                if self.creation_nonce == 7 {
                    100u128
                } else {
                    7u128
                }
                .pack(),
            )
            .build();
        context.insert_header(unrelated.clone());

        let instance = Script::new_builder()
            .args(Bytes::from_static(b"regtest instance").pack())
            .build();
        let args = instance.calc_script_hash().as_bytes();
        let client = context.create_cell(
            CellOutput::new_builder()
                .type_(ScriptOpt::new_builder().set(Some(instance)).build())
                .build(),
            Bytes::copy_from_slice(fixture.client.as_slice()),
        );
        let code = context.deploy_cell(support::contract("BTC_CKB_COMMIT_TEST_ELF"));
        let verifier = context
            .build_script_with_hash_type(&code, ScriptHashType::Data2, args)
            .unwrap();
        let control = context.create_cell(
            CellOutput::new_builder()
                .capacity(100_000_000_000u64.pack())
                .lock(verifier.clone())
                .build(),
            Bytes::new(),
        );
        if self.change_transaction {
            *fixture.transaction.last_mut().unwrap() ^= 1;
        }
        let witness = WitnessArgs::new_builder()
            .input_type(Some(Bytes::from(fixture.transaction)).pack())
            .output_type(Some(Bytes::copy_from_slice(fixture.proof.as_slice())).pack())
            .build();
        let mut tx = TransactionBuilder::default()
            .input(CellInput::new_builder().previous_output(control).build())
            .input(CellInput::new_builder().previous_output(subject).build())
            .output(
                CellOutput::new_builder()
                    .capacity(100_000_000_000u64.pack())
                    .lock(verifier)
                    .build(),
            )
            .output_data(Bytes::new().pack())
            .cell_dep(CellDep::new_builder().out_point(client).build())
            .witness(witness.as_bytes().pack());
        if self.include_creation_header && self.creation_header_first {
            tx = tx.header_dep(block.hash());
        }
        tx = tx.header_dep(unrelated.hash());
        if self.include_creation_header && !self.creation_header_first {
            tx = tx.header_dep(block.hash());
        }
        let tx = context.complete_tx(tx.build());
        support::verify(&context, &tx)
    }
}

#[test]
fn section_5_vm_accepts_a_mined_commitment_to_the_consumed_input() {
    for creation_header_first in [true, false] {
        assert!(
            Case {
                creation_header_first,
                ..Case::default()
            }
            .run()
            .unwrap()
                > 0
        );
    }
}

#[test]
fn section_5_vm_rejects_another_outpoint_or_creation_block() {
    assert_eq!(
        Case {
            cell_index: 0,
            ..Case::default()
        }
        .run(),
        Err(31)
    );
    assert_eq!(
        Case {
            creation_nonce: 8,
            ..Case::default()
        }
        .run(),
        Err(31)
    );
}

#[test]
fn section_5_vm_requires_the_inputs_own_header_dep_and_a_proven_transaction() {
    assert_eq!(
        Case {
            include_creation_header: false,
            ..Case::default()
        }
        .run(),
        Err(30)
    );
    assert_eq!(
        Case {
            change_transaction: true,
            ..Case::default()
        }
        .run(),
        Err(15)
    );
}
