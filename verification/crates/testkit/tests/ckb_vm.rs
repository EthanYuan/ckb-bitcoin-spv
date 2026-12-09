mod support;

use btc_ckb_testkit::{mainnet_100801, SpvFixture};
use ckb_bitcoin_spv_verifier::types::{packed as spv, prelude::Entity as SpvEntity};
use ckb_testtool::{
    ckb_types::{
        bytes::Bytes,
        core::{ScriptHashType, TransactionBuilder},
        packed::*,
        prelude::*,
    },
    context::Context,
};

struct Case {
    fixture: SpvFixture,
    dependency: Vec<u8>,
    proof: Vec<u8>,
    dep_index: u32,
    same_instance: bool,
    minimum_depth: u32,
    expected_position: [u32; 3],
}

impl Case {
    fn new(index: u32) -> Self {
        let fixture = mainnet_100801(index);
        Self {
            dependency: fixture.client.as_slice().to_vec(),
            proof: fixture.proof.as_slice().to_vec(),
            fixture,
            dep_index: 1,
            same_instance: true,
            minimum_depth: 2,
            expected_position: [100_801, index, 2],
        }
    }

    fn run(self) -> Result<u64, i8> {
        let mut context = Context::default();
        let code = context.deploy_cell(support::contract("BTC_CKB_SPV_TEST_ELF"));
        let instance = Script::new_builder()
            .args(Bytes::from_static(b"instance").pack())
            .build();
        let hash = instance.calc_script_hash();
        let mut args = hash.as_slice().to_vec();
        for field in [
            self.minimum_depth,
            self.expected_position[0],
            self.expected_position[1],
            self.expected_position[2],
        ] {
            args.extend(field.to_le_bytes());
        }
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
        let other = Script::new_builder()
            .args(Bytes::from_static(b"other instance").pack())
            .build();
        let mut add_dep = |script: Script, bytes: Bytes| {
            let cell = context.create_cell(
                CellOutput::new_builder()
                    .type_(ScriptOpt::new_builder().set(Some(script)).build())
                    .build(),
                bytes,
            );
            CellDep::new_builder().out_point(cell).build()
        };
        // The Info cell shares the genuine instance type hash.
        let info = add_dep(
            instance.clone(),
            Bytes::copy_from_slice(spv::SpvInfo::default().as_slice()),
        );
        let client = add_dep(
            if self.same_instance { instance } else { other },
            self.dependency.into(),
        );
        let witness = WitnessArgs::new_builder()
            .lock(Some(Bytes::copy_from_slice(&self.dep_index.to_le_bytes())).pack())
            .input_type(Some(Bytes::from(self.fixture.transaction)).pack())
            .output_type(Some(Bytes::from(self.proof)).pack())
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
            .cell_dep(info)
            .cell_dep(client)
            .witness(witness.as_bytes().pack())
            .build();
        let tx = context.complete_tx(tx);
        support::verify(&context, &tx)
    }
}

#[test]
fn section_4_1_vm_reads_verified_height_index_and_depth_for_both_transactions() {
    for index in [0, 1] {
        let cycles = Case::new(index).run().unwrap();
        assert!(cycles > 0);
    }
    for field in 0..3 {
        let mut case = Case::new(1);
        case.expected_position[field] += 1;
        assert_eq!(case.run(), Err(20));
    }
}

#[test]
fn section_4_2_vm_binds_the_selected_client_to_the_input_instance() {
    let mut case = Case::new(1);
    case.same_instance = false;
    assert_eq!(case.run(), Err(11));
    let mut case = Case::new(1);
    case.dep_index = 0; // Same type, but the Info data cannot decode as a client.
    assert_eq!(case.run(), Err(12));
    let mut case = Case::new(1);
    case.dep_index = 5;
    assert_eq!(case.run(), Err(10));
}

#[test]
fn section_4_2_vm_verifies_the_submitted_bytes_and_minimum_depth() {
    let mut case = Case::new(1);
    case.minimum_depth = 3;
    assert_eq!(case.run(), Err(15));
    let mut case = Case::new(1);
    *case.fixture.transaction.last_mut().unwrap() ^= 1; // Changed lock time, still valid encoding.
    assert_eq!(case.run(), Err(15));
    let mut case = Case::new(1);
    case.fixture.transaction = vec![0; 64];
    assert_eq!(case.run(), Err(13));
    let mut case = Case::new(1);
    case.proof.pop();
    assert_eq!(case.run(), Err(14));
    let mut case = Case::new(1);
    *case.proof.last_mut().unwrap() ^= 1;
    assert_eq!(case.run(), Err(15));
}

#[test]
fn section_4_2_vm_checks_adjacent_coinbases_in_one_transaction_with_one_client_dep() {
    let first = mainnet_100801(0);
    let second = btc_ckb_testkit::mainnet_100802_coinbase();
    assert_eq!(first.client.as_slice(), second.client.as_slice());
    for replay in [false, true] {
        let mut ctx = Context::default();
        let code = ctx.deploy_cell(support::contract("BTC_CKB_SPV_TEST_ELF"));
        let instance = Script::new_builder()
            .args(Bytes::from_static(b"instance").pack())
            .build();
        let hash = instance.calc_script_hash();
        let dep = ctx.create_cell(
            CellOutput::new_builder()
                .type_(Some(instance).pack())
                .build(),
            Bytes::copy_from_slice(first.client.as_slice()),
        );
        let mut tx =
            TransactionBuilder::default().cell_dep(CellDep::new_builder().out_point(dep).build());
        for (height, depth, fixture) in [
            (100_801_u32, 2_u32, &first),
            (100_802, 1, if replay { &first } else { &second }),
        ] {
            let mut args = hash.as_slice().to_vec();
            for field in [depth, height, 0, depth] {
                args.extend(field.to_le_bytes());
            }
            let lock = ctx
                .build_script_with_hash_type(&code, ScriptHashType::Data2, args.into())
                .unwrap();
            let cell = CellOutput::new_builder()
                .capacity(100_000_000_000u64.pack())
                .lock(lock)
                .build();
            let input = ctx.create_cell(cell.clone(), Bytes::new());
            let witness = WitnessArgs::new_builder()
                .lock(Some(Bytes::copy_from_slice(&0u32.to_le_bytes())).pack())
                .input_type(Some(Bytes::copy_from_slice(&fixture.transaction)).pack())
                .output_type(Some(Bytes::copy_from_slice(fixture.proof.as_slice())).pack())
                .build();
            tx = tx
                .input(CellInput::new_builder().previous_output(input).build())
                .witness(witness.as_bytes().pack())
                .output(cell)
                .output_data(Bytes::new().pack());
        }
        let tx = ctx.complete_tx(tx.build());
        let result = support::verify(&ctx, &tx);
        if replay {
            assert_eq!(result, Err(20));
        } else {
            let cycles = result.unwrap();
            eprintln!(
                "adjacent coinbases: {} bytes, {cycles} cycles",
                tx.data().as_slice().len() + 4
            );
            assert!(cycles > 0);
        }
    }
}
