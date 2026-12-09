mod support;

use btc_ckb_testkit::mainnet_100801;
use ckb_bitcoin_spv_verifier::types::prelude::Entity as SpvEntity;
use ckb_testtool::{
    ckb_types::{
        bytes::Bytes,
        core::{HeaderBuilder, ScriptHashType, TransactionBuilder},
        packed::*,
        prelude::*,
    },
    context::Context,
};

const CREATED_MS: u64 = 1_700_000_000_789;
const OTHER_MS: u64 = 1_600_000_000_123;

struct Case {
    data: Vec<u8>,
    expected_ms: u64,
    expected_tip: Option<u32>,
    include_creation_header: bool,
    dep_index: u32,
    same_instance: bool,
}

impl Case {
    fn info() -> Self {
        Self {
            data: vec![7],
            expected_ms: CREATED_MS,
            expected_tip: None,
            include_creation_header: true,
            dep_index: 1,
            same_instance: true,
        }
    }

    fn client() -> Self {
        Self {
            data: mainnet_100801(0).client.as_slice().to_vec(),
            expected_tip: Some(100_803),
            ..Self::info()
        }
    }

    fn run(self) -> Result<u64, i8> {
        let mut context = Context::default();
        let code = context.deploy_cell(support::contract("BTC_CKB_SPV_TIME_TEST_ELF"));
        let instance = Script::new_builder()
            .args(Bytes::from_static(b"registered").pack())
            .build();
        let mut args = instance.calc_script_hash().as_slice().to_vec();
        args.extend(self.expected_ms.to_le_bytes());
        if let Some(tip) = self.expected_tip {
            args.extend(tip.to_le_bytes());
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
        let mut add_dep = |script: Script, data: Vec<u8>, time: u64| {
            let out_point = context.create_cell(
                CellOutput::new_builder().type_(Some(script).pack()).build(),
                Bytes::from(data),
            );
            let header = HeaderBuilder::default().timestamp(time.pack()).build();
            context.insert_header(header.clone());
            context.link_cell_with_block(out_point.clone(), header.hash(), 0);
            (
                CellDep::new_builder().out_point(out_point).build(),
                header.hash(),
            )
        };
        let other = Script::new_builder()
            .args(Bytes::from_static(b"other").pack())
            .build();
        let (decoy, unrelated) = add_dep(other.clone(), vec![0], OTHER_MS);
        let (selected, creation) = add_dep(
            if self.same_instance { instance } else { other },
            self.data,
            CREATED_MS,
        );
        let witness = WitnessArgs::new_builder()
            .lock(Some(Bytes::copy_from_slice(&self.dep_index.to_le_bytes())).pack())
            .build();
        let mut tx = TransactionBuilder::default()
            .input(CellInput::new_builder().previous_output(input).build())
            .output(
                CellOutput::new_builder()
                    .capacity(90_000_000_000u64.pack())
                    .lock(lock)
                    .build(),
            )
            .output_data(Bytes::new().pack())
            .cell_dep(decoy)
            .cell_dep(selected)
            .witness(witness.as_bytes().pack());
        if self.include_creation_header {
            tx = tx.header_dep(creation);
        }
        let tx = context.complete_tx(tx.header_dep(unrelated).build());
        support::verify(&context, &tx)
    }
}

#[test]
fn section_4_2_vm_reads_the_selected_info_creation_header_in_milliseconds() {
    assert!(Case::info().run().is_ok());
    for expected_ms in [OTHER_MS, CREATED_MS / 1000, CREATED_MS + 1] {
        assert_eq!(
            Case {
                expected_ms,
                ..Case::info()
            }
            .run(),
            Err(21)
        );
    }
    assert_eq!(
        Case {
            include_creation_header: false,
            ..Case::info()
        }
        .run(),
        Err(17)
    );
}

#[test]
fn section_4_2_vm_rejects_another_instance_a_client_and_invalid_info_lengths() {
    assert_eq!(
        Case {
            same_instance: false,
            ..Case::info()
        }
        .run(),
        Err(11)
    );
    assert_eq!(
        Case {
            dep_index: 0,
            ..Case::info()
        }
        .run(),
        Err(11)
    );
    assert_eq!(
        Case {
            dep_index: 99,
            ..Case::info()
        }
        .run(),
        Err(10)
    );
    for data in [vec![], vec![0, 1], Case::client().data] {
        assert_eq!(
            Case {
                data,
                ..Case::info()
            }
            .run(),
            Err(16)
        );
    }
}

#[test]
fn section_4_2_vm_reads_height_and_creation_time_from_one_client_dep() {
    assert!(Case::client().run().is_ok());
    assert_eq!(
        Case {
            expected_tip: Some(100_802),
            ..Case::client()
        }
        .run(),
        Err(20)
    );
    assert_eq!(
        Case {
            expected_ms: OTHER_MS,
            ..Case::client()
        }
        .run(),
        Err(21)
    );
    assert_eq!(
        Case {
            include_creation_header: false,
            ..Case::client()
        }
        .run(),
        Err(17)
    );
    assert_eq!(
        Case {
            data: vec![1],
            ..Case::client()
        }
        .run(),
        Err(12)
    );
    assert_eq!(
        Case {
            same_instance: false,
            ..Case::client()
        }
        .run(),
        Err(11)
    );
}
