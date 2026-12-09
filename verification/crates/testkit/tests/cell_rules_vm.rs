mod support;

use ckb_testtool::{
    builtin::ALWAYS_SUCCESS,
    ckb_types::{
        bytes::Bytes,
        core::{ScriptHashType, TransactionBuilder},
        packed::*,
        prelude::*,
    },
    context::Context,
};

const FLOOR: u64 = 100_000_000_000;

#[derive(Clone, Copy, PartialEq)]
enum Change {
    None,
    ForeignInput,
    SecondOwnedInput,
    NoAuthorization,
    WrongLock,
    TooSmall,
    WrongType,
    WrongData,
    DifferentLength,
    ExtraCapacity,
    NoOutput,
}

fn run(preserve: bool, typed: bool, change: Change) -> Result<u64, i8> {
    let mut ctx = Context::default();
    let always = ctx.deploy_cell(ALWAYS_SUCCESS.clone());
    let mut script = |name: &'static [u8]| {
        ctx.build_script_with_hash_type(&always, ScriptHashType::Data2, Bytes::from_static(name))
            .unwrap()
    };
    let operator = script(b"operator");
    let recipient = script(b"recipient");
    let funding = script(b"unrelated");
    let own = script(b"owned type");
    let other = script(b"other type");
    let mut args = vec![u8::from(preserve)];
    for s in [&own, &operator, &recipient] {
        args.extend_from_slice(s.calc_script_hash().as_slice());
    }
    args.extend(FLOOR.to_le_bytes());
    let code = ctx.deploy_cell(support::contract("BTC_CKB_RULES_TEST_ELF"));
    let verifier = ctx
        .build_script_with_hash_type(&code, ScriptHashType::Data2, args.into())
        .unwrap();
    let cell = |lock: &Script, ty: Option<Script>, capacity: u64| {
        CellOutput::new_builder()
            .lock(lock.clone())
            .type_(ScriptOpt::new_builder().set(ty).build())
            .capacity(capacity.pack())
            .build()
    };
    let mut input = |lock: &Script, ty, data| {
        CellInput::new_builder()
            .previous_output(ctx.create_cell(cell(lock, ty, 2 * FLOOR), data))
            .build()
    };
    let data = Bytes::from(vec![0x71; 513]);
    let mut tx = TransactionBuilder::default()
        .input(input(&verifier, None, Bytes::new()))
        .input(input(&funding, typed.then(|| own.clone()), data.clone()))
        .input(input(
            if change == Change::NoAuthorization {
                &funding
            } else {
                &operator
            },
            None,
            Bytes::new(),
        ));
    if change == Change::ForeignInput || change == Change::SecondOwnedInput {
        let t = if change == Change::SecondOwnedInput {
            &own
        } else {
            &other
        };
        tx = tx.input(input(&funding, Some(t.clone()), Bytes::new()));
    }
    let expected_type = (preserve && typed).then(|| own.clone());
    let expected_data = if preserve { data } else { Bytes::new() };
    // Output 0 satisfies the payout too. Only output 1 is designated.
    tx = tx
        .output(cell(&recipient, expected_type.clone(), FLOOR))
        .output_data(expected_data.clone().pack());
    if change != Change::NoOutput {
        let lock = if change == Change::WrongLock {
            &funding
        } else {
            &recipient
        };
        let ty = if change == Change::WrongType {
            Some(other)
        } else {
            expected_type
        };
        let capacity = if change == Change::TooSmall {
            FLOOR - 1
        } else if change == Change::ExtraCapacity {
            FLOOR + 1
        } else {
            FLOOR
        };
        let mut bytes = expected_data.to_vec();
        if change == Change::WrongData {
            if let Some(last) = bytes.last_mut() {
                *last ^= 1;
            } else {
                bytes.push(1);
            }
        }
        if change == Change::DifferentLength {
            bytes.push(0);
        }
        tx = tx
            .output(cell(lock, ty, capacity))
            .output_data(Bytes::from(bytes).pack());
    }
    let tx = ctx.complete_tx(tx.build());
    support::verify(&ctx, &tx)
}

#[test]
fn other_typed_inputs_and_operator_authorization_are_checked_on_inputs() {
    assert!(run(false, true, Change::SecondOwnedInput).is_ok());
    assert!(run(false, false, Change::None).is_ok());
    assert_eq!(run(false, true, Change::ForeignInput), Err(41));
    assert_eq!(run(true, true, Change::SecondOwnedInput), Err(41));
    assert_eq!(run(false, true, Change::NoAuthorization), Err(42));
}

#[test]
fn plain_payout_checks_the_designated_output_lock_capacity_type_and_data() {
    assert!(run(false, true, Change::None).is_ok());
    assert!(run(false, true, Change::ExtraCapacity).is_ok());
    for (change, code) in [
        (Change::WrongLock, 43),
        (Change::TooSmall, 45),
        (Change::WrongType, 44),
        (Change::WrongData, 44),
        (Change::NoOutput, 40),
    ] {
        assert_eq!(run(false, true, change), Err(code));
    }
}

#[test]
fn same_position_delivery_preserves_the_inputs_type_and_every_data_byte() {
    for typed in [true, false] {
        assert!(run(true, typed, Change::None).is_ok());
        assert!(run(true, typed, Change::ExtraCapacity).is_ok());
        assert_eq!(run(true, typed, Change::DifferentLength), Err(44));
        for (change, code) in [
            (Change::WrongLock, 43),
            (Change::TooSmall, 45),
            (Change::WrongType, 44),
            (Change::WrongData, 44),
        ] {
            assert_eq!(run(true, typed, change), Err(code));
        }
    }
}
