#![no_std]
#![no_main]

use btc_ckb_cell_rules::{
    check_other_inputs, check_plain_output, check_preserved_output, require_input_lock,
};
use ckb_std::{default_alloc, entry, high_level::load_script};

entry!(main);
default_alloc!();

fn main() -> i8 {
    match check() {
        Ok(()) => 0,
        Err(code) => code,
    }
}

// The fixture's lock args pin the ownership rule, authorizing lock, payout lock and amount.
fn check() -> Result<(), i8> {
    let args = load_script().map_err(|_| 2)?.args().raw_data();
    let args: &[u8; 105] = args.as_ref().try_into().map_err(|_| 2)?;
    let preserve = args[0] == 1;
    let own: &[u8; 32] = args[1..33].try_into().map_err(|_| 2)?;
    let operator = args[33..65].try_into().map_err(|_| 2)?;
    let recipient = args[65..97].try_into().map_err(|_| 2)?;
    let minimum = u64::from_le_bytes(args[97..].try_into().map_err(|_| 2)?);
    check_other_inputs(|index, hash| if preserve { index == 1 } else { hash == own })
        .map_err(|e| e as i8)?;
    require_input_lock(operator).map_err(|e| e as i8)?;
    if preserve {
        check_preserved_output(1, recipient, minimum)
    } else {
        check_plain_output(1, recipient, minimum)
    }
    .map_err(|e| e as i8)
}
