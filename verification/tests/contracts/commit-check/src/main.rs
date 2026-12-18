#![no_std]
#![no_main]

use btc_ckb_commit::{digest, has_matching_output, CellReference, CellSuffix};
use btc_ckb_spv::Client;
use ckb_std::{
    ckb_constants::Source,
    default_alloc, entry,
    high_level::{load_script, load_witness_args},
};

entry!(main);
default_alloc!();

fn main() -> i8 {
    match check() {
        Ok(()) => 0,
        Err(code) => code,
    }
}

// Input 0 pins the SPV instance. Input 1 is the cell named by the Bitcoin commitment.
fn check() -> Result<(), i8> {
    const MALFORMED: i8 = 2;
    let args = load_script().map_err(|_| MALFORMED)?.args().raw_data();
    let instance = args.as_ref().try_into().map_err(|_| MALFORMED)?;
    let witness = load_witness_args(0, Source::GroupInput).map_err(|_| MALFORMED)?;
    let transaction = witness.input_type().to_opt().ok_or(MALFORMED)?.raw_data();
    let proof = witness.output_type().to_opt().ok_or(MALFORMED)?.raw_data();
    let inclusion = Client::load(0, instance)
        .map_err(|e| e as i8)?
        .verify(&transaction, &proof, 1)
        .map_err(|e| e as i8)?;
    let cell = CellReference::from_input(1).map_err(|_| 30)?;
    if !has_matching_output(&inclusion.transaction, &digest(&cell, CellSuffix::Empty)) {
        return Err(31);
    }
    Ok(())
}
