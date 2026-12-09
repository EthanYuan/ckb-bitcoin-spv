#![no_std]
#![no_main]

use btc_tx::StrippedTransaction;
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

// The test lock pins the key hash and independently computed digest.
// The witness supplies vin and both witness-stripped transactions.
fn check() -> Result<(), i8> {
    const MALFORMED: i8 = 2;
    let args = load_script().map_err(|_| MALFORMED)?.args().raw_data();
    let (key, expected) = args.split_at_checked(20).ok_or(MALFORMED)?;
    let witness = load_witness_args(0, Source::GroupInput).map_err(|_| MALFORMED)?;
    let vin = witness.lock().to_opt().ok_or(MALFORMED)?.raw_data();
    let vin = u32::from_le_bytes(vin.as_ref().try_into().map_err(|_| MALFORMED)?);
    let tx = witness.input_type().to_opt().ok_or(MALFORMED)?.raw_data();
    let previous = witness.output_type().to_opt().ok_or(MALFORMED)?.raw_data();
    let tx = StrippedTransaction::parse(&tx).map_err(|_| MALFORMED)?;
    let previous = StrippedTransaction::parse(&previous).map_err(|_| MALFORMED)?;
    let actual = tx
        .p2wpkh_sighash_all(vin, &previous, key.try_into().map_err(|_| MALFORMED)?)
        .map_err(|_| 3)?;
    if actual != expected {
        return Err(4);
    }
    Ok(())
}
