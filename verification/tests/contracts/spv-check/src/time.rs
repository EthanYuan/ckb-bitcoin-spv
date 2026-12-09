#![no_std]
#![no_main]

use btc_ckb_spv::{info_creation_timestamp_ms, Client};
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

// The lock pins the instance and expected timestamp. An extra four-byte
// height selects a Client check. The witness only specifies the cell dep.
fn check() -> Result<(), i8> {
    const MALFORMED: i8 = 2;
    let args = load_script().map_err(|_| MALFORMED)?.args().raw_data();
    let (instance, rest) = args.split_first_chunk::<32>().ok_or(MALFORMED)?;
    let (timestamp, tip) = rest.split_first_chunk::<8>().ok_or(MALFORMED)?;
    let witness = load_witness_args(0, Source::GroupInput).map_err(|_| MALFORMED)?;
    let hint = witness.lock().to_opt().ok_or(MALFORMED)?.raw_data();
    let index = u32::from_le_bytes(hint.as_ref().try_into().map_err(|_| MALFORMED)?) as usize;
    let actual = if tip.is_empty() {
        info_creation_timestamp_ms(index, instance)
    } else {
        let client = Client::load(index, instance).map_err(|err| err as i8)?;
        if client.tip_height().to_le_bytes() != tip {
            return Err(20);
        }
        client.creation_timestamp_ms()
    }
    .map_err(|err| err as i8)?;
    if actual.to_le_bytes() != *timestamp {
        return Err(21);
    }
    Ok(())
}
