#![no_std]
#![no_main]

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

// Lock args pin the instance, minimum depth and expected [height, index, depth].
// The witness supplies a dep index, a stripped Bitcoin transaction and the SPV proof.
fn check() -> Result<(), i8> {
    const MALFORMED: i8 = 2;
    let args = load_script().map_err(|_| MALFORMED)?.args().raw_data();
    let args: &[u8; 48] = args.as_ref().try_into().map_err(|_| MALFORMED)?;
    let instance: &[u8; 32] = args[..32].try_into().map_err(|_| MALFORMED)?;
    let minimum_depth = u32::from_le_bytes(args[32..36].try_into().map_err(|_| MALFORMED)?);
    let witness = load_witness_args(0, Source::GroupInput).map_err(|_| MALFORMED)?;
    let hint = witness.lock().to_opt().ok_or(MALFORMED)?.raw_data();
    let index = u32::from_le_bytes(hint.as_ref().try_into().map_err(|_| MALFORMED)?);
    let transaction = witness.input_type().to_opt().ok_or(MALFORMED)?.raw_data();
    let proof = witness.output_type().to_opt().ok_or(MALFORMED)?.raw_data();
    let client = Client::load(index as usize, instance).map_err(|e| e as i8)?;
    let inclusion = client
        .verify(&transaction, &proof, minimum_depth)
        .map_err(|e| e as i8)?;
    for (actual, expected) in [inclusion.height, inclusion.tx_index, inclusion.depth]
        .into_iter()
        .zip(args[36..].as_chunks::<4>().0)
    {
        if actual.to_le_bytes() != *expected {
            return Err(20);
        }
    }
    Ok(())
}
