//! Build an unsigned Bitcoin commitment transaction.

use std::collections::BTreeSet;

use bitcoin::{
    absolute::LockTime,
    psbt::{self, Psbt},
    transaction::Version,
    Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Witness,
};
use btc_ckb_commit::{digest, is_marked_output_script, output_script, CellReference, Purpose};
use thiserror::Error;

/// The caller selects the spendable previous output and its sequence.
#[derive(Clone, Copy)]
pub struct FundingInput<'a> {
    pub previous_transaction: &'a Transaction,
    pub vout: u32,
    pub sequence: Sequence,
}

#[derive(Debug, Error)]
pub enum BuildError {
    #[error("at least one funding input is required")]
    NoInputs,
    #[error("funding vout is absent from its previous transaction")]
    PreviousOutput,
    #[error("the same previous output was supplied twice")]
    DuplicateInput,
    #[error("total value exceeds the Bitcoin monetary range")]
    Amount,
    #[error("outputs and the requested fee do not add up to the funding amount")]
    Fee,
    #[error("pay_vout must refer to a supplied payment output")]
    PaymentOutput,
    #[error("a payment must have exactly one marked output")]
    MultipleMarkers,
    #[error("could not create an unsigned PSBT: {0}")]
    Psbt(#[from] psbt::Error),
}

fn payment_index(purpose: Purpose) -> Option<usize> {
    match purpose {
        Purpose::Seal => None,
        Purpose::Payment { pay_vout } | Purpose::PaymentTo { pay_vout, .. } => {
            Some(pay_vout as usize)
        }
    }
}

fn add_amount(total: u64, amount: Amount) -> Result<u64, BuildError> {
    total
        .checked_add(amount.to_sat())
        .filter(|sum| *sum <= Amount::MAX_MONEY.to_sat())
        .ok_or(BuildError::Amount)
}

/// Preserve every supplied output and append the zero-value commitment. The caller
/// selects the inputs, seller/change outputs and exact fee. The wallet can add
/// redeem scripts, key paths and signatures to the returned PSBT.
pub fn build_psbt(
    inputs: &[FundingInput<'_>],
    mut outputs: Vec<TxOut>,
    cell: &CellReference,
    purpose: Purpose,
    expected_fee: Amount,
    lock_time: LockTime,
) -> Result<Psbt, BuildError> {
    if inputs.is_empty() {
        return Err(BuildError::NoInputs);
    }
    if let Some(vout) = payment_index(purpose) {
        if vout >= outputs.len() {
            return Err(BuildError::PaymentOutput);
        }
        if outputs
            .iter()
            .any(|out| is_marked_output_script(out.script_pubkey.as_bytes()))
        {
            return Err(BuildError::MultipleMarkers);
        }
    }

    let output_value = outputs
        .iter()
        .try_fold(0, |sum, out| add_amount(sum, out.value))?;
    let mut input_value = 0;
    let mut seen = BTreeSet::new();
    let mut unsigned_inputs = Vec::with_capacity(inputs.len());
    let mut psbt_inputs = Vec::with_capacity(inputs.len());
    for input in inputs {
        let previous = input.previous_transaction;
        let output = previous
            .output
            .get(input.vout as usize)
            .ok_or(BuildError::PreviousOutput)?;
        let outpoint = OutPoint::new(previous.txid(), input.vout);
        if !seen.insert(outpoint) {
            return Err(BuildError::DuplicateInput);
        }
        input_value = add_amount(input_value, output.value)?;
        unsigned_inputs.push(TxIn {
            previous_output: outpoint,
            script_sig: ScriptBuf::new(),
            sequence: input.sequence,
            witness: Witness::default(),
        });
        psbt_inputs.push(psbt::Input {
            non_witness_utxo: Some(previous.clone()),
            witness_utxo: output
                .script_pubkey
                .is_witness_program()
                .then(|| output.clone()),
            ..Default::default()
        });
    }
    if input_value.checked_sub(output_value) != Some(expected_fee.to_sat()) {
        return Err(BuildError::Fee);
    }
    outputs.push(TxOut {
        value: Amount::ZERO,
        script_pubkey: ScriptBuf::from_bytes(output_script(&digest(cell, purpose)).to_vec()),
    });
    let tx = Transaction {
        version: Version::TWO,
        lock_time,
        input: unsigned_inputs,
        output: outputs,
    };
    let mut psbt = Psbt::from_unsigned_tx(tx)?;
    psbt.inputs = psbt_inputs;
    Ok(psbt)
}
