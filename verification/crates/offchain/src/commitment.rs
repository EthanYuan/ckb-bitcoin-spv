//! Build an unsigned Bitcoin commitment transaction and locate confirmed candidates.

use std::{collections::BTreeSet, ops::RangeInclusive};

use bitcoin::{
    absolute::LockTime,
    consensus::{deserialize, serialize},
    psbt::{self, Psbt},
    transaction::Version,
    Amount, Block, BlockHash, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid,
    Witness,
};
use btc_ckb_commit::{digest, is_marked_output_script, output_script, CellReference, Purpose};
use serde_json::json;
use thiserror::Error;

use crate::rpc::{Rpc, RpcError};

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

#[derive(Debug, Eq, PartialEq)]
pub struct CommitmentMatch {
    pub height: u32,
    pub block_hash: BlockHash,
    pub tx_index: u32,
    pub txid: Txid,
    /// Every output matching the exact commitment script in this transaction.
    pub output_indices: Vec<u32>,
    /// The transaction serialization accepted by the kit's SPV proof client.
    pub stripped_transaction: Vec<u8>,
}

#[derive(Debug, Error)]
pub enum ScanError {
    #[error("the first height is greater than the last")]
    Range,
    #[error(transparent)]
    Rpc(#[from] RpcError),
    #[error("the node returned an invalid block hash, serialization or transaction Merkle root")]
    InvalidBlock,
    #[error("the active chain changed during the scan; retry the range")]
    ChainChanged,
}

fn block_hash(node: &dyn Rpc, height: u32) -> Result<BlockHash, ScanError> {
    node.call("getblockhash", json!([height]))?
        .as_str()
        .and_then(|hash| hash.parse().ok())
        .ok_or(ScanError::InvalidBlock)
}

fn read_block(node: &dyn Rpc, hash: BlockHash) -> Result<Block, ScanError> {
    let result = node.call("getblock", json!([hash.to_string(), 0]))?;
    let raw = hex::decode(result.as_str().ok_or(ScanError::InvalidBlock)?)
        .map_err(|_| ScanError::InvalidBlock)?;
    let block: Block = deserialize(&raw).map_err(|_| ScanError::InvalidBlock)?;
    if block.block_hash() != hash || !block.check_merkle_root() {
        return Err(ScanError::InvalidBlock);
    }
    Ok(block)
}

fn matching_outputs(tx: &Transaction, script: &[u8], payment: Option<usize>) -> Vec<u32> {
    if let Some(vout) = payment {
        let Some(payee) = tx.output.get(vout) else {
            return Vec::new();
        };
        if is_marked_output_script(payee.script_pubkey.as_bytes()) {
            return Vec::new();
        }
        let count = tx
            .output
            .iter()
            .filter(|out| is_marked_output_script(out.script_pubkey.as_bytes()))
            .count();
        if count != 1 {
            return Vec::new();
        }
    }
    tx.output
        .iter()
        .enumerate()
        .filter(|(_, out)| out.script_pubkey.as_bytes() == script)
        .map(|(index, _)| index as u32)
        .collect()
}

/// Read every active-chain block in the inclusive range from Bitcoin Core. Results
/// are ordered by height and transaction index. Payments require a distinct
/// pay_vout and one marker. The caller checks the seller script and amount.
/// A missing block or a reorg fails the whole scan so the caller can retry.
pub fn find_commitments(
    node: &dyn Rpc,
    heights: RangeInclusive<u32>,
    cell: &CellReference,
    purpose: Purpose,
) -> Result<Vec<CommitmentMatch>, ScanError> {
    if heights.is_empty() {
        return Err(ScanError::Range);
    }
    let last = *heights.end();
    let anchor = block_hash(node, last)?;
    let script = output_script(&digest(cell, purpose));
    let payment = payment_index(purpose);
    let mut previous = None;
    let mut matches = Vec::new();
    for height in heights {
        let hash = if height == last {
            anchor
        } else {
            block_hash(node, height)?
        };
        let block = read_block(node, hash)?;
        if previous.is_some_and(|parent| block.header.prev_blockhash != parent) {
            return Err(ScanError::ChainChanged);
        }
        previous = Some(hash);
        for (index, mut tx) in block.txdata.into_iter().enumerate() {
            let output_indices = matching_outputs(&tx, &script, payment);
            if output_indices.is_empty() {
                continue;
            }
            let txid = tx.txid();
            for input in &mut tx.input {
                input.witness.clear();
            }
            matches.push(CommitmentMatch {
                height,
                block_hash: hash,
                tx_index: index as u32,
                txid,
                output_indices,
                stripped_transaction: serialize(&tx),
            });
        }
    }
    if block_hash(node, last)? != anchor {
        return Err(ScanError::ChainChanged);
    }
    Ok(matches)
}
