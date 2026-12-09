#![no_std]
#![forbid(unsafe_code)]

//! Shared design §5. Encode a CKB cell reference for a Bitcoin OP_RETURN output.

use btc_tx::StrippedTransaction;

const DOMAIN: &[u8] = b"ckb-btc/commit/v0";
const MARKER: &[u8; 6] = b"\x6a\x24BTCC";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CellReference {
    /// The hash in the serialized CKB outpoint.
    pub tx_hash: [u8; 32],
    pub output_index: u32,
    pub creation_block_hash: [u8; 32],
}

#[cfg(feature = "ckb-vm")]
impl CellReference {
    /// Read an absolute input's outpoint and hash its complete creation header, including the nonce.
    /// CKB requires that input's creation block in the transaction's header deps.
    pub fn from_input(index: usize) -> Result<Self, ckb_std::error::SysError> {
        use ckb_std::{
            ckb_constants::Source,
            ckb_types::prelude::*,
            high_level::{load_header, load_input_out_point},
        };
        let point = load_input_out_point(index, Source::Input)?;
        let header = load_header(index, Source::Input)?;
        Ok(Self {
            tx_hash: point.tx_hash().unpack(),
            output_index: point.index().unpack(),
            creation_block_hash: ckb_hash::blake2b_256(header.as_slice()),
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Purpose {
    Seal,
    /// Pay the seller at this zero-based Bitcoin output index.
    Payment {
        pay_vout: u32,
    },
    /// Choose the delivery lock when paying the seller at pay_vout.
    PaymentTo {
        pay_vout: u32,
        /// CKB hash of the entire serialized Molecule recipient Script.
        recipient_lock_hash: [u8; 32],
    },
}

/// CKB-personalized BLAKE2b-256 over the fixed v0 domain, purpose, outpoint, creation block hash and payload.
pub fn digest(cell: &CellReference, purpose: Purpose) -> [u8; 32] {
    let tag = match purpose {
        Purpose::Seal => 1,
        Purpose::Payment { .. } => 2,
        Purpose::PaymentTo { .. } => 3,
    };
    let mut state = ckb_hash::new_blake2b();
    state.update(DOMAIN);
    state.update(&[tag]);
    state.update(&cell.tx_hash);
    state.update(&cell.output_index.to_le_bytes());
    state.update(&cell.creation_block_hash);
    match purpose {
        Purpose::Seal => {}
        Purpose::Payment { pay_vout } => state.update(&pay_vout.to_le_bytes()),
        Purpose::PaymentTo {
            pay_vout,
            recipient_lock_hash,
        } => {
            state.update(&pay_vout.to_le_bytes());
            state.update(&recipient_lock_hash);
        }
    }
    let mut result = [0; 32];
    state.finalize(&mut result);
    result
}

/// The canonical 38-byte scriptPubKey for a commitment.
///
/// Before sending a Bitcoin seal or payment, the PoC clients wait for 24 CKB confirmations
/// on the referenced cell. A CKB reorg can change its creation block hash after BTC is paid.
pub fn output_script(digest: &[u8; 32]) -> [u8; 38] {
    let mut script = [0; 38];
    script[..MARKER.len()].copy_from_slice(MARKER);
    script[MARKER.len()..].copy_from_slice(digest);
    script
}

/// Find an exact script match anywhere among the outputs.
pub fn has_matching_output(tx: &StrippedTransaction<'_>, expected: &[u8; 32]) -> bool {
    let script = output_script(expected);
    tx.outputs().any(|output| output.script_pubkey == script)
}

/// True for every script beginning with the six-byte marker, regardless of suffix length.
pub fn is_marked_output_script(script: &[u8]) -> bool {
    script.starts_with(MARKER)
}

/// Count scripts beginning with the six-byte marker, including noncanonical suffixes.
pub fn has_exactly_one_marked_output(tx: &StrippedTransaction<'_>) -> bool {
    let mut marked = tx
        .outputs()
        .filter(|out| is_marked_output_script(out.script_pubkey));
    marked.next().is_some() && marked.next().is_none()
}
