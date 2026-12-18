#![no_std]
#![forbid(unsafe_code)]

//! BTCC v0. Commit to arbitrary bytes or use a compact fixed layout.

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
pub enum CellSuffix {
    Empty,
    Index { index: u32 },
    IndexHash { index: u32, hash: [u8; 32] },
}

/// Application-defined context and payload. No cell, allocation or registry.
/// An empty or oversized context has no encoding.
pub fn commitment(name: &[u8], payload: &[u8]) -> Option<[u8; 32]> {
    let len = u16::try_from(name.len()).ok()?;
    if len == 0 {
        return None;
    }
    let mut state = ckb_hash::new_blake2b();
    state.update(DOMAIN);
    state.update(&[0]);
    state.update(&len.to_le_bytes());
    state.update(name);
    state.update(payload);
    let mut result = [0; 32];
    state.finalize(&mut result);
    Some(result)
}

/// Compact contexts 01–03. The caller assigns meaning to the index and hash.
pub fn digest(cell: &CellReference, suffix: CellSuffix) -> [u8; 32] {
    let tag = match suffix {
        CellSuffix::Empty => 1,
        CellSuffix::Index { .. } => 2,
        CellSuffix::IndexHash { .. } => 3,
    };
    let mut state = ckb_hash::new_blake2b();
    state.update(DOMAIN);
    state.update(&[tag]);
    state.update(&cell.tx_hash);
    state.update(&cell.output_index.to_le_bytes());
    state.update(&cell.creation_block_hash);
    match suffix {
        CellSuffix::Empty => {}
        CellSuffix::Index { index } => state.update(&index.to_le_bytes()),
        CellSuffix::IndexHash { index, hash } => {
            state.update(&index.to_le_bytes());
            state.update(&hash);
        }
    }
    let mut result = [0; 32];
    state.finalize(&mut result);
    result
}

/// The canonical 38-byte scriptPubKey for a commitment.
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
