#![no_std]
#![forbid(unsafe_code)]

//! Verify witness-stripped transactions against the SPV instance pinned by a CKB input.

use btc_tx::StrippedTransaction;
use ckb_bitcoin_spv_verifier::types::{packed, prelude::*};
use ckb_std::{
    ckb_constants::Source,
    high_level::{load_cell_data, load_cell_type_hash, load_header},
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(i8)]
pub enum Error {
    CellDep = 10,
    WrongInstance = 11,
    ClientEncoding = 12,
    TransactionEncoding = 13,
    ProofEncoding = 14,
    InvalidProof = 15,
    InfoEncoding = 16,
    CreationHeader = 17,
}

fn check_instance(dep_index: usize, expected_type_hash: &[u8; 32]) -> Result<(), Error> {
    let actual = load_cell_type_hash(dep_index, Source::CellDep).map_err(|_| Error::CellDep)?;
    if actual.as_ref() != Some(expected_type_hash) {
        return Err(Error::WrongInstance);
    }
    Ok(())
}

fn creation_timestamp_ms(dep_index: usize) -> Result<u64, Error> {
    let header = load_header(dep_index, Source::CellDep).map_err(|_| Error::CreationHeader)?;
    Ok(header.raw().timestamp().into())
}

/// Read the creation time of the registered instance's one-byte Info cell in Unix
/// milliseconds. The transaction must include that cell's block in header_deps.
pub fn info_creation_timestamp_ms(
    dep_index: usize,
    expected_type_hash: &[u8; 32],
) -> Result<u64, Error> {
    check_instance(dep_index, expected_type_hash)?;
    // A longer cell (including any Client) reports LengthNotEnough for this buffer.
    if !matches!(
        ckb_std::syscalls::load_cell_data(&mut [0; 1], 0, dep_index, Source::CellDep),
        Ok(1)
    ) {
        return Err(Error::InfoEncoding);
    }
    creation_timestamp_ms(dep_index)
}

/// The specific cell dep selected for this transaction. Reuse it for proofs that must share a chain.
pub struct Client {
    data: packed::SpvClient,
    dep_index: usize,
}

impl Client {
    /// Load a live dep by index, then check its type hash against the one committed by the application.
    /// A same-instance Info cell does not have the client encoding.
    pub fn load(dep_index: usize, expected_type_hash: &[u8; 32]) -> Result<Self, Error> {
        check_instance(dep_index, expected_type_hash)?;
        let bytes = load_cell_data(dep_index, Source::CellDep).map_err(|_| Error::CellDep)?;
        let data = packed::SpvClient::from_slice(&bytes).map_err(|_| Error::ClientEncoding)?;
        Ok(Self { data, dep_index })
    }

    /// Highest Bitcoin block covered by this Client.
    pub fn tip_height(&self) -> u32 {
        self.data.headers_mmr_root().max_height().unpack()
    }

    /// Unix milliseconds from this Client's creation block. Only this lookup
    /// requires the creation header in header_deps.
    pub fn creation_timestamp_ms(&self) -> Result<u64, Error> {
        creation_timestamp_ms(self.dep_index)
    }

    /// Compute the txid from the submitted bytes and verify its position at the requested minimum depth.
    pub fn verify<'a>(
        &self,
        stripped: &'a [u8],
        proof: &[u8],
        minimum_depth: u32,
    ) -> Result<Inclusion<'a>, Error> {
        let transaction =
            StrippedTransaction::parse(stripped).map_err(|_| Error::TransactionEncoding)?;
        let proof =
            packed::TransactionProofReader::from_slice(proof).map_err(|_| Error::ProofEncoding)?;
        self.data
            .verify_transaction(&transaction.txid(), proof, minimum_depth)
            .map_err(|_| Error::InvalidProof)?;
        let height: u32 = proof.height().unpack();
        let tip = self.tip_height();
        Ok(Inclusion {
            transaction,
            height,
            tx_index: proof.tx_index().unpack(),
            depth: tip - height,
        })
    }
}

/// Facts from a verified inclusion. Depth counts blocks strictly above the transaction.
#[derive(Debug)]
#[non_exhaustive]
pub struct Inclusion<'a> {
    pub transaction: StrippedTransaction<'a>,
    pub height: u32,
    pub tx_index: u32,
    pub depth: u32,
}
