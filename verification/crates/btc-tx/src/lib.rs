#![no_std]
#![forbid(unsafe_code)]

//! Read a Bitcoin transaction in witness-stripped wire format (design §§4.2–4.3).

mod sighash;

pub use sighash::SighashError;

use core::fmt;
use sha2::{Digest, Sha256};

/// A structurally checked transaction borrowing the bytes committed to by its txid.
#[derive(Debug)]
pub struct StrippedTransaction<'a> {
    bytes: &'a [u8],
    inputs: &'a [u8],
    outputs: &'a [u8],
}

/// A previous output. Its txid uses the same wire order as `StrippedTransaction::txid`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OutPoint {
    pub txid: [u8; 32],
    pub vout: u32,
}

/// A Bitcoin output with its script borrowed from the original transaction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TxOut<'a> {
    pub value_sats: u64,
    pub script_pubkey: &'a [u8],
}

impl<'a> TxOut<'a> {
    /// The key hash of an exact native v0 P2WPKH scriptPubKey.
    pub fn p2wpkh_key_hash(&self) -> Option<&'a [u8; 20]> {
        match self.script_pubkey {
            [0x00, 0x14, hash @ ..] => hash.try_into().ok(),
            _ => None,
        }
    }

    /// Whether the first opcode is OP_RETURN. The complete script remains available.
    pub fn is_op_return(&self) -> bool {
        self.script_pubkey.first() == Some(&0x6a)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParseError {
    MerkleNodeLength,
    /// The parser read zero in the input-count position. Full SegWit serialization
    /// puts its `0x00` marker here. Pass witness-stripped bytes to [`StrippedTransaction::parse`].
    MissingInputs,
    MissingOutputs,
    NonMinimalCompactSize,
    Truncated,
    TrailingBytes,
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::MerkleNodeLength => "a 64-byte transaction has the length of a Merkle inner node",
            Self::MissingInputs => "expected a nonzero input count in witness-stripped encoding",
            Self::MissingOutputs => "expected at least one transaction output",
            Self::NonMinimalCompactSize => "non-minimal CompactSize encoding",
            Self::Truncated => "incomplete transaction field",
            Self::TrailingBytes => "unexpected bytes after locktime",
        })
    }
}

impl core::error::Error for ParseError {}

impl<'a> StrippedTransaction<'a> {
    /// Consume one complete transaction in base serialization, including locktime.
    /// The kit rejects exactly 64 bytes before the transaction can be used as an SPV leaf.
    pub fn parse(bytes: &'a [u8]) -> Result<Self, ParseError> {
        if bytes.len() == 64 {
            return Err(ParseError::MerkleNodeLength);
        }

        let mut rest = bytes;
        advance(&mut rest, 4)?; // version
        let inputs = compact_size(&mut rest)?;
        if inputs == 0 {
            return Err(ParseError::MissingInputs);
        }
        let inputs = read_section(&mut rest, inputs, read_input)?;

        let outputs = compact_size(&mut rest)?;
        if outputs == 0 {
            return Err(ParseError::MissingOutputs);
        }
        let outputs = read_section(&mut rest, outputs, read_output)?;
        advance(&mut rest, 4)?; // locktime
        if !rest.is_empty() {
            return Err(ParseError::TrailingBytes);
        }
        Ok(Self {
            bytes,
            inputs,
            outputs,
        })
    }

    /// Previous outputs in serialized input order.
    pub fn input_outpoints(&self) -> impl Iterator<Item = OutPoint> + 'a {
        entries(self.inputs, read_input).map(|input| input.outpoint)
    }

    /// Outputs in vout order, with values in satoshis.
    pub fn outputs(&self) -> impl Iterator<Item = TxOut<'a>> + 'a {
        entries(self.outputs, read_output)
    }

    /// A coinbase transaction has exactly one input and its outpoint is null.
    pub fn is_coinbase(&self) -> bool {
        let mut inputs = self.input_outpoints();
        inputs
            .next()
            .is_some_and(|p| p.txid == [0; 32] && p.vout == u32::MAX)
            && inputs.next().is_none()
    }

    /// SHA256d in the byte order used by Bitcoin outpoints and Merkle leaves.
    /// Reverse the digest to obtain the usual explorer hex representation.
    pub fn txid(&self) -> [u8; 32] {
        Sha256::digest(Sha256::digest(self.bytes)).into()
    }
}

fn advance(bytes: &mut &[u8], len: usize) -> Result<(), ParseError> {
    *bytes = bytes.get(len..).ok_or(ParseError::Truncated)?;
    Ok(())
}

fn read_section<'a, T>(
    rest: &mut &'a [u8],
    count: usize,
    decode: fn(&mut &'a [u8]) -> Result<T, ParseError>,
) -> Result<&'a [u8], ParseError> {
    let start = *rest;
    for _ in 0..count {
        decode(rest)?;
    }
    Ok(&start[..start.len() - rest.len()])
}

fn entries<'a, T: 'a>(
    mut section: &'a [u8],
    decode: fn(&mut &'a [u8]) -> Result<T, ParseError>,
) -> impl Iterator<Item = T> + 'a {
    core::iter::from_fn(move || {
        // read_section checked these immutable bytes with this same decoder.
        (!section.is_empty()).then(|| decode(&mut section).expect("validated transaction field"))
    })
}

struct Input {
    outpoint: OutPoint,
    sequence: [u8; 4],
}

fn read_input(bytes: &mut &[u8]) -> Result<Input, ParseError> {
    let txid = read(bytes)?;
    let vout = u32::from_le_bytes(read(bytes)?);
    read_script(bytes)?;
    Ok(Input {
        outpoint: OutPoint { txid, vout },
        sequence: read(bytes)?,
    })
}

fn read_output<'a>(bytes: &mut &'a [u8]) -> Result<TxOut<'a>, ParseError> {
    let value_sats = u64::from_le_bytes(read(bytes)?);
    let script_pubkey = read_script(bytes)?;
    Ok(TxOut {
        value_sats,
        script_pubkey,
    })
}

fn read_script<'a>(bytes: &mut &'a [u8]) -> Result<&'a [u8], ParseError> {
    let len = compact_size(bytes)?;
    let (script, rest) = bytes.split_at_checked(len).ok_or(ParseError::Truncated)?;
    *bytes = rest;
    Ok(script)
}

fn read<const N: usize>(bytes: &mut &[u8]) -> Result<[u8; N], ParseError> {
    let (field, rest) = bytes
        .split_first_chunk::<N>()
        .ok_or(ParseError::Truncated)?;
    *bytes = rest;
    Ok(*field)
}

fn compact_size(bytes: &mut &[u8]) -> Result<usize, ParseError> {
    let (value, minimum) = match read::<1>(bytes)?[0] {
        0xfd => (u64::from(u16::from_le_bytes(read(bytes)?)), 0xfd),
        0xfe => (u64::from(u32::from_le_bytes(read(bytes)?)), 0x1_0000),
        0xff => (u64::from_le_bytes(read(bytes)?), 0x1_0000_0000),
        small => return Ok(usize::from(small)),
    };
    if value < minimum {
        return Err(ParseError::NonMinimalCompactSize);
    }
    // Every counted item consumes bytes. A value larger than usize cannot fit in this slice.
    usize::try_from(value).map_err(|_| ParseError::Truncated)
}
