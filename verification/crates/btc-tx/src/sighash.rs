//! BIP143 signature digest for a native P2WPKH input with SIGHASH_ALL.

use core::fmt;
use sha2::{Digest, Sha256};

use super::{entries, read_input, OutPoint, StrippedTransaction};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SighashError {
    InputIndex,
    PreviousTxid,
    OutputIndex,
    NotP2wpkh,
    KeyHashMismatch,
}

impl fmt::Display for SighashError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InputIndex => "the selected input does not exist",
            Self::PreviousTxid => "the previous transaction does not match the input outpoint",
            Self::OutputIndex => "the referenced output does not exist",
            Self::NotP2wpkh => "the referenced output is not native P2WPKH",
            Self::KeyHashMismatch => "the previous output belongs to a different key",
        })
    }
}

impl core::error::Error for SighashError {}

fn hash_outpoint(hasher: &mut Sha256, point: &OutPoint) {
    hasher.update(point.txid);
    hasher.update(point.vout.to_le_bytes());
}

impl StrippedTransaction<'_> {
    /// Compute the ECDSA message for a native P2WPKH input, in digest byte order.
    ///
    /// Bind the input to its previous transaction and expected key before reading
    /// the spent amount. The caller checks the signature's final byte (0x01),
    /// the public key hash and the ECDSA signature.
    pub fn p2wpkh_sighash_all(
        &self,
        input_index: u32,
        previous: &StrippedTransaction<'_>,
        expected_key_hash: &[u8; 20],
    ) -> Result<[u8; 32], SighashError> {
        let mut prevouts = Sha256::new();
        let mut sequences = Sha256::new();
        let mut selected = None;
        for (index, input) in entries(self.inputs, read_input).enumerate() {
            hash_outpoint(&mut prevouts, &input.outpoint);
            sequences.update(input.sequence);
            if index == input_index as usize {
                selected = Some(input);
            }
        }
        let input = selected.ok_or(SighashError::InputIndex)?;
        if input.outpoint.txid != previous.txid() {
            return Err(SighashError::PreviousTxid);
        }
        let spent = previous
            .outputs()
            .nth(input.outpoint.vout as usize)
            .ok_or(SighashError::OutputIndex)?;
        let key_hash = spent.p2wpkh_key_hash().ok_or(SighashError::NotP2wpkh)?;
        if key_hash != expected_key_hash {
            return Err(SighashError::KeyHashMismatch);
        }

        // The parser validated both fixed-width fields. The outputs slice
        // includes each script length and excludes the output count.
        let mut message = Sha256::new();
        message.update(&self.bytes[..4]); // nVersion
        message.update(Sha256::digest(prevouts.finalize()));
        message.update(Sha256::digest(sequences.finalize()));
        hash_outpoint(&mut message, &input.outpoint);
        message.update([0x19, 0x76, 0xa9, 0x14]); // length-prefixed P2PKH scriptCode
        message.update(key_hash);
        message.update([0x88, 0xac]);
        message.update(spent.value_sats.to_le_bytes());
        message.update(input.sequence);
        message.update(Sha256::digest(Sha256::digest(self.outputs)));
        message.update(&self.bytes[self.bytes.len() - 4..]); // nLockTime
        message.update(1u32.to_le_bytes()); // SIGHASH_ALL
        Ok(Sha256::digest(message.finalize()).into())
    }
}
