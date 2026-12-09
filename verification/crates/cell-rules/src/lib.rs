#![no_std]
#![forbid(unsafe_code)]

//! Reusable checks for CKB input boundaries, authorization, positional outputs and amounts.

use ckb_std::{
    ckb_constants::Source,
    error::SysError,
    high_level::{load_cell_capacity, load_cell_lock_hash, load_cell_type_hash},
    syscalls::load_cell_data,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(i8)]
pub enum Error {
    Read = 40,
    ForeignTypedInput = 41,
    MissingAuthorizingInput = 42,
    WrongOutputLock = 43,
    WrongOutputContent = 44,
    InsufficientCapacity = 45,
}

/// Every typed input must belong to the application. The caller identifies it by
/// the actual type hash or by a previously established absolute input index.
pub fn check_other_inputs(mut belongs: impl FnMut(usize, &[u8; 32]) -> bool) -> Result<(), Error> {
    for index in 0.. {
        match load_cell_type_hash(index, Source::Input) {
            Ok(Some(hash)) if !belongs(index, &hash) => return Err(Error::ForeignTypedInput),
            Ok(_) => {}
            Err(SysError::IndexOutOfBound) => return Ok(()),
            Err(_) => return Err(Error::Read),
        }
    }
    Err(Error::Read)
}

/// Require an input whose lock hash matches the authorizing lock.
pub fn require_input_lock(expected: &[u8; 32]) -> Result<(), Error> {
    for index in 0.. {
        match load_cell_lock_hash(index, Source::Input) {
            Ok(hash) if &hash == expected => return Ok(()),
            Ok(_) => {}
            Err(SysError::IndexOutOfBound) => return Err(Error::MissingAuthorizingInput),
            Err(_) => return Err(Error::Read),
        }
    }
    Err(Error::Read)
}

fn check_destination(index: usize, expected_lock: &[u8; 32], minimum: u64) -> Result<(), Error> {
    let lock = load_cell_lock_hash(index, Source::Output).map_err(|_| Error::Read)?;
    if &lock != expected_lock {
        return Err(Error::WrongOutputLock);
    }
    let capacity = load_cell_capacity(index, Source::Output).map_err(|_| Error::Read)?;
    if capacity < minimum {
        return Err(Error::InsufficientCapacity);
    }
    Ok(())
}

// The syscall copies the available prefix and returns the full remaining length.
fn data_chunk(index: usize, source: Source, offset: usize, buf: &mut [u8]) -> Result<usize, Error> {
    match load_cell_data(buf, offset, index, source) {
        Ok(length) | Err(SysError::LengthNotEnough(length)) => Ok(length),
        Err(_) => Err(Error::Read),
    }
}

/// The designated payout is an untyped, data-free CKB output with at least the specified capacity.
pub fn check_plain_output(index: usize, lock: &[u8; 32], minimum: u64) -> Result<(), Error> {
    check_destination(index, lock, minimum)?;
    if load_cell_type_hash(index, Source::Output)
        .map_err(|_| Error::Read)?
        .is_some()
        || data_chunk(index, Source::Output, 0, &mut [])? != 0
    {
        return Err(Error::WrongOutputContent);
    }
    Ok(())
}

/// At the same absolute input and output index, preserve the type and the data byte for byte.
/// The fixed-size buffers bound memory use independently of the cell's data length.
pub fn check_preserved_output(index: usize, lock: &[u8; 32], minimum: u64) -> Result<(), Error> {
    check_destination(index, lock, minimum)?;
    let input_type = load_cell_type_hash(index, Source::Input).map_err(|_| Error::Read)?;
    if input_type != load_cell_type_hash(index, Source::Output).map_err(|_| Error::Read)? {
        return Err(Error::WrongOutputContent);
    }
    let (mut input, mut output) = ([0u8; 256], [0u8; 256]);
    let mut offset = 0;
    loop {
        let remaining = data_chunk(index, Source::Input, offset, &mut input)?;
        let other = data_chunk(index, Source::Output, offset, &mut output)?;
        let count = remaining.min(input.len());
        if remaining != other || input[..count] != output[..count] {
            return Err(Error::WrongOutputContent);
        }
        if remaining <= count {
            return Ok(());
        }
        offset += count;
    }
}

pub fn sum_amounts(amounts: impl IntoIterator<Item = u64>) -> Option<u64> {
    amounts.into_iter().try_fold(0u64, u64::checked_add)
}

/// Deduct the lower of the configured fee limit and the contract ceiling.
pub fn amount_after_fee(capacity: u64, configured: u64, ceiling: u64) -> Option<u64> {
    capacity.checked_sub(configured.min(ceiling))
}

/// Floor a proportional share using a wide intermediate. Reject invalid or unrepresentable results.
pub fn mul_div_floor(amount: u64, numerator: u64, denominator: u64) -> Option<u64> {
    let product = u128::from(amount) * u128::from(numerator);
    u64::try_from(product.checked_div(u128::from(denominator))?).ok()
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Timestamp {
    Absolute,
    Relative,
}

/// Extract seconds only from an RFC 17 timestamp since of the requested kind.
pub fn timestamp_seconds(since: u64, mode: Timestamp) -> Option<u64> {
    let tag = match mode {
        Timestamp::Absolute => 0x40,
        Timestamp::Relative => 0xc0,
    };
    (since >> 56 == tag).then_some(since & 0x00ff_ffff_ffff_ffff)
}
