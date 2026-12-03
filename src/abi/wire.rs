//! Byte encoding for fixed-layout ABI structures.
//! Encodes field by field with native-endian integers and zeroed padding,
//! since `#[repr(C)]` padding may be uninitialized and reading it is UB.

use crate::abi::error::{Error, Result};

/// A fixed-layout ABI structure that can be serialized without `unsafe`.
pub trait Wire: Sized {
    /// Encoded size in bytes, matching `sizeof` in C on RV64/LP64.
    const SIZE: usize;

    /// Writes the structure into `out[..Self::SIZE]`, with padding as zero.
    /// `out` must hold at least [`Self::SIZE`] bytes; bytes past that stay
    /// untouched.
    fn encode_into(&self, out: &mut [u8]) -> Result<()>;

    /// Reads the structure from `bytes`.
    fn decode_from(bytes: &[u8]) -> Result<Self>;
}

pub(crate) fn write_u32(out: &mut [u8], offset: usize, value: u32) {
    out[offset..offset + 4].copy_from_slice(&value.to_ne_bytes());
}

pub(crate) fn write_u64(out: &mut [u8], offset: usize, value: u64) {
    out[offset..offset + 8].copy_from_slice(&value.to_ne_bytes());
}

pub(crate) fn read_u32(bytes: &[u8], offset: usize) -> u32 {
    u32::from_ne_bytes([
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
    ])
}

pub(crate) fn read_u64(bytes: &[u8], offset: usize) -> u64 {
    u64::from_ne_bytes([
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
        bytes[offset + 4],
        bytes[offset + 5],
        bytes[offset + 6],
        bytes[offset + 7],
    ])
}

/// Returns [`Error::InvalidParam`] if `bytes` is shorter than `size` bytes.
pub(crate) fn ensure_len(bytes: &[u8], size: usize) -> Result<()> {
    if bytes.len() < size {
        Err(Error::InvalidParam)
    } else {
        Ok(())
    }
}
