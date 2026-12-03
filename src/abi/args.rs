//! Conversion between raw SBI registers and typed call arguments.
//! `FromArg` checks raw integers from the host and rejects reserved values.

use crate::abi::error::{Error, Result};
use crate::abi::types::TsmPageType;

/// Converts a raw `aN` register value into a typed argument.
pub trait FromArg: Sized {
    /// Parses `arg`, returning [`Error::InvalidParam`] for reserved values.
    fn from_arg(arg: u64) -> Result<Self>;
}

/// Converts a typed argument into a raw `aN` register value.
pub trait IntoArg {
    /// Returns the wire encoding of this argument.
    fn into_arg(self) -> u64;
}

impl FromArg for u64 {
    fn from_arg(arg: u64) -> Result<Self> {
        Ok(arg)
    }
}

impl IntoArg for u64 {
    fn into_arg(self) -> u64 {
        self
    }
}

impl FromArg for u32 {
    fn from_arg(arg: u64) -> Result<Self> {
        match u32::try_from(arg) {
            Ok(value) => Ok(value),
            Err(_) => Err(Error::InvalidParam),
        }
    }
}

impl IntoArg for u32 {
    fn into_arg(self) -> u64 {
        self as u64
    }
}

impl FromArg for TsmPageType {
    fn from_arg(arg: u64) -> Result<Self> {
        match Self::from_raw(arg) {
            Some(page_type) => Ok(page_type),
            None => Err(Error::InvalidParam),
        }
    }
}
