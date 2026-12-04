//! The `CoveCall` trait for CoVE SBI function call enums.

use crate::abi::error::Result;

/// A typed CoVE SBI function call.
/// `CoveCall` only encodes registers. TSM handlers implement policy.
pub trait CoveCall: Sized {
    /// Extension ID (`a7`).
    const EID: u64;

    /// Function ID (`a6` bits `[15:0]`).
    fn fid(&self) -> u64;

    /// Decodes a call from `a0`-`a5`.
    fn from_args(fid: u64, args: [u64; 6]) -> Result<Self>;

    /// Encodes the call into `a0`-`a5`, with `0` in every slot the call does
    /// not use so a forwarded ECALL never leaks leftover guest registers.
    fn to_args(&self) -> [u64; 6];
}
