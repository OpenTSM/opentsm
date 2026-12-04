//! Decoding of `(EID, a6, a0-a5)` into a typed call.

use crate::abi::call::CoveCall;
use crate::abi::eid::{
    EXT_COVG, EXT_COVH, EXT_COVI, FID_MASK, RESERVED_MASK, SDID_MASK, SDID_SHIFT,
};
use crate::abi::error::{Error, Result};
use crate::abi::guest::CoveGuestCall;
use crate::abi::host::CoveHostCall;
use crate::abi::interrupt::CoveInterruptCall;

/// The header carried in `a6`.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct CallHeader {
    /// Supervisor-domain ID (`a6[31:26]`).
    pub sdid: u8,
    /// Function ID (`a6[15:0]`).
    pub fid: u16,
}

impl CallHeader {
    /// Parses `a6`, rejecting non-zero reserved bits `[25:16]` and `[63:32]`.
    /// [`decode_with_sdid()`] checks the SDID against the served domain.
    pub fn parse(a6: u64) -> Result<Self> {
        if (a6 & RESERVED_MASK) != 0 {
            return Err(Error::InvalidParam);
        }

        Ok(Self {
            sdid: ((a6 >> SDID_SHIFT) & SDID_MASK) as u8,
            fid: (a6 & FID_MASK) as u16,
        })
    }
}

/// A decoded call from any CoVE extension.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum CoveCallSet {
    /// A COVH call.
    Host(CoveHostCall),
    /// A COVG call.
    Guest(CoveGuestCall),
    /// A COVI call.
    Interrupt(CoveInterruptCall),
}

impl CoveCallSet {
    /// Returns the extension ID this call belongs to.
    pub const fn eid(&self) -> u64 {
        match self {
            Self::Host(_) => EXT_COVH,
            Self::Guest(_) => EXT_COVG,
            Self::Interrupt(_) => EXT_COVI,
        }
    }
}

/// Decodes a call for SDID 0 (the default single-domain header; see
/// [`decode_with_sdid()`]).
pub fn decode(eid: u64, a6: u64, args: [u64; 6]) -> Result<CoveCallSet> {
    decode_with_sdid(eid, a6, args, 0)
}

/// Decodes a call for supervisor domain `expected_sdid`. An SDID mismatch
/// returns [`Error::InvalidParam`]; FIDs outside CoVE v0.7 return
/// [`Error::NotSupported`], so decode vendor extensions before this.
pub fn decode_with_sdid(
    eid: u64,
    a6: u64,
    args: [u64; 6],
    expected_sdid: u8,
) -> Result<CoveCallSet> {
    let header = CallHeader::parse(a6)?;
    if header.sdid != expected_sdid {
        return Err(Error::InvalidParam);
    }

    let fid = header.fid as u64;
    match eid {
        EXT_COVH => Ok(CoveCallSet::Host(CoveHostCall::from_args(fid, args)?)),
        EXT_COVG => Ok(CoveCallSet::Guest(CoveGuestCall::from_args(fid, args)?)),
        EXT_COVI => Ok(CoveCallSet::Interrupt(CoveInterruptCall::from_args(
            fid, args,
        )?)),
        _ => Err(Error::NotSupported),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_reject_reserved_bits() {
        assert_eq!(CallHeader::parse(1 << 16), Err(Error::InvalidParam));
    }

    #[test]
    fn test_parse_sdid_and_fid() {
        let header = CallHeader::parse((7 << SDID_SHIFT) | 3).unwrap();
        assert_eq!(header.sdid, 7);
        assert_eq!(header.fid, 3);
    }

    #[test]
    fn test_unknown_extension_not_supported() {
        assert_eq!(decode(0x1234, 0, [0; 6]), Err(Error::NotSupported));
    }
}
