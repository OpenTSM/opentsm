//! Wire-level ABI for RISC-V CoVE rev 0.7 (`f9ff6c63`).

#![forbid(unsafe_code)]
#![warn(missing_docs)]
pub mod eid;
pub mod error;
pub use eid::{
    COVE_FID_END, EXT_COVG, EXT_COVH, EXT_COVI, EXT_SUPD, FID_MASK, RESERVED_MASK, SDID_MASK,
    SDID_SHIFT, covg, covh, covi,
};
pub use error::{Error, Result, SbiRet};
