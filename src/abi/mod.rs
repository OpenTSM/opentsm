//! Wire-level ABI for RISC-V CoVE rev 0.7 (`f9ff6c63`).

#![forbid(unsafe_code)]
#![warn(missing_docs)]
pub mod error;
pub use error::{Error, Result, SbiRet};
