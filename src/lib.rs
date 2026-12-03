//! Wire ABI for RISC-V CoVE rev 0.7 (`f9ff6c63`), following
//! `sbi_cove.adoc`, with no policy, allocation or `unsafe`.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod abi;
