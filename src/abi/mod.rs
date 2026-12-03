//! Wire-level ABI for RISC-V CoVE rev 0.7 (`f9ff6c63`).

#![forbid(unsafe_code)]
#![warn(missing_docs)]
pub mod args;
pub mod eid;
pub mod error;
pub mod types;
pub mod wire;

pub use args::{FromArg, IntoArg};
pub use eid::{
    COVE_FID_END, EXT_COVG, EXT_COVH, EXT_COVI, EXT_SUPD, FID_MASK, RESERVED_MASK, SDID_MASK,
    SDID_SHIFT, covg, covh, covi,
};
pub use error::{Error, Result, SbiRet};
pub use types::{
    ConfidentialPhysAddr, GuestPhysAddr, HostPhysAddr, InterruptId, PAGE_SIZE_4K,
    TSM_IMPL_UNASSIGNED, TSM_INFO_ALIGN, TVM_IDENTITY_SIZE, TVM_PAGE_DIRECTORY_ALIGN,
    TsmCapabilities, TsmHandle, TsmInfo, TsmPageType, TsmShmemScratch, TsmState, TvmCreateParams,
    VcpuId, is_aligned,
};
pub use wire::Wire;
