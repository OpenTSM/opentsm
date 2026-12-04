//! Wire-level ABI for RISC-V CoVE rev 0.7 (`f9ff6c63`).

#![forbid(unsafe_code)]
#![warn(missing_docs)]
pub mod args;
pub mod attestation;
pub mod call;
pub mod eid;
pub mod error;
pub mod guest;
pub mod host;
pub mod interrupt;
pub mod nacl;
pub mod types;
pub mod wire;

pub use args::{FromArg, IntoArg};
pub use attestation::{
    ATTESTATION_CERTIFICATE_CBOR, ATTESTATION_CERTIFICATE_X509, AttestationCapabilities,
    HashAlgorithm, MAX_INITIAL_MEASUREMENT_REGISTERS, MAX_MEASUREMENT_REGISTERS,
    MAX_RUNTIME_MEASUREMENT_REGISTERS, MeasurementRegisterDescriptor, MeasurementType,
    UNMAPPED_TCG_PCR,
};
pub use call::CoveCall;
pub use eid::{
    COVE_FID_END, EXT_COVG, EXT_COVH, EXT_COVI, EXT_SUPD, FID_MASK, RESERVED_MASK, SDID_MASK,
    SDID_SHIFT, covg, covh, covi,
};
pub use error::{Error, Result, SbiRet};
pub use guest::CoveGuestCall;
pub use host::CoveHostCall;
pub use interrupt::{CoveInterruptCall, TvmAiaParams};
pub use types::{
    ConfidentialPhysAddr, GuestPhysAddr, HostPhysAddr, InterruptId, PAGE_SIZE_4K,
    TSM_IMPL_UNASSIGNED, TSM_INFO_ALIGN, TVM_IDENTITY_SIZE, TVM_PAGE_DIRECTORY_ALIGN,
    TsmCapabilities, TsmHandle, TsmInfo, TsmPageType, TsmShmemScratch, TsmState, TvmCreateParams,
    VcpuId, is_aligned,
};
pub use wire::Wire;
