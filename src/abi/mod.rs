//! Wire-level ABI for RISC-V CoVE rev 0.7 (`f9ff6c63`), following
//! `sbi_cove.adoc`. Wire types for host VMMs, guests, and TSMs speaking
//! CoVE v0.7, with no policy, allocation or `unsafe`.
//!
//! This module is always compiled: depending on `opentsm` with
//! `default-features = false` provides only `abi`, without the TSM framework.
//!
//! # Layers
//!
//! * [`CoveHostCall`], [`CoveGuestCall`], [`CoveInterruptCall`]: typed calls,
//!   encoded and decoded through [`CoveCall`], [`decode()`], and
//!   [`decode_with_sdid()`].
//! * [`TsmInfo`], [`TvmCreateParams`], [`TsmShmemScratch`], [`TvmAiaParams`],
//!   [`MeasurementRegisterDescriptor`], [`AttestationCapabilities`]:
//!   fixed-layout structures implementing [`Wire`] with field-level encoding,
//!   zeroed padding, and compile-time size and offset assertions.
//! * [`Error`], [`SbiRet`]: SBI result encoding.
//! * `supd` (non-default `supd` feature): `ActiveDomains`, the RDSM-owned
//!   supervisor-domain bitmap.
//!
//! # Example
//!
//! ```
//! use opentsm::abi::{CoveCall, CoveCallSet, EXT_COVH, decode};
//!
//! let call = decode(EXT_COVH, 0, [0x1000, 48, 0, 0, 0, 0]).unwrap();
//! match call {
//!     CoveCallSet::Host(host) => assert_eq!(host.fid(), 0),
//!     _ => unreachable!(),
//! }
//! ```

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod args;
pub mod attestation;
pub mod call;
pub mod decode;
pub mod eid;
pub mod error;
pub mod guest;
pub mod host;
pub mod interrupt;
pub mod nacl;
/// Machine-generated CoVE v0.7 specification tables, error vocabularies and
/// compile-time ABI assertions (see `cargo xtask spec-check`).
#[path = "spec_generated.rs"]
pub mod spec;
#[cfg(feature = "supd")]
pub mod supd;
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
pub use decode::{CallHeader, CoveCallSet, decode, decode_with_sdid};
pub use eid::{
    COVE_FID_END, EXT_COVG, EXT_COVH, EXT_COVI, EXT_SUPD, FID_MASK, RESERVED_MASK, SDID_MASK,
    SDID_SHIFT, covg, covh, covi,
};
pub use error::{Error, Result, SbiRet};
pub use guest::CoveGuestCall;
pub use host::CoveHostCall;
pub use interrupt::{CoveInterruptCall, TvmAiaParams};
#[cfg(feature = "supd")]
pub use supd::{ActiveDomains, FID_GET_ACTIVE_DOMAINS};
pub use types::{
    ConfidentialPhysAddr, GuestPhysAddr, HostPhysAddr, InterruptId, PAGE_SIZE_4K,
    TSM_IMPL_UNASSIGNED, TSM_INFO_ALIGN, TVM_IDENTITY_SIZE, TVM_PAGE_DIRECTORY_ALIGN,
    TsmCapabilities, TsmHandle, TsmInfo, TsmPageType, TsmShmemScratch, TsmState, TvmCreateParams,
    VcpuId, is_aligned,
};
pub use wire::Wire;
