//! COVG call types (TVM guest to TSM).

use crate::abi::args::{FromArg, IntoArg};
use crate::abi::call::CoveCall;
use crate::abi::eid::{EXT_COVG, covg};
use crate::abi::error::{Error, Result};
use crate::abi::types::{GuestPhysAddr, InterruptId};

/// A call in the CoVE Guest extension (EID `0x434F5647`). The TSM handles or
/// forwards each call according to its COVG forwarding policy.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum CoveGuestCall {
    /// FID 0: declare an emulated-MMIO GPA range.
    AddMmioRegion {
        /// Start GPA (4 KiB aligned).
        tvm_gpa_addr: GuestPhysAddr,
        /// Region length (4 KiB aligned).
        region_len: u64,
    },
    /// FID 1: remove an emulated-MMIO GPA range.
    RemoveMmioRegion {
        /// Start GPA (4 KiB aligned).
        tvm_gpa_addr: GuestPhysAddr,
        /// Region length (4 KiB aligned).
        region_len: u64,
    },
    /// FID 2: convert confidential pages in a GPA range to shared memory.
    ShareMemoryRegion {
        /// Start GPA (4 KiB aligned).
        tvm_gpa_addr: GuestPhysAddr,
        /// Region length (4 KiB aligned).
        region_len: u64,
    },
    /// FID 3: convert shared pages in a GPA range back to confidential memory.
    UnshareMemoryRegion {
        /// Start GPA (4 KiB aligned).
        tvm_gpa_addr: GuestPhysAddr,
        /// Region length (4 KiB aligned).
        region_len: u64,
    },
    /// FID 4: allow injection of an external interrupt.
    AllowExternalInterrupt {
        /// Interrupt ID, or [`InterruptId::ALL`] for all interrupts.
        interrupt_id: InterruptId,
    },
    /// FID 5: deny injection of an external interrupt.
    DenyExternalInterrupt {
        /// Interrupt ID, or [`InterruptId::ALL`] for all interrupts.
        interrupt_id: InterruptId,
    },
    /// FID 6: write the TSM's attestation capabilities to a guest buffer.
    GetAttestationCapabilities {
        /// Destination GPA (4 KiB aligned).
        tvm_gpa_cap_addr: GuestPhysAddr,
        /// Size of the destination buffer (4 KiB aligned, `S:2238`).
        caps_size: u64,
    },
    /// FID 7: extend one runtime measurement register.
    ExtendMeasurement {
        /// GPA of the digest (4 KiB aligned).
        msmt_buf_addr: GuestPhysAddr,
        /// Digest length.
        msmt_buf_len: u64,
        /// Runtime measurement register index.
        msmt_index: u64,
    },
    /// FID 8: request an attestation certificate.
    GetEvidence {
        /// GPA of the TVM public key (4 KiB aligned, confidential memory).
        pub_key_addr: GuestPhysAddr,
        /// Public-key length.
        pub_key_size: u64,
        /// GPA of the challenge blob (4 KiB aligned, confidential memory).
        challenge_data_addr: GuestPhysAddr,
        /// `ATTESTATION_CERTIFICATE_*` format selector.
        cert_format: u64,
        /// GPA of the output certificate (4 KiB aligned).
        cert_addr_out: GuestPhysAddr,
        /// Output buffer size.
        cert_size: u64,
    },
    /// FID 9: retrieve the locally attested secret.
    RetrieveSecret {
        /// Destination GPA (4 KiB aligned).
        buf_addr: GuestPhysAddr,
        /// Buffer size, at most one page.
        buf_size: u64,
    },
    /// FID 10: read an initial or runtime measurement register.
    ReadMeasurement {
        /// Destination GPA (4 KiB aligned).
        msmt_buf_addr_out: GuestPhysAddr,
        /// Destination buffer size.
        msmt_buf_size: u64,
        /// Measurement register index.
        msmt_index: u64,
    },
}

impl CoveCall for CoveGuestCall {
    const EID: u64 = EXT_COVG;

    fn fid(&self) -> u64 {
        match self {
            Self::AddMmioRegion { .. } => covg::ADD_MMIO_REGION,
            Self::RemoveMmioRegion { .. } => covg::REMOVE_MMIO_REGION,
            Self::ShareMemoryRegion { .. } => covg::SHARE_MEMORY_REGION,
            Self::UnshareMemoryRegion { .. } => covg::UNSHARE_MEMORY_REGION,
            Self::AllowExternalInterrupt { .. } => covg::ALLOW_EXTERNAL_INTERRUPT,
            Self::DenyExternalInterrupt { .. } => covg::DENY_EXTERNAL_INTERRUPT,
            Self::GetAttestationCapabilities { .. } => covg::GET_ATTESTATION_CAPABILITIES,
            Self::ExtendMeasurement { .. } => covg::EXTEND_MEASUREMENT,
            Self::GetEvidence { .. } => covg::GET_EVIDENCE,
            Self::RetrieveSecret { .. } => covg::RETRIEVE_SECRET,
            Self::ReadMeasurement { .. } => covg::READ_MEASUREMENT,
        }
    }

    fn from_args(fid: u64, args: [u64; 6]) -> Result<Self> {
        match fid {
            covg::ADD_MMIO_REGION => Ok(Self::AddMmioRegion {
                tvm_gpa_addr: FromArg::from_arg(args[0])?,
                region_len: FromArg::from_arg(args[1])?,
            }),
            covg::REMOVE_MMIO_REGION => Ok(Self::RemoveMmioRegion {
                tvm_gpa_addr: FromArg::from_arg(args[0])?,
                region_len: FromArg::from_arg(args[1])?,
            }),
            covg::SHARE_MEMORY_REGION => Ok(Self::ShareMemoryRegion {
                tvm_gpa_addr: FromArg::from_arg(args[0])?,
                region_len: FromArg::from_arg(args[1])?,
            }),
            covg::UNSHARE_MEMORY_REGION => Ok(Self::UnshareMemoryRegion {
                tvm_gpa_addr: FromArg::from_arg(args[0])?,
                region_len: FromArg::from_arg(args[1])?,
            }),
            covg::ALLOW_EXTERNAL_INTERRUPT => Ok(Self::AllowExternalInterrupt {
                interrupt_id: FromArg::from_arg(args[0])?,
            }),
            covg::DENY_EXTERNAL_INTERRUPT => Ok(Self::DenyExternalInterrupt {
                interrupt_id: FromArg::from_arg(args[0])?,
            }),
            covg::GET_ATTESTATION_CAPABILITIES => Ok(Self::GetAttestationCapabilities {
                tvm_gpa_cap_addr: FromArg::from_arg(args[0])?,
                caps_size: FromArg::from_arg(args[1])?,
            }),
            covg::EXTEND_MEASUREMENT => Ok(Self::ExtendMeasurement {
                msmt_buf_addr: FromArg::from_arg(args[0])?,
                msmt_buf_len: FromArg::from_arg(args[1])?,
                msmt_index: FromArg::from_arg(args[2])?,
            }),
            covg::GET_EVIDENCE => Ok(Self::GetEvidence {
                pub_key_addr: FromArg::from_arg(args[0])?,
                pub_key_size: FromArg::from_arg(args[1])?,
                challenge_data_addr: FromArg::from_arg(args[2])?,
                cert_format: FromArg::from_arg(args[3])?,
                cert_addr_out: FromArg::from_arg(args[4])?,
                cert_size: FromArg::from_arg(args[5])?,
            }),
            covg::RETRIEVE_SECRET => Ok(Self::RetrieveSecret {
                buf_addr: FromArg::from_arg(args[0])?,
                buf_size: FromArg::from_arg(args[1])?,
            }),
            covg::READ_MEASUREMENT => Ok(Self::ReadMeasurement {
                msmt_buf_addr_out: FromArg::from_arg(args[0])?,
                msmt_buf_size: FromArg::from_arg(args[1])?,
                msmt_index: FromArg::from_arg(args[2])?,
            }),
            _ => Err(Error::NotSupported),
        }
    }

    fn to_args(&self) -> [u64; 6] {
        match self {
            Self::AddMmioRegion {
                tvm_gpa_addr,
                region_len,
            } => {
                let mut args = [0u64; 6];
                args[0] = IntoArg::into_arg(*tvm_gpa_addr);
                args[1] = IntoArg::into_arg(*region_len);
                args
            }
            Self::RemoveMmioRegion {
                tvm_gpa_addr,
                region_len,
            } => {
                let mut args = [0u64; 6];
                args[0] = IntoArg::into_arg(*tvm_gpa_addr);
                args[1] = IntoArg::into_arg(*region_len);
                args
            }
            Self::ShareMemoryRegion {
                tvm_gpa_addr,
                region_len,
            } => {
                let mut args = [0u64; 6];
                args[0] = IntoArg::into_arg(*tvm_gpa_addr);
                args[1] = IntoArg::into_arg(*region_len);
                args
            }
            Self::UnshareMemoryRegion {
                tvm_gpa_addr,
                region_len,
            } => {
                let mut args = [0u64; 6];
                args[0] = IntoArg::into_arg(*tvm_gpa_addr);
                args[1] = IntoArg::into_arg(*region_len);
                args
            }
            Self::AllowExternalInterrupt { interrupt_id } => {
                let mut args = [0u64; 6];
                args[0] = IntoArg::into_arg(*interrupt_id);
                args
            }
            Self::DenyExternalInterrupt { interrupt_id } => {
                let mut args = [0u64; 6];
                args[0] = IntoArg::into_arg(*interrupt_id);
                args
            }
            Self::GetAttestationCapabilities {
                tvm_gpa_cap_addr,
                caps_size,
            } => {
                let mut args = [0u64; 6];
                args[0] = IntoArg::into_arg(*tvm_gpa_cap_addr);
                args[1] = IntoArg::into_arg(*caps_size);
                args
            }
            Self::ExtendMeasurement {
                msmt_buf_addr,
                msmt_buf_len,
                msmt_index,
            } => {
                let mut args = [0u64; 6];
                args[0] = IntoArg::into_arg(*msmt_buf_addr);
                args[1] = IntoArg::into_arg(*msmt_buf_len);
                args[2] = IntoArg::into_arg(*msmt_index);
                args
            }
            Self::GetEvidence {
                pub_key_addr,
                pub_key_size,
                challenge_data_addr,
                cert_format,
                cert_addr_out,
                cert_size,
            } => {
                let mut args = [0u64; 6];
                args[0] = IntoArg::into_arg(*pub_key_addr);
                args[1] = IntoArg::into_arg(*pub_key_size);
                args[2] = IntoArg::into_arg(*challenge_data_addr);
                args[3] = IntoArg::into_arg(*cert_format);
                args[4] = IntoArg::into_arg(*cert_addr_out);
                args[5] = IntoArg::into_arg(*cert_size);
                args
            }
            Self::RetrieveSecret { buf_addr, buf_size } => {
                let mut args = [0u64; 6];
                args[0] = IntoArg::into_arg(*buf_addr);
                args[1] = IntoArg::into_arg(*buf_size);
                args
            }
            Self::ReadMeasurement {
                msmt_buf_addr_out,
                msmt_buf_size,
                msmt_index,
            } => {
                let mut args = [0u64; 6];
                args[0] = IntoArg::into_arg(*msmt_buf_addr_out);
                args[1] = IntoArg::into_arg(*msmt_buf_size);
                args[2] = IntoArg::into_arg(*msmt_index);
                args
            }
        }
    }
}
