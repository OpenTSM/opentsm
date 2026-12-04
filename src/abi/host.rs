//! COVH call types (host/VMM to TSM).

use crate::abi::args::{FromArg, IntoArg};
use crate::abi::call::CoveCall;
use crate::abi::eid::{EXT_COVH, covh};
use crate::abi::error::{Error, Result};
use crate::abi::types::{
    ConfidentialPhysAddr, GuestPhysAddr, HostPhysAddr, TsmHandle, TsmPageType, VcpuId,
};

/// A call in the CoVE Host extension (EID `0x434F5648`). Fields map to
/// registers `a0`, `a1`, ... in declaration order.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum CoveHostCall {
    /// FID 0: write `TsmInfo` to a host buffer.
    GetTsmInfo {
        /// Destination host physical address (4-byte aligned).
        dest_addr: HostPhysAddr,
        /// Maximum number of bytes that may be written.
        len: u64,
    },
    /// FID 1: begin conversion of non-confidential pages.
    ConvertPages {
        /// Base host physical address (4 KiB aligned).
        base_page_address: HostPhysAddr,
        /// Number of 4 KiB pages.
        num_pages: u64,
    },
    /// FID 2: reclaim confidential pages that are not assigned to a TVM.
    ReclaimPages {
        /// Base confidential physical address.
        base_page_address: ConfidentialPhysAddr,
        /// Number of 4 KiB pages.
        num_pages: u64,
    },
    /// FID 3: start a global TLB-invalidation sequence.
    InitiateGlobalFence,
    /// FID 4: complete the pending global fence on the local hart.
    LocalFence,
    /// FID 5: create a TVM in `TVM_INITIALIZING`.
    CreateTvm {
        /// Host physical address of a [`crate::abi::TvmCreateParams`].
        tvm_create_params_addr: HostPhysAddr,
        /// Length of the parameter block in bytes.
        tvm_create_params_len: u64,
    },
    /// FID 6: move a TVM to `TVM_RUNNABLE` and commit its measurement.
    FinalizeTvm {
        /// Opaque TVM handle.
        tvm_guest_id: TsmHandle,
        /// Entry `sepc` for the boot vCPU.
        entry_sepc: u64,
        /// Entry argument passed in `a1`.
        entry_arg: u64,
        /// Optional host physical address of a 64-byte TVM identity.
        tvm_identity_addr: HostPhysAddr,
    },
    /// FID 7: promote an existing VM to a TVM in one step.
    PromoteToTvm {
        /// Guest physical address of the FDT (8-byte aligned).
        fdt_addr: GuestPhysAddr,
        /// Guest physical address of the TVM attestation payload, or zero.
        tap_addr: GuestPhysAddr,
        /// Resume address.
        entry_sepc: u64,
        /// Optional host physical address of a 64-byte TVM identity.
        tvm_identity_addr: HostPhysAddr,
    },
    /// FID 8: destroy a TVM.
    DestroyTvm {
        /// Opaque TVM handle.
        tvm_guest_id: TsmHandle,
    },
    /// FID 9: reserve a GPA range for confidential memory.
    AddTvmMemoryRegion {
        /// Opaque TVM handle.
        tvm_guest_id: TsmHandle,
        /// Start GPA (4 KiB aligned).
        tvm_gpa_addr: GuestPhysAddr,
        /// Region length (4 KiB aligned).
        region_len: u64,
    },
    /// FID 10: donate confidential pages to the TVM's page-table pool.
    AddTvmPageTablePages {
        /// Opaque TVM handle.
        tvm_guest_id: TsmHandle,
        /// Base confidential physical address.
        base_page_address: ConfidentialPhysAddr,
        /// Number of 4 KiB pages.
        num_pages: u64,
    },
    /// FID 11: copy, measure and map TVM payload pages.
    AddTvmMeasuredPages {
        /// Opaque TVM handle.
        tvm_guest_id: TsmHandle,
        /// Non-confidential source address.
        source_address: HostPhysAddr,
        /// Confidential destination address.
        dest_address: ConfidentialPhysAddr,
        /// Page size.
        tsm_page_type: TsmPageType,
        /// Number of pages.
        num_pages: u64,
        /// Destination GPA.
        tvm_guest_gpa: GuestPhysAddr,
    },
    /// FID 12: map demand-zero confidential pages.
    AddTvmZeroPages {
        /// Opaque TVM handle.
        tvm_guest_id: TsmHandle,
        /// Base confidential physical address.
        base_page_address: ConfidentialPhysAddr,
        /// Page size.
        tsm_page_type: TsmPageType,
        /// Number of pages.
        num_pages: u64,
        /// Destination GPA.
        tvm_base_page_address: GuestPhysAddr,
    },
    /// FID 13: map non-confidential shared pages.
    AddTvmSharedPages {
        /// Opaque TVM handle.
        tvm_guest_id: TsmHandle,
        /// Base host physical address.
        base_page_address: HostPhysAddr,
        /// Page size.
        tsm_page_type: TsmPageType,
        /// Number of pages.
        num_pages: u64,
        /// Destination GPA.
        tvm_base_page_address: GuestPhysAddr,
    },
    /// FID 14: create a TVM vCPU.
    CreateTvmVcpu {
        /// Opaque TVM handle.
        tvm_guest_id: TsmHandle,
        /// vCPU identifier.
        tvm_vcpu_id: VcpuId,
        /// Confidential page(s) donated for the vCPU state.
        tvm_state_page_addr: ConfidentialPhysAddr,
    },
    /// FID 15: run a TVM vCPU until it exits.
    RunTvmVcpu {
        /// Opaque TVM handle.
        tvm_guest_id: TsmHandle,
        /// vCPU identifier.
        tvm_vcpu_id: VcpuId,
    },
    /// FID 16: start a TLB-invalidation sequence for a TVM.
    TvmFence {
        /// Opaque TVM handle.
        tvm_guest_id: TsmHandle,
    },
    /// FID 17: invalidate a GPA range, blocking TVM access.
    TvmInvalidatePages {
        /// Opaque TVM handle.
        tvm_guest_id: TsmHandle,
        /// Start GPA.
        gpa: GuestPhysAddr,
        /// Range length.
        length: u64,
    },
    /// FID 18: validate previously invalidated pages.
    TvmValidatePages {
        /// Opaque TVM handle.
        tvm_guest_id: TsmHandle,
        /// Start GPA.
        gpa: GuestPhysAddr,
        /// Range length.
        length: u64,
    },
    /// FID 19: remove invalidated and fenced mappings.
    TvmRemovePages {
        /// Opaque TVM handle.
        tvm_guest_id: TsmHandle,
        /// Start GPA.
        gpa: GuestPhysAddr,
        /// Range length.
        length: u64,
    },
}

impl CoveCall for CoveHostCall {
    const EID: u64 = EXT_COVH;

    fn fid(&self) -> u64 {
        match self {
            Self::GetTsmInfo { .. } => covh::GET_TSM_INFO,
            Self::ConvertPages { .. } => covh::CONVERT_PAGES,
            Self::ReclaimPages { .. } => covh::RECLAIM_PAGES,
            Self::InitiateGlobalFence => covh::GLOBAL_FENCE,
            Self::LocalFence => covh::LOCAL_FENCE,
            Self::CreateTvm { .. } => covh::CREATE_TVM,
            Self::FinalizeTvm { .. } => covh::FINALIZE_TVM,
            Self::PromoteToTvm { .. } => covh::PROMOTE_TO_TVM,
            Self::DestroyTvm { .. } => covh::DESTROY_TVM,
            Self::AddTvmMemoryRegion { .. } => covh::ADD_TVM_MEMORY_REGION,
            Self::AddTvmPageTablePages { .. } => covh::ADD_TVM_PAGE_TABLE_PAGES,
            Self::AddTvmMeasuredPages { .. } => covh::ADD_TVM_MEASURED_PAGES,
            Self::AddTvmZeroPages { .. } => covh::ADD_TVM_ZERO_PAGES,
            Self::AddTvmSharedPages { .. } => covh::ADD_TVM_SHARED_PAGES,
            Self::CreateTvmVcpu { .. } => covh::CREATE_TVM_VCPU,
            Self::RunTvmVcpu { .. } => covh::RUN_TVM_VCPU,
            Self::TvmFence { .. } => covh::TVM_FENCE,
            Self::TvmInvalidatePages { .. } => covh::TVM_INVALIDATE_PAGES,
            Self::TvmValidatePages { .. } => covh::TVM_VALIDATE_PAGES,
            Self::TvmRemovePages { .. } => covh::TVM_REMOVE_PAGES,
        }
    }

    fn from_args(fid: u64, args: [u64; 6]) -> Result<Self> {
        match fid {
            covh::GET_TSM_INFO => Ok(Self::GetTsmInfo {
                dest_addr: FromArg::from_arg(args[0])?,
                len: FromArg::from_arg(args[1])?,
            }),
            covh::CONVERT_PAGES => Ok(Self::ConvertPages {
                base_page_address: FromArg::from_arg(args[0])?,
                num_pages: FromArg::from_arg(args[1])?,
            }),
            covh::RECLAIM_PAGES => Ok(Self::ReclaimPages {
                base_page_address: FromArg::from_arg(args[0])?,
                num_pages: FromArg::from_arg(args[1])?,
            }),
            covh::GLOBAL_FENCE => Ok(Self::InitiateGlobalFence),
            covh::LOCAL_FENCE => Ok(Self::LocalFence),
            covh::CREATE_TVM => Ok(Self::CreateTvm {
                tvm_create_params_addr: FromArg::from_arg(args[0])?,
                tvm_create_params_len: FromArg::from_arg(args[1])?,
            }),
            covh::FINALIZE_TVM => Ok(Self::FinalizeTvm {
                tvm_guest_id: FromArg::from_arg(args[0])?,
                entry_sepc: FromArg::from_arg(args[1])?,
                entry_arg: FromArg::from_arg(args[2])?,
                tvm_identity_addr: FromArg::from_arg(args[3])?,
            }),
            covh::PROMOTE_TO_TVM => Ok(Self::PromoteToTvm {
                fdt_addr: FromArg::from_arg(args[0])?,
                tap_addr: FromArg::from_arg(args[1])?,
                entry_sepc: FromArg::from_arg(args[2])?,
                tvm_identity_addr: FromArg::from_arg(args[3])?,
            }),
            covh::DESTROY_TVM => Ok(Self::DestroyTvm {
                tvm_guest_id: FromArg::from_arg(args[0])?,
            }),
            covh::ADD_TVM_MEMORY_REGION => Ok(Self::AddTvmMemoryRegion {
                tvm_guest_id: FromArg::from_arg(args[0])?,
                tvm_gpa_addr: FromArg::from_arg(args[1])?,
                region_len: FromArg::from_arg(args[2])?,
            }),
            covh::ADD_TVM_PAGE_TABLE_PAGES => Ok(Self::AddTvmPageTablePages {
                tvm_guest_id: FromArg::from_arg(args[0])?,
                base_page_address: FromArg::from_arg(args[1])?,
                num_pages: FromArg::from_arg(args[2])?,
            }),
            covh::ADD_TVM_MEASURED_PAGES => Ok(Self::AddTvmMeasuredPages {
                tvm_guest_id: FromArg::from_arg(args[0])?,
                source_address: FromArg::from_arg(args[1])?,
                dest_address: FromArg::from_arg(args[2])?,
                tsm_page_type: FromArg::from_arg(args[3])?,
                num_pages: FromArg::from_arg(args[4])?,
                tvm_guest_gpa: FromArg::from_arg(args[5])?,
            }),
            covh::ADD_TVM_ZERO_PAGES => Ok(Self::AddTvmZeroPages {
                tvm_guest_id: FromArg::from_arg(args[0])?,
                base_page_address: FromArg::from_arg(args[1])?,
                tsm_page_type: FromArg::from_arg(args[2])?,
                num_pages: FromArg::from_arg(args[3])?,
                tvm_base_page_address: FromArg::from_arg(args[4])?,
            }),
            covh::ADD_TVM_SHARED_PAGES => Ok(Self::AddTvmSharedPages {
                tvm_guest_id: FromArg::from_arg(args[0])?,
                base_page_address: FromArg::from_arg(args[1])?,
                tsm_page_type: FromArg::from_arg(args[2])?,
                num_pages: FromArg::from_arg(args[3])?,
                tvm_base_page_address: FromArg::from_arg(args[4])?,
            }),
            covh::CREATE_TVM_VCPU => Ok(Self::CreateTvmVcpu {
                tvm_guest_id: FromArg::from_arg(args[0])?,
                tvm_vcpu_id: FromArg::from_arg(args[1])?,
                tvm_state_page_addr: FromArg::from_arg(args[2])?,
            }),
            covh::RUN_TVM_VCPU => Ok(Self::RunTvmVcpu {
                tvm_guest_id: FromArg::from_arg(args[0])?,
                tvm_vcpu_id: FromArg::from_arg(args[1])?,
            }),
            covh::TVM_FENCE => Ok(Self::TvmFence {
                tvm_guest_id: FromArg::from_arg(args[0])?,
            }),
            covh::TVM_INVALIDATE_PAGES => Ok(Self::TvmInvalidatePages {
                tvm_guest_id: FromArg::from_arg(args[0])?,
                gpa: FromArg::from_arg(args[1])?,
                length: FromArg::from_arg(args[2])?,
            }),
            covh::TVM_VALIDATE_PAGES => Ok(Self::TvmValidatePages {
                tvm_guest_id: FromArg::from_arg(args[0])?,
                gpa: FromArg::from_arg(args[1])?,
                length: FromArg::from_arg(args[2])?,
            }),
            covh::TVM_REMOVE_PAGES => Ok(Self::TvmRemovePages {
                tvm_guest_id: FromArg::from_arg(args[0])?,
                gpa: FromArg::from_arg(args[1])?,
                length: FromArg::from_arg(args[2])?,
            }),
            _ => Err(Error::NotSupported),
        }
    }

    fn to_args(&self) -> [u64; 6] {
        match self {
            Self::GetTsmInfo { dest_addr, len } => {
                let mut args = [0u64; 6];
                args[0] = IntoArg::into_arg(*dest_addr);
                args[1] = IntoArg::into_arg(*len);
                args
            }
            Self::ConvertPages {
                base_page_address,
                num_pages,
            } => {
                let mut args = [0u64; 6];
                args[0] = IntoArg::into_arg(*base_page_address);
                args[1] = IntoArg::into_arg(*num_pages);
                args
            }
            Self::ReclaimPages {
                base_page_address,
                num_pages,
            } => {
                let mut args = [0u64; 6];
                args[0] = IntoArg::into_arg(*base_page_address);
                args[1] = IntoArg::into_arg(*num_pages);
                args
            }
            Self::InitiateGlobalFence => [0; 6],
            Self::LocalFence => [0; 6],
            Self::CreateTvm {
                tvm_create_params_addr,
                tvm_create_params_len,
            } => {
                let mut args = [0u64; 6];
                args[0] = IntoArg::into_arg(*tvm_create_params_addr);
                args[1] = IntoArg::into_arg(*tvm_create_params_len);
                args
            }
            Self::FinalizeTvm {
                tvm_guest_id,
                entry_sepc,
                entry_arg,
                tvm_identity_addr,
            } => {
                let mut args = [0u64; 6];
                args[0] = IntoArg::into_arg(*tvm_guest_id);
                args[1] = IntoArg::into_arg(*entry_sepc);
                args[2] = IntoArg::into_arg(*entry_arg);
                args[3] = IntoArg::into_arg(*tvm_identity_addr);
                args
            }
            Self::PromoteToTvm {
                fdt_addr,
                tap_addr,
                entry_sepc,
                tvm_identity_addr,
            } => {
                let mut args = [0u64; 6];
                args[0] = IntoArg::into_arg(*fdt_addr);
                args[1] = IntoArg::into_arg(*tap_addr);
                args[2] = IntoArg::into_arg(*entry_sepc);
                args[3] = IntoArg::into_arg(*tvm_identity_addr);
                args
            }
            Self::DestroyTvm { tvm_guest_id } => {
                let mut args = [0u64; 6];
                args[0] = IntoArg::into_arg(*tvm_guest_id);
                args
            }
            Self::AddTvmMemoryRegion {
                tvm_guest_id,
                tvm_gpa_addr,
                region_len,
            } => {
                let mut args = [0u64; 6];
                args[0] = IntoArg::into_arg(*tvm_guest_id);
                args[1] = IntoArg::into_arg(*tvm_gpa_addr);
                args[2] = IntoArg::into_arg(*region_len);
                args
            }
            Self::AddTvmPageTablePages {
                tvm_guest_id,
                base_page_address,
                num_pages,
            } => {
                let mut args = [0u64; 6];
                args[0] = IntoArg::into_arg(*tvm_guest_id);
                args[1] = IntoArg::into_arg(*base_page_address);
                args[2] = IntoArg::into_arg(*num_pages);
                args
            }
            Self::AddTvmMeasuredPages {
                tvm_guest_id,
                source_address,
                dest_address,
                tsm_page_type,
                num_pages,
                tvm_guest_gpa,
            } => {
                let mut args = [0u64; 6];
                args[0] = IntoArg::into_arg(*tvm_guest_id);
                args[1] = IntoArg::into_arg(*source_address);
                args[2] = IntoArg::into_arg(*dest_address);
                args[3] = IntoArg::into_arg(*tsm_page_type);
                args[4] = IntoArg::into_arg(*num_pages);
                args[5] = IntoArg::into_arg(*tvm_guest_gpa);
                args
            }
            Self::AddTvmZeroPages {
                tvm_guest_id,
                base_page_address,
                tsm_page_type,
                num_pages,
                tvm_base_page_address,
            } => {
                let mut args = [0u64; 6];
                args[0] = IntoArg::into_arg(*tvm_guest_id);
                args[1] = IntoArg::into_arg(*base_page_address);
                args[2] = IntoArg::into_arg(*tsm_page_type);
                args[3] = IntoArg::into_arg(*num_pages);
                args[4] = IntoArg::into_arg(*tvm_base_page_address);
                args
            }
            Self::AddTvmSharedPages {
                tvm_guest_id,
                base_page_address,
                tsm_page_type,
                num_pages,
                tvm_base_page_address,
            } => {
                let mut args = [0u64; 6];
                args[0] = IntoArg::into_arg(*tvm_guest_id);
                args[1] = IntoArg::into_arg(*base_page_address);
                args[2] = IntoArg::into_arg(*tsm_page_type);
                args[3] = IntoArg::into_arg(*num_pages);
                args[4] = IntoArg::into_arg(*tvm_base_page_address);
                args
            }
            Self::CreateTvmVcpu {
                tvm_guest_id,
                tvm_vcpu_id,
                tvm_state_page_addr,
            } => {
                let mut args = [0u64; 6];
                args[0] = IntoArg::into_arg(*tvm_guest_id);
                args[1] = IntoArg::into_arg(*tvm_vcpu_id);
                args[2] = IntoArg::into_arg(*tvm_state_page_addr);
                args
            }
            Self::RunTvmVcpu {
                tvm_guest_id,
                tvm_vcpu_id,
            } => {
                let mut args = [0u64; 6];
                args[0] = IntoArg::into_arg(*tvm_guest_id);
                args[1] = IntoArg::into_arg(*tvm_vcpu_id);
                args
            }
            Self::TvmFence { tvm_guest_id } => {
                let mut args = [0u64; 6];
                args[0] = IntoArg::into_arg(*tvm_guest_id);
                args
            }
            Self::TvmInvalidatePages {
                tvm_guest_id,
                gpa,
                length,
            } => {
                let mut args = [0u64; 6];
                args[0] = IntoArg::into_arg(*tvm_guest_id);
                args[1] = IntoArg::into_arg(*gpa);
                args[2] = IntoArg::into_arg(*length);
                args
            }
            Self::TvmValidatePages {
                tvm_guest_id,
                gpa,
                length,
            } => {
                let mut args = [0u64; 6];
                args[0] = IntoArg::into_arg(*tvm_guest_id);
                args[1] = IntoArg::into_arg(*gpa);
                args[2] = IntoArg::into_arg(*length);
                args
            }
            Self::TvmRemovePages {
                tvm_guest_id,
                gpa,
                length,
            } => {
                let mut args = [0u64; 6];
                args[0] = IntoArg::into_arg(*tvm_guest_id);
                args[1] = IntoArg::into_arg(*gpa);
                args[2] = IntoArg::into_arg(*length);
                args
            }
        }
    }
}
