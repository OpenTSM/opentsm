//! COVI call types and AIA parameters (host/VMM to TSM).

use core::mem::{offset_of, size_of};

use crate::abi::args::{FromArg, IntoArg};
use crate::abi::call::CoveCall;
use crate::abi::eid::{EXT_COVI, covi};
use crate::abi::error::{Error, Result};
use crate::abi::types::{
    GuestPhysAddr, HostPhysAddr, InterruptId, PAGE_SIZE_4K, TsmHandle, VcpuId,
};
use crate::abi::wire::{Wire, ensure_len, read_u32, read_u64, write_u32, write_u64};

/// AIA configuration passed to `COVI.InitTvmAia`. C layout on RV64/LP64 is
/// 32 bytes: one `uint64_t`, five `uint32_t` fields, and four trailing
/// padding bytes.
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct TvmAiaParams {
    /// Base GPA of the virtualized IMSIC.
    pub imsic_base_addr: GuestPhysAddr,
    /// Number of group-index bits.
    pub group_index_bits: u32,
    /// Position of the group index; must be at least 24.
    pub group_index_shift: u32,
    /// Number of hart-index bits.
    pub hart_index_bits: u32,
    /// Number of guest-index bits.
    pub guest_index_bits: u32,
    /// Guest interrupt files per vCPU.
    pub guests_per_hart: u32,
}

impl TvmAiaParams {
    /// Encoded size of this structure.
    pub const SIZE: usize = 32;

    /// Creates an AIA configuration.
    pub const fn new(
        imsic_base_addr: GuestPhysAddr,
        group_index_bits: u32,
        group_index_shift: u32,
        hart_index_bits: u32,
        guest_index_bits: u32,
        guests_per_hart: u32,
    ) -> Self {
        Self {
            imsic_base_addr,
            group_index_bits,
            group_index_shift,
            hart_index_bits,
            guest_index_bits,
            guests_per_hart,
        }
    }

    /// Encodes the structure, zeroing the four trailing padding bytes.
    pub fn encode(&self) -> [u8; Self::SIZE] {
        let mut out = [0u8; Self::SIZE];
        write_u64(&mut out, 0, self.imsic_base_addr.get());
        write_u32(&mut out, 8, self.group_index_bits);
        write_u32(&mut out, 12, self.group_index_shift);
        write_u32(&mut out, 16, self.hart_index_bits);
        write_u32(&mut out, 20, self.guest_index_bits);
        write_u32(&mut out, 24, self.guests_per_hart);
        out
    }

    /// Decodes the structure.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        ensure_len(bytes, Self::SIZE)?;
        Ok(Self {
            imsic_base_addr: GuestPhysAddr::new(read_u64(bytes, 0)),
            group_index_bits: read_u32(bytes, 8),
            group_index_shift: read_u32(bytes, 12),
            hart_index_bits: read_u32(bytes, 16),
            guest_index_bits: read_u32(bytes, 20),
            guests_per_hart: read_u32(bytes, 24),
        })
    }

    /// Validates the IMSIC geometry (`S:1701-1725`): 4 KiB-aligned base for
    /// file `(0, 0, 0)`, `group_index_shift >= 24`, and non-overlapping fields
    /// in 64 bits. Bad base gives `InvalidAddress`, bad fields `InvalidParam`.
    pub fn validate(&self) -> Result<()> {
        if !self.imsic_base_addr.is_aligned(PAGE_SIZE_4K) {
            return Err(Error::InvalidAddress);
        }
        // `group_shift + group_bits <= 64` with `group_index_shift >= 24`
        // implies `group_index_bits <= 40` (with 0 bits, the shift names an
        // empty group field and may equal 64, not more; `S:1701-1725`
        // requires >= 24); `low_top <= 64` with `guest_index_bits <= 32`
        // implies `hart_index_bits <= 52`.
        if self.group_index_shift < 24 || self.guest_index_bits > 32 {
            return Err(Error::InvalidParam);
        }
        let group_shift = u64::from(self.group_index_shift);
        let group_bits = u64::from(self.group_index_bits);
        let hart_bits = u64::from(self.hart_index_bits);
        let guest_bits = u64::from(self.guest_index_bits);
        if group_shift + group_bits > 64 {
            return Err(Error::InvalidParam);
        }
        // guests_per_hart + 1 <= 2^guest_index_bits; with 0 guests per hart,
        // guest_index_bits = 0 is valid (1 <= 1).
        let guests = u64::from(self.guests_per_hart);
        if guest_bits < 32 && (guests + 1) > (1u64 << guest_bits) {
            return Err(Error::InvalidParam);
        }
        let low_top = 12 + guest_bits + hart_bits;
        if low_top > 64 || (group_bits > 0 && group_shift < low_top) {
            return Err(Error::InvalidParam);
        }
        // Group, hart and guest IDs in the base must be 0 (S:1707-1708).
        let low_mask = if low_top >= 64 {
            u64::MAX
        } else {
            (1u64 << low_top) - 1
        };
        let group_mask = if group_bits == 0 {
            0
        } else if group_shift + group_bits == 64 {
            u64::MAX << group_shift
        } else {
            ((1u64 << group_bits) - 1) << group_shift
        };
        if self.imsic_base_addr.get() & (low_mask | group_mask) != 0 {
            return Err(Error::InvalidAddress);
        }
        Ok(())
    }
}

impl Wire for TvmAiaParams {
    const SIZE: usize = 32;

    fn encode_into(&self, out: &mut [u8]) -> Result<()> {
        ensure_len(out, Self::SIZE)?;
        out[..Self::SIZE].copy_from_slice(&self.encode());
        Ok(())
    }

    fn decode_from(bytes: &[u8]) -> Result<Self> {
        Self::decode(bytes)
    }
}

/// A call in the CoVE Interrupt extension (EID `0x434F5649`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum CoveInterruptCall {
    /// FID 0: configure AIA virtualization for a TVM.
    InitTvmAia {
        /// Opaque TVM handle.
        tvm_guest_id: TsmHandle,
        /// Host physical address of [`TvmAiaParams`].
        tvm_aia_params_addr: HostPhysAddr,
        /// Length of the parameter block.
        tvm_aia_params_len: u64,
    },
    /// FID 1: set a vCPU's virtualized IMSIC GPA.
    SetTvmAiaCpuImsicAddr {
        /// Opaque TVM handle.
        tvm_guest_id: TsmHandle,
        /// vCPU identifier.
        tvm_vcpu_id: VcpuId,
        /// Guest physical address of the vCPU's IMSIC.
        tvm_vcpu_imsic_gpa: GuestPhysAddr,
    },
    /// FID 2: begin conversion of a non-confidential IMSIC file.
    ConvertAiaImsic {
        /// Host physical address of the interrupt file.
        imsic_page_addr: HostPhysAddr,
    },
    /// FID 3: reclaim a confidential IMSIC file.
    ReclaimTvmAiaImsic {
        /// Host physical address of the interrupt file.
        imsic_page_addr: HostPhysAddr,
    },
    /// FID 4: bind a vCPU to the current physical CPU.
    BindAiaImsic {
        /// Opaque TVM handle.
        tvm_guest_id: TsmHandle,
        /// vCPU identifier.
        tvm_vcpu_id: VcpuId,
        /// Bitmap of interrupt files, in `hgeie`/`hgeip` format.
        imsic_mask: u64,
    },
    /// FID 5: begin unbinding a vCPU.
    UnbindAiaImsicBegin {
        /// Opaque TVM handle.
        tvm_guest_id: TsmHandle,
        /// vCPU identifier.
        tvm_vcpu_id: VcpuId,
    },
    /// FID 6: complete unbinding after the TVM fence.
    UnbindAiaImsicEnd {
        /// Opaque TVM handle.
        tvm_guest_id: TsmHandle,
        /// vCPU identifier.
        tvm_vcpu_id: VcpuId,
    },
    /// FID 7: inject an external interrupt.
    InjectTvmCpu {
        /// Opaque TVM handle.
        tvm_guest_id: TsmHandle,
        /// vCPU identifier.
        tvm_vcpu_id: VcpuId,
        /// Interrupt ID.
        interrupt_id: InterruptId,
    },
    /// FID 8: begin rebinding a vCPU to another physical CPU.
    RebindAiaImsicBegin {
        /// Opaque TVM handle.
        tvm_guest_id: TsmHandle,
        /// vCPU identifier.
        tvm_vcpu_id: VcpuId,
        /// Bitmap of interrupt files.
        imsic_mask: u64,
    },
    /// FID 9: clone the old interrupt file.
    RebindAiaImsicClone {
        /// Opaque TVM handle.
        tvm_guest_id: TsmHandle,
        /// vCPU identifier.
        tvm_vcpu_id: VcpuId,
    },
    /// FID 10: complete rebinding.
    RebindAiaImsicEnd {
        /// Opaque TVM handle.
        tvm_guest_id: TsmHandle,
        /// vCPU identifier.
        tvm_vcpu_id: VcpuId,
    },
}

impl CoveCall for CoveInterruptCall {
    const EID: u64 = EXT_COVI;

    fn fid(&self) -> u64 {
        match self {
            Self::InitTvmAia { .. } => covi::INIT_TVM_AIA,
            Self::SetTvmAiaCpuImsicAddr { .. } => covi::SET_TVM_AIA_CPU_IMSIC_ADDR,
            Self::ConvertAiaImsic { .. } => covi::CONVERT_AIA_IMSIC,
            Self::ReclaimTvmAiaImsic { .. } => covi::RECLAIM_TVM_AIA_IMSIC,
            Self::BindAiaImsic { .. } => covi::BIND_AIA_IMSIC,
            Self::UnbindAiaImsicBegin { .. } => covi::UNBIND_AIA_IMSIC_BEGIN,
            Self::UnbindAiaImsicEnd { .. } => covi::UNBIND_AIA_IMSIC_END,
            Self::InjectTvmCpu { .. } => covi::INJECT_TVM_CPU,
            Self::RebindAiaImsicBegin { .. } => covi::REBIND_AIA_IMSIC_BEGIN,
            Self::RebindAiaImsicClone { .. } => covi::REBIND_AIA_IMSIC_CLONE,
            Self::RebindAiaImsicEnd { .. } => covi::REBIND_AIA_IMSIC_END,
        }
    }

    fn from_args(fid: u64, args: [u64; 6]) -> Result<Self> {
        match fid {
            covi::INIT_TVM_AIA => Ok(Self::InitTvmAia {
                tvm_guest_id: FromArg::from_arg(args[0])?,
                tvm_aia_params_addr: FromArg::from_arg(args[1])?,
                tvm_aia_params_len: FromArg::from_arg(args[2])?,
            }),
            covi::SET_TVM_AIA_CPU_IMSIC_ADDR => Ok(Self::SetTvmAiaCpuImsicAddr {
                tvm_guest_id: FromArg::from_arg(args[0])?,
                tvm_vcpu_id: FromArg::from_arg(args[1])?,
                tvm_vcpu_imsic_gpa: FromArg::from_arg(args[2])?,
            }),
            covi::CONVERT_AIA_IMSIC => Ok(Self::ConvertAiaImsic {
                imsic_page_addr: FromArg::from_arg(args[0])?,
            }),
            covi::RECLAIM_TVM_AIA_IMSIC => Ok(Self::ReclaimTvmAiaImsic {
                imsic_page_addr: FromArg::from_arg(args[0])?,
            }),
            covi::BIND_AIA_IMSIC => Ok(Self::BindAiaImsic {
                tvm_guest_id: FromArg::from_arg(args[0])?,
                tvm_vcpu_id: FromArg::from_arg(args[1])?,
                imsic_mask: FromArg::from_arg(args[2])?,
            }),
            covi::UNBIND_AIA_IMSIC_BEGIN => Ok(Self::UnbindAiaImsicBegin {
                tvm_guest_id: FromArg::from_arg(args[0])?,
                tvm_vcpu_id: FromArg::from_arg(args[1])?,
            }),
            covi::UNBIND_AIA_IMSIC_END => Ok(Self::UnbindAiaImsicEnd {
                tvm_guest_id: FromArg::from_arg(args[0])?,
                tvm_vcpu_id: FromArg::from_arg(args[1])?,
            }),
            covi::INJECT_TVM_CPU => Ok(Self::InjectTvmCpu {
                tvm_guest_id: FromArg::from_arg(args[0])?,
                tvm_vcpu_id: FromArg::from_arg(args[1])?,
                interrupt_id: FromArg::from_arg(args[2])?,
            }),
            covi::REBIND_AIA_IMSIC_BEGIN => Ok(Self::RebindAiaImsicBegin {
                tvm_guest_id: FromArg::from_arg(args[0])?,
                tvm_vcpu_id: FromArg::from_arg(args[1])?,
                imsic_mask: FromArg::from_arg(args[2])?,
            }),
            covi::REBIND_AIA_IMSIC_CLONE => Ok(Self::RebindAiaImsicClone {
                tvm_guest_id: FromArg::from_arg(args[0])?,
                tvm_vcpu_id: FromArg::from_arg(args[1])?,
            }),
            covi::REBIND_AIA_IMSIC_END => Ok(Self::RebindAiaImsicEnd {
                tvm_guest_id: FromArg::from_arg(args[0])?,
                tvm_vcpu_id: FromArg::from_arg(args[1])?,
            }),
            _ => Err(Error::NotSupported),
        }
    }

    fn to_args(&self) -> [u64; 6] {
        match self {
            Self::InitTvmAia {
                tvm_guest_id,
                tvm_aia_params_addr,
                tvm_aia_params_len,
            } => {
                let mut args = [0u64; 6];
                args[0] = IntoArg::into_arg(*tvm_guest_id);
                args[1] = IntoArg::into_arg(*tvm_aia_params_addr);
                args[2] = IntoArg::into_arg(*tvm_aia_params_len);
                args
            }
            Self::SetTvmAiaCpuImsicAddr {
                tvm_guest_id,
                tvm_vcpu_id,
                tvm_vcpu_imsic_gpa,
            } => {
                let mut args = [0u64; 6];
                args[0] = IntoArg::into_arg(*tvm_guest_id);
                args[1] = IntoArg::into_arg(*tvm_vcpu_id);
                args[2] = IntoArg::into_arg(*tvm_vcpu_imsic_gpa);
                args
            }
            Self::ConvertAiaImsic { imsic_page_addr } => {
                let mut args = [0u64; 6];
                args[0] = IntoArg::into_arg(*imsic_page_addr);
                args
            }
            Self::ReclaimTvmAiaImsic { imsic_page_addr } => {
                let mut args = [0u64; 6];
                args[0] = IntoArg::into_arg(*imsic_page_addr);
                args
            }
            Self::BindAiaImsic {
                tvm_guest_id,
                tvm_vcpu_id,
                imsic_mask,
            } => {
                let mut args = [0u64; 6];
                args[0] = IntoArg::into_arg(*tvm_guest_id);
                args[1] = IntoArg::into_arg(*tvm_vcpu_id);
                args[2] = IntoArg::into_arg(*imsic_mask);
                args
            }
            Self::UnbindAiaImsicBegin {
                tvm_guest_id,
                tvm_vcpu_id,
            } => {
                let mut args = [0u64; 6];
                args[0] = IntoArg::into_arg(*tvm_guest_id);
                args[1] = IntoArg::into_arg(*tvm_vcpu_id);
                args
            }
            Self::UnbindAiaImsicEnd {
                tvm_guest_id,
                tvm_vcpu_id,
            } => {
                let mut args = [0u64; 6];
                args[0] = IntoArg::into_arg(*tvm_guest_id);
                args[1] = IntoArg::into_arg(*tvm_vcpu_id);
                args
            }
            Self::InjectTvmCpu {
                tvm_guest_id,
                tvm_vcpu_id,
                interrupt_id,
            } => {
                let mut args = [0u64; 6];
                args[0] = IntoArg::into_arg(*tvm_guest_id);
                args[1] = IntoArg::into_arg(*tvm_vcpu_id);
                args[2] = IntoArg::into_arg(*interrupt_id);
                args
            }
            Self::RebindAiaImsicBegin {
                tvm_guest_id,
                tvm_vcpu_id,
                imsic_mask,
            } => {
                let mut args = [0u64; 6];
                args[0] = IntoArg::into_arg(*tvm_guest_id);
                args[1] = IntoArg::into_arg(*tvm_vcpu_id);
                args[2] = IntoArg::into_arg(*imsic_mask);
                args
            }
            Self::RebindAiaImsicClone {
                tvm_guest_id,
                tvm_vcpu_id,
            } => {
                let mut args = [0u64; 6];
                args[0] = IntoArg::into_arg(*tvm_guest_id);
                args[1] = IntoArg::into_arg(*tvm_vcpu_id);
                args
            }
            Self::RebindAiaImsicEnd {
                tvm_guest_id,
                tvm_vcpu_id,
            } => {
                let mut args = [0u64; 6];
                args[0] = IntoArg::into_arg(*tvm_guest_id);
                args[1] = IntoArg::into_arg(*tvm_vcpu_id);
                args
            }
        }
    }
}

const _: () = {
    assert!(size_of::<TvmAiaParams>() == 32);
    assert!(offset_of!(TvmAiaParams, imsic_base_addr) == 0);
    assert!(offset_of!(TvmAiaParams, group_index_bits) == 8);
    assert!(offset_of!(TvmAiaParams, group_index_shift) == 12);
    assert!(offset_of!(TvmAiaParams, hart_index_bits) == 16);
    assert!(offset_of!(TvmAiaParams, guest_index_bits) == 20);
    assert!(offset_of!(TvmAiaParams, guests_per_hart) == 24);
};

const _: () = assert!(TvmAiaParams::SIZE == <TvmAiaParams as Wire>::SIZE);
