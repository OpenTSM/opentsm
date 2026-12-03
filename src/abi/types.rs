//! Typed ABI structures and address newtypes matching CoVE v0.7 C layouts.
//! `const` assertions at the bottom check sizes and offsets at compile time.

use core::mem::{offset_of, size_of};

use crate::abi::args::{FromArg, IntoArg};
use crate::abi::error::{Error, Result};
use crate::abi::wire::{Wire, ensure_len, read_u32, read_u64, write_u32, write_u64};

/// Size of a 4 KiB page.
pub const PAGE_SIZE_4K: u64 = 4096;

/// Required alignment of a TVM page directory (16 KiB).
pub const TVM_PAGE_DIRECTORY_ALIGN: u64 = 16 * 1024;

/// Size of the optional host-defined TVM identity buffer.
pub const TVM_IDENTITY_SIZE: usize = 64;

/// Required alignment of `tsm_info_address` in `COVH.GetTsmInfo`.
pub const TSM_INFO_ALIGN: u64 = 4;

/// Returns `true` if `value` is a multiple of `align`. `align` must be a
/// non-zero power of two.
pub const fn is_aligned(value: u64, align: u64) -> bool {
    align != 0 && (align & (align - 1)) == 0 && (value & (align - 1)) == 0
}

macro_rules! define_address {
    ($(#[$docs:meta])* $name:ident) => {
        $(#[$docs])*
        #[repr(transparent)]
        #[derive(Copy, Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name(u64);

        impl $name {
            /// Creates an address from a raw physical address.
            pub const fn new(value: u64) -> Self {
                Self(value)
            }

            /// Returns the raw physical address.
            pub const fn get(self) -> u64 {
                self.0
            }

            /// Returns `true` if the address is aligned to `align` bytes.
            pub const fn is_aligned(self, align: u64) -> bool {
                is_aligned(self.0, align)
            }

            /// Adds `offset`, returning `None` on overflow.
            pub const fn checked_add(self, offset: u64) -> Option<Self> {
                match self.0.checked_add(offset) {
                    Some(value) => Some(Self(value)),
                    None => None,
                }
            }
        }

        impl FromArg for $name {
            fn from_arg(arg: u64) -> Result<Self> {
                Ok(Self(arg))
            }
        }

        impl IntoArg for $name {
            fn into_arg(self) -> u64 {
                self.0
            }
        }
    };
}

define_address!(
    /// A non-confidential host physical address. The host is untrusted, so
    /// the TSM must check the address against the platform memory map before
    /// dereferencing it.
    HostPhysAddr
);

define_address!(
    /// A guest physical address (GPA) inside a TVM.
    GuestPhysAddr
);

define_address!(
    /// A physical address of confidential memory.
    ConfidentialPhysAddr
);

/// An opaque TVM handle returned by `COVH.CreateTvm` / `COVH.PromoteToTvm`.
/// Implementations usually pack a slot index and a generation counter to
/// reject stale handles.
#[repr(transparent)]
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TsmHandle(u64);

impl TsmHandle {
    /// Creates a handle from its wire value.
    pub const fn new(value: u64) -> Self {
        Self(value)
    }

    /// Returns the wire value.
    pub const fn get(self) -> u64 {
        self.0
    }
}

impl FromArg for TsmHandle {
    fn from_arg(arg: u64) -> Result<Self> {
        Ok(Self(arg))
    }
}

impl IntoArg for TsmHandle {
    fn into_arg(self) -> u64 {
        self.0
    }
}

/// A virtual CPU identifier inside a TVM.
#[repr(transparent)]
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct VcpuId(u64);

impl VcpuId {
    /// Creates a vCPU ID from its wire value.
    pub const fn new(value: u64) -> Self {
        Self(value)
    }

    /// Returns the wire value.
    pub const fn get(self) -> u64 {
        self.0
    }
}

impl FromArg for VcpuId {
    fn from_arg(arg: u64) -> Result<Self> {
        Ok(Self(arg))
    }
}

impl IntoArg for VcpuId {
    fn into_arg(self) -> u64 {
        self.0
    }
}

/// An external interrupt identity.
#[repr(transparent)]
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct InterruptId(u64);

impl InterruptId {
    /// Wildcard matching all external interrupts.
    pub const ALL: Self = Self(u64::MAX);

    /// Creates an interrupt ID from its wire value.
    pub const fn new(value: u64) -> Self {
        Self(value)
    }

    /// Returns the wire value.
    pub const fn get(self) -> u64 {
        self.0
    }
}

impl FromArg for InterruptId {
    fn from_arg(arg: u64) -> Result<Self> {
        Ok(Self(arg))
    }
}

impl IntoArg for InterruptId {
    fn into_arg(self) -> u64 {
        self.0
    }
}

/// Page sizes accepted by the COVH page-management calls.
#[repr(u64)]
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Hash)]
pub enum TsmPageType {
    /// 4 KiB.
    #[default]
    Page4k = 0,
    /// 2 MiB.
    Page2M = 1,
    /// 1 GiB.
    Page1G = 2,
    /// 512 GiB.
    Page512G = 3,
}

impl TsmPageType {
    /// Decodes a raw `tsm_page_type`, or `None` if the value is reserved.
    pub const fn from_raw(value: u64) -> Option<Self> {
        match value {
            0 => Some(Self::Page4k),
            1 => Some(Self::Page2M),
            2 => Some(Self::Page1G),
            3 => Some(Self::Page512G),
            _ => None,
        }
    }

    /// Returns the size of this page in bytes.
    pub const fn size_bytes(self) -> u64 {
        match self {
            Self::Page4k => PAGE_SIZE_4K,
            Self::Page2M => 2 * 1024 * 1024,
            Self::Page1G => 1024 * 1024 * 1024,
            Self::Page512G => 512 * 1024 * 1024 * 1024,
        }
    }
}

impl TryFrom<u64> for TsmPageType {
    type Error = Error;

    fn try_from(value: u64) -> Result<Self> {
        match Self::from_raw(value) {
            Some(page_type) => Ok(page_type),
            None => Err(Error::InvalidParam),
        }
    }
}

impl IntoArg for TsmPageType {
    fn into_arg(self) -> u64 {
        self as u64
    }
}

/// The current state of a TSM.
#[repr(u32)]
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Hash)]
pub enum TsmState {
    /// The TSM has not been loaded on this platform.
    #[default]
    NotLoaded = 0,
    /// The TSM has been loaded, but has not yet been initialized.
    Loaded = 1,
    /// The TSM is initialized and ready to accept ECALLs.
    Ready = 2,
}

impl TryFrom<u32> for TsmState {
    type Error = Error;

    fn try_from(value: u32) -> Result<Self> {
        match value {
            0 => Ok(Self::NotLoaded),
            1 => Ok(Self::Loaded),
            2 => Ok(Self::Ready),
            _ => Err(Error::InvalidParam),
        }
    }
}

/// Bitmap of optional TSM capabilities (`COVE_TSM_CAP_*` in CoVE v0.7).
/// Unknown bits stay intact so capabilities from a newer peer survive a round
/// trip back to the host.
#[repr(transparent)]
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct TsmCapabilities(u64);

impl TsmCapabilities {
    /// No capabilities.
    pub const NONE: Self = Self(0);

    /// Creation-mode selector (`S:829-833`): `1` selects single-step
    /// creation (`PromoteToTvm`), `0` multi-step creation.
    pub const PROMOTE_TVM: Self = Self(1 << 0);

    /// Local attestation is supported.
    pub const ATTESTATION_LOCAL: Self = Self(1 << 1);

    /// Remote attestation is supported.
    pub const ATTESTATION_REMOTE: Self = Self(1 << 2);

    /// AIA interrupt virtualization is supported.
    pub const AIA: Self = Self(1 << 3);

    /// MRIF is supported.
    pub const MRIF: Self = Self(1 << 4);

    /// Dynamic memory allocation for TVMs is supported.
    pub const MEMORY_ALLOCATION: Self = Self(1 << 5);

    /// All capabilities known to this build.
    pub const ALL: Self = Self(
        Self::PROMOTE_TVM.0
            | Self::ATTESTATION_LOCAL.0
            | Self::ATTESTATION_REMOTE.0
            | Self::AIA.0
            | Self::MRIF.0
            | Self::MEMORY_ALLOCATION.0,
    );

    /// Builds a bitmap from raw bits, preserving unknown bits.
    pub const fn from_bits(bits: u64) -> Self {
        Self(bits)
    }

    /// Returns the raw bits.
    pub const fn bits(self) -> u64 {
        self.0
    }

    /// Returns `true` if every bit in `other` is set.
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    /// Returns `true` if no capability is set.
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }
}

impl core::ops::BitOr for TsmCapabilities {
    type Output = Self;

    fn bitor(self, rhs: Self) -> Self::Output {
        Self(self.0 | rhs.0)
    }
}

impl core::ops::BitOrAssign for TsmCapabilities {
    fn bitor_assign(&mut self, rhs: Self) {
        self.0 |= rhs.0;
    }
}

/// TSM implementation ID 0, used before CoVE assigns one. CoVE v0.7
/// (`S:849-854`) assigns 1 (Salus) and 2 (ACE) and leaves ID 0
/// unassigned; values above 2 are reserved.
pub const TSM_IMPL_UNASSIGNED: u32 = 0;

/// Structure returned by `COVH.GetTsmInfo`. C layout on RV64/LP64 (48 bytes):
///
/// | Offset | Field |
/// |---|---|
/// | 0 | `tsm_state` (`uint32_t`) |
/// | 4 | `tsm_impl_id` |
/// | 8 | `tsm_version` |
/// | 12 | padding |
/// | 16 | `tsm_capabilities` (`uint64_t`) |
/// | 24 | `tvm_state_pages` |
/// | 32 | `tvm_max_vcpus` |
/// | 40 | `tvm_vcpu_state_pages` |
#[repr(C)]
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct TsmInfo {
    /// Current TSM state.
    pub tsm_state: TsmState,
    /// Implementation identifier (see [`TSM_IMPL_UNASSIGNED`]).
    pub tsm_impl_id: u32,
    /// TSM version; encoding is implementation-defined (see
    /// [`TsmInfo::version`]).
    pub tsm_version: u32,
    /// Optional capabilities, as a bitmap.
    pub tsm_capabilities: TsmCapabilities,
    /// Number of 4 KiB pages a TVM needs for global state.
    pub tvm_state_pages: u64,
    /// Maximum number of vCPUs per TVM.
    pub tvm_max_vcpus: u64,
    /// Number of 4 KiB pages a vCPU needs for its state.
    pub tvm_vcpu_state_pages: u64,
}

impl TsmInfo {
    /// Encoded size of this structure.
    pub const SIZE: usize = 48;

    /// Packs `(major << 16) | minor` as an `opentsm` convention; CoVE v0.7
    /// (`S:796-799`) leaves `tsm_version` encoding implementation-defined.
    pub const fn version(major: u16, minor: u16) -> u32 {
        ((major as u32) << 16) | (minor as u32)
    }

    /// Creates an info structure.
    pub const fn new(
        tsm_state: TsmState,
        tsm_impl_id: u32,
        tsm_version: u32,
        tsm_capabilities: TsmCapabilities,
        tvm_state_pages: u64,
        tvm_max_vcpus: u64,
        tvm_vcpu_state_pages: u64,
    ) -> Self {
        Self {
            tsm_state,
            tsm_impl_id,
            tsm_version,
            tsm_capabilities,
            tvm_state_pages,
            tvm_max_vcpus,
            tvm_vcpu_state_pages,
        }
    }

    /// Encodes the structure field by field, zeroing the padding at offset 12.
    pub fn encode(&self) -> [u8; Self::SIZE] {
        let mut out = [0u8; Self::SIZE];
        write_u32(&mut out, 0, self.tsm_state as u32);
        write_u32(&mut out, 4, self.tsm_impl_id);
        write_u32(&mut out, 8, self.tsm_version);
        write_u64(&mut out, 16, self.tsm_capabilities.bits());
        write_u64(&mut out, 24, self.tvm_state_pages);
        write_u64(&mut out, 32, self.tvm_max_vcpus);
        write_u64(&mut out, 40, self.tvm_vcpu_state_pages);
        out
    }

    /// Decodes the structure.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        ensure_len(bytes, Self::SIZE)?;
        Ok(Self {
            tsm_state: TsmState::try_from(read_u32(bytes, 0))?,
            tsm_impl_id: read_u32(bytes, 4),
            tsm_version: read_u32(bytes, 8),
            tsm_capabilities: TsmCapabilities::from_bits(read_u64(bytes, 16)),
            tvm_state_pages: read_u64(bytes, 24),
            tvm_max_vcpus: read_u64(bytes, 32),
            tvm_vcpu_state_pages: read_u64(bytes, 40),
        })
    }
}

impl Wire for TsmInfo {
    const SIZE: usize = 48;

    fn encode_into(&self, out: &mut [u8]) -> Result<()> {
        ensure_len(out, Self::SIZE)?;
        out[..Self::SIZE].copy_from_slice(&self.encode());
        Ok(())
    }

    fn decode_from(bytes: &[u8]) -> Result<Self> {
        Self::decode(bytes)
    }
}

/// Parameters for `COVH.CreateTvm`.
#[repr(C)]
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct TvmCreateParams {
    /// Base physical address of the 16 KiB confidential page directory.
    pub tvm_page_directory_addr: ConfidentialPhysAddr,
    /// Base physical address of the confidential TVM state region.
    pub tvm_state_addr: ConfidentialPhysAddr,
}

impl TvmCreateParams {
    /// Encoded size of this structure.
    pub const SIZE: usize = 16;

    /// Creates the parameter block.
    pub const fn new(
        tvm_page_directory_addr: ConfidentialPhysAddr,
        tvm_state_addr: ConfidentialPhysAddr,
    ) -> Self {
        Self {
            tvm_page_directory_addr,
            tvm_state_addr,
        }
    }

    /// Returns `true` if the page-directory address is 16 KiB aligned.
    pub const fn is_page_directory_aligned(&self) -> bool {
        self.tvm_page_directory_addr
            .is_aligned(TVM_PAGE_DIRECTORY_ALIGN)
    }

    /// Encodes the structure.
    pub fn encode(&self) -> [u8; Self::SIZE] {
        let mut out = [0u8; Self::SIZE];
        write_u64(&mut out, 0, self.tvm_page_directory_addr.get());
        write_u64(&mut out, 8, self.tvm_state_addr.get());
        out
    }

    /// Decodes the structure.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        ensure_len(bytes, Self::SIZE)?;
        Ok(Self {
            tvm_page_directory_addr: ConfidentialPhysAddr::new(read_u64(bytes, 0)),
            tvm_state_addr: ConfidentialPhysAddr::new(read_u64(bytes, 8)),
        })
    }
}

impl Wire for TvmCreateParams {
    const SIZE: usize = 16;

    fn encode_into(&self, out: &mut [u8]) -> Result<()> {
        ensure_len(out, Self::SIZE)?;
        out[..Self::SIZE].copy_from_slice(&self.encode());
        Ok(())
    }

    fn decode_from(bytes: &[u8]) -> Result<Self> {
        Self::decode(bytes)
    }
}

/// Scratch layout used by `COVH.RunTvmVcpu` in NACL shared memory. The host
/// accesses it directly; the TSM only touches registers needed for the exit.
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct TsmShmemScratch {
    /// Guest general-purpose registers `x0`-`x31`.
    pub guest_gprs: [u64; 32],
    // Visible to the layout assertions in `spec` without being public API.
    pub(crate) _reserved: [u64; 224],
}

impl TsmShmemScratch {
    /// Encoded size of this structure (2048 bytes).
    pub const SIZE: usize = 2048;

    /// Number of GPR slots.
    pub const GPR_COUNT: usize = 32;

    /// Creates a zeroed scratch area.
    pub const fn new() -> Self {
        Self {
            guest_gprs: [0; 32],
            _reserved: [0; 224],
        }
    }

    /// Reads a GPR, or `None` if `reg >= 32`.
    pub const fn gpr(&self, reg: usize) -> Option<u64> {
        if reg < Self::GPR_COUNT {
            Some(self.guest_gprs[reg])
        } else {
            None
        }
    }

    /// Writes a GPR. Returns `false` if `reg >= 32`.
    #[must_use]
    pub const fn set_gpr(&mut self, reg: usize, value: u64) -> bool {
        if reg < Self::GPR_COUNT {
            self.guest_gprs[reg] = value;
            true
        } else {
            false
        }
    }

    /// Encodes the GPR file, zeroing the reserved tail.
    pub fn encode(&self) -> [u8; Self::SIZE] {
        let mut out = [0u8; Self::SIZE];
        for (idx, value) in self.guest_gprs.iter().enumerate() {
            write_u64(&mut out, idx * 8, *value);
        }
        out
    }

    /// Decodes the GPR file, ignoring reserved bytes and encoding them as zero.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        ensure_len(bytes, Self::SIZE)?;
        let mut scratch = Self::new();
        for (idx, slot) in scratch.guest_gprs.iter_mut().enumerate() {
            *slot = read_u64(bytes, idx * 8);
        }
        Ok(scratch)
    }
}

impl Default for TsmShmemScratch {
    fn default() -> Self {
        Self::new()
    }
}

impl Wire for TsmShmemScratch {
    const SIZE: usize = 2048;

    fn encode_into(&self, out: &mut [u8]) -> Result<()> {
        ensure_len(out, Self::SIZE)?;
        out[..Self::SIZE].copy_from_slice(&self.encode());
        Ok(())
    }

    fn decode_from(bytes: &[u8]) -> Result<Self> {
        Self::decode(bytes)
    }
}

const _: () = {
    assert!(size_of::<TsmInfo>() == 48);
    assert!(offset_of!(TsmInfo, tsm_state) == 0);
    assert!(offset_of!(TsmInfo, tsm_impl_id) == 4);
    assert!(offset_of!(TsmInfo, tsm_version) == 8);
    assert!(offset_of!(TsmInfo, tsm_capabilities) == 16);
    assert!(offset_of!(TsmInfo, tvm_state_pages) == 24);
    assert!(offset_of!(TsmInfo, tvm_max_vcpus) == 32);
    assert!(offset_of!(TsmInfo, tvm_vcpu_state_pages) == 40);
};

const _: () = {
    assert!(size_of::<TvmCreateParams>() == 16);
    assert!(offset_of!(TvmCreateParams, tvm_page_directory_addr) == 0);
    assert!(offset_of!(TvmCreateParams, tvm_state_addr) == 8);
};

const _: () = {
    assert!(size_of::<TsmShmemScratch>() == 2048);
    assert!(offset_of!(TsmShmemScratch, guest_gprs) == 0);
    assert!(offset_of!(TsmShmemScratch, _reserved) == 256);
};

// The inherent and trait `SIZE` constants must not drift: `encode_into` slices
// by the trait constant while callers size buffers with the inherent one.
const _: () = assert!(TsmInfo::SIZE == <TsmInfo as Wire>::SIZE);
const _: () = assert!(TvmCreateParams::SIZE == <TvmCreateParams as Wire>::SIZE);
const _: () = assert!(TsmShmemScratch::SIZE == <TsmShmemScratch as Wire>::SIZE);
