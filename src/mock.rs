//! Permissive test fixture for dispatcher and conformance tests.
//! `MockTsm` handlers accept any argument without checking TVM state or page
//! ownership; do not copy it as a reference TSM. Platform tests can replace
//! `MockMemory` with real MMIO code.

use crate::abi::{
    Error, GuestPhysAddr, HostPhysAddr, Result, SbiRet, TSM_IMPL_UNASSIGNED, TVM_IDENTITY_SIZE,
    TsmCapabilities, TsmHandle, TsmInfo, TsmState, TvmCreateParams, VcpuId,
};

use crate::platform::{HostMemory, Platform};
#[cfg(feature = "covi")]
use crate::traits::CoveInterrupt;
use crate::traits::{CoveGuest, CoveHost, GuestAction, GuestContext, GuestOutcome, Tsm};

const MOCK_MEMORY_SIZE: usize = 4096;

/// Base of the mock host-physical window.
pub const MOCK_HOST_BASE: u64 = 0x1000_0000;

/// Fixed-size mock of host physical memory.
/// Bad addresses return [`Error::InvalidAddress`] instead of faulting.
pub struct MockMemory {
    host: [u8; MOCK_MEMORY_SIZE],
    host_base: u64,
}

impl MockMemory {
    /// Creates a host memory window at `host_base`.
    pub fn new(host_base: u64) -> Self {
        Self {
            host: [0; MOCK_MEMORY_SIZE],
            host_base,
        }
    }

    /// Copies bytes out of the host window.
    pub fn read_host_bytes(&mut self, addr: HostPhysAddr, dst: &mut [u8]) -> Result<()> {
        let offset = Self::offset(self.host_base, addr.get(), dst.len(), self.host.len())?;
        dst.copy_from_slice(&self.host[offset..offset + dst.len()]);
        Ok(())
    }

    /// Copies bytes into the host window.
    pub fn write_host_bytes(&mut self, addr: HostPhysAddr, src: &[u8]) -> Result<()> {
        let offset = Self::offset(self.host_base, addr.get(), src.len(), self.host.len())?;
        self.host[offset..offset + src.len()].copy_from_slice(src);
        Ok(())
    }

    fn offset(base: u64, addr: u64, len: usize, total: usize) -> Result<usize> {
        let Some(relative) = addr.checked_sub(base) else {
            return Err(Error::InvalidAddress);
        };
        let Ok(relative) = usize::try_from(relative) else {
            return Err(Error::InvalidAddress);
        };
        let Some(end) = relative.checked_add(len) else {
            return Err(Error::InvalidAddress);
        };
        if end > total {
            return Err(Error::InvalidAddress);
        }
        Ok(relative)
    }
}

impl HostMemory for MockMemory {
    fn read_host(&mut self, addr: HostPhysAddr, dst: &mut [u8]) -> Result<()> {
        self.read_host_bytes(addr, dst)
    }

    fn write_host(&mut self, addr: HostPhysAddr, src: &[u8]) -> Result<()> {
        self.write_host_bytes(addr, src)
    }
}

/// Mock platform bundle.
pub struct MockPlatform {
    /// Host physical memory.
    pub host: MockMemory,
}

impl MockPlatform {
    /// Creates a fresh mock platform.
    pub fn new() -> Self {
        Self {
            host: MockMemory::new(MOCK_HOST_BASE),
        }
    }
}

impl Default for MockPlatform {
    fn default() -> Self {
        Self::new()
    }
}

impl Platform for MockPlatform {
    type Memory = MockMemory;

    fn memory(&mut self) -> &mut Self::Memory {
        &mut self.host
    }
}

/// A minimal TSM that records the calls used by the tests.
pub struct MockTsm {
    /// Advertised TSM information.
    pub info: TsmInfo,
    /// Supervisor domain ID the dispatcher accepts.
    pub sdid: u8,
    /// Number of times the dispatcher consulted the vendor hook.
    pub vendor_calls: u32,
    /// Platform services.
    pub platform: MockPlatform,
    /// Last parameter block seen by `CreateTvm`.
    pub last_tvm_create_params: Option<TvmCreateParams>,
    /// Last identity seen by `FinalizeTvm`.
    pub last_identity: Option<[u8; TVM_IDENTITY_SIZE]>,
    /// Last range seen by `ConvertPages`.
    pub last_convert: Option<(HostPhysAddr, u64)>,
    /// Last region seen by `AddMmioRegion`.
    pub last_mmio: Option<(GuestPhysAddr, u64)>,
}

impl MockTsm {
    /// Creates a ready TSM with no optional capabilities.
    pub fn new() -> Self {
        Self::with_capabilities(TsmCapabilities::NONE)
    }

    /// Creates a ready TSM advertising `capabilities` (for capability-probing
    /// and conformance tests).
    pub fn with_capabilities(tsm_capabilities: TsmCapabilities) -> Self {
        Self {
            info: TsmInfo::new(
                TsmState::Ready,
                TSM_IMPL_UNASSIGNED,
                TsmInfo::version(0, 1),
                tsm_capabilities,
                1,
                8,
                1,
            ),
            sdid: 0,
            vendor_calls: 0,
            platform: MockPlatform::new(),
            last_tvm_create_params: None,
            last_identity: None,
            last_convert: None,
            last_mmio: None,
        }
    }
}

impl Default for MockTsm {
    fn default() -> Self {
        Self::new()
    }
}

impl Tsm for MockTsm {
    type Platform = MockPlatform;

    fn info(&self) -> TsmInfo {
        self.info
    }

    fn platform(&mut self) -> &mut Self::Platform {
        &mut self.platform
    }

    fn sdid(&self) -> u8 {
        self.sdid
    }

    fn vendor_call(&mut self, _eid: u64, _a6: u64, _args: [u64; 6]) -> Option<SbiRet> {
        self.vendor_calls += 1;
        None
    }

    fn vendor_guest_call(
        &mut self,
        _context: GuestContext,
        _eid: u64,
        _a6: u64,
        _args: [u64; 6],
    ) -> Option<(SbiRet, GuestAction)> {
        self.vendor_calls += 1;
        None
    }
}

impl CoveHost for MockTsm {
    #[cfg(feature = "covh-dynamic")]
    fn convert_pages(&mut self, base: HostPhysAddr, num_pages: u64) -> Result<()> {
        self.last_convert = Some((base, num_pages));
        Ok(())
    }

    #[cfg(feature = "covh-multistep")]
    fn create_tvm(&mut self, params: TvmCreateParams) -> Result<TsmHandle> {
        self.last_tvm_create_params = Some(params);
        Ok(TsmHandle::new(0x1000))
    }

    #[cfg(feature = "covh-multistep")]
    fn finalize_tvm(
        &mut self,
        _tvm: TsmHandle,
        _entry_sepc: u64,
        _entry_arg: u64,
        identity: Option<&[u8; TVM_IDENTITY_SIZE]>,
    ) -> Result<()> {
        self.last_identity = identity.copied();
        Ok(())
    }

    #[cfg(feature = "covh-multistep")]
    fn add_tvm_memory_region(
        &mut self,
        _tvm: TsmHandle,
        _gpa: GuestPhysAddr,
        _len: u64,
    ) -> Result<()> {
        Ok(())
    }

    fn destroy_tvm(&mut self, _tvm: TsmHandle) -> Result<()> {
        Ok(())
    }

    fn run_tvm_vcpu(&mut self, _tvm: TsmHandle, _vcpu: VcpuId) -> Result<u64> {
        Ok(0)
    }
}

impl CoveGuest for MockTsm {
    fn add_mmio_region(
        &mut self,
        _ctx: GuestContext,
        gpa: GuestPhysAddr,
        len: u64,
    ) -> Result<GuestOutcome> {
        self.last_mmio = Some((gpa, len));
        Ok(GuestOutcome::forward())
    }
}

#[cfg(feature = "covi")]
impl CoveInterrupt for MockTsm {}
