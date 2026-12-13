//! Feature-gate reachability checks for optional extensions and COVG FIDs.

#[cfg(any(feature = "covh-multistep", feature = "covh-promote"))]
use opentsm::abi::TVM_IDENTITY_SIZE;
#[cfg(any(
    feature = "covh-multistep",
    feature = "covh-demand-paging",
    feature = "covh-shared"
))]
use opentsm::abi::TsmPageType;
#[cfg(feature = "covi")]
use opentsm::abi::TvmAiaParams;
#[cfg(feature = "covh-multistep")]
use opentsm::abi::TvmCreateParams;
#[cfg(feature = "covi")]
use opentsm::abi::covi;
use opentsm::abi::{
    ConfidentialPhysAddr, EXT_COVG, EXT_COVH, EXT_COVI, Error, GuestPhysAddr, HostPhysAddr, Result,
    SbiRet, TsmCapabilities, TsmHandle, TsmInfo, TsmState, VcpuId, covg, covh,
};
use opentsm::{
    CoveGuest, CoveHost, DispatchOutcome, GuestAction, GuestContext, GuestOutcome, HostMemory,
    Platform, Tsm, handle_ecall, handle_host_ecall,
};

#[derive(Default)]
struct GatePlatform {
    host_reads: usize,
}

impl HostMemory for GatePlatform {
    fn read_host(&mut self, _addr: HostPhysAddr, _dst: &mut [u8]) -> Result<()> {
        self.host_reads += 1;
        Err(Error::InvalidAddress)
    }

    fn write_host(&mut self, _addr: HostPhysAddr, _src: &[u8]) -> Result<()> {
        Err(Error::InvalidAddress)
    }
}

impl Platform for GatePlatform {
    type Memory = Self;

    fn memory(&mut self) -> &mut Self::Memory {
        self
    }
}

#[derive(Default)]
struct GateTsm {
    platform: GatePlatform,
    vendor_calls: u32,
    covi_calls: u32,
    attestation_calls: u32,
    covh_calls: u32,
    core_calls: u32,
    shared_guest_calls: u32,
}

impl GateTsm {
    fn new() -> Self {
        Self::default()
    }

    fn context() -> GuestContext {
        GuestContext {
            tvm: TsmHandle::new(1),
            vcpu: VcpuId::new(0),
        }
    }
}

impl Tsm for GateTsm {
    type Platform = GatePlatform;

    fn info(&self) -> TsmInfo {
        TsmInfo::new(
            TsmState::Ready,
            0,
            TsmInfo::version(0, 1),
            TsmCapabilities::NONE,
            1,
            8,
            1,
        )
    }

    fn platform(&mut self) -> &mut Self::Platform {
        &mut self.platform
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

impl CoveHost for GateTsm {
    fn destroy_tvm(&mut self, _tvm: TsmHandle) -> Result<()> {
        self.core_calls += 1;
        Ok(())
    }

    fn create_tvm_vcpu(
        &mut self,
        _tvm: TsmHandle,
        _vcpu: VcpuId,
        _state: ConfidentialPhysAddr,
    ) -> Result<()> {
        self.core_calls += 1;
        Ok(())
    }

    fn run_tvm_vcpu(&mut self, _tvm: TsmHandle, _vcpu: VcpuId) -> Result<u64> {
        self.core_calls += 1;
        Ok(0)
    }

    #[cfg(feature = "covh-dynamic")]
    fn convert_pages(&mut self, _base: HostPhysAddr, _num_pages: u64) -> Result<()> {
        self.covh_calls += 1;
        Ok(())
    }

    #[cfg(feature = "covh-dynamic")]
    fn reclaim_pages(&mut self, _base: ConfidentialPhysAddr, _num_pages: u64) -> Result<()> {
        self.covh_calls += 1;
        Ok(())
    }

    #[cfg(feature = "covh-dynamic")]
    fn initiate_global_fence(&mut self) -> Result<()> {
        self.covh_calls += 1;
        Ok(())
    }

    #[cfg(feature = "covh-dynamic")]
    fn local_fence(&mut self) -> Result<()> {
        self.covh_calls += 1;
        Ok(())
    }

    #[cfg(feature = "covh-multistep")]
    fn create_tvm(&mut self, _params: TvmCreateParams) -> Result<TsmHandle> {
        self.covh_calls += 1;
        Ok(TsmHandle::new(0x1000))
    }

    #[cfg(feature = "covh-multistep")]
    fn finalize_tvm(
        &mut self,
        _tvm: TsmHandle,
        _entry_sepc: u64,
        _entry_arg: u64,
        _identity: Option<&[u8; TVM_IDENTITY_SIZE]>,
    ) -> Result<()> {
        self.covh_calls += 1;
        Ok(())
    }

    #[cfg(feature = "covh-multistep")]
    fn add_tvm_memory_region(
        &mut self,
        _tvm: TsmHandle,
        _gpa: GuestPhysAddr,
        _len: u64,
    ) -> Result<()> {
        self.covh_calls += 1;
        Ok(())
    }

    #[cfg(feature = "covh-multistep")]
    fn add_tvm_measured_pages(
        &mut self,
        _tvm: TsmHandle,
        _source: HostPhysAddr,
        _dest: ConfidentialPhysAddr,
        _page_type: TsmPageType,
        _num_pages: u64,
        _gpa: GuestPhysAddr,
    ) -> Result<()> {
        self.covh_calls += 1;
        Ok(())
    }

    #[cfg(feature = "covh-promote")]
    fn promote_to_tvm(
        &mut self,
        _fdt_addr: GuestPhysAddr,
        _tap_addr: GuestPhysAddr,
        _entry_sepc: u64,
        _identity: Option<&[u8; TVM_IDENTITY_SIZE]>,
    ) -> Result<TsmHandle> {
        self.covh_calls += 1;
        Ok(TsmHandle::new(0x2000))
    }

    #[cfg(feature = "covh-demand-paging")]
    fn add_tvm_page_table_pages(
        &mut self,
        _tvm: TsmHandle,
        _base: ConfidentialPhysAddr,
        _num_pages: u64,
    ) -> Result<()> {
        self.covh_calls += 1;
        Ok(())
    }

    #[cfg(feature = "covh-demand-paging")]
    fn add_tvm_zero_pages(
        &mut self,
        _tvm: TsmHandle,
        _base: ConfidentialPhysAddr,
        _page_type: TsmPageType,
        _num_pages: u64,
        _gpa: GuestPhysAddr,
    ) -> Result<()> {
        self.covh_calls += 1;
        Ok(())
    }

    #[cfg(feature = "covh-demand-paging")]
    fn initiate_tvm_fence(&mut self, _tvm: TsmHandle) -> Result<()> {
        self.covh_calls += 1;
        Ok(())
    }

    #[cfg(feature = "covh-demand-paging")]
    fn tvm_invalidate_pages(
        &mut self,
        _tvm: TsmHandle,
        _gpa: GuestPhysAddr,
        _len: u64,
    ) -> Result<()> {
        self.covh_calls += 1;
        Ok(())
    }

    #[cfg(feature = "covh-demand-paging")]
    fn tvm_validate_pages(
        &mut self,
        _tvm: TsmHandle,
        _gpa: GuestPhysAddr,
        _len: u64,
    ) -> Result<()> {
        self.covh_calls += 1;
        Ok(())
    }

    #[cfg(feature = "covh-demand-paging")]
    fn tvm_remove_pages(&mut self, _tvm: TsmHandle, _gpa: GuestPhysAddr, _len: u64) -> Result<()> {
        self.covh_calls += 1;
        Ok(())
    }

    #[cfg(feature = "covh-shared")]
    fn add_tvm_shared_pages(
        &mut self,
        _tvm: TsmHandle,
        _base: HostPhysAddr,
        _page_type: TsmPageType,
        _num_pages: u64,
        _gpa: GuestPhysAddr,
    ) -> Result<()> {
        self.covh_calls += 1;
        Ok(())
    }
}

impl CoveGuest for GateTsm {
    fn add_mmio_region(
        &mut self,
        _ctx: GuestContext,
        _gpa: GuestPhysAddr,
        _len: u64,
    ) -> Result<GuestOutcome> {
        Ok(GuestOutcome::forward())
    }

    #[cfg(feature = "covh-shared")]
    fn share_memory_region(
        &mut self,
        _ctx: GuestContext,
        _gpa: GuestPhysAddr,
        _len: u64,
    ) -> Result<GuestOutcome> {
        self.shared_guest_calls += 1;
        Ok(GuestOutcome::forward())
    }

    #[cfg(feature = "covh-shared")]
    fn unshare_memory_region(
        &mut self,
        _ctx: GuestContext,
        _gpa: GuestPhysAddr,
        _len: u64,
    ) -> Result<GuestOutcome> {
        self.shared_guest_calls += 1;
        Ok(GuestOutcome::forward())
    }

    #[cfg(feature = "measurement")]
    fn get_attestation_capabilities(
        &mut self,
        _ctx: GuestContext,
        _gpa: GuestPhysAddr,
        _size: u64,
    ) -> Result<GuestOutcome> {
        self.attestation_calls += 1;
        Ok(GuestOutcome::resume(48))
    }

    #[cfg(feature = "attestation-remote")]
    fn get_evidence(
        &mut self,
        _ctx: GuestContext,
        _pub_key: GuestPhysAddr,
        _pub_key_size: u64,
        _challenge: GuestPhysAddr,
        _format: u64,
        _cert_out: GuestPhysAddr,
        _cert_size: u64,
    ) -> Result<GuestOutcome> {
        self.attestation_calls += 1;
        Ok(GuestOutcome::resume(128))
    }

    #[cfg(feature = "attestation-local")]
    fn retrieve_secret(
        &mut self,
        _ctx: GuestContext,
        _buf: GuestPhysAddr,
        _size: u64,
    ) -> Result<GuestOutcome> {
        self.attestation_calls += 1;
        Ok(GuestOutcome::resume(32))
    }
}

#[cfg(feature = "covi")]
impl opentsm::CoveInterrupt for GateTsm {
    fn init_tvm_aia(&mut self, _tvm: TsmHandle, _params: TvmAiaParams) -> Result<()> {
        self.covi_calls += 1;
        Ok(())
    }

    fn convert_aia_imsic(&mut self, _imsic_page: HostPhysAddr) -> Result<()> {
        self.covi_calls += 1;
        Ok(())
    }
}

#[cfg(not(feature = "covi"))]
#[test]
fn test_covi_disabled_needs_no_trait_no_host_reads() {
    // GateTsm implements Tsm + CoveHost + CoveGuest only (no CoveInterrupt).
    let mut tsm = GateTsm::new();
    let args = [1, u64::MAX, 32, 0, 0, 0];

    let host_ret = handle_host_ecall(&mut tsm, EXT_COVI, 0, args);
    assert_eq!(host_ret.error(), Some(Error::NotSupported));

    let outcome = handle_ecall(&mut tsm, EXT_COVI, 0, args, None);
    assert_eq!(outcome.ret().error(), Some(Error::NotSupported));
    assert_eq!(outcome.guest_action(), None);
    // InitTvmAia is gated out before `read_wire`, so host memory is untouched.
    assert_eq!(tsm.platform.host_reads, 0);
    assert_eq!(tsm.covi_calls, 0);
    // Host vendor hooks run uniformly before standard decoding.
    assert_eq!(tsm.vendor_calls, 2);

    let host = handle_ecall(
        &mut tsm,
        EXT_COVH,
        covh::DESTROY_TVM,
        [1, 0, 0, 0, 0, 0],
        None,
    );
    assert!(matches!(host, DispatchOutcome::Host(ret) if ret.is_success()));
    assert_eq!(host.guest_action(), None);

    let guest = handle_ecall(
        &mut tsm,
        EXT_COVG,
        covg::ADD_MMIO_REGION,
        [0x8000_0000, 0x1000, 0, 0, 0, 0],
        Some(GateTsm::context()),
    );
    assert!(guest.ret().is_success());
    assert_eq!(guest.guest_action(), Some(GuestAction::ForwardToHost));
}

#[cfg(feature = "covi")]
#[test]
fn test_covi_enabled_reaches_handler() {
    let mut tsm = GateTsm::new();
    let outcome = handle_ecall(
        &mut tsm,
        EXT_COVI,
        covi::CONVERT_AIA_IMSIC,
        [0x1000_0000, 0, 0, 0, 0, 0],
        None,
    );
    assert!(matches!(outcome, DispatchOutcome::Host(ret) if ret.is_success()));
    assert_eq!(outcome.guest_action(), None);
    assert_eq!(tsm.covi_calls, 1);
    assert_eq!(tsm.vendor_calls, 1);
}

#[cfg(any(
    not(feature = "measurement"),
    not(feature = "attestation-local"),
    not(feature = "attestation-remote"),
    not(feature = "covh-shared")
))]
fn assert_guest_not_supported(policies: &[opentsm::DispatchPolicy], fids: &[u64]) {
    for policy in policies {
        for &fid in fids {
            let mut tsm = GateTsm::new();
            let outcome = opentsm::handle_ecall_with_policy(
                &mut tsm,
                EXT_COVG,
                fid,
                [0x8000_0001, 64, 0x8000_1000, 0, 0x8000_2000, 64],
                Some(GateTsm::context()),
                policy,
            );
            assert_eq!(outcome.ret().error(), Some(Error::NotSupported));
            assert_eq!(outcome.guest_action(), Some(GuestAction::Resume));
            assert_eq!(tsm.attestation_calls, 0);
            assert_eq!(tsm.shared_guest_calls, 0);
        }
    }
}

#[cfg(not(feature = "measurement"))]
#[test]
fn test_measurement_disabled_not_supported() {
    assert_guest_not_supported(
        &[
            opentsm::DispatchPolicy::PERMISSIVE,
            opentsm::DispatchPolicy::STRICT_DM1,
            opentsm::DispatchPolicy::CLAMP_DM1,
        ],
        &[
            covg::GET_ATTESTATION_CAPABILITIES,
            covg::EXTEND_MEASUREMENT,
            covg::READ_MEASUREMENT,
        ],
    );
}

#[cfg(not(feature = "attestation-local"))]
fn assert_local_attestation_not_supported() {
    assert_guest_not_supported(
        &[
            opentsm::DispatchPolicy::PERMISSIVE,
            opentsm::DispatchPolicy::STRICT_DM1,
            opentsm::DispatchPolicy::CLAMP_DM1,
        ],
        &[covg::RETRIEVE_SECRET],
    );
}

#[cfg(not(feature = "attestation-local"))]
#[test]
fn test_local_attestation_disabled_not_supported() {
    assert_local_attestation_not_supported();
}

#[cfg(all(feature = "dm1", not(feature = "attestation-local")))]
#[test]
fn test_dm1_remote_attestation_without_local_secret() {
    let caps = opentsm::compiled_capabilities();
    assert!(caps.contains(TsmCapabilities::ATTESTATION_REMOTE));
    assert!(!caps.contains(TsmCapabilities::ATTESTATION_LOCAL));
    assert_local_attestation_not_supported();
}

#[cfg(not(feature = "attestation-remote"))]
#[test]
fn test_remote_attestation_disabled_not_supported() {
    assert_guest_not_supported(
        &[
            opentsm::DispatchPolicy::PERMISSIVE,
            opentsm::DispatchPolicy::STRICT_DM1,
            opentsm::DispatchPolicy::CLAMP_DM1,
        ],
        &[covg::GET_EVIDENCE],
    );
}

#[cfg(feature = "measurement")]
#[test]
fn test_measurement_enabled_reaches_handler() {
    let mut tsm = GateTsm::new();
    let outcome = handle_ecall(
        &mut tsm,
        EXT_COVG,
        covg::GET_ATTESTATION_CAPABILITIES,
        [0x8000_0000, 4096, 0, 0, 0, 0],
        Some(GateTsm::context()),
    );
    assert!(outcome.ret().is_success());
    assert_eq!(outcome.ret().value, 48);
    assert_eq!(outcome.guest_action(), Some(GuestAction::Resume));
    assert_eq!(tsm.attestation_calls, 1);
}

#[cfg(feature = "attestation-local")]
#[test]
fn test_local_attestation_enabled_reaches_handler() {
    let mut tsm = GateTsm::new();
    let secret = handle_ecall(
        &mut tsm,
        EXT_COVG,
        covg::RETRIEVE_SECRET,
        [0x8000_0000, 64, 0, 0, 0, 0],
        Some(GateTsm::context()),
    );
    assert!(secret.ret().is_success());
    assert_eq!(secret.ret().value, 32);
    assert_eq!(tsm.attestation_calls, 1);
    assert_eq!(tsm.covi_calls, 0);
    assert_eq!(tsm.vendor_calls, 1);
}

#[cfg(feature = "attestation-remote")]
#[test]
fn test_remote_attestation_enabled_reaches_handlers() {
    let mut tsm = GateTsm::new();
    let outcome = handle_ecall(
        &mut tsm,
        EXT_COVG,
        covg::GET_EVIDENCE,
        [0x8000_0000, 64, 0x8000_1000, 0, 0x8000_2000, 64],
        Some(GateTsm::context()),
    );
    assert!(outcome.ret().is_success());
    assert_eq!(outcome.guest_action(), Some(GuestAction::Resume));
    assert_eq!(tsm.attestation_calls, 1);
}

#[cfg(any(
    not(feature = "covh-dynamic"),
    not(feature = "covh-multistep"),
    not(feature = "covh-promote"),
    not(feature = "covh-demand-paging"),
    not(feature = "covh-shared")
))]
fn all_policies() -> [opentsm::DispatchPolicy; 3] {
    [
        opentsm::DispatchPolicy::PERMISSIVE,
        opentsm::DispatchPolicy::STRICT_DM1,
        opentsm::DispatchPolicy::CLAMP_DM1,
    ]
}

// Probe a disabled COVH FID with misaligned or wrapping addresses and assert it
// returns NotSupported without touching host memory or any handler.
#[cfg(any(
    not(feature = "covh-dynamic"),
    not(feature = "covh-multistep"),
    not(feature = "covh-promote"),
    not(feature = "covh-demand-paging"),
    not(feature = "covh-shared")
))]
fn assert_covh_fails_closed(fids: &[u64], args: [u64; 6]) {
    for policy in all_policies() {
        for &fid in fids {
            let mut tsm = GateTsm::new();
            let outcome =
                opentsm::handle_ecall_with_policy(&mut tsm, EXT_COVH, fid, args, None, &policy);
            assert_eq!(outcome.ret().error(), Some(Error::NotSupported));
            assert_eq!(tsm.platform.host_reads, 0, "FID {fid} read host memory");
            assert_eq!(tsm.covh_calls, 0, "FID {fid} reached a handler");
            assert_eq!(tsm.core_calls, 0);
        }
    }
}

#[cfg(any(
    feature = "covh-dynamic",
    feature = "covh-multistep",
    feature = "covh-promote",
    feature = "covh-demand-paging",
    feature = "covh-shared"
))]
fn assert_covh_routes(fids: &[u64], args: [u64; 6]) {
    let mut tsm = GateTsm::new();
    for &fid in fids {
        let outcome = handle_ecall(&mut tsm, EXT_COVH, fid, args, None);
        assert!(outcome.ret().is_success(), "FID {fid}: {:?}", outcome.ret());
        assert_eq!(outcome.guest_action(), None);
    }
    assert_eq!(tsm.covh_calls, fids.len() as u32);
    assert_eq!(tsm.vendor_calls, fids.len() as u32);
}

#[test]
fn test_compiled_capabilities_match_enabled_features() {
    let caps = opentsm::compiled_capabilities();
    assert_eq!(
        caps.contains(TsmCapabilities::PROMOTE_TVM),
        cfg!(feature = "covh-promote")
    );
    assert_eq!(
        caps.contains(TsmCapabilities::ATTESTATION_LOCAL),
        cfg!(feature = "attestation-local")
    );
    assert_eq!(
        caps.contains(TsmCapabilities::ATTESTATION_REMOTE),
        cfg!(feature = "attestation-remote")
    );
    assert_eq!(caps.contains(TsmCapabilities::AIA), cfg!(feature = "covi"));
    assert!(!caps.contains(TsmCapabilities::MRIF));
    assert_eq!(
        caps.contains(TsmCapabilities::MEMORY_ALLOCATION),
        cfg!(any(
            feature = "covh-dynamic",
            feature = "covh-demand-paging"
        ))
    );
}

#[test]
fn test_always_on_covh_fids_route_in_every_profile() {
    let mut tsm = GateTsm::new();
    for (fid, args) in [
        (covh::DESTROY_TVM, [1, 0, 0, 0, 0, 0]),
        (covh::CREATE_TVM_VCPU, [1, 0, 0x4000_0000, 0, 0, 0]),
        (covh::RUN_TVM_VCPU, [1, 0, 0, 0, 0, 0]),
    ] {
        let ret = handle_host_ecall(&mut tsm, EXT_COVH, fid, args);
        assert!(ret.is_success(), "FID {fid}: {ret:?}");
    }
    assert_eq!(tsm.core_calls, 3);

    // GetTsmInfo has a complete default implementation over HostMemory.
    let info_ret = handle_host_ecall(
        &mut tsm,
        EXT_COVH,
        covh::GET_TSM_INFO,
        [0x1000_0000, 48, 0, 0, 0, 0],
    );
    // GatePlatform::write_host fails closed with InvalidAddress, proving routing.
    assert_eq!(info_ret.error(), Some(Error::InvalidAddress));
}

#[cfg(not(feature = "covh-dynamic"))]
#[test]
fn test_covh_dynamic_disabled_no_host_reads() {
    assert_covh_fails_closed(
        &[
            covh::CONVERT_PAGES,
            covh::RECLAIM_PAGES,
            covh::GLOBAL_FENCE,
            covh::LOCAL_FENCE,
        ],
        [0x1000_0001, 4, 0, 0, 0, 0],
    );
}

#[cfg(feature = "covh-dynamic")]
#[test]
fn test_covh_dynamic_enabled_routes() {
    assert_covh_routes(
        &[
            covh::CONVERT_PAGES,
            covh::RECLAIM_PAGES,
            covh::GLOBAL_FENCE,
            covh::LOCAL_FENCE,
        ],
        [0x1000_0000, 4, 0, 0, 0, 0],
    );
}

#[cfg(not(feature = "covh-multistep"))]
#[test]
fn test_covh_multistep_disabled_no_host_reads() {
    // CreateTvm (params ptr + len) and FinalizeTvm (aligned identity ptr)
    // must fail before `read_wire` / `read_identity` touch host memory.
    assert_covh_fails_closed(&[covh::CREATE_TVM], [u64::MAX, 1024, 0, 0, 0, 0]);
    assert_covh_fails_closed(
        &[covh::FINALIZE_TVM],
        [1, 0x1000, 0x2000, 0x1000_0041, 0, 0],
    );
    assert_covh_fails_closed(
        &[covh::ADD_TVM_MEMORY_REGION, covh::ADD_TVM_MEASURED_PAGES],
        [1, 0x1000_0001, 0x4000_0000, 0, 4, 0x8000_0000],
    );
}

#[cfg(feature = "covh-multistep")]
#[test]
fn test_covh_multistep_enabled_routes() {
    let mut tsm = GateTsm::new();
    // CreateTvm reads the parameter block via `read_wire`; GatePlatform
    // counts the read and returns InvalidAddress.
    let ret = handle_host_ecall(
        &mut tsm,
        EXT_COVH,
        covh::CREATE_TVM,
        [0x1000_0000, 1024, 0, 0, 0, 0],
    );
    assert_eq!(ret.error(), Some(Error::InvalidAddress));
    assert_eq!(tsm.platform.host_reads, 1);
    assert_eq!(tsm.covh_calls, 0);

    // FinalizeTvm with a null identity pointer skips the host read.
    assert_covh_routes(
        &[
            covh::FINALIZE_TVM,
            covh::ADD_TVM_MEMORY_REGION,
            covh::ADD_TVM_MEASURED_PAGES,
        ],
        [1, 0x1000_0000, 0x2000, 0, 4, 0x8000_0000],
    );
}

#[cfg(not(feature = "covh-promote"))]
#[test]
fn test_covh_promote_disabled_no_host_reads() {
    assert_covh_fails_closed(
        &[covh::PROMOTE_TO_TVM],
        [0x8000_0001, 0, 0x2000, 0x1000_0040, 0, 0],
    );
}

#[cfg(feature = "covh-promote")]
#[test]
fn test_covh_promote_enabled_routes() {
    assert_covh_routes(&[covh::PROMOTE_TO_TVM], [0x8000_0000, 0, 0x2000, 0, 0, 0]);
}

#[cfg(not(feature = "covh-demand-paging"))]
#[test]
fn test_covh_demand_paging_disabled_no_host_reads() {
    assert_covh_fails_closed(
        &[
            covh::ADD_TVM_PAGE_TABLE_PAGES,
            covh::ADD_TVM_ZERO_PAGES,
            covh::TVM_FENCE,
            covh::TVM_INVALIDATE_PAGES,
            covh::TVM_VALIDATE_PAGES,
            covh::TVM_REMOVE_PAGES,
        ],
        [1, u64::MAX, 1, 4, 0x8000_0000, 0],
    );
}

#[cfg(feature = "covh-demand-paging")]
#[test]
fn test_covh_demand_paging_enabled_routes() {
    assert_covh_routes(
        &[
            covh::ADD_TVM_PAGE_TABLE_PAGES,
            covh::ADD_TVM_ZERO_PAGES,
            covh::TVM_FENCE,
            covh::TVM_INVALIDATE_PAGES,
            covh::TVM_VALIDATE_PAGES,
            covh::TVM_REMOVE_PAGES,
        ],
        [1, 0x4000_0000, 0, 4, 0x8000_0000, 0],
    );
}

#[cfg(not(feature = "covh-shared"))]
#[test]
fn test_covh_shared_disabled_no_host_reads() {
    assert_covh_fails_closed(
        &[covh::ADD_TVM_SHARED_PAGES],
        [1, 0x1000_0000, 0, 4, 0x8000_0000, 0],
    );
    assert_guest_not_supported(
        &all_policies(),
        &[covg::SHARE_MEMORY_REGION, covg::UNSHARE_MEMORY_REGION],
    );
}

#[cfg(feature = "covh-shared")]
#[test]
fn test_covh_shared_enabled_routes() {
    assert_covh_routes(
        &[covh::ADD_TVM_SHARED_PAGES],
        [1, 0x1000_0000, 0, 4, 0x8000_0000, 0],
    );
    let mut tsm = GateTsm::new();
    for fid in [covg::SHARE_MEMORY_REGION, covg::UNSHARE_MEMORY_REGION] {
        let outcome = handle_ecall(
            &mut tsm,
            EXT_COVG,
            fid,
            [0x8000_0000, 0x1000, 0, 0, 0, 0],
            Some(GateTsm::context()),
        );
        assert!(outcome.ret().is_success());
        assert_eq!(outcome.guest_action(), Some(GuestAction::ForwardToHost));
    }
    assert_eq!(tsm.shared_guest_calls, 2);
}

#[test]
fn test_minimal_platform_compiles_with_mock() {
    struct MinimalPlatform {
        buf: [u8; 64],
    }
    impl HostMemory for MinimalPlatform {
        fn read_host(&mut self, addr: HostPhysAddr, dst: &mut [u8]) -> Result<()> {
            let start = addr.get() as usize;
            if start
                .checked_add(dst.len())
                .is_none_or(|end| end > self.buf.len())
            {
                return Err(Error::InvalidAddress);
            }
            dst.copy_from_slice(&self.buf[start..start + dst.len()]);
            Ok(())
        }
        fn write_host(&mut self, addr: HostPhysAddr, src: &[u8]) -> Result<()> {
            let start = addr.get() as usize;
            if start
                .checked_add(src.len())
                .is_none_or(|end| end > self.buf.len())
            {
                return Err(Error::InvalidAddress);
            }
            self.buf[start..start + src.len()].copy_from_slice(src);
            Ok(())
        }
    }
    impl Platform for MinimalPlatform {
        type Memory = Self;
        fn memory(&mut self) -> &mut Self::Memory {
            self
        }
    }
    let mut p = MinimalPlatform { buf: [0u8; 64] };
    p.memory()
        .write_host(HostPhysAddr::new(0), &[1, 2, 3])
        .unwrap();
    let mut out = [0u8; 3];
    p.memory()
        .read_host(HostPhysAddr::new(0), &mut out)
        .unwrap();
    assert_eq!(out, [1, 2, 3]);
}
