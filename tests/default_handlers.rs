//! Default-deny behavior of every `Tsm`, `CoveHost`, `CoveGuest`,
//! and `CoveInterrupt` trait handler.

use opentsm::abi::{
    ConfidentialPhysAddr, EXT_COVG, EXT_COVH, Error, GuestPhysAddr, HostPhysAddr, InterruptId,
    Result, SbiRet, TsmCapabilities, TsmHandle, TsmInfo, TsmPageType, TsmState, TvmAiaParams,
    TvmCreateParams, VcpuId,
};
use opentsm::mock::MockPlatform;
use opentsm::{CoveGuest, CoveHost, CoveInterrupt, GuestContext, Tsm};

struct EmptyTsm {
    platform: MockPlatform,
    info: TsmInfo,
}

impl EmptyTsm {
    fn new() -> Self {
        Self {
            platform: MockPlatform::new(),
            info: TsmInfo::new(TsmState::Ready, 0, 1, TsmCapabilities::ALL, 0, 1, 0),
        }
    }
}

impl Tsm for EmptyTsm {
    type Platform = MockPlatform;

    fn info(&self) -> TsmInfo {
        self.info
    }

    fn platform(&mut self) -> &mut Self::Platform {
        &mut self.platform
    }
}

impl CoveHost for EmptyTsm {}
impl CoveGuest for EmptyTsm {}
impl CoveInterrupt for EmptyTsm {}

#[test]
fn test_default_host_handlers_return_not_supported() {
    let mut tsm = EmptyTsm::new();
    let tvm = TsmHandle::new(0x1000);
    let vcpu = VcpuId::new(0);
    let hpa = HostPhysAddr::new(0x1000_0000);
    let cpa = ConfidentialPhysAddr::new(0x4000_0000);
    let gpa = GuestPhysAddr::new(0x8000_0000);
    let params = TvmCreateParams::new(cpa, cpa);

    let calls: [(&str, Result<()>); 16] = [
        ("convert_pages", tsm.convert_pages(hpa, 1)),
        ("reclaim_pages", tsm.reclaim_pages(cpa, 1)),
        ("initiate_global_fence", tsm.initiate_global_fence()),
        ("local_fence", tsm.local_fence()),
        ("finalize_tvm", tsm.finalize_tvm(tvm, 0, 0, None)),
        ("destroy_tvm", tsm.destroy_tvm(tvm)),
        (
            "add_tvm_memory_region",
            tsm.add_tvm_memory_region(tvm, gpa, 4096),
        ),
        (
            "add_tvm_page_table_pages",
            tsm.add_tvm_page_table_pages(tvm, cpa, 1),
        ),
        (
            "add_tvm_measured_pages",
            tsm.add_tvm_measured_pages(tvm, hpa, cpa, TsmPageType::Page4k, 1, gpa),
        ),
        (
            "add_tvm_zero_pages",
            tsm.add_tvm_zero_pages(tvm, cpa, TsmPageType::Page4k, 1, gpa),
        ),
        (
            "add_tvm_shared_pages",
            tsm.add_tvm_shared_pages(tvm, hpa, TsmPageType::Page4k, 1, gpa),
        ),
        ("create_tvm_vcpu", tsm.create_tvm_vcpu(tvm, vcpu, cpa)),
        ("initiate_tvm_fence", tsm.initiate_tvm_fence(tvm)),
        (
            "tvm_invalidate_pages",
            tsm.tvm_invalidate_pages(tvm, gpa, 4096),
        ),
        ("tvm_validate_pages", tsm.tvm_validate_pages(tvm, gpa, 4096)),
        ("tvm_remove_pages", tsm.tvm_remove_pages(tvm, gpa, 4096)),
    ];
    for (name, result) in calls {
        assert_eq!(result, Err(Error::NotSupported), "{name}");
    }
    assert_eq!(tsm.create_tvm(params), Err(Error::NotSupported));
    assert_eq!(
        tsm.promote_to_tvm(gpa, gpa, 0, None),
        Err(Error::NotSupported)
    );
    assert_eq!(tsm.run_tvm_vcpu(tvm, vcpu), Err(Error::NotSupported));
}

#[test]
fn test_default_guest_handlers_return_not_supported() {
    let mut tsm = EmptyTsm::new();
    let ctx = GuestContext {
        tvm: TsmHandle::new(0x1000),
        vcpu: VcpuId::new(0),
    };
    let gpa = GuestPhysAddr::new(0x8000_0000);

    let calls = [
        tsm.add_mmio_region(ctx, gpa, 4096),
        tsm.remove_mmio_region(ctx, gpa, 4096),
        tsm.share_memory_region(ctx, gpa, 4096),
        tsm.unshare_memory_region(ctx, gpa, 4096),
        tsm.allow_external_interrupt(ctx, InterruptId::new(1)),
        tsm.deny_external_interrupt(ctx, InterruptId::new(1)),
        tsm.get_attestation_capabilities(ctx, gpa, 512),
        tsm.extend_measurement(ctx, gpa, 48, 0),
        tsm.get_evidence(ctx, gpa, 32, gpa, 1, gpa, 4096),
        tsm.retrieve_secret(ctx, gpa, 4096),
        tsm.read_measurement(ctx, gpa, 48, 0),
    ];
    for (fid, result) in calls.into_iter().enumerate() {
        assert_eq!(result, Err(Error::NotSupported), "COVG call {fid}");
    }
    assert_eq!(tsm.vendor_call(EXT_COVH, 0, [0; 6]), None);
    assert_eq!(tsm.vendor_guest_call(ctx, EXT_COVG, 0, [0; 6]), None);
}

#[test]
fn test_default_interrupt_handlers_return_not_supported() {
    let mut tsm = EmptyTsm::new();
    let tvm = TsmHandle::new(0x1000);
    let vcpu = VcpuId::new(0);
    let gpa = GuestPhysAddr::new(0x8000_0000);
    let hpa = HostPhysAddr::new(0x1000_0000);
    let aia = TvmAiaParams::new(gpa, 0, 24, 4, 2, 1);

    let calls = [
        tsm.init_tvm_aia(tvm, aia),
        tsm.set_tvm_aia_cpu_imsic_addr(tvm, vcpu, gpa),
        tsm.convert_aia_imsic(hpa),
        tsm.reclaim_tvm_aia_imsic(hpa),
        tsm.bind_aia_imsic(tvm, vcpu, 1),
        tsm.unbind_aia_imsic_begin(tvm, vcpu),
        tsm.unbind_aia_imsic_end(tvm, vcpu),
        tsm.inject_tvm_cpu(tvm, vcpu, InterruptId::new(1)),
        tsm.rebind_aia_imsic_begin(tvm, vcpu, 1),
        tsm.rebind_aia_imsic_clone(tvm, vcpu),
        tsm.rebind_aia_imsic_end(tvm, vcpu),
    ];
    for (fid, result) in calls.into_iter().enumerate() {
        assert_eq!(result, Err(Error::NotSupported), "COVI FID {fid}");
    }

    assert_eq!(tsm.capabilities(), TsmCapabilities::ALL);
    assert_eq!(tsm.state(), TsmState::Ready);
    assert_eq!(tsm.sdid(), 0);
}

struct HostVendorOnlyTsm {
    inner: EmptyTsm,
    host_calls: usize,
}

impl Tsm for HostVendorOnlyTsm {
    type Platform = MockPlatform;

    fn info(&self) -> TsmInfo {
        self.inner.info()
    }

    fn platform(&mut self) -> &mut Self::Platform {
        self.inner.platform()
    }

    fn vendor_call(&mut self, _eid: u64, _a6: u64, _args: [u64; 6]) -> Option<SbiRet> {
        self.host_calls += 1;
        Some(SbiRet::ok(0))
    }
}

#[test]
fn test_vendor_guest_call_fails_closed_by_default() {
    let mut tsm = HostVendorOnlyTsm {
        inner: EmptyTsm::new(),
        host_calls: 0,
    };
    let ctx = GuestContext {
        tvm: TsmHandle::new(1),
        vcpu: VcpuId::new(0),
    };
    assert_eq!(
        tsm.vendor_guest_call(ctx, EXT_COVG, 0x7000_0000, [0; 6]),
        None
    );
    assert!(tsm.vendor_call(EXT_COVH, 0x7000_0000, [0; 6]).is_some());
    assert_eq!(tsm.host_calls, 1);
}
