//! Dispatcher routing, role isolation, error-policy, and argument-validation
//! tests.

use opentsm::abi::{
    ConfidentialPhysAddr, EXT_COVG, EXT_COVH, EXT_COVI, Error, GuestPhysAddr, HostPhysAddr, Result,
    SbiRet, TVM_IDENTITY_SIZE, TsmCapabilities, TsmHandle, TsmInfo, TsmState, TvmAiaParams,
    TvmCreateParams, VcpuId, covg, covh, covi,
};
use opentsm::mock::{MOCK_HOST_BASE, MockMemory, MockPlatform, MockTsm};
use opentsm::{
    COVG_FORWARD_SPEC_LITERAL, CoveGuest, CoveHost, CoveInterrupt, CovgForwardingPolicy,
    DispatchOutcome, DispatchPolicy, ErrorPolicy, ForwardRule, GuestAction, GuestContext,
    GuestOutcome, HostMemory, Platform, Tsm, handle_ecall, handle_ecall_with_policy,
    handle_guest_ecall, handle_host_ecall, handle_host_ecall_with_policy,
};

const GUEST_BASE: u64 = 0x8000_0000;

/// TSM wrapper that returns configurable errors/actions for policy tests.
struct PolicyTsm {
    inner: MockTsm,
    promote_error: Option<Error>,
    secret_error: Option<Error>,
    share_action: GuestAction,
    evidence_action: GuestAction,
}

impl PolicyTsm {
    fn new() -> Self {
        Self {
            inner: MockTsm::new(),
            promote_error: None,
            secret_error: None,
            share_action: GuestAction::ForwardToHost,
            evidence_action: GuestAction::Resume,
        }
    }
}

impl Tsm for PolicyTsm {
    type Platform = MockPlatform;
    fn info(&self) -> TsmInfo {
        self.inner.info
    }
    fn platform(&mut self) -> &mut MockPlatform {
        &mut self.inner.platform
    }
}

impl CoveHost for PolicyTsm {
    fn promote_to_tvm(
        &mut self,
        _fdt: GuestPhysAddr,
        _tap: GuestPhysAddr,
        _sepc: u64,
        _identity: Option<&[u8; TVM_IDENTITY_SIZE]>,
    ) -> Result<TsmHandle> {
        match self.promote_error {
            Some(e) => Err(e),
            None => Err(Error::NotSupported),
        }
    }
}

impl CoveInterrupt for PolicyTsm {}

impl CoveGuest for PolicyTsm {
    fn share_memory_region(
        &mut self,
        _ctx: GuestContext,
        _gpa: GuestPhysAddr,
        _len: u64,
    ) -> Result<GuestOutcome> {
        Ok(GuestOutcome::new(0, self.share_action))
    }

    fn retrieve_secret(
        &mut self,
        _ctx: GuestContext,
        _buf: GuestPhysAddr,
        _size: u64,
    ) -> Result<GuestOutcome> {
        match self.secret_error {
            Some(e) => Err(e),
            None => Err(Error::NotSupported),
        }
    }

    fn get_evidence(
        &mut self,
        _ctx: GuestContext,
        _pk: GuestPhysAddr,
        _pk_len: u64,
        _ch: GuestPhysAddr,
        _fmt: u64,
        _out: GuestPhysAddr,
        _out_len: u64,
    ) -> Result<GuestOutcome> {
        Ok(GuestOutcome::new(128, self.evidence_action))
    }
}

/// TSM using vendor error numbering (`OUT_OF_MEMORY = -15`, `AUTH = -16`).
/// Overrides `Tsm::error_code` so vendor `SbiRet` values decode through the
/// same mapping.
struct RemappedTsm {
    inner: MockTsm,
    vendor_ret: Option<SbiRet>,
    vendor_guest_action: GuestAction,
}

impl Tsm for RemappedTsm {
    type Platform = MockPlatform;
    fn info(&self) -> TsmInfo {
        self.inner.info
    }
    fn platform(&mut self) -> &mut MockPlatform {
        &mut self.inner.platform
    }
    fn error_code(&self, error: Error) -> i64 {
        match error {
            Error::OutOfMemory => -15,
            Error::Auth => -16,
            Error::OutOfPtpPages | Error::Busy | Error::InsufficientBufferCapacity => -1,
            other => other.code(),
        }
    }
    fn vendor_call(&mut self, _eid: u64, _a6: u64, _args: [u64; 6]) -> Option<SbiRet> {
        self.vendor_ret
    }
    fn vendor_guest_call(
        &mut self,
        _ctx: GuestContext,
        _eid: u64,
        _a6: u64,
        _args: [u64; 6],
    ) -> Option<(SbiRet, GuestAction)> {
        self.vendor_ret.map(|r| (r, self.vendor_guest_action))
    }
}

impl CoveHost for RemappedTsm {
    fn destroy_tvm(&mut self, _tvm: TsmHandle) -> Result<()> {
        Err(Error::Auth)
    }
}

impl CoveGuest for RemappedTsm {}

impl CoveInterrupt for RemappedTsm {}

#[test]
fn test_get_tsm_info_mapped_pa_zero() {
    let mut tsm = MockTsm::new();
    // Map the mock host window at physical address 0.
    tsm.platform.host = MockMemory::new(0);
    let ret = handle_host_ecall(&mut tsm, EXT_COVH, covh::GET_TSM_INFO, [0, 48, 0, 0, 0, 0]);
    assert!(ret.is_success());
    assert_eq!(ret.value, 48);
}

#[test]
fn test_local_only_rejects_forward_to_host() {
    let mut tsm = PolicyTsm::new();
    tsm.evidence_action = GuestAction::ForwardToHost;
    static LOCAL_ONLY_TABLE: [ForwardRule; 11] = [ForwardRule::LocalOnly; 11];
    let policy = DispatchPolicy {
        errors: ErrorPolicy::Clamp,
        covg_forwarding: CovgForwardingPolicy::Enforce(&LOCAL_ONLY_TABLE),
    };
    let ctx = GuestContext {
        tvm: TsmHandle::new(1),
        vcpu: VcpuId::new(0),
    };
    let out = handle_ecall_with_policy(
        &mut tsm,
        EXT_COVG,
        covg::GET_EVIDENCE,
        [0x8000_0000, 32, 0x8000_1000, 1, 0x8000_2000, 4096],
        Some(ctx),
        &policy,
    );
    assert!(!out.ret().is_success());
    assert_eq!(out.guest_action(), Some(GuestAction::Resume));
}

#[test]
fn test_clamp_policy_keeps_not_supported() {
    let mut tsm = PolicyTsm::new();

    // Clamp keeps NotSupported so host capability probing keeps working.
    let ret = handle_host_ecall_with_policy(
        &mut tsm,
        EXT_COVH,
        covh::PROMOTE_TO_TVM,
        [0x1000, 0, 0x2000, 0, 0, 0],
        &DispatchPolicy::CLAMP_DM1,
    );
    assert_eq!(ret, SbiRet::err(Error::NotSupported));

    // Out-of-table error: Permissive passes it through; Clamp folds it to Failed.
    tsm.promote_error = Some(Error::InvalidParam);
    let permissive = handle_ecall(
        &mut tsm,
        EXT_COVH,
        covh::PROMOTE_TO_TVM,
        [0x1000, 0, 0x2000, 0, 0, 0],
        None,
    );
    assert_eq!(permissive.ret(), SbiRet::err(Error::InvalidParam));

    let clamped = handle_host_ecall_with_policy(
        &mut tsm,
        EXT_COVH,
        covh::PROMOTE_TO_TVM,
        [0x1000, 0, 0x2000, 0, 0, 0],
        &DispatchPolicy::CLAMP_DM1,
    );
    assert_eq!(clamped, SbiRet::err(Error::Failed));

    tsm.secret_error = Some(Error::Busy);
    let ctx = GuestContext {
        tvm: TsmHandle::new(1),
        vcpu: VcpuId::new(0),
    };
    let out = handle_ecall_with_policy(
        &mut tsm,
        EXT_COVG,
        covg::RETRIEVE_SECRET,
        [0x8000_0000, 64, 0, 0, 0, 0],
        Some(ctx),
        &DispatchPolicy::CLAMP_DM1,
    );
    assert_eq!(out.ret(), SbiRet::err(Error::Auth));
}

#[test]
fn test_strict_policy_allows_not_supported() {
    let mut tsm = PolicyTsm::new();
    let out = handle_ecall_with_policy(
        &mut tsm,
        EXT_COVH,
        covh::PROMOTE_TO_TVM,
        [0x1000, 0, 0x2000, 0, 0, 0],
        None,
        &DispatchPolicy::STRICT_DM1,
    );
    assert_eq!(out.ret(), SbiRet::err(Error::NotSupported));
}

#[test]
fn test_covg_forwarding_local_attestation() {
    let mut tsm = PolicyTsm::new();
    let ctx = GuestContext {
        tvm: TsmHandle::new(1),
        vcpu: VcpuId::new(0),
    };

    // Handler mistakenly returns Resume for ShareMemoryRegion (MustForward):
    // Clamp rewrites it to ForwardToHost.
    tsm.share_action = GuestAction::Resume;
    let out = handle_ecall_with_policy(
        &mut tsm,
        EXT_COVG,
        covg::SHARE_MEMORY_REGION,
        [GUEST_BASE, 0x1000, 0, 0, 0, 0],
        Some(ctx),
        &DispatchPolicy::CLAMP_DM1,
    );
    assert_eq!(out.guest_action(), Some(GuestAction::ForwardToHost));

    // Local GetEvidence (Resume) is allowed by STRICT_DM1.
    let out = handle_ecall_with_policy(
        &mut tsm,
        EXT_COVG,
        covg::GET_EVIDENCE,
        [0x8000_0000, 32, 0x8000_1000, 1, 0x8000_2000, 4096],
        Some(ctx),
        &DispatchPolicy::STRICT_DM1,
    );
    assert_eq!(out.guest_action(), Some(GuestAction::Resume));
    assert_eq!(out.ret(), SbiRet::ok(128));

    // Literal spec table marks GetEvidence MustForward, so Clamp rewrites it.
    let literal_clamp = DispatchPolicy {
        errors: ErrorPolicy::Clamp,
        covg_forwarding: CovgForwardingPolicy::Enforce(&COVG_FORWARD_SPEC_LITERAL),
    };
    assert_eq!(COVG_FORWARD_SPEC_LITERAL[8], ForwardRule::MustForward);
    for action in [GuestAction::Resume, GuestAction::ForwardToHost] {
        tsm.evidence_action = action;
        let out = handle_ecall_with_policy(
            &mut tsm,
            EXT_COVG,
            covg::GET_EVIDENCE,
            [0x8000_0000, 32, 0x8000_1000, 1, 0x8000_2000, 4096],
            Some(ctx),
            &literal_clamp,
        );
        assert_eq!(out.guest_action(), Some(GuestAction::ForwardToHost));
        // Forwarded exits carry no handler return value back to the guest.
        assert_eq!(out.ret(), SbiRet::ok(0));
        assert!(matches!(out, DispatchOutcome::Guest { .. }));
    }
}

#[test]
fn test_vendor_guest_error_never_forwards_or_succeeds() {
    let ctx = GuestContext {
        tvm: TsmHandle::new(1),
        vcpu: VcpuId::new(0),
    };
    let mut tsm = RemappedTsm {
        inner: MockTsm::new(),
        vendor_ret: Some(SbiRet::err(Error::Denied)),
        vendor_guest_action: GuestAction::ForwardToHost,
    };

    // A failed vendor guest call must resume locally with the error, never
    // report success or forward to the host.
    let (ret, action) = handle_guest_ecall(&mut tsm, EXT_COVG, covg::ADD_MMIO_REGION, [0; 6], ctx);
    assert_eq!(ret, SbiRet::err(Error::Denied));
    assert_eq!(action, GuestAction::Resume);

    // A successful vendor guest call preserves the value on Resume and zeroes
    // it on ForwardToHost.
    tsm.vendor_ret = Some(SbiRet::ok(42));
    tsm.vendor_guest_action = GuestAction::Resume;
    let (ret, action) = handle_guest_ecall(&mut tsm, EXT_COVG, covg::ADD_MMIO_REGION, [0; 6], ctx);
    assert_eq!(ret, SbiRet::ok(42));
    assert_eq!(action, GuestAction::Resume);

    tsm.vendor_guest_action = GuestAction::ForwardToHost;
    let (ret, action) = handle_guest_ecall(&mut tsm, EXT_COVG, covg::ADD_MMIO_REGION, [0; 6], ctx);
    assert_eq!(ret, SbiRet::ok(0));
    assert_eq!(action, GuestAction::ForwardToHost);
}

#[test]
fn test_remapped_errors_and_vendor_hooks() {
    let mut tsm = RemappedTsm {
        inner: MockTsm::new(),
        vendor_ret: None,
        vendor_guest_action: GuestAction::Resume,
    };
    // Standard handler Err(Auth) encodes as -16 on the wire.
    let ret = handle_host_ecall(&mut tsm, EXT_COVH, covh::DESTROY_TVM, [1, 0, 0, 0, 0, 0]);
    assert_eq!(ret.error, -16);

    // Vendor hook returns -15 on PromoteToTvm (FID 7 allows OUT_OF_MEMORY):
    // decoded via Tsm::error_code as OutOfMemory, kept as -15.
    tsm.vendor_ret = Some(SbiRet {
        error: -15,
        value: 0,
    });
    let ret = handle_host_ecall_with_policy(
        &mut tsm,
        EXT_COVH,
        covh::PROMOTE_TO_TVM,
        [0x1000; 6],
        &DispatchPolicy::CLAMP_DM1,
    );
    assert_eq!(ret.error, -15);

    // Vendor hook returns -16 (Auth) on DestroyTvm (FID 8 table lacks Auth):
    // Clamp folds it to Failed (-1), not confused with OutOfMemory.
    tsm.vendor_ret = Some(SbiRet {
        error: -16,
        value: 0,
    });
    let ret = handle_host_ecall_with_policy(
        &mut tsm,
        EXT_COVH,
        covh::DESTROY_TVM,
        [1, 0, 0, 0, 0, 0],
        &DispatchPolicy::CLAMP_DM1,
    );
    assert_eq!(ret.error, -1);

    // Private vendor EID keeps implementation-private numeric codes verbatim.
    tsm.vendor_ret = Some(SbiRet {
        error: -100,
        value: 0,
    });
    let ret =
        handle_host_ecall_with_policy(&mut tsm, 0x1234_5678, 1, [0; 6], &DispatchPolicy::CLAMP_DM1);
    assert_eq!(ret.error, -100);
}

#[test]
fn test_tvm_aia_params_spec_geometry() {
    let valid = TvmAiaParams::new(GuestPhysAddr::new(1 << 30), 0, 24, 4, 0, 0);
    assert!(valid.validate().is_ok());

    // group_index_shift < 24 -> InvalidParam.
    let mut bad = valid;
    bad.group_index_shift = 12;
    assert_eq!(bad.validate(), Err(Error::InvalidParam));

    // guest_index_bits too small for guests_per_hart + 1 -> InvalidParam.
    let mut bad = valid;
    bad.guests_per_hart = 1;
    bad.guest_index_bits = 0;
    assert_eq!(bad.validate(), Err(Error::InvalidParam));
    bad.guest_index_bits = 1;
    assert!(bad.validate().is_ok());

    // Overlapping group index bits -> InvalidParam.
    let mut bad = valid;
    bad.group_index_bits = 4;
    bad.group_index_shift = 24;
    bad.hart_index_bits = 16; // 12 + 0 + 16 = 28 > 24
    assert_eq!(bad.validate(), Err(Error::InvalidParam));

    // Misaligned imsic_base_addr -> InvalidAddress.
    let mut bad = valid;
    bad.imsic_base_addr = GuestPhysAddr::new(0x123);
    assert_eq!(bad.validate(), Err(Error::InvalidAddress));

    // Non-zero hart-index bits in base address -> InvalidAddress (S:1707-1708).
    let mut bad = valid;
    bad.imsic_base_addr = GuestPhysAddr::new((1 << 30) | (1 << 12));
    assert_eq!(bad.validate(), Err(Error::InvalidAddress));
}

#[test]
fn test_create_tvm_misaligned_page_directory_rejected() {
    let mut tsm = MockTsm::new();
    let dir = MOCK_HOST_BASE + 0x1000; // 4 KiB aligned, not 16 KiB aligned
    let params = TvmCreateParams::new(
        ConfidentialPhysAddr::new(dir),
        ConfidentialPhysAddr::new(MOCK_HOST_BASE + 0x4000),
    );
    assert!(!params.is_page_directory_aligned());
    let addr = MOCK_HOST_BASE + 0x80;
    tsm.platform
        .host
        .write_host_bytes(HostPhysAddr::new(addr), &params.encode())
        .unwrap();
    let ret = handle_host_ecall(
        &mut tsm,
        EXT_COVH,
        covh::CREATE_TVM,
        [addr, TvmCreateParams::SIZE as u64, 0, 0, 0, 0],
    );
    assert_eq!(ret.error(), Some(Error::InvalidAddress));
    assert!(tsm.last_tvm_create_params.is_none());
}

#[test]
fn test_promote_to_tvm_misaligned_identity() {
    let mut tsm = MockTsm::new();
    let misaligned = MOCK_HOST_BASE + 8;
    let ret = handle_host_ecall(
        &mut tsm,
        EXT_COVH,
        covh::PROMOTE_TO_TVM,
        [GUEST_BASE, GUEST_BASE, 0x1000, misaligned, 0, 0],
    );
    assert_eq!(ret.error(), Some(Error::InvalidAddress));
}

/// A vendor hook intercepting a standard FID (a 6-argument
/// `PromoteToTvm` variant) keeps private numeric error codes under all policies.
#[test]
fn test_vendor_private_errors_on_std_fids() {
    for policy in [
        DispatchPolicy::PERMISSIVE,
        DispatchPolicy::STRICT_DM1,
        DispatchPolicy::CLAMP_DM1,
    ] {
        let mut tsm = RemappedTsm {
            inner: MockTsm::new(),
            vendor_ret: Some(SbiRet {
                error: -100,
                value: 0,
            }),
            vendor_guest_action: GuestAction::Resume,
        };
        let ret = handle_host_ecall_with_policy(
            &mut tsm,
            EXT_COVH,
            covh::PROMOTE_TO_TVM,
            [0x1000, 0, 0, 0, 1, 0x40],
            &policy,
        );
        assert_eq!(ret.error, -100);
    }
}

/// Hart and guest index bits must not extend past RV64 XLEN even if
/// `group_index_bits == 0`.
#[test]
fn test_tvm_aia_params_rejects_wide_fields() {
    let mut p = TvmAiaParams::new(GuestPhysAddr::new(0), 0, 24, 52, 32, u32::MAX);
    assert_eq!(p.validate(), Err(Error::InvalidParam));
    p.hart_index_bits = 20;
    p.guest_index_bits = 32;
    assert!(p.validate().is_ok()); // 12 + 20 + 32 = 64
    p.guest_index_bits = 33;
    assert_eq!(p.validate(), Err(Error::InvalidParam));
}

#[test]
fn test_wrong_sdid_rejected_before_vendor_hook() {
    use core::cell::Cell;

    struct DomainTsm {
        platform: MockPlatform,
        info: TsmInfo,
        vendor_calls: Cell<u32>,
    }

    impl Tsm for DomainTsm {
        type Platform = MockPlatform;

        fn info(&self) -> TsmInfo {
            self.info
        }

        fn platform(&mut self) -> &mut Self::Platform {
            &mut self.platform
        }

        fn sdid(&self) -> u8 {
            5
        }

        fn vendor_call(&mut self, _eid: u64, _a6: u64, _args: [u64; 6]) -> Option<SbiRet> {
            self.vendor_calls.set(self.vendor_calls.get() + 1);
            Some(SbiRet::ok(0x42))
        }
    }

    impl CoveHost for DomainTsm {}
    impl CoveGuest for DomainTsm {}
    impl CoveInterrupt for DomainTsm {}

    let mut tsm = DomainTsm {
        platform: MockPlatform::new(),
        info: TsmInfo::new(TsmState::Ready, 0, 1, TsmCapabilities::NONE, 0, 1, 0),
        vendor_calls: Cell::new(0),
    };

    // Wrong SDIDs and reserved a6 bits must be rejected before vendor_call.
    for sdid in [0u64, 1, 4, 6, 31, 63] {
        let a6 = (sdid << 26) | 500;
        let out = handle_ecall(&mut tsm, EXT_COVH, a6, [0; 6], None);
        assert_eq!(out.ret(), SbiRet::err(Error::InvalidParam), "sdid={sdid}");
        let ctx = GuestContext {
            tvm: TsmHandle::new(0x1000),
            vcpu: VcpuId::new(0),
        };
        let out = handle_ecall(&mut tsm, EXT_COVG, a6, [0; 6], Some(ctx));
        assert_eq!(
            out.ret(),
            SbiRet::err(Error::InvalidParam),
            "guest sdid={sdid}"
        );
    }
    for reserved_bit in [20u32, 25, 32, 63] {
        let a6 = (5u64 << 26) | (1u64 << reserved_bit) | 500;
        let out = handle_ecall(&mut tsm, EXT_COVH, a6, [0; 6], None);
        assert_eq!(out.ret(), SbiRet::err(Error::InvalidParam));
    }
    assert_eq!(tsm.vendor_calls.get(), 0, "vendor hook must not run");

    // Control: the matching SDID reaches the vendor hook.
    let ok = handle_ecall(&mut tsm, EXT_COVH, (5u64 << 26) | 500, [0; 6], None);
    assert_eq!(ok.ret(), SbiRet::ok(0x42));
    assert_eq!(tsm.vendor_calls.get(), 1);
}

mod mock_dispatch {
    use opentsm::abi::{
        ConfidentialPhysAddr, HostPhysAddr, SDID_SHIFT, TSM_IMPL_UNASSIGNED, TvmCreateParams,
    };

    use super::*;

    #[test]
    fn test_get_tsm_info_writes_whole_block() {
        let mut tsm = MockTsm::new();
        let dest = HostPhysAddr::new(MOCK_HOST_BASE);

        let ret = handle_ecall(
            &mut tsm,
            EXT_COVH,
            covh::GET_TSM_INFO,
            [dest.get(), 48, 0, 0, 0, 0],
            None,
        );

        assert!(ret.ret().is_success());
        assert_eq!(ret.ret().value, 48);

        let mut bytes = [0u8; 48];
        tsm.platform.host.read_host_bytes(dest, &mut bytes).unwrap();
        let info = TsmInfo::decode(&bytes).unwrap();
        assert_eq!(info.tsm_state, TsmState::Ready);
        assert_eq!(info.tsm_impl_id, TSM_IMPL_UNASSIGNED);
        assert_eq!(info.tvm_max_vcpus, 8);
    }

    #[test]
    fn test_get_tsm_info_rejects_bad_buffers() {
        let mut tsm = MockTsm::new();
        let dest = HostPhysAddr::new(MOCK_HOST_BASE);

        let ret = handle_ecall(
            &mut tsm,
            EXT_COVH,
            covh::GET_TSM_INFO,
            [dest.get(), 47, 0, 0, 0, 0],
            None,
        );
        assert_eq!(ret.ret().error(), Some(Error::InvalidParam));

        let ret = handle_ecall(
            &mut tsm,
            EXT_COVH,
            covh::GET_TSM_INFO,
            [dest.get() + 1, 48, 0, 0, 0, 0],
            None,
        );
        assert_eq!(ret.ret().error(), Some(Error::InvalidAddress));
    }

    #[test]
    fn test_get_tsm_info_zeroed_before_ready() {
        let mut tsm = MockTsm::new();
        tsm.info.tsm_state = TsmState::Loaded;
        tsm.info.tvm_max_vcpus = 99;
        tsm.info.tsm_capabilities = TsmCapabilities::ALL;

        let dest = HostPhysAddr::new(MOCK_HOST_BASE);
        let ret = handle_ecall(
            &mut tsm,
            EXT_COVH,
            covh::GET_TSM_INFO,
            [dest.get(), 48, 0, 0, 0, 0],
            None,
        );
        assert!(ret.ret().is_success());

        let mut bytes = [0u8; 48];
        tsm.platform.host.read_host_bytes(dest, &mut bytes).unwrap();
        let info = TsmInfo::decode(&bytes).unwrap();
        assert_eq!(info.tsm_state, TsmState::Loaded);
        assert_eq!(info.tvm_max_vcpus, 0);
        assert_eq!(info.tsm_capabilities, TsmCapabilities::NONE);
    }

    #[test]
    fn test_create_tvm_reads_host_params() {
        let mut tsm = MockTsm::new();
        let params = TvmCreateParams::new(
            ConfidentialPhysAddr::new(0x4000_0000),
            ConfidentialPhysAddr::new(0x4000_4000),
        );
        let addr = HostPhysAddr::new(MOCK_HOST_BASE);
        tsm.platform
            .host
            .write_host_bytes(addr, &params.encode())
            .unwrap();

        let ret = handle_ecall(
            &mut tsm,
            EXT_COVH,
            covh::CREATE_TVM,
            [addr.get(), TvmCreateParams::SIZE as u64, 0, 0, 0, 0],
            None,
        );

        assert!(ret.ret().is_success());
        assert_eq!(ret.ret().value, 0x1000);
        assert_eq!(tsm.last_tvm_create_params, Some(params));
    }

    #[test]
    fn test_create_tvm_unaligned_params() {
        // CoVE only requires a valid physical address; the dispatcher copies
        // through a byte buffer, so an 8-byte-aligned block is not required.
        let mut tsm = MockTsm::new();
        let addr = HostPhysAddr::new(MOCK_HOST_BASE + 4);
        let params = TvmCreateParams::new(
            ConfidentialPhysAddr::new(0x4000_0000),
            ConfidentialPhysAddr::new(0x4000_4000),
        );
        tsm.platform
            .host
            .write_host_bytes(addr, &params.encode())
            .unwrap();

        let ret = handle_ecall(
            &mut tsm,
            EXT_COVH,
            covh::CREATE_TVM,
            [addr.get(), TvmCreateParams::SIZE as u64, 0, 0, 0, 0],
            None,
        );

        assert!(ret.ret().is_success());
        assert_eq!(tsm.last_tvm_create_params, Some(params));
    }

    #[test]
    fn test_create_tvm_rejects_short_params() {
        let mut tsm = MockTsm::new();
        let addr = HostPhysAddr::new(MOCK_HOST_BASE);

        let ret = handle_ecall(
            &mut tsm,
            EXT_COVH,
            covh::CREATE_TVM,
            [addr.get(), 15, 0, 0, 0, 0],
            None,
        );

        assert_eq!(ret.ret().error(), Some(Error::InvalidParam));
        assert_eq!(tsm.last_tvm_create_params, None);
    }

    #[test]
    fn test_finalize_tvm_optional_identity() {
        let mut tsm = MockTsm::new();
        let identity = [0xABu8; TVM_IDENTITY_SIZE];
        let addr = HostPhysAddr::new(MOCK_HOST_BASE + 0x100);
        tsm.platform.host.write_host_bytes(addr, &identity).unwrap();

        let ret = handle_ecall(
            &mut tsm,
            EXT_COVH,
            covh::FINALIZE_TVM,
            [0x1000, 0x2000, 0x3000, addr.get(), 0, 0],
            None,
        );

        assert!(ret.ret().is_success());
        assert_eq!(tsm.last_identity, Some(identity));
    }

    #[test]
    fn test_finalize_tvm_misaligned_identity() {
        let mut tsm = MockTsm::new();
        let addr = HostPhysAddr::new(MOCK_HOST_BASE + 1);

        let ret = handle_ecall(
            &mut tsm,
            EXT_COVH,
            covh::FINALIZE_TVM,
            [0x1000, 0x2000, 0x3000, addr.get(), 0, 0],
            None,
        );

        assert_eq!(ret.ret().error(), Some(Error::InvalidParam));
        assert_eq!(tsm.last_identity, None);
    }

    #[test]
    fn test_convert_pages_routes_to_handler() {
        let mut tsm = MockTsm::new();
        let base = HostPhysAddr::new(0x2000);

        let ret = handle_ecall(
            &mut tsm,
            EXT_COVH,
            covh::CONVERT_PAGES,
            [base.get(), 4, 0, 0, 0, 0],
            None,
        );

        assert!(ret.ret().is_success());
        assert_eq!(tsm.last_convert, Some((base, 4)));
    }

    #[test]
    fn test_guest_calls_require_context() {
        // A host call (no context) to COVG is refused as NotSupported;
        // a TVM call with context forwards.
        let mut tsm = MockTsm::new();

        let outcome = handle_ecall(
            &mut tsm,
            EXT_COVG,
            covg::ADD_MMIO_REGION,
            [0x8000_0000, 0x1000, 0, 0, 0, 0],
            None,
        );
        assert_eq!(
            outcome,
            DispatchOutcome::Host(SbiRet::err(Error::NotSupported))
        );

        let context = GuestContext {
            tvm: TsmHandle::new(0x1000),
            vcpu: VcpuId::new(0),
        };
        let outcome = handle_ecall(
            &mut tsm,
            EXT_COVG,
            covg::ADD_MMIO_REGION,
            [0x8000_0000, 0x1000, 0, 0, 0, 0],
            Some(context),
        );

        assert!(outcome.ret().is_success());
        assert_eq!(outcome.guest_action(), Some(GuestAction::ForwardToHost));
        assert_eq!(
            tsm.last_mmio,
            Some((GuestPhysAddr::new(0x8000_0000), 0x1000))
        );
    }

    #[test]
    fn test_unimplemented_calls_fail_closed() {
        let mut tsm = MockTsm::new();

        let ret = handle_ecall(
            &mut tsm,
            EXT_COVH,
            covh::ADD_TVM_ZERO_PAGES,
            [1, 0x4000_0000, 0, 1, 0x8000_0000, 0],
            None,
        );
        assert_eq!(ret.ret().error(), Some(Error::NotSupported));

        let ret = handle_ecall(
            &mut tsm,
            EXT_COVI,
            covi::BIND_AIA_IMSIC,
            [1, 0, 1, 0, 0, 0],
            None,
        );
        assert_eq!(ret.ret().error(), Some(Error::NotSupported));
    }

    #[test]
    fn test_get_tsm_info_rejects_null() {
        let mut tsm = MockTsm::new();
        let ret = handle_ecall(
            &mut tsm,
            EXT_COVH,
            covh::GET_TSM_INFO,
            [0, 48, 0, 0, 0, 0],
            None,
        );
        assert_eq!(ret.ret().error(), Some(Error::InvalidAddress));
    }

    #[test]
    fn test_calls_before_ready_fail_closed() {
        let mut tsm = MockTsm::new();
        tsm.info.tsm_state = TsmState::Loaded;

        let ret = handle_ecall(
            &mut tsm,
            EXT_COVH,
            covh::CONVERT_PAGES,
            [0x2000, 1, 0, 0, 0, 0],
            None,
        );
        assert_eq!(ret.ret().error(), Some(Error::Failed));
        assert_eq!(tsm.last_convert, None);

        // GetTsmInfo must keep working so the host can poll for READY.
        let dest = HostPhysAddr::new(MOCK_HOST_BASE);
        let ret = handle_ecall(
            &mut tsm,
            EXT_COVH,
            covh::GET_TSM_INFO,
            [dest.get(), 48, 0, 0, 0, 0],
            None,
        );
        assert!(ret.ret().is_success());
    }

    #[test]
    fn test_guest_context_blocks_host_calls() {
        let mut tsm = MockTsm::new();
        let context = GuestContext {
            tvm: TsmHandle::new(0x1000),
            vcpu: VcpuId::new(0),
        };

        let ret = handle_ecall(
            &mut tsm,
            EXT_COVH,
            covh::CONVERT_PAGES,
            [0x2000, 1, 0, 0, 0, 0],
            Some(context),
        );
        assert_eq!(ret.ret().error(), Some(Error::NotSupported));
        assert_eq!(tsm.last_convert, None);
    }

    #[test]
    fn test_guest_host_calls_handled_locally() {
        let mut tsm = MockTsm::new();
        let context = GuestContext {
            tvm: TsmHandle::new(0x1000),
            vcpu: VcpuId::new(0),
        };

        let (ret, action) = handle_guest_ecall(
            &mut tsm,
            EXT_COVH,
            covh::DESTROY_TVM,
            [0x1000, 0, 0, 0, 0, 0],
            context,
        );
        assert_eq!(ret.error(), Some(Error::NotSupported));
        assert_eq!(action, GuestAction::Resume);
    }

    #[test]
    fn test_sdid_selects_domain() {
        let mut tsm = MockTsm::new();
        let a6 = (1u64 << SDID_SHIFT) | covh::CONVERT_PAGES;

        let ret = handle_ecall(&mut tsm, EXT_COVH, a6, [0x2000, 1, 0, 0, 0, 0], None);
        assert_eq!(ret.ret().error(), Some(Error::InvalidParam));
        assert_eq!(tsm.last_convert, None);

        tsm.sdid = 1;
        let ret = handle_ecall(&mut tsm, EXT_COVH, a6, [0x2000, 1, 0, 0, 0, 0], None);
        assert!(ret.ret().is_success());
        assert_eq!(tsm.last_convert, Some((HostPhysAddr::new(0x2000), 1)));
    }

    #[test]
    fn test_finalize_tvm_bad_identity_addr() {
        let mut tsm = MockTsm::new();
        let addr = HostPhysAddr::new(0xDEAD_0000);

        let ret = handle_ecall(
            &mut tsm,
            EXT_COVH,
            covh::FINALIZE_TVM,
            [0x1000, 0x2000, 0x3000, addr.get(), 0, 0],
            None,
        );
        assert_eq!(ret.ret().error(), Some(Error::InvalidParam));
    }

    #[test]
    fn test_promote_to_tvm_bad_identity_addr() {
        // The FID 7 error table has INVALID_ADDRESS but not INVALID_PARAM, so a
        // bad identity address must return INVALID_ADDRESS.
        let mut tsm = MockTsm::new();
        let addr = HostPhysAddr::new(0xDEAD_0000);

        let ret = handle_ecall(
            &mut tsm,
            EXT_COVH,
            covh::PROMOTE_TO_TVM,
            [0x8000_0000, 0, 0x2000, addr.get(), 0, 0],
            None,
        );
        assert_eq!(ret.ret().error(), Some(Error::InvalidAddress));
    }

    /// Platform whose `read_host` fails with a configured error, to check
    /// that identity reads remap only the error each FID's table excludes.
    struct FailingReadPlatform {
        error: Error,
    }

    impl HostMemory for FailingReadPlatform {
        fn read_host(&mut self, _addr: HostPhysAddr, _dst: &mut [u8]) -> Result<()> {
            Err(self.error)
        }

        fn write_host(&mut self, _addr: HostPhysAddr, _src: &[u8]) -> Result<()> {
            Ok(())
        }
    }

    impl Platform for FailingReadPlatform {
        type Memory = Self;

        fn memory(&mut self) -> &mut Self::Memory {
            self
        }
    }

    struct FailingReadTsm(FailingReadPlatform);

    impl Tsm for FailingReadTsm {
        type Platform = FailingReadPlatform;

        fn info(&self) -> TsmInfo {
            MockTsm::new().info
        }

        fn platform(&mut self) -> &mut Self::Platform {
            &mut self.0
        }
    }

    impl CoveHost for FailingReadTsm {
        fn finalize_tvm(
            &mut self,
            _tvm: TsmHandle,
            _entry_sepc: u64,
            _entry_arg: u64,
            _identity: Option<&[u8; TVM_IDENTITY_SIZE]>,
        ) -> Result<()> {
            Ok(())
        }

        fn promote_to_tvm(
            &mut self,
            _fdt_addr: GuestPhysAddr,
            _tap_addr: GuestPhysAddr,
            _entry_sepc: u64,
            _identity: Option<&[u8; TVM_IDENTITY_SIZE]>,
        ) -> Result<TsmHandle> {
            Ok(TsmHandle::new(1))
        }
    }

    impl CoveGuest for FailingReadTsm {}
    #[cfg(feature = "covi")]
    impl CoveInterrupt for FailingReadTsm {}

    fn identity_read_error(fid: u64, read_error: Error) -> Option<Error> {
        let mut tsm = FailingReadTsm(FailingReadPlatform { error: read_error });
        // 0x8000_0100 is 64-byte aligned so the pre-handler alignment gate
        // accepts the identity pointer.
        handle_ecall(
            &mut tsm,
            EXT_COVH,
            fid,
            [0x1000, 0x8000_0000, 0x2000, 0x8000_0100, 0, 0],
            None,
        )
        .ret()
        .error()
    }

    #[test]
    fn test_identity_read_errors_remap_only_excluded_code() {
        assert_eq!(
            identity_read_error(covh::FINALIZE_TVM, Error::InvalidAddress),
            Some(Error::InvalidParam)
        );
        assert_eq!(
            identity_read_error(covh::FINALIZE_TVM, Error::Failed),
            Some(Error::Failed)
        );
        assert_eq!(
            identity_read_error(covh::PROMOTE_TO_TVM, Error::InvalidParam),
            Some(Error::InvalidAddress)
        );
        assert_eq!(
            identity_read_error(covh::PROMOTE_TO_TVM, Error::InvalidAddress),
            Some(Error::InvalidAddress)
        );
        assert_eq!(
            identity_read_error(covh::PROMOTE_TO_TVM, Error::Failed),
            Some(Error::Failed)
        );
    }

    #[test]
    fn test_reserved_bits_before_vendor_hook() {
        let mut tsm = MockTsm::new();
        let a6 = (1u64 << 16) | covh::CONVERT_PAGES;

        let ret = handle_ecall(&mut tsm, EXT_COVH, a6, [0x2000, 1, 0, 0, 0, 0], None);
        assert_eq!(ret.ret().error(), Some(Error::InvalidParam));
        assert_eq!(tsm.vendor_calls, 0);
    }

    #[test]
    fn test_guest_calls_blocked_from_vendor() {
        let mut tsm = MockTsm::new();
        let context = GuestContext {
            tvm: TsmHandle::new(0x1000),
            vcpu: VcpuId::new(0),
        };

        // A TVM issuing COVH gets a local answer without calling the host vendor
        // hook.
        let (ret, action) = handle_guest_ecall(
            &mut tsm,
            EXT_COVH,
            covh::DESTROY_TVM,
            [0x1000, 0, 0, 0, 0, 0],
            context,
        );
        assert_eq!(ret.error(), Some(Error::NotSupported));
        assert_eq!(action, GuestAction::Resume);
        assert_eq!(tsm.vendor_calls, 0);

        // COVG calls still consult the vendor hook before the standard decoder,
        // so a TSM can add vendor guest FIDs.
        let (ret, _) = handle_guest_ecall(
            &mut tsm,
            EXT_COVG,
            covg::ADD_MMIO_REGION,
            [0x8000_0000, 0x1000, 0, 0, 0, 0],
            context,
        );
        assert!(ret.is_success());
        assert_eq!(tsm.vendor_calls, 1);
    }
}

#[test]
fn test_misaligned_pointer_args_rejected_before_handlers() {
    // (eid, fid, aligned args, register indices to misalign, alignment,
    // expected error)
    type AlignCase = (u64, u64, [u64; 6], &'static [usize], u64, Error);
    let cases: &[AlignCase] = &[
        (
            EXT_COVH,
            covh::GET_TSM_INFO,
            [MOCK_HOST_BASE, 48, 0, 0, 0, 0],
            &[0],
            4,
            Error::InvalidAddress,
        ),
        (
            EXT_COVH,
            covh::CONVERT_PAGES,
            [0x1000, 1, 0, 0, 0, 0],
            &[0],
            4096,
            Error::InvalidAddress,
        ),
        (
            EXT_COVH,
            covh::FINALIZE_TVM,
            [1, 0, 0, MOCK_HOST_BASE + 0x40, 0, 0],
            &[3],
            64,
            Error::InvalidParam,
        ),
        (
            EXT_COVH,
            covh::PROMOTE_TO_TVM,
            [
                GUEST_BASE,
                GUEST_BASE + 0x100,
                0,
                MOCK_HOST_BASE + 0x200,
                0,
                0,
            ],
            &[0, 1],
            8,
            Error::InvalidAddress,
        ),
        (
            EXT_COVH,
            covh::PROMOTE_TO_TVM,
            [
                GUEST_BASE,
                GUEST_BASE + 0x100,
                0,
                MOCK_HOST_BASE + 0x200,
                0,
                0,
            ],
            &[3],
            64,
            Error::InvalidAddress,
        ),
        (
            EXT_COVH,
            covh::ADD_TVM_MEMORY_REGION,
            [1, 0x8000_0000, 0x1000, 0, 0, 0],
            &[1],
            4096,
            Error::InvalidAddress,
        ),
        (
            EXT_COVH,
            covh::CREATE_TVM_VCPU,
            [1, 0, 0x4000_0000, 0, 0, 0],
            &[2],
            4096,
            Error::InvalidAddress,
        ),
        (
            EXT_COVG,
            covg::ADD_MMIO_REGION,
            [0x8000_0000, 0x1000, 0, 0, 0, 0],
            &[0],
            4096,
            Error::InvalidAddress,
        ),
        (
            EXT_COVG,
            covg::REMOVE_MMIO_REGION,
            [0x8000_0000, 0x1000, 0, 0, 0, 0],
            &[0],
            4096,
            Error::InvalidAddress,
        ),
        (
            EXT_COVG,
            covg::SHARE_MEMORY_REGION,
            [0x8000_0000, 0x1000, 0, 0, 0, 0],
            &[0],
            4096,
            Error::InvalidAddress,
        ),
        (
            EXT_COVG,
            covg::UNSHARE_MEMORY_REGION,
            [0x8000_0000, 0x1000, 0, 0, 0, 0],
            &[0],
            4096,
            Error::InvalidAddress,
        ),
        (
            EXT_COVG,
            covg::GET_ATTESTATION_CAPABILITIES,
            [0x8000_0000, 4096, 0, 0, 0, 0],
            &[0],
            4096,
            Error::InvalidAddress,
        ),
        (
            EXT_COVG,
            covg::EXTEND_MEASUREMENT,
            [0x8000_0000, 48, 0, 0, 0, 0],
            &[0],
            4096,
            Error::InvalidAddress,
        ),
        (
            EXT_COVG,
            covg::GET_EVIDENCE,
            [0x8000_0000, 32, 0x8000_1000, 1, 0x8000_2000, 64],
            &[0, 2, 4],
            4096,
            Error::InvalidAddress,
        ),
        (
            EXT_COVG,
            covg::RETRIEVE_SECRET,
            [0x8000_0000, 64, 0, 0, 0, 0],
            &[0],
            4096,
            Error::InvalidAddress,
        ),
        (
            EXT_COVG,
            covg::READ_MEASUREMENT,
            [0x8000_0000, 48, 0, 0, 0, 0],
            &[0],
            4096,
            Error::InvalidAddress,
        ),
    ];

    let ctx = GuestContext {
        tvm: TsmHandle::new(1),
        vcpu: VcpuId::new(0),
    };
    for &(eid, fid, good_args, regs, align, expected) in cases {
        let mut good_tsm = MockTsm::new();
        let good = handle_ecall_with_policy(
            &mut good_tsm,
            eid,
            fid,
            good_args,
            if eid == EXT_COVG { Some(ctx) } else { None },
            &DispatchPolicy::STRICT_DM1,
        );
        assert_ne!(
            good.ret().error(),
            Some(expected),
            "aligned eid {eid:#x} fid {fid} must not fail alignment"
        );
        for &reg in regs {
            let mut bad = good_args;
            bad[reg] += 1;
            let mut tsm = MockTsm::new();
            let outcome = handle_ecall_with_policy(
                &mut tsm,
                eid,
                fid,
                bad,
                if eid == EXT_COVG { Some(ctx) } else { None },
                &DispatchPolicy::STRICT_DM1,
            );
            assert_eq!(
                outcome.ret().error(),
                Some(expected),
                "eid {eid:#x} fid {fid} reg a{reg} (align {align})"
            );
        }
    }
    // Overflowing page count with a misaligned base is caught before the handler.
    let mut tsm = MockTsm::new();
    let bad_convert = handle_host_ecall(
        &mut tsm,
        EXT_COVH,
        covh::CONVERT_PAGES,
        [0x3, u64::MAX, 0, 0, 0, 0],
    );
    assert_eq!(bad_convert.error(), Some(Error::InvalidAddress));
    assert!(tsm.last_convert.is_none());

    // Optional zero TAP and identity addresses pass the alignment gate.
    let mut tsm = MockTsm::new();
    let ok = handle_ecall_with_policy(
        &mut tsm,
        EXT_COVH,
        covh::PROMOTE_TO_TVM,
        [0x1000, 0, 0, 0, 0, 0],
        None,
        &DispatchPolicy::PERMISSIVE,
    );
    assert_ne!(ok.ret().error(), Some(Error::InvalidAddress));
}

#[test]
fn test_bad_region_lengths_rejected_before_handlers() {
    let ctx = GuestContext {
        tvm: TsmHandle::new(1),
        vcpu: VcpuId::new(0),
    };
    let cases: &[(u64, u64, [u64; 6], Error)] = &[
        (
            EXT_COVH,
            covh::ADD_TVM_MEMORY_REGION,
            [1, 0x8000_0000, 0x123, 0, 0, 0],
            Error::InvalidParam,
        ),
        (
            EXT_COVG,
            covg::ADD_MMIO_REGION,
            [0x8000_0000, 0x123, 0, 0, 0, 0],
            Error::InvalidAddress,
        ),
        (
            EXT_COVG,
            covg::REMOVE_MMIO_REGION,
            [0x8000_0000, 0x123, 0, 0, 0, 0],
            Error::InvalidAddress,
        ),
        (
            EXT_COVG,
            covg::SHARE_MEMORY_REGION,
            [0x8000_0000, 0x123, 0, 0, 0, 0],
            Error::InvalidParam,
        ),
        (
            EXT_COVG,
            covg::UNSHARE_MEMORY_REGION,
            [0x8000_0000, 0x123, 0, 0, 0, 0],
            Error::InvalidParam,
        ),
    ];
    for &(eid, fid, args, expected) in cases {
        let reg = if eid == EXT_COVH { 2 } else { 1 };
        for len in [0, args[reg]] {
            let mut bad = args;
            bad[reg] = len;
            let mut tsm = MockTsm::new();
            let outcome = handle_ecall_with_policy(
                &mut tsm,
                eid,
                fid,
                bad,
                if eid == EXT_COVG { Some(ctx) } else { None },
                &DispatchPolicy::STRICT_DM1,
            );
            assert_eq!(
                outcome.ret().error(),
                Some(expected),
                "eid {eid:#x} fid {fid} len {len:#x}"
            );
            // Only ADD_MMIO_REGION records `last_mmio` in MockTsm; reaching
            // its handler would return success and record the region.
            if eid == EXT_COVG && fid == covg::ADD_MMIO_REGION {
                assert!(tsm.last_mmio.is_none());
            }
        }
    }
}

#[test]
fn test_wrapping_ranges_rejected_before_handlers() {
    let ctx = GuestContext {
        tvm: TsmHandle::new(1),
        vcpu: VcpuId::new(0),
    };
    let top_page = u64::MAX - 0xFFF;
    let cases: &[(u64, u64, [u64; 6])] = &[
        (EXT_COVH, covh::GET_TSM_INFO, [top_page, 0x2000, 0, 0, 0, 0]),
        (EXT_COVH, covh::CREATE_TVM, [top_page, 16, 0, 0, 0, 0]),
        (
            EXT_COVH,
            covh::TVM_INVALIDATE_PAGES,
            [1, top_page, 0x2000, 0, 0, 0],
        ),
        (
            EXT_COVH,
            covh::TVM_VALIDATE_PAGES,
            [1, top_page, 0x2000, 0, 0, 0],
        ),
        (
            EXT_COVH,
            covh::TVM_REMOVE_PAGES,
            [1, top_page, 0x2000, 0, 0, 0],
        ),
        (EXT_COVI, covi::INIT_TVM_AIA, [1, top_page, 32, 0, 0, 0]),
        (
            EXT_COVH,
            covh::ADD_TVM_MEMORY_REGION,
            [1, top_page, 0x2000, 0, 0, 0],
        ),
        (
            EXT_COVG,
            covg::SHARE_MEMORY_REGION,
            [top_page, 0x2000, 0, 0, 0, 0],
        ),
        (
            EXT_COVG,
            covg::UNSHARE_MEMORY_REGION,
            [top_page, 0x2000, 0, 0, 0, 0],
        ),
        (
            EXT_COVG,
            covg::GET_EVIDENCE,
            [top_page, 0x2000, 0x8000_0000, 0, 0x9000_0000, 0x1000],
        ),
        (
            EXT_COVG,
            covg::GET_EVIDENCE,
            [0x8000_0000, 0x1000, 0x8000_0000, 0, top_page, 0x2000],
        ),
        (
            EXT_COVG,
            covg::RETRIEVE_SECRET,
            [top_page, 4096, 0, 0, 0, 0],
        ),
    ];
    for &(eid, fid, args) in cases {
        let mut tsm = MockTsm::new();
        let guest = if eid == EXT_COVG { Some(ctx) } else { None };
        let out =
            handle_ecall_with_policy(&mut tsm, eid, fid, args, guest, &DispatchPolicy::PERMISSIVE);
        assert_eq!(
            out.ret().error(),
            Some(Error::InvalidAddress),
            "eid {eid:#x} fid {fid} must reject wrapping range"
        );
        if eid == EXT_COVG {
            assert_eq!(
                out.guest_action(),
                Some(GuestAction::Resume),
                "fid {fid} wrapping range must not be forwarded"
            );
        }
    }
}

#[test]
fn test_attestation_buffer_size_checks() {
    struct AttestTsm {
        inner: MockTsm,
        calls: u32,
    }

    impl Tsm for AttestTsm {
        type Platform = MockPlatform;
        fn info(&self) -> TsmInfo {
            self.inner.info
        }
        fn platform(&mut self) -> &mut MockPlatform {
            &mut self.inner.platform
        }
    }

    impl CoveHost for AttestTsm {}
    impl CoveInterrupt for AttestTsm {}

    impl CoveGuest for AttestTsm {
        fn get_attestation_capabilities(
            &mut self,
            _ctx: GuestContext,
            _gpa: GuestPhysAddr,
            _size: u64,
        ) -> Result<GuestOutcome> {
            self.calls += 1;
            Ok(GuestOutcome::resume(0))
        }

        fn retrieve_secret(
            &mut self,
            _ctx: GuestContext,
            _gpa: GuestPhysAddr,
            _size: u64,
        ) -> Result<GuestOutcome> {
            self.calls += 1;
            Ok(GuestOutcome::resume(0))
        }
    }

    let ctx = GuestContext {
        tvm: TsmHandle::new(1),
        vcpu: VcpuId::new(0),
    };
    let cases: &[(u64, &[u64], &[u64])] = &[
        (
            covg::GET_ATTESTATION_CAPABILITIES,
            &[0, 1, 336, 4095, 4097, u64::MAX],
            &[4096, 8192],
        ),
        (
            covg::RETRIEVE_SECRET,
            &[0, 4097, 8192, u64::MAX],
            &[1, 64, 4096],
        ),
    ];
    for &(fid, bad_sizes, good_sizes) in cases {
        for &size in bad_sizes {
            let mut tsm = AttestTsm {
                inner: MockTsm::new(),
                calls: 0,
            };
            let out = handle_ecall_with_policy(
                &mut tsm,
                EXT_COVG,
                fid,
                [0x8000_0000, size, 0, 0, 0, 0],
                Some(ctx),
                &DispatchPolicy::STRICT_DM1,
            );
            assert_eq!(
                out.ret().error(),
                Some(Error::InvalidParam),
                "fid {fid} size {size}"
            );
            assert_eq!(tsm.calls, 0, "fid {fid} size {size} reached handler");
        }
        for &size in good_sizes {
            let mut tsm = AttestTsm {
                inner: MockTsm::new(),
                calls: 0,
            };
            let out = handle_ecall_with_policy(
                &mut tsm,
                EXT_COVG,
                fid,
                [0x8000_0000, size, 0, 0, 0, 0],
                Some(ctx),
                &DispatchPolicy::STRICT_DM1,
            );
            assert!(out.ret().is_success(), "fid {fid} size {size}");
            assert_eq!(tsm.calls, 1);
        }
    }
}

#[test]
fn test_guest_non_covg_ecall_returns_guest_outcome() {
    let mut tsm = MockTsm::new();
    let ctx = GuestContext {
        tvm: TsmHandle::new(1),
        vcpu: VcpuId::new(0),
    };
    for (eid, fid) in [(EXT_COVH, covh::GET_TSM_INFO), (0x1234_5678, 0)] {
        let out = handle_ecall(&mut tsm, eid, fid, [0; 6], Some(ctx));
        assert_eq!(
            out,
            DispatchOutcome::Guest {
                ret: SbiRet::err(Error::NotSupported),
                action: GuestAction::Resume,
            },
            "TVM ecall eid {eid:#x} must stay a guest outcome"
        );
    }
    assert_eq!(tsm.vendor_calls, 0);
}
