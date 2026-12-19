//! Preset feature-gate, conformance, and promote/run/destroy smoke tests
//! for the thin DM3 wiring example.

#![forbid(unsafe_code)]

use dm3_tsm_conformance::{Dm3Tsm, GUEST_BASE, HOST_BASE, StubHardware};
use opentsm::abi::{
    EXT_COVG, EXT_COVH, EXT_COVI, Error, GuestPhysAddr, TsmCapabilities, TsmState, covg, covh, covi,
};
use opentsm::conformance::{OpentsmDriver, abi, dispatch, errors};
use opentsm::{PageChange, PageOp, PageState, Tsm as _, handle_ecall, handle_guest_ecall};

#[test]
fn test_dm3_compiled_capabilities() {
    const CAPS: TsmCapabilities = opentsm::compiled_capabilities();
    let compiled = TsmCapabilities::PROMOTE_TVM | TsmCapabilities::ATTESTATION_LOCAL;
    assert_eq!(CAPS, compiled);
    // The example stubs out local attestation, so it must not advertise it.
    assert_eq!(
        Dm3Tsm::new().info().tsm_capabilities,
        TsmCapabilities::PROMOTE_TVM
    );
}

#[test]
fn test_dm3_conformance_suite() {
    let mut tsm = Dm3Tsm::new();
    let mut driver = OpentsmDriver::new(&mut tsm);
    dispatch::check_properties(&mut driver, 2048).expect("dispatch properties");
    dispatch::check_role_isolation(&mut driver).expect("role isolation");
    abi::check_get_tsm_info(&mut driver).expect("GetTsmInfo contract");
    dispatch::check_capability_consistency(&mut driver).expect("capability consistency");
    dispatch::check_capability_converse(&mut driver).expect("capability converse");
    errors::check_raw_vocabulary(&mut driver, errors::RawNotSupported::Allowed)
        .expect("raw error vocabulary");
    errors::check_error_vocabulary(&mut driver).expect("error vocabulary");
    errors::check_error_vocabulary_with(&mut driver, false)
        .expect("error vocabulary without transport InvalidState allowance");
}

#[test]
fn test_dm3_stubbed_hooks_fail_closed() {
    let mut tsm = Dm3Tsm::new();
    let promoted = handle_ecall(&mut tsm, EXT_COVH, covh::PROMOTE_TO_TVM, [0; 6], None);
    assert_eq!(promoted.ret().error(), None);
    let ctx = opentsm::GuestContext {
        tvm: opentsm::abi::TsmHandle::new(promoted.ret().value),
        vcpu: opentsm::abi::VcpuId::new(0),
    };
    for fid in [covg::READ_MEASUREMENT, covg::RETRIEVE_SECRET] {
        let (ret, _) =
            handle_guest_ecall(&mut tsm, EXT_COVG, fid, [GUEST_BASE, 64, 0, 0, 0, 0], ctx);
        assert_eq!(ret.error(), Some(Error::NotSupported), "fid {fid}");
        assert_eq!(ret.value, 0, "fid {fid}");
    }
    assert_eq!(tsm.platform.host.host_reads, 0);
}

#[test]
fn test_dm3_omitted_fids_fail_closed_no_host_read() {
    let mut tsm = Dm3Tsm::new();
    let omitted_covh = [
        covh::CONVERT_PAGES,
        covh::RECLAIM_PAGES,
        covh::GLOBAL_FENCE,
        covh::LOCAL_FENCE,
        covh::CREATE_TVM,
        covh::FINALIZE_TVM,
        covh::ADD_TVM_MEMORY_REGION,
        covh::ADD_TVM_PAGE_TABLE_PAGES,
        covh::ADD_TVM_MEASURED_PAGES,
        covh::ADD_TVM_ZERO_PAGES,
        covh::TVM_FENCE,
        covh::TVM_INVALIDATE_PAGES,
        covh::TVM_VALIDATE_PAGES,
        covh::TVM_REMOVE_PAGES,
    ];
    {
        let mut driver = OpentsmDriver::new(&mut tsm);
        dispatch::check_fids_unsupported(&mut driver, EXT_COVH, &omitted_covh)
            .expect("omitted COVH FIDs return NotSupported");
        dispatch::check_fids_unsupported(&mut driver, EXT_COVI, covi::ALL)
            .expect("COVI is compiled out");
        dispatch::check_fids_unsupported(&mut driver, EXT_COVG, &[covg::GET_EVIDENCE])
            .expect("omitted COVG FIDs return NotSupported");
    }
    // Valid host pointers must still fail before any host memory read.
    for (fid, args) in [
        (covh::CREATE_TVM, [HOST_BASE, 4096, 0, 0, 0, 0]),
        (covh::FINALIZE_TVM, [1, HOST_BASE, 0, 0, 0, 0]),
    ] {
        let out = handle_ecall(&mut tsm, EXT_COVH, fid, args, None);
        assert_eq!(out.ret().error(), Some(Error::NotSupported));
    }
    let (ret, _) = handle_guest_ecall(
        &mut tsm,
        EXT_COVG,
        covg::UNSHARE_MEMORY_REGION,
        [GUEST_BASE, 4096, 0, 0, 0, 0],
        opentsm::GuestContext {
            tvm: opentsm::abi::TsmHandle::new(1),
            vcpu: opentsm::abi::VcpuId::new(0),
        },
    );
    assert_eq!(ret.error(), Some(Error::NotSupported));
    assert_eq!(tsm.platform.host.host_reads, 0);
}

#[test]
fn test_dm3_promote_run_destroy_smoke() {
    let mut tsm = Dm3Tsm::new();
    let promoted = handle_ecall(&mut tsm, EXT_COVH, covh::PROMOTE_TO_TVM, [0; 6], None);
    assert_eq!(promoted.ret().error(), None, "{:?}", promoted.ret());
    let handle = promoted.ret().value;
    // Convert and map one static-partition page owned by the TVM.
    let base = opentsm::abi::HostPhysAddr::new(GUEST_BASE);
    let mut hw = StubHardware;
    {
        let mut pages = tsm.pages.borrow_mut();
        pages
            .apply(
                &mut hw,
                None,
                &[PageChange::host(PageOp::Convert, base, 1)],
                None,
            )
            .unwrap();
        pages.registry_mut().begin_global_fence().unwrap();
        pages.registry_mut().ack_local_fence(0, &mut hw).unwrap();
        pages
            .apply(
                &mut hw,
                None,
                &[PageChange::host(PageOp::CompleteConversion, base, 1)],
                None,
            )
            .unwrap();
        pages
            .apply(
                &mut hw,
                None,
                &[PageChange::host(PageOp::Scrub, base, 1)],
                None,
            )
            .unwrap();
        pages
            .apply(
                &mut hw,
                Some(opentsm::abi::TsmHandle::new(handle)),
                &[PageChange::new(
                    PageOp::AddZero,
                    base,
                    GuestPhysAddr::new(GUEST_BASE),
                    1,
                )],
                None,
            )
            .unwrap();
    }

    let ran = handle_ecall(
        &mut tsm,
        EXT_COVH,
        covh::RUN_TVM_VCPU,
        [handle, 0, 0, 0, 0, 0],
        None,
    );
    assert_eq!(ran.ret().error(), None, "{:?}", ran.ret());

    let destroyed = handle_ecall(
        &mut tsm,
        EXT_COVH,
        covh::DESTROY_TVM,
        [handle, 0, 0, 0, 0, 0],
        None,
    );
    assert_eq!(destroyed.ret().error(), None, "{:?}", destroyed.ret());
    {
        let pages = tsm.pages.borrow();
        assert_eq!(
            pages
                .meta(opentsm::abi::HostPhysAddr::new(GUEST_BASE))
                .unwrap()
                .state(),
            PageState::ConfidentialDirty
        );
        assert!(
            pages
                .registry()
                .owner_for(opentsm::abi::TsmHandle::new(handle))
                .is_none()
        );
    }
    assert_eq!(tsm.info().tsm_state, TsmState::Ready);
}

#[test]
fn test_dm3_host_window_refuses_private_pages() {
    use opentsm::abi::HostPhysAddr;

    // Reserve the scratch page so it is no longer host RAM.
    let mut tsm = Dm3Tsm::new();
    tsm.pages
        .borrow_mut()
        .reserve(HostPhysAddr::new(HOST_BASE), 1)
        .unwrap();
    tsm.platform.host.bytes[..48].fill(0xAA);
    let refused = handle_ecall(
        &mut tsm,
        EXT_COVH,
        covh::GET_TSM_INFO,
        [HOST_BASE, 48, 0, 0, 0, 0],
        None,
    );
    assert_eq!(refused.ret().error(), Some(Error::InvalidAddress));
    assert!(tsm.platform.host.bytes[..48].iter().all(|&b| b == 0xAA));
}

#[test]
fn test_dm3_stub_rejects_tap_requests() {
    let mut tsm = Dm3Tsm::new();
    let ret = opentsm::handle_host_ecall(
        &mut tsm,
        EXT_COVH,
        covh::PROMOTE_TO_TVM,
        [GUEST_BASE, GUEST_BASE + 0x1000, 0x1000, 0, 0, 0],
    );
    assert_eq!(ret.error(), Some(Error::Auth));
}
