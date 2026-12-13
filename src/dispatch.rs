//! Dispatcher from `(EID, a6, a0-a5)` to the handler traits.
//! It decodes `a6`, checks the supervisor domain, reads parameter blocks and
//! the optional 64-byte TVM identity from host memory, and builds `sbiret`.

pub use crate::traits::GuestContext;

#[cfg(any(feature = "covh-multistep", feature = "covh-promote", feature = "covi"))]
use crate::abi::HostPhysAddr;
#[cfg(feature = "covh-multistep")]
use crate::abi::TvmCreateParams;
#[cfg(any(feature = "covh-multistep", feature = "covi"))]
use crate::abi::Wire;
use crate::abi::{
    CallHeader, CoveCall as _, CoveCallSet, CoveGuestCall, CoveHostCall, EXT_COVG, EXT_COVH,
    EXT_COVI, Error, FID_MASK, PAGE_SIZE_4K, Result, SbiRet, TSM_INFO_ALIGN, TVM_IDENTITY_SIZE,
    TsmState, covg, covh, covi, decode_with_sdid,
};
#[cfg(feature = "covi")]
use crate::abi::{CoveInterruptCall, TvmAiaParams};

#[cfg(any(feature = "covh-multistep", feature = "covi"))]
use crate::platform::MAX_WIRE_SIZE;
#[cfg(any(feature = "covh-multistep", feature = "covh-promote", feature = "covi"))]
use crate::platform::{HostMemory, Platform};
use crate::policy::{DispatchPolicy, ErrorPolicy};
#[cfg(feature = "covi")]
use crate::traits::CoveInterrupt;
use crate::traits::{CoveGuest, CoveHost, GuestAction, GuestOutcome, Tsm};

/// Applies `policy` to a vendor hook's `SbiRet`, decoding and re-encoding
/// errors through [`Tsm::error_code`] so vendor `AUTH`/`OUT_OF_MEMORY`
/// numbers stay intact. Vendor-private numeric codes pass through unchanged.
fn policy_ret<T: Tsm>(tsm: &T, policy: &DispatchPolicy, eid: u64, a6: u64, ret: SbiRet) -> SbiRet {
    if policy.errors == ErrorPolicy::Permissive || ret.is_success() {
        return ret;
    }
    let fid = a6 & FID_MASK;
    // First matching variant wins, so `Tsm::error_code` remaps should keep
    // distinct error variants on distinct numeric codes.
    for error in Error::ALL {
        if tsm.error_code(error) == ret.error {
            return sbi_err(tsm, policy.enforce_handler_error(eid, fid, error));
        }
    }
    ret
}

/// Builds a guest reply from a policy-checked outcome, zeroing the value on
/// `ForwardToHost` and encoding handler errors with `policy`.
fn finish_guest_reply<T: Tsm>(
    tsm: &T,
    policy: &DispatchPolicy,
    fid: u64,
    outcome: Result<GuestOutcome>,
) -> (SbiRet, GuestAction) {
    match outcome {
        Ok(out) => {
            let value = if out.action == GuestAction::ForwardToHost {
                0
            } else {
                out.value
            };
            (SbiRet::ok(value), out.action)
        }
        Err(error) => (
            sbi_err(tsm, policy.enforce_handler_error(EXT_COVG, fid, error)),
            GuestAction::Resume,
        ),
    }
}

fn dispatch_vendor_guest<T: Tsm>(
    tsm: &T,
    policy: &DispatchPolicy,
    a6: u64,
    ret: SbiRet,
    action: GuestAction,
) -> (SbiRet, GuestAction) {
    let fid = a6 & FID_MASK;
    let ret = policy_ret(tsm, policy, EXT_COVG, a6, ret);
    if !ret.is_success() {
        return (ret, GuestAction::Resume);
    }
    let outcome = policy.enforce_guest_outcome(fid, GuestOutcome::new(ret.value, action));
    finish_guest_reply(tsm, policy, fid, outcome)
}

/// The result of dispatching one CoVE ECALL, named after the caller.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum DispatchOutcome {
    /// An ECALL from the host (`guest` was `None`).
    Host(SbiRet),
    /// An ECALL from a TVM (`guest` was `Some`), plus the action the vCPU
    /// loop must take.
    Guest {
        /// The `sbiret` pair.
        ret: SbiRet,
        /// Resume the guest or forward the exit to the host.
        action: GuestAction,
    },
}

impl DispatchOutcome {
    /// Returns the `sbiret` pair.
    pub const fn ret(self) -> SbiRet {
        match self {
            Self::Host(ret) | Self::Guest { ret, .. } => ret,
        }
    }

    /// Returns the guest action for a TVM call.
    pub const fn guest_action(self) -> Option<GuestAction> {
        match self {
            Self::Guest { action, .. } => Some(action),
            Self::Host(_) => None,
        }
    }
}

// Generates the host entry points with `CoveInterrupt` only when `covi` is on.
// Stable Rust (including MSRV 1.88) rejects `#[cfg]` on `where` predicates.
macro_rules! define_host_ecall {
    ($($interrupt:path)?) => {
        /// Handles a COVH (and COVI with `covi`) ECALL from the host.
        /// COVG calls return `NotSupported`, so a host-only TSM does not need
        /// to implement [`CoveGuest`].
        pub fn handle_host_ecall<T>(tsm: &mut T, eid: u64, a6: u64, args: [u64; 6]) -> SbiRet
        where
            T: Tsm + CoveHost $(+ $interrupt)?,
        {
            handle_host_ecall_with_policy(tsm, eid, a6, args, &DispatchPolicy::PERMISSIVE)
        }

        /// [`handle_host_ecall`] with an explicit [`DispatchPolicy`].
        pub fn handle_host_ecall_with_policy<T>(
            tsm: &mut T,
            eid: u64,
            a6: u64,
            args: [u64; 6],
            policy: &DispatchPolicy,
        ) -> SbiRet
        where
            T: Tsm + CoveHost $(+ $interrupt)?,
        {
            if let Some(ret) = ready_gate(tsm, eid, a6) {
                return ret;
            }
            if let Some(ret) = check_header(tsm, a6) {
                return ret;
            }
            // COVG is a guest-only extension; reject it before any host vendor hook.
            if eid == EXT_COVG {
                return sbi_err(tsm, Error::NotSupported);
            }
            if let Some(ret) = tsm.vendor_call(eid, a6, args) {
                return policy_ret(tsm, policy, eid, a6, ret);
            }

            match decode_and_check(tsm.sdid(), eid, a6, &args) {
                Ok(CoveCallSet::Host(call)) => dispatch_host(tsm, call, policy),
                #[cfg(feature = "covi")]
                Ok(CoveCallSet::Interrupt(call)) => dispatch_interrupt(tsm, call, policy),
                #[cfg(not(feature = "covi"))]
                Ok(CoveCallSet::Interrupt(_)) => sbi_err(tsm, Error::NotSupported),
                Ok(CoveCallSet::Guest(_)) => sbi_err(tsm, Error::NotSupported),
                Err(error) => sbi_err(tsm, error),
            }
        }
    };
}

#[cfg(feature = "covi")]
define_host_ecall!(CoveInterrupt);
#[cfg(not(feature = "covi"))]
define_host_ecall!();

/// Rejects ECALLs arriving before the TSM is READY.
/// `GetTsmInfo` still works so the host can poll the state; other calls return
/// `SBI_ERR_FAILED`.
fn ready_gate<T: Tsm>(tsm: &T, eid: u64, a6: u64) -> Option<SbiRet> {
    if eid == EXT_COVH && (a6 & FID_MASK) == covh::GET_TSM_INFO {
        return None;
    }
    if tsm.state() != TsmState::Ready {
        return Some(sbi_err(tsm, Error::Failed));
    }
    None
}

/// Checks reserved bits and SDID in `a6` before the vendor hook runs.
/// Reserved bits must be zero and the SDID must match [`Tsm::sdid`].
fn check_header<T: Tsm>(tsm: &T, a6: u64) -> Option<SbiRet> {
    match CallHeader::parse(a6) {
        Ok(header) if header.sdid == tsm.sdid() => None,
        Ok(_) => Some(sbi_err(tsm, Error::InvalidParam)),
        Err(error) => Some(sbi_err(tsm, error)),
    }
}

// Generates the unified entry points with `CoveInterrupt` only when `covi` is on.
macro_rules! define_ecall {
    ($($interrupt:path)?) => {
        /// Handles one CoVE ECALL from the host or a running TVM.
        ///
        /// Pass `Some(ctx)` for every ECALL of a TVM, whatever its EID, and
        /// `None` for an ECALL of the host. The outcome variant names the
        /// caller: a TVM call always returns [`DispatchOutcome::Guest`] with
        /// a [`GuestAction`], never [`DispatchOutcome::Host`].
        pub fn handle_ecall<T>(
            tsm: &mut T,
            eid: u64,
            a6: u64,
            args: [u64; 6],
            guest: Option<GuestContext>,
        ) -> DispatchOutcome
        where
            T: Tsm + CoveHost + CoveGuest $(+ $interrupt)?,
        {
            handle_ecall_with_policy(tsm, eid, a6, args, guest, &DispatchPolicy::PERMISSIVE)
        }

        /// [`handle_ecall`] with an explicit [`DispatchPolicy`].
        pub fn handle_ecall_with_policy<T>(
            tsm: &mut T,
            eid: u64,
            a6: u64,
            args: [u64; 6],
            guest: Option<GuestContext>,
            policy: &DispatchPolicy,
        ) -> DispatchOutcome
        where
            T: Tsm + CoveHost + CoveGuest $(+ $interrupt)?,
        {
            match guest {
                Some(context) => {
                    let (ret, action) =
                        handle_guest_ecall_with_policy(tsm, eid, a6, args, context, policy);
                    DispatchOutcome::Guest { ret, action }
                }
                None => DispatchOutcome::Host(handle_host_ecall_with_policy(
                    tsm, eid, a6, args, policy,
                )),
            }
        }
    };
}

#[cfg(feature = "covi")]
define_ecall!(CoveInterrupt);
#[cfg(not(feature = "covi"))]
define_ecall!();

/// Handles a COVG ECALL from a running TVM's vCPU loop.
/// Returns the `sbiret` pair and the action to take. After READY and header
/// checks pass, non-COVG calls return `SBI_ERR_NOT_SUPPORTED` and
/// [`GuestAction::Resume`] locally.
pub fn handle_guest_ecall<T: CoveGuest>(
    tsm: &mut T,
    eid: u64,
    a6: u64,
    args: [u64; 6],
    context: GuestContext,
) -> (SbiRet, GuestAction) {
    handle_guest_ecall_with_policy(tsm, eid, a6, args, context, &DispatchPolicy::PERMISSIVE)
}

/// [`handle_guest_ecall`] with an explicit [`DispatchPolicy`].
pub fn handle_guest_ecall_with_policy<T: CoveGuest>(
    tsm: &mut T,
    eid: u64,
    a6: u64,
    args: [u64; 6],
    context: GuestContext,
    policy: &DispatchPolicy,
) -> (SbiRet, GuestAction) {
    if let Some(ret) = ready_gate(tsm, eid, a6) {
        return (ret, GuestAction::Resume);
    }
    if let Some(ret) = check_header(tsm, a6) {
        return (ret, GuestAction::Resume);
    }
    if eid != EXT_COVG {
        return (sbi_err(tsm, Error::NotSupported), GuestAction::Resume);
    }
    if let Some((ret, action)) = tsm.vendor_guest_call(context, eid, a6, args) {
        return dispatch_vendor_guest(tsm, policy, a6, ret, action);
    }

    match decode_and_check(tsm.sdid(), eid, a6, &args) {
        Ok(CoveCallSet::Guest(call)) => dispatch_guest(tsm, context, call, policy),
        // Answer host-only or unknown guest ECALLs locally; forwarding them
        // would feed guest-controlled COVH/COVI calls to the VMM parser.
        Ok(_) => (sbi_err(tsm, Error::NotSupported), GuestAction::Resume),
        Err(error) => (sbi_err(tsm, error), GuestAction::Resume),
    }
}

fn decode_and_check(expected_sdid: u8, eid: u64, a6: u64, args: &[u64; 6]) -> Result<CoveCallSet> {
    let call = decode_with_sdid(eid, a6, *args, expected_sdid)?;
    check_arg_alignment(eid, a6 & FID_MASK, args)?;
    Ok(call)
}

/// Enforces the pointer and region-length alignment rules of CoVE v0.7
/// (`spec/cove-v0.7.manifest.json`) before any handler runs or host memory is
/// read. Optional pointer arguments that may be 0 (`tvm_identity_addr`,
/// `tap_addr`) skip the check when 0.
///
/// Misaligned addresses return `InvalidAddress`, except for
/// `COVH.FinalizeTvm`, whose error table has no `INVALID_ADDRESS`
/// (`S:1103-1116`), where `InvalidParam` is returned. Zero or misaligned
/// region lengths return `InvalidParam` for `COVH.AddTvmMemoryRegion`,
/// `COVG.ShareMemoryRegion`, and `COVG.UnshareMemoryRegion` (`S:1239-1240`,
/// `S:2122-2124`, `S:2162-2164`), and `InvalidAddress` for
/// `COVG.AddMmioRegion` and `COVG.RemoveMmioRegion`, whose error tables omit
/// `INVALID_PARAM` (`S:2046-2050`, `S:2073-2077`). Pointer/length ranges
/// that wrap the address space return `InvalidAddress`.
#[allow(
    clippy::match_like_matches_macro,
    reason = "each arm names its FID feature gate"
)]
fn check_arg_alignment(eid: u64, fid: u64, args: &[u64; 6]) -> Result<()> {
    // Disabled FIDs must return `NotSupported`, not an alignment error.
    let enabled = match (eid, fid) {
        (EXT_COVH, covh::CONVERT_PAGES) => cfg!(feature = "covh-dynamic"),
        (EXT_COVH, covh::CREATE_TVM | covh::FINALIZE_TVM | covh::ADD_TVM_MEMORY_REGION) => {
            cfg!(feature = "covh-multistep")
        }
        (EXT_COVH, covh::PROMOTE_TO_TVM) => cfg!(feature = "covh-promote"),
        (
            EXT_COVH,
            covh::TVM_INVALIDATE_PAGES | covh::TVM_VALIDATE_PAGES | covh::TVM_REMOVE_PAGES,
        ) => cfg!(feature = "covh-demand-paging"),
        (EXT_COVG, covg::SHARE_MEMORY_REGION | covg::UNSHARE_MEMORY_REGION) => {
            cfg!(feature = "covh-shared")
        }
        (
            EXT_COVG,
            covg::GET_ATTESTATION_CAPABILITIES | covg::EXTEND_MEASUREMENT | covg::READ_MEASUREMENT,
        ) => cfg!(feature = "measurement"),
        (EXT_COVG, covg::GET_EVIDENCE) => cfg!(feature = "attestation-remote"),
        (EXT_COVG, covg::RETRIEVE_SECRET) => cfg!(feature = "attestation-local"),
        (EXT_COVI, covi::INIT_TVM_AIA) => cfg!(feature = "covi"),
        _ => true,
    };
    if !enabled {
        return Ok(());
    }
    fn aligned(value: u64, align: u64, optional: bool) -> bool {
        (optional && value == 0) || value.is_multiple_of(align)
    }
    let bad_address = match (eid, fid) {
        // GetTsmInfo (`S:750-752`) and ConvertPages (`S:898`).
        (EXT_COVH, covh::GET_TSM_INFO) => !aligned(args[0], TSM_INFO_ALIGN, false),
        (EXT_COVH, covh::CONVERT_PAGES) => !aligned(args[0], PAGE_SIZE_4K, false),
        // PromoteToTvm (8-byte aligned FDT and optional TAP GPAs,
        // `S:1135-1138`) and its optional 64-byte identity (`S:1100`).
        (EXT_COVH, covh::PROMOTE_TO_TVM) => {
            !aligned(args[0], 8, false)
                || !aligned(args[1], 8, true)
                || !aligned(args[3], TVM_IDENTITY_SIZE as u64, true)
        }
        // AddTvmMemoryRegion (`S:1227`) and CreateTvmVcpu (`S:1402`).
        (EXT_COVH, covh::ADD_TVM_MEMORY_REGION) => !aligned(args[1], PAGE_SIZE_4K, false),
        (EXT_COVH, covh::CREATE_TVM_VCPU) => !aligned(args[2], PAGE_SIZE_4K, false),
        // AddMmioRegion (`S:2036`), RemoveMmioRegion (`S:2063`),
        // ShareMemoryRegion (`S:2111`), UnshareMemoryRegion (`S:2153`),
        // GetAttestationCapabilities (`S:2238`), ExtendMeasurement (`S:2352`),
        // RetrieveSecret (`S:2441`), ReadMeasurement (`S:2482`).
        (
            EXT_COVG,
            covg::ADD_MMIO_REGION
            | covg::REMOVE_MMIO_REGION
            | covg::SHARE_MEMORY_REGION
            | covg::UNSHARE_MEMORY_REGION
            | covg::GET_ATTESTATION_CAPABILITIES
            | covg::EXTEND_MEASUREMENT
            | covg::RETRIEVE_SECRET
            | covg::READ_MEASUREMENT,
        ) => !aligned(args[0], PAGE_SIZE_4K, false),
        // GetEvidence (`S:2405-2406`).
        (EXT_COVG, covg::GET_EVIDENCE) => {
            !aligned(args[0], PAGE_SIZE_4K, false)
                || !aligned(args[2], PAGE_SIZE_4K, false)
                || !aligned(args[4], PAGE_SIZE_4K, false)
        }
        _ => false,
    };
    if bad_address {
        return Err(Error::InvalidAddress);
    }
    // FinalizeTvm (`S:1100`): optional 64-byte-aligned identity structure.
    if (eid, fid) == (EXT_COVH, covh::FINALIZE_TVM)
        && !aligned(args[3], TVM_IDENTITY_SIZE as u64, true)
    {
        return Err(Error::InvalidParam);
    }
    // Region lengths must be non-zero and 4 KiB-aligned (`S:1227`, `S:2036`,
    // `S:2063`, `S:2111`, `S:2153`), as must `GetAttestationCapabilities`
    // `caps_size` (`S:2238`, `S:2329`). `RetrieveSecret` `buf_size` must be
    // non-zero and at most one 4 KiB page (`S:2443-2444`, `S:2459`).
    let bad_len_param = match (eid, fid) {
        (EXT_COVH, covh::ADD_TVM_MEMORY_REGION) => {
            !aligned(args[2], PAGE_SIZE_4K, false) || args[2] == 0
        }
        (
            EXT_COVG,
            covg::SHARE_MEMORY_REGION
            | covg::UNSHARE_MEMORY_REGION
            | covg::GET_ATTESTATION_CAPABILITIES,
        ) => !aligned(args[1], PAGE_SIZE_4K, false) || args[1] == 0,
        (EXT_COVG, covg::RETRIEVE_SECRET) => !(1..=PAGE_SIZE_4K).contains(&args[1]),
        _ => false,
    };
    if bad_len_param {
        return Err(Error::InvalidParam);
    }
    if eid == EXT_COVG
        && matches!(fid, covg::ADD_MMIO_REGION | covg::REMOVE_MMIO_REGION)
        && (!aligned(args[1], PAGE_SIZE_4K, false) || args[1] == 0)
    {
        return Err(Error::InvalidAddress);
    }
    // Refuse ranges whose end wraps the address space before a handler
    // computes `addr + len`.
    let wraps = |addr: u64, len: u64| addr.checked_add(len).is_none();
    let bad_range = match (eid, fid) {
        (EXT_COVH, covh::GET_TSM_INFO | covh::CREATE_TVM) => wraps(args[0], args[1]),
        (
            EXT_COVH,
            covh::ADD_TVM_MEMORY_REGION
            | covh::TVM_INVALIDATE_PAGES
            | covh::TVM_VALIDATE_PAGES
            | covh::TVM_REMOVE_PAGES,
        ) => wraps(args[1], args[2]),
        (
            EXT_COVG,
            covg::ADD_MMIO_REGION
            | covg::REMOVE_MMIO_REGION
            | covg::SHARE_MEMORY_REGION
            | covg::UNSHARE_MEMORY_REGION
            | covg::GET_ATTESTATION_CAPABILITIES
            | covg::EXTEND_MEASUREMENT
            | covg::RETRIEVE_SECRET
            | covg::READ_MEASUREMENT,
        ) => wraps(args[0], args[1]),
        (EXT_COVG, covg::GET_EVIDENCE) => wraps(args[0], args[1]) || wraps(args[4], args[5]),
        (EXT_COVI, covi::INIT_TVM_AIA) => wraps(args[1], args[2]),
        _ => false,
    };
    if bad_range {
        return Err(Error::InvalidAddress);
    }
    Ok(())
}

fn dispatch_host<T: CoveHost>(tsm: &mut T, call: CoveHostCall, policy: &DispatchPolicy) -> SbiRet {
    use CoveHostCall::*;

    let fid = call.fid();
    let result: Result<u64> = match call {
        GetTsmInfo { dest_addr, len } => match to_usize(len) {
            Ok(len) => tsm
                .get_tsm_info(dest_addr, len)
                .map(|written| written as u64),
            Err(error) => Err(error),
        },
        #[cfg(feature = "covh-dynamic")]
        ConvertPages {
            base_page_address,
            num_pages,
        } => tsm.convert_pages(base_page_address, num_pages).map(|()| 0),
        #[cfg(feature = "covh-dynamic")]
        ReclaimPages {
            base_page_address,
            num_pages,
        } => tsm.reclaim_pages(base_page_address, num_pages).map(|()| 0),
        #[cfg(feature = "covh-dynamic")]
        InitiateGlobalFence => tsm.initiate_global_fence().map(|()| 0),
        #[cfg(feature = "covh-dynamic")]
        LocalFence => tsm.local_fence().map(|()| 0),
        #[cfg(not(feature = "covh-dynamic"))]
        ConvertPages { .. } | ReclaimPages { .. } | InitiateGlobalFence | LocalFence => {
            Err(Error::NotSupported)
        }
        #[cfg(feature = "covh-multistep")]
        CreateTvm {
            tvm_create_params_addr,
            tvm_create_params_len,
        } => match read_wire::<T, TvmCreateParams>(
            tsm,
            tvm_create_params_addr,
            tvm_create_params_len,
        ) {
            Ok(params) if !params.is_page_directory_aligned() => Err(Error::InvalidAddress),
            Ok(params) => tsm.create_tvm(params).map(|handle| handle.get()),
            Err(error) => Err(error),
        },
        #[cfg(feature = "covh-multistep")]
        FinalizeTvm {
            tvm_guest_id,
            entry_sepc,
            entry_arg,
            tvm_identity_addr,
        } => match read_identity(tsm, tvm_identity_addr) {
            Ok(identity) => tsm
                .finalize_tvm(tvm_guest_id, entry_sepc, entry_arg, identity.as_ref())
                .map(|()| 0),
            // FinalizeTvm's error table lacks INVALID_ADDRESS; remap only a
            // bad identity address and pass other errors (such as
            // FAILED) through unchanged.
            Err(Error::InvalidAddress) => Err(Error::InvalidParam),
            Err(error) => Err(error),
        },
        #[cfg(feature = "covh-promote")]
        PromoteToTvm {
            fdt_addr,
            tap_addr,
            entry_sepc,
            tvm_identity_addr,
        } => match read_identity(tsm, tvm_identity_addr) {
            Ok(identity) => tsm
                .promote_to_tvm(fdt_addr, tap_addr, entry_sepc, identity.as_ref())
                .map(|handle| handle.get()),
            // PromoteToTvm's error table (COVH FID 7) has INVALID_ADDRESS but
            // not INVALID_PARAM; remap INVALID_PARAM and pass other errors
            // (including a bad identity address) through unchanged.
            Err(Error::InvalidParam) => Err(Error::InvalidAddress),
            Err(error) => Err(error),
        },
        #[cfg(not(feature = "covh-promote"))]
        PromoteToTvm { .. } => Err(Error::NotSupported),
        DestroyTvm { tvm_guest_id } => tsm.destroy_tvm(tvm_guest_id).map(|()| 0),
        #[cfg(feature = "covh-multistep")]
        AddTvmMemoryRegion {
            tvm_guest_id,
            tvm_gpa_addr,
            region_len,
        } => tsm
            .add_tvm_memory_region(tvm_guest_id, tvm_gpa_addr, region_len)
            .map(|()| 0),
        #[cfg(feature = "covh-demand-paging")]
        AddTvmPageTablePages {
            tvm_guest_id,
            base_page_address,
            num_pages,
        } => tsm
            .add_tvm_page_table_pages(tvm_guest_id, base_page_address, num_pages)
            .map(|()| 0),
        #[cfg(feature = "covh-multistep")]
        AddTvmMeasuredPages {
            tvm_guest_id,
            source_address,
            dest_address,
            tsm_page_type,
            num_pages,
            tvm_guest_gpa,
        } => tsm
            .add_tvm_measured_pages(
                tvm_guest_id,
                source_address,
                dest_address,
                tsm_page_type,
                num_pages,
                tvm_guest_gpa,
            )
            .map(|()| 0),
        #[cfg(not(feature = "covh-multistep"))]
        CreateTvm { .. }
        | FinalizeTvm { .. }
        | AddTvmMemoryRegion { .. }
        | AddTvmMeasuredPages { .. } => Err(Error::NotSupported),
        #[cfg(feature = "covh-demand-paging")]
        AddTvmZeroPages {
            tvm_guest_id,
            base_page_address,
            tsm_page_type,
            num_pages,
            tvm_base_page_address,
        } => tsm
            .add_tvm_zero_pages(
                tvm_guest_id,
                base_page_address,
                tsm_page_type,
                num_pages,
                tvm_base_page_address,
            )
            .map(|()| 0),
        #[cfg(feature = "covh-shared")]
        AddTvmSharedPages {
            tvm_guest_id,
            base_page_address,
            tsm_page_type,
            num_pages,
            tvm_base_page_address,
        } => tsm
            .add_tvm_shared_pages(
                tvm_guest_id,
                base_page_address,
                tsm_page_type,
                num_pages,
                tvm_base_page_address,
            )
            .map(|()| 0),
        #[cfg(not(feature = "covh-shared"))]
        AddTvmSharedPages { .. } => Err(Error::NotSupported),
        CreateTvmVcpu {
            tvm_guest_id,
            tvm_vcpu_id,
            tvm_state_page_addr,
        } => tsm
            .create_tvm_vcpu(tvm_guest_id, tvm_vcpu_id, tvm_state_page_addr)
            .map(|()| 0),
        RunTvmVcpu {
            tvm_guest_id,
            tvm_vcpu_id,
        } => tsm.run_tvm_vcpu(tvm_guest_id, tvm_vcpu_id),
        #[cfg(feature = "covh-demand-paging")]
        TvmFence { tvm_guest_id } => tsm.initiate_tvm_fence(tvm_guest_id).map(|()| 0),
        #[cfg(feature = "covh-demand-paging")]
        TvmInvalidatePages {
            tvm_guest_id,
            gpa,
            length,
        } => tsm
            .tvm_invalidate_pages(tvm_guest_id, gpa, length)
            .map(|()| 0),
        #[cfg(feature = "covh-demand-paging")]
        TvmValidatePages {
            tvm_guest_id,
            gpa,
            length,
        } => tsm
            .tvm_validate_pages(tvm_guest_id, gpa, length)
            .map(|()| 0),
        #[cfg(feature = "covh-demand-paging")]
        TvmRemovePages {
            tvm_guest_id,
            gpa,
            length,
        } => tsm.tvm_remove_pages(tvm_guest_id, gpa, length).map(|()| 0),
        #[cfg(not(feature = "covh-demand-paging"))]
        AddTvmPageTablePages { .. }
        | AddTvmZeroPages { .. }
        | TvmFence { .. }
        | TvmInvalidatePages { .. }
        | TvmValidatePages { .. }
        | TvmRemovePages { .. } => Err(Error::NotSupported),
    };

    match result {
        Ok(value) => SbiRet::ok(value),
        Err(error) => sbi_err(tsm, policy.enforce_handler_error(EXT_COVH, fid, error)),
    }
}

fn dispatch_guest<T: CoveGuest>(
    tsm: &mut T,
    ctx: GuestContext,
    call: CoveGuestCall,
    policy: &DispatchPolicy,
) -> (SbiRet, GuestAction) {
    use CoveGuestCall::*;

    let fid = call.fid();
    let result: Result<GuestOutcome> = match call {
        AddMmioRegion {
            tvm_gpa_addr,
            region_len,
        } => tsm.add_mmio_region(ctx, tvm_gpa_addr, region_len),
        RemoveMmioRegion {
            tvm_gpa_addr,
            region_len,
        } => tsm.remove_mmio_region(ctx, tvm_gpa_addr, region_len),
        #[cfg(feature = "covh-shared")]
        ShareMemoryRegion {
            tvm_gpa_addr,
            region_len,
        } => tsm.share_memory_region(ctx, tvm_gpa_addr, region_len),
        #[cfg(feature = "covh-shared")]
        UnshareMemoryRegion {
            tvm_gpa_addr,
            region_len,
        } => tsm.unshare_memory_region(ctx, tvm_gpa_addr, region_len),
        #[cfg(not(feature = "covh-shared"))]
        ShareMemoryRegion { .. } | UnshareMemoryRegion { .. } => Err(Error::NotSupported),
        AllowExternalInterrupt { interrupt_id } => tsm.allow_external_interrupt(ctx, interrupt_id),
        DenyExternalInterrupt { interrupt_id } => tsm.deny_external_interrupt(ctx, interrupt_id),
        #[cfg(feature = "measurement")]
        GetAttestationCapabilities {
            tvm_gpa_cap_addr,
            caps_size,
        } => tsm.get_attestation_capabilities(ctx, tvm_gpa_cap_addr, caps_size),
        #[cfg(feature = "measurement")]
        ExtendMeasurement {
            msmt_buf_addr,
            msmt_buf_len,
            msmt_index,
        } => tsm.extend_measurement(ctx, msmt_buf_addr, msmt_buf_len, msmt_index),
        #[cfg(feature = "attestation-remote")]
        GetEvidence {
            pub_key_addr,
            pub_key_size,
            challenge_data_addr,
            cert_format,
            cert_addr_out,
            cert_size,
        } => tsm.get_evidence(
            ctx,
            pub_key_addr,
            pub_key_size,
            challenge_data_addr,
            cert_format,
            cert_addr_out,
            cert_size,
        ),
        #[cfg(feature = "attestation-local")]
        RetrieveSecret { buf_addr, buf_size } => tsm.retrieve_secret(ctx, buf_addr, buf_size),
        #[cfg(feature = "measurement")]
        ReadMeasurement {
            msmt_buf_addr_out,
            msmt_buf_size,
            msmt_index,
        } => tsm.read_measurement(ctx, msmt_buf_addr_out, msmt_buf_size, msmt_index),
        #[cfg(not(feature = "measurement"))]
        GetAttestationCapabilities { .. } | ExtendMeasurement { .. } | ReadMeasurement { .. } => {
            Err(Error::NotSupported)
        }
        #[cfg(not(feature = "attestation-remote"))]
        GetEvidence { .. } => Err(Error::NotSupported),
        #[cfg(not(feature = "attestation-local"))]
        RetrieveSecret { .. } => Err(Error::NotSupported),
    };

    let outcome = match result {
        Ok(out) => policy.enforce_guest_outcome(fid, out),
        Err(error) => Err(error),
    };
    finish_guest_reply(tsm, policy, fid, outcome)
}

#[cfg(feature = "covi")]
fn dispatch_interrupt<T: CoveInterrupt>(
    tsm: &mut T,
    call: CoveInterruptCall,
    policy: &DispatchPolicy,
) -> SbiRet {
    use CoveInterruptCall::*;

    let fid = call.fid();
    let result: Result<()> = match call {
        InitTvmAia {
            tvm_guest_id,
            tvm_aia_params_addr,
            tvm_aia_params_len,
        } => match read_wire::<T, TvmAiaParams>(tsm, tvm_aia_params_addr, tvm_aia_params_len) {
            Ok(params) => match params.validate() {
                Ok(()) => tsm.init_tvm_aia(tvm_guest_id, params),
                Err(error) => Err(error),
            },
            Err(error) => Err(error),
        },
        SetTvmAiaCpuImsicAddr {
            tvm_guest_id,
            tvm_vcpu_id,
            tvm_vcpu_imsic_gpa,
        } => tsm.set_tvm_aia_cpu_imsic_addr(tvm_guest_id, tvm_vcpu_id, tvm_vcpu_imsic_gpa),
        ConvertAiaImsic { imsic_page_addr } => tsm.convert_aia_imsic(imsic_page_addr),
        ReclaimTvmAiaImsic { imsic_page_addr } => tsm.reclaim_tvm_aia_imsic(imsic_page_addr),
        BindAiaImsic {
            tvm_guest_id,
            tvm_vcpu_id,
            imsic_mask,
        } => tsm.bind_aia_imsic(tvm_guest_id, tvm_vcpu_id, imsic_mask),
        UnbindAiaImsicBegin {
            tvm_guest_id,
            tvm_vcpu_id,
        } => tsm.unbind_aia_imsic_begin(tvm_guest_id, tvm_vcpu_id),
        UnbindAiaImsicEnd {
            tvm_guest_id,
            tvm_vcpu_id,
        } => tsm.unbind_aia_imsic_end(tvm_guest_id, tvm_vcpu_id),
        InjectTvmCpu {
            tvm_guest_id,
            tvm_vcpu_id,
            interrupt_id,
        } => tsm.inject_tvm_cpu(tvm_guest_id, tvm_vcpu_id, interrupt_id),
        RebindAiaImsicBegin {
            tvm_guest_id,
            tvm_vcpu_id,
            imsic_mask,
        } => tsm.rebind_aia_imsic_begin(tvm_guest_id, tvm_vcpu_id, imsic_mask),
        RebindAiaImsicClone {
            tvm_guest_id,
            tvm_vcpu_id,
        } => tsm.rebind_aia_imsic_clone(tvm_guest_id, tvm_vcpu_id),
        RebindAiaImsicEnd {
            tvm_guest_id,
            tvm_vcpu_id,
        } => tsm.rebind_aia_imsic_end(tvm_guest_id, tvm_vcpu_id),
    };

    match result {
        Ok(()) => SbiRet::ok(0),
        Err(error) => sbi_err(tsm, policy.enforce_handler_error(EXT_COVI, fid, error)),
    }
}

fn sbi_err<T: Tsm>(tsm: &T, error: Error) -> SbiRet {
    SbiRet {
        error: tsm.error_code(error),
        value: 0,
    }
}

fn to_usize(value: u64) -> Result<usize> {
    match usize::try_from(value) {
        Ok(value) => Ok(value),
        Err(_) => Err(Error::InvalidParam),
    }
}

#[cfg(any(feature = "covh-multistep", feature = "covi"))]
fn read_wire<T, W>(tsm: &mut T, addr: HostPhysAddr, len: u64) -> Result<W>
where
    T: Tsm,
    W: Wire,
{
    // The spec only requires a valid physical address; copying through a byte
    // buffer needs no alignment. `read_host` checks if address 0 is mapped.
    if len < W::SIZE as u64 {
        return Err(Error::InvalidParam);
    }
    // Monomorphization-time check (not a release runtime assert).
    const { assert!(W::SIZE <= MAX_WIRE_SIZE) };

    let mut buffer = [0u8; MAX_WIRE_SIZE];
    // `read_host` validates the range into this local `W::SIZE`-byte buffer.
    tsm.platform()
        .memory()
        .read_host(addr, &mut buffer[..W::SIZE])?;
    W::decode_from(&buffer[..W::SIZE])
}

#[cfg(any(feature = "covh-multistep", feature = "covh-promote"))]
fn read_identity<T: Tsm>(
    tsm: &mut T,
    addr: HostPhysAddr,
) -> Result<Option<[u8; TVM_IDENTITY_SIZE]>> {
    if addr.get() == 0 {
        return Ok(None);
    }

    let mut identity = [0u8; TVM_IDENTITY_SIZE];
    tsm.platform().memory().read_host(addr, &mut identity)?;
    Ok(Some(identity))
}
