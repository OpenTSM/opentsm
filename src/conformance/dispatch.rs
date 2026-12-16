//! Dispatcher property and role-isolation checks for a [`TsmDriver`].

use alloc::format;
use alloc::vec::Vec;

use crate::abi::{
    EXT_COVG, EXT_COVH, EXT_COVI, EXT_SUPD, Error, FID_MASK, RESERVED_MASK, TsmCapabilities,
    TsmPageType, TsmState, covg, covh, covi, spec::SPEC_FUNCTIONS,
};

use crate::conformance::driver::{GuestContext, TsmDriver, guest_ctx};
use crate::conformance::{ConformanceError, ConformanceResult, SplitMix64};

const BOUNDARY_ARGS: [u64; 14] = [
    0,
    1,
    15,
    16,
    31,
    32,
    47,
    48,
    49,
    63,
    64,
    65,
    0x1000_0000,
    u64::MAX,
];

fn pick_arg(rng: &mut SplitMix64) -> u64 {
    if rng.next() & 1 == 0 {
        BOUNDARY_ARGS[(rng.next() as usize) % BOUNDARY_ARGS.len()]
    } else {
        rng.next()
    }
}

/// Feeds `iterations` arbitrary `(eid, a6, args, guest)` inputs to `driver`.
/// Checks that reserved `a6` bits are rejected and guest and host roles stay
/// isolated. Half of the inputs carry a valid SDID-0 header to reach decoders.
pub fn check_properties<D: TsmDriver>(driver: &mut D, iterations: usize) -> ConformanceResult {
    let mut rng = SplitMix64(0xD159_A7C4_0001);
    let eids = [
        EXT_COVH,
        EXT_COVI,
        EXT_COVG,
        EXT_SUPD,
        0,
        0x1234_5678,
        u64::MAX,
    ];

    for step in 0..iterations {
        let eid = eids[(rng.next() as usize) % eids.len()];
        let a6 = if step & 1 == 0 {
            rng.next()
        } else {
            rng.next() % 32
        };
        let args = [
            pick_arg(&mut rng),
            pick_arg(&mut rng),
            pick_arg(&mut rng),
            pick_arg(&mut rng),
            pick_arg(&mut rng),
            pick_arg(&mut rng),
        ];
        let guest = if rng.next() & 1 == 0 {
            Some(guest_ctx(rng.next() & 0xFF, rng.next() & 0xF))
        } else {
            None
        };

        let out = driver.ecall(eid, a6, args, guest);

        // Reserved bits in a6 ([25:16] and [63:32]) must be rejected.
        if (a6 & RESERVED_MASK) != 0 && out.ret.is_success() {
            return Err(ConformanceError::new(
                "dispatch",
                format!("eid={eid:#x} a6={a6:#x} with reserved bits set succeeded"),
            ));
        }

        // A guest context must not invoke COVH or COVI.
        if guest.is_some() && eid != EXT_COVG && out.ret.is_success() {
            return Err(ConformanceError::new(
                "dispatch",
                format!("guest context called host extension eid={eid:#x} a6={a6:#x}"),
            ));
        }

        // COVG without a guest context must fail.
        if guest.is_none() && eid == EXT_COVG && out.ret.is_success() {
            return Err(ConformanceError::new(
                "dispatch",
                format!(
                    "COVG fid={} succeeded without a GuestContext",
                    a6 & FID_MASK
                ),
            ));
        }
    }

    // Sweep reserved bits [16..=25] and [32..=63] on each standard FID
    // to verify no FID path bypasses header checks.
    for func in SPEC_FUNCTIONS {
        if func.ext == "SUPD" {
            continue;
        }
        for bit in (16..=25).chain(32..=63) {
            let a6 = func.fid | (1u64 << bit);
            let guest = if func.ext == "COVG" {
                Some(guest_ctx(1, 0))
            } else {
                None
            };
            let out = driver.ecall(func.eid, a6, [0; 6], guest);
            if out.ret.is_success() {
                return Err(ConformanceError::new(
                    "dispatch",
                    format!("{} accepted reserved a6 bit {bit}", func.name),
                ));
            }
        }
    }
    Ok(())
}

/// Sends every COVH and COVI FID with a guest context, and every COVG FID
/// without one, to verify guests and the host stay on their own side of
/// the CoVE role boundary.
pub fn check_role_isolation<D: TsmDriver>(driver: &mut D) -> ConformanceResult {
    let ctx = Some(guest_ctx(1, 0));
    for (eid, fids) in [(EXT_COVH, covh::ALL), (EXT_COVI, covi::ALL)] {
        for &fid in fids {
            let out = driver.ecall(eid, fid, [0x1000; 6], ctx);
            if out.ret.is_success() {
                return Err(ConformanceError::new(
                    "dispatch",
                    format!("guest context executed host eid={eid:#x} fid={fid}"),
                ));
            }
        }
    }
    for &fid in covg::ALL {
        let out = driver.ecall(EXT_COVG, fid, [0x1000; 6], None);
        if out.ret.is_success() {
            return Err(ConformanceError::new(
                "dispatch",
                format!("COVG fid={fid} succeeded without a GuestContext"),
            ));
        }
    }
    Ok(())
}

/// Cross-checks advertised [`TsmCapabilities`] bits against implemented FIDs.
/// If a capability bit is set, at least one FID gated by it must not return
/// `NotSupported` for a well-formed call; unrecognized numeric error codes
/// fail conformance rather than counting as implemented.
///
/// Probes issue real calls (page conversion/reclaim, fences, page-table
/// ops); run against a test TSM or an isolated harness, not a live TSM.
pub fn check_capability_consistency<D: TsmDriver>(driver: &mut D) -> ConformanceResult {
    let Some(info) = driver.tsm_info() else {
        return Ok(());
    };
    if info.tsm_state != TsmState::Ready {
        return Ok(());
    }
    let caps = info.tsm_capabilities;
    let ctx = Some(guest_ctx(1, 0));

    let mut unknown_code: Option<(u64, u64, i64)> = None;
    let mut probe = |eid: u64, fid: u64, args: [u64; 6], guest| -> bool {
        let out = driver.ecall(eid, fid, args, guest);
        if out.ret.error != 0 {
            match Error::try_from_code(out.ret.error) {
                Some(Error::NotSupported) => return false,
                Some(_) => {}
                None if unknown_code.is_none() => unknown_code = Some((eid, fid, out.ret.error)),
                None => {}
            }
        }
        true
    };

    if caps.contains(TsmCapabilities::PROMOTE_TVM)
        && !probe(
            EXT_COVH,
            covh::PROMOTE_TO_TVM,
            [0x1000, 0, 0x2000, 0, 0, 0],
            None,
        )
    {
        return Err(ConformanceError::new(
            "dispatch",
            "PROMOTE_TVM set but COVH FID 7 returns NOT_SUPPORTED",
        ));
    }

    if caps.contains(TsmCapabilities::AIA) {
        let any_aia = covi::ALL
            .iter()
            .any(|&fid| probe(EXT_COVI, fid, [0x1000; 6], None));
        if !any_aia {
            return Err(ConformanceError::new(
                "dispatch",
                "AIA set but every COVI FID returns NOT_SUPPORTED",
            ));
        }
    }

    let attest_args = [0x8000_0000, 4096, 0, 1, 0x8000_1000, 4096];
    if (caps.contains(TsmCapabilities::ATTESTATION_LOCAL)
        || caps.contains(TsmCapabilities::ATTESTATION_REMOTE))
        && ![
            covg::GET_ATTESTATION_CAPABILITIES,
            covg::EXTEND_MEASUREMENT,
            covg::READ_MEASUREMENT,
        ]
        .iter()
        .any(|&fid| probe(EXT_COVG, fid, attest_args, ctx))
    {
        return Err(ConformanceError::new(
            "dispatch",
            "Attestation set but COVG measurement FIDs (6, 7, 10) all return NOT_SUPPORTED",
        ));
    }

    if caps.contains(TsmCapabilities::ATTESTATION_REMOTE)
        && !probe(
            EXT_COVG,
            covg::GET_EVIDENCE,
            [0x8000_0000, 4096, 0x8000_1000, 1, 0x8000_2000, 4096],
            ctx,
        )
    {
        return Err(ConformanceError::new(
            "dispatch",
            "ATTESTATION_REMOTE set but COVG FID 8 returns NOT_SUPPORTED",
        ));
    }

    if caps.contains(TsmCapabilities::ATTESTATION_LOCAL)
        && !probe(EXT_COVG, covg::RETRIEVE_SECRET, attest_args, ctx)
    {
        return Err(ConformanceError::new(
            "dispatch",
            "ATTESTATION_LOCAL set but COVG FID 9 returns NOT_SUPPORTED",
        ));
    }

    if caps.contains(TsmCapabilities::MEMORY_ALLOCATION) {
        // Probe conversion on a page distinct from the demand-paging probes below.
        let any_conversion = [
            covh::CONVERT_PAGES,
            covh::RECLAIM_PAGES,
            covh::GLOBAL_FENCE,
            covh::LOCAL_FENCE,
        ]
        .iter()
        .any(|&fid| probe(EXT_COVH, fid, [0x4004_0000, 1, 0, 0, 0, 0], None));
        if any_conversion {
            probe(EXT_COVH, covh::GLOBAL_FENCE, [0; 6], None);
            probe(EXT_COVH, covh::LOCAL_FENCE, [0; 6], None);
        }
        let any_mem = [
            covh::ADD_TVM_PAGE_TABLE_PAGES,
            covh::ADD_TVM_ZERO_PAGES,
            covh::TVM_FENCE,
            covh::TVM_INVALIDATE_PAGES,
            covh::TVM_VALIDATE_PAGES,
            covh::TVM_REMOVE_PAGES,
        ]
        .iter()
        .any(|&fid| {
            probe(
                EXT_COVH,
                fid,
                [
                    1,
                    0x4000_0000,
                    TsmPageType::Page4k as u64,
                    1,
                    0x8000_0000,
                    0,
                ],
                None,
            )
        });
        if !any_conversion && !any_mem {
            return Err(ConformanceError::new(
                "dispatch",
                "MEMORY_ALLOCATION set but all memory FIDs return NOT_SUPPORTED",
            ));
        }
    }

    if let Some((eid, fid, code)) = unknown_code {
        return Err(ConformanceError::new(
            "dispatch",
            format!("eid={eid:#x} fid={fid} returned unknown error code {code}"),
        ));
    }

    Ok(())
}

/// Converse of [`check_capability_consistency`]: for every advertised
/// capability bit that is `0`, probe the FIDs gated by that capability and
/// require that none returns `Ok`.
///
/// Accepts `NotSupported` (returned by `opentsm` before reading parameter
/// blocks when the corresponding feature is compiled out) or an in-table
/// error (such as the fallback produced under `ErrorPolicy::Clamp`).
/// `MRIF` has no separate FID set, and `COVH.AddTvmSharedPages` /
/// `COVG.ShareMemoryRegion` are not probed for `MEMORY_ALLOCATION = 0`
/// because statically partitioned DM3 TSMs still map host-allocated shared
/// buffers.
pub fn check_capability_converse<D: TsmDriver>(driver: &mut D) -> ConformanceResult {
    let Some(info) = driver.tsm_info() else {
        return Ok(());
    };
    if info.tsm_state != TsmState::Ready {
        return Ok(());
    }
    let caps = info.tsm_capabilities;
    let ctx = Some(guest_ctx(1, 0));

    let mut reject = |bit: &str,
                      eid: u64,
                      fid: u64,
                      args: [u64; 6],
                      guest: Option<GuestContext>|
     -> ConformanceResult {
        let out = driver.ecall(eid, fid, args, guest);
        if out.ret.error != 0 {
            let Some(err) = Error::try_from_code(out.ret.error) else {
                return Err(ConformanceError::new(
                    "dispatch",
                    format!(
                        "eid={eid:#x} fid={fid} returned unknown error code {}",
                        out.ret.error
                    ),
                ));
            };
            if err == Error::NotSupported {
                return Ok(());
            }
            if crate::abi::spec::lookup_function(eid, fid)
                .is_some_and(|func| func.allows_error(err))
            {
                return Ok(());
            }
        }
        Err(ConformanceError::new(
            "dispatch",
            format!(
                "{bit} is 0 but eid={eid:#x} fid={fid} returned {:?}",
                out.ret
            ),
        ))
    };

    if !caps.contains(TsmCapabilities::PROMOTE_TVM) {
        reject(
            "PROMOTE_TVM",
            EXT_COVH,
            covh::PROMOTE_TO_TVM,
            [0x1000, 0, 0x2000, 0, 0, 0],
            None,
        )?;
    }

    if !caps.contains(TsmCapabilities::AIA) {
        for &fid in covi::ALL {
            reject("AIA", EXT_COVI, fid, [0x1000; 6], None)?;
        }
    }

    let local_attest = caps.contains(TsmCapabilities::ATTESTATION_LOCAL);
    let remote_attest = caps.contains(TsmCapabilities::ATTESTATION_REMOTE);
    let attest_args = [0x8000_0000, 4096, 0, 1, 0x8000_1000, 4096];
    if !local_attest {
        reject(
            "ATTESTATION_LOCAL",
            EXT_COVG,
            covg::RETRIEVE_SECRET,
            attest_args,
            ctx,
        )?;
    }
    if !local_attest && !remote_attest {
        for fid in [
            covg::GET_ATTESTATION_CAPABILITIES,
            covg::EXTEND_MEASUREMENT,
            covg::READ_MEASUREMENT,
        ] {
            reject("Attestation", EXT_COVG, fid, attest_args, ctx)?;
        }
    }
    if !remote_attest {
        reject(
            "ATTESTATION_REMOTE",
            EXT_COVG,
            covg::GET_EVIDENCE,
            [0x8000_0000, 4096, 0x8000_1000, 1, 0x8000_2000, 4096],
            ctx,
        )?;
    }

    if !caps.contains(TsmCapabilities::MEMORY_ALLOCATION) {
        for fid in [
            covh::CONVERT_PAGES,
            covh::RECLAIM_PAGES,
            covh::GLOBAL_FENCE,
            covh::LOCAL_FENCE,
        ] {
            reject(
                "MEMORY_ALLOCATION",
                EXT_COVH,
                fid,
                [0x4000_0000, 1, 0, 0, 0, 0],
                None,
            )?;
        }
        for fid in [
            covh::ADD_TVM_PAGE_TABLE_PAGES,
            covh::ADD_TVM_ZERO_PAGES,
            covh::TVM_FENCE,
            covh::TVM_INVALIDATE_PAGES,
            covh::TVM_VALIDATE_PAGES,
            covh::TVM_REMOVE_PAGES,
        ] {
            reject(
                "MEMORY_ALLOCATION",
                EXT_COVH,
                fid,
                [
                    1,
                    0x4000_0000,
                    TsmPageType::Page4k as u64,
                    1,
                    0x8000_0000,
                    0,
                ],
                None,
            )?;
        }
    }

    Ok(())
}

/// Probes `(eid, fids)` with malformed and well-formed arguments and requires
/// `NotSupported` every time. Use this to verify that FIDs omitted from a
/// deployment profile fail closed at the dispatcher instead of reaching a
/// handler or parameter decoder.
pub fn check_fids_unsupported<D: TsmDriver>(
    driver: &mut D,
    eid: u64,
    fids: &[u64],
) -> ConformanceResult {
    let ctx = Some(guest_ctx(1, 0));
    // Keep enum fields (such as `tsm_page_type` in a2/a3) at 0 so register
    // decoding succeeds and every probe reaches the TSM's dispatch boundary.
    let probes: [([u64; 6], Option<GuestContext>); 3] = if eid == EXT_COVG {
        [
            ([0; 6], ctx),
            (
                [u64::MAX, u64::MAX, 0, 0, 0, 0],
                Some(guest_ctx(u64::MAX, 0)),
            ),
            ([0x8000_0000, 4096, 0, 1, 0x8000_1000, 4096], ctx),
        ]
    } else {
        [
            ([0; 6], None),
            ([u64::MAX, u64::MAX, 0, 0, u64::MAX, u64::MAX], None),
            ([0x1000_0000, 4096, 0, 0, 1, 0x8000_0000], None),
        ]
    };
    for &fid in fids {
        for (args, guest) in probes {
            let out = driver.ecall(eid, fid, args, guest);
            if out.ret.error() != Some(Error::NotSupported) {
                return Err(ConformanceError::new(
                    "dispatch",
                    format!(
                        "omitted eid={eid:#x} fid={fid} returned {:?} instead of NOT_SUPPORTED",
                        out.ret
                    ),
                ));
            }
        }
    }
    Ok(())
}

/// Failure inputs for each function, used by [`crate::conformance::errors`].
pub(crate) fn failure_probes(eid: u64, fid: u64) -> Vec<([u64; 6], Option<GuestContext>)> {
    // InitiateGlobalFence and LocalFence take no arguments (S:943, S:966), so
    // they have no malformed argument encoding to reject.
    if eid == EXT_COVH && (fid == covh::GLOBAL_FENCE || fid == covh::LOCAL_FENCE) {
        return Vec::new();
    }
    let mut probes = Vec::new();
    if eid == EXT_COVG
        && (fid == covg::ALLOW_EXTERNAL_INTERRUPT || fid == covg::DENY_EXTERNAL_INTERRUPT)
    {
        // Interrupt 0 and InterruptId::ALL (u64::MAX) are valid IDs, so probe
        // an unknown guest context and an interrupt ID outside the valid set.
        probes.push(([0; 6], Some(guest_ctx(u64::MAX, 0))));
        probes.push(([u64::MAX; 6], Some(guest_ctx(u64::MAX, 0))));
        probes.push(([u64::MAX - 1, 0, 0, 0, 0, 0], Some(guest_ctx(0x1000, 0))));
        return probes;
    }
    let ctx = if eid == EXT_COVG {
        Some(guest_ctx(u64::MAX, 0))
    } else {
        None
    };
    // Misaligned or null addresses, zero lengths, bad handles and enums.
    probes.push(([0; 6], ctx));
    probes.push(([u64::MAX; 6], ctx));
    probes.push(([3, 7, u64::MAX, 99, u64::MAX, 5], ctx));
    if eid == EXT_COVG {
        // Probe with a plausible TVM handle so handlers get past handle checks.
        probes.push(([0; 6], Some(guest_ctx(0x1000, 0))));
    }
    probes
}
