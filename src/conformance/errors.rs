//! Per-FID error vocabulary conformance checks.

use alloc::format;

use crate::abi::{
    COVE_FID_END, EXT_COVG, EXT_COVH, EXT_COVI, Error,
    spec::{SPEC_FUNCTIONS, SpecFunction},
};

use crate::conformance::dispatch::{check_capability_consistency, failure_probes};
use crate::conformance::driver::{TsmDriver, guest_ctx};
use crate::conformance::{CheckOptions, ConformanceError, ConformanceResult};

/// Policy for raw `NotSupported` errors on unimplemented FIDs.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum RawNotSupported {
    /// Allows `SBI_ERR_NOT_SUPPORTED` (opentsm denies optional FIDs by
    /// default).
    Allowed,
    /// Requires every error to come from the error table of the FID.
    Forbidden,
}

/// Checks raw errors from `driver` against the CoVE v0.7 error table of each
/// FID in [`SPEC_FUNCTIONS`], using malformed inputs. Returning `Ok` for a
/// malformed input fails the check. Use a non-clamping dispatcher so
/// out-of-table errors are not masked. Returns probe count.
pub fn check_raw_vocabulary<D: TsmDriver>(
    driver: &mut D,
    not_supported: RawNotSupported,
) -> ConformanceResult<usize> {
    check_raw_vocabulary_with_options(driver, not_supported, CheckOptions::default())
}

/// [`check_raw_vocabulary`] with explicit [`CheckOptions`].
pub fn check_raw_vocabulary_with_options<D: TsmDriver>(
    driver: &mut D,
    not_supported: RawNotSupported,
    options: CheckOptions,
) -> ConformanceResult<usize> {
    let mut probes = check_vocabulary_probes(driver, options, "raw ", |func, err| {
        (err == Error::NotSupported && not_supported == RawNotSupported::Allowed)
            || func.allows_error(err)
    })?;
    probes += check_unknown_fids_with_options(driver, options)?;
    Ok(probes)
}

/// Checks errors returned for malformed inputs on each standard FID against
/// the permitted vocabulary: `NOT_SUPPORTED`, an error in the FID's CoVE v0.7
/// table, or `INVALID_STATE` for foreign TSM transport gating. Returning `Ok`
/// for a malformed input fails the check.
pub fn check_error_vocabulary<D: TsmDriver>(driver: &mut D) -> ConformanceResult {
    check_error_vocabulary_with(driver, true)
}

/// [`check_error_vocabulary`] with a flag to allow transport `INVALID_STATE`.
pub fn check_error_vocabulary_with<D: TsmDriver>(
    driver: &mut D,
    allow_transport_errors: bool,
) -> ConformanceResult {
    check_error_vocabulary_with_options(driver, allow_transport_errors, CheckOptions::default())
}

/// [`check_error_vocabulary_with`] with explicit [`CheckOptions`].
pub fn check_error_vocabulary_with_options<D: TsmDriver>(
    driver: &mut D,
    allow_transport_errors: bool,
    options: CheckOptions,
) -> ConformanceResult {
    check_capability_consistency(driver)?;
    check_vocabulary_probes(driver, options, "", |func, err| {
        err == Error::NotSupported
            || func.allows_error(err)
            || (allow_transport_errors && err == Error::InvalidState)
    })?;
    check_unknown_fids_with_options(driver, options)?;
    Ok(())
}

fn check_vocabulary_probes<D, F>(
    driver: &mut D,
    options: CheckOptions,
    label: &str,
    accepts: F,
) -> ConformanceResult<usize>
where
    D: TsmDriver,
    F: Fn(&SpecFunction, Error) -> bool,
{
    let mut probes = 0usize;
    for func in SPEC_FUNCTIONS {
        if func.ext == "SUPD" {
            continue;
        }
        for (args, guest) in failure_probes(func.eid, func.fid) {
            probes += 1;
            let out = driver.ecall(func.eid, func.fid, args, guest);
            if out.ret.is_success() {
                if options.allow_permissive_success {
                    continue;
                }
                return Err(ConformanceError::new(
                    "errors",
                    format!(
                        "{} (FID {}) accepted malformed input {args:#x?} with {:?}",
                        func.name, func.fid, out.ret
                    ),
                ));
            }
            let Some(err) = Error::try_from_code(out.ret.error) else {
                return Err(ConformanceError::new(
                    "errors",
                    format!(
                        "{} (FID {}) {label}error {} is not a known SBI error code",
                        func.name, func.fid, out.ret.error
                    ),
                ));
            };
            if accepts(func, err) {
                continue;
            }
            return Err(ConformanceError::new(
                "errors",
                format!(
                    "{} (FID {}) {label}{err:?} outside CoVE v0.7 error table {:?}",
                    func.name, func.fid, func.errors
                ),
            ));
        }
    }
    Ok(probes)
}

/// Checks that reserved FIDs inside the CoVE function range are rejected.
pub fn check_unknown_fids<D: TsmDriver>(driver: &mut D) -> ConformanceResult<usize> {
    check_unknown_fids_with_options(driver, CheckOptions::default())
}

/// [`check_unknown_fids`] with explicit [`CheckOptions`].
pub fn check_unknown_fids_with_options<D: TsmDriver>(
    driver: &mut D,
    options: CheckOptions,
) -> ConformanceResult<usize> {
    let mut probes = 0usize;
    for eid in [EXT_COVH, EXT_COVI, EXT_COVG] {
        let guest = if eid == EXT_COVG {
            Some(guest_ctx(0x1000, 0))
        } else {
            None
        };
        for fid in [100, COVE_FID_END] {
            probes += 1;
            let out = driver.ecall(eid, fid, [0; 6], guest);
            if out.ret.is_success() {
                if !options.allow_permissive_success {
                    return Err(ConformanceError::new(
                        "errors",
                        format!(
                            "unknown eid={eid:#x} fid={fid} succeeded with {:?}",
                            out.ret
                        ),
                    ));
                }
            } else if Error::try_from_code(out.ret.error).is_none() {
                return Err(ConformanceError::new(
                    "errors",
                    format!(
                        "unknown eid={eid:#x} fid={fid} returned unrecognized error {}",
                        out.ret.error
                    ),
                ));
            }
        }
    }
    Ok(probes)
}
