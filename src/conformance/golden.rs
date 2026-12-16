//! Golden ABI vectors from `spec/cove-v0.7.manifest.json`: raw register
//! tuples `(eid, a6, [a0..a5])` and struct byte layouts from `sbi_cove.adoc`.
//! Non-Rust TSM harnesses read `data/cove-v0.7.golden.json` instead.

use alloc::format;

use crate::abi::{EXT_COVG, Error, FID_MASK, spec::SPEC_FUNCTIONS};
use crate::conformance::driver::{TsmDriver, guest_ctx};
use crate::conformance::{ConformanceError, ConformanceResult};

/// Raw register golden vector for one CoVE function.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct GoldenCall {
    /// Extension short name.
    pub ext: &'static str,
    /// Raw `a7` extension ID.
    pub eid: u64,
    /// Raw `a6` value (FID in `[15:0]`, SDID 0).
    pub a6: u64,
    /// C function name from the spec.
    pub name: &'static str,
    /// Expected Rust call variant name.
    pub variant: &'static str,
    /// Raw `a0..a5` registers with a distinct sentinel in each declared
    /// parameter slot and zero in unused slots.
    pub args: [u64; 6],
    /// Spec parameter names for the non-zero slots.
    pub arg_names: &'static [&'static str],
}

/// Byte layout of one field in a C structure.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct GoldenField {
    /// Field name from the spec.
    pub name: &'static str,
    /// Byte offset on RV64 LP64.
    pub offset: usize,
    /// Byte width on RV64 LP64.
    pub size: usize,
}

/// Byte layout of one fixed-layout C structure.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct GoldenStruct {
    /// C struct name from the spec.
    pub name: &'static str,
    /// Total byte size on RV64 LP64.
    pub size: usize,
    /// Alignment in bytes.
    pub align: usize,
    /// Fields with their byte offsets and widths.
    pub fields: &'static [GoldenField],
    /// `(offset, len)` padding ranges that must encode as zero.
    pub padding: &'static [(usize, usize)],
}

/// Generated golden call and structure tables (`golden_generated.rs`).
pub mod generated {
    use crate::conformance::golden::{GoldenCall, GoldenField, GoldenStruct};
    include!("golden_generated.rs");
}

pub use generated::{GOLDEN_CALLS, GOLDEN_STRUCTS};

/// Replays every TSM call in [`GOLDEN_CALLS`] against `driver`, checking
/// that any error stays inside the call's spec error table and that a set
/// reserved bit in `a6` fails. Returns the number of replayed calls.
pub fn replay_calls<D: TsmDriver>(driver: &mut D) -> ConformanceResult<usize> {
    for call in GOLDEN_CALLS {
        let guest = (call.eid == EXT_COVG).then(|| guest_ctx(1, 0));
        let out = driver.ecall(call.eid, call.a6, call.args, guest);
        if out.ret.error != 0 {
            let Some(e) = Error::try_from_code(out.ret.error) else {
                return Err(ConformanceError::new(
                    "golden",
                    format!(
                        "{} returned unknown error code {}",
                        call.name, out.ret.error
                    ),
                ));
            };
            if e != Error::NotSupported {
                let allowed = SPEC_FUNCTIONS
                    .iter()
                    .find(|f| f.eid == call.eid && f.fid == (call.a6 & FID_MASK))
                    .is_some_and(|f| f.allows_error(e));
                if !allowed {
                    return Err(ConformanceError::new(
                        "golden",
                        format!("{} returned {e:?} outside its error table", call.name),
                    ));
                }
            }
        }
        if driver
            .ecall(call.eid, call.a6 | (1 << 20), call.args, guest)
            .ret
            .is_success()
        {
            return Err(ConformanceError::new(
                "golden",
                format!("{} accepted reserved a6 bit 20", call.name),
            ));
        }
    }
    Ok(GOLDEN_CALLS.len())
}
