//! Conformance suite for RISC-V CoVE rev 0.7 (`f9ff6c63`), gated by the
//! non-default `conformance` feature.
//!
//! A TSM built on `opentsm`, written in standalone Rust, or written in C
//! behind an FFI shim can add `opentsm` as a `dev-dependency` with
//! `features = ["conformance"]`. Foreign TSMs can disable
//! `default-features` to run the suite without compiling the TSM framework.
//!
//! Dispatcher, error-vocabulary, and golden-call checks run against a
//! [`TsmDriver`] implementation. With the `framework` feature enabled,
//! `OpentsmDriver` adapts any `opentsm` TSM; other implementations
//! implement [`TsmDriver`] directly. Page and fence checks run against a
//! downstream [`pages::PageMachine`] or [`fence::FenceModel`].
//!
//! ```ignore
//! use opentsm::conformance::{OpentsmDriver, abi, dispatch, errors, golden};
//!
//! let mut tsm = MyTsm::new_for_test();
//! let mut driver = OpentsmDriver::new(&mut tsm);
//! dispatch::check_properties(&mut driver, 4096).unwrap();
//! dispatch::check_role_isolation(&mut driver).unwrap();
//! errors::check_error_vocabulary(&mut driver).unwrap();
//! abi::check_get_tsm_info(&mut driver).unwrap();
//! golden::replay_calls(&mut driver).unwrap();
//! ```

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use alloc::string::String;

pub mod abi;
pub mod dispatch;
pub mod driver;
pub mod errors;
pub mod fence;
pub mod golden;
pub mod pages;

#[cfg(feature = "framework")]
pub use driver::OpentsmDriver;
pub use driver::{DriverOutcome, GuestAction, GuestContext, TsmDriver, guest_ctx};

/// Conformance failure with a human-readable explanation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConformanceError {
    /// Suite module that reported the failure (`abi`, `dispatch`, ...).
    pub module: &'static str,
    /// Description of the violated requirement.
    pub detail: String,
}

impl ConformanceError {
    /// Creates a conformance error for `module` with `detail`.
    pub fn new(module: &'static str, detail: impl Into<String>) -> Self {
        Self {
            module,
            detail: detail.into(),
        }
    }
}

impl core::fmt::Display for ConformanceError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "[conformance::{}] {}", self.module, self.detail)
    }
}

impl core::error::Error for ConformanceError {}

/// Result type returned by conformance checks.
pub type ConformanceResult<T = ()> = Result<T, ConformanceError>;

/// Options for conformance checks that send malformed or out-of-state inputs.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct CheckOptions {
    /// Allows handlers to return `Ok` for malformed or out-of-state inputs.
    ///
    /// Keep this `false` for external and strict conformance runs. Set it only
    /// for permissive mock harnesses (such as `opentsm::mock::MockTsm`) whose
    /// handlers record calls without validating arguments or TVM state.
    pub allow_permissive_success: bool,
}

/// SplitMix64 generator for reproducible runs without `std` or an external RNG.
/// Mirrors `Rng` in `tests/support/mod.rs` (conformance compiles without `framework`).
pub(crate) struct SplitMix64(pub(crate) u64);

impl SplitMix64 {
    pub(crate) fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
}
