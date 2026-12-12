//! Wire ABI, handler traits, and dispatcher for RISC-V CoVE TSMs (DM1 and DM3).
//!
//! * [`abi`] is always compiled (`default-features = false`) and provides the
//!   `no_std` wire ABI: calls, fixed-layout structures, and error codes.
//! * The `framework` feature (enabled by `full`, `dm1`, `dm3`, and every leaf
//!   capability feature) adds the `Tsm` traits, a default-deny dispatcher, and
//!   CoVE state machines. Unimplemented methods return [`abi::Error::NotSupported`].
//!
//! # Minimal shape
//!
//! ```ignore
//! struct MyTsm { info: TsmInfo, platform: MyPlatform }
//!
//! impl opentsm::Tsm for MyTsm {
//!     type Platform = MyPlatform;
//!     fn info(&self) -> TsmInfo { self.info }
//!     fn platform(&mut self) -> &mut MyPlatform { &mut self.platform }
//! }
//!
//! impl opentsm::CoveHost for MyTsm {
//!     // Override the calls this TSM supports. Everything else stays
//!     // NotSupported.
//! }
//! impl opentsm::CoveGuest for MyTsm {}
//! // Only with the `covi` feature enabled:
//! #[cfg(feature = "covi")]
//! impl opentsm::CoveInterrupt for MyTsm {}
//! ```

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod abi;

#[cfg(feature = "framework")]
pub mod fence;
#[cfg(feature = "mock")]
pub mod mock;
#[cfg(feature = "framework")]
pub mod pages;
#[cfg(feature = "framework")]
pub mod platform;
#[cfg(feature = "framework")]
pub mod registry;
#[cfg(feature = "framework")]
pub mod traits;

#[cfg(all(feature = "framework", any(test, feature = "internals")))]
pub use fence::{ConversionTicket, FenceEvidence, FenceToken, StopTicket, begin_tvm_stop};
#[cfg(feature = "framework")]
pub use fence::{
    FenceDomain, FencePhase, FenceProof, FenceState, HartMask, MAX_HARTS, TvmState, TvmStopPermit,
};
#[cfg(all(feature = "framework", any(test, feature = "internals")))]
pub use pages::GuestIdOwnerMap;
#[cfg(feature = "hashed-epochs")]
pub use pages::HashedPageEpochStore;
#[cfg(feature = "framework")]
pub use pages::{
    FixedPageEpochStore, PageChange, PageEpochStore, PageMeta, PageOp, PageOwner, PageState,
    PageTable, TransitionError,
};
#[cfg(all(feature = "framework", any(test, feature = "internals")))]
pub use pages::{TransitionAuth, transition, transition_raw, transition_strict};
#[cfg(all(
    feature = "framework",
    any(test, feature = "mock", feature = "internals")
))]
pub use platform::NullPageHardware;
#[cfg(feature = "framework")]
pub use platform::{HostMemory, PageHardware, PageKind, Platform};
#[cfg(feature = "framework")]
pub use registry::TvmRegistry;
#[cfg(feature = "covi")]
pub use traits::CoveInterrupt;
#[cfg(feature = "framework")]
pub use traits::{CoveGuest, CoveHost, GuestAction, GuestOutcome, Tsm, compiled_capabilities};
