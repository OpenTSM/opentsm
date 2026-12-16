//! Driver trait to run the conformance suite against any TSM.

use crate::abi::{SbiRet, TsmHandle, TsmInfo, VcpuId};
#[cfg(feature = "framework")]
use crate::{HostMemory as _, Platform as _};

/// Context supplied with an ECALL originating from a TVM vCPU.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct GuestContext {
    /// The calling TVM.
    pub tvm: TsmHandle,
    /// The calling vCPU.
    pub vcpu: VcpuId,
}

/// Action for the vCPU loop after a COVG call.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum GuestAction {
    /// Writes the `sbiret` pair back to the guest and resumes the vCPU.
    Resume,
    /// Reflects the exit to the host VMM.
    ForwardToHost,
}

/// Result of one ECALL handled by a TSM.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct DriverOutcome {
    /// The `sbiret` register pair (`a0` = error, `a1` = value).
    pub ret: SbiRet,
    /// For COVG calls, set if the TSM resumed the guest or exited to the host.
    pub action: Option<GuestAction>,
}

/// ECALL entry point of a TSM under test. TSMs built on `opentsm` can use
/// `OpentsmDriver`. Foreign TSMs implement [`TsmDriver::ecall`] to run the
/// dispatch, error, and ABI checks.
pub trait TsmDriver {
    /// Executes one ECALL against the TSM.
    fn ecall(
        &mut self,
        eid: u64,
        a6: u64,
        args: [u64; 6],
        guest: Option<GuestContext>,
    ) -> DriverOutcome;

    /// Reads host physical memory written by the TSM, such as the destination
    /// of `COVH.GetTsmInfo`. Defaults to `Err(())` if the harness has no host
    /// memory access, and byte-level checks are skipped in that case.
    #[allow(clippy::result_unit_err, reason = "Err(()) means no host read-back")]
    fn read_host_memory(&mut self, _addr: u64, _buf: &mut [u8]) -> Result<(), ()> {
        Err(())
    }

    /// Writes host physical memory read by the TSM, such as the
    /// `TvmCreateParams` block passed to `COVH.CreateTvm`. Defaults to
    /// `Err(())` if the harness has no host memory access, and checks that
    /// need populated parameter blocks are skipped in that case.
    #[allow(clippy::result_unit_err, reason = "Err(()) means no host write access")]
    fn write_host_memory(&mut self, _addr: u64, _buf: &[u8]) -> Result<(), ()> {
        Err(())
    }

    /// Returns the TSM's `TsmInfo` if exposed, to cross-check capability
    /// bits against implemented FIDs.
    fn tsm_info(&mut self) -> Option<TsmInfo> {
        None
    }
}

/// Adapter running the `opentsm` dispatcher over an `opentsm` TSM.
#[cfg(feature = "framework")]
pub struct OpentsmDriver<'a, T> {
    tsm: &'a mut T,
    policy: crate::DispatchPolicy,
}

#[cfg(feature = "framework")]
impl<'a, T> OpentsmDriver<'a, T> {
    /// Wraps `tsm` with the permissive default dispatch policy.
    pub fn new(tsm: &'a mut T) -> Self {
        Self {
            tsm,
            policy: crate::DispatchPolicy::PERMISSIVE,
        }
    }

    /// Wraps `tsm` with the given [`crate::DispatchPolicy`].
    pub fn with_policy(tsm: &'a mut T, policy: crate::DispatchPolicy) -> Self {
        Self { tsm, policy }
    }
}

// Generates the `TsmDriver` impl with `CoveInterrupt` only when `covi` is on.
#[cfg(feature = "framework")]
macro_rules! impl_opentsm_driver {
    ($($interrupt:path)?) => {
        impl<T> TsmDriver for OpentsmDriver<'_, T>
        where
            T: crate::Tsm + crate::CoveHost + crate::CoveGuest $(+ $interrupt)?,
        {
            fn ecall(
                &mut self,
                eid: u64,
                a6: u64,
                args: [u64; 6],
                guest: Option<GuestContext>,
            ) -> DriverOutcome {
                use crate::abi::{Error, SDID_SHIFT};
                let guest = guest.map(|g| crate::GuestContext {
                    tvm: g.tvm,
                    vcpu: g.vcpu,
                });
                // Suite calls target SDID 0; map them to this TSM's domain so
                // domain-specific builds test as shipped (XOR keeps random SDIDs).
                let a6 = a6 ^ (u64::from(self.tsm.sdid()) << SDID_SHIFT);
                let outcome =
                    crate::handle_ecall_with_policy(self.tsm, eid, a6, args, guest, &self.policy);
                let action = match outcome.guest_action() {
                    Some(crate::GuestAction::Resume) => Some(GuestAction::Resume),
                    Some(crate::GuestAction::ForwardToHost) => Some(GuestAction::ForwardToHost),
                    None => None,
                };
                let mut ret = outcome.ret();
                // Translate host-specific error numbers back to ABI codes
                // (first variant in Error::ALL wins on non-injective remaps).
                if ret.error != 0
                    && let Some(e) = Error::ALL
                        .iter()
                        .find(|e| self.tsm.error_code(**e) == ret.error)
                {
                    ret.error = e.code();
                }
                DriverOutcome { ret, action }
            }

            fn read_host_memory(&mut self, addr: u64, buf: &mut [u8]) -> Result<(), ()> {
                if self
                    .tsm
                    .platform()
                    .memory()
                    .read_host(crate::abi::HostPhysAddr::new(addr), buf)
                    .is_err()
                {
                    return Err(());
                }
                Ok(())
            }

            fn write_host_memory(&mut self, addr: u64, buf: &[u8]) -> Result<(), ()> {
                if self
                    .tsm
                    .platform()
                    .memory()
                    .write_host(crate::abi::HostPhysAddr::new(addr), buf)
                    .is_err()
                {
                    return Err(());
                }
                Ok(())
            }

            fn tsm_info(&mut self) -> Option<TsmInfo> {
                Some(self.tsm.info())
            }
        }
    };
}

#[cfg(all(feature = "framework", feature = "covi"))]
impl_opentsm_driver!(crate::CoveInterrupt);
#[cfg(all(feature = "framework", not(feature = "covi")))]
impl_opentsm_driver!();

/// Builds a [`GuestContext`] from raw TVM handle and vCPU ID values.
pub const fn guest_ctx(tvm: u64, vcpu: u64) -> GuestContext {
    GuestContext {
        tvm: TsmHandle::new(tvm),
        vcpu: VcpuId::new(vcpu),
    }
}
