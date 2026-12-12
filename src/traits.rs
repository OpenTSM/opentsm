//! Handler traits a TSM implements.
//! Each method maps to one CoVE function and defaults to returning
//! [`Error::NotSupported`], so a TSM opts in to features one by one.

#[cfg(any(feature = "covh-multistep", feature = "covh-promote"))]
use crate::abi::TVM_IDENTITY_SIZE;
#[cfg(any(
    feature = "covh-multistep",
    feature = "covh-demand-paging",
    feature = "covh-shared"
))]
use crate::abi::TsmPageType;
#[cfg(feature = "covi")]
use crate::abi::TvmAiaParams;
#[cfg(feature = "covh-multistep")]
use crate::abi::TvmCreateParams;
use crate::abi::{
    ConfidentialPhysAddr, Error, GuestPhysAddr, HostPhysAddr, InterruptId, Result, SbiRet,
    TSM_INFO_ALIGN, TsmCapabilities, TsmHandle, TsmInfo, TsmState, VcpuId,
};

use crate::platform::{HostMemory, Platform};

/// Calling TVM and vCPU of a COVG call.
/// Passing it explicitly keeps guest handlers independent of global "current
/// TVM" state.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct GuestContext {
    /// The calling TVM.
    pub tvm: TsmHandle,
    /// The calling vCPU.
    pub vcpu: VcpuId,
}

/// Action for the vCPU loop after a COVG call.
/// The TSM either writes the `sbiret` pair back and resumes the guest, or
/// forwards the exit to the host VMM.
#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum GuestAction {
    /// Writes the `sbiret` pair back to the guest and resumes the vCPU.
    Resume = 0,
    /// Reflects the exit to the host VMM.
    ForwardToHost = 1,
}

/// Result of a COVG handler.
/// On [`GuestAction::Resume`], `value` is written to `sbiret.value`; by
/// OpenTSM convention handlers report a byte count for `GetEvidence` and
/// `ReadMeasurement` (CoVE v0.7 defines no `value` contract for them).
/// Forwarded calls leave it 0.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct GuestOutcome {
    /// The `sbiret.value` for a resumed guest.
    pub value: u64,
    /// Action for the vCPU loop to take next.
    pub action: GuestAction,
}

impl GuestOutcome {
    /// Writes `value` back to the guest and resumes it.
    pub const fn resume(value: u64) -> Self {
        Self {
            value,
            action: GuestAction::Resume,
        }
    }

    /// Reflects the exit to the host with a zero guest-visible value.
    pub const fn forward() -> Self {
        Self {
            value: 0,
            action: GuestAction::ForwardToHost,
        }
    }

    /// Creates an outcome with an explicit action.
    pub const fn new(value: u64, action: GuestAction) -> Self {
        Self { value, action }
    }
}

/// Capabilities corresponding to the compiled `opentsm` feature set.
///
/// Downstream TSMs can union this with platform-specific bits (such as
/// [`TsmCapabilities::MRIF`], which has no separate Cargo feature) when
/// building [`TsmInfo::tsm_capabilities`]. `COVH.GetTsmInfo` still returns
/// whatever [`Tsm::info`] reports; it does not call this function.
///
/// CoVE v0.7 defines `PROMOTE_TVM` as a creation-mode selector (`0` =
/// multi-step creation, `1` = single-step `PromoteToTvm`, `S:831-832`), even
/// though a TSM such as `full` may offer both (`S:1131-1134`); here the bit
/// simply reports whether `covh-promote` is compiled in. `MEMORY_ALLOCATION`
/// reports dynamic memory allocation (`covh-dynamic` or `covh-demand-paging`):
/// `covh-multistep` can build TVMs from a static confidential pool, and
/// `covh-shared` maps host-allocated shared buffers in static DM3 too, so
/// neither sets `MEMORY_ALLOCATION`.
pub const fn compiled_capabilities() -> TsmCapabilities {
    let mut bits = 0;
    if cfg!(feature = "covh-promote") {
        bits |= TsmCapabilities::PROMOTE_TVM.bits();
    }
    if cfg!(feature = "attestation-local") {
        bits |= TsmCapabilities::ATTESTATION_LOCAL.bits();
    }
    if cfg!(feature = "attestation-remote") {
        bits |= TsmCapabilities::ATTESTATION_REMOTE.bits();
    }
    if cfg!(feature = "covi") {
        bits |= TsmCapabilities::AIA.bits();
    }
    if cfg!(any(
        feature = "covh-dynamic",
        feature = "covh-demand-paging"
    )) {
        bits |= TsmCapabilities::MEMORY_ALLOCATION.bits();
    }
    TsmCapabilities::from_bits(bits)
}

/// State and platform services a TSM exposes.
///
/// # Multi-hart integration
///
/// Every handler takes `&mut self`, including [`CoveHost::run_tvm_vcpu`],
/// which blocks until the guest traps. A single `Tsm` behind one global
/// mutex would let a hart running a vCPU block every other hart, including
/// the `LocalFence` / `TvmFence` acknowledgments it may be waiting for.
///
/// Each hart must use its own thin `Tsm` facade (per-hart NACL scratch, hart
/// ID, and vCPU run state) over one shared `Mutex<`[`crate::PageTable`]`>`
/// (and an optional IMSIC binding table).
///
/// Gate entry under the `PageTable` lock with
/// `pages.registry_mut().enter(handle, vcpu, hart)`, drop the lock before
/// `sret` (`[D3]`), and let no earlier instruction or `LR` reservation reach
/// the vCPU. After a trap, finish every guest-memory access first, then
/// re-acquire the lock and call
/// `pages.registry_mut().ack_vcpu_trap(handle, hart, &mut hw)` (which runs
/// [`crate::PageHardware::leave_tvm`], `[D3]`). Never hold the lock across
/// [`CoveHost::run_tvm_vcpu`] or while waiting for fence acknowledgments.
pub trait Tsm {
    /// Platform services used by this TSM.
    type Platform: Platform;

    /// Returns the current TSM information block.
    fn info(&self) -> TsmInfo;

    /// Returns the platform services.
    fn platform(&mut self) -> &mut Self::Platform;

    /// Returns the advertised capabilities.
    fn capabilities(&self) -> TsmCapabilities {
        self.info().tsm_capabilities
    }

    /// Returns the current TSM state.
    fn state(&self) -> TsmState {
        self.info().tsm_state
    }

    /// Returns the supervisor domain ID (`0..=63`, matching the 6-bit
    /// `a6[31:26]` field) this TSM is reachable through.
    /// The dispatcher rejects calls with a different `a6[31:26]`. The default
    /// 0 matches a single-domain setup with no domain bits in `a6`.
    fn sdid(&self) -> u8 {
        0
    }

    /// Maps a symbolic error to the numeric code used by the host.
    /// Values `-1..-14` are standard SBI; the CoVE-specific values `-15..-19`
    /// are provisional. Override this if the host remaps them.
    fn error_code(&self, error: Error) -> i64 {
        error.code()
    }

    /// Intercepts implementation-specific calls before the standard decoder.
    /// Returns `Some` if the call was handled and must not be decoded again.
    /// Returning `None` falls through to the strict CoVE v0.7 decoder.
    fn vendor_call(&mut self, _eid: u64, _a6: u64, _args: [u64; 6]) -> Option<SbiRet> {
        None
    }

    /// Intercepts implementation-specific COVG calls from a running TVM vCPU.
    ///
    /// Defaults to `None` (fail closed): a guest vendor call must never fall
    /// through to the host [`Self::vendor_call`] hook, which has no guest
    /// context and may perform host-privileged operations. Override this
    /// explicitly for vendor FIDs within `EXT_COVG` (for example FID >= 1024)
    /// that are safe for TVMs to call; calls with non-COVG EIDs are rejected
    /// before this hook for role isolation.
    fn vendor_guest_call(
        &mut self,
        _context: GuestContext,
        _eid: u64,
        _a6: u64,
        _args: [u64; 6],
    ) -> Option<(SbiRet, GuestAction)> {
        None
    }
}

/// Handler for the CoVE Host extension (`COVH`).
/// Override the calls the TSM supports; unimplemented ones return
/// `NotSupported`. Method names follow the spec's `sbi_covh_*` names,
/// except the fence-initiation methods (`initiate_global_fence` and
/// `initiate_tvm_fence`), named after the spec's section titles.
pub trait CoveHost: Tsm {
    /// FID 0: write [`TsmInfo`] to `dest_addr` and return the byte count.
    /// The default checks alignment and length, encodes with zeroed padding,
    /// and writes through [`HostMemory`].
    fn get_tsm_info(&mut self, dest_addr: HostPhysAddr, len: usize) -> Result<usize> {
        // S:750-754 requires a 4-byte-aligned address accessible to OS/VMM and TSM.
        // `HostMemory::write_host` checks the mapping, including address 0.
        if !dest_addr.is_aligned(TSM_INFO_ALIGN) {
            return Err(Error::InvalidAddress);
        }

        let mut info = self.info();
        // CoVE v0.7: fields after `tsm_state` must be zero until the TSM is
        // READY, so a loaded TSM does not leak its configuration.
        if info.tsm_state != TsmState::Ready {
            info = TsmInfo {
                tsm_state: info.tsm_state,
                ..TsmInfo::default()
            };
        }

        let bytes = info.encode();
        if len < bytes.len() {
            return Err(Error::InvalidParam);
        }

        self.platform().memory().write_host(dest_addr, &bytes)?;
        Ok(bytes.len())
    }

    /// FID 1: begin conversion of non-confidential pages.
    ///
    /// Integrator duties: `[D1]`, `[D6]`.
    #[cfg(feature = "covh-dynamic")]
    fn convert_pages(&mut self, _base: HostPhysAddr, _num_pages: u64) -> Result<()> {
        Err(Error::NotSupported)
    }

    /// FID 2: reclaim confidential pages that are not assigned to a TVM.
    ///
    /// Integrator duties: `[D5]`, `[D6]`.
    #[cfg(feature = "covh-dynamic")]
    fn reclaim_pages(&mut self, _base: ConfidentialPhysAddr, _num_pages: u64) -> Result<()> {
        Err(Error::NotSupported)
    }

    /// FID 3: start a global TLB-invalidation sequence.
    ///
    /// Integrator duty: `[D1]`.
    #[cfg(feature = "covh-dynamic")]
    fn initiate_global_fence(&mut self) -> Result<()> {
        Err(Error::NotSupported)
    }

    /// FID 4: complete the pending global fence on the local hart.
    ///
    /// `TvmRegistry::ack_local_fence` drives `PageHardware::refresh_hart`
    /// before recording this hart's acknowledgment.
    #[cfg(feature = "covh-dynamic")]
    fn local_fence(&mut self) -> Result<()> {
        Err(Error::NotSupported)
    }

    /// FID 5: create a TVM in `TVM_INITIALIZING`.
    ///
    /// The dispatcher rejects a page-directory address that is not 16 KiB
    /// aligned (`S:1007-1010`, `TvmCreateParams::is_page_directory_aligned`)
    /// with [`Error::InvalidAddress`] before calling this method.
    ///
    /// Integrator duties: `[D4]`, `[D6]`.
    #[cfg(feature = "covh-multistep")]
    fn create_tvm(&mut self, _params: TvmCreateParams) -> Result<TsmHandle> {
        Err(Error::NotSupported)
    }

    /// FID 6: move a TVM to `TVM_RUNNABLE` and commit its measurement.
    ///
    /// Integrator duties: `[D4]`, `[D8]`.
    #[cfg(feature = "covh-multistep")]
    fn finalize_tvm(
        &mut self,
        _tvm: TsmHandle,
        _entry_sepc: u64,
        _entry_arg: u64,
        _identity: Option<&[u8; TVM_IDENTITY_SIZE]>,
    ) -> Result<()> {
        Err(Error::NotSupported)
    }

    /// FID 7: promote an existing VM to a TVM in one step.
    ///
    /// Integrator duties: `[D4]`, `[D6]`, `[D8]`.
    #[cfg(feature = "covh-promote")]
    fn promote_to_tvm(
        &mut self,
        _fdt_addr: GuestPhysAddr,
        _tap_addr: GuestPhysAddr,
        _entry_sepc: u64,
        _identity: Option<&[u8; TVM_IDENTITY_SIZE]>,
    ) -> Result<TsmHandle> {
        Err(Error::NotSupported)
    }

    /// FID 8: destroy a TVM.
    ///
    /// Integrator duties: `[D3]`, `[D5]`, `[D6]`.
    fn destroy_tvm(&mut self, _tvm: TsmHandle) -> Result<()> {
        Err(Error::NotSupported)
    }

    /// FID 9: reserve a GPA range for confidential memory.
    ///
    /// Integrator duties: `[D2]`, `[D4]`.
    #[cfg(feature = "covh-multistep")]
    fn add_tvm_memory_region(
        &mut self,
        _tvm: TsmHandle,
        _gpa: GuestPhysAddr,
        _len: u64,
    ) -> Result<()> {
        Err(Error::NotSupported)
    }

    /// FID 10: donate confidential pages to the TVM's page-table pool.
    ///
    /// Integrator duty: `[D6]`.
    #[cfg(feature = "covh-demand-paging")]
    fn add_tvm_page_table_pages(
        &mut self,
        _tvm: TsmHandle,
        _base: ConfidentialPhysAddr,
        _num_pages: u64,
    ) -> Result<()> {
        Err(Error::NotSupported)
    }

    /// FID 11: copy, measure and map TVM payload pages.
    ///
    /// `PageTable::apply` copies, measures, and maps the pages (`AddMeasured`).
    ///
    /// Integrator duty: `[D6]`.
    #[cfg(feature = "covh-multistep")]
    fn add_tvm_measured_pages(
        &mut self,
        _tvm: TsmHandle,
        _source: HostPhysAddr,
        _dest: ConfidentialPhysAddr,
        _page_type: TsmPageType,
        _num_pages: u64,
        _gpa: GuestPhysAddr,
    ) -> Result<()> {
        Err(Error::NotSupported)
    }

    /// FID 12: map demand-zero confidential pages.
    ///
    /// `PageTable::apply` maps the pages (`AddZero`).
    ///
    /// Integrator duty: `[D6]`.
    #[cfg(feature = "covh-demand-paging")]
    fn add_tvm_zero_pages(
        &mut self,
        _tvm: TsmHandle,
        _base: ConfidentialPhysAddr,
        _page_type: TsmPageType,
        _num_pages: u64,
        _gpa: GuestPhysAddr,
    ) -> Result<()> {
        Err(Error::NotSupported)
    }

    /// FID 13: map non-confidential shared pages.
    ///
    /// `PageTable::apply` maps the pages (`AddShared`).
    ///
    /// Integrator duty: `[D6]`.
    #[cfg(feature = "covh-shared")]
    fn add_tvm_shared_pages(
        &mut self,
        _tvm: TsmHandle,
        _base: HostPhysAddr,
        _page_type: TsmPageType,
        _num_pages: u64,
        _gpa: GuestPhysAddr,
    ) -> Result<()> {
        Err(Error::NotSupported)
    }

    /// FID 14: create a TVM vCPU.
    ///
    /// Integrator duties: `[D4]`, `[D6]`.
    fn create_tvm_vcpu(
        &mut self,
        _tvm: TsmHandle,
        _vcpu: VcpuId,
        _state: ConfidentialPhysAddr,
    ) -> Result<()> {
        Err(Error::NotSupported)
    }

    /// FID 15: run a TVM vCPU until it exits. A return value of 0 means the
    /// exit is resumable; non-zero means later `RunTvmVcpu` calls for this
    /// vCPU fail (`S:1434-1438`).
    ///
    /// See [`Tsm`] for the required lock, entry, instruction/`LR` hygiene,
    /// and trap-acknowledgment ordering (`PageHardware::leave_tvm` runs
    /// during trap acknowledgment).
    ///
    /// Integrator duty: `[D3]`.
    fn run_tvm_vcpu(&mut self, _tvm: TsmHandle, _vcpu: VcpuId) -> Result<u64> {
        Err(Error::NotSupported)
    }

    /// FID 16: start a TLB-invalidation sequence for a TVM.
    ///
    /// Integrator duty: `[D3]`.
    #[cfg(feature = "covh-demand-paging")]
    fn initiate_tvm_fence(&mut self, _tvm: TsmHandle) -> Result<()> {
        Err(Error::NotSupported)
    }

    /// FID 17: invalidate a GPA range, blocking TVM access.
    ///
    /// `PageTable::apply` marks G-stage PTEs blocked via
    /// `PageHardware::unmap_page` before committing `PageOp::Block`;
    /// initiate the TVM fence afterwards.
    #[cfg(feature = "covh-demand-paging")]
    fn tvm_invalidate_pages(
        &mut self,
        _tvm: TsmHandle,
        _gpa: GuestPhysAddr,
        _len: u64,
    ) -> Result<()> {
        Err(Error::NotSupported)
    }

    /// FID 18: validate previously invalidated pages.
    #[cfg(feature = "covh-demand-paging")]
    fn tvm_validate_pages(
        &mut self,
        _tvm: TsmHandle,
        _gpa: GuestPhysAddr,
        _len: u64,
    ) -> Result<()> {
        Err(Error::NotSupported)
    }

    /// FID 19: remove invalidated and fenced mappings.
    #[cfg(feature = "covh-demand-paging")]
    fn tvm_remove_pages(&mut self, _tvm: TsmHandle, _gpa: GuestPhysAddr, _len: u64) -> Result<()> {
        Err(Error::NotSupported)
    }
}

/// Handler for the CoVE Guest extension (`COVG`).
/// Handlers receive [`GuestContext`] from the dispatcher and return
/// [`GuestAction`] to resume the guest or forward the exit to the host.
pub trait CoveGuest: Tsm {
    /// FID 0: declare an emulated-MMIO GPA range.
    ///
    /// Integrator duty: `[D2]`.
    fn add_mmio_region(
        &mut self,
        _ctx: GuestContext,
        _gpa: GuestPhysAddr,
        _len: u64,
    ) -> Result<GuestOutcome> {
        Err(Error::NotSupported)
    }

    /// FID 1: remove an emulated-MMIO GPA range.
    ///
    /// Integrator duty: `[D2]`.
    fn remove_mmio_region(
        &mut self,
        _ctx: GuestContext,
        _gpa: GuestPhysAddr,
        _len: u64,
    ) -> Result<GuestOutcome> {
        Err(Error::NotSupported)
    }

    /// FID 2: convert confidential pages to shared memory.
    ///
    /// Must record the guest-declared shared GPA range so
    /// `PageHardware::map_page` can validate `AddShared` mappings against it.
    ///
    /// Integrator duty: `[D2]`.
    #[cfg(feature = "covh-shared")]
    fn share_memory_region(
        &mut self,
        _ctx: GuestContext,
        _gpa: GuestPhysAddr,
        _len: u64,
    ) -> Result<GuestOutcome> {
        Err(Error::NotSupported)
    }

    /// FID 3: convert shared pages back to confidential memory.
    ///
    /// Integrator duty: `[D2]`.
    #[cfg(feature = "covh-shared")]
    fn unshare_memory_region(
        &mut self,
        _ctx: GuestContext,
        _gpa: GuestPhysAddr,
        _len: u64,
    ) -> Result<GuestOutcome> {
        Err(Error::NotSupported)
    }

    /// FID 4: allow injection of an external interrupt.
    ///
    /// Integrator duty: `[D7]`.
    fn allow_external_interrupt(
        &mut self,
        _ctx: GuestContext,
        _interrupt_id: InterruptId,
    ) -> Result<GuestOutcome> {
        Err(Error::NotSupported)
    }

    /// FID 5: deny injection of an external interrupt.
    ///
    /// Integrator duty: `[D7]`.
    fn deny_external_interrupt(
        &mut self,
        _ctx: GuestContext,
        _interrupt_id: InterruptId,
    ) -> Result<GuestOutcome> {
        Err(Error::NotSupported)
    }

    /// FID 6: write attestation capabilities to a guest buffer.
    ///
    /// Integrator duty: `[D8]`.
    #[cfg(feature = "measurement")]
    fn get_attestation_capabilities(
        &mut self,
        _ctx: GuestContext,
        _gpa: GuestPhysAddr,
        _size: u64,
    ) -> Result<GuestOutcome> {
        Err(Error::NotSupported)
    }

    /// FID 7: extend one runtime measurement register.
    ///
    /// Integrator duty: `[D8]`.
    #[cfg(feature = "measurement")]
    fn extend_measurement(
        &mut self,
        _ctx: GuestContext,
        _buf: GuestPhysAddr,
        _len: u64,
        _index: u64,
    ) -> Result<GuestOutcome> {
        Err(Error::NotSupported)
    }

    /// FID 8: request an attestation certificate.
    ///
    /// Integrator duty: `[D8]`.
    #[cfg(feature = "attestation-remote")]
    #[allow(clippy::too_many_arguments, reason = "CoVE v0.7 FID 8 prototype")]
    fn get_evidence(
        &mut self,
        _ctx: GuestContext,
        _pub_key: GuestPhysAddr,
        _pub_key_size: u64,
        _challenge: GuestPhysAddr,
        _format: u64,
        _cert_out: GuestPhysAddr,
        _cert_size: u64,
    ) -> Result<GuestOutcome> {
        Err(Error::NotSupported)
    }

    /// FID 9: retrieve the locally attested TAP secret (`S:2434-2439`).
    ///
    /// Integrator duty: `[D8]`.
    #[cfg(feature = "attestation-local")]
    fn retrieve_secret(
        &mut self,
        _ctx: GuestContext,
        _buf: GuestPhysAddr,
        _size: u64,
    ) -> Result<GuestOutcome> {
        Err(Error::NotSupported)
    }

    /// FID 10: read a measurement register.
    ///
    /// Integrator duty: `[D8]`.
    #[cfg(feature = "measurement")]
    fn read_measurement(
        &mut self,
        _ctx: GuestContext,
        _buf: GuestPhysAddr,
        _size: u64,
        _index: u64,
    ) -> Result<GuestOutcome> {
        Err(Error::NotSupported)
    }
}

/// Handler for the CoVE Interrupt extension (`COVI`), gated on `covi`.
/// AIA virtualization is optional; a TSM without [`TsmCapabilities::AIA`] can
/// leave this trait unimplemented or disable `covi`.
#[cfg(feature = "covi")]
pub trait CoveInterrupt: Tsm {
    /// FID 0: configure AIA virtualization for a TVM.
    /// The dispatcher has already validated `params` with
    /// [`TvmAiaParams::validate`].
    ///
    /// Integrator duties: `[D4]`, `[D5]`.
    fn init_tvm_aia(&mut self, _tvm: TsmHandle, _params: TvmAiaParams) -> Result<()> {
        Err(Error::NotSupported)
    }

    /// FID 1: set a vCPU's virtualized IMSIC GPA.
    ///
    /// Integrator duties: `[D4]`, `[D5]`.
    fn set_tvm_aia_cpu_imsic_addr(
        &mut self,
        _tvm: TsmHandle,
        _vcpu: VcpuId,
        _imsic_gpa: GuestPhysAddr,
    ) -> Result<()> {
        Err(Error::NotSupported)
    }

    /// FID 2: begin conversion of a non-confidential IMSIC file.
    ///
    /// Must validate `imsic_page` against the platform's IMSIC MMIO aperture
    /// (registered at boot via [`crate::PageTable::interrupt_files`]), then
    /// drive `Convert`, the global fence, `CompleteConversion`, and `Scrub`
    /// through [`crate::PageTable::apply`] (`PageHardware::zero_page` resets
    /// the IMSIC register state). After `Scrub`, the file is
    /// `ConfidentialUnassigned`, refuses RAM allocation, and can be bound
    /// via [`crate::PageTable::bind_interrupt_file`] or reclaimed.
    ///
    /// Integrator duties: `[D1]`, `[D5]`, `[D6]`.
    fn convert_aia_imsic(&mut self, _imsic_page: HostPhysAddr) -> Result<()> {
        Err(Error::NotSupported)
    }

    /// FID 3: reclaim a confidential IMSIC file.
    ///
    /// Must fail (`InvalidParam`) while the interrupt file is assigned or
    /// bound to any TVM (`S:1807-1819`); only after `unbind_aia_imsic_end`
    /// (or TVM teardown) has detached it may its IMSIC register state be
    /// reset and host access restored via `PageHardware` (`[D5]`).
    ///
    /// Integrator duty: `[D5]`.
    fn reclaim_tvm_aia_imsic(&mut self, _imsic_page: HostPhysAddr) -> Result<()> {
        Err(Error::NotSupported)
    }

    /// FID 4: bind a vCPU to the current physical CPU.
    ///
    /// Must assign each selected interrupt file to `tvm` at the vCPU's guest
    /// interrupt-file address via [`crate::PageTable::bind_interrupt_file`]
    /// (running `PageHardware::map_page` with
    /// [`crate::PageKind::InterruptFile`] first) and record the
    /// `(vcpu, cpu)` binding in confidential TSM state. `PageTable` then refuses RAM operations,
    /// binding to another TVM, and reclaim until unbinding completes after
    /// a TVM fence.
    ///
    /// Integrator duty: `[D5]`.
    fn bind_aia_imsic(&mut self, _tvm: TsmHandle, _vcpu: VcpuId, _imsic_mask: u64) -> Result<()> {
        Err(Error::NotSupported)
    }

    /// FID 5: begin unbinding a vCPU.
    ///
    /// Must invalidate the vCPU's interrupt-file mappings (`PageOp::Block`
    /// via [`crate::PageTable::apply`]). The IMSIC file remains assigned to
    /// `tvm` (not reclaimable) until [`Self::unbind_aia_imsic_end`]
    /// completes after a TVM TLB fence.
    ///
    /// Integrator duty: `[D5]`.
    fn unbind_aia_imsic_begin(&mut self, _tvm: TsmHandle, _vcpu: VcpuId) -> Result<()> {
        Err(Error::NotSupported)
    }

    /// FID 6: complete unbinding after the TVM fence.
    ///
    /// Requires per-TVM fence evidence; drives `PageOp::Remove` via
    /// [`crate::PageTable::apply`] and clears the vCPU's IMSIC binding so
    /// the interrupt file can be scrubbed and rebound or reclaimed through
    /// [`Self::reclaim_tvm_aia_imsic`].
    ///
    /// Integrator duties: `[D3]`, `[D5]`.
    fn unbind_aia_imsic_end(&mut self, _tvm: TsmHandle, _vcpu: VcpuId) -> Result<()> {
        Err(Error::NotSupported)
    }

    /// FID 7: inject an external interrupt.
    ///
    /// Integrator duty: `[D7]`.
    fn inject_tvm_cpu(
        &mut self,
        _tvm: TsmHandle,
        _vcpu: VcpuId,
        _interrupt_id: InterruptId,
    ) -> Result<()> {
        Err(Error::NotSupported)
    }

    /// FID 8: begin rebinding a vCPU to another physical CPU.
    ///
    /// Integrator duty: `[D5]`.
    fn rebind_aia_imsic_begin(
        &mut self,
        _tvm: TsmHandle,
        _vcpu: VcpuId,
        _imsic_mask: u64,
    ) -> Result<()> {
        Err(Error::NotSupported)
    }

    /// FID 9: clone the old interrupt file.
    ///
    /// Integrator duty: `[D5]`.
    fn rebind_aia_imsic_clone(&mut self, _tvm: TsmHandle, _vcpu: VcpuId) -> Result<()> {
        Err(Error::NotSupported)
    }

    /// FID 10: complete rebinding.
    ///
    /// Integrator duties: `[D3]`, `[D5]`.
    fn rebind_aia_imsic_end(&mut self, _tvm: TsmHandle, _vcpu: VcpuId) -> Result<()> {
        Err(Error::NotSupported)
    }
}
