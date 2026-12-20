# Architecture and implementation guide

## 1. Scope

OpenTSM implements the SBI-facing parts of RISC-V CoVE TSMs (DM1 and DM3):

- Wire-format ABI types, register decoding, and C struct layouts for COVH, COVG, and COVI;
- Default-deny handler traits and an ECALL dispatcher;
- Reusable page lifecycle, fence ordering, and TVM lifecycle state machines.

The crate targets `sbi_cove.adoc` rev 0.7 (`f9ff6c63`) from `riscv-non-isa/riscv-ap-tee` and covers 42 core FIDs: COVH 0-19, COVI 0-10, and COVG 0-10.

The following are outside the repository:

- G-stage and IOMMU page tables. CoVE leaves the page table format to the implementer.
- A concrete attestation backend. Only the spec structs (`AttestationCapabilities`, `MeasurementRegisterDescriptor`, `HashAlgorithm`, `MeasurementType`) are provided.
- The M-mode RDSM, SBI firmware, and the host KVM interface. In DM1, OpenSBI or vendor firmware provides the RDSM.
- CSR trap handling, hart startup, IPIs, timers, and vCPU scheduling. `HostNaclRegion`, `NaclExitWriter`, `NaclResumeReader`, and `NaclPromoteReader` provide permission-checked NACL shared-memory access.

Implementers must audit their own platform and trap-path code.

---

## 2. Crate layout

```text
opentsm/
|-- Cargo.toml                # single publishable opentsm crate + workspace
|-- src/
|  |-- lib.rs                 # crate docs, abi, optional conformance, framework re-exports
|  |-- abi/                   # Wire-format ABI + generated spec tables (always on, forbid(unsafe_code))
|  |  |-- {mod,error,eid,args,call,types,wire,nacl}.rs
|  |  |-- {host,guest,interrupt,attestation,decode,spec_generated}.rs (+ supd.rs behind supd)
|  |-- platform.rs            # HostMemory, Platform, PageHardware, PageKind
|  |-- traits.rs              # Tsm, CoveHost, CoveGuest, CoveInterrupt
|  |-- dispatch.rs            # (EID, a6, a0-a5) -> handler (READY/header/role gates + vendor hook)
|  |-- policy.rs              # DispatchPolicy / ErrorPolicy / CovgForwardingPolicy
|  |-- registry.rs            # TvmRegistry<N> (implements TvmState)
|  |-- pages.rs               # PageTable, PageState / PageOp / PageMeta, PageEpochStore
|  |-- fence.rs               # FenceState / TvmState / StopTicket / TvmStopPermit
|  |-- nacl.rs                # Scoped NACL readers/writers and HostNaclRegion
|  |-- mock.rs                # Minimal runnable platform (non-default mock feature)
|  |-- conformance/           # CoVE v0.7 conformance suite (conformance)
|-- data/                     # Golden ABI vectors for non-Rust TSM harnesses
|-- crates/
|  `-- opentsm-verify/        # Kani K1-K18 harnesses (18 proofs, publish = false)
|-- xtask/                    # Spec extractor, manifest/codegen, spec-check
|-- spec/                     # Pinned CoVE v0.7 manifest, reference adoc, and TLA+ model
|-- examples/                 # Foreign TSM (conformance) and minimal DM3 (dm3) consumers
|-- include/opentsm_cove.h    # Generated C11 header (with _Static_assert layout checks)
|-- scripts/                  # local CI, C11 header, golden-vector, mutation, TLA+ trace/check, and package scripts
|-- tests/{abi_wire,abi_nacl,spec_alignment,feature_gates,dispatch,default_handlers,pages,registry,nacl,owner_binding,batch_atomicity,exhaustive,fault_walk,hardware_hooks,interrupt_files,isolation_walk,model_cosim,conformance,forwarding_generated}.rs
|-- tests/support/            # Shared integration-test helpers
`-- docs/                     # architecture.md and spec-map.md
```

Feature layering inside the `opentsm` crate:

```text
conformance (optional) -> framework -> abi

abi           (no_std, no unsafe, no alloc; always compiled)
framework     (no_std, platform traits + policy skeleton; full, dm1, dm3, leaf features)
conformance   (optional conformance feature; OpentsmDriver also requires framework)
```

`opentsm::conformance` provides conformance tests for any TSM implementation as a `dev-dependency`. Foreign TSMs can enable `conformance` with `default-features = false` to run the suite without compiling the framework.

The ECALL conformance suite checks the wire ABI and golden vectors, the error vocabulary, the host/guest role split, and capability bits against implemented FIDs. TVM lifecycle and page ownership rules are enforced by the page, fence, and registry state machines (`PageTable`, `FenceState`, `TvmRegistry`). Kani harnesses and the `CoveProtocol.tla` TLA+ model verify those state machines within small finite bounds; they do not verify a complete TSM built on them, and passing the ECALL conformance checks alone does not prove a TSM's isolation.

---

## 3. Trait hierarchy

```text
                +-------------------------------------+
                |                 Tsm                 |
                | type Platform: Platform             |
                | fn info() -> TsmInfo                |
                | fn platform() -> &mut P             |
                | fn sdid() -> u8 = 0                 |
                | fn error_code(Error) -> i64         |
                | fn vendor_call(eid, a6, args)       |
                |   -> Option<SbiRet> = None          |
                | fn vendor_guest_call(ctx, eid, ...) |
                |   -> Option<(SbiRet, GuestAction)>  |
                +------------------+------------------+
                                   |
         +-------------------------+-------------------------+
         |                         |                         |
+--------+--------+    +-----------+-----------+    +--------+--------+
|    CoveHost     |    |       CoveGuest       |    |  CoveInterrupt  |
|   COVH 0..19    |    |      COVG 0..10       |    |   COVI 0..10    |
|   Result<...>   |    | Result<GuestOutcome>  |    |   Result<()>    |
+-----------------+    +-----------------------+    +-----------------+

                +-------------------------------------+
                |              Platform               |
                |         Memory (HostMemory)         |
                +-------------------------------------+
```

### ECALL entry points

The dispatcher provides three entry points:

| Entry point | Trait bounds | Accepts | Role |
|---|---|---|---|
| `handle_host_ecall` | `Tsm + CoveHost` (+ `CoveInterrupt` with `covi`) | COVH, and COVI with `covi` | Host-side TSM; does not require `CoveGuest`. COVG returns `NotSupported`. |
| `handle_guest_ecall` | `CoveGuest` | COVG | TVM vCPU loop; returns `(SbiRet, GuestAction)`. Other EIDs return `NotSupported` + `Resume` before `vendor_guest_call`, so they do not reach host-side vendor hooks. |
| `handle_ecall` | `Tsm + CoveHost + CoveGuest` (+ `CoveInterrupt` with `covi`) | All compiled extensions | Generic entry point; delegates by caller and returns `DispatchOutcome::Guest` (with a `GuestAction`) when `guest` is `Some`, or `DispatchOutcome::Host` when `guest` is `None`. |

Pass `Some(ctx)` to `handle_ecall` for every ECALL of a TVM, whatever its EID. The outcome variant then names the caller, so a TVM call never produces `DispatchOutcome::Host`.

COVH capabilities (`covh-dynamic`, `covh-multistep`, `covh-promote`, `covh-demand-paging`, `covh-shared`), `covi`, and attestation (`attestation-local`, `attestation-remote`) are gated by Cargo features. `full` enables all of them; `dm1` and `dm3` select deployment-model profiles. Disabled FIDs return `NotSupported` before reading parameter blocks.

All three entry points run the READY gate first: except for `COVH.GetTsmInfo`, if `Tsm::state()` is not `Ready`, the call returns `Error::Failed`. Next, the dispatcher validates the `a6` header (reserved bits are 0, SDID matches), then calls the vendor hook (`Tsm::vendor_call` for host calls, `Tsm::vendor_guest_call` for TVM calls) and the standard decoder. Vendor hooks run after header validation.

### Guest context

COVG handlers receive `GuestContext { tvm, vcpu }` explicitly. The TSM uses `tvm` to select the G-stage address space and check GPA ownership, so the current TVM does not need to be stored in global mutable state.

### The `Tsm` trait

`Tsm` requires only `info()` and `platform()`. `state()` and `capabilities()` derive from `info()`. `sdid()`, `error_code()`, `vendor_call()`, and `vendor_guest_call()` have default implementations: SDID 0, the provisional error numbers, and no vendor interception.

### Design choices

- `opentsm::abi` is always compiled and does not depend on the `framework` feature. Depending on `opentsm` with `default-features = false` gives host tools, guest libraries, and test harnesses the wire types without pulling in the dispatcher or platform traits.
- Each call enum implements `CoveCall` (`EID`, `fid`, `from_args`, `to_args`) directly in `opentsm::abi`, mapping fields to `a0`-`a5` in spec order. `CoveCall` uses no proc macros, has no dependencies, and contains no policy logic.
- `Tsm::Platform` uses associated types instead of `dyn`. Production TSMs implement one `Platform` service (`Memory`), so enabling `mock` never adds required items to `Platform`. There is no dynamic dispatch and no allocation on the trap path.
- `PageTable` owns `TvmRegistry`, a `PageEpochStore`, and the 1-byte-per-page `PageMeta` table. `PageTable::apply` checks 4 KiB alignment, table bounds, non-overlapping ranges, page ownership, fence domains, per-page epochs, and epoch capacity before mutating anything; if validation fails, nothing changes. It then runs one page at a time (the `PageHardware` callback first, then the state transition) and stops at the first callback error.

---

## 4. COVH call path

Take `GetTsmInfo` as an example:

```text
host (VS/HS)
 | ecall: a7=COVH, a6=FID0, a0=dest, a1=48
 v
handle_host_ecall::<T>(tsm, eid, a6, args)   // or handle_ecall(..., None)
 | ready_gate: state != Ready and not COVH.GetTsmInfo -> Failed
 | check_header(a6) -> InvalidParam on bad reserved bits or SDID
 | vendor_call(eid, a6, args): Some -> return directly
 | decode_with_sdid(eid, a6, args, tsm.sdid())
 |  |-- CallHeader::parse(a6): non-zero reserved bits -> InvalidParam
 |  |-- header.sdid != tsm.sdid() -> InvalidParam
 |  `-- CoveHostCall::from_args(fid, args): typed arguments
 v
dispatch_host(tsm, GetTsmInfo { dest_addr, len })
 | to_usize(len)
 v
CoveHost::get_tsm_info(dest_addr, len)  <- default implementation
 | dest_addr not 4B-aligned -> InvalidAddress
 | tsm_state != Ready -> write zero to all fields except tsm_state
 | len < 48 -> InvalidParam
 | TsmInfo::encode(): field-level encoding, padding zeroed
 | Platform::Memory::write_host(dest, bytes) (range checked by platform, including PA 0)
 v
SbiRet::ok(48) -> a0=0, a1=48
```

- Only `COVH.GetTsmInfo` is exempt from the READY gate so the host can poll TSM state; a TSM that is not `Ready` runs no handler and no `vendor_call`.
- `decode_with_sdid` validates reserved bits, SDID, FID, and typed arguments before the handler runs.
- `CallHeader::parse` rejects non-zero `a6[63:32]` in addition to `a6[25:16]`. The 32-bit header diagram in CoVE v0.7 does not specify the upper 32 bits on RV64, so the decoder rejects them fail-closed. The dispatcher compares `Tsm::sdid()` (default 0) against `a6[31:26]`; deployments spanning several domains keep one `Tsm` per domain and route calls to it (calling `decode_with_sdid` directly would bypass dispatcher gates).
- The default `GetTsmInfo` implementation is complete. It rejects unaligned addresses and short buffers, and delegates PA accessibility (including PA 0) to `HostMemory::write_host` (`S:750-754`).

`CreateTvm` adds one step: the dispatcher uses `read_wire` to read the 16-byte `TvmCreateParams` block from host memory. `read_wire` requires `len >= W::SIZE` and `W::SIZE <= MAX_WIRE_SIZE`, and delegates address validity to `HostMemory::read_host`. It does not require 8-byte alignment because it copies the bytes into a local buffer before decoding.

Identity buffer handling in `FinalizeTvm` and `PromoteToTvm`:

- `tvm_identity_addr == 0` returns `None`.
- `FinalizeTvm` returns `InvalidParam` when a non-zero address is not 64-byte aligned, and remaps a defensive `InvalidAddress` from reading the identity to `InvalidParam` (other read errors pass through). FID 6's error table includes `INVALID_PARAM` but lacks `INVALID_ADDRESS`.
- `PromoteToTvm` returns `InvalidAddress` for a misaligned identity and remaps a defensive `InvalidParam` from reading it to `InvalidAddress` (other read errors pass through). FID 7's error table lists only `INVALID_ADDRESS`, `AUTH`, `OUT_OF_MEMORY`, and `FAILED`.

### Error mapping

Handlers return `Result<_>`, and the dispatcher writes `a0` through `Tsm::error_code(Error) -> i64`. CoVE v0.7 assigns symbolic error names (`SBI_ERR_AUTH`, `SBI_ERR_OUT_OF_PTPAGES`, and others) without numeric values, so `opentsm::abi::Error` assigns provisional numbers `-15..-19`. `InsufficientBufferCapacity` (-19) is a local extension and does not appear in CoVE v0.7. Override `error_code` if the host uses a different numeric mapping; `OpentsmDriver` maps results back to ABI codes (and targets the TSM's SDID) so the conformance suite can test such builds directly.

`SbiRet::error()` returns `Option<Error>`, with `None` on success. Use `is_success()` or `error()` to check the result.

---

## 5. COVG call path

```text
TVM guest (VS)
 | ecall: a7=COVG, a6=FID, a0-a5
 v
TSM trap handler (implementer)
 | build GuestContext { tvm, vcpu } from the current vCPU context
 v
handle_guest_ecall::<T: CoveGuest>(tsm, eid, a6, args, ctx)
 | or handle_ecall(tsm, eid, a6, args, Some(ctx))
 | READY gate -> check_header -> role gate -> vendor hook -> decode_with_sdid
 v
CoveGuest handler -> Result<GuestOutcome>
 | GuestOutcome { value, action }
 v
(SbiRet, GuestAction)
```

- `GuestOutcome.value` is the `a1` written back to the guest on `Resume`. `GetEvidence` and `ReadMeasurement` return a byte length here; forwarded calls leave it at 0.
- `GuestAction::Resume`: the vCPU loop writes `sbiret` back to the guest and resumes the vCPU.
- `GuestAction::ForwardToHost`: the vCPU loop exits to the host VMM, and the host supplies the return values on resume.
- The dispatcher does not write NACL shared memory or set `scause`; the vCPU trap path does that.
- When `handle_guest_ecall` receives a non-COVG EID, it returns `NotSupported` with `Resume` locally instead of passing it to the host parser.

`handle_ecall` and `handle_guest_ecall` leave forwarding to the handler (`DispatchPolicy::PERMISSIVE`). `DispatchPolicy::STRICT_DM1` and `DispatchPolicy::CLAMP_DM1`, passed to the `*_with_policy` entry points, use `COVG_FORWARD_PRACTICAL_DM1`: FIDs 0-3 must be forwarded to the host, while FIDs 4-10 may complete locally. Passing `COVG_FORWARD_SPEC_LITERAL` to `CovgForwardingPolicy::Enforce` enforces the forwarding rows of the spec text instead. Both policies also check handler errors against each FID's error table, with `debug_assert!` in strict debug builds and clamping to an in-table error otherwise.

---

## 6. Trust boundary and platform obligations

```text
+--------------------------------------------------------------+
| host (untrusted)                                             |
|  - supplies PAs, GPAs, lengths, TVM identity, param blocks   |
|  - may lie, go out of bounds, replay, or race                |
+------------------------------+-------------------------------+
                               | SBI ecall / shared memory
+------------------------------v-------------------------------+
| TSM (trusted)                                                |
|  - decode: validates a6 and arguments                        |
|  - handler: checks alignment, range, state, ownership        |
|  - Platform::Memory and PageHardware: bounds, isolation      |
|  - page metadata: validates owner/state                      |
+------------------------------+-------------------------------+
                               |
+------------------------------v-------------------------------+
| hardware / RDSM                                              |
|  - MPT/Smmpt provides confidential/non-confidential split    |
|  - TSM cannot assume the host follows the protocol           |
+--------------------------------------------------------------+
```

Neither the `opentsm` framework nor `opentsm::abi` contains `unsafe`. The memory traits are safe functions because the host controls the addresses and the caller cannot establish Rust safety preconditions. The platform implementation validates ranges and returns `InvalidAddress` on out-of-bounds access instead of faulting.

| Location | Implementation obligation |
|---|---|
| `HostMemory::read_host/write_host` | Follow the `HostMemory` contract in Section 9.6; return `InvalidAddress` instead of faulting |
| `dispatch::read_wire` | Check `len >= W::SIZE` and `W::SIZE <= MAX_WIRE_SIZE`; copy into a local fixed-size buffer; `HostMemory::read_host` validates the address |
| `dispatch::decode_and_check` | After `decode_with_sdid`, enforce pointer argument alignments from `spec/cove-v0.7.manifest.json` (`GetTsmInfo` 4 B, page/GPA pointers 4 KiB, `PromoteToTvm` FDT/TAP 8 B, `FinalizeTvm` identity 64 B when non-zero), returning `InvalidAddress` (`InvalidParam` for `FinalizeTvm`, whose table lacks `InvalidAddress`), and size bounds (`GetAttestationCapabilities` nonzero page-aligned `caps_size`, `RetrieveSecret` `buf_size` in `1..=4096`, returning `InvalidParam`), and reject pointer/length ranges whose end wraps the address space (`InvalidAddress`) before any handler or host read |
| `dispatch::dispatch_host` (`CreateTvm`) | After reading `TvmCreateParams`, reject a page-directory address that is not 16 KiB-aligned (`S:1007-1010`, `InvalidAddress`) before calling `create_tvm` |
| IMSIC interrupt files (`CoveInterrupt`) | With `covi`, register IMSIC windows with `PageTable::interrupt_files` and bind each file with `PageTable::bind_interrupt_file` (which drives `PageHardware::map_page` with `PageKind::InterruptFile`, requires finalization, and refuses `Reserved` pages); `PageTable` tracks file ownership (`PageMeta` has no bound-IMSIC state) and rejects `ReclaimPages`, `ReclaimTvmAiaImsic` (`S:1807-1808`), and RAM allocation transitions while an IMSIC file is assigned or bound to a TVM, until `unbind_aia_imsic_end` completes after a TVM fence |
| `CoveHost::get_tsm_info` default implementation | Reject addresses not aligned to 4 bytes; check `len >= 48`; zero fields after `tsm_state` when not `TSM_READY` (`S:784-785`); `HostMemory::write_host` checks PA accessibility (`S:750-754`) |

Platform implementations may use `unsafe` internally after completing these checks. `opentsm::abi` uses `#![forbid(unsafe_code)]`.

---

## 7. TVM lifecycle

Handlers check the TVM phase at runtime before acting on a `TsmHandle`: allow regions, measured pages, and new vCPUs only before `FinalizeTvm`, allow vCPU entry only after it, and reject new mappings once teardown starts. `PageTable` combines `TvmRegistry` with the page metadata table and epoch store: `TvmRegistry` assigns `PageOwner` nibbles, gates vCPU entry via `enter`, tracks per-TVM and global fences, and locks a TVM into one-way `Destroying` via `begin_destroy`. `PageTable::remove` then verifies a `TvmStopPermit` and scans the full metadata table before freeing the slot.

`PageTable::rollback_create` is only for initialization failures before any confidential page has been attached to the TVM: it scans the full metadata table and refuses if any page still carries the slot's owner nibble. Once pages are attached, rollback must use the normal teardown flow in Section 8.3 (`begin_destroy`, drain vCPUs, `TvmRegistry::stop(handle, &mut hw)`, release pages with `PageOp::ReleaseTvm`, scrub, then `PageTable::remove`), because releasing pages requires a `Destroying` TVM, which `rollback_create` refuses.

---

## 8. Page and fence state machines

### 8.1 Fence

```text
Idle --TvmRegistry::begin_global_fence / begin_tvm_fence--> Pending { remaining }
                                                              | ack_local_fence / ack_vcpu_trap
                                                              | - idle -> InvalidState (ack_local_fence)
                                                              | - hart not in mask -> InvalidParam
                                                              | - duplicate ack -> Ok(()) in FenceState /
                                                              |   ack_local_fence; ack_vcpu_trap -> InvalidParam
                                                              v
                                              last member hart acks -> Idle + FenceProof
```

Low-level `FenceState::ack` and `TvmRegistry::ack_local_fence` return `Ok(())` on a duplicate ack (`InvalidState` when no fence is pending), whereas `TvmRegistry::ack_vcpu_trap` returns `Err(Error::InvalidParam)` on a duplicate exit (a hart that already exited or is not running) without re-running `leave_tvm`.

- TSMs built on `PageTable` drive fences through five `TvmRegistry` calls: `begin_global_fence()` (all online harts; `InvalidState` if none are registered, `AlreadyStarted` if pending), `ack_local_fence(hart, hw)` (`COVH.LocalFence`), `begin_tvm_fence(handle)` (`COVH.TvmFence` on the TVM running harts), `ack_vcpu_trap(handle, hart, hw)` (vCPU exit, calling `leave_tvm`), and `stop(handle, hw)` (post-`begin_destroy` teardown, calling `unmap_tvm` and returning `TvmStopPermit`).
- `PageTable::apply` captures conversion and invalidation tickets and pairs them with the stored `FenceProof` internally, so handlers never pass `ConversionTicket` or `FenceEvidence` directly. `PageEpochStore` is sealed: only `FixedPageEpochStore` and `HashedPageEpochStore` (with `hashed-epochs`) implement it.
- `TvmRegistry` owns one global `FenceState` (`registry.global_fence()`) and one per-TVM `FenceState` per registered slot (`registry.fence_state(handle)`), bound to the slot incarnation at `TvmRegistry::create`. Proofs and tickets carry a `FenceDomain` and the TVM incarnation; `HartMask` represents hart IDs `0..64` (`MAX_HARTS`).
- Low-level fence constructors, tokens, tickets, `FenceEvidence`, and `StopTicket` are compiled only with `internals` (and unit tests).

### 8.2 Pages

`PageMeta` uses 1 byte per page: the low 4 bits hold `PageState` and the high 4 bits hold `guest_id + 1` (`PageOwner`), so at most 15 TVMs (guest IDs `0..=14`, `PageOwner::MAX_GUEST_ID`) can own pages concurrently; `TvmRegistry::create` fails once all 15 owner nibbles are in use. An all-zero byte means non-confidential and unowned. Discriminants: `NonConfidential=0`, `InTransition=1`, `ConfidentialUnassigned=2`, `ConfidentialMapped=3`, `ConfidentialBlocked=4`, `Shared=5`, `TsmPrivate=6`, `SharedBlocked=7`, `ConfidentialDirty=8`, `Reserved=9`, `Corrupted=10` (unknown nibbles `11..=15`).

```text
NonConfidential --PageTable::reserve(at boot)--> Reserved (refuses every PageOp)

NonConfidential --Convert--> InTransition
InTransition --CompleteConversion(+global FenceEvidence)--> ConfidentialDirty
ConfidentialDirty --Scrub(zero page)--> ConfidentialUnassigned
ConfidentialUnassigned --Scrub(idempotent re-zero)--> ConfidentialUnassigned

NonConfidential --AddShared(owner)--> Shared

ConfidentialUnassigned --AddZero/AddMeasured(owner)--> ConfidentialMapped
ConfidentialUnassigned --AddPageTable/AddTvmState/AddVcpuState(owner)--> TsmPrivate

ConfidentialMapped --Block(owner)--> ConfidentialBlocked
ConfidentialBlocked --Unblock(owner)--> ConfidentialMapped
ConfidentialBlocked --Remove(owner, +per-TVM FenceEvidence)--> ConfidentialDirty

Shared --Block(owner)--> SharedBlocked
SharedBlocked --Unblock(owner)--> Shared
SharedBlocked --Remove(owner, +per-TVM FenceEvidence)--> NonConfidential

ConfidentialMapped / ConfidentialBlocked / TsmPrivate
  --ReleaseTvm(owner, +per-TVM FenceEvidence; strict mode also needs TvmStopPermit)--> ConfidentialDirty
Shared / SharedBlocked
  --ReleaseTvm(owner, +per-TVM FenceEvidence; strict mode also needs TvmStopPermit)--> NonConfidential

ConfidentialUnassigned --Reclaim--> NonConfidential
```

- Both `transition` and `transition_strict` treat `Reclaim` of a `NonConfidential` page as an idempotent no-op.
- `AddZero`, `AddMeasured`, `AddPageTable`, `AddShared`, `Block`, `Unblock`, `Remove`, `AddTvmState`, `AddVcpuState`, and `ReleaseTvm` require a concrete owner. `requester == PageOwner::NONE` or an owner mismatch returns `WrongOwner`.
- `Shared` is entered only from `NonConfidential` via `AddShared`. Sharing a page that is already `Shared` fails (`WrongOwner` for another TVM, `WrongState` for the same TVM), because `PageMeta` has no mapping refcount.
- Newly converted pages, removed confidential pages, and confidential pages released at teardown enter `ConfidentialDirty`. `Reclaim`, `AddZero`, `AddMeasured`, `AddPageTable`, `AddTvmState`, and `AddVcpuState` accept only scrubbed `ConfidentialUnassigned` pages. `PageTable::apply` calls `PageHardware::zero_page` before committing `PageOp::Scrub` (`S:378-379`, `S:593-597`); `Scrub` on an already `ConfidentialUnassigned` page is an idempotent re-zero.
- Removing a `ConfidentialBlocked` or `SharedBlocked` page requires per-TVM `FenceEvidence` (`FenceDomain::Tvm`), or the call returns `TransitionError::NotFenced`. Shared pages follow the same invalidate-then-fence sequence even though they never entered a confidential state.
- `TsmPrivate` pages (G-stage root, page table pool, vCPU state) cannot be reclaimed individually with `Reclaim` (`Reclaim` returns `WrongState`). During TVM teardown, `PageOp::ReleaseTvm` moves `TsmPrivate`, `ConfidentialMapped`, and `ConfidentialBlocked` to unowned `ConfidentialDirty`, and `Shared`/`SharedBlocked` to `NonConfidential`. `transition_strict` requires a `TvmStopPermit` for `ReleaseTvm`.
- `Block` accepts only present pages (`ConfidentialMapped`, `Shared`), and `Unblock` accepts only previously invalidated pages (`ConfidentialBlocked`, `SharedBlocked`). Repeated operations return `WrongState`. `Reserved` pages (marked at boot with `PageTable::reserve` for TSM memory, memory-map holes, and MMIO) refuse every operation with `WrongState`. `Corrupted` returns `Corrupted` for every operation.
- `PageTable::apply` is the downstream entry point for all page transitions. It derives each page's metadata index, owner nibble, and fence ticket or proof from the `PageTable` itself. The lower-level `transition`, `transition_raw`, and `transition_strict` functions remain available only to the conformance model, co-simulation, and Kani proofs (`internals`, plus unit tests).
- With `covi`, `PageTable::interrupt_files(base, count)` registers one contiguous IMSIC interrupt-file window at boot (accepting unowned `NonConfidential` or `Reserved` pages, with no partial mutation on error; a second non-empty call fails with `OverlappingRanges`), and `PageTable::is_interrupt_file(addr)` reports membership. Registered files use the ordinary page lifecycle instead of a second state machine: `Convert` -> global fence -> `CompleteConversion` -> `Scrub` (`zero_page(addr, PageKind::InterruptFile)` resets the IMSIC register state on its own hart) -> `bind_interrupt_file(&mut hw, tvm, file, gpa)` (drives `map_page(tvm, PageOp::AddZero, PageKind::InterruptFile, file, gpa)` and marks the file `ConfidentialMapped` and owned by `tvm` at its guest interrupt-file address, leaving it `ConfidentialUnassigned` if `map_page` fails). Unbinding runs `Block` -> per-TVM fence -> `Remove` (or `ReleaseTvm` at teardown) -> `Scrub` -> `Reclaim` (or re-bind). `PageTable::apply` rejects `AddZero`, `AddMeasured` (destination or source), `AddShared`, `AddPageTable`, `AddTvmState`, and `AddVcpuState` on registered interrupt files with `WrongState`, and `bind_interrupt_file` rejects non-interrupt-file HPAs. Builds without `covi` store no interrupt-file metadata.

```rust
impl<'a, const TVMS: usize, E: PageEpochStore> PageTable<'a, TVMS, E> {
    pub fn apply(
        &mut self,
        hw: &mut impl PageHardware,
        tvm: Option<TsmHandle>,
        changes: &[PageChange],
        permit: Option<&TvmStopPermit>,
    ) -> Result<(), TransitionError>;
}
```

`PageTable::apply` runs validation (Pass 1) and hardware-first per-page application (Pass 2) under one `&mut self` borrow; its rustdoc defines the pass ordering, `AddMeasured` failure quarantine (`ConfidentialDirty` + `begin_destroy`), and `Convert`/`Reclaim` range-level host-access behavior. On a per-page callback failure, `apply` stops at that page and every committed page still matches its G-stage entry.

`Convert` and `Block` capture the current global or per-TVM fence ticket and record it in the `PageEpochStore`; `CompleteConversion` and `Remove` require a completed proof from a newer generation that covers the registered online harts (global) or the TVM's harts (per-TVM). `TvmRegistry::ack_local_fence` and `TvmRegistry::register_hart` call `PageHardware::refresh_hart` before recording the hart's acknowledgment or online state.

Once the requester TVM is `Destroying`, `PageTable::apply` rejects every TVM page operation except `ReleaseTvm` with `WrongState` (`S:1198-1199`). `TvmRegistry` is the single source of truth for vCPU entry (`enter`) and finalization (`set_finalized`), so a `Destroying` TVM, an unfinalized TVM, one with a pending per-TVM fence, a busy hart, or an already active vCPU cannot be entered, and `apply` rejects `AddMeasured`/`AddVcpuState` after finalization and `AddZero`/`AddShared` before it.

### 8.3 Three-step TVM teardown (`DestroyTvm`)

`src/fence.rs` and `src/registry.rs` split `DestroyTvm` into three steps so TVM pages are not released while a vCPU is running or a G-stage TLB still caches mappings:

1. Block entry and stop vCPUs: `TvmRegistry::begin_destroy(handle)` marks the slot `Destroying` (one-way, matching `S:1198-1199` and `CoveProtocol.tla`). From then on, `enter` fails and `RunTvmVcpu` cannot enter. Wait until all running vCPUs have handled their exits and trapped out via `ack_vcpu_trap` and `TvmState::running_harts(handle)` is empty.
2. Fence, unmap, and stop the TVM: call `registry.stop(handle, &mut hw) -> Result<TvmStopPermit>`, which re-checks that the TVM is `Destroying` with no running harts and no pending fence, completes the empty-hart post-stop fence round, and calls `PageHardware::unmap_tvm(handle)` to drop all G-stage mappings before returning the `TvmStopPermit`.
3. Scan and release pages, then remove the slot: call `pages.apply(&mut hw, Some(handle), &release_ranges, Some(&permit))` for every page owned by the TVM (moving confidential pages to `ConfidentialDirty` and shared pages to `NonConfidential`), scrub the dirty pages, then call `pages.remove(handle, &permit)`, which re-verifies the permit against the live registry, refuses if any byte in the metadata table still carries the slot's owner nibble, and frees the slot.

### 8.4 Built-in capacity limits

Two public wire/state types fix limits that cannot be widened without breaking the metadata layout or API:

- **15 concurrent TVMs (`PageOwner`)**: the high nibble of each `PageMeta` byte stores `guest_id + 1` (`0` = unowned), leaving guest IDs `0..=14`. Choose TVM `guest_id` values in that range (or map host VMIDs to 4-bit slot IDs at the TSM boundary); `PageOwner::new` returns `None` above `14`.
- **64 harts (`HartMask`)**: `HartMask` is a `u64` with bit `i` for hart ID `i`, covering hart IDs `0..=63`. RISC-V hart IDs need not be small or contiguous; platforms with sparse or larger physical hart IDs must translate between physical hart IDs and a dense `0..64` logical index in their trap entry and TLB-flush glue before calling `FenceState` or `TvmRegistry`.

---

## 9. Implementer guide

A TSM built on `opentsm` must uphold the integrator duties and the `PageHardware` and `HostMemory` contracts in Section 9.6; the framework itself enforces page, fence, and lifecycle ordering under `&mut PageTable` and `&mut TvmRegistry`. Handler rustdocs in `src/traits.rs` cite the integrator duty numbers (`[D1]`-`[D8]`) that apply to each call.

### 9.1 Minimal TSM

See the minimal TSM sketch in [`README.md`](../README.md#minimal-implementation) and the CI-tested static-partitioning example in [`examples/dm3-tsm-conformance`](../examples/dm3-tsm-conformance), which wires `Tsm`, `CoveHost`, `CoveGuest`, `HostMemory`, `PageHardware`, and `PageTable` into a runnable DM3 TSM.

ECALL entry points:

```rust
// Generic entry point: Guest (with GuestAction) for a TVM, Host for the host.
let outcome: DispatchOutcome = handle_ecall(&mut tsm, eid, a6, args, guest);
let ret: SbiRet = outcome.ret();
if let Some(action) = outcome.guest_action() {
  // Resume: write ret back to the guest; ForwardToHost: exit to the host VMM.
}

// Host-only TSM (COVH/COVI, does not require CoveGuest):
let ret: SbiRet = handle_host_ecall(&mut tsm, eid, a6, args);

// COVG in the vCPU loop:
let (ret, action) = handle_guest_ecall(&mut tsm, eid, a6, args, ctx);
```

Handle a guest's exit request completely before calling `TvmRegistry::ack_vcpu_trap(handle, hart, &mut hw)` (D3, Section 9.6). Report guest page faults with `NaclExitWriter::write_page_fault(gpa)` for confidential memory, which writes NACL `htval = (gpa & !0xFFF) >> 2` (page offset cleared) and `htinst = 0`; also clear the CPU's `stval` CSR (not in NACL) before returning to the host (`appendix_a.adoc` 82-84). Use `NaclExitWriter::write_mmio_fault(gpa, htinst)` for MMIO faults, which writes `htval = gpa >> 2` and `htinst` so the host can emulate the access. Beyond the page address in `htval`, the host needs at most the low 2 bits of `stval`, since it reconstructs the fault GPA as `(htval << 2) | (stval & 0x3)` (`S:1509-1513`). Report virtual-instruction traps such as `WFI` with `NaclExitWriter::write_virtual_instruction(insn)`, which writes `htval = 0` and `htinst = insn` (`S:1520-1527`).

### 9.2 Platform implementation checklist

- `HostMemory` (the only `Platform` service, `Memory`): follow the `HostMemory` contract in Section 9.6.
- `PageHardware`: implement the nine hardware callbacks (postconditions in Section 9.6). `PageTable` and `TvmRegistry` invoke them in the required order under the table or registry borrow: `zero_page(addr, kind)` runs before `PageOp::Scrub` commits and zeroes the 4 KiB confidential RAM page directly (or resets the IMSIC interrupt-file register state on its own hart when `kind` is `PageKind::InterruptFile`), so confidential pages are wiped before reuse or reclaim (`S:378-379`, `S:593-597`) and integrators never zero pages manually before `apply`. Callbacks receive `PageKind` directly and must not call back into `PageTable` (which is already borrowed or locked). None of the callbacks may wait on another hart.
- Online harts: register every online hart with `TvmRegistry::register_hart` at boot and on hotplug-online (which calls `PageHardware::refresh_hart`), and call `TvmRegistry::offline_hart` only as D1 allows, so `CompleteConversion` verifies that the global fence proof's `FenceProof::harts()` covers all online harts.
- vCPU entry/exit: follow the D3 entry and exit ordering in Section 9.6 (`TvmRegistry::enter` before `sret` into the guest; finish all guest-memory accesses before `TvmRegistry::ack_vcpu_trap(handle, hart, &mut hw)`, then restore the host's `hgatp`).

### 9.3 Adding a vendor FID

FIDs 0..1023 belong to the core CoVE spec, 1024..1087 are reserved for CoVE-IO, and 1088..65535 are unassigned. The standard decoder recognizes only core FIDs. There are two ways to add vendor extensions:

1. Implement `Tsm::vendor_call`: the dispatcher calls it after the READY gate and `a6` header validation, and before the standard decoder. Returning `Some(SbiRet)` completes the call; returning `None` continues to the standard CoVE v0.7 decoder. It can intercept:

   - non-standard EIDs or FIDs, such as COVH FID 20 `ConvertSharedPages` (not in CoVE v0.7 and not defined in `opentsm::abi`);
   - extra registers on a standard FID, such as `a4`/`a5` on `PromoteToTvm`. When the extra registers are zero, return `None` so the standard ABI keeps working.

   Guest vendor FIDs use `Tsm::vendor_guest_call` instead, which returns `Option<(SbiRet, GuestAction)>` and defaults to `None`; a TVM call never falls through to `vendor_call`.

2. Define a call enum implementing `CoveCall` and match it before entering the dispatcher:

   ```rust
   use opentsm::abi::{CoveCall, Error, FromArg, IntoArg, Result};

   #[derive(Copy, Clone, Debug, PartialEq, Eq)]
   enum VendorCall {
     Configure { value: u64 },
     Probe,
   }

   impl CoveCall for VendorCall {
     const EID: u64 = 0x0900_0001;

     fn fid(&self) -> u64 {
       match self {
         Self::Configure { .. } => 1088,
         Self::Probe => 1089,
       }
     }

     fn from_args(fid: u64, args: [u64; 6]) -> Result<Self> {
       match fid {
         1088 => Ok(Self::Configure { value: u64::from_arg(args[0])? }),
         1089 => Ok(Self::Probe),
         _ => Err(Error::NotSupported),
       }
     }

     fn to_args(&self) -> [u64; 6] {
       match self {
         Self::Configure { value } => [value.into_arg(), 0, 0, 0, 0, 0],
         Self::Probe => [0; 6],
       }
     }
   }
   ```

   `CoveCall` uses the same `FromArg` and `IntoArg` conversions as the core ABI. `decode` and `decode_with_sdid` in `opentsm::abi` do not recognize vendor EIDs.

### 9.4 Multi-hart integration

Handlers take `&mut self` on `Tsm`, and `run_tvm_vcpu` blocks until the guest traps. A single `Tsm` instance behind one global lock cannot serve more than one hart: while one vCPU runs, no other hart could enter `local_fence` or `initiate_tvm_fence` to acknowledge the fence that vCPU may need.

Instead, build one thin `Tsm` facade per hart and share the synchronized state behind `Arc<Mutex<...>>` (or `no_std` spinlocks with interrupts masked on the local hart):

```text
Per-hart Tsm facade (unlocked)
  - hart ID, NACL exit/resume scratch, current (TsmHandle, VcpuId)
Shared locked state (one lock)
  Mutex<PageTable<TVMS, E>>      TvmRegistry, PageEpochStore, and PageMeta byte table
  (+ optional IMSIC binding map)
```

Rules:

- **One lock for page state**: `PageTable` owns the registry, epoch store, and metadata table behind one lock, so lock ordering between them cannot be inverted.
- **Never hold a shared lock across `run_tvm_vcpu`**: under the `PageTable` lock, check entry with `registry_mut().enter(handle, vcpu, hart)` (which rejects `Destroying` TVMs, pending TVM fences, busy harts, and vCPUs already active on another hart), then drop the lock before `sret` into the guest. On trap, finish the guest's exit request before re-acquiring the `PageTable` lock to call `registry_mut().ack_vcpu_trap(handle, hart, &mut hw)` (D3, Section 9.6).
- **Page updates**: Build `PageChange::host(op, first_page, count)` for host-only operations (`Convert`, `CompleteConversion`, `Scrub`, `Reclaim`, `AddPageTable`, `AddTvmState`, `AddVcpuState`, `ReleaseTvm`), `PageChange::new(op, addr, gpa, count)` for guest-addressed operations (`AddZero`, `AddShared`, `Block`, `Unblock`, `Remove`), and `PageChange::measured(addr, src, gpa, count)` for `AddMeasured`, then call `PageTable::apply(&mut hw, tvm, &changes, permit)`. Holding the `PageTable` lock gives `apply` `&mut self` across validation and each page's `PageHardware` callback and state transition, so no manual lock ordering is needed around individual hardware steps. `PageHardware` callbacks must never wait on another hart, because that hart may be waiting for the `PageTable` lock; release the lock while waiting for other harts to acknowledge fences so they can acquire it to handle `LocalFence` or trap. Section 8.2 describes the two passes of `apply`. `PageTable::remove` and `PageTable::rollback_create` always scan the full metadata table for leftover pages (`rollback_create` only succeeds before any page is attached to the TVM).
- **Interrupts on the local hart**: if a physical timer interrupt can preempt the TSM on the same hart and touch shared state, mask interrupts while holding a spinlock to avoid self-deadlock.

`test_shared_state_lock_order_stress` in `tests/batch_atomicity.rs` exercises multiple threads contending on one shared `Mutex<PageTable>` while creating TVMs and converting, completing, scrubbing, and reclaiming pages.

### 9.5 Unsupported calls

Leave unsupported handlers at their default implementation, which returns `NotSupported`. See Section 12 for feature-gated capabilities, which return `NotSupported` when disabled, and keep `TsmInfo.tsm_capabilities` in sync with the compiled features.

### 9.6 TSM integrator duties

`PageTable::apply`, `PageTable::bind_interrupt_file`, and `TvmRegistry` drive hardware effects through `PageHardware` while holding `&mut self`, and `TvmRegistry::set_finalized` gates vCPU entry and page mappings. The framework still cannot see inside those hardware callbacks, G-stage region declarations, vCPU entry and exit glue, IMSIC interrupt files, interrupt injection, or attestation policy. Isolation depends on upholding the integrator duties below (`D1`-`D8`), meeting the nine `PageHardware` callback postconditions that follow them, and checking every host address under the `HostMemory` contract. From the first release (v0.1.0) onward, duty numbers are stable and never reused.

1. **D1: Register every online hart.** Call `TvmRegistry::register_hart` for every online hart before the first conversion, including harts that only run the host, so global fence proofs cover every hart that can cache translations. When a hart comes online later (hotplug), call `register_hart(hart, hw)`, which refreshes access rights and flushes translations via `PageHardware::refresh_hart` before marking the hart online. Call `TvmRegistry::offline_hart` only for a hart that cannot run the host again before its next `register_hart`; the host's word is not enough.
2. **D2: Maintain accurate region maps in region handlers.** In `AddTvmMemoryRegion` and `AddMmioRegion`, reject ranges that overlap previously defined regions (`S:1227-1229`, `S:2037-2038`). In `RemoveMmioRegion`, remove every MMIO region overlapping the requested range so subsequent guest accesses fault (`S:2063-2064`). In `ShareMemoryRegion`, require the range to lie in a confidential region (`S:2091-2092`) and record or split it in the TVM's shared-region map; in `UnshareMemoryRegion`, require the range to be currently shared (`S:2143-2144`) and revoke it from the shared-region map so `map_page` can no longer map host pages there. Block the calling vCPU until populated pages in a shared or unshared range have been invalidated and removed (`S:2094-2097`, `S:2147-2149`). The region map shows the new kind as soon as the guest asks for it, so `Remove` can act while the vCPU waits for the host. `PageHardware::map_page` and `unmap_page` compare each page's `PageKind` against these maps.
3. **D3: Gate vCPU entry; handle exits before acknowledging the trap.** Run a vCPU only after `TvmRegistry::enter(handle, vcpu, hart)` returned `Ok(())`, and run the boot vCPU first (`S:364-366`). Never run one that was not created yet, whose last exit was final, or that waits for a share or unshare to complete (`S:2094-2097`, `S:2147-2149`). Restore its registers only from the saved copy, ensure no stale instruction from an earlier context executes in the TVM (for example, `FENCE.I` before entry) and no earlier `LR` reservation survives into the vCPU (the RISC-V ISA does not require `xRET` to clear reservations, so break them explicitly, for example with a dummy `SC`), and take from the host only what `NaclResumeReader` returns and, without AIA, the external interrupt in its `hvip` (D7). After a trap, finish everything that touches guest memory, then call `TvmRegistry::ack_vcpu_trap(handle, hart, &mut hw)`, and only then return to the host (`leave_tvm` cannot fail). Tell the host only `sbiret`, `scause`, what `NaclExitWriter` writes and, on an MMIO fault, the low 2 bits of `stval`. No other guest value may stay in the hart's `sepc`, `stval`, `htval` or `htinst`. Before returning to a host in VS-mode, restore its `hgatp`, with a VMID that no TVM uses.
4. **D4: Respect TVM lifecycle phases in region and vCPU creation handlers.** `TvmRegistry::set_finalized` and `PageTable::apply` already gate `enter`, `AddMeasured`, `AddZero`, `AddShared`, and `AddVcpuState`. Region maps and vCPU creation live outside `PageTable`: accept `AddTvmMemoryRegion` (`S:1228-1229`), `CreateTvmVcpu` (`S:1404-1405`), and initial AIA configuration (`COVI.InitTvmAia` and `COVI.SetTvmAiaCpuImsicAddr`) only before `FinalizeTvm` (or `PromoteToTvm`). Page-table pages may be donated at any time (`S:1257`).
5. **D5: Reset, unbind or move an interrupt file only on the hart it belongs to, and run its vCPU only there.** `PageHardware::zero_page(..., PageKind::InterruptFile)`, unbind/rebind, and `TvmRegistry::enter` for that vCPU must all run on the hart that owns the interrupt file.
6. **D6: Reserve non-RAM and TSM pages at boot, and claim donated pages.** Size the `PageTable` window `[base, base + table.len() * 4096)` to cover tracked DRAM, and call `PageTable::reserve` at boot before any conversion for every page in that window that is not the host's RAM: the memory of the TSM, the RDSM, and other supervisor domains, holes between memory banks, MMIO and device registers, and the S-level interrupt file of every hart (with `covi`, register the guest interrupt-file windows with `PageTable::interrupt_files`; see D5). `Reserved` pages then refuse every `PageOp` and `bind_interrupt_file`. Before the TSM uses a page that the host donates (page directory, TVM state, page tables, vCPU state), claim it with `AddTvmState`, `AddPageTable` or `AddVcpuState`; until then, the host can reclaim it.
7. **D7: Enforce per-vCPU external interrupt allowlists.** Record the interrupt IDs each vCPU allows or denies via `COVG.AllowExternalInterrupt` and `COVG.DenyExternalInterrupt`, and inject only allowed guest external interrupts (`COVI.InjectTvmCpu`). Without AIA, the host asks for an external interrupt with bit 10 (`VSEIP`) of its `hvip` when it resumes the vCPU (`S:404-409`), and cannot name an ID. Ignore every other bit, and raise the interrupt only while the vCPU allows every ID.
8. **D8: Measure boot state and gate attestation and secrets.** Include `entry_sepc`, `entry_arg`, and the initial TVM memory (each measured page together with its guest physical address, `S:1298-1299`) in the TVM measurement committed at `finalize_tvm` or `promote_to_tvm` (`S:1067-1068`); `promote_to_tvm` must also measure the initial vCPU state (`S:341-343`). In `GetEvidence`, read the public key and challenge from confidential guest memory (`S:2406-2407`). In `RetrieveSecret`, release secrets only to a TVM whose local attestation (TAP measurement verification) has succeeded (`S:2437-2439`). In `ExtendMeasurement`, extend only runtime measurement registers (reject initial-register indices) and require `msmt_buf_len` to equal the reported hash length (`S:2234-2236`, `S:2354-2359`). In `ReadMeasurement`, require a valid `msmt_index` and `msmt_buf_size` of at least the digest length. Across COVG 6-10, read or write guest buffers, including `GetEvidence`'s `cert_addr_out` and `RetrieveSecret`'s `buf_addr`, only in confidential (non-shared, unblocked) guest memory (`S:2329-2330`, `S:2417-2420`, `S:2441-2443`, `S:2493-2495`); the dispatcher already checks `GetAttestationCapabilities` `caps_size` (nonzero and page-aligned) and `RetrieveSecret` `buf_size` (`1..=4096`).

#### `PageHardware` callback contract

The authoritative per-method postconditions (including hardware-visible zeroing, measuring the confidential destination rather than the host source buffer, and cache/translation hygiene on vCPU exit) live on the [`PageHardware`](../src/platform.rs) trait, next to the code that calls them. The nine methods are called under the `PageTable` or registry borrow and must never block waiting for another hart that may hold the same lock:

| Callback | Called by (timing) |
|---|---|
| `remove_host_access` | `apply`, once before the first `Convert` page of a range commits |
| `restore_host_access` | `apply`, once after the last `Reclaim` page commits |
| `refresh_hart` | `register_hart` and `ack_local_fence`, before recording hart state |
| `leave_tvm` (cannot fail) | `ack_vcpu_trap`, after guest-memory access, before clearing running state/acknowledging fences |
| `zero_page` | `apply`, before `Scrub` commits |
| `copy_and_measure` | `apply`, before each `AddMeasured` page commits (then `map_page`) |
| `map_page` | `apply`, before `AddZero`/`AddMeasured`/`AddShared`/`Unblock` commit; `bind_interrupt_file` |
| `unmap_page` | `apply`, before `Block` or `Remove` commits |
| `unmap_tvm` | `TvmRegistry::stop`, after vCPU exit and post-stop fence, before `TvmStopPermit` |

Failure semantics: `PageHardware::map_page` and `unmap_page` must reject a `gpa` the G-stage mode cannot translate (a software walker that masks index bits to the mode's width must range-check `gpa` first), and leave hardware unchanged on error. If `remove_host_access` fails after partially changing IOMMU state, the range stays `NonConfidential` in `PageTable` (`Convert` never commits), so no confidential state is exposed while the integrator retries or quarantines the range. If `copy_and_measure` or the `map_page` of an `AddMeasured` fails, `PageTable::apply` marks the page `ConfidentialDirty` and the TVM `Destroying`, so its partial measurement can never be finalized or entered; recreate the TVM rather than retrying `AddMeasured`.

#### `HostMemory` contract

`read_host` and `write_host` make their copy inside `PageTable::access_host(addr, len, copy)`. It returns `InvalidAddress` without copying unless every page is host RAM (`NonConfidential` and not an interrupt file), and it keeps the table borrowed, so no page can become confidential or shared before the copy is complete. The TSM reads and writes host memory only through these two functions, except for the source page of `copy_and_measure`, which `apply` has already checked. They take the `PageTable` lock themselves, so never call them while this hart holds it, not even indirectly through `HostNaclRegion`, `NaclExitWriter`, or `NaclResumeReader`. A TSM whose confidential memory is fixed at boot (DM3) may check the host's fixed RAM range instead.

#### Threat coverage

CoVE v0.7 (`f9ff6c63`) spreads its security rules across the ABI chapter ([`spec/ref/sbi_cove.adoc`](../spec/ref/sbi_cove.adoc)), the reference architecture ([`spec/ref/refarch.adoc`](../spec/ref/refarch.adoc)), the TSM checklist ([`spec/ref/appendix_a.adoc`](../spec/ref/appendix_a.adoc)), and the threat model ([`spec/ref/threatmodel.adoc`](../spec/ref/threatmodel.adoc)); all four are vendored under `spec/ref/` (CC-BY-4.0) with hashes in `spec/ref/PINNED-COMMIT.txt`. The table below maps every threat in `threatmodel.adoc` (`CoVE-T001`-`CoVE-T023`) to the framework mechanism, `PageHardware` callback, or integrator duty that addresses it, or marks it as outside the framework's scope.

| CoVE threats | Threat category | Framework mechanism, `PageHardware` callback, or duty |
|---|---|---|
| T001, T004 | Host CPU access or physical aliasing of confidential memory | `PageTable` per-page ownership, `Convert`/`Reclaim` ordering, mandatory `Scrub` before reuse or reclaim, boot `PageTable::reserve` (D6); `remove_host_access`, `restore_host_access`, and `refresh_hart` (PMP/MPT and platform anti-aliasing live in the RDSM/TSM platform layer); the `HostMemory` contract for addresses that the host passes to the TSM |
| T002, T018 | Host access to guest registers, performance counters, or debug state | `TvmRegistry::enter` and `ack_vcpu_trap` gate vCPU execution (D3); `leave_tvm` saves all guest registers (GPRs, floating-point, vector, performance counters, timer state, and `vs*` CSRs) in reserved or claimed confidential memory (D6) and clears them on the hart (`refarch.adoc` 268-270, 444-445, 599-601; `appendix_a.adoc` 48-50); hardware debug isolation remains platform/TSM duty |
| T007, T017 | Malicious G-stage remapping or stale G-stage/VS-stage translations | Epoch-bound global and per-TVM fence proofs in `PageTable` and `TvmRegistry` (D1); `map_page`, `unmap_page`, and `unmap_tvm` region-map and blocked-GPA rules (D2); `refresh_hart` and `leave_tvm` flush both VS-stage (`hfence.vvma`) and G-stage (`hfence.gvma`) translations (D3) |
| T010, T011 | Host or assigned-device DMA reads of confidential memory | `remove_host_access` and `restore_host_access` update the IOMMU and issue `IOTINVAL`/`IOFENCE.C` before conversion or after reclaim; isolation of devices assigned directly to a TVM (CoVE-IO) is outside the framework |
| T008, T009 | Virtual interrupt injection or guest timer manipulation | Per-vCPU external-interrupt allowlists (D7); `PageTable::interrupt_files` / `bind_interrupt_file` track IMSIC ownership and D5 pins binding and execution to the owning hart; `leave_tvm` isolates guest timer state (`threatmodel.adoc` 363-366) |
| T016 | Forged evidence, TCB downgrade, or secrets released to the wrong TVM | Initial-memory and vCPU measurement with GPAs, runtime-only RTMR extension, confidential-buffer checks, and TAP-gated `RetrieveSecret` (D8); `copy_and_measure` measures the confidential destination copy; evidence signing, certificate chains, and TCB version anti-rollback belong to the attestation implementation |
| T022 | Host emulation of H-extension or MMIO leaking TVM state | `NaclExitWriter::write_mmio_fault` forwards the full GPA and `htinst` only for MMIO emulation; nested-hypervisor paravirtualization is outside the framework |
| T023 | Data exfiltration via shared memory or fault-address probing | `AddShared` refuses aliased mappings, `map_page`/`unmap_page` require guest share/unshare requests before `Remove` (D2), and `NaclExitWriter::write_page_fault` clears the page offset and `htinst` (`appendix_a.adoc` 80-86, masking at 82-84); what a TVM chooses to place in shared memory remains the TVM's own responsibility |
| T019 | TVM denial of service against the host or other TVMs | Integrator contract rules (Section 9.4): `PageHardware` callbacks must never block on remote harts, and handlers must drop shared locks across `run_tvm_vcpu`; unilateral TVM preemption and resource quotas remain with the RDSM and host (host-caused DoS is explicitly out of CoVE scope) |
| T003, T005, T006, T012, T013, T014, T020, T021 | Row-hammer, physical memory/CPU access, ciphertext analysis, transient/architectural/covert side channels, QoS and RAS leakage | **Outside the framework's scope:** mitigated by the RDSM, memory-controller encryption and integrity, and CPU/platform side-channel countermeasures, not by `opentsm` |
| T015 | Tampering with TVM state during migration | **Outside the framework's scope:** CoVE v0.7 defines no migration ABI; a migrating TSM must supply an attested, confidential, integrity- and replay-protected transport |

Cryptographic implementations (hashing, signatures, TAP verification) and physical or microarchitectural side channels are likewise outside the auditable state-machine boundary of this crate.

---

## 10. Testing

| Layer | Tests | Purpose |
|---|---|---|
| ABI layout | `size_of`/`offset_of!` assertions for major structs | Catch C layout drift at compile time |
| ABI encode/decode | FID round-trips for 20 COVH + 11 COVG + 11 COVI | Check register order |
| ABI decoding | Reserved bits, unknown EIDs/FIDs, invalid page types, SDID | Reject invalid host inputs at the decoding boundary |
| ABI structs | `TsmInfo`/`TvmAiaParams`/`AttestationCapabilities` round-trips + zero padding | Check field placement and padding zeroing |
| Core dispatcher | Host/guest/interrupt routing, READY gate, role split, missing context, header check before vendor hook, unimplemented features | Check gate ordering and default-deny behavior |
| Core memory | `read_wire` length bounds, identity alignment and failure mapping | Check buffer bounds and error mapping |
| Pages | Representative transitions, owner checks, `TsmPrivate`, `SharedBlocked`, `Block`/`Unblock` preconditions, `Corrupted` | Check state machine rules |
| Fences | Re-entry, stale tokens, hart sets, proof generation ordering, Global/TVM domain isolation | Check fence ordering and domain separation |
| Registry (`TvmState`) | `TvmRegistry` entry/exit gates, one-way `Destroying`, incarnation-bound permits, checked slot release | Check vCPU entry/exit and teardown invariants |

`tests/exhaustive.rs` enumerates 458,752 page transition inputs (`PageMeta`, `PageOwner`, `PageOp`, and fence evidence), all reserved-bit, SDID, and FID combinations of `CallHeader::parse`, and round-trips of all fixed-layout structs. `crates/opentsm-verify` provides 18 Kani harnesses (K1-K18) for corrupted metadata rejection, fence domain and epoch binding, three-step TVM teardown, `HartMask` bounds, header validation, and struct round-trips (`cargo kani -p opentsm-verify --output-format=terse`). `spec/tla/CoveProtocol.tla` provides the TLC protocol model (I1-I8) for page conversion, invalidation, and three-step teardown (`BeginDestroy -> ObserveStopped -> CompleteDestroy`), checked on 2 harts, 2 TVMs, 2 GPAs, and 2 pages with `MaxGen = 2`; `scripts/export-tla-traces.py` exports TLC simulation traces (writing under `target/tla-traces/` by default; pass `--update-fixture spec/tla/traces.jsonl` to refresh the committed fixture), and `tests/model_cosim.rs` compares error classes between Rust transitions and those TLC traces (the fixture is excluded from published crates, so packaged builds skip this comparison). Full-system QEMU and hardware testing are left to the TSM integration.

Run (debug and release):

```bash
cargo test --workspace --all-features
cargo test --release --workspace --all-features
```

Verify no_std on `riscv64gc-unknown-none-elf`:

```bash
rustup target add riscv64gc-unknown-none-elf
cargo check -p opentsm --no-default-features --target riscv64gc-unknown-none-elf
cargo check -p opentsm --target riscv64gc-unknown-none-elf
cargo check -p opentsm --no-default-features --features conformance --target riscv64gc-unknown-none-elf
```

Downstream auditors can confirm that the `conformance`, `mock`, and `internals` features are disabled in a release build by checking the resolved features of `opentsm` from the TSM workspace:

```bash
cargo tree -e normal,features -i opentsm
```

None of `conformance`, `mock`, or `internals` may appear in that output (none is enabled by `default` = `full`).

`./scripts/ci.sh` runs the full local gate suite: fmt, clippy, rustdoc, clippy-checked `#[allow]` reasons, spec-check, debug and release tests, feature and target checks, example consumers, C11 header coexistence (`./scripts/check-c-header.sh`; OpenSBI coexistence requires `OPENSBI_INCLUDE_DIR` and `riscv64-linux-gnu-gcc`), golden-vector probes, and standalone package checks (`./scripts/check-package.sh`); `--with-kani` and `--with-tla` add the formal checks. CI additionally runs the MSRV (Rust 1.88.0) check and the 13-mutation harness (`scripts/mutation-test.sh`). `cargo xtask spec-extract` reads the vendored `sbi_cove.adoc` and generates seven artifacts: `spec/cove-v0.7.manifest.json`, `src/abi/spec_generated.rs`, `include/opentsm_cove.h`, `src/conformance/golden_generated.rs`, `data/cove-v0.7.golden.json`, `tests/forwarding_generated.rs`, and the generated tables in `docs/spec-map.md` (`cargo xtask spec-check` checks them; set `COVE_SPEC_DIR` to override the spec path).

---

## 11. DM1 deployment model

In DM1, the TSM runs in HS-mode below the M-mode RDSM:

```text
M-mode: RDSM / OpenSBI    (not in this repo)
HS-mode: TSM              (OpenTSM traits + your implementation)
VS-mode: host OS / VMM    (COVH/COVI caller)
VS-mode: TVM guest        (COVG caller)
```

The RDSM enforces the confidential memory split through MPT/Smmpt. OpenTSM covers the TSM's SBI decoding, handler traits, and state machines; the implementer connects them to the platform services listed in Section 9.2.

---

## 12. Deployment-model presets (`dm1` and `dm3`)

`dm1` compiles multi-step TVM creation (`covh-multistep`), dynamic page conversion (`covh-dynamic`), demand paging (`covh-demand-paging`), shared memory (`covh-shared`), and remote attestation (`attestation-remote`, which pulls in `measurement` without `attestation-local`, so `ATTESTATION_REMOTE` is set and `ATTESTATION_LOCAL` is clear). `dm3` (CoVE Appendix D) compiles static PMP partitioning with single-step `PromoteToTvm` (`covh-promote`), shared pages (`covh-shared`), and local attestation (`attestation-local` for TAP verification and `RetrieveSecret`), leaving dynamic conversion, multi-step creation, and demand paging compiled out; add `attestation-remote` if the deployment also serves remote evidence (`GetEvidence`) when `tap_addr` is 0. `covi` (AIA) is orthogonal and can be added to either preset (`dm1,covi` or `dm3,covi`). `examples/dm3-tsm-conformance` runs the conformance suite against a minimal `dm3` TSM.

`opentsm` enables `full` by default. Set `default-features = false` with no features to compile only `opentsm::abi` (the wire ABI). Set `default-features = false` with `dm1`, `dm3`, or individual features to compile only the extensions a deployment uses. Disabled FIDs fail closed as described in Section 3. `opentsm::compiled_capabilities()` returns the `TsmCapabilities` bits for the enabled features, except `MRIF`, which depends on the platform. `COVH.GetTsmInfo` returns `Tsm::info()`, so keep `TsmInfo.tsm_capabilities` in sync with the compiled features. `check_capability_consistency` and `check_capability_converse` in `opentsm::conformance` check both directions.

`opentsm::abi` has no COVH, COVI, or COVG feature gates. Wire types and `src/abi/spec_generated.rs` are always compiled so that `cargo xtask spec-check` produces the same output under every feature set. The non-default `supd` feature adds `abi::supd` for the RDSM. Every capability and helper feature below enables `framework`, except `conformance` and `supd`. `DispatchPolicy` (`src/policy.rs`) and the `*_with_policy` entry points (`src/dispatch.rs`, re-exported at the crate root) are compiled whenever `framework` is enabled.

| Feature | Default | Gates |
|---|---|---|
| `full` | yes | Preset: `framework`, all `covh-*` capabilities, `covi`, `attestation-local`, `attestation-remote`, `hashed-epochs` |
| `dm1` | no | Preset: `framework` plus the Deployment Model 1 profile (`covh-dynamic`, `covh-multistep`, `covh-demand-paging`, `covh-shared`, `attestation-remote`; no promotion) |
| `dm3` | no | Preset: `framework` plus the Deployment Model 3 profile per CoVE Appendix D (`covh-promote`, `covh-shared`, `attestation-local`; static PMP partitioning, single-step `PromoteToTvm`) |
| `framework` | via `full`, `dm1`, `dm3`, and capability/helper features except `conformance` and `supd` | `Tsm`, `CoveHost`, `CoveGuest`, dispatcher, `Platform`, page/fence/registry state machines, NACL layer, `DispatchPolicy` |
| `covh-dynamic` | via `full`, `dm1` | COVH FIDs 1-4 (`ConvertPages`, `ReclaimPages`, `InitiateGlobalFence`, `LocalFence`) |
| `covh-multistep` | via `full`, `dm1` | COVH FIDs 5, 6, 9, 11 (`CreateTvm`, `FinalizeTvm`, `AddTvmMemoryRegion`, `AddTvmMeasuredPages`) |
| `covh-promote` | via `full`, `dm3` | COVH FID 7 (`PromoteToTvm`), `NaclPromoteReader`, `is_promote_reflected_csr` |
| `covh-demand-paging` | via `full`, `dm1` | COVH FIDs 10, 12, 16-19 (page-table/zero pages, TVM fence/invalidate/validate/remove) |
| `covh-shared` | via `full`, `dm1`, `dm3` | COVH FID 13 (`AddTvmSharedPages`) and COVG FIDs 2, 3 (`ShareMemoryRegion`, `UnshareMemoryRegion`) |
| `covi` | via `full` (optional add-on to `dm1` / `dm3`) | `CoveInterrupt` trait and COVI dispatch |
| `measurement` | via `full`, `dm1`, `dm3` | COVG FIDs 6, 7, 10 (`GetAttestationCapabilities`, `ExtendMeasurement`, `ReadMeasurement`) |
| `attestation-local` | via `full`, `dm3` | `measurement` plus COVG FID 9 (`RetrieveSecret`); sets `ATTESTATION_LOCAL` |
| `attestation-remote` | via `full`, `dm1` | `measurement` plus COVG FID 8 (`GetEvidence`); sets `ATTESTATION_REMOTE` |
| `hashed-epochs` | via `full` | `HashedPageEpochStore` (`FixedPageEpochStore` is on whenever `framework` is enabled) |
| `internals` | no | Low-level `transition_strict`, `transition`, `transition_raw`, `TransitionAuth`, `FenceEvidence` for `opentsm-verify` and co-simulation; not for downstream TSMs |
| `mock` | no | Reference `MockPlatform` and `MockTsm` for host tests |
| `conformance` | no | `opentsm::conformance` test suite (`OpentsmDriver` also requires `framework`) |
| `supd` | no | `opentsm::abi::supd` (`ActiveDomains` bitmap, implemented by the RDSM) |

Without `covi`, `handle_host_ecall` and `handle_ecall` do not require the `CoveInterrupt` bound. Examples:

```toml
# DM1 with AIA interrupt virtualization:
opentsm = { git = "https://github.com/OpenTSM/opentsm.git", branch = "main", default-features = false, features = ["dm1", "covi"] }
# DM3 (static partitioning) with legacy interrupts (AIA = 0):
opentsm = { git = "https://github.com/OpenTSM/opentsm.git", branch = "main", default-features = false, features = ["dm3"] }
```

When `framework` is enabled, COVH FIDs 0 (`GetTsmInfo`), 8 (`DestroyTvm`), 14 (`CreateTvmVcpu`), and 15 (`RunTvmVcpu`) are always compiled, as are COVG FIDs 0 and 1 (MMIO) and 4 and 5 (legacy external interrupts). Page ownership types (`PageState`, `PageMeta`, `PageOp`), `TvmRegistry`, and `fence.rs` are also always compiled in `framework`, because DM3 uses them for TVM isolation and `DestroyTvm`.

Foreign TSMs can depend on the conformance suite without the framework:

```toml
[dev-dependencies]
opentsm = { git = "https://github.com/OpenTSM/opentsm.git", branch = "main", default-features = false, features = ["conformance"] }
```
