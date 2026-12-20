# OpenTSM

OpenTSM provides `no_std` Rust traits, ABI types, and page/fence state machines for RISC-V CoVE TSMs (DM1 and DM3) in a single `opentsm` crate, with Kani and TLA+ models of the core state machines.

- CoVE rev 0.7 (`f9ff6c63`) wire ABI for COVH 0-19, COVI 0-10, and COVG 0-10 (`opentsm::abi`).
- `Tsm`, `CoveHost`, `CoveGuest`, and `CoveInterrupt` traits, defaulting to `NotSupported` (except `CoveHost::get_tsm_info`, which has a full default implementation).
- Page lifecycle, fence ordering, and TVM lifecycle state machines.
- An optional `conformance` test suite and a reference `MockPlatform` (`mock` feature).

Implementers provide `Platform` (`HostMemory`), the `PageHardware` callbacks, RDSM/IOMMU setup, and trap handling. Exhaustive tests, 18 Kani harnesses, and a TLA+ model check the crate; see [`docs/architecture.md`](docs/architecture.md).

## Quick start

MSRV is Rust 1.88 (edition 2024). `opentsm` is `#![no_std]` with zero third-party dependencies.

`opentsm` is not yet published on crates.io; depend on it from git until a release is tagged (then pin `tag = "v0.1.0"` instead of `branch = "main"`).

```toml
# Default full preset (all CoVE v0.7 capabilities and helpers):
opentsm = { git = "https://github.com/OpenTSM/opentsm.git", branch = "main" }

# DM1 or DM3 profile (add "covi" for AIA):
opentsm = { git = "https://github.com/OpenTSM/opentsm.git", branch = "main", default-features = false, features = ["dm1", "covi"] }
opentsm = { git = "https://github.com/OpenTSM/opentsm.git", branch = "main", default-features = false, features = ["dm3"] }

# Pure wire ABI only:
opentsm = { git = "https://github.com/OpenTSM/opentsm.git", branch = "main", default-features = false }
```

```bash
cargo test --workspace --all-features
cargo test --manifest-path examples/external-tsm-conformance/Cargo.toml
cargo test --manifest-path examples/dm3-tsm-conformance/Cargo.toml
cargo xtask spec-check
./scripts/ci.sh
```

## Features

| Configuration | Summary |
|---|---|
| Pure ABI (`default-features = false`) | Wire types only, without the framework. |
| `dm1` | Dynamic conversion, multi-step creation, demand paging, shared pages, remote attestation. |
| `dm3` | CoVE Appendix D static partitioning: `PromoteToTvm`, shared pages, local attestation. |
| `full` (default) | All COVH capabilities, COVI, local and remote attestation, and helpers. |

- `covi` (AIA) is orthogonal to `dm1` and `dm3`, which report `AIA = 0` without it.
- `dm3` enables local attestation (`RetrieveSecret`); add `attestation-remote` for `GetEvidence`.
- Disabled FIDs return `NotSupported` before reading parameter blocks.
- `compiled_capabilities()` reports the compiled `TsmCapabilities` bits (except platform `MRIF`); `conformance` checks both directions.

See [`docs/architecture.md`](docs/architecture.md#12-deployment-model-presets-dm1-and-dm3) for the full feature table.

## Minimal implementation

```rust
use opentsm::abi::*;
use opentsm::*;
use std::sync::{Arc, Mutex};

type SharedPages<'a> = Arc<Mutex<PageTable<'a, 4, FixedPageEpochStore<16>>>>;

struct MyPlatform<'a> {
  pages: SharedPages<'a>,
}
// impl HostMemory for MyPlatform<'_>: make the copy inside
// pages.lock().unwrap().access_host(addr, len, || ...), which keeps the
// table locked across the check and copy and returns Error::InvalidAddress
// unless every page of [addr, addr + len) is host RAM.
// impl Platform for MyPlatform<'_> { ... }

struct MyHardware { /* PMP/MPT, IOMMU, G-stage PTEs, hart TLB maintenance */ }
// impl PageHardware for MyHardware { ... }

struct MyTsm<'a> {
  info: TsmInfo,
  platform: MyPlatform<'a>,
  hw: MyHardware,
  pages: SharedPages<'a>,
}

impl<'a> Tsm for MyTsm<'a> {
  type Platform = MyPlatform<'a>;
  fn info(&self) -> TsmInfo { self.info }
  fn platform(&mut self) -> &mut MyPlatform<'a> { &mut self.platform }
}

// Override only the handlers you wire up; the rest stay NotSupported.
impl CoveHost for MyTsm<'_> {
  fn convert_pages(&mut self, base: HostPhysAddr, num_pages: u64) -> Result<()> {
    // Validates the range, removes host/device access via PageHardware, and commits under the table lock (D1, D6).
    self.pages.lock().unwrap()
      .apply(&mut self.hw, None, &[PageChange::host(PageOp::Convert, base, num_pages as usize)], None)
      .map_err(|_| Error::InvalidParam)
  }
}

impl CoveGuest for MyTsm<'_> {}
impl CoveInterrupt for MyTsm<'_> {} // Requires covi (enabled by default full).
```

- `handle_ecall(&mut tsm, eid, a6, args, guest)` returns `DispatchOutcome`; `Some(guest)` accepts only COVG.
- `handle_host_ecall(&mut tsm, eid, a6, args)` accepts COVH (and COVI with `covi`) without requiring `CoveGuest`.
- `handle_guest_ecall(&mut tsm, eid, a6, args, ctx)` accepts COVG and returns `(SbiRet, GuestAction)`.
- Except for `COVH.GetTsmInfo`, all calls return `Error::Failed` until `Tsm::state()` is `Ready`.

## Layout and known boundaries

```text
src/abi/                        Wire ABI and generated spec tables (always compiled, forbid(unsafe_code))
src/ (framework)                Framework traits, dispatcher, and state machines
src/conformance/ (conformance)  Conformance suite
include/opentsm_cove.h          Generated C11 header (with _Static_assert layout checks)
spec/                           Pinned CoVE v0.7 manifest, reference adoc, and TLA+ model
data/                           Golden ABI vectors for non-Rust TSM harnesses
examples/                       Foreign-TSM and minimal DM3 (dm3) conformance consumers
tests/                          Integration, wire ABI, page/fence, conformance, and co-simulation tests
xtask/, crates/opentsm-verify/  Spec extractor/checker and 18 Kani harnesses (K1-K18)
docs/                           Architecture guide and per-FID specification map
scripts/                        Local CI, C11 header, golden-vector, mutation, TLA+ trace/check, and package scripts
```

- CoVE v0.7 leaves error numbers symbolic; `opentsm` assigns provisional `-15..-19`, remappable via `Tsm::error_code`.
- COVH FID 20 (`ConvertSharedPages`) is non-standard; use `Tsm::vendor_call` or a separate decoder.
- Dispatch policy defaults to `PERMISSIVE`; `STRICT_DM1`/`CLAMP_DM1` (`*_with_policy`) enforce practical DM1 forwarding, with `COVG_FORWARD_SPEC_LITERAL` available through `CovgForwardingPolicy::Enforce`.
- Each `Tsm` instance serves one configured SDID (`Tsm::sdid()`, default 0), checked against `a6[31:26]` in every profile; deployments spanning several domains keep one `Tsm` per domain and route by the domain in `a6` to retain all dispatcher gates.

See [`docs/architecture.md`](docs/architecture.md) and [`docs/spec-map.md`](docs/spec-map.md) for details.

## License

Copyright 2026 The OpenTSM Authors.

Apache-2.0 (see [`LICENSE`](LICENSE)). The vendored RISC-V AP-TEE specification excerpts under [`spec/ref/`](spec/ref/) are licensed under CC-BY-4.0; copyright belongs to RISC-V International and the riscv-ap-tee contributors.
