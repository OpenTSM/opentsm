# OpenTSM

OpenTSM provides `no_std` Rust traits, ABI types, and page/fence state machines for RISC-V CoVE TSMs (DM1 and DM3) in a single `opentsm` crate, with Kani and TLA+ models of the core state machines.

- CoVE rev 0.7 (`f9ff6c63`) wire ABI for COVH 0-19, COVI 0-10, and COVG 0-10 (`opentsm::abi`).

## Quick start

MSRV is Rust 1.88 (edition 2024). `opentsm` is `#![no_std]` with zero third-party dependencies.

```toml
# Pure wire ABI only:
opentsm = { version = "0.1", default-features = false }
```

```bash
cargo test --workspace --all-features
```
