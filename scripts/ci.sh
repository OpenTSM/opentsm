#!/usr/bin/env bash
# Single local entry point for the opentsm CI gates.
# The MSRV and mutation jobs are CI-only; the Kani/TLA+ jobs are CI-only
# unless --with-kani or --with-tla is passed.
# Usage: ./scripts/ci.sh [--with-kani] [--with-tla]
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

WITH_KANI=0
WITH_TLA=0
for arg in "$@"; do
    case "$arg" in
        --with-kani) WITH_KANI=1 ;;
        --with-tla) WITH_TLA=1 ;;
        *) echo "unknown option: $arg (expected --with-kani / --with-tla)" >&2; exit 2 ;;
    esac
done

echo "=== [1/8] cargo fmt --all -- --check ==="
cargo fmt --all -- --check
cargo fmt --manifest-path examples/external-tsm-conformance/Cargo.toml -- --check
cargo fmt --manifest-path examples/dm3-tsm-conformance/Cargo.toml -- --check

echo "=== [2/8] cargo clippy --workspace --all-targets --all-features -- -D warnings ==="
cargo clippy --workspace --all-targets --all-features -- -D warnings

echo "=== [3/8] RUSTDOCFLAGS=-D warnings cargo doc --workspace --no-deps --all-features ==="
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --all-features

echo "=== [4/8] spec-check ==="
cargo xtask spec-check

echo "=== [5/8] cargo test --workspace --all-features (debug and release) ==="
cargo test --workspace --all-features
cargo test --release --workspace --all-features

echo "=== [6/8] feature matrix, rustdoc and riscv64gc-unknown-none-elf checks ==="
cargo check -p opentsm
cargo check -p opentsm --no-default-features
cargo check -p opentsm --target riscv64gc-unknown-none-elf
cargo check -p opentsm --no-default-features --target riscv64gc-unknown-none-elf
for feat in "framework" "covh-dynamic" "covh-multistep" "covh-promote" "covh-demand-paging" "covh-shared" "covi" "measurement" "attestation-local" "attestation-remote" "hashed-epochs" "mock" "supd" "full" "dm1" "dm3" "dm1,covi" "dm3,covi" "conformance" "dm1,conformance" "dm3,conformance"; do
    cargo check -p opentsm --tests --no-default-features --features "$feat"
done
for feat in "framework" "covh-dynamic" "covh-multistep" "covh-promote" "covh-demand-paging" "covh-shared" "covi" "measurement" "attestation-local" "attestation-remote" "hashed-epochs" "mock" "supd" "dm1" "dm3" "dm1,covi" "dm3,covi" "conformance"; do
    cargo check -p opentsm --no-default-features --features "$feat" --target riscv64gc-unknown-none-elf
done
for preset in "dm1" "dm3" "dm1,covi" "dm3,covi" "supd"; do
    cargo clippy -p opentsm --all-targets --no-default-features --features "$preset" -- -D warnings
done
for preset in "dm1" "dm3" "dm1,covi" "dm3,covi" "full" "supd"; do
    RUSTDOCFLAGS="-D warnings" cargo doc -p opentsm --no-deps --no-default-features --features "$preset"
done
cargo clippy -p opentsm --all-targets --no-default-features -- -D warnings
cargo clippy -p opentsm --no-default-features --features conformance -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc -p opentsm --no-deps --no-default-features --features conformance
cargo test -p opentsm --no-default-features --features mock --test feature_gates
for preset in "dm1" "dm3" "dm1,covi" "dm3,covi"; do
    cargo test -p opentsm --no-default-features --features "$preset,mock" --test feature_gates
done
RUSTDOCFLAGS="-D warnings" cargo doc -p opentsm --no-deps --no-default-features

echo "=== [7/8] external consumer crates, C11 header, golden vectors and package checks ==="
for manifest in examples/external-tsm-conformance/Cargo.toml examples/dm3-tsm-conformance/Cargo.toml; do
    # Examples are standalone workspaces without a tracked Cargo.lock.
    cargo generate-lockfile --manifest-path "$manifest"
    cargo clippy --manifest-path "$manifest" --all-targets --locked -- -D warnings
done
cargo test --manifest-path examples/external-tsm-conformance/Cargo.toml
cargo test --manifest-path examples/dm3-tsm-conformance/Cargo.toml
./scripts/check-c-header.sh
python3 ./scripts/check-golden-vectors.py
./scripts/check-package.sh

echo "=== [8/8] optional Kani / TLA+ gates ==="
if [ "$WITH_KANI" = "1" ]; then
    if command -v cargo-kani >/dev/null 2>&1 || cargo kani --version >/dev/null 2>&1; then
        cargo kani -p opentsm-verify -j 4 --output-format=terse
    else
        echo "Kani not found: install cargo-kani (https://github.com/model-checking/kani)" >&2
        exit 1
    fi
fi
if [ "$WITH_TLA" = "1" ]; then
    "$ROOT/scripts/run-tla.sh"
fi

echo "[ci] OK: all gates passed"
