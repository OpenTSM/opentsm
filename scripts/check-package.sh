#!/usr/bin/env bash
# Verify the publishable `opentsm` package list (no macOS metadata or Python
# caches; every declared [[test]] file present) and let Cargo verify-build the
# packaged archive itself across target and feature configurations plus
# --all-features (compile checks only; Cargo's verify does not run tests).
set -euo pipefail
[ "$#" -eq 0 ] || { echo "usage: $0" >&2; exit 2; }

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
CARGO_FLAGS=()
if [ "${CARGO_NET_OFFLINE:-false}" = "true" ]; then CARGO_FLAGS=(--offline); fi

pkg_list="$(cargo package -p opentsm --allow-dirty --no-verify ${CARGO_FLAGS[@]+"${CARGO_FLAGS[@]}"} --list)"
if printf '%s\n' "$pkg_list" | grep -E '(^|/)\._|\.DS_Store$|__pycache__|\.py[co]$' >/dev/null; then
    echo "[check-package] ERROR: opentsm package contains metadata/cache files:" >&2
    printf '%s\n' "$pkg_list" | grep -E '(^|/)\._|\.DS_Store$|__pycache__|\.py[co]$' >&2
    exit 1
fi

PKG_LIST="$pkg_list" python3 - Cargo.toml <<'PY'
import os, re, sys
listed = set(os.environ["PKG_LIST"].splitlines())
missing = []
for block in re.findall(r"(?m)^\[\[test\]\]\n(.*?)(?=\n\[|\Z)", open(sys.argv[1]).read(), re.S):
    name = re.search(r'(?m)^name\s*=\s*"([^"]+)"', block)
    path = re.search(r'(?m)^path\s*=\s*"([^"]+)"', block)
    rel = path.group(1) if path else (f"tests/{name.group(1)}.rs" if name else None)
    if rel and rel not in listed:
        missing.append(rel)
if missing:
    raise SystemExit("[check-package] ERROR: declared test file(s) not packaged: " + ", ".join(missing))
PY

RV64_TARGET="riscv64gc-unknown-none-elf"
TARGETS=("")
if rustup target list --installed 2>/dev/null | grep -qx "$RV64_TARGET"; then
    TARGETS+=("$RV64_TARGET")
elif [ "${CI:-}" = "true" ]; then
    echo "[check-package] ERROR: $RV64_TARGET must be installed in CI" >&2
    exit 1
else
    echo "[check-package] NOTE: $RV64_TARGET not installed; skipping RV64 package verify-builds" >&2
fi
for target in "${TARGETS[@]}"; do
    tflags=()
    if [ -n "$target" ]; then
        tflags=(--target "$target")
    fi
    for features in "" "--no-default-features" "--no-default-features --features conformance"; do
        # shellcheck disable=SC2086
        cargo package -p opentsm --allow-dirty ${CARGO_FLAGS[@]+"${CARGO_FLAGS[@]}"} ${tflags[@]+"${tflags[@]}"} $features
    done
done
cargo package -p opentsm --allow-dirty ${CARGO_FLAGS[@]+"${CARGO_FLAGS[@]}"} --all-features
echo "[check-package] OK: opentsm verifies standalone from its packaged archive"
