#!/usr/bin/env bash
# Run TLC model checking on spec/tla/CoveProtocol.tla (the default
# configuration checks I1-I8; --config always targets CoveProtocol.tla).
#
# All TLC state and logs are written under target/tlc/ so the git working
# tree stays clean.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

CONFIG="spec/tla/CoveProtocol.cfg"
WORKERS="${TLC_WORKERS:-4}"
# Fixed fingerprint polynomial index and random seed so repeated TLC runs
# produce identical state counts, depth and fingerprint probabilities.
FP="${TLC_FP:-3}"
SEED="${TLC_SEED:-1}"

usage() {
    echo "usage: $0 [--config PATH] [--workers N] (CoveProtocol.tla configs only)" >&2
    exit 2
}

while [ $# -gt 0 ]; do
    case "$1" in
        --config)
            [ -n "${2:-}" ] || usage
            CONFIG="$2"
            shift 2
            ;;
        --workers)
            [ -n "${2:-}" ] || usage
            WORKERS="$2"
            shift 2
            ;;
        *)
            usage
            ;;
    esac
done

TLC_CMD=()
find_tlc_cmd() {
    if [ -n "${TLC_BIN:-}" ] && [ -x "$TLC_BIN" ]; then
        TLC_CMD=("$TLC_BIN")
        return 0
    fi
    if command -v tlc >/dev/null 2>&1; then
        TLC_CMD=("$(command -v tlc)")
        return 0
    fi
    if [ -n "${TLA2TOOLS_JAR:-}" ] && [ -f "$TLA2TOOLS_JAR" ]; then
        TLC_CMD=(java -XX:+UseParallelGC -Xmx4g -jar "$TLA2TOOLS_JAR")
        return 0
    fi
    echo "TLC not found (set TLC_BIN, put tlc on PATH, or set TLA2TOOLS_JAR)." >&2
    return 1
}

find_tlc_cmd
OUT_DIR="$ROOT/target/tlc"
METADIR="$OUT_DIR/metadir-$(basename "$CONFIG" .cfg)"
LOG="$OUT_DIR/$(basename "$CONFIG" .cfg).log"
mkdir -p "$METADIR"

echo "Running TLC (fp=$FP seed=$SEED workers=$WORKERS config=$CONFIG)"
if ! "${TLC_CMD[@]}" \
    -config "$CONFIG" \
    -metadir "$METADIR" \
    -cleanup \
    -workers "$WORKERS" \
    -fp "$FP" \
    -seed "$SEED" \
    spec/tla/CoveProtocol.tla | tee "$LOG"; then
    echo "[run-tla] FAIL: model check failed (see $LOG)" >&2
    exit 1
fi

if grep -q "Model checking completed. No error has been found." "$LOG"; then
    echo "[run-tla] OK: model check passed (config=$CONFIG): $LOG"
else
    echo "[run-tla] FAIL: model check failed (see $LOG)" >&2
    exit 1
fi
