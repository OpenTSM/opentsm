#!/usr/bin/env bash
# Compile include/opentsm_cove.h standalone (host + RV64) with strict C11
# warnings, and verify co-inclusion (in both include orders) with OpenSBI's
# <sbi/sbi_ecall_interface.h> when an OpenSBI tree is available via
# OPENSBI_INCLUDE_DIR or the ../opensbi/include fallback.
set -euo pipefail
[ "$#" -eq 0 ] || { echo "usage: $0" >&2; exit 2; }

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

CFLAGS=(-std=c11 -Wall -Wextra -Werror -I"$ROOT/include")
HOST_CC="${CC:-gcc}"
RV64_CC="${RV64_CC:-riscv64-linux-gnu-gcc}"

"$HOST_CC" "${CFLAGS[@]}" -x c -c -o "$TMP_DIR/host.o" - <<'C'
#include "opentsm_cove.h"
int opentsm_c_header_host_smoke(void) { return (int)sizeof(struct cove_tsm_info); }
C
echo "[check-c-header] host ($HOST_CC) C11 compile OK"

if command -v "$RV64_CC" >/dev/null 2>&1; then
    "$RV64_CC" "${CFLAGS[@]}" -x c -c -o "$TMP_DIR/rv64.o" - <<'C'
#include "opentsm_cove.h"
int opentsm_c_header_rv64_smoke(void) { return (int)sizeof(struct cove_attestation_capabilities); }
C
    echo "[check-c-header] RV64 ($RV64_CC) C11 compile OK"
else
    echo "[check-c-header] NOTE: $RV64_CC not found; skipped RV64 C11 compile" >&2
fi

OPENSBI_INC="${OPENSBI_INCLUDE_DIR:-}"
if [ -z "$OPENSBI_INC" ] && [ -d "$ROOT/../opensbi/include" ]; then
    OPENSBI_INC="$ROOT/../opensbi/include"
fi

if [ -n "$OPENSBI_INC" ] && [ -f "$OPENSBI_INC/sbi/sbi_ecall_interface.h" ]; then
    if ! command -v "$RV64_CC" >/dev/null 2>&1; then
        echo "[check-c-header] NOTE: OpenSBI headers require __riscv_xlen; skipped co-inclusion ($RV64_CC missing)" >&2
    else
        ASSERTS='
_Static_assert(SBI_SUCCESS == 0, "SBI_SUCCESS mismatch");
_Static_assert(SBI_ERR_FAILED == -1, "SBI_ERR_FAILED mismatch");
_Static_assert(SBI_ERR_NOT_SUPPORTED == -2, "SBI_ERR_NOT_SUPPORTED mismatch");
_Static_assert(SBI_ERR_INVALID_PARAM == -3, "SBI_ERR_INVALID_PARAM mismatch");
_Static_assert(SBI_ERR_DENIED == -4, "SBI_ERR_DENIED mismatch");
_Static_assert(SBI_ERR_INVALID_ADDRESS == -5, "SBI_ERR_INVALID_ADDRESS mismatch");
_Static_assert(SBI_ERR_ALREADY_AVAILABLE == -6, "SBI_ERR_ALREADY_AVAILABLE mismatch");
_Static_assert(SBI_ERR_ALREADY_STARTED == -7, "SBI_ERR_ALREADY_STARTED mismatch");
_Static_assert(SBI_ERR_ALREADY_STOPPED == -8, "SBI_ERR_ALREADY_STOPPED mismatch");
_Static_assert(SBI_ERR_NO_SHMEM == -9, "SBI_ERR_NO_SHMEM mismatch");
_Static_assert(SBI_ERR_INVALID_STATE == -10, "SBI_ERR_INVALID_STATE mismatch");
_Static_assert(SBI_ERR_BAD_RANGE == -11, "SBI_ERR_BAD_RANGE mismatch");
_Static_assert(SBI_ERR_TIMEOUT == -12, "SBI_ERR_TIMEOUT mismatch");
_Static_assert(SBI_ERR_IO == -13, "SBI_ERR_IO mismatch");
_Static_assert(SBI_ERR_DENIED_LOCKED == -14, "SBI_ERR_DENIED_LOCKED mismatch");
_Static_assert(SBI_EXT_COVH == 0x434F5648UL, "SBI_EXT_COVH mismatch");
_Static_assert(COVE_TSM_CAP_PROMOTE_TVM == 0UL, "COVE_TSM_CAP_PROMOTE_TVM bit index");
'
        # Order 1: OpenSBI first. OpenSBI's sbi_types.h relies on the consumer
        # including <stdint.h> and defines SBI_* unguarded; our #ifndef guards
        # defer to it, so this order is warning-free under -Werror.
        "$RV64_CC" "${CFLAGS[@]}" -I"$OPENSBI_INC" -x c -c -o "$TMP_DIR/coexist-opensbi-first.o" - <<C
#include <stdint.h>
#include <sbi/sbi_ecall_interface.h>
#include "opentsm_cove.h"
$ASSERTS
int opentsm_opensbi_first(void) { return (int)sizeof(struct cove_tsm_info); }
C
        echo "[check-c-header] OpenSBI -> opentsm_cove.h co-inclusion OK (-Werror)"

        # Order 2: opentsm_cove.h first. OpenSBI's sbi_ecall_interface.h
        # defines SBI_SUCCESS/SBI_ERR_* without #ifndef guards, using bare `0`
        # / `-1` tokens against our `(0L)` / `(-1L)`, which C11 diagnoses as a
        # non-benign macro redefinition. Try strict -Werror first; if that
        # fails, retry with -Wno-error so warnings (including the upstream
        # redefinition) do not fail the build while hard errors such as
        # _Static_assert failures still abort the check.
        if "$RV64_CC" "${CFLAGS[@]}" -I"$OPENSBI_INC" -x c -c -o "$TMP_DIR/coexist-opentsm-first.o" - <<C 2>"$TMP_DIR/opentsm-first-strict.log"
#include "opentsm_cove.h"
#include <sbi/sbi_ecall_interface.h>
$ASSERTS
int opentsm_opentsm_first(void) { return (int)sizeof(struct cove_tsm_info); }
C
        then
            echo "[check-c-header] opentsm_cove.h -> OpenSBI co-inclusion OK (-Werror)"
        else
            echo "[check-c-header] strict (-Werror) attempt failed; diagnostics (retrying with -Wno-error):" >&2
            cat "$TMP_DIR/opentsm-first-strict.log" >&2
            if ! "$RV64_CC" "${CFLAGS[@]}" -Wno-error -I"$OPENSBI_INC" -x c -c -o "$TMP_DIR/coexist-opentsm-first.o" - <<C 2>"$TMP_DIR/opentsm-first.log"
#include "opentsm_cove.h"
#include <sbi/sbi_ecall_interface.h>
$ASSERTS
int opentsm_opentsm_first(void) { return (int)sizeof(struct cove_tsm_info); }
C
            then
                cat "$TMP_DIR/opentsm-first.log" >&2
                exit 1
            fi
            echo "[check-c-header] opentsm_cove.h -> OpenSBI co-inclusion OK (values match; OpenSBI's unguarded SBI_* defines emit token-redefinition warnings when included second)"
        fi
    fi
else
    echo "[check-c-header] NOTE: OpenSBI include dir not found; set OPENSBI_INCLUDE_DIR to enable co-inclusion check" >&2
fi

echo "[check-c-header] C11 header checks passed"
