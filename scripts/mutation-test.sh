#!/usr/bin/env bash
# Reverse-mutation harness: deliberately breaks security invariants
# in a scratch copy and verifies that the test suite fails for each.
# Compile errors in the mutated copy are treated as harness errors, not kills.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# Fixed scratch path so env!("CARGO_MANIFEST_DIR") baked into cached test
# binaries in MUTATION_CARGO_TARGET always matches the live scratch tree.
SCRATCH="${MUTATION_DIR:-${TMPDIR:-/tmp}/opentsm-mutation-work}"
if [ "$#" -gt 1 ]; then
    echo "usage: $0 [log-file]" >&2
    exit 2
fi
OUT="${1:-$ROOT/target/mutation.log}"

cleanup() { rm -rf "$SCRATCH"; }
trap cleanup EXIT

mkdir -p "$SCRATCH" "$(dirname "$OUT")"
: > "$OUT"
echo "mutation harness HEAD=$(git -C "$ROOT" rev-parse HEAD)" | tee -a "$OUT"

export MUTATION_CARGO_TARGET="${MUTATION_CARGO_TARGET:-$ROOT/target/mutation-check}"

copy_tree() {
    rm -rf "$SCRATCH"
    mkdir -p "$SCRATCH"
    (cd "$ROOT" && tar --exclude=target --exclude='*/target' --exclude=.git -cf - \
        src data crates tests Cargo.toml Cargo.lock xtask spec include) \
        | tar -xf - -C "$SCRATCH"
    # Ensure restored baseline sources are newer than any mutated artifacts in
    # the shared CARGO_TARGET_DIR so Cargo never reuses a stale mutated rlib.
    find "$SCRATCH" -type f -exec touch {} +
}

run_mutation() {
    local name="$1"
    local file="$2"
    local py_expr="$3"
    local test_cmd="$4"

    copy_tree
    python3 - "$SCRATCH/$file" "$py_expr" <<'PY'
import sys
path, expr = sys.argv[1], sys.argv[2]
text = open(path).read()
old, new = expr.split("@@=>@@", 1)
if old not in text:
    print(f"mutation anchor missing: {old!r} in {path}", file=sys.stderr)
    sys.exit(2)
open(path, "w").write(text.replace(old, new, 1))
PY
    set +e
    (cd "$SCRATCH" && CARGO_TARGET_DIR="$MUTATION_CARGO_TARGET" bash -c "$test_cmd") > "$SCRATCH/run.log" 2>&1
    local rc=$?
    set -e
    if grep -qE '^error\[E[0-9]+\]:|^error: could not compile' "$SCRATCH/run.log"; then
        echo "harness error (compile failure, not a valid kill): $name" | tee -a "$OUT"
        grep -m3 -E '^error\[E[0-9]+\]:|^error: could not compile' -A3 "$SCRATCH/run.log" | tee -a "$OUT"
        return 2
    fi
    if [ "$rc" -eq 0 ]; then
        echo "survived: $name (rc=0, test stayed green)" | tee -a "$OUT"
        return 1
    fi
    local first_fail
    first_fail=$(grep -m1 -E '^test .* FAILED|panicked at' "$SCRATCH/run.log" || true)
    if [ -z "$first_fail" ]; then
        echo "harness error: $name exited non-zero without a failing test" | tee -a "$OUT"
        tail -n 20 "$SCRATCH/run.log" | tee -a "$OUT"
        return 2
    fi
    echo "killed: $name (rc=$rc): $first_fail" | tee -a "$OUT"
}

# 0) Sanity: unmutated scratch copy must compile and pass.
copy_tree
(cd "$SCRATCH" && CARGO_TARGET_DIR="$MUTATION_CARGO_TARGET" cargo test --workspace --all-features --no-fail-fast > "$SCRATCH/baseline.log" 2>&1) || {
    echo "harness error: unmutated baseline failed" | tee -a "$OUT"
    tail -n 20 "$SCRATCH/baseline.log" | tee -a "$OUT"
    exit 2
}
echo "baseline passed: unmutated scratch workspace passed" | tee -a "$OUT"

# 1) Cross-TVM Remove/ReleaseTvm binding in transition_bound (default and strict)
run_mutation "transition_bound cross-TVM fence binding (default & strict)" "src/pages.rs" \
    "            if ev.proof().domain() != FenceDomain::Tvm(tvm) {
                return Err(TransitionError::WrongFenceDomain);
            }@@=>@@            if !ev.proof().domain().is_tvm() {
                return Err(TransitionError::WrongFenceDomain);
            }" \
    "cargo test --workspace --all-features --test owner_binding"

# 2) Fence generation freshness in FenceEvidence::new
run_mutation "Fence generation strict-newer check" "src/fence.rs" \
    "            if proof.domain != ticket.domain
                || proof.incarnation != ticket.incarnation
                || proof.generation <= ticket.epoch@@=>@@            if proof.domain != ticket.domain
                || proof.incarnation != ticket.incarnation
                || proof.generation < ticket.epoch" \
    "cargo test --workspace --all-features --test exhaustive"

# 3) a6 reserved bits [25:16] / [63:32] rejection
run_mutation "a6 reserved-bit fail-closed header parse" "src/abi/decode.rs" \
    "if (a6 & RESERVED_MASK) != 0 {@@=>@@if false {" \
    "cargo test --workspace --all-features --test exhaustive"

# 4) PromoteToTvm 64-byte identity alignment check
run_mutation "PromoteToTvm identity 64B alignment" "src/dispatch.rs" \
    "|| !aligned(args[3], TVM_IDENTITY_SIZE as u64, true)@@=>@@|| !aligned(args[3], 8, true)" \
    "cargo test --workspace --all-features"

# 5) Unowned-vs-other-TVM error classification in Block
run_mutation "Unowned Block error classification" "src/pages.rs" \
    "        O::Block => {
            // An unowned page returns \`WrongState\`; a page claimed by a
            // different TVM returns \`WrongOwner\`.
            if owner.is_none() {
                return Err(TransitionError::WrongState);
            }@@=>@@        O::Block => {
            if owner.is_none() {
                return Err(TransitionError::WrongOwner);
            }" \
    "cargo test --workspace --all-features"

# 6) Live-gate permit re-validation in ReleaseTvm
run_mutation "ReleaseTvm live-gate permit re-validation (permit.verify)" "src/pages.rs" \
    "            permit.verify(tvm, owners)?;@@=>@@            if permit.tvm() != tvm { return Err(TransitionError::WrongFenceDomain); }" \
    "cargo test --workspace --all-features"

# 7) Stale-epoch error classification on Remove
run_mutation "Remove stale-epoch classification (EpochMismatch vs NotFenced)" "src/pages.rs" \
    "                || ev.proof().generation() <= inv.epoch()
                || !tvm_fence
                    .and_then(|fence| fence.completed_proof())
                    .is_some_and(|p| {
                        p.incarnation() == incarnation && p.generation() >= ev.proof().generation()
                    })
            {
                return Err(TransitionError::EpochMismatch);@@=>@@                || ev.proof().generation() <= inv.epoch()
                || !tvm_fence
                    .and_then(|fence| fence.completed_proof())
                    .is_some_and(|p| {
                        p.incarnation() == incarnation && p.generation() >= ev.proof().generation()
                    })
            {
                return Err(TransitionError::NotFenced);" \
    "cargo test --workspace --all-features"

# 8) Teardown non-enterable gate check in begin_tvm_stop
run_mutation "begin_tvm_stop Destroying gate check" "src/fence.rs" \
    "        if !state.is_destroying(tvm)
            || fence.is_pending()@@=>@@        if false
            || fence.is_pending()" \
    "cargo test --workspace --all-features"

# 9) Non-COVG guest-call isolation gate in the guest dispatcher
run_mutation "Non-COVG guest-call isolation gate" "src/dispatch.rs" \
    "    if eid != EXT_COVG {@@=>@@    if eid != EXT_COVH {" \
    "cargo test --workspace --all-features --test conformance --test dispatch"

# 10) vCPU entry pending-fence gate in TvmRegistry::enter
run_mutation "TvmRegistry vCPU entry pending-fence gate" "src/registry.rs" \
    "        if slot.destroying || !slot.finalized || slot.fence.is_pending() {@@=>@@        if slot.destroying || !slot.finalized {" \
    "cargo test --workspace --all-features"

# 11) Block live-generation check
run_mutation "Block live-generation check" "src/pages.rs" \
    "            let generation = tvm_fence
                .ok_or(TransitionError::EpochMismatch)?
                .generation();
            if ticket.epoch() != generation {@@=>@@            if false {" \
    "cargo test --workspace --all-features"

# 12) CompleteConversion online-hart coverage check
run_mutation "CompleteConversion online-hart coverage check" "src/pages.rs" \
    "                p.generation() >= ev.proof().generation() && p.harts().covers(online)@@=>@@                p.generation() >= ev.proof().generation()" \
    "cargo test --workspace --all-features"

# 13) Remove registry-proof presence (and reachability) check
run_mutation "Remove registry-proof presence/reachability check" "src/pages.rs" \
    "                || !tvm_fence
                    .and_then(|fence| fence.completed_proof())
                    .is_some_and(|p| {
                        p.incarnation() == incarnation && p.generation() >= ev.proof().generation()
                    })@@=>@@                || false" \
    "cargo test --workspace --all-features"

echo "all targeted mutations killed" | tee -a "$OUT"
