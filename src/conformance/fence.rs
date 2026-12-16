//! Fence protocol checks over a generic [`FenceModel`].
//! [`check_fence_sequences`] runs boundary checks (empty masks, `hart >= 64`,
//! untracked TVMs, stale or cross-domain evidence) and random fence sequences.

use alloc::format;

use crate::conformance::{ConformanceError, ConformanceResult, SplitMix64};

/// Fence domain identifier used by the fence checks.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum FenceDomainId {
    /// Global conversion fence (`COVH.GlobalFence`).
    Global,
    /// Per-TVM fence (`COVH.TvmFence`) for the given TVM handle.
    Tvm(u64),
}

/// Errors reported by a [`FenceModel`].
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum FenceError {
    /// A fence is already pending in this domain (`SBI_ERR_ALREADY_STARTED`).
    AlreadyStarted,
    /// No matching fence is pending (`SBI_ERR_INVALID_STATE`).
    InvalidState,
    /// Invalid hart, empty mask, or untracked TVM (`SBI_ERR_INVALID_PARAM`).
    InvalidParam,
    /// Evidence failed domain or generation validation.
    InvalidEvidence,
    /// Any other failure.
    Other,
}

/// Interface to a TSM's fence state machine.
pub trait FenceModel {
    /// Returns a conversion or invalidation ticket for `domain`.
    fn begin_conversion(&mut self, domain: FenceDomainId) -> u64;

    /// Starts a global fence over `mask` (bit `i` = hart `i`). Returns token.
    fn begin_global(&mut self, mask: u64) -> Result<u64, FenceError>;

    /// Starts a per-TVM fence for `tvm`. `running_harts` is `None` for an
    /// untracked TVM (must fail), or `Some(mask)` of harts running `tvm`.
    /// Returns `Ok(Some(generation))` if complete, or `Ok(None)` if pending.
    fn begin_tvm(
        &mut self,
        tvm: u64,
        running_harts: Option<u64>,
    ) -> Result<Option<u64>, FenceError>;

    /// Acknowledges `token` from `hart` in `domain`. Returns
    /// `Ok(Some(generation))` once all harts have acknowledged.
    fn ack(
        &mut self,
        domain: FenceDomainId,
        token: u64,
        hart: u32,
    ) -> Result<Option<u64>, FenceError>;

    /// Checks a `(ticket, proof)` pair for `ticket_domain`.
    fn verify_evidence(
        &mut self,
        ticket_domain: FenceDomainId,
        ticket_epoch: u64,
        proof_domain: FenceDomainId,
        proof_generation: u64,
    ) -> Result<(), FenceError>;

    /// Returns `true` if a fence is pending in `domain`.
    fn is_pending(&self, domain: FenceDomainId) -> bool;

    /// Returns the number of unacknowledged harts in `domain` (0 if idle).
    fn remaining(&self, domain: FenceDomainId) -> u32;

    /// Returns the current fence generation of `domain`.
    fn generation(&self, domain: FenceDomainId) -> u64;
}

fn fail(detail: impl Into<alloc::string::String>) -> ConformanceError {
    ConformanceError::new("fence", detail)
}

fn check_boundary_conditions<M: FenceModel + ?Sized>(model: &mut M) -> ConformanceResult {
    let global = FenceDomainId::Global;
    let tvm = FenceDomainId::Tvm(0x101);

    // Empty global mask must be refused.
    if model.begin_global(0).is_ok() {
        return Err(fail("global fence with empty hart mask accepted"));
    }
    // Untracked TVM must fail closed.
    if model.begin_tvm(0xDEAD, None).is_ok() {
        return Err(fail("fence for unregistered TVM did not fail closed"));
    }
    // Acking an idle fence must fail.
    if model.ack(global, 0, 0).is_ok() {
        return Err(fail("ack on idle global fence accepted"));
    }

    // Start a global fence covering harts 0 and 63.
    let token = match model.begin_global((1u64 << 63) | 1) {
        Ok(token) => token,
        Err(e) => return Err(fail(format!("begin_global failed: {e:?}"))),
    };
    if !model.is_pending(global) || model.remaining(global) != 2 {
        return Err(fail(
            "global fence did not enter pending state with 2 harts",
        ));
    }
    for hart in [64u32, 65, 128, u32::MAX] {
        if model.ack(global, token, hart).is_ok() || model.remaining(global) != 2 {
            return Err(fail(format!(
                "out-of-range hart {hart} was not rejected cleanly"
            )));
        }
    }
    if model.ack(global, token.wrapping_add(1), 0).is_ok()
        || model.ack(global, token.wrapping_sub(1), 0).is_ok()
    {
        return Err(fail("stale or future token accepted"));
    }
    if model.begin_global(1) != Err(FenceError::AlreadyStarted) {
        return Err(fail(
            "re-entrant begin on pending fence must return AlreadyStarted",
        ));
    }

    // Registered TVM with no running vCPUs completes immediately.
    match model.begin_tvm(0x101, Some(0)) {
        Ok(Some(_)) => {}
        other => {
            return Err(fail(format!(
                "empty registered run-set did not complete: {other:?}"
            )));
        }
    }

    if matches!(model.ack(global, token, 0), Ok(Some(_))) || model.remaining(global) != 1 {
        return Err(fail("global proof emitted before all harts acked"));
    }
    let proof = match model.ack(global, token, 63) {
        Ok(Some(proof)) => proof,
        Ok(None) => return Err(fail("final ack produced no proof")),
        Err(e) => return Err(fail(format!("final ack failed: {e:?}"))),
    };
    if model.is_pending(global) {
        return Err(fail("global fence still pending after all harts acked"));
    }

    // Cross-domain pairing must fail even if the proof is newer.
    let tvm_ticket = model.begin_conversion(tvm);
    if model
        .verify_evidence(tvm, tvm_ticket, global, proof)
        .is_ok()
    {
        return Err(fail("cross-domain evidence accepted"));
    }

    // Pair a proof newer than its ticket, then check an older proof fails.
    let ticket = model.begin_conversion(global);
    let tok2 = match model.begin_global(1) {
        Ok(tok) => tok,
        Err(e) => return Err(fail(format!("second begin_global failed: {e:?}"))),
    };
    let proof2 = match model.ack(global, tok2, 0) {
        Ok(Some(proof)) => proof,
        Ok(None) => return Err(fail("single-hart fence did not complete")),
        Err(e) => return Err(fail(format!("second ack failed: {e:?}"))),
    };
    if proof2 <= ticket
        || model
            .verify_evidence(global, ticket, global, proof2)
            .is_err()
    {
        return Err(fail("fresh newer proof rejected"));
    }
    let newer_ticket = model.begin_conversion(global);
    if model
        .verify_evidence(global, newer_ticket, global, proof2)
        .is_ok()
    {
        return Err(fail("stale-generation evidence accepted"));
    }
    Ok(())
}

/// Runs boundary checks followed by `steps` random fence operations across a
/// global fence and two per-TVM fences. Checks that proofs need all harts to
/// ack, bad acks fail, untracked TVMs fail, and stale evidence is rejected.
pub fn check_fence_sequences<M: FenceModel + ?Sized>(
    model: &mut M,
    steps: usize,
) -> ConformanceResult<usize> {
    check_boundary_conditions(model)?;

    let domains = [
        FenceDomainId::Global,
        FenceDomainId::Tvm(0x101),
        FenceDomainId::Tvm(0x202),
    ];
    let mut rng = SplitMix64(0xFE11_CE00_0001);
    let mut run_masks = [0u64; 2];
    let mut tickets = [
        model.begin_conversion(domains[0]),
        model.begin_conversion(domains[1]),
        model.begin_conversion(domains[2]),
    ];
    let mut tokens = [0u64; 3];
    let mut last_proofs: [Option<(FenceDomainId, u64)>; 3] = [None; 3];

    for step in 0..steps {
        let choice = rng.next() % 8;
        let hart = (rng.next() % 70) as u32;
        let which = (rng.next() % 3) as usize;
        let domain = domains[which];
        let last_ticket = &mut tickets[which];
        let last_token = &mut tokens[which];

        match choice {
            0 | 1 => {
                let ticket = model.begin_conversion(domain);
                if which == 0 {
                    let mask = (rng.next() % 255) + 1;
                    match model.begin_global(mask) {
                        Ok(tok) => {
                            *last_ticket = ticket;
                            *last_token = tok;
                            if !model.is_pending(domain) {
                                return Err(fail("begin_global succeeded but not pending"));
                            }
                        }
                        Err(FenceError::AlreadyStarted) => {
                            if !model.is_pending(domain) {
                                return Err(fail("idle global fence returned AlreadyStarted"));
                            }
                        }
                        Err(e) => return Err(fail(format!("unexpected begin_global error {e:?}"))),
                    }
                } else {
                    let tvm = match domain {
                        FenceDomainId::Tvm(t) => t,
                        FenceDomainId::Global => unreachable!(),
                    };
                    if hart < 64 {
                        let running = (rng.next() & 1) == 0;
                        if running {
                            run_masks[which - 1] |= 1u64 << hart;
                        } else {
                            run_masks[which - 1] &= !(1u64 << hart);
                        }
                    }
                    let mask = run_masks[which - 1];
                    match model.begin_tvm(tvm, Some(mask)) {
                        Ok(Some(proof)) => {
                            if mask != 0 {
                                return Err(fail("non-empty run set completed synchronously"));
                            }
                            if proof <= ticket
                                || model
                                    .verify_evidence(domain, ticket, domain, proof)
                                    .is_err()
                            {
                                return Err(fail("fresh TVM proof rejected"));
                            }
                            last_proofs[which] = Some((domain, proof));
                            *last_ticket = ticket;
                        }
                        Ok(None) => {
                            if mask == 0 {
                                return Err(fail("empty run set did not complete synchronously"));
                            }
                            *last_ticket = ticket;
                            *last_token = model.generation(domain);
                        }
                        Err(FenceError::AlreadyStarted) => {}
                        Err(e) => return Err(fail(format!("unexpected begin_tvm error {e:?}"))),
                    }
                }
            }
            2 => {
                let before = model.remaining(domain);
                match model.ack(domain, *last_token, hart) {
                    Ok(Some(proof)) => {
                        if before != 1 || hart >= 64 {
                            return Err(fail(format!(
                                "proof emitted at step {step} with {before} harts unacked (hart {hart})"
                            )));
                        }
                        let paired = model.verify_evidence(domain, *last_ticket, domain, proof);
                        if proof > *last_ticket {
                            if paired.is_err() {
                                return Err(fail("valid newer proof rejected"));
                            }
                            last_proofs[which] = Some((domain, proof));
                        } else if paired.is_ok() {
                            return Err(fail("same-generation proof paired with newer ticket"));
                        }
                    }
                    Ok(None) => {
                        if hart >= 64 {
                            return Err(fail(format!("hart {hart} >= 64 accepted by ack")));
                        }
                    }
                    Err(_) => {
                        if hart >= 64 && model.remaining(domain) != before {
                            return Err(fail("out-of-range hart changed remaining mask"));
                        }
                    }
                }
            }
            3 => {
                let future = last_token.wrapping_add(1);
                if model.ack(domain, future, hart & 63).is_ok() {
                    return Err(fail("future token accepted"));
                }
                if *last_token > 0 {
                    let stale = *last_token - 1;
                    if model.ack(domain, stale, hart & 63).is_ok() {
                        return Err(fail("stale token accepted"));
                    }
                }
            }
            4 => {
                if let Some((proof_domain, proof)) = last_proofs[which] {
                    let other = if proof_domain == FenceDomainId::Global {
                        FenceDomainId::Tvm(0x101)
                    } else {
                        FenceDomainId::Global
                    };
                    let ticket = model.begin_conversion(other);
                    if model
                        .verify_evidence(other, ticket, proof_domain, proof)
                        .is_ok()
                    {
                        return Err(fail("cross-domain evidence accepted"));
                    }
                }
            }
            5 => {
                if model.is_pending(domain)
                    && which == 0
                    && model.begin_global(1) != Err(FenceError::AlreadyStarted)
                {
                    return Err(fail(
                        "re-entrant begin on pending fence did not return AlreadyStarted",
                    ));
                }
            }
            6 => {
                // Untracked TVM must fail closed on every probe.
                if model.begin_tvm(0x777, None).is_ok() {
                    return Err(fail("untracked TVM fence did not fail closed"));
                }
            }
            _ => {
                // Harts >= 64 must not produce a proof or change remaining.
                let before = model.remaining(domain);
                let out_of_range_hart = 64 + (rng.next() % 8) as u32;
                if let Ok(Some(_)) = model.ack(domain, *last_token, out_of_range_hart) {
                    return Err(fail("hart >= 64 minted a proof"));
                }
                if model.remaining(domain) != before {
                    return Err(fail("hart >= 64 mutated pending mask"));
                }
            }
        }
    }
    Ok(steps)
}
