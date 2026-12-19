//! Example consumer of `opentsm::conformance` with `conformance` only, without
//! linking the `opentsm` framework. Implements [`PageMachine`] and
//! [`FenceModel`] from CoVE v0.7 rules for `tests/foreign_tsm.rs`.

#![forbid(unsafe_code)]

use opentsm::conformance::fence::{FenceDomainId, FenceError, FenceModel};
use opentsm::conformance::pages::{EvidenceScope, PageError, PageMachine, PageOp};

/// Foreign page state machine written without `opentsm` types.
#[derive(Default)]
pub struct ForeignPageMachine;

impl ForeignPageMachine {
    /// Create a stateless foreign page machine.
    pub const fn new() -> Self {
        Self
    }
}

impl PageMachine for ForeignPageMachine {
    fn transition(
        &mut self,
        meta: u8,
        op: PageOp,
        requester: u8,
        evidence: EvidenceScope,
    ) -> Result<u8, PageError> {
        let state = meta & 0x0F;
        let owner = meta >> 4;
        let req = requester & 0x0F;

        let owned = match state {
            0..=2 | 8 | 9 => false,
            3..=7 => true,
            _ => return Err(PageError::Corrupted),
        };
        if owned != (owner != 0) {
            return Err(PageError::Corrupted);
        }
        if !matches!(
            op,
            PageOp::Convert | PageOp::CompleteConversion | PageOp::Scrub | PageOp::Reclaim
        ) && req == 0
        {
            return Err(PageError::WrongOwner);
        }

        let pack = |s: u8, o: u8| Ok((o << 4) | s);
        match op {
            PageOp::Convert => match state {
                0 => pack(1, 0),
                _ => Err(PageError::WrongState),
            },
            PageOp::CompleteConversion => {
                if evidence != EvidenceScope::Global {
                    return Err(PageError::NotFenced);
                }
                match state {
                    1 => pack(8, 0),
                    _ => Err(PageError::WrongState),
                }
            }
            PageOp::Scrub => match state {
                2 | 8 => pack(2, 0),
                _ => Err(PageError::WrongState),
            },
            PageOp::AddZero | PageOp::AddMeasured => match state {
                2 => pack(3, req),
                _ => Err(PageError::WrongState),
            },
            PageOp::AddPageTable | PageOp::AddTvmState | PageOp::AddVcpuState => match state {
                2 => pack(6, req),
                _ => Err(PageError::WrongState),
            },
            PageOp::AddShared => match state {
                0 => pack(5, req),
                5 if owner != req => Err(PageError::WrongOwner),
                _ => Err(PageError::WrongState),
            },
            PageOp::Block | PageOp::Unblock | PageOp::Remove | PageOp::ReleaseTvm => {
                if !owned {
                    return Err(PageError::WrongState);
                }
                if owner != req {
                    return Err(PageError::WrongOwner);
                }
                match (op, state) {
                    (PageOp::Block, 3) => pack(4, owner),
                    (PageOp::Block, 5) => pack(7, owner),
                    (PageOp::Unblock, 4) => pack(3, owner),
                    (PageOp::Unblock, 7) => pack(5, owner),
                    (PageOp::Remove, 4 | 7) => match evidence {
                        EvidenceScope::Tvm(h) if h == u64::from(req) => {
                            pack(if state == 4 { 8 } else { 0 }, 0)
                        }
                        EvidenceScope::Tvm(_) => Err(PageError::WrongFenceDomain),
                        _ => Err(PageError::NotFenced),
                    },
                    (PageOp::ReleaseTvm, 3 | 4 | 6) => match evidence {
                        EvidenceScope::Tvm(h) if h == u64::from(req) => pack(8, 0),
                        EvidenceScope::Tvm(_) => Err(PageError::WrongFenceDomain),
                        _ => Err(PageError::NotFenced),
                    },
                    (PageOp::ReleaseTvm, 5 | 7) => match evidence {
                        EvidenceScope::Tvm(h) if h == u64::from(req) => pack(0, 0),
                        EvidenceScope::Tvm(_) => Err(PageError::WrongFenceDomain),
                        _ => Err(PageError::NotFenced),
                    },
                    _ => Err(PageError::WrongState),
                }
            }
            PageOp::Reclaim => match state {
                0 | 2 => pack(0, 0),
                _ => Err(PageError::WrongState),
            },
        }
    }
}

#[derive(Copy, Clone, Default)]
struct ForeignFenceDomain {
    generation: u64,
    pending_token: Option<u64>,
    remaining: u64,
    acked: u64,
}

/// Foreign fence state machine for a global domain and per-TVM domains.
#[derive(Default)]
pub struct ForeignFenceModel {
    global: ForeignFenceDomain,
    tvms: Vec<(u64, ForeignFenceDomain)>,
}

impl ForeignFenceModel {
    /// Create an idle foreign fence model.
    pub fn new() -> Self {
        Self::default()
    }

    fn domain_mut(&mut self, domain: FenceDomainId) -> &mut ForeignFenceDomain {
        match domain {
            FenceDomainId::Global => &mut self.global,
            FenceDomainId::Tvm(tvm) => {
                if let Some(idx) = self.tvms.iter().position(|(h, _)| *h == tvm) {
                    return &mut self.tvms[idx].1;
                }
                self.tvms.push((tvm, ForeignFenceDomain::default()));
                &mut self.tvms.last_mut().expect("just pushed").1
            }
        }
    }

    fn domain(&self, domain: FenceDomainId) -> Option<&ForeignFenceDomain> {
        match domain {
            FenceDomainId::Global => Some(&self.global),
            FenceDomainId::Tvm(tvm) => self.tvms.iter().find(|(h, _)| *h == tvm).map(|(_, s)| s),
        }
    }

    fn start(&mut self, domain: FenceDomainId, mask: u64) -> Result<Option<u64>, FenceError> {
        let state = self.domain_mut(domain);
        if state.pending_token.is_some() {
            return Err(FenceError::AlreadyStarted);
        }
        let next = state.generation.checked_add(1).ok_or(FenceError::Other)?;
        state.generation = next;
        if mask == 0 {
            return Ok(Some(next));
        }
        state.pending_token = Some(next);
        state.remaining = mask;
        state.acked = 0;
        Ok(None)
    }
}

impl FenceModel for ForeignFenceModel {
    fn begin_conversion(&mut self, domain: FenceDomainId) -> u64 {
        self.domain_mut(domain).generation
    }

    fn begin_global(&mut self, mask: u64) -> Result<u64, FenceError> {
        if mask == 0 {
            return Err(FenceError::InvalidParam);
        }
        self.start(FenceDomainId::Global, mask)?;
        Ok(self.global.generation)
    }

    fn begin_tvm(
        &mut self,
        tvm: u64,
        running_harts: Option<u64>,
    ) -> Result<Option<u64>, FenceError> {
        let mask = running_harts.ok_or(FenceError::InvalidParam)?;
        self.start(FenceDomainId::Tvm(tvm), mask)
    }

    fn ack(
        &mut self,
        domain: FenceDomainId,
        token: u64,
        hart: u32,
    ) -> Result<Option<u64>, FenceError> {
        if hart >= 64 {
            return Err(FenceError::InvalidParam);
        }
        let state = self.domain_mut(domain);
        if state.pending_token != Some(token) {
            return Err(FenceError::InvalidState);
        }
        let bit = 1u64 << hart;
        if state.remaining & bit == 0 {
            return if state.acked & bit != 0 {
                Ok(None)
            } else {
                Err(FenceError::InvalidParam)
            };
        }
        state.remaining &= !bit;
        state.acked |= bit;
        if state.remaining == 0 {
            state.pending_token = None;
            Ok(Some(token))
        } else {
            Ok(None)
        }
    }

    fn verify_evidence(
        &mut self,
        ticket_domain: FenceDomainId,
        ticket_epoch: u64,
        proof_domain: FenceDomainId,
        proof_generation: u64,
    ) -> Result<(), FenceError> {
        if ticket_domain != proof_domain || proof_generation <= ticket_epoch {
            return Err(FenceError::InvalidEvidence);
        }
        let state = self
            .domain(proof_domain)
            .ok_or(FenceError::InvalidEvidence)?;
        if proof_generation > state.generation || ticket_epoch > state.generation {
            return Err(FenceError::InvalidEvidence);
        }
        Ok(())
    }

    fn is_pending(&self, domain: FenceDomainId) -> bool {
        self.domain(domain)
            .is_some_and(|s| s.pending_token.is_some())
    }

    fn remaining(&self, domain: FenceDomainId) -> u32 {
        self.domain(domain).map_or(0, |s| s.remaining.count_ones())
    }

    fn generation(&self, domain: FenceDomainId) -> u64 {
        self.domain(domain).map_or(0, |s| s.generation)
    }
}
