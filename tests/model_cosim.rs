//! Co-simulation of TLC traces from `spec/tla/CoveProtocolTrace.tla`
//! (`spec/tla/traces.jsonl`) against `opentsm::transition_strict`,
//! `FenceState`, and `begin_tvm_stop`. States and error classes must match.

use std::collections::BTreeMap;

use opentsm::abi::{Error, GuestPhysAddr, HostPhysAddr, Result, TsmHandle, VcpuId};
use opentsm::{
    ConversionTicket, FenceDomain, FenceEvidence, FenceProof, FenceState, FenceToken,
    FixedPageEpochStore, GuestIdOwnerMap, HartMask, NullPageHardware, PageChange, PageEpochStore,
    PageHardware, PageKind, PageMeta, PageOp, PageOwner, PageState, PageTable, TransitionAuth,
    TransitionError, TvmRegistry, TvmState, begin_tvm_stop, transition, transition_strict,
};

/// `NullPageHardware` whose `map_page` always fails, modeling a bad GPA.
struct FailMapHardware;

impl PageHardware for FailMapHardware {
    fn remove_host_access(&mut self, _: HostPhysAddr, _: u64) -> Result<()> {
        Ok(())
    }
    fn restore_host_access(&mut self, _: HostPhysAddr, _: u64) -> Result<()> {
        Ok(())
    }
    fn refresh_hart(&mut self, _: u32) -> Result<()> {
        Ok(())
    }
    fn leave_tvm(&mut self, _: u32) {}
    fn zero_page(&mut self, _: HostPhysAddr, _: PageKind) -> Result<()> {
        Ok(())
    }
    fn copy_and_measure(
        &mut self,
        _: TsmHandle,
        _: HostPhysAddr,
        _: HostPhysAddr,
        _: GuestPhysAddr,
    ) -> Result<()> {
        Ok(())
    }
    fn map_page(
        &mut self,
        _: TsmHandle,
        _: PageOp,
        _: PageKind,
        _: HostPhysAddr,
        _: GuestPhysAddr,
    ) -> Result<()> {
        Err(Error::Denied)
    }
    fn unmap_page(
        &mut self,
        _: TsmHandle,
        _: PageOp,
        _: PageKind,
        _: HostPhysAddr,
        _: GuestPhysAddr,
    ) -> Result<()> {
        Ok(())
    }
    fn unmap_tvm(&mut self, _: TsmHandle) -> Result<()> {
        Ok(())
    }
}

const PAGES: [&str; 3] = ["p0", "p1", "p2"];
const TVMS: [&str; 2] = ["t0", "t1"];
const HARTS: [&str; 2] = ["h0", "h1"];

/// Minimal JSON reader for the TLC trace fixture.
#[derive(Debug)]
enum Json {
    Bool(bool),
    Int(i64),
    Str(String),
    Array(Vec<Json>),
    Object(Vec<(String, Json)>),
}

impl Json {
    fn get(&self, key: &str) -> Option<&Json> {
        match self {
            Self::Object(fields) => fields.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(s) => Some(s),
            _ => None,
        }
    }

    fn as_int(&self) -> Option<i64> {
        match self {
            Self::Int(n) => Some(*n),
            _ => None,
        }
    }

    fn as_array(&self) -> Option<&[Json]> {
        match self {
            Self::Array(items) => Some(items),
            _ => None,
        }
    }

    fn parse(input: &str) -> core::result::Result<Self, String> {
        let mut p = Parser {
            b: input.as_bytes(),
            i: 0,
        };
        p.value()
    }
}

struct Parser<'a> {
    b: &'a [u8],
    i: usize,
}

impl Parser<'_> {
    fn ws(&mut self) {
        while self.i < self.b.len() && self.b[self.i].is_ascii_whitespace() {
            self.i += 1;
        }
    }

    fn value(&mut self) -> core::result::Result<Json, String> {
        self.ws();
        match self.b.get(self.i).copied() {
            Some(b'{') => self.object(),
            Some(b'[') => self.array(),
            Some(b'"') => self.string().map(Json::Str),
            Some(b't') => {
                self.i += 4;
                Ok(Json::Bool(true))
            }
            Some(b'f') => {
                self.i += 5;
                Ok(Json::Bool(false))
            }
            Some(b'-' | b'0'..=b'9') => {
                let start = self.i;
                self.i += 1;
                while matches!(self.b.get(self.i), Some(b'0'..=b'9')) {
                    self.i += 1;
                }
                let s = std::str::from_utf8(&self.b[start..self.i]).map_err(|e| e.to_string())?;
                s.parse::<i64>().map(Json::Int).map_err(|e| e.to_string())
            }
            other => Err(format!("unexpected byte {other:?} at {}", self.i)),
        }
    }

    fn string(&mut self) -> core::result::Result<String, String> {
        self.i += 1;
        let start = self.i;
        while self.i < self.b.len() && self.b[self.i] != b'"' {
            self.i += 1;
        }
        let s = std::str::from_utf8(&self.b[start..self.i])
            .map_err(|e| e.to_string())?
            .to_string();
        self.i += 1;
        Ok(s)
    }

    fn array(&mut self) -> core::result::Result<Json, String> {
        self.i += 1;
        let mut items = Vec::new();
        self.ws();
        if self.b.get(self.i) == Some(&b']') {
            self.i += 1;
            return Ok(Json::Array(items));
        }
        loop {
            items.push(self.value()?);
            self.ws();
            match self.b.get(self.i) {
                Some(b',') => self.i += 1,
                Some(b']') => {
                    self.i += 1;
                    return Ok(Json::Array(items));
                }
                other => return Err(format!("bad array delimiter {other:?}")),
            }
        }
    }

    fn object(&mut self) -> core::result::Result<Json, String> {
        self.i += 1;
        let mut fields = Vec::new();
        self.ws();
        if self.b.get(self.i) == Some(&b'}') {
            self.i += 1;
            return Ok(Json::Object(fields));
        }
        loop {
            self.ws();
            let k = self.string()?;
            self.ws();
            if self.b.get(self.i) != Some(&b':') {
                return Err("expected ':'".into());
            }
            self.i += 1;
            let v = self.value()?;
            fields.push((k, v));
            self.ws();
            match self.b.get(self.i) {
                Some(b',') => self.i += 1,
                Some(b'}') => {
                    self.i += 1;
                    return Ok(Json::Object(fields));
                }
                other => return Err(format!("bad object delimiter {other:?}")),
            }
        }
    }
}

fn tvm_handle(name: &str) -> TsmHandle {
    match name {
        "t0" => TsmHandle::new(0x1000),
        "t1" => TsmHandle::new(0x1001),
        other => panic!("unknown TVM {other}"),
    }
}

fn tvm_owner(name: &str) -> PageOwner {
    match name {
        "none" => PageOwner::NONE,
        "t0" => PageOwner::new(0).unwrap(),
        "t1" => PageOwner::new(1).unwrap(),
        other => panic!("unknown TVM owner {other}"),
    }
}

fn page_addr(name: &str) -> HostPhysAddr {
    match name {
        "p0" => HostPhysAddr::new(0x4000),
        "p1" => HostPhysAddr::new(0x5000),
        "p2" => HostPhysAddr::new(0x6000),
        other => panic!("unknown page {other}"),
    }
}

fn hart_id(name: &str) -> u32 {
    match name {
        "h0" => 0,
        "h1" => 1,
        other => panic!("unknown hart {other}"),
    }
}

fn mask_of(harts: &[String]) -> HartMask {
    let mut m = HartMask::EMPTY;
    for h in harts {
        m = m.with(hart_id(h)).unwrap();
    }
    m
}

/// Build a `TvmRegistry` matching the alive, destroying, running-hart, and
/// pending-fence state of a TLC snapshot.
fn registry_from_snapshot(pre: &Snapshot) -> TvmRegistry<2> {
    let mut reg = TvmRegistry::<2>::new();
    reg.set_online_harts(HartMask::from_bits((1 << HARTS.len()) - 1))
        .unwrap();
    for t in TVMS {
        if pre.tvm_alive[t] {
            reg.create(tvm_handle(t)).unwrap();
            reg.set_finalized(tvm_handle(t)).unwrap();
            for h in HARTS {
                if pre.running[h] == t {
                    assert!(
                        reg.enter(tvm_handle(t), VcpuId::new(hart_id(h) as u64), hart_id(h))
                            .is_ok()
                    );
                }
            }
            if !pre.tvm_pending[t].is_empty() {
                // In TLA+, pending fence harts are a subset of the TVM's
                // running harts, so the fence stays pending until they trap.
                reg.begin_tvm_fence(tvm_handle(t)).unwrap();
                assert!(reg.fence_state(tvm_handle(t)).unwrap().is_pending());
            }
            if pre.tvm_destroying[t] {
                assert!(reg.begin_destroy(tvm_handle(t)).is_ok());
            }
        }
    }
    reg
}

/// [`TvmState`] view matching the TLA+ arrays.
#[derive(Clone)]
struct SlotOwners<'a> {
    alive: &'a BTreeMap<String, bool>,
    destroying: &'a BTreeMap<String, bool>,
    running: &'a BTreeMap<String, String>,
    global_fence: &'a FenceState,
    tvm_fences: BTreeMap<String, &'a FenceState>,
}

impl SlotOwners<'_> {
    fn live_slot(&self, tvm: TsmHandle) -> Option<&str> {
        TVMS.into_iter()
            .find(|t| tvm_handle(t) == tvm && self.alive[*t])
    }
}

impl TvmState for SlotOwners<'_> {
    fn handle_for(&self, owner: PageOwner) -> Option<TsmHandle> {
        match owner.guest_id() {
            Some(0) if self.alive["t0"] => Some(tvm_handle("t0")),
            Some(1) if self.alive["t1"] => Some(tvm_handle("t1")),
            _ => None,
        }
    }

    fn is_destroying(&self, tvm: TsmHandle) -> bool {
        self.live_slot(tvm).is_some_and(|t| self.destroying[t])
    }

    fn is_finalized(&self, tvm: TsmHandle) -> bool {
        self.live_slot(tvm).is_some()
    }

    fn running_harts(&self, tvm: TsmHandle) -> Option<HartMask> {
        let t = self.live_slot(tvm)?;
        let mut mask = HartMask::EMPTY;
        for (h, r) in self.running {
            if r == t {
                mask = mask.with(hart_id(h)).unwrap();
            }
        }
        Some(mask)
    }

    fn fence_state(&self, tvm: TsmHandle) -> Option<&FenceState> {
        self.tvm_fences.get(self.live_slot(tvm)?).copied()
    }

    fn global_fence(&self) -> Option<&FenceState> {
        Some(self.global_fence)
    }

    fn online_harts(&self) -> Option<HartMask> {
        Some(HartMask::from_bits((1 << HARTS.len()) - 1))
    }
}

#[derive(Default)]
struct TraceEpochs {
    conv: BTreeMap<u64, ConversionTicket>,
    inv: BTreeMap<u64, ConversionTicket>,
}

impl opentsm::pages::PageEpochStoreSeal for TraceEpochs {}

impl PageEpochStore for TraceEpochs {
    fn available_slots(&self) -> usize {
        usize::MAX
    }

    fn try_record_conversion(&mut self, page: HostPhysAddr, ticket: ConversionTicket) -> bool {
        self.conv.insert(page.get(), ticket);
        true
    }

    fn conversion_ticket(&self, page: HostPhysAddr) -> Option<ConversionTicket> {
        self.conv.get(&page.get()).copied()
    }

    fn try_record_invalidation(&mut self, page: HostPhysAddr, ticket: ConversionTicket) -> bool {
        self.inv.insert(page.get(), ticket);
        true
    }

    fn invalidation_ticket(&self, page: HostPhysAddr) -> Option<ConversionTicket> {
        self.inv.get(&page.get()).copied()
    }

    fn clear(&mut self, page: HostPhysAddr) {
        self.conv.remove(&page.get());
        self.inv.remove(&page.get());
    }
}

struct Snapshot {
    metas: BTreeMap<String, u8>,
    page_state: BTreeMap<String, String>,
    page_owner: BTreeMap<String, String>,
    conv_epoch: BTreeMap<String, u64>,
    inv_epoch: BTreeMap<String, u64>,
    tvm_alive: BTreeMap<String, bool>,
    tvm_destroying: BTreeMap<String, bool>,
    stop_observed: BTreeMap<String, bool>,
    stop_epoch: BTreeMap<String, u64>,
    global_gen: u64,
    global_pending: Vec<String>,
    tvm_gen: BTreeMap<String, u64>,
    tvm_pending: BTreeMap<String, Vec<String>>,
    running: BTreeMap<String, String>,
    present: BTreeMap<String, Vec<String>>,
    blocked: BTreeMap<String, Vec<String>>,
    bound_gpa: BTreeMap<String, String>,
}

impl Snapshot {
    /// Check I7 and I8 from `CoveProtocol.tla` on a trace snapshot.
    fn check_pte_invariants(&self, ctx: &str) {
        for t in TVMS {
            let present = &self.present[t];
            let blocked = &self.blocked[t];
            assert!(
                present.iter().all(|entry| !blocked.contains(entry)),
                "I7: present and blocked PTEs overlap for {t} at {ctx}"
            );
            for (entries, states) in [
                (present, ["ConfidentialMapped", "Shared"]),
                (blocked, ["ConfidentialBlocked", "SharedBlocked"]),
            ] {
                for entry in entries {
                    let (g, p) = entry.split_once(':').expect("gpa:page entry");
                    assert_eq!(self.page_owner[p], t, "I7: PTE owner at {ctx}");
                    assert!(
                        states.contains(&self.page_state[p].as_str()),
                        "I7: PTE state at {ctx}"
                    );
                    assert_eq!(self.bound_gpa[p], g, "I8: bound GPA at {ctx}");
                }
            }
            for p in PAGES {
                if self.page_owner[p] == t
                    && matches!(
                        self.page_state[p].as_str(),
                        "ConfidentialMapped" | "ConfidentialBlocked" | "Shared" | "SharedBlocked"
                    )
                {
                    let g = &self.bound_gpa[p];
                    assert_ne!(g, "none", "I8: mapped page without GPA at {ctx}");
                    let entry = format!("{g}:{p}");
                    assert!(
                        present.contains(&entry) || blocked.contains(&entry),
                        "I8: bound page missing PTE at {ctx}"
                    );
                }
            }
        }
    }
}

fn get<'a>(j: &'a Json, key: &str) -> &'a Json {
    j.get(key).unwrap_or_else(|| panic!("missing key {key}"))
}

fn parse_u64_map(j: &Json, keys: &[&str]) -> BTreeMap<String, u64> {
    keys.iter()
        .map(|k| ((*k).to_string(), get(j, k).as_int().unwrap() as u64))
        .collect()
}

fn parse_str_map(j: &Json, keys: &[&str]) -> BTreeMap<String, String> {
    keys.iter()
        .map(|k| ((*k).to_string(), get(j, k).as_str().unwrap().to_string()))
        .collect()
}

fn parse_bool_map(j: &Json, keys: &[&str]) -> BTreeMap<String, bool> {
    keys.iter()
        .map(|k| ((*k).to_string(), matches!(get(j, k), Json::Bool(true))))
        .collect()
}

fn parse_str_set(j: &Json) -> Vec<String> {
    j.as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect()
}

fn parse_snapshot(j: &Json) -> Snapshot {
    let mut metas = BTreeMap::new();
    for p in PAGES {
        metas.insert(
            p.to_string(),
            get(get(j, "metas"), p).as_int().unwrap() as u8,
        );
    }
    let tvm_pending = TVMS
        .iter()
        .map(|t| {
            (
                (*t).to_string(),
                parse_str_set(get(get(j, "tvm_pending"), t)),
            )
        })
        .collect();
    let running = parse_str_map(get(j, "running"), &HARTS);
    let set_map = |key: &str| {
        TVMS.iter()
            .map(|t| ((*t).to_string(), parse_str_set(get(get(j, key), t))))
            .collect()
    };
    Snapshot {
        metas,
        page_state: parse_str_map(get(j, "page_state"), &PAGES),
        page_owner: parse_str_map(get(j, "page_owner"), &PAGES),
        conv_epoch: parse_u64_map(get(j, "conv_epoch"), &PAGES),
        inv_epoch: parse_u64_map(get(j, "inv_epoch"), &PAGES),
        tvm_alive: parse_bool_map(get(j, "tvm_alive"), &TVMS),
        tvm_destroying: parse_bool_map(get(j, "tvm_destroying"), &TVMS),
        stop_observed: parse_bool_map(get(j, "stop_observed"), &TVMS),
        stop_epoch: parse_u64_map(get(j, "stop_epoch"), &TVMS),
        global_gen: get(j, "global_gen").as_int().unwrap() as u64,
        global_pending: parse_str_set(get(j, "global_pending")),
        tvm_gen: parse_u64_map(get(j, "tvm_gen"), &TVMS),
        tvm_pending,
        running,
        present: set_map("present"),
        blocked: set_map("blocked"),
        bound_gpa: parse_str_map(get(j, "bound_gpa"), &PAGES),
    }
}

/// `FenceProof` and `ConversionTicket` values for each epoch, built by
/// stepping `FenceState`. In `CoveProtocol.tla`, generations complete in
/// order and the current generation has completed if no fence is pending.
struct FenceHistory {
    proofs: BTreeMap<u64, FenceProof>,
    tickets: BTreeMap<u64, ConversionTicket>,
    last_state: FenceState,
}

fn build_history(domain: FenceDomain, generation: u64, pending: bool) -> FenceHistory {
    let mut fence = match domain {
        FenceDomain::Global => FenceState::new(),
        FenceDomain::Tvm(h) => FenceState::for_tvm(h, 1),
    };
    let mut proofs = BTreeMap::new();
    let mut tickets = BTreeMap::new();
    for epoch in 0..=generation {
        tickets.insert(epoch, fence.begin_conversion());
        let next_gen = epoch + 1;
        let last_hart = if domain.is_global() {
            HARTS.len() as u32
        } else {
            1
        };
        let mask = if domain.is_global() {
            HartMask::from_bits((1 << HARTS.len()) - 1)
        } else {
            HartMask::single(0).unwrap()
        };
        if next_gen < generation || (next_gen == generation && !pending) {
            let token = fence.begin_with(mask).unwrap();
            let mut proof = None;
            for h in 0..last_hart {
                proof = fence.ack(token, h).unwrap();
            }
            proofs.insert(next_gen, proof.unwrap());
        } else if next_gen == generation && pending {
            fence.begin_with(mask).unwrap();
        }
    }
    assert_eq!(fence.generation(), generation);
    assert_eq!(fence.is_pending(), pending);
    FenceHistory {
        proofs,
        tickets,
        last_state: fence,
    }
}

fn check_page_outcome(
    got: core::result::Result<PageMeta, TransitionError>,
    outcome: &str,
    post_meta: u8,
    ctx: &str,
) {
    if outcome == "Ok" {
        assert_eq!(got.map(PageMeta::to_byte), Ok(post_meta), "{ctx}");
    } else {
        let expected = match outcome {
            "WrongState" => TransitionError::WrongState,
            "WrongOwner" => TransitionError::WrongOwner,
            "NotFenced" => TransitionError::NotFenced,
            "WrongFenceDomain" => TransitionError::WrongFenceDomain,
            "EpochMismatch" => TransitionError::EpochMismatch,
            other => panic!("unexpected page outcome {other} at {ctx}"),
        };
        assert_eq!(got, Err(expected), "{ctx}");
    }
}

#[test]
fn test_tla_traces_rust_cosimulation() {
    let traces_path = concat!(env!("CARGO_MANIFEST_DIR"), "/spec/tla/traces.jsonl");
    let traces_jsonl = match std::fs::read_to_string(traces_path) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            eprintln!("skipping TLC co-simulation: {traces_path} is not packaged");
            return;
        }
        Err(e) => panic!("read TLC trace fixture: {e}"),
    };
    let mut total = 0usize;
    let mut action_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut outcome_counts: BTreeMap<String, usize> = BTreeMap::new();

    for (line_no, line) in traces_jsonl.lines().enumerate() {
        let rec = Json::parse(line).unwrap();
        let action = get(&rec, "action").as_str().unwrap();
        let outcome = get(&rec, "outcome").as_str().unwrap();
        let actor = get(&rec, "actor").as_str().unwrap();
        let page = get(&rec, "page").as_str().unwrap();
        let hart = get(&rec, "hart").as_str().unwrap();
        let flag = get(&rec, "flag").as_str().unwrap();
        let pre = parse_snapshot(get(&rec, "pre"));
        let post = parse_snapshot(get(&rec, "post"));

        if action == "Init" {
            continue;
        }
        total += 1;
        *action_counts
            .entry(format!("{action}:{outcome}"))
            .or_default() += 1;
        *outcome_counts.entry(outcome.to_string()).or_default() += 1;

        let ctx = format!(
            "line {} {action}({actor},{page},{hart}) -> {outcome}",
            line_no + 1
        );
        pre.check_pte_invariants(&ctx);
        post.check_pte_invariants(&ctx);
        // Cross-check packed metadata byte against TLA+ state/owner fields.
        for p in PAGES {
            let m = PageMeta::from_byte(pre.metas[p]);
            assert_eq!(m.owner(), tvm_owner(&pre.page_owner[p]), "{ctx} owner {p}");
            let expected_nibble = match pre.page_state[p].as_str() {
                "NonConfidential" => 0,
                "InTransition" => 1,
                "ConfidentialUnassigned" => 2,
                "ConfidentialMapped" => 3,
                "ConfidentialBlocked" => 4,
                "Shared" => 5,
                "TsmPrivate" => 6,
                "SharedBlocked" => 7,
                "ConfidentialDirty" => 8,
                other => panic!("unknown state {other}"),
            };
            assert_eq!(m.to_byte() & 0x0F, expected_nibble, "{ctx} state {p}");
        }

        let global = build_history(
            FenceDomain::Global,
            pre.global_gen,
            !pre.global_pending.is_empty(),
        );
        let mut epochs = TraceEpochs::default();
        let mut tvm_histories = BTreeMap::new();
        for t in TVMS {
            tvm_histories.insert(
                t,
                build_history(
                    FenceDomain::Tvm(tvm_handle(t)),
                    pre.tvm_gen[t],
                    !pre.tvm_pending[t].is_empty(),
                ),
            );
        }
        let owners = SlotOwners {
            alive: &pre.tvm_alive,
            destroying: &pre.tvm_destroying,
            running: &pre.running,
            global_fence: &global.last_state,
            tvm_fences: tvm_histories
                .iter()
                .map(|(t, hist)| (t.to_string(), &hist.last_state))
                .collect(),
        };
        let meta = (page != "none").then(|| PageMeta::from_byte(pre.metas[page]));
        let addr = (page != "none").then(|| page_addr(page));
        let req = tvm_owner(actor);
        let post_meta = if page != "none" { post.metas[page] } else { 0 };

        match (action, outcome) {
            ("HostTouch", "Ok") => {
                // Host access is only legal on NonConfidential pages,
                // so `ConvertPages` is enabled.
                assert!(
                    transition(
                        meta.unwrap(),
                        PageOp::Convert,
                        PageOwner::NONE,
                        None,
                        &GuestIdOwnerMap::handle_for
                    )
                    .is_ok(),
                    "{ctx}"
                );
            }
            ("HostTouch", "WrongState") => {
                assert_eq!(
                    transition(
                        meta.unwrap(),
                        PageOp::Convert,
                        PageOwner::NONE,
                        None,
                        &GuestIdOwnerMap::handle_for
                    ),
                    Err(TransitionError::WrongState),
                    "{ctx}"
                );
            }
            ("CreateTvm", "Ok") => {
                let mut reg = registry_from_snapshot(&pre);
                assert!(reg.create(tvm_handle(actor)).is_some(), "{ctx}");
                assert!(reg.owner_for(tvm_handle(actor)).is_some(), "{ctx}");
            }
            ("CreateTvm", "WrongState") => {
                let mut reg = registry_from_snapshot(&pre);
                assert_eq!(reg.create(tvm_handle(actor)), None, "{ctx}");
            }
            ("ConvertPages", "Ok") => {
                let ticket = global.last_state.begin_conversion();
                let got = transition_strict(
                    meta.unwrap(),
                    PageOp::Convert,
                    PageOwner::NONE,
                    addr.unwrap(),
                    TransitionAuth::with_ticket(ticket),
                    &owners,
                    &mut epochs,
                );
                check_page_outcome(got, outcome, post_meta, &ctx);
            }
            ("ConvertPages", "WrongState") => {
                let got = transition_strict(
                    meta.unwrap(),
                    PageOp::Convert,
                    PageOwner::NONE,
                    addr.unwrap(),
                    TransitionAuth::with_ticket(global.last_state.begin_conversion()),
                    &owners,
                    &mut epochs,
                );
                check_page_outcome(got, outcome, post_meta, &ctx);
            }
            ("CompleteConversion", "Ok") => {
                let e = pre.conv_epoch[page];
                let last_done = if pre.global_pending.is_empty() {
                    pre.global_gen
                } else {
                    pre.global_gen - 1
                };
                assert!(last_done > e, "{ctx}");
                let ev = FenceEvidence::new(global.tickets[&e], global.proofs[&last_done]).unwrap();
                assert!(epochs.try_record_conversion(addr.unwrap(), global.tickets[&e]));
                let got = transition_strict(
                    meta.unwrap(),
                    PageOp::CompleteConversion,
                    PageOwner::NONE,
                    addr.unwrap(),
                    TransitionAuth::with_evidence(ev),
                    &owners,
                    &mut epochs,
                );
                check_page_outcome(got, outcome, post_meta, &ctx);
            }
            ("CompleteConversion", "NotFenced") => {
                if PageMeta::from_byte(pre.metas[page]).state() == PageState::InTransition {
                    let last_done = if pre.global_pending.is_empty() {
                        pre.global_gen
                    } else {
                        pre.global_gen - 1
                    };
                    assert_eq!(last_done, 0, "{ctx}");
                    assert!(
                        owners.global_fence().unwrap().completed_proof().is_none(),
                        "{ctx}"
                    );
                }
                let got = transition_strict(
                    meta.unwrap(),
                    PageOp::CompleteConversion,
                    PageOwner::NONE,
                    addr.unwrap(),
                    TransitionAuth::none(),
                    &owners,
                    &mut epochs,
                );
                check_page_outcome(got, outcome, post_meta, &ctx);
            }
            ("CompleteConversion", "EpochMismatch") => {
                // Page converted at epoch e >= global_gen g >= 1; the
                // (g-1 -> g) fence proof is older than the conversion ticket.
                let e = pre.conv_epoch[page];
                let last_done = if pre.global_pending.is_empty() {
                    pre.global_gen
                } else {
                    pre.global_gen - 1
                };
                assert!(last_done >= 1 && last_done <= e, "{ctx}");
                assert!(epochs.try_record_conversion(addr.unwrap(), global.tickets[&e]));
                let ev =
                    FenceEvidence::new(global.tickets[&(last_done - 1)], global.proofs[&last_done])
                        .unwrap();
                let got = transition_strict(
                    meta.unwrap(),
                    PageOp::CompleteConversion,
                    PageOwner::NONE,
                    addr.unwrap(),
                    TransitionAuth::with_evidence(ev),
                    &owners,
                    &mut epochs,
                );
                check_page_outcome(got, outcome, post_meta, &ctx);
            }
            ("AddConfidential", _) => {
                assert!(pre.tvm_alive[actor], "{ctx}");
                let op = if flag == "private" {
                    PageOp::AddPageTable
                } else {
                    PageOp::AddZero
                };
                let got = transition_strict(
                    meta.unwrap(),
                    op,
                    req,
                    addr.unwrap(),
                    TransitionAuth::none(),
                    &owners,
                    &mut epochs,
                );
                check_page_outcome(got, outcome, post_meta, &ctx);
            }
            ("FailAddMeasured", "Hardware") => {
                assert!(pre.tvm_alive[actor] && !pre.tvm_destroying[actor], "{ctx}");
                let mut reg = TvmRegistry::<2>::new();
                reg.set_online_harts(HartMask::from_bits(0b11)).unwrap();
                for t in TVMS {
                    if pre.tvm_alive[t] {
                        reg.create(tvm_handle(t)).unwrap();
                    }
                }
                let mut table = [0u8; 4];
                for (i, p) in PAGES.iter().enumerate() {
                    table[i] = pre.metas[*p];
                }
                // table[3] at 0x7000 stays NonConfidential as the host source.
                let mut pt = PageTable::new(
                    reg,
                    HostPhysAddr::new(0x4000),
                    &mut table,
                    FixedPageEpochStore::<4>::new(),
                )
                .unwrap();
                let handle = tvm_handle(actor);
                let got = pt.apply(
                    &mut FailMapHardware,
                    Some(handle),
                    &[PageChange::measured(
                        addr.unwrap(),
                        HostPhysAddr::new(0x7000),
                        GuestPhysAddr::new(0x1_0000),
                        1,
                    )],
                    None,
                );
                assert!(matches!(got, Err(TransitionError::Hardware(_))), "{ctx}");
                assert_eq!(
                    pt.meta(addr.unwrap()).unwrap().to_byte(),
                    post_meta,
                    "{ctx}"
                );
                assert!(pt.registry().is_destroying(handle), "{ctx}");
            }
            ("AddShared", _) => {
                assert!(pre.tvm_alive[actor], "{ctx}");
                let got = transition_strict(
                    meta.unwrap(),
                    PageOp::AddShared,
                    req,
                    addr.unwrap(),
                    TransitionAuth::none(),
                    &owners,
                    &mut epochs,
                );
                check_page_outcome(got, outcome, post_meta, &ctx);
            }
            ("Invalidate", _) => {
                assert!(pre.tvm_alive[actor], "{ctx}");
                let ticket = tvm_histories[actor].last_state.mark_invalidation();
                let got = transition_strict(
                    meta.unwrap(),
                    PageOp::Block,
                    req,
                    addr.unwrap(),
                    TransitionAuth::with_ticket(ticket),
                    &owners,
                    &mut epochs,
                );
                check_page_outcome(got, outcome, post_meta, &ctx);
            }
            ("Validate", _) => {
                assert!(pre.tvm_alive[actor], "{ctx}");
                let got = transition_strict(
                    meta.unwrap(),
                    PageOp::Unblock,
                    req,
                    addr.unwrap(),
                    TransitionAuth::none(),
                    &owners,
                    &mut epochs,
                );
                check_page_outcome(got, outcome, post_meta, &ctx);
            }
            ("Remove", "Ok") => {
                let hist = &tvm_histories[actor];
                let e = pre.inv_epoch[page];
                let last_done = if pre.tvm_pending[actor].is_empty() {
                    pre.tvm_gen[actor]
                } else {
                    pre.tvm_gen[actor] - 1
                };
                assert!(last_done > e, "{ctx}");
                let ev = FenceEvidence::new(hist.tickets[&e], hist.proofs[&last_done]).unwrap();
                assert!(epochs.try_record_invalidation(addr.unwrap(), hist.tickets[&e]));
                let got = transition_strict(
                    meta.unwrap(),
                    PageOp::Remove,
                    req,
                    addr.unwrap(),
                    TransitionAuth::with_evidence(ev),
                    &owners,
                    &mut epochs,
                );
                check_page_outcome(got, outcome, post_meta, &ctx);
            }
            ("Remove", "NotFenced" | "WrongOwner" | "WrongState") => {
                if outcome == "NotFenced"
                    && PageMeta::from_byte(pre.metas[page]).state().is_blocked()
                    && pre.page_owner[page] == actor
                    && !pre.tvm_destroying[actor]
                {
                    let last_done = if pre.tvm_pending[actor].is_empty() {
                        pre.tvm_gen[actor]
                    } else {
                        pre.tvm_gen[actor] - 1
                    };
                    assert_eq!(last_done, 0, "{ctx}");
                    assert!(
                        owners
                            .fence_state(tvm_handle(actor))
                            .unwrap()
                            .completed_proof()
                            .is_none(),
                        "{ctx}"
                    );
                }
                let got = transition_strict(
                    meta.unwrap(),
                    PageOp::Remove,
                    req,
                    addr.unwrap(),
                    TransitionAuth::none(),
                    &owners,
                    &mut epochs,
                );
                check_page_outcome(got, outcome, post_meta, &ctx);
            }
            ("Remove", "EpochMismatch") => {
                let hist = &tvm_histories[actor];
                let e = pre.inv_epoch[page];
                let last_done = if pre.tvm_pending[actor].is_empty() {
                    pre.tvm_gen[actor]
                } else {
                    pre.tvm_gen[actor] - 1
                };
                assert!(last_done >= 1 && last_done <= e, "{ctx}");
                assert!(epochs.try_record_invalidation(addr.unwrap(), hist.tickets[&e]));
                let ev =
                    FenceEvidence::new(hist.tickets[&(last_done - 1)], hist.proofs[&last_done])
                        .unwrap();
                let got = transition_strict(
                    meta.unwrap(),
                    PageOp::Remove,
                    req,
                    addr.unwrap(),
                    TransitionAuth::with_evidence(ev),
                    &owners,
                    &mut epochs,
                );
                check_page_outcome(got, outcome, post_meta, &ctx);
            }
            ("Reclaim", _) => {
                let got = transition_strict(
                    meta.unwrap(),
                    PageOp::Reclaim,
                    PageOwner::NONE,
                    addr.unwrap(),
                    TransitionAuth::none(),
                    &owners,
                    &mut epochs,
                );
                check_page_outcome(got, outcome, post_meta, &ctx);
            }
            ("Scrub", _) => {
                let got = transition_strict(
                    meta.unwrap(),
                    PageOp::Scrub,
                    PageOwner::NONE,
                    addr.unwrap(),
                    TransitionAuth::none(),
                    &owners,
                    &mut epochs,
                );
                check_page_outcome(got, outcome, post_meta, &ctx);
            }
            ("InitiateGlobalFence", "Ok") => {
                let mut f = global.last_state;
                let token = f.begin_with(mask_of(&post.global_pending)).unwrap();
                assert_eq!(token.generation(), post.global_gen, "{ctx}");
            }
            ("InitiateGlobalFence", "AlreadyStarted") => {
                let mut f = global.last_state;
                assert_eq!(
                    f.begin_with(mask_of(&pre.global_pending)),
                    Err(Error::AlreadyStarted),
                    "{ctx}"
                );
            }
            ("InitiateGlobalFence", "Horizon") => {
                // Only the TLA+ model caps generation at `MaxGen`; `FenceState`
                // still starts another global fence.
                assert!(
                    pre.global_pending.is_empty() && pre.global_gen >= 2,
                    "{ctx}"
                );
                let mut f = build_history(FenceDomain::Global, pre.global_gen, false).last_state;
                assert!(
                    f.begin_with(mask_of(&pre.global_pending).with(0).unwrap())
                        .is_ok(),
                    "{ctx}"
                );
            }
            ("LocalFence", "Ok") => {
                let mut f =
                    build_history(FenceDomain::Global, pre.global_gen - 1, false).last_state;
                let token = f.begin_with(mask_of(&pre.global_pending)).unwrap();
                let res = f.ack(token, hart_id(hart)).unwrap();
                if post.global_pending.is_empty() {
                    assert_eq!(
                        res.map(FenceProof::generation),
                        Some(post.global_gen),
                        "{ctx}"
                    );
                } else {
                    assert_eq!(res, None, "{ctx}");
                    assert_eq!(f.remaining(), post.global_pending.len() as u32, "{ctx}");
                }
            }
            ("LocalFence", "WrongState") => {
                let mut f = global.last_state;
                let tok = FenceToken::from_generation(pre.global_gen);
                assert_eq!(f.ack(tok, hart_id(hart)), Err(Error::InvalidState), "{ctx}");
            }
            ("LocalFence", "InvalidParam") => {
                let mut f =
                    build_history(FenceDomain::Global, pre.global_gen - 1, false).last_state;
                let other = 1 - hart_id(hart);
                let token = f.begin_on(other).unwrap();
                assert_eq!(
                    f.ack(token, hart_id(hart)),
                    Err(Error::InvalidParam),
                    "{ctx}"
                );
            }
            ("InitiateTvmFence", "Ok") => {
                let mut f = build_history(
                    FenceDomain::Tvm(tvm_handle(actor)),
                    pre.tvm_gen[actor],
                    false,
                )
                .last_state;
                let res = f.begin_tvm_fence(tvm_handle(actor), &owners).unwrap();
                assert_eq!(f.generation(), post.tvm_gen[actor], "{ctx}");
                if post.tvm_pending[actor].is_empty() {
                    assert_eq!(
                        res.map(FenceProof::generation),
                        Some(post.tvm_gen[actor]),
                        "{ctx}"
                    );
                } else {
                    assert!(res.is_none(), "{ctx}");
                    assert_eq!(f.remaining(), post.tvm_pending[actor].len() as u32, "{ctx}");
                }
            }
            ("InitiateTvmFence", "AlreadyStarted") => {
                let mut f = build_history(
                    FenceDomain::Tvm(tvm_handle(actor)),
                    pre.tvm_gen[actor],
                    true,
                )
                .last_state;
                assert_eq!(
                    f.begin_tvm_fence(tvm_handle(actor), &owners),
                    Err(Error::AlreadyStarted),
                    "{ctx}"
                );
            }
            ("InitiateTvmFence", "WrongState") => {
                let mut reg = registry_from_snapshot(&pre);
                assert_eq!(
                    reg.begin_tvm_fence(tvm_handle(actor)),
                    Err(Error::InvalidParam),
                    "{ctx}"
                );
            }
            ("RunVcpu", "Ok") => {
                let mut reg = registry_from_snapshot(&pre);
                assert!(
                    reg.enter(
                        tvm_handle(actor),
                        VcpuId::new(hart_id(hart) as u64),
                        hart_id(hart)
                    )
                    .is_ok(),
                    "{ctx}"
                );
                // With a vCPU running in Destroying state,
                // `begin_tvm_stop` must fail.
                assert!(reg.begin_destroy(tvm_handle(actor)).is_ok(), "{ctx}");
                assert_eq!(
                    begin_tvm_stop(
                        reg.fence_state(tvm_handle(actor)).unwrap(),
                        tvm_handle(actor),
                        &reg
                    )
                    .err(),
                    Some(TransitionError::WrongState),
                    "{ctx}"
                );
            }
            ("RunVcpu", "WrongState") => {
                let mut reg = registry_from_snapshot(&pre);
                let destroying = reg.is_destroying(tvm_handle(actor));
                let pending = reg.fence_state(tvm_handle(actor)).unwrap().is_pending();
                let occupied = pre.running[hart] != "none";
                assert!(destroying || pending || occupied, "{ctx}");
                assert_eq!(destroying, pre.tvm_destroying[actor], "{ctx}");
                assert_eq!(pending, !pre.tvm_pending[actor].is_empty(), "{ctx}");
                assert!(
                    reg.enter(
                        tvm_handle(actor),
                        VcpuId::new(hart_id(hart) as u64),
                        hart_id(hart)
                    )
                    .is_err(),
                    "{ctx}"
                );
            }
            ("GuestTouch", "Ok") => {
                assert_eq!(pre.running[hart], actor, "{ctx}");
                // Guest access to its own ConfidentialMapped page means
                // Block is allowed.
                assert!(
                    transition(
                        meta.unwrap(),
                        PageOp::Block,
                        req,
                        None,
                        &GuestIdOwnerMap::handle_for
                    )
                    .is_ok(),
                    "{ctx}"
                );
            }
            ("GuestTouch", "WrongOwner") => {
                assert_eq!(pre.running[hart], actor, "{ctx}");
                assert_eq!(
                    transition(
                        meta.unwrap(),
                        PageOp::Block,
                        req,
                        None,
                        &GuestIdOwnerMap::handle_for
                    ),
                    Err(TransitionError::WrongOwner),
                    "{ctx}"
                );
            }
            ("VcpuTrap", "Ok") => {
                let t = pre.running[hart].clone();
                assert_ne!(t, "none", "{ctx}");
                assert_eq!(post.running[hart], "none", "{ctx}");
                let mut reg = registry_from_snapshot(&pre);
                assert_eq!(
                    reg.ack_vcpu_trap(tvm_handle(&t), hart_id(hart), &mut NullPageHardware),
                    Ok(()),
                    "{ctx}"
                );
                let still_running = HARTS.into_iter().any(|h| post.running[h] == t);
                assert_eq!(
                    reg.running_harts(tvm_handle(&t)).unwrap().is_empty(),
                    !still_running,
                    "{ctx}"
                );
                assert_eq!(
                    reg.fence_state(tvm_handle(&t)).unwrap().is_pending(),
                    !post.tvm_pending[&t].is_empty(),
                    "{ctx}"
                );
                if !pre.tvm_pending[&t].is_empty() {
                    let generation = pre.tvm_gen[&t];
                    let mut f =
                        build_history(FenceDomain::Tvm(tvm_handle(&t)), generation - 1, false)
                            .last_state;
                    let mask = owners.running_harts(tvm_handle(&t)).unwrap();
                    let token = f.begin_with(mask).unwrap();
                    let res = f.ack_vcpu_trap(token, hart_id(hart)).unwrap();
                    if post.tvm_pending[&t].is_empty() {
                        assert_eq!(res.map(FenceProof::generation), Some(generation), "{ctx}");
                    } else {
                        assert_eq!(res, None, "{ctx}");
                        assert_eq!(f.remaining(), post.tvm_pending[&t].len() as u32, "{ctx}");
                    }
                }
            }
            ("BeginDestroy", "Ok") => {
                let mut reg = registry_from_snapshot(&pre);
                assert!(reg.begin_destroy(tvm_handle(actor)).is_ok(), "{ctx}");
                // Entering a Destroying TVM must fail.
                let idle_hart = if pre.running["h0"] == "none" { 0 } else { 1 };
                assert!(
                    reg.enter(tvm_handle(actor), VcpuId::new(idle_hart as u64), idle_hart)
                        .is_err(),
                    "{ctx}"
                );
            }
            ("BeginDestroy", "WrongState") => {
                let mut reg = registry_from_snapshot(&pre);
                if pre.tvm_alive[actor] {
                    // Already Destroying: begin_destroy is idempotent.
                    assert!(pre.tvm_destroying[actor], "{ctx}");
                    assert!(reg.begin_destroy(tvm_handle(actor)).is_ok(), "{ctx}");
                } else {
                    assert!(reg.begin_destroy(tvm_handle(actor)).is_err(), "{ctx}");
                }
            }
            ("ObserveStopped", "Ok") => {
                let ticket =
                    begin_tvm_stop(&tvm_histories[actor].last_state, tvm_handle(actor), &owners)
                        .unwrap();
                assert_eq!(ticket.epoch(), post.stop_epoch[actor], "{ctx}");
            }
            ("ObserveStopped", "WrongState") => {
                let res =
                    begin_tvm_stop(&tvm_histories[actor].last_state, tvm_handle(actor), &owners);
                assert!(pre.stop_observed[actor] || res.is_err(), "{ctx}");
            }
            ("CompleteDestroy", "Ok") => {
                let hist = &tvm_histories[actor];
                let stop_e = pre.stop_epoch[actor];
                let g = post.tvm_gen[actor];
                assert!(g > stop_e, "{ctx}");
                let stop_fence =
                    build_history(FenceDomain::Tvm(tvm_handle(actor)), stop_e, false).last_state;
                let mut stop_owners = owners.clone();
                stop_owners
                    .tvm_fences
                    .insert(actor.to_string(), &stop_fence);
                let ticket = begin_tvm_stop(&stop_fence, tvm_handle(actor), &stop_owners).unwrap();
                let permit = ticket.complete(hist.proofs[&g], &owners).unwrap();
                for p in PAGES {
                    if pre.page_owner[p] == actor {
                        let got = transition_strict(
                            PageMeta::from_byte(pre.metas[p]),
                            PageOp::ReleaseTvm,
                            req,
                            page_addr(p),
                            TransitionAuth::with_permit(&permit),
                            &owners,
                            &mut epochs,
                        );
                        assert_eq!(
                            got.map(PageMeta::to_byte),
                            Ok(post.metas[p]),
                            "{ctx} page {p}"
                        );
                    }
                }
            }
            ("CompleteDestroy", "EpochMismatch") => {
                let hist = &tvm_histories[actor];
                let stop_e = pre.stop_epoch[actor];
                let g = pre.tvm_gen[actor];
                assert!(g >= 1 && g <= stop_e, "{ctx}");
                let ticket = begin_tvm_stop(&hist.last_state, tvm_handle(actor), &owners).unwrap();
                assert_eq!(
                    ticket.complete(hist.proofs[&g], &owners).err(),
                    Some(TransitionError::EpochMismatch),
                    "{ctx}"
                );
            }
            ("CompleteDestroy", "NotFenced") => {
                assert_eq!(pre.tvm_gen[actor], 0, "{ctx}");
                assert!(
                    tvm_histories[actor].last_state.completed_proof().is_none(),
                    "{ctx}"
                );
                // Without a post-stop proof, ReleaseTvm without a permit
                // gives NotFenced.
                let reg = registry_from_snapshot(&pre);
                let rel_owner = reg.owner_for(tvm_handle(actor)).unwrap();
                assert_eq!(
                    transition_strict(
                        PageMeta::new(PageState::TsmPrivate, rel_owner),
                        PageOp::ReleaseTvm,
                        rel_owner,
                        page_addr("p0"),
                        TransitionAuth::none(),
                        &reg,
                        &mut epochs,
                    ),
                    Err(TransitionError::NotFenced),
                    "{ctx}"
                );
            }
            ("CompleteDestroy", "WrongState") => {
                let reg = registry_from_snapshot(&pre);
                let rel_owner = reg.owner_for(tvm_handle(actor));
                match reg
                    .fence_state(tvm_handle(actor))
                    .filter(|_| pre.tvm_alive[actor])
                    .ok_or(TransitionError::WrongState)
                    .and_then(|fence| begin_tvm_stop(fence, tvm_handle(actor), &reg))
                {
                    // Not Destroying, or vCPUs still running: observing
                    // the stop fails.
                    Err(err) => assert_eq!(err, TransitionError::WrongState, "{ctx}"),
                    // Destroying and idle before ObserveStopped: observing
                    // succeeds, but releasing pages needs a post-stop permit.
                    Ok(_stop) => {
                        assert!(
                            pre.tvm_destroying[actor] && !pre.stop_observed[actor],
                            "{ctx}"
                        );
                        let owner = rel_owner.unwrap();
                        assert_eq!(
                            transition_strict(
                                PageMeta::new(PageState::TsmPrivate, owner),
                                PageOp::ReleaseTvm,
                                owner,
                                page_addr("p0"),
                                TransitionAuth::none(),
                                &reg,
                                &mut epochs,
                            ),
                            Err(TransitionError::NotFenced),
                            "{ctx}"
                        );
                    }
                }
            }
            other => panic!("unhandled trace case {other:?} at {ctx}"),
        }
    }

    println!("Co-simulation replayed {total} TLC transitions with 0 divergences:");
    for (k, v) in &outcome_counts {
        println!("  outcome {k}: {v}");
    }
    assert!(total >= 2_000, "TLC transitions: {total}");
    for outcome in [
        "Ok",
        "WrongState",
        "WrongOwner",
        "NotFenced",
        "EpochMismatch",
        "AlreadyStarted",
    ] {
        assert!(
            outcome_counts.get(outcome).copied().unwrap_or(0) > 0,
            "missing outcome {outcome}"
        );
    }
    assert!(action_counts.contains_key("Remove:Ok"));
    assert!(action_counts.contains_key("Remove:EpochMismatch"));
    assert!(action_counts.contains_key("CompleteDestroy:Ok"));
    assert!(action_counts.contains_key("CompleteDestroy:EpochMismatch"));
    assert!(action_counts.contains_key("ObserveStopped:Ok"));
    assert!(action_counts.contains_key("FailAddMeasured:Hardware"));
}
