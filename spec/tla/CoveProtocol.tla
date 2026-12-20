--------------------------- MODULE CoveProtocol ---------------------------
\* CoVE v0.7 memory-conversion, page-lifecycle and fence protocol model
\* (TLA+ protocol model, invariants I1-I8).
\*
\* Checked configuration (CoveProtocol.cfg):
\*   Harts  = {h0, h1}        (2 physical harts)
\*   Tvms   = {t0, t1}        (2 TVMs)
\*   Pages  = {p0, p1}        (2 physical pages)
\*   Gpas   = {g0, g1}        (2 guest addresses per TVM, so aliases are modeled)
\*   MaxGen = 2               (bound on fence generations for finite-state MC)
\*
\* TLB assumptions (see opentsm::platform::PageHardware::leave_tvm and
\* docs/architecture.md section 9.6):
\*   - Host accesses to NonConfidential pages may be cached in hostTlb[h]
\*     until LocalFence(h) flushes them (sfence.vma and hfence.gvma,
\*     both for all addresses and all VMIDs, after a PMP change).
\*   - Guest accesses to ConfidentialMapped and Shared pages may be cached in
\*     tlbConf[h] until vCPU exit to the host (VcpuTrap) clears vsatp
\*     and flushes VS-stage mappings (hfence.vvma under the TVM's VMID),
\*     then clears hgatp and flushes G-stage mappings (hfence.gvma, all
\*     addresses and VMIDs). Neither vCPU entry (RunVcpu) nor
\*     CompleteDestroy flushes tlbConf implicitly.
\*   - DestroyTvm stops all vCPUs and completes a TVM fence before releasing
\*     the TVM's pages. This is an intentional strengthening over the literal
\*     text, where the host IPIs running vCPUs before DestroyTvm (S:566,
\*     S:1198-1201) without specifying how idle harts' G-stage TLB entries
\*     are invalidated before VMID reuse.
\*
\* Finite-model horizon: MaxGen = 2 bounds each fence domain's generation
\* counter so TLC can exhaustively explore the state space. Conversions or
\* invalidations that would require a 3rd global/TVM fence cannot complete
\* inside this horizon; safety violations in the conversion/invalidation/
\* removal/teardown ordering already manifest within the first two fences.

EXTENDS Naturals, TLC

CONSTANTS Harts, Tvms, Pages, MaxGen, Gpas

Symmetry ==
    Permutations(Harts)
    \cup Permutations(Tvms)
    \cup Permutations(Pages)
    \cup Permutations(Gpas)

NoOwner == "none"
Owners == Tvms \cup {NoOwner}
NoGpa == "none"

PageStates == {
    "NonConfidential",
    "InTransition",
    "ConfidentialUnassigned",
    "ConfidentialDirty",
    "ConfidentialMapped",
    "ConfidentialBlocked",
    "Shared",
    "SharedBlocked",
    "TsmPrivate"
}

ConfidentialStates == {
    "ConfidentialUnassigned",
    "ConfidentialDirty",
    "ConfidentialMapped",
    "ConfidentialBlocked",
    "TsmPrivate"
}

VARIABLES
    pageState,        \* [Pages -> PageStates]
    pageOwner,        \* [Pages -> Owners]
    convEpoch,        \* [Pages -> 0..MaxGen] global generation when Convert began (0 otherwise)
    convFenced,       \* [Pages -> BOOLEAN] TRUE iff conversion completed via a newer global fence
    invEpoch,         \* [Pages -> 0..MaxGen] Invalidate generation (0 if unused)
    tvmAlive,         \* [Tvms -> BOOLEAN]
    tvmEverFenced,    \* [Tvms -> BOOLEAN] TRUE if the *current* TVM instance has initiated a fence
    tvmDestroying,    \* [Tvms -> BOOLEAN] TRUE once BeginDestroy locks the TVM against entry
    stopObserved,     \* [Tvms -> BOOLEAN] TRUE once all vCPUs stopped after BeginDestroy
    stopEpoch,        \* [Tvms -> 0..MaxGen] tvmGen captured when the stop was observed
    globalGen,        \* 0..MaxGen
    globalPending,    \* SUBSET Harts (empty = idle)
    tvmGen,           \* [Tvms -> 0..MaxGen]
    tvmPending,       \* [Tvms -> SUBSET Harts] (empty = idle)
    vcpuRunning,      \* [Harts -> Owners]
    present,          \* [Tvms -> SUBSET (Gpas \X Pages)] G-stage present PTEs
    blocked,          \* [Tvms -> SUBSET (Gpas \X Pages)] G-stage blocked PTEs
    boundGpa,         \* [Pages -> Gpas \cup {NoGpa}] GPA recorded when a page is mapped (history)
    hostTlb,          \* [Harts -> SUBSET Pages]
    tlbConf,          \* [Harts -> SUBSET (Pages \X Tvms)]
    holdsData         \* [Pages -> BOOLEAN] TRUE once unwiped data enters the confidential lifecycle; cleared only by Scrub

vars == <<
    pageState, pageOwner, convEpoch, convFenced, invEpoch,
    tvmAlive, tvmEverFenced, tvmDestroying, stopObserved, stopEpoch,
    globalGen, globalPending, tvmGen, tvmPending,
    vcpuRunning, present, blocked, boundGpa, hostTlb, tlbConf, holdsData
>>

Init ==
    /\ pageState = [p \in Pages |-> "NonConfidential"]
    /\ pageOwner = [p \in Pages |-> NoOwner]
    /\ convEpoch = [p \in Pages |-> 0]
    /\ convFenced = [p \in Pages |-> FALSE]
    /\ invEpoch = [p \in Pages |-> 0]
    /\ tvmAlive = [t \in Tvms |-> FALSE]
    /\ tvmEverFenced = [t \in Tvms |-> FALSE]
    /\ tvmDestroying = [t \in Tvms |-> FALSE]
    /\ stopObserved = [t \in Tvms |-> FALSE]
    /\ stopEpoch = [t \in Tvms |-> 0]
    /\ globalGen = 0
    /\ globalPending = {}
    /\ tvmGen = [t \in Tvms |-> 0]
    /\ tvmPending = [t \in Tvms |-> {}]
    /\ vcpuRunning = [h \in Harts |-> NoOwner]
    /\ present = [t \in Tvms |-> {}]
    /\ blocked = [t \in Tvms |-> {}]
    /\ boundGpa = [p \in Pages |-> NoGpa]
    /\ hostTlb = [h \in Harts |-> {}]
    /\ tlbConf = [h \in Harts |-> {}]
    /\ holdsData = [p \in Pages |-> FALSE]

TypeOK ==
    /\ pageState \in [Pages -> PageStates]
    /\ pageOwner \in [Pages -> Owners]
    /\ convEpoch \in [Pages -> 0..MaxGen]
    /\ convFenced \in [Pages -> BOOLEAN]
    /\ invEpoch \in [Pages -> 0..MaxGen]
    /\ tvmAlive \in [Tvms -> BOOLEAN]
    /\ tvmEverFenced \in [Tvms -> BOOLEAN]
    /\ tvmDestroying \in [Tvms -> BOOLEAN]
    /\ stopObserved \in [Tvms -> BOOLEAN]
    /\ stopEpoch \in [Tvms -> 0..MaxGen]
    /\ globalGen \in 0..MaxGen
    /\ globalPending \subseteq Harts
    /\ tvmGen \in [Tvms -> 0..MaxGen]
    /\ tvmPending \in [Tvms -> SUBSET Harts]
    /\ vcpuRunning \in [Harts -> Owners]
    /\ present \in [Tvms -> SUBSET (Gpas \X Pages)]
    /\ blocked \in [Tvms -> SUBSET (Gpas \X Pages)]
    /\ boundGpa \in [Pages -> Gpas \cup {NoGpa}]
    /\ hostTlb \in [Harts -> SUBSET Pages]
    /\ tlbConf \in [Harts -> SUBSET (Pages \X Tvms)]
    /\ holdsData \in [Pages -> BOOLEAN]

-----------------------------------------------------------------------------
\* Actions

HostTouch(h, p) ==
    /\ pageState[p] = "NonConfidential"
    /\ hostTlb' = [hostTlb EXCEPT ![h] = @ \cup {p}]
    /\ UNCHANGED <<
        pageState, pageOwner, convEpoch, convFenced, invEpoch,
        tvmAlive, tvmEverFenced, tvmDestroying, stopObserved, stopEpoch,
        globalGen, globalPending, tvmGen, tvmPending,
        vcpuRunning, present, blocked, boundGpa, tlbConf, holdsData
       >>

CreateTvm(t) ==
    /\ ~tvmAlive[t]
    /\ tvmAlive' = [tvmAlive EXCEPT ![t] = TRUE]
    \* A recycled TVM slot starts unfenced: it cannot inherit a previous
    \* incarnation's teardown fence (tvmGen stays monotonic across slots).
    /\ tvmEverFenced' = [tvmEverFenced EXCEPT ![t] = FALSE]
    /\ tvmDestroying' = [tvmDestroying EXCEPT ![t] = FALSE]
    /\ stopObserved' = [stopObserved EXCEPT ![t] = FALSE]
    /\ stopEpoch' = [stopEpoch EXCEPT ![t] = 0]
    /\ present' = [present EXCEPT ![t] = {}]
    /\ blocked' = [blocked EXCEPT ![t] = {}]
    /\ tvmPending' = [tvmPending EXCEPT ![t] = {}]
    /\ UNCHANGED <<
        pageState, pageOwner, convEpoch, convFenced, invEpoch,
        globalGen, globalPending, tvmGen,
        vcpuRunning, boundGpa, hostTlb, tlbConf, holdsData
       >>

ConvertPages(p) ==
    /\ pageState[p] = "NonConfidential"
    /\ pageOwner[p] = NoOwner
    /\ pageState' = [pageState EXCEPT ![p] = "InTransition"]
    /\ convEpoch' = [convEpoch EXCEPT ![p] = globalGen]
    /\ convFenced' = [convFenced EXCEPT ![p] = FALSE]
    /\ UNCHANGED <<
        pageOwner, invEpoch,
        tvmAlive, tvmEverFenced, tvmDestroying, stopObserved, stopEpoch,
        globalGen, globalPending, tvmGen, tvmPending,
        vcpuRunning, present, blocked, boundGpa, hostTlb, tlbConf, holdsData
       >>

InitiateGlobalFence ==
    /\ globalPending = {}
    /\ globalGen < MaxGen
    /\ globalGen' = globalGen + 1
    /\ globalPending' = Harts
    /\ UNCHANGED <<
        pageState, pageOwner, convEpoch, convFenced, invEpoch,
        tvmAlive, tvmEverFenced, tvmDestroying, stopObserved, stopEpoch,
        tvmGen, tvmPending,
        vcpuRunning, present, blocked, boundGpa, hostTlb, tlbConf, holdsData
       >>

LocalFence(h) ==
    /\ h \in globalPending
    /\ globalPending' = globalPending \ {h}
    /\ hostTlb' = [hostTlb EXCEPT ![h] = {}]
    /\ UNCHANGED <<
        pageState, pageOwner, convEpoch, convFenced, invEpoch,
        tvmAlive, tvmEverFenced, tvmDestroying, stopObserved, stopEpoch,
        globalGen, tvmGen, tvmPending,
        vcpuRunning, present, blocked, boundGpa, tlbConf, holdsData
       >>

\* Latest completed fence generation (a pending fence has not completed yet).
LastGlobalDone == IF globalPending = {} THEN globalGen ELSE globalGen - 1
LastTvmDone(t) == IF tvmPending[t] = {} THEN tvmGen[t] ELSE tvmGen[t] - 1

CompleteConversion(p) ==
    /\ pageState[p] = "InTransition"
    /\ LastGlobalDone > convEpoch[p]
    /\ pageState' = [pageState EXCEPT ![p] = "ConfidentialDirty"]
    /\ pageOwner' = [pageOwner EXCEPT ![p] = NoOwner]
    /\ convEpoch' = [convEpoch EXCEPT ![p] = 0]
    /\ convFenced' = [convFenced EXCEPT ![p] = TRUE]
    /\ holdsData' = [holdsData EXCEPT ![p] = TRUE]
    /\ UNCHANGED <<
        invEpoch,
        tvmAlive, tvmEverFenced, tvmDestroying, stopObserved, stopEpoch,
        globalGen, globalPending, tvmGen, tvmPending,
        vcpuRunning, present, blocked, boundGpa, hostTlb, tlbConf
       >>

AddConfidential(p, t, isPrivate, g) ==
    /\ \A q \in Pages : <<g, q>> \notin present[t] /\ <<g, q>> \notin blocked[t]
    /\ tvmAlive[t] /\ ~tvmDestroying[t]
    /\ pageState[p] = "ConfidentialUnassigned"
    /\ pageOwner[p] = NoOwner
    /\ pageOwner' = [pageOwner EXCEPT ![p] = t]
    /\ boundGpa' = [boundGpa EXCEPT ![p] = IF isPrivate THEN NoGpa ELSE g]
    /\ holdsData' = [holdsData EXCEPT ![p] = TRUE]
    /\ IF isPrivate
       THEN /\ pageState' = [pageState EXCEPT ![p] = "TsmPrivate"]
            /\ UNCHANGED present
       ELSE /\ pageState' = [pageState EXCEPT ![p] = "ConfidentialMapped"]
            /\ present' = [present EXCEPT ![t] = @ \cup {<<g, p>>}]
    /\ UNCHANGED <<
        convEpoch, convFenced, invEpoch,
        tvmAlive, tvmEverFenced, tvmDestroying, stopObserved, stopEpoch,
        globalGen, globalPending, tvmGen, tvmPending,
        vcpuRunning, blocked, hostTlb, tlbConf
       >>

\* A failed AddMeasured: copy_and_measure or map_page may already have
\* copied host data into p or extended t's measurement, so p becomes
\* ConfidentialDirty (unowned) and t can only be destroyed.
FailAddMeasured(p, t) ==
    /\ tvmAlive[t] /\ ~tvmDestroying[t]
    /\ pageState[p] = "ConfidentialUnassigned"
    /\ pageOwner[p] = NoOwner
    /\ holdsData' = [holdsData EXCEPT ![p] = TRUE]
    /\ pageState' = [pageState EXCEPT ![p] = "ConfidentialDirty"]
    /\ tvmDestroying' = [tvmDestroying EXCEPT ![t] = TRUE]
    /\ UNCHANGED <<
        pageOwner, convEpoch, convFenced, invEpoch,
        tvmAlive, tvmEverFenced, stopObserved, stopEpoch,
        globalGen, globalPending, tvmGen, tvmPending,
        vcpuRunning, present, blocked, boundGpa, hostTlb, tlbConf
       >>

AddShared(p, t, g) ==
    /\ \A q \in Pages : <<g, q>> \notin present[t] /\ <<g, q>> \notin blocked[t]
    /\ tvmAlive[t] /\ ~tvmDestroying[t]
    \* One mapping per page: without a mapping count, removing one of two
    \* aliases would free a page the TVM can still reach.
    /\ pageState[p] = "NonConfidential" /\ pageOwner[p] = NoOwner
    /\ pageState' = [pageState EXCEPT ![p] = "Shared"]
    /\ pageOwner' = [pageOwner EXCEPT ![p] = t]
    /\ present' = [present EXCEPT ![t] = @ \cup {<<g, p>>}]
    /\ boundGpa' = [boundGpa EXCEPT ![p] = g]
    /\ UNCHANGED <<
        convEpoch, convFenced, invEpoch,
        tvmAlive, tvmEverFenced, tvmDestroying, stopObserved, stopEpoch,
        globalGen, globalPending, tvmGen, tvmPending,
        vcpuRunning, blocked, hostTlb, tlbConf, holdsData
       >>

Invalidate(p, t, g) ==
    /\ tvmAlive[t] /\ ~tvmDestroying[t]
    /\ pageOwner[p] = t
    /\ pageState[p] \in {"ConfidentialMapped", "Shared"}
    /\ <<g, p>> \in present[t]
    /\ pageState' = [pageState EXCEPT ![p] =
        IF pageState[p] = "ConfidentialMapped" THEN "ConfidentialBlocked" ELSE "SharedBlocked"]
    /\ invEpoch' = [invEpoch EXCEPT ![p] = tvmGen[t]]
    /\ present' = [present EXCEPT ![t] = @ \ {<<g, p>>}]
    /\ blocked' = [blocked EXCEPT ![t] = @ \cup {<<g, p>>}]
    /\ UNCHANGED <<
        pageOwner, convEpoch, convFenced, boundGpa,
        tvmAlive, tvmEverFenced, tvmDestroying, stopObserved, stopEpoch,
        globalGen, globalPending, tvmGen, tvmPending,
        vcpuRunning, hostTlb, tlbConf, holdsData
       >>

InitiateTvmFence(t) ==
    /\ tvmAlive[t]
    /\ tvmPending[t] = {}
    /\ tvmGen[t] < MaxGen
    /\ tvmGen' = [tvmGen EXCEPT ![t] = @ + 1]
    /\ tvmEverFenced' = [tvmEverFenced EXCEPT ![t] = TRUE]
    /\ tvmPending' = [tvmPending EXCEPT ![t] = {h \in Harts : vcpuRunning[h] = t}]
    /\ UNCHANGED <<
        pageState, pageOwner, convEpoch, convFenced, invEpoch,
        tvmAlive, tvmDestroying, stopObserved, stopEpoch, globalGen, globalPending,
        vcpuRunning, present, blocked, boundGpa, hostTlb, tlbConf, holdsData
       >>

RunVcpu(h, t) ==
    /\ tvmAlive[t] /\ ~tvmDestroying[t]
    /\ tvmPending[t] = {}
    /\ vcpuRunning[h] = NoOwner
    /\ vcpuRunning' = [vcpuRunning EXCEPT ![h] = t]
    /\ UNCHANGED <<
        pageState, pageOwner, convEpoch, convFenced, invEpoch,
        tvmAlive, tvmEverFenced, tvmDestroying, stopObserved, stopEpoch,
        globalGen, globalPending, tvmGen, tvmPending,
        present, blocked, boundGpa, hostTlb, tlbConf, holdsData
       >>

GuestTouch(h, p) ==
    /\ vcpuRunning[h] \in Tvms
    /\ LET t == vcpuRunning[h] IN
        /\ \E g \in Gpas : <<g, p>> \in present[t]
        /\ pageOwner[p] = t
        /\ pageState[p] \in {"ConfidentialMapped", "Shared"}
        /\ tlbConf' = [tlbConf EXCEPT ![h] = @ \cup {<<p, t>>}]
    /\ UNCHANGED <<
        pageState, pageOwner, convEpoch, convFenced, invEpoch,
        tvmAlive, tvmEverFenced, tvmDestroying, stopObserved, stopEpoch,
        globalGen, globalPending, tvmGen, tvmPending,
        vcpuRunning, present, blocked, boundGpa, hostTlb, holdsData
       >>

VcpuTrap(h) ==
    /\ vcpuRunning[h] \in Tvms
    /\ LET t == vcpuRunning[h] IN
        /\ vcpuRunning' = [vcpuRunning EXCEPT ![h] = NoOwner]
        /\ tlbConf' = [tlbConf EXCEPT ![h] = {}]
        /\ tvmPending' = [tvmPending EXCEPT ![t] = @ \ {h}]
    /\ UNCHANGED <<
        pageState, pageOwner, convEpoch, convFenced, invEpoch,
        tvmAlive, tvmEverFenced, tvmDestroying, stopObserved, stopEpoch,
        globalGen, globalPending, tvmGen,
        present, blocked, boundGpa, hostTlb, holdsData
       >>

Validate(p, t, g) ==
    /\ <<g, p>> \in blocked[t]
    /\ tvmAlive[t] /\ ~tvmDestroying[t]
    /\ pageOwner[p] = t
    /\ pageState[p] \in {"ConfidentialBlocked", "SharedBlocked"}
    /\ pageState' = [pageState EXCEPT ![p] =
        IF pageState[p] = "ConfidentialBlocked" THEN "ConfidentialMapped" ELSE "Shared"]
    /\ invEpoch' = [invEpoch EXCEPT ![p] = 0]
    /\ blocked' = [blocked EXCEPT ![t] = @ \ {<<g, p>>}]
    /\ present' = [present EXCEPT ![t] = @ \cup {<<g, p>>}]
    /\ UNCHANGED <<
        pageOwner, convEpoch, convFenced, boundGpa,
        tvmAlive, tvmEverFenced, tvmDestroying, stopObserved, stopEpoch,
        globalGen, globalPending, tvmGen, tvmPending,
        vcpuRunning, hostTlb, tlbConf, holdsData
       >>

Remove(p, t) ==
    /\ tvmAlive[t] /\ ~tvmDestroying[t]
    /\ pageOwner[p] = t
    /\ pageState[p] \in {"ConfidentialBlocked", "SharedBlocked"}
    /\ LastTvmDone(t) > invEpoch[p]
    /\ pageOwner' = [pageOwner EXCEPT ![p] = NoOwner]
    /\ pageState' = [pageState EXCEPT ![p] =
        IF pageState[p] = "ConfidentialBlocked" THEN "ConfidentialDirty" ELSE "NonConfidential"]
    /\ invEpoch' = [invEpoch EXCEPT ![p] = 0]
    /\ blocked' = [blocked EXCEPT ![t] = {pair \in blocked[t] : pair[2] /= p}]
    /\ boundGpa' = [boundGpa EXCEPT ![p] = NoGpa]
    /\ UNCHANGED <<
        convEpoch, convFenced,
        tvmAlive, tvmEverFenced, tvmDestroying, stopObserved, stopEpoch,
        globalGen, globalPending, tvmGen, tvmPending,
        vcpuRunning, present, hostTlb, tlbConf, holdsData
       >>

Scrub(p) ==
    /\ pageState[p] \in {"ConfidentialDirty", "ConfidentialUnassigned"}
    /\ pageOwner[p] = NoOwner
    /\ pageState' = [pageState EXCEPT ![p] = "ConfidentialUnassigned"]
    /\ holdsData' = [holdsData EXCEPT ![p] = FALSE]
    /\ UNCHANGED <<
        pageOwner, convEpoch, convFenced, invEpoch,
        tvmAlive, tvmEverFenced, tvmDestroying, stopObserved, stopEpoch,
        globalGen, globalPending, tvmGen, tvmPending,
        vcpuRunning, present, blocked, boundGpa, hostTlb, tlbConf
       >>

Reclaim(p) ==
    /\ pageState[p] = "ConfidentialUnassigned"
    /\ pageOwner[p] = NoOwner
    /\ pageState' = [pageState EXCEPT ![p] = "NonConfidential"]
    /\ convFenced' = [convFenced EXCEPT ![p] = FALSE]
    /\ UNCHANGED <<
        pageOwner, convEpoch, invEpoch,
        tvmAlive, tvmEverFenced, tvmDestroying, stopObserved, stopEpoch,
        globalGen, globalPending, tvmGen, tvmPending,
        vcpuRunning, present, blocked, boundGpa, hostTlb, tlbConf, holdsData
       >>

\* Three-step non-atomic teardown matching begin_tvm_stop -> StopTicket -> TvmStopPermit.
BeginDestroy(t) ==
    /\ tvmAlive[t] /\ ~tvmDestroying[t]
    /\ tvmDestroying' = [tvmDestroying EXCEPT ![t] = TRUE]
    /\ UNCHANGED <<
        pageState, pageOwner, convEpoch, convFenced, invEpoch,
        tvmAlive, tvmEverFenced, stopObserved, stopEpoch,
        globalGen, globalPending, tvmGen, tvmPending,
        vcpuRunning, present, blocked, boundGpa, hostTlb, tlbConf, holdsData
       >>

ObserveStopped(t) ==
    /\ tvmAlive[t] /\ tvmDestroying[t] /\ ~stopObserved[t]
    /\ \A h \in Harts : vcpuRunning[h] /= t
    /\ tvmPending[t] = {}
    /\ stopObserved' = [stopObserved EXCEPT ![t] = TRUE]
    /\ stopEpoch' = [stopEpoch EXCEPT ![t] = tvmGen[t]]
    /\ UNCHANGED <<
        pageState, pageOwner, convEpoch, convFenced, invEpoch,
        tvmAlive, tvmEverFenced, tvmDestroying,
        globalGen, globalPending, tvmGen, tvmPending,
        vcpuRunning, present, blocked, boundGpa, hostTlb, tlbConf, holdsData
       >>

CompleteDestroy(t) ==
    /\ tvmAlive[t] /\ tvmDestroying[t] /\ stopObserved[t]
    /\ \A h \in Harts : vcpuRunning[h] /= t
    /\ tvmPending[t] = {}
    /\ tvmEverFenced[t]
    /\ tvmGen[t] > stopEpoch[t]
    /\ tvmAlive' = [tvmAlive EXCEPT ![t] = FALSE]
    /\ present' = [present EXCEPT ![t] = {}]
    /\ blocked' = [blocked EXCEPT ![t] = {}]
    /\ pageOwner' = [p \in Pages |-> IF pageOwner[p] = t THEN NoOwner ELSE pageOwner[p]]
    /\ pageState' = [p \in Pages |->
        IF pageOwner[p] /= t THEN pageState[p]
        ELSE IF pageState[p] \in {"ConfidentialMapped", "ConfidentialBlocked", "TsmPrivate"}
             THEN "ConfidentialDirty"
        ELSE IF pageState[p] \in {"Shared", "SharedBlocked"}
             THEN "NonConfidential"
        ELSE pageState[p]]
    /\ invEpoch' = [p \in Pages |-> IF pageOwner[p] = t THEN 0 ELSE invEpoch[p]]
    /\ boundGpa' = [p \in Pages |-> IF pageOwner[p] = t THEN NoGpa ELSE boundGpa[p]]
    /\ UNCHANGED <<
        convEpoch, convFenced, tvmEverFenced, tvmDestroying, stopObserved, stopEpoch,
        globalGen, globalPending, tvmGen, tvmPending,
        vcpuRunning, hostTlb, tlbConf, holdsData
       >>

Next ==
    \/ \E h \in Harts, p \in Pages : HostTouch(h, p)
    \/ \E t \in Tvms : CreateTvm(t)
    \/ \E p \in Pages : ConvertPages(p)
    \/ InitiateGlobalFence
    \/ \E h \in Harts : LocalFence(h)
    \/ \E p \in Pages : CompleteConversion(p)
    \/ \E p \in Pages, t \in Tvms, b \in BOOLEAN, g \in Gpas : AddConfidential(p, t, b, g)
    \/ \E p \in Pages, t \in Tvms : FailAddMeasured(p, t)
    \/ \E p \in Pages, t \in Tvms, g \in Gpas : AddShared(p, t, g)
    \/ \E p \in Pages, t \in Tvms, g \in Gpas : Invalidate(p, t, g)
    \/ \E t \in Tvms : InitiateTvmFence(t)
    \/ \E h \in Harts, t \in Tvms : RunVcpu(h, t)
    \/ \E h \in Harts, p \in Pages : GuestTouch(h, p)
    \/ \E h \in Harts : VcpuTrap(h)
    \/ \E p \in Pages, t \in Tvms, g \in Gpas : Validate(p, t, g)
    \/ \E p \in Pages, t \in Tvms : Remove(p, t)
    \/ \E p \in Pages : Scrub(p)
    \/ \E p \in Pages : Reclaim(p)
    \/ \E t \in Tvms : BeginDestroy(t)
    \/ \E t \in Tvms : ObserveStopped(t)
    \/ \E t \in Tvms : CompleteDestroy(t)

Spec == Init /\ [][Next]_vars

-----------------------------------------------------------------------------
\* Safety invariants I1-I8.


\* I1: A page becomes confidential only after a global fence that started
\* after its conversion has completed, and no host TLB retains a mapping to it.
I1_ConversionFenced ==
    \A p \in Pages :
        pageState[p] \in ConfidentialStates =>
            /\ convFenced[p]
            /\ \A h \in Harts : p \notin hostTlb[h]

\* I2: A confidential page belongs to at most one live TVM and is present only
\* in that TVM's G-stage page table.
I2_TvmIsolation ==
    \A p \in Pages :
        /\ (pageState[p] \in {"ConfidentialMapped", "ConfidentialBlocked", "TsmPrivate"}) =>
            (pageOwner[p] \in Tvms /\ tvmAlive[pageOwner[p]])
        /\ \A t \in Tvms :
            ((\E g \in Gpas : <<g, p>> \in present[t]) /\ pageState[p] \in {"ConfidentialMapped", "ConfidentialBlocked", "TsmPrivate"}) =>
                (t = pageOwner[p])

\* I3: No use-after-unmap: host TLB entries never point to confidential memory
\* (while a page is InTransition it is still host-owned until the conversion
\* fence completes, see I1), and once a TVM fence initiated after invalidation
\* has completed, no hart retains a guest TLB mapping to that blocked
\* confidential or shared page.
I3_NoUseAfterUnmap ==
    /\ \A h \in Harts, p \in Pages :
        p \in hostTlb[h] =>
            pageState[p] \in {"NonConfidential", "InTransition", "Shared", "SharedBlocked"}
    /\ \A h \in Harts, p \in Pages, t \in Tvms :
        (<<p, t>> \in tlbConf[h] /\ pageState[p] \in {"ConfidentialBlocked", "SharedBlocked"} /\
         LastTvmDone(t) > invEpoch[p]) =>
            FALSE

\* I4: While a TVM is alive, its TsmPrivate pages (G-stage root, page-table
\* pool, TVM/vCPU state) are owned by it, never reclaimed back to the host,
\* and never mapped into any TVM's G-stage address space (present).
I4_TsmPrivateProtected ==
    \A p \in Pages :
        pageState[p] = "TsmPrivate" =>
            /\ pageOwner[p] \in Tvms
            /\ tvmAlive[pageOwner[p]]
            /\ \A t \in Tvms, g \in Gpas : <<g, p>> \notin present[t]

\* I5: Residual guest TLB mappings on any hart point only to the TVM that
\* currently owns that confidential or shared page.
\*
\* Between Invalidate(p, t) (clearing the G-stage PTE and moving p to
\* ConfidentialBlocked or SharedBlocked) and VcpuTrap of the running hart,
\* h's TLB can still hold <<p, t>> even though p is blocked -- p is STILL
\* owned by t, and Remove(p, t) cannot run until InitiateTvmFence(t) +
\* VcpuTrap flushes h's TLB (see I3). Requiring only mapped states here
\* would be unsound; the security property is cross-TVM / post-teardown
\* isolation.
I5_TlbConfidentialIsolation ==
    \A h \in Harts, p \in Pages, t \in Tvms :
        <<p, t>> \in tlbConf[h] =>
            /\ tvmAlive[t]
            /\ pageOwner[p] = t
            /\ pageState[p] \in {"ConfidentialMapped", "ConfidentialBlocked", "Shared", "SharedBlocked"}

\* I6: A page carries no unwiped host or guest data when it is unassigned
\* or back in host (NonConfidential) use. Confidential pages become dirty at
\* conversion or assignment and are wiped only by Scrub.
I6_WipedBeforeReuse ==
    \A p \in Pages :
        pageState[p] \in {"ConfidentialUnassigned", "NonConfidential"} => ~holdsData[p]

\* I7: Present and blocked G-stage PTEs of a TVM are disjoint (a blocked GPA
\* stays reserved until its page is validated there or removed), and each PTE
\* points to a page that TVM owns in the matching mapped or blocked state.
I7_PtesMatchOwnerAndState ==
    \A t \in Tvms :
        /\ present[t] \cap blocked[t] = {}
        /\ \A g \in Gpas, p \in Pages :
            /\ (<<g, p>> \in present[t]) =>
                (pageOwner[p] = t /\ pageState[p] \in {"ConfidentialMapped", "Shared"})
            /\ (<<g, p>> \in blocked[t]) =>
                (pageOwner[p] = t /\ pageState[p] \in {"ConfidentialBlocked", "SharedBlocked"})

\* I8: A mapped or blocked page stays at the GPA recorded when it was bound
\* (boundGpa is auxiliary history: no action guard reads it), so a page
\* cannot be moved to another GPA or aliased at a second GPA while bound.
I8_NoPageMove ==
    \A p \in Pages :
        /\ \A t \in Tvms, g \in Gpas :
            (<<g, p>> \in present[t] \/ <<g, p>> \in blocked[t]) => boundGpa[p] = g
        /\ \A t \in Tvms :
            (pageOwner[p] = t /\ pageState[p] \in {"ConfidentialMapped", "ConfidentialBlocked", "Shared", "SharedBlocked"}) =>
                (boundGpa[p] \in Gpas /\ <<boundGpa[p], p>> \in (present[t] \cup blocked[t]))

=============================================================================
