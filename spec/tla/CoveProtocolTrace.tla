------------------------ MODULE CoveProtocolTrace ------------------------
\* Co-simulation trace generator.
\*
\* Extends the verified CoveProtocol model without modifying it: reuses its
\* exact Init and page/fence/teardown actions, tags every Ok action (and
\* FailAddMeasured as Hardware), and adds explicit stuttering refusal
\* transitions so co-simulation checks both post-states and error classes
\* (WrongState, WrongOwner, NotFenced, EpochMismatch, AlreadyStarted,
\* InvalidParam, Horizon).
\*
\* Exported via TLC -simulate (ACTION_CONSTRAINT EmitTransition) and
\* converted to JSONL by scripts/export-tla-traces.py.

EXTENDS CoveProtocol, TLC

VARIABLES lastAction, lastOutcome, lastActor, lastPage, lastHart, lastFlag

traceVars == << lastAction, lastOutcome, lastActor, lastPage, lastHart, lastFlag >>
allVars == << vars, traceVars >>

TraceInit ==
    /\ Init
    /\ lastAction = "Init"
    /\ lastOutcome = "Ok"
    /\ lastActor = "none"
    /\ lastPage = "none"
    /\ lastHart = "none"
    /\ lastFlag = "none"

Tag(act, out, actor, page, hart, flag) ==
    /\ lastAction' = act
    /\ lastOutcome' = out
    /\ lastActor' = actor
    /\ lastPage' = page
    /\ lastHart' = hart
    /\ lastFlag' = flag

TagOk(act, actor, page, hart) == Tag(act, "Ok", actor, page, hart, "none")

BlockedStates == {"ConfidentialBlocked", "SharedBlocked"}
PresentStates == {"ConfidentialMapped", "Shared"}

TraceNext ==
    \/ \E h \in Harts, p \in Pages :
        HostTouch(h, p) /\ TagOk("HostTouch", "none", p, h)
    \/ \E t \in Tvms :
        CreateTvm(t) /\ TagOk("CreateTvm", t, "none", "none")
    \/ \E p \in Pages :
        ConvertPages(p) /\ TagOk("ConvertPages", "none", p, "none")
    \/ InitiateGlobalFence /\ TagOk("InitiateGlobalFence", "none", "none", "none")
    \/ \E h \in Harts :
        LocalFence(h) /\ TagOk("LocalFence", "none", "none", h)
    \/ \E p \in Pages :
        CompleteConversion(p) /\ TagOk("CompleteConversion", "none", p, "none")
    \/ \E p \in Pages, t \in Tvms, b \in BOOLEAN, g \in Gpas :
        AddConfidential(p, t, b, g)
        /\ Tag("AddConfidential", "Ok", t, p, "none", IF b THEN "private" ELSE "data")
    \/ \E p \in Pages, t \in Tvms :
        FailAddMeasured(p, t) /\ Tag("FailAddMeasured", "Hardware", t, p, "none", "none")
    \/ \E p \in Pages, t \in Tvms, g \in Gpas :
        AddShared(p, t, g) /\ TagOk("AddShared", t, p, "none")
    \/ \E p \in Pages, t \in Tvms, g \in Gpas :
        Invalidate(p, t, g) /\ TagOk("Invalidate", t, p, "none")
    \/ \E t \in Tvms :
        InitiateTvmFence(t) /\ TagOk("InitiateTvmFence", t, "none", "none")
    \/ \E h \in Harts, t \in Tvms :
        RunVcpu(h, t) /\ TagOk("RunVcpu", t, "none", h)
    \/ \E h \in Harts, p \in Pages :
        GuestTouch(h, p) /\ Tag("GuestTouch", "Ok", vcpuRunning[h], p, h, "none")
    \/ \E h \in Harts :
        VcpuTrap(h) /\ TagOk("VcpuTrap", "none", "none", h)
    \/ \E p \in Pages, t \in Tvms, g \in Gpas :
        Validate(p, t, g) /\ TagOk("Validate", t, p, "none")
    \/ \E p \in Pages, t \in Tvms :
        Remove(p, t) /\ TagOk("Remove", t, p, "none")
    \/ \E p \in Pages :
        Scrub(p) /\ TagOk("Scrub", "none", p, "none")
    \/ \E p \in Pages :
        Reclaim(p) /\ TagOk("Reclaim", "none", p, "none")
    \/ \E t \in Tvms :
        BeginDestroy(t) /\ TagOk("BeginDestroy", t, "none", "none")
    \/ \E t \in Tvms :
        ObserveStopped(t) /\ TagOk("ObserveStopped", t, "none", "none")
    \/ \E t \in Tvms :
        CompleteDestroy(t) /\ TagOk("CompleteDestroy", t, "none", "none")

    \* --- Refusal transitions (UNCHANGED protocol vars) mirroring Rust error precedence ---

    \* HostTouch on a non-host page -> WrongState
    \/ \E h \in Harts, p \in Pages :
        /\ pageState[p] /= "NonConfidential"
        /\ UNCHANGED vars
        /\ Tag("HostTouch", "WrongState", "none", p, h, "none")
    \* CreateTvm on a live slot -> WrongState
    \/ \E t \in Tvms :
        /\ tvmAlive[t]
        /\ UNCHANGED vars
        /\ Tag("CreateTvm", "WrongState", t, "none", "none", "none")
    \* ConvertPages on a non-NonConfidential page -> WrongState
    \/ \E p \in Pages :
        /\ pageState[p] /= "NonConfidential"
        /\ UNCHANGED vars
        /\ Tag("ConvertPages", "WrongState", "none", p, "none", "none")
    \* InitiateGlobalFence while pending -> AlreadyStarted; at MaxGen -> Horizon
    \/ /\ globalPending /= {}
       /\ UNCHANGED vars
       /\ Tag("InitiateGlobalFence", "AlreadyStarted", "none", "none", "none", "none")
    \/ /\ globalPending = {} /\ globalGen >= MaxGen
       /\ UNCHANGED vars
       /\ Tag("InitiateGlobalFence", "Horizon", "none", "none", "none", "none")
    \* LocalFence when idle -> WrongState; hart outside pending mask -> InvalidParam
    \/ \E h \in Harts :
        /\ globalPending = {}
        /\ UNCHANGED vars
        /\ Tag("LocalFence", "WrongState", "none", "none", h, "none")
    \/ \E h \in Harts :
        /\ globalPending /= {} /\ h \notin globalPending
        /\ UNCHANGED vars
        /\ Tag("LocalFence", "InvalidParam", "none", "none", h, "none")
    \* CompleteConversion: NotFenced vs stale global epoch -> EpochMismatch
    \/ \E p \in Pages :
        /\ pageState[p] = "InTransition"
        /\ LastGlobalDone > 0 /\ LastGlobalDone <= convEpoch[p]
        /\ UNCHANGED vars
        /\ Tag("CompleteConversion", "EpochMismatch", "none", p, "none", "none")
    \/ \E p \in Pages :
        /\ pageState[p] /= "InTransition" \/ LastGlobalDone = 0
        /\ UNCHANGED vars
        /\ Tag("CompleteConversion", "NotFenced", "none", p, "none", "none")
    \* AddConfidential / AddShared / Invalidate / Validate / Remove refusals
    \/ \E p \in Pages, t \in Tvms :
        /\ tvmAlive[t] /\ tvmDestroying[t]
        /\ UNCHANGED vars
        /\ Tag("AddConfidential", "WrongState", t, p, "none", "none")
    \/ \E p \in Pages, t \in Tvms :
        /\ tvmAlive[t] /\ tvmDestroying[t]
        /\ UNCHANGED vars
        /\ Tag("AddShared", "WrongState", t, p, "none", "none")
    \/ \E p \in Pages, t \in Tvms :
        /\ tvmAlive[t] /\ tvmDestroying[t]
        /\ UNCHANGED vars
        /\ Tag("Invalidate", "WrongState", t, p, "none", "none")
    \/ \E p \in Pages, t \in Tvms :
        /\ tvmAlive[t] /\ tvmDestroying[t]
        /\ UNCHANGED vars
        /\ Tag("Remove", "WrongState", t, p, "none", "none")
    \/ \E h \in Harts, t \in Tvms :
        /\ tvmAlive[t] /\ (tvmDestroying[t] \/ tvmPending[t] /= {} \/ vcpuRunning[h] /= NoOwner)
        /\ UNCHANGED vars
        /\ Tag("RunVcpu", "WrongState", t, "none", h, "none")
    \/ \E p \in Pages, t \in Tvms :
        /\ tvmAlive[t] /\ ~tvmDestroying[t] /\ pageState[p] /= "ConfidentialUnassigned"
        /\ UNCHANGED vars
        /\ Tag("AddConfidential", "WrongState", t, p, "none", "none")
    \/ \E p \in Pages, t \in Tvms :
        /\ tvmAlive[t] /\ ~tvmDestroying[t]
        /\ pageState[p] = "Shared" /\ pageOwner[p] /= t
        /\ UNCHANGED vars
        /\ Tag("AddShared", "WrongOwner", t, p, "none", "none")
    \/ \E p \in Pages, t \in Tvms :
        /\ tvmAlive[t] /\ ~tvmDestroying[t]
        /\ pageState[p] /= "NonConfidential"
        /\ (pageState[p] /= "Shared" \/ pageOwner[p] = t)
        /\ UNCHANGED vars
        /\ Tag("AddShared", "WrongState", t, p, "none", "none")
    \/ \E p \in Pages, t \in Tvms :
        /\ tvmAlive[t] /\ ~tvmDestroying[t]
        /\ pageOwner[p] \in Tvms /\ pageOwner[p] /= t
        /\ UNCHANGED vars
        /\ Tag("Invalidate", "WrongOwner", t, p, "none", "none")
    \/ \E p \in Pages, t \in Tvms :
        /\ tvmAlive[t] /\ ~tvmDestroying[t]
        /\ (pageOwner[p] = NoOwner \/ (pageOwner[p] = t /\ pageState[p] \notin PresentStates))
        /\ UNCHANGED vars
        /\ Tag("Invalidate", "WrongState", t, p, "none", "none")
    \/ \E t \in Tvms :
        /\ tvmAlive[t] /\ tvmPending[t] /= {}
        /\ UNCHANGED vars
        /\ Tag("InitiateTvmFence", "AlreadyStarted", t, "none", "none", "none")
    \/ \E t \in Tvms :
        /\ ~tvmAlive[t]
        /\ UNCHANGED vars
        /\ Tag("InitiateTvmFence", "WrongState", t, "none", "none", "none")
    \/ \E h \in Harts, p \in Pages :
        /\ vcpuRunning[h] \in Tvms
        /\ pageOwner[p] \in Tvms /\ pageOwner[p] /= vcpuRunning[h]
        /\ UNCHANGED vars
        /\ Tag("GuestTouch", "WrongOwner", vcpuRunning[h], p, h, "none")
    \/ \E p \in Pages, t \in Tvms :
        /\ tvmAlive[t] /\ ~tvmDestroying[t]
        /\ pageOwner[p] \in Tvms /\ pageOwner[p] /= t
        /\ UNCHANGED vars
        /\ Tag("Validate", "WrongOwner", t, p, "none", "none")
    \/ \E p \in Pages, t \in Tvms :
        /\ tvmAlive[t] /\ ~tvmDestroying[t]
        /\ pageOwner[p] \in Tvms /\ pageOwner[p] /= t
        /\ UNCHANGED vars
        /\ Tag("Remove", "WrongOwner", t, p, "none", "none")
    \/ \E p \in Pages, t \in Tvms :
        /\ tvmAlive[t] /\ ~tvmDestroying[t]
        /\ pageOwner[p] = t /\ pageState[p] \in BlockedStates
        /\ LastTvmDone(t) = 0
        /\ UNCHANGED vars
        /\ Tag("Remove", "NotFenced", t, p, "none", "none")
    \/ \E p \in Pages, t \in Tvms :
        /\ tvmAlive[t] /\ ~tvmDestroying[t]
        /\ pageOwner[p] = t /\ pageState[p] \in BlockedStates
        /\ LastTvmDone(t) > 0 /\ LastTvmDone(t) <= invEpoch[p]
        /\ UNCHANGED vars
        /\ Tag("Remove", "EpochMismatch", t, p, "none", "none")
    \/ \E p \in Pages :
        /\ pageState[p] = "NonConfidential" /\ pageOwner[p] = NoOwner
        /\ UNCHANGED vars
        /\ Tag("Reclaim", "Ok", "none", p, "none", "none")
    \/ \E p \in Pages :
        /\ pageState[p] \notin {"ConfidentialUnassigned", "NonConfidential"}
        /\ UNCHANGED vars
        /\ Tag("Reclaim", "WrongState", "none", p, "none", "none")
    \/ \E p \in Pages :
        /\ pageState[p] \notin {"ConfidentialDirty", "ConfidentialUnassigned"}
        /\ UNCHANGED vars
        /\ Tag("Scrub", "WrongState", "none", p, "none", "none")
    \* Teardown refusals: BeginDestroy / ObserveStopped / CompleteDestroy
    \/ \E t \in Tvms :
        /\ ~tvmAlive[t] \/ tvmDestroying[t]
        /\ UNCHANGED vars
        /\ Tag("BeginDestroy", "WrongState", t, "none", "none", "none")
    \/ \E t \in Tvms :
        /\ tvmAlive[t] /\ tvmDestroying[t]
        /\ (stopObserved[t] \/ (\E h \in Harts : vcpuRunning[h] = t) \/ tvmPending[t] /= {})
        /\ UNCHANGED vars
        /\ Tag("ObserveStopped", "WrongState", t, "none", "none", "none")
    \/ \E t \in Tvms :
        /\ tvmAlive[t] /\ ~tvmDestroying[t]
        /\ UNCHANGED vars
        /\ Tag("CompleteDestroy", "WrongState", t, "none", "none", "none")
    \/ \E t \in Tvms :
        /\ tvmAlive[t] /\ tvmDestroying[t] /\ ~stopObserved[t]
        /\ UNCHANGED vars
        /\ Tag("CompleteDestroy", "WrongState", t, "none", "none", "none")
    \/ \E t \in Tvms :
        /\ tvmAlive[t] /\ tvmDestroying[t] /\ stopObserved[t]
        /\ (\A h \in Harts : vcpuRunning[h] /= t) /\ tvmPending[t] = {}
        /\ tvmGen[t] = 0
        /\ UNCHANGED vars
        /\ Tag("CompleteDestroy", "NotFenced", t, "none", "none", "none")
    \/ \E t \in Tvms :
        /\ tvmAlive[t] /\ tvmDestroying[t] /\ stopObserved[t]
        /\ (\A h \in Harts : vcpuRunning[h] /= t) /\ tvmPending[t] = {}
        /\ tvmGen[t] > 0 /\ tvmGen[t] <= stopEpoch[t]
        /\ UNCHANGED vars
        /\ Tag("CompleteDestroy", "EpochMismatch", t, "none", "none", "none")

TraceSpec == TraceInit /\ [][TraceNext]_allVars

\* Evaluated by TLC as an ACTION_CONSTRAINT in -simulate mode: fires once
\* per chosen transition, capturing the exact (pre-state, action, post-state).
PreSnapshot ==
    << pageState, pageOwner, convEpoch, convFenced, invEpoch,
       tvmAlive, tvmDestroying, stopObserved, stopEpoch,
       globalGen, globalPending, tvmGen, tvmPending, vcpuRunning, present,
       blocked, boundGpa >>

PostSnapshot ==
    << pageState', pageOwner', convEpoch', convFenced', invEpoch',
       tvmAlive', tvmDestroying', stopObserved', stopEpoch',
       globalGen', globalPending', tvmGen', tvmPending', vcpuRunning', present',
       blocked', boundGpa' >>

EmitTransition ==
    PrintT(<<"COSIM", lastAction', lastOutcome', lastActor', lastPage', lastHart', lastFlag',
            PreSnapshot, PostSnapshot>>)

=============================================================================
