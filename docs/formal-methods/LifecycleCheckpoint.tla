------------------------ MODULE LifecycleCheckpoint --------------------------
\* SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
\*
\* SPDX-License-Identifier: MIT OR Apache-2.0

EXTENDS Naturals, Sequences, FiniteSets

CONSTANTS EvidenceIds, Installers, None, RemoteEvidence, CheckCompletion, CheckActivation
ASSUME /\ EvidenceIds # {}
       /\ Installers # {}
       /\ RemoteEvidence \in EvidenceIds
       /\ CheckCompletion \in BOOLEAN
       /\ CheckActivation \in BOOLEAN

MaxRevision == Cardinality(EvidenceIds)
States == {"initial", "active", "suspended", "withdrawn"}
Transition == [id: EvidenceIds, state: States \ {"initial"}]
Range(s) == {s[i] : i \in DOMAIN s}
Used(history) == {ev.id : ev \in Range(history)}
IsPrefix(prefix, history) ==
    Len(prefix) <= Len(history) /\ \A i \in DOMAIN prefix : prefix[i] = history[i]

\* Each transition stands for the atomic lifecycle record and evidence pair.
\* These edges give the finite model changes of authority and a terminal state.
Lifecycle(history) == IF history = <<>> THEN "initial" ELSE history[Len(history)].state
PossibleNext(state) ==
    CASE state = "initial" -> {"active"}
      [] state = "active" -> {"suspended", "withdrawn"}
      [] state = "suspended" -> {"active", "withdrawn"}
      [] OTHER -> {}

VARIABLES active, published, catalog, installs, seen, reused

vars == <<active, published, catalog, installs, seen, reused>>

Init ==
    /\ active = <<>>
    /\ published = 0
    /\ catalog = {<<>>}
    /\ installs = [i \in Installers |-> None]
    /\ seen = <<>>
    /\ reused = FALSE

ActivationPending ==
    \E i \in Installers : installs[i] # None /\ installs[i].phase = "completed"

CanAppend(ev) ==
    /\ ev.state \in PossibleNext(Lifecycle(active))
    /\ ev.id \notin Used(active)
    /\ Len(active) < MaxRevision

Write(ev) ==
    /\ ~ActivationPending
    /\ CanAppend(ev)
    /\ active' = Append(active, ev)
    /\ reused' = (reused \/ ev.id \in Used(seen))
    /\ seen' = IF IsPrefix(seen, active) THEN active' ELSE seen
    /\ UNCHANGED <<published, catalog, installs>>

Publish ==
    /\ published < Len(active)
    /\ published' = published + 1
    /\ UNCHANGED <<active, catalog, installs, seen, reused>>

Export ==
    /\ LET baseline == SubSeq(active, 1, published) IN
        /\ baseline \notin catalog
        /\ catalog' = catalog \union {baseline}
    /\ UNCHANGED <<active, published, installs, seen, reused>>

\* An authenticated checkpoint can contain a successor not yet seen locally.
\* This permits another installer to advance the active history after the
\* older candidate has completed.
Receive ==
    /\ active = <<>>
    /\ LET remote == <<[id |-> RemoteEvidence, state |-> "active"]>> IN
        /\ remote \notin catalog
        /\ catalog' = catalog \union {remote}
    /\ UNCHANGED <<active, published, installs, seen, reused>>

Stage(i, checkpoint) ==
    /\ installs[i] = None
    /\ installs' = [installs EXCEPT ![i] = [phase |-> "staged",
        history |-> checkpoint, cut |-> Len(checkpoint)]]
    /\ UNCHANGED <<active, published, catalog, seen, reused>>

\* Unpublished local writes may be replayed onto a compatible baseline.
\* The separately authenticated retained tail can already be part of the
\* candidate history. This model uses checkpoints from one canonical history.
Rebased(candidate) ==
    IF IsPrefix(SubSeq(active, 1, published), candidate) /\ IsPrefix(candidate, active)
    THEN active
    ELSE candidate

Complete(i) ==
    /\ installs[i] # None
    /\ installs[i].phase = "staged"
    /\ LET candidate == Rebased(installs[i].history) IN
        /\ ~CheckCompletion \/ IsPrefix(active, candidate)
        /\ installs' = [installs EXCEPT ![i].phase = "completed",
                                      ![i].history = candidate]
    /\ UNCHANGED <<active, published, catalog, seen, reused>>

\* A different projection may win after completion. Check again against the
\* history selected inside the activation transaction.
Activate(i) ==
    /\ installs[i] # None
    /\ installs[i].phase = "completed"
    /\ LET candidate == installs[i].history IN
        /\ ~CheckActivation \/ IsPrefix(active, candidate)
        /\ IsPrefix(active, candidate) \/ IsPrefix(candidate, active)
        /\ active' = candidate
        /\ seen' = IF IsPrefix(seen, candidate) THEN candidate ELSE seen
        /\ published' = IF published > Len(candidate) THEN Len(candidate)
                         ELSE IF published < installs[i].cut THEN installs[i].cut
                         ELSE published
    /\ installs' = [installs EXCEPT ![i] = None]
    /\ UNCHANGED <<catalog, reused>>

Next ==
    \/ \E ev \in Transition : Write(ev)
    \/ Receive
    \/ Publish
    \/ Export
    \/ \E i \in Installers, c \in catalog : Stage(i, c)
    \/ \E i \in Installers : Complete(i) \/ Activate(i)

\* A crash or a rejected operation leaves the durable state unchanged.
Spec == Init /\ [][Next]_vars

TypeOK ==
    /\ active \in Seq(Transition)
    /\ seen \in Seq(Transition)
    /\ reused \in BOOLEAN
    /\ published \in 0..Len(active)
    /\ catalog \subseteq Seq(Transition)
    /\ installs \in [Installers ->
        [phase: {"staged", "completed"}, history: Seq(Transition), cut: 0..MaxRevision]
        \union {None}]

NoLifecycleRollback == IsPrefix(seen, active)
ConsumedEvidenceRetained == Used(seen) \subseteq Used(active)
NoEvidenceReuse == ~reused

=============================================================================
