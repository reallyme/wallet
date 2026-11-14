------------------------- MODULE LifecycleStorage --------------------------
\* SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
\*
\* SPDX-License-Identifier: MIT OR Apache-2.0

EXTENDS Naturals, FiniteSets, Sequences

CONSTANTS Writers, EvidenceIds, Empty
ASSUME Writers # {} /\ EvidenceIds # {} /\ Empty \notin EvidenceIds

\* Revisions are abstract generation numbers for one existing Wallet Unit.
\* The concrete provider may skip numbers. Each must designate a unique head.
MaxRevision == Cardinality(EvidenceIds)
Revisions == 0..MaxRevision
Evidence == [id: EvidenceIds, writer: Writers, predecessor: Revisions]
Records == [revision: Revisions, lastEvidence: Evidence \union {Empty}]
Attempts == [phase: {"read", "recordStaged", "ready", "committed"},
             evidence: Evidence]

VARIABLES record, evidenceRows, attempts, commits, acknowledged

vars == <<record, evidenceRows, attempts, commits, acknowledged>>

Init ==
    /\ record = [revision |-> 0, lastEvidence |-> Empty]
    /\ evidenceRows = [id \in EvidenceIds |-> Empty]
    /\ attempts = [w \in Writers |-> Empty]
    /\ commits = <<>>
    /\ acknowledged = {}

Begin(w, id) ==
    /\ attempts[w] = Empty
    /\ attempts' = [attempts EXCEPT ![w] =
        [phase |-> "read",
         evidence |-> [id |-> id, writer |-> w, predecessor |-> record.revision]]]
    /\ UNCHANGED <<record, evidenceRows, commits, acknowledged>>

\* The record and evidence can be staged separately inside an attempt.
\* Transactions stage privately. Readers see only the committed record and
\* evidence rows. More than one writer can observe the same predecessor.
StageRecord(w) ==
    /\ attempts[w] # Empty
    /\ attempts[w].phase = "read"
    /\ attempts' = [attempts EXCEPT ![w].phase = "recordStaged"]
    /\ UNCHANGED <<record, evidenceRows, commits, acknowledged>>

StageEvidence(w) ==
    /\ attempts[w] # Empty
    /\ attempts[w].phase = "recordStaged"
    /\ attempts' = [attempts EXCEPT ![w].phase = "ready"]
    /\ UNCHANGED <<record, evidenceRows, commits, acknowledged>>

\* Compare the observed revision and check evidence uniqueness at the
\* transaction's commit point. Neither predicate uses the staged snapshot.
Commit(w) ==
    /\ attempts[w] # Empty
    /\ attempts[w].phase = "ready"
    /\ LET ev == attempts[w].evidence IN
        /\ ev.predecessor = record.revision
        /\ evidenceRows[ev.id] = Empty
        /\ record.revision < MaxRevision
        /\ record' = [revision |-> record.revision + 1, lastEvidence |-> ev]
        /\ evidenceRows' = [evidenceRows EXCEPT ![ev.id] = ev]
        /\ commits' = Append(commits, ev)
    /\ attempts' = [attempts EXCEPT ![w].phase = "committed"]
    /\ UNCHANGED acknowledged

Discard(w) ==
    /\ attempts' = [attempts EXCEPT ![w] = Empty]
    /\ UNCHANGED <<record, evidenceRows, commits, acknowledged>>

RejectStale(w) ==
    /\ attempts[w] # Empty
    /\ attempts[w].phase = "ready"
    /\ attempts[w].evidence.predecessor # record.revision
    /\ Discard(w)

RejectDuplicate(w) ==
    /\ attempts[w] # Empty
    /\ attempts[w].phase = "ready"
    /\ attempts[w].evidence.predecessor = record.revision
    /\ evidenceRows[attempts[w].evidence.id] # Empty
    /\ Discard(w)

\* A failed write abandons a staged record. A crash can also lose a
\* committed acknowledgement. The restarted writer begins afresh.
Abort(w) ==
    /\ attempts[w] # Empty
    /\ attempts[w].phase \in {"recordStaged", "ready"}
    /\ Discard(w)

CrashAndRestart(w) ==
    /\ attempts[w] # Empty
    /\ Discard(w)

Acknowledge(w) ==
    /\ attempts[w] # Empty
    /\ attempts[w].phase = "committed"
    /\ acknowledged' = acknowledged \union {attempts[w].evidence}
    /\ attempts' = [attempts EXCEPT ![w] = Empty]
    /\ UNCHANGED <<record, evidenceRows, commits>>

Next ==
    \/ \E w \in Writers, id \in EvidenceIds : Begin(w, id)
    \/ \E w \in Writers :
        StageRecord(w) \/ StageEvidence(w) \/ Commit(w) \/ RejectStale(w)
        \/ RejectDuplicate(w) \/ Abort(w) \/ CrashAndRestart(w) \/ Acknowledge(w)

Spec == Init /\ [][Next]_vars

TypeOK ==
    /\ record \in Records
    /\ evidenceRows \in [EvidenceIds -> Evidence \union {Empty}]
    /\ attempts \in [Writers -> Attempts \union {Empty}]
    /\ commits \in Seq(Evidence)
    /\ acknowledged \subseteq Evidence

OneCommitPerRevision ==
    /\ record.revision = Len(commits)
    /\ \A i \in DOMAIN commits : commits[i].predecessor = i - 1

NoDuplicateEvidence ==
    \A i, j \in DOMAIN commits : commits[i].id = commits[j].id => i = j

Range(s) == {s[i] : i \in DOMAIN s}

AtomicRecordAndEvidence ==
    /\ record.lastEvidence = IF commits = <<>> THEN Empty ELSE commits[Len(commits)]
    /\ \A ev \in Range(commits) : evidenceRows[ev.id] = ev
    /\ \A id \in EvidenceIds :
        evidenceRows[id] # Empty => evidenceRows[id].id = id /\ evidenceRows[id] \in Range(commits)

OnlyCommittedAcknowledged == acknowledged \subseteq Range(commits)

DurableWritesPreserved ==
    /\ record.revision' >= record.revision
    /\ record.revision' = record.revision => record' = record
    /\ \A id \in EvidenceIds : evidenceRows[id] # Empty => evidenceRows'[id] = evidenceRows[id]
    /\ acknowledged \subseteq acknowledged'

Durability == [][DurableWritesPreserved]_vars

=============================================================================
