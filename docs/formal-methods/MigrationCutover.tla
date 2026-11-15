------------------------- MODULE MigrationCutover --------------------------
\* SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
\* SPDX-License-Identifier: MIT OR Apache-2.0

EXTENDS Naturals, FiniteSets

CONSTANTS AtomicCutover, GuardDestination, CheckRevisions, CheckBinding

VARIABLES source, destination, sourceRevision, draftRevision, draftBinding,
          rowsPrepared, durableRows, committedRevision, committedBinding,
          acknowledged

vars == <<source, destination, sourceRevision, draftRevision, draftBinding,
          rowsPrepared, durableRows, committedRevision, committedBinding, acknowledged>>

NoDraft == "none"
SourceStates == {"active", "suspended", "withdrawing", "withdrawal-failed", "withdrawn"}
DestinationStates == {"fresh", "reserved", "active", "deleted"}
Rows == {"source", "withdrawal-evidence", "destination", "activation-evidence"}
Bindings == {"match", "substitution"}
MaxSourceRevision == 2
NoRevision == MaxSourceRevision + 1
WritesPerCutover == Cardinality(Rows)

Init ==
    /\ source = "active"
    /\ destination = "fresh"
    /\ sourceRevision = 0
    /\ draftRevision = NoRevision
    /\ draftBinding = NoDraft
    /\ rowsPrepared = 0
    /\ durableRows = {}
    /\ committedRevision = NoRevision
    /\ committedBinding = NoDraft
    /\ acknowledged = FALSE

ReserveDestination ==
    /\ destination = "fresh"
    /\ destination' = "reserved"
    /\ UNCHANGED <<source, sourceRevision, draftRevision, draftBinding, rowsPrepared,
                  durableRows, committedRevision, committedBinding, acknowledged>>

UpdateActiveSource ==
    /\ source \in {"active", "suspended"}
    /\ sourceRevision < MaxSourceRevision
    /\ sourceRevision' = sourceRevision + 1
    /\ source' = IF source = "active" THEN "suspended" ELSE "active"
    /\ UNCHANGED <<destination, draftRevision, draftBinding, rowsPrepared,
                  durableRows, committedRevision, committedBinding, acknowledged>>

Prepare(binding) ==
    /\ source = "active"
    /\ destination = "reserved"
    /\ draftRevision = NoRevision
    /\ draftRevision' = sourceRevision
    /\ draftBinding' = binding
    /\ UNCHANGED <<source, destination, sourceRevision, rowsPrepared,
                  durableRows, committedRevision, committedBinding, acknowledged>>

CurrentRequest ==
    /\ source = "active"
    /\ destination = "reserved"
    /\ (~CheckRevisions \/ draftRevision = sourceRevision)
    /\ (~CheckBinding \/ draftBinding = "match")

WriteNext ==
    /\ draftRevision # NoRevision
    /\ CurrentRequest
    /\ rowsPrepared < WritesPerCutover
    /\ rowsPrepared' = rowsPrepared + 1
    /\ UNCHANGED <<source, destination, sourceRevision, draftRevision, draftBinding,
                  durableRows, committedRevision, committedBinding, acknowledged>>

\* The four writes and their outbox captures become visible at the same commit.
Commit ==
    /\ CurrentRequest
    /\ rowsPrepared = WritesPerCutover
    /\ source' = "withdrawing"
    /\ destination' = "active"
    /\ durableRows' = Rows
    /\ committedRevision' = draftRevision
    /\ committedBinding' = draftBinding
    /\ draftRevision' = NoRevision
    /\ draftBinding' = NoDraft
    /\ rowsPrepared' = 0
    /\ UNCHANGED <<sourceRevision, acknowledged>>

\* This control exposes the first write with the real provider's write order.
ExposeUncommittedSource ==
    /\ ~AtomicCutover
    /\ rowsPrepared = 1
    /\ durableRows = {}
    /\ durableRows' = {"source"}
    /\ source' = "withdrawing"
    /\ UNCHANGED <<destination, sourceRevision, draftRevision, draftBinding,
                  rowsPrepared, committedRevision, committedBinding, acknowledged>>

DirectCompletion ==
    /\ ~GuardDestination
    /\ destination = "reserved"
    /\ destination' = "active"
    /\ UNCHANGED <<source, sourceRevision, draftRevision, draftBinding, rowsPrepared,
                  durableRows, committedRevision, committedBinding, acknowledged>>

AbandonDestination ==
    /\ destination = "reserved"
    /\ destination' = "deleted"
    /\ UNCHANGED <<source, sourceRevision, draftRevision, draftBinding, rowsPrepared,
                  durableRows, committedRevision, committedBinding, acknowledged>>

\* A failed withdrawal can only resume withdrawal or remain terminal.
AdvanceWithdrawal ==
    /\ source \in {"withdrawing", "withdrawal-failed"}
    /\ IF source = "withdrawing"
            THEN source' \in {"withdrawal-failed", "withdrawn"}
            ELSE source' = "withdrawing"
    /\ UNCHANGED <<destination, sourceRevision, draftRevision, draftBinding, rowsPrepared,
                  durableRows, committedRevision, committedBinding, acknowledged>>

CrashOrReject ==
    /\ (draftRevision # NoRevision \/ acknowledged)
    /\ draftRevision' = NoRevision
    /\ draftBinding' = NoDraft
    /\ rowsPrepared' = 0
    /\ acknowledged' = FALSE
    /\ UNCHANGED <<source, destination, sourceRevision, durableRows,
                  committedRevision, committedBinding>>

RetryCommitted ==
    /\ durableRows = Rows
    /\ source = "withdrawing"
    /\ destination = "active"
    /\ ~acknowledged
    /\ acknowledged' = TRUE
    /\ UNCHANGED <<source, destination, sourceRevision, draftRevision, draftBinding,
                  rowsPrepared, durableRows, committedRevision, committedBinding>>

Next ==
    \/ ReserveDestination \/ UpdateActiveSource \/ AbandonDestination
    \/ Prepare("match") \/ Prepare("substitution") \/ WriteNext \/ Commit
    \/ ExposeUncommittedSource \/ DirectCompletion \/ AdvanceWithdrawal
    \/ CrashOrReject \/ RetryCommitted

Spec == Init /\ [][Next]_vars

TypeOK ==
    /\ source \in SourceStates
    /\ destination \in DestinationStates
    /\ sourceRevision \in 0..MaxSourceRevision
    /\ draftRevision \in 0..NoRevision
    /\ draftBinding \in Bindings \cup {NoDraft}
    /\ rowsPrepared \in 0..WritesPerCutover
    /\ durableRows \subseteq Rows
    /\ committedRevision \in 0..NoRevision
    /\ committedBinding \in Bindings \cup {NoDraft}
    /\ acknowledged \in BOOLEAN

ExclusiveAuthority == ~(source = "active" /\ destination = "active")
NoPartialCommit == durableRows \in {{}, Rows}
DestinationRequiresCommit == destination = "active" => durableRows = Rows
CommitUsesBoundEvidence == durableRows = Rows => committedBinding = "match"
CommitUsesCurrentRevision == durableRows = Rows => committedRevision = sourceRevision
CommittedSourceCannotReactivate ==
    durableRows = Rows => source \in {"withdrawing", "withdrawal-failed", "withdrawn"}

=============================================================================
