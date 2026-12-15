-------------------------- MODULE FlowSubmission ---------------------------
\* SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
\* SPDX-License-Identifier: MIT OR Apache-2.0

EXTENDS Naturals

CONSTANTS CheckRevision, KeepReservationOnTimeout, PreserveUnknownDelivery, CheckDeadline

Workers == {"first", "retry"}
Deadline == 1
NoRead == [revision |-> 0, time |-> Deadline]

VARIABLES revision, time, observations, phase, disposition, permits, replies,
          reservations, submissions, expiredReservation

vars == <<revision, time, observations, phase, disposition, permits, replies,
          reservations, submissions, expiredReservation>>

Init ==
    /\ revision = 1
    /\ time = 0
    /\ observations = [worker \in Workers |-> NoRead]
    /\ phase = "ready"
    /\ disposition = "active"
    /\ permits = {}
    /\ replies = {}
    /\ reservations = 0
    /\ submissions = 0
    /\ expiredReservation = FALSE

Read(worker) ==
    /\ disposition = "active"
    /\ phase = "ready"
    /\ observations[worker] = NoRead
    /\ observations' = [observations EXCEPT ![worker] = [revision |-> revision, time |-> time]]
    /\ UNCHANGED <<revision, time, phase, disposition, permits, replies,
                   reservations, submissions, expiredReservation>>

Reserve(worker) ==
    /\ observations[worker] # NoRead
    /\ (~CheckRevision \/ observations[worker].revision = revision)
    /\ (~CheckDeadline \/ observations[worker].time < Deadline)
    /\ reservations < 2
    /\ observations' = [observations EXCEPT ![worker] = NoRead]
    /\ revision' = revision + 1
    /\ phase' = "reserved"
    /\ permits' = permits \cup {worker}
    /\ reservations' = reservations + 1
    /\ expiredReservation' = (expiredReservation \/ observations[worker].time >= Deadline)
    /\ UNCHANGED <<time, disposition, replies, submissions>>

Send(worker) ==
    /\ worker \in permits
    /\ permits' = permits \ {worker}
    /\ replies' = replies \cup {worker}
    /\ submissions' = submissions + 1
    /\ UNCHANGED <<revision, time, observations, phase, disposition,
                   reservations, expiredReservation>>

\* An interrupted worker loses its permission and any reply it could use.
\* The caller cannot tell whether the request reached the peer.
LoseWorker(worker) ==
    /\ worker \in permits \cup replies
    /\ permits' = permits \ {worker}
    /\ replies' = replies \ {worker}
    /\ observations' = [observations EXCEPT ![worker] = NoRead]
    /\ phase' = IF KeepReservationOnTimeout \/ disposition # "active"
                THEN phase ELSE "ready"
    /\ UNCHANGED <<revision, time, disposition, reservations, submissions, expiredReservation>>

Confirm(worker) ==
    /\ worker \in replies
    /\ disposition = "active"
    /\ phase = "reserved"
    /\ phase' = "confirmed"
    /\ revision' = revision + 1
    /\ replies' = replies \ {worker}
    /\ UNCHANGED <<time, observations, disposition, permits, reservations,
                   submissions, expiredReservation>>

Stop(reason) ==
    /\ disposition = "active"
    /\ (reason = "cancelled" \/ (reason = "expired" /\ time = Deadline))
    /\ disposition' = IF PreserveUnknownDelivery /\ phase # "ready"
                      THEN "unknown" ELSE reason
    /\ revision' = revision + 1
    /\ UNCHANGED <<time, observations, phase, permits, replies, reservations,
                   submissions, expiredReservation>>

Complete ==
    /\ disposition = "active"
    /\ phase = "confirmed"
    /\ disposition' = "completed"
    /\ revision' = revision + 1
    /\ UNCHANGED <<time, observations, phase, permits, replies, reservations,
                   submissions, expiredReservation>>

Tick ==
    /\ time < Deadline
    /\ time' = Deadline
    /\ UNCHANGED <<revision, observations, phase, disposition, permits,
                   replies, reservations, submissions, expiredReservation>>

Next ==
    \/ Tick \/ Stop("cancelled") \/ Stop("expired") \/ Complete
    \/ \E worker \in Workers:
        Read(worker) \/ Reserve(worker) \/ Send(worker) \/ LoseWorker(worker) \/ Confirm(worker)

Spec == Init /\ [][Next]_vars

TypeOK ==
    /\ revision \in 1..5
    /\ time \in 0..Deadline
    /\ observations \in [Workers -> [revision : 0..5, time : 0..Deadline]]
    /\ phase \in {"ready", "reserved", "confirmed"}
    /\ disposition \in {"active", "cancelled", "expired", "unknown", "completed"}
    /\ permits \subseteq Workers
    /\ replies \subseteq Workers
    /\ reservations \in 0..2
    /\ submissions \in 0..2
    /\ expiredReservation \in BOOLEAN

OneReservation == reservations <= 1
SubmissionRequiresReservation == submissions <= reservations
NoFalseCancellation ==
    disposition \in {"cancelled", "expired"} => reservations = 0
CompletionRequiresConfirmation ==
    disposition = "completed" => (phase = "confirmed" /\ submissions = 1)
DeadlineAuthorization == ~expiredReservation

=============================================================================
