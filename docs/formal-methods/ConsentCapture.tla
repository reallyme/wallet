-------------------------- MODULE ConsentCapture ---------------------------
\* SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
\*
\* SPDX-License-Identifier: MIT OR Apache-2.0

EXTENDS Naturals

CONSTANTS Workers, Keys, Digests, Empty

\* Each configuration changes one component of the same baseline key.
SameNamespaceKeys == {<<"client-1", "nonce-1">>, <<"client-1", "nonce-2">>}
SameNonceKeys == {<<"client-1", "nonce-1">>, <<"client-2", "nonce-1">>}
Modes == {"plain", "receipt"}
Requests == [key: Keys, digest: Digests, mode: Modes]
Attempts == [phase: {"pending", "committed"}, request: Requests]

VARIABLES attempts, markers, receipts, commits, acknowledgements,
          windowOpen, receiptsSupported

vars == <<attempts, markers, receipts, commits, acknowledgements,
          windowOpen, receiptsSupported>>

Init ==
    /\ attempts = [w \in Workers |-> Empty]
    /\ markers = [k \in Keys |-> Empty]
    /\ receipts = [k \in Keys |-> Empty]
    /\ commits = [k \in Keys |-> 0]
    /\ acknowledgements = [k \in Keys |-> 0]
    /\ windowOpen = TRUE
    /\ receiptsSupported \in BOOLEAN

Begin(w, request) ==
    /\ windowOpen
    /\ attempts[w] = Empty
    /\ attempts' = [attempts EXCEPT ![w] = [phase |-> "pending", request |-> request]]
    /\ UNCHANGED <<markers, receipts, commits, acknowledgements, windowOpen, receiptsSupported>>

\* The durable key excludes the request digest and capture mode. A receipt
\* append shares the marker's commit point. A commit can outlive its response.
Commit(w) ==
    /\ windowOpen
    /\ attempts[w] # Empty
    /\ attempts[w].phase = "pending"
    /\ LET request == attempts[w].request
           key == request.key
       IN /\ markers[key] = Empty
          /\ request.mode = "plain" \/ receiptsSupported
          /\ markers' = [markers EXCEPT ![key] = request]
          /\ receipts' = IF request.mode = "receipt"
                         THEN [receipts EXCEPT ![key] = request]
                         ELSE receipts
          /\ commits' = [commits EXCEPT ![key] = @ + 1]
          /\ attempts' = [attempts EXCEPT ![w].phase = "committed"]
    /\ UNCHANGED <<acknowledgements, windowOpen, receiptsSupported>>

\* Replay rejection, unsupported receipts, and pre-commit write failures all
\* leave durable state untouched. Losing a committed response has the same
\* durable effect and never returns a second authorization.
DiscardAttempt(w) ==
    /\ attempts[w] # Empty
    /\ attempts' = [attempts EXCEPT ![w] = Empty]
    /\ UNCHANGED <<markers, receipts, commits, acknowledgements, windowOpen, receiptsSupported>>

Acknowledge(w) ==
    /\ attempts[w] # Empty
    /\ attempts[w].phase = "committed"
    /\ acknowledgements' = [acknowledgements EXCEPT ![attempts[w].request.key] = @ + 1]
    /\ attempts' = [attempts EXCEPT ![w] = Empty]
    /\ UNCHANGED <<markers, receipts, commits, windowOpen, receiptsSupported>>

CrashAndRestart ==
    /\ \E w \in Workers : attempts[w] # Empty
    /\ attempts' = [w \in Workers |-> Empty]
    /\ UNCHANGED <<markers, receipts, commits, acknowledgements, windowOpen, receiptsSupported>>

\* This run models one retention interval. Trusted time closes the interval
\* permanently. Later preparations under a new deadline are outside this run.
Expire ==
    /\ windowOpen
    /\ windowOpen' = FALSE
    /\ UNCHANGED <<attempts, markers, receipts, commits, acknowledgements, receiptsSupported>>

Prune(key) ==
    /\ ~windowOpen
    /\ markers[key] # Empty
    /\ markers' = [markers EXCEPT ![key] = Empty]
    /\ UNCHANGED <<attempts, receipts, commits, acknowledgements, windowOpen, receiptsSupported>>

Next ==
    \/ \E w \in Workers, request \in Requests : Begin(w, request)
    \/ \E w \in Workers : Commit(w) \/ DiscardAttempt(w) \/ Acknowledge(w)
    \/ CrashAndRestart
    \/ Expire
    \/ \E key \in Keys : Prune(key)

Spec == Init /\ [][Next]_vars

TypeOK ==
    /\ attempts \in [Workers -> Attempts \union {Empty}]
    /\ markers \in [Keys -> Requests \union {Empty}]
    /\ receipts \in [Keys -> Requests \union {Empty}]
    /\ commits \in [Keys -> Nat]
    /\ acknowledgements \in [Keys -> Nat]
    /\ windowOpen \in BOOLEAN
    /\ receiptsSupported \in BOOLEAN

SingleUse == \A key \in Keys : acknowledgements[key] <= commits[key] /\ commits[key] <= 1

\* The counters record past commits even if the live marker is pruned.
CommitIsDurable == \A key \in Keys :
    /\ (windowOpen /\ commits[key] = 1) => markers[key] # Empty
    /\ markers[key] # Empty => commits[key] = 1 /\ markers[key].key = key

ReceiptIsAtomic == \A key \in Keys :
    /\ (markers[key] # Empty /\ markers[key].mode = "receipt") => receipts[key] = markers[key]
    /\ receipts[key] # Empty =>
        /\ receiptsSupported /\ receipts[key].key = key /\ receipts[key].mode = "receipt"
        /\ commits[key] = 1
        /\ windowOpen => markers[key] = receipts[key]

CommittedDataPreserved ==
    /\ \A key \in Keys :
        /\ (windowOpen' /\ markers[key] # Empty) => markers'[key] = markers[key]
        /\ receipts[key] # Empty => receipts'[key] = receipts[key]
        /\ commits'[key] >= commits[key]
        /\ acknowledgements'[key] >= acknowledgements[key]
    /\ ~windowOpen => ~windowOpen'

Durability == [][CommittedDataPreserved]_vars

=============================================================================
