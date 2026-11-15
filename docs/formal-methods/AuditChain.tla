--------------------------- MODULE AuditChain ------------------------------
\* SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
\* SPDX-License-Identifier: MIT OR Apache-2.0

EXTENDS Naturals, Sequences

CONSTANTS CheckLinks, CheckTrustedHead

VARIABLES supplied, accepted

vars == <<supplied, accepted>>

Genesis == "zero"
A == [id |-> "a", seq |-> 1, previous |-> Genesis, hash |-> "hash-a"]
B == [id |-> "b", seq |-> 2, previous |-> A.hash, hash |-> "hash-b"]
Fork == [id |-> "c", seq |-> 1, previous |-> Genesis, hash |-> "hash-c"]
ForkTail == [id |-> "d", seq |-> 2, previous |-> Fork.hash, hash |-> "hash-d"]
AlteredA == [id |-> "altered", seq |-> 1, previous |-> Genesis, hash |-> A.hash]

\* Each hash stands for the digest of the complete canonical record.
\* AlteredA carries the original hash and fails record authentication.
Authentic(entry) == entry \in {A, B, Fork, ForkTail}
TrustedChain == <<A, B>>
TrustedHead == <<B.seq, B.hash>>
Candidates == {<<>>, <<A>>, TrustedChain, <<B, A>>, <<Fork, B>>,
               <<Fork, ForkTail>>, <<AlteredA, B>>, <<A, A>>}

Init == supplied = <<>> /\ accepted = FALSE

Offer ==
    /\ ~accepted
    /\ supplied' \in Candidates
    /\ UNCHANGED accepted

LogEnd(chain) ==
    IF Len(chain) = 0 THEN <<0, Genesis>>
    ELSE <<chain[Len(chain)].seq, chain[Len(chain)].hash>>

Linked(chain) ==
    /\ \A i \in 1..Len(chain):
         /\ Authentic(chain[i])
         /\ chain[i].seq = i
         /\ chain[i].previous = (IF i = 1 THEN Genesis ELSE chain[i - 1].hash)
    /\ \A i, j \in 1..Len(chain): i # j => chain[i].id # chain[j].id

Verify ==
    /\ ~accepted
    /\ (~CheckLinks \/ Linked(supplied))
    /\ (~CheckTrustedHead \/ LogEnd(supplied) = TrustedHead)
    /\ accepted' = TRUE
    /\ UNCHANGED supplied

Spec == Init /\ [][Offer \/ Verify]_vars

OnlyAnchoredChainAccepted == accepted => supplied = TrustedChain

=============================================================================
