------------------------- MODULE ExecutionFence ----------------------------
\* SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
\* SPDX-License-Identifier: MIT OR Apache-2.0

EXTENDS Naturals

CONSTANTS CheckGeneration, BlockRetirement, AuditBeforeEffect, CheckReplay, CheckCompletedAudit, RequireAuditOnRelease

Tokens == {"old-signing", "old-presentation", "destination"}
PresentationTokens == Tokens \ {"old-signing"}
Gen(token) == IF token = "destination" THEN 3 ELSE 1

VARIABLES generation, approved, ledger, held, audited, effects, outcomes, released, badExecution

vars == <<generation, approved, ledger, held, audited, effects, outcomes, released, badExecution>>

Init ==
    /\ generation = 1
    /\ approved = {}
    /\ ledger = [t \in Tokens |-> "unused"]
    /\ held = {}
    /\ audited = {}
    /\ effects = [t \in Tokens |-> 0]
    /\ outcomes = {}
    /\ released = {}
    /\ badExecution = {}

Approve(token) ==
    /\ token \notin approved
    /\ Gen(token) = generation
    /\ approved' = approved \cup {token}
    /\ UNCHANGED <<generation, ledger, held, audited, effects, outcomes, released, badExecution>>

Unresolved == {t \in Tokens : ledger[t] \in {"reserved", "executed"}}

\* Represents an ordinary intervening lifecycle revision or the cutover commit.
Advance(target) ==
    /\ generation < target
    /\ (~BlockRetirement \/ Unresolved = {})
    /\ generation' = target
    /\ UNCHANGED <<approved, ledger, held, audited, effects, outcomes, released, badExecution>>

Reserve(token) ==
    /\ token \in approved
    /\ (~CheckGeneration \/ Gen(token) = generation)
    /\ (ledger[token] = "unused" \/ (~CheckReplay /\ ledger[token] = "terminal"))
    /\ effects[token] < 2
    /\ ledger' = [ledger EXCEPT ![token] = "reserved"]
    /\ held' = held \cup {token}
    /\ audited' = IF AuditBeforeEffect THEN audited \cup {token} ELSE audited
    /\ UNCHANGED <<generation, approved, effects, outcomes, released, badExecution>>

Perform(token) ==
    /\ token \in held
    /\ ledger[token] = "reserved"
    /\ ledger' = [ledger EXCEPT ![token] = "executed"]
    /\ held' = held \ {token}
    /\ effects' = [effects EXCEPT ![token] = @ + 1]
    /\ badExecution' =
         IF Gen(token) = generation THEN badExecution ELSE badExecution \cup {token}
    /\ UNCHANGED <<generation, approved, audited, outcomes, released>>

\* Once no worker can start this effect, a trusted terminal observation
\* resolves it. This also permits reconciliation following a lost response.
Finish(token) ==
    /\ token \in Unresolved
    /\ token \notin held
    /\ (ledger[token] = "reserved" \/ token \notin PresentationTokens \/ token \in outcomes)
    /\ ledger' = [ledger EXCEPT ![token] = "terminal"]
    /\ UNCHANGED <<generation, approved, held, audited, effects, outcomes, released, badExecution>>

Crash ==
    /\ held # {}
    /\ held' = {}
    /\ UNCHANGED <<generation, approved, ledger, audited, effects, outcomes, released, badExecution>>

AppendOutcome(token) ==
    /\ token \in PresentationTokens
    /\ (ledger[token] = "executed" \/ (~CheckCompletedAudit /\ ledger[token] = "terminal"))
    /\ token \notin outcomes
    /\ outcomes' = outcomes \cup {token}
    /\ UNCHANGED <<generation, approved, ledger, held, audited, effects, released, badExecution>>

ReleaseResult(token) ==
    /\ token \in PresentationTokens
    /\ ledger[token] \in {"executed", "terminal"}
    /\ effects[token] > 0
    /\ (~RequireAuditOnRelease \/ (ledger[token] = "terminal" /\ token \in outcomes))
    /\ token \notin released
    /\ released' = released \cup {token}
    /\ UNCHANGED <<generation, approved, ledger, held, audited, effects, outcomes, badExecution>>

Next ==
    \/ Advance(2) \/ Advance(3) \/ Crash
    \/ \E token \in Tokens:
         Approve(token) \/ Reserve(token) \/ Perform(token) \/ Finish(token) \/ AppendOutcome(token) \/ ReleaseResult(token)

Spec == Init /\ [][Next]_vars

TypeOK ==
    /\ generation \in 1..3
    /\ approved \subseteq Tokens
    /\ ledger \in [Tokens -> {"unused", "reserved", "executed", "terminal"}]
    /\ held \subseteq Tokens
    /\ audited \subseteq Tokens
    /\ effects \in [Tokens -> 0..2]
    /\ outcomes \subseteq Tokens
    /\ released \subseteq PresentationTokens
    /\ badExecution \subseteq Tokens

ExecutionUsesCurrentGeneration == badExecution = {}
AuthorizationDurableBeforeEffect == \A token \in Tokens: effects[token] # 0 => token \in audited
CompletedAuditRequiresExecution == \A token \in outcomes: effects[token] > 0
ReleasedResultHasDurableAudit == released \subseteq outcomes
SingleUse == \A token \in Tokens: effects[token] <= 1

=============================================================================
