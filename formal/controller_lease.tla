---- MODULE controller_lease ----
EXTENDS Integers, FiniteSets

CONSTANTS
  Holders,
  Targets,
  MaxCounter,
  MaxTime

VARIABLES
  holder,   \* [Targets -> Holders \union {"none"}]
  counter,  \* [Targets -> 0..MaxCounter]
  revoked,  \* subset of Holders
  now

vars == <<holder, counter, revoked, now>>

TypeOK ==
  /\ holder \in [Targets -> Holders \union {"none"}]
  /\ counter \in [Targets -> 0..MaxCounter]
  /\ revoked \subseteq Holders
  /\ now \in 0..MaxTime

Init ==
  /\ holder = [t \in Targets |-> "none"]
  /\ counter = [t \in Targets |-> 0]
  /\ revoked = {}
  /\ now = 0

Tick ==
  /\ now < MaxTime
  /\ now' = now + 1
  /\ UNCHANGED <<holder, counter, revoked>>

\* Handoff: new holder receives narrower rights and a strictly greater counter.
Handoff(t, h) ==
  /\ t \in Targets
  /\ h \in Holders
  /\ h \notin revoked
  /\ counter[t] < MaxCounter
  /\ holder' = [holder EXCEPT ![t] = h]
  /\ counter' = [counter EXCEPT ![t] = counter[t] + 1]
  /\ UNCHANGED <<revoked, now>>

\* Revocation: revoked holder released; counter unchanged.
Revoke(h) ==
  /\ h \in Holders
  /\ revoked' = revoked \union {h}
  /\ holder' = [t \in Targets |-> IF holder[t] = h THEN "none" ELSE holder[t]]
  /\ UNCHANGED <<counter, now>>

Next ==
  \/ Tick
  \/ \E t \in Targets, h \in Holders : Handoff(t, h)
  \/ \E h \in Holders : Revoke(h)

Spec == Init /\ [][Next]_vars /\ WF_vars(Tick)

\* Safety: at most one accepted controller per device (single holder value).
SafetyExclusive == \A t \in Targets : holder[t] \in Holders \union {"none"}

\* Revoked holder is never accepted.
SafetyNoRevokedHolder == \A t \in Targets : holder[t] /= "none" => holder[t] \notin revoked

\* Counters never decrease (temporal).
CounterNonDecreasing == [][\A t \in Targets : counter'[t] >= counter[t]]_counter

THEOREM Spec => []SafetyExclusive
THEOREM Spec => []SafetyNoRevokedHolder

====
