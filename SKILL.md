-----

## name: tla-offensive
description: “Use TLA+ and TLC model checker to model target systems and find attack paths by inverting security invariants. Use when analyzing auth flows, session logic, protocol state machines, API ownership checks, race conditions, or any stateful system for logic vulnerabilities. Trigger phrases: ‘model this’, ‘find attack path’, ‘check this logic’, ‘can this be violated’, ‘state machine analysis’, ‘TLA+ this’. Produces runnable TLA+ specs and interprets TLC counterexamples as concrete attack chains.”

# TLA+ Offensive Security Skill

Use TLC to exhaustively search for invariant violations in target system models.
TLC finds the *shortest path* to a broken invariant – that path is the attack chain.

## Core Concept

Defenders write invariants to prove systems are correct.
Attackers write invariants that *should* hold – then TLC finds the counterexample.

The counterexample IS the bug. The state trace IS the PoC skeleton.

## TLC Setup

tla2tools.jar is at `/home/claude/tla2tools.jar`
Run with:

```bash
java -cp /home/claude/tla2tools.jar tlc2.TLC <spec.tla> -config <spec.cfg> -nowarning 2>&1 | grep -v "JAVA_TOOL_OPTIONS\|proxy"
```

If jar is missing:

```bash
wget -q https://github.com/tlaplus/tlaplus/releases/download/v1.8.0/tla2tools.jar -O /home/claude/tla2tools.jar
```

## Workflow

### 1. Extract the State Machine

From the target description, identify:

- **Actors**: who interacts with the system (user, attacker, admin, service)
- **State variables**: what changes (session ownership, auth status, resource state)
- **Transitions**: what actions are possible (create, read, update, delete, assign)
- **Implicit assumptions**: what the developer assumed but never enforced (“only the owner can…”)

### 2. Write the TLA+ Spec

Structure:

```
---- MODULE <name> ----
EXTENDS Integers, FiniteSets, Sequences

CONSTANTS Users, Resources  \* finite sets for model checking

VARIABLES <state vars>

\* Type invariant (keep state space bounded)
TypeOK == ...

\* Initial state
Init == ...

\* Actions (one per meaningful transition)
ActionName == <preconditions> /\ <state changes>

\* Next state: any action can fire
Next == ActionName1 \/ ActionName2 \/ ...

\* THE SECURITY INVARIANT -- what should ALWAYS be true
SecurityInv == <what should never be violated>

Spec == Init /\ [][Next]_<<vars>>
====
```

### 3. Write the Config

```
INIT Init
NEXT Next
INVARIANT TypeOK
INVARIANT SecurityInv
CONSTANT Users = {u1, u2, attacker}
CONSTANT Resources = {r1, r2}
```

### 4. Run TLC

```bash
java -cp /home/claude/tla2tools.jar tlc2.TLC /tmp/<name>.tla -config /tmp/<name>.cfg -nowarning 2>&1 | grep -v "JAVA_TOOL_OPTIONS\|proxy"
```

### 5. Interpret Output

**If invariant violated:**

```
Error: Invariant SecurityInv is violated.
State 1: <Initial predicate>
  ...
State N: <ActionName ...>
  ...
```

Each state transition = one attacker action. Read the trace as:

- “As an attacker I would: [step 1] -> [step 2] -> [step N] -> achieve [violated invariant]”

**If no violation found:**

- Invariant holds for the modeled state space
- Consider: did you model all actions? Did attacker have full capabilities?
- Expand attacker action set and re-run

## Modeling Patterns for Common Vuln Classes

### Ownership / Authorization Bypass (IDOR, privilege escalation)

```tla
SecurityInv == \A r \in Resources, u \in Users :
  Modifies(u, r) => owner[r] = u
```

### Session / State Confusion

```tla
SecurityInv == \A s \in ActiveSessions, u \in Users :
  PrivilegedAction(u, s) => (sessions[s].authed /\ sessions[s].user = u)
```

### Race Condition / TOCTOU

```tla
\* Model two concurrent actors, TLC explores ALL interleavings
Next == UserAction \/ AttackerAction

SecurityInv == \A r \in Resources :
  ~(Checked(r) /\ ~StillValid(r) /\ ActedOn(r))
```

### Protocol Step Ordering

```tla
\* Can you reach privileged state without going through auth?
SecurityInv == phase = "privileged" => ReachedViaValidPath
```

## Keeping State Space Bounded

Always:

- Use small finite CONSTANTS (2-3 users, 2-3 resources)
- Bound counters: `x \in 0..MAX_VAL`
- Use sets not sequences where order doesn’t matter
- Start minimal, expand only if needed

## Output Format

```
INVARIANT: <what was supposed to hold>
VIOLATED: yes/no

ATTACK CHAIN:
State 1: [initial conditions]
State 2: Attacker calls [action] with [params]
State 3: System transitions to [state]
...
State N: [invariant condition broken]

IMPACT: As an attacker I could [concrete impact]

TLA+ SPEC: [path to spec file]
```

## Real Example

### CVE-2026-28230 (OCPP session ownership)

```tla
SecurityInv == \A s \in Sessions, c \in Chargers :
  terminated_by[s] # "-" => terminated_by[s] = session_owner[s]
```

TLC finds: attacker charger terminates sessions it does not own because ownership is never checked in the Terminate action.

-----

© 2026 Bountyy Oy. All rights reserved.
