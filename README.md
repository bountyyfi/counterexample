# counterexample

> Formal methods for offensive security. Model the target. Break the invariant. Get the attack chain.

-----

## What is this?

Defenders use TLA+ to prove systems are correct.

This tool inverts that.

You describe how a system works. `counterexample` models it as a TLA+ state machine, defines the security invariant the developer assumed would always hold, and runs TLC to find a violation.

The violation is the bug. The state trace is the attack chain.

## How it works

```
Target description
       |
       v
  TLA+ spec + invariant
       |
       v
    TLC runs
       |
       v
  Counterexample found
       |
       v
  Attack chain output
```

TLC exhaustively searches every possible state. If the invariant can be broken, it finds the shortest path. That path maps directly to attacker actions.

## Example

**Input:** OCPP EV charging backend. Each charger manages its own sessions. Sessions can be terminated via `RemoteStopTransaction`.

**Invariant modeled:** A charger can only terminate sessions it owns.

**TLC output:**

```
Error: Invariant SecurityInv is violated.

State 1: session s1 owned by charger c1, active
State 2: AnyTerminate(c2, s1) -- charger c2 terminates c1's session
```

**Result:** CVE-2026-28230. Any authenticated charger can terminate other chargers’ active sessions. No ownership check in the Terminate action.

## Why TLA+

Most logic bugs aren’t found because testers don’t explore the full state space. They test the happy path. They miss the two-step race. They miss the action that fires without its precondition being checked.

TLC doesn’t miss anything. It runs breadth-first over every reachable state. If a path to a broken invariant exists, TLC finds it.

This works best on:

- Authorization and ownership checks (IDOR, privilege escalation)
- Session lifecycle and state confusion
- Protocol step ordering (can you skip authentication?)
- Race conditions and TOCTOU
- Multi-actor interactions (what can attacker do that user can’t?)

## Requirements

- Java 11+
- `tla2tools.jar` (downloaded automatically on first run)

## Status

Early research tool. Not production tooling.

-----

Built by [Bountyy Oy](https://bountyy.fi)

© 2026 Bountyy Oy. All rights reserved.
