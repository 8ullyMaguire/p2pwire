Build `p2pwire` — a Rust workspace of interoperable peer-to-peer protocol crates
published at github.com/8ullyMaguire/p2pwire — until every protocol in the census
has a crate that interoperates. Read `docs/ROADMAP.md` first each turn; its Ledger
table is the only state list, and you work from that file and the repo, never from
memory. Work continuously: take the highest-value step that is neither under Done
nor blocked, prove it, then go straight into the next unblocked step without
reporting in between. Write the failing test and paste its output BEFORE the
change; implement only to that step's own gate; prove it with a targeted test for
the crate you touched plus one cross-check against an independent implementation
where one exists, not a full-workspace sweep; commit and push with the gate output
quoted in the message; move the step to Done in the table with the date, the commit
and one line of real gate output. A step is done because its gate printed, never
because the code compiles or the commit landed. If a gate cannot be met, stop and
name the gate — never mark the step done and never substitute a smaller claim. Pause
only when no unblocked step remains or the decision is the owner's, then report:
open steps left as a number, which are blocked and on whom, the next three steps one
line each, and this run's gate output. Invariants that never bend: every claim names
the capture, vector, spec section or independent implementation that proves it, and
anything unmeasured is written `UNVERIFIED` in the crate's own tests; a crate is
never published where its spec forbids it; work from the plan and the repo, never
from memory.
