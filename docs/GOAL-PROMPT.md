Build `p2pwire` — Rust crates for every p2p file-sharing protocol in the census,
published at github.com/8ullyMaguire/p2pwire — until each protocol in
`docs/ROADMAP.md` has a crate that interoperates. Read that file first every turn:
its Ledger table is the only state list, and you work from it and the repo, never
from memory. Work continuously — take the highest-value step neither under Done nor
blocked, prove it, then go straight into the next without reporting in between.
Write the failing test and paste its output before the change; implement only to
that step's own gate; prove it with a targeted test for the crate you touched plus
one cross-check against an independent implementation where one exists, never a
full-workspace sweep; commit and push with the gate output quoted; move the step to
Done with the date, the commit and one line of real output. A step is done because
its gate printed, not because it compiles or merged — if a gate cannot be met, stop
and name it, never mark it done and never substitute a smaller claim. Pause only
when no unblocked step remains or the decision is the owner's, then report open
steps left as a number, what is blocked and on whom, the next three steps one line
each, and this run's gate output. Invariants: every claim names the vector, capture,
spec section or independent implementation that proves it, and anything unmeasured
is written `UNVERIFIED`; never publish a crate whose spec forbids it; work from the
repo, never from memory.
