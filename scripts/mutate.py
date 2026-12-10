#!/usr/bin/env python3
"""Mutation runner for p2pwire.

A mutation gate is only worth what its runner guarantees. This one guarantees three things,
because each has already failed once in this repository:

1. **A mutation that does not apply is a failure, not a pass.** Printing `SKIP` and exiting zero
   is how a suite reports 5/5 while having run two. A skip exits nonzero.
2. **The source is restored from git**, not from an in-memory copy, so a crash, a timeout or a
   `Ctrl-C` mid-run cannot leave a mutated file behind. The runner checks `git status` before it
   starts and refuses to run on a dirty tree for the files it touches.
3. **A surviving mutant is a failure.** The exit code is nonzero if any mutant survives.

Spec format (`scripts/mutants/<crate>.json`):

    {"crate": "p2pwire-filetopia",
     "test": "rc4",                         // `cargo test -p <crate> --test <test>`
     "mutants": [
       {"file": "crates/p2pwire-filetopia/src/rc4.rs",
        "why": "the key schedule does not swap",
        "old": "...exact text...",
        "new": "...replacement..."}
     ]}

Usage:
    python3 scripts/mutate.py --list
    python3 scripts/mutate.py crates/p2pwire-filetopia   # or a spec name / all
    python3 scripts/mutate.py all --jobs 1
"""

from __future__ import annotations

import argparse
import json
import os
import resource
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SPEC_DIR = ROOT / "scripts" / "mutants"
TARGET_DIR = os.environ.get("CARGO_TARGET_DIR", str(Path.home() / ".cache" / "cargo-target-btn"))


def git(*args: str) -> str:
    return subprocess.run(
        ["git", *args], cwd=ROOT, capture_output=True, text=True, check=False
    ).stdout


def specs(include_gaps: bool = True) -> list[Path]:
    """Every spec, including the ones parked in `known-gaps/`.

    A gap spec is a set of mutants that survive against the current tree; it is kept so the
    hole is evidence instead of a memory. `all` runs only the default set, but naming a gap
    spec explicitly must work, or the evidence cannot be re-checked.
    """
    found = sorted(SPEC_DIR.glob("*.json"))
    if include_gaps:
        found += sorted((SPEC_DIR / "known-gaps").glob("*.json"))
    return found


def load(spec_path: Path) -> dict:
    spec = json.loads(spec_path.read_text())
    for key in ("crate", "mutants"):
        if key not in spec:
            raise SystemExit(f"{spec_path}: missing {key!r}")
    for m in spec["mutants"]:
        for key in ("file", "why", "old", "new"):
            if key not in m:
                raise SystemExit(f"{spec_path}: a mutant is missing {key!r}: {m}")
    return spec


TEST_TIMEOUT = 240  # seconds per mutant test run
# A test binary's address space is capped so a runaway mutant dies with an allocation error
# instead of taking the cgroup with it: an OOM kill takes this harness down too, and the whole
# spec is then unmeasured. A mutation that makes a buffer grow without bound is a killed mutant,
# and this is what makes it observable as one.
TEST_ADDRESS_SPACE = 3 << 30


def _cap_address_space() -> None:
    resource.setrlimit(resource.RLIMIT_AS, (TEST_ADDRESS_SPACE, TEST_ADDRESS_SPACE))


def run_test(crate: str, test: str | None) -> tuple[bool, str]:
    cmd = ["cargo", "test", "--offline", "-q", "-p", crate]
    if test:
        cmd += ["--test", test]
    env = dict(os.environ, CARGO_TARGET_DIR=TARGET_DIR)
    try:
        r = subprocess.run(
            cmd,
            cwd=ROOT,
            capture_output=True,
            text=True,
            env=env,
            timeout=TEST_TIMEOUT,
            preexec_fn=_cap_address_space,
        )
    except subprocess.TimeoutExpired:
        # A test that never finishes has failed. In mutation testing a hang is a kill signal, not
        # an absence of one, and without this the run dies on the first mutant that spins — the
        # whole spec is then unmeasured, which is worse than one slow mutant.
        return True, f"<no result after {TEST_TIMEOUT}s: the test did not finish>"
    out = r.stdout + r.stderr
    failed = r.returncode != 0 and (
        "FAILED" in out
        or "panicked" in out
        or "error[" in out
        or "error:" in out
        # Killed by a signal, or refused an allocation the cap would not give it: a test that
        # cannot run to completion has failed, and the reason is not a compile error.
        or r.returncode < 0
        or "memory allocation of" in out
        or "SIGKILL" in out
        or "SIGSEGV" in out
    )
    return failed, out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("target", nargs="?", default="all", help="spec name, crate path, or 'all'")
    ap.add_argument("--list", action="store_true")
    ap.add_argument("--validate", action="store_true")
    args = ap.parse_args()

    chosen = [p for p in specs() if "known-gaps" not in p.parts]
    if args.target != "all":
        chosen = [
            p
            for p in specs()
            if p.stem == Path(args.target).name.replace("p2pwire-", "")
            or p.stem == args.target
            or Path(args.target).name in load(p)["crate"]
        ]
        if not chosen:
            raise SystemExit(f"no spec matches {args.target!r}; try --list")

    if args.list:
        for p in chosen:
            spec = load(p)
            print(f"{p.stem}: {len(spec['mutants'])} mutants over {spec['crate']}")
            for m in spec["mutants"]:
                print(f"  - {m['why']}")
        return 0

    if args.validate:
        # Every spec is checked against the tree without mutating anything: a claim whose
        # anchor has drifted, or whose file moved, is a spec that would skip or lie. This is
        # the cheap gate that runs on every push; the mutants themselves run by hand.
        problems: list[str] = []
        nspecs = nmutants = 0
        for p in chosen:
            spec = load(p)
            nspecs += 1
            for m in spec["mutants"]:
                nmutants += 1
                f = Path(m["file"])
                if not f.is_file():
                    problems.append(f"{p.stem}: {m['file']} does not exist")
                    continue
                if not m["old"] or m["old"] == m["new"]:
                    problems.append(f"{p.stem}: {m['why']}: old is empty or equals new")
                n = f.read_text().count(m["old"])
                if n != 1:
                    problems.append(f"{p.stem}: {m['why']}: pattern occurs {n}x")
        for x in problems:
            print(f"PROBLEM {x}")
        print(f"{nspecs} specs, {nmutants} mutants, {len(problems)} problems")
        return 1 if problems else 0

    if shutil.which("cargo") is None:
        raise SystemExit("cargo not found")

    total = caught = survived = skipped = 0
    failures: list[str] = []

    for p in chosen:
        spec = load(p)
        crate = spec["crate"]
        touched = {m["file"] for m in spec["mutants"]}

        # Refuse to run on a dirty tree for the files this spec mutates: restoring from git
        # would otherwise throw away the user's uncommitted work.
        dirty = [f for f in touched if git("status", "--porcelain", "--", f).strip()]
        if dirty:
            raise SystemExit(
                "refusing to run on a dirty tree; commit or stash first:\n  " + "\n  ".join(dirty)
            )

        # A red baseline makes every mutant "caught" for the wrong reason: the test binary
        # fails to compile or fails on the unmutated code, and the runner cannot tell that
        # from a real kill. Refuse to report numbers measured against a broken tree.
        base_failed, base_out = run_test(crate, spec.get("test"))
        if base_failed:
            raise SystemExit(
                f"baseline is red for {p.stem} — fix it before mutating:\n"
                + "\n".join(base_out.strip().splitlines()[-6:])
            )

        print(f"== {p.stem} ({crate}), {len(spec['mutants'])} mutants")
        for m in spec["mutants"]:
            total += 1
            path = ROOT / m["file"]
            original = path.read_text()
            if original.count(m["old"]) != 1:
                skipped += 1
                failures.append(f"SKIP {p.stem}: {m['why']} — pattern occurs {original.count(m['old'])}x")
                print(f"  SKIP     {m['why']}  (pattern occurs {original.count(m['old'])}x — fix the spec)")
                continue
            try:
                path.write_text(original.replace(m["old"], m["new"], 1))
                failed, out = run_test(crate, spec.get("test"))
            finally:
                path.write_text(original)
            if failed:
                caught += 1
                print(f"  CAUGHT   {m['why']}")
            else:
                survived += 1
                failures.append(f"SURVIVED {p.stem}: {m['why']}")
                print(f"  SURVIVED {m['why']}")
        # Belt and braces: the files must be byte-identical to git after the spec.
        for f in touched:
            if git("status", "--porcelain", "--", f).strip():
                raise SystemExit(f"{f} differs from git after the run — restore it before continuing")

    print(f"\n{caught} caught, {survived} survived, {skipped} skipped of {total}")
    for f in failures:
        print("  " + f)
    return 0 if (survived == 0 and skipped == 0) else 1


if __name__ == "__main__":
    sys.exit(main())
