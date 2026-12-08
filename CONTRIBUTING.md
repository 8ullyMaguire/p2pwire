# Contributing

The one hard rule:

> **Every claim names the capture, decompilation, hook output, live exchange or
> side-by-side launch that proves it. Anything unmeasured is written
> `UNVERIFIED`.**

This is enforced in code. `p2pwire-core`'s `Claim::validate()` rejects a
`Measured` or `Derived` claim with no named artifact and rejects an `Unverified`
claim that pretends to have one. Each protocol crate has a test that runs the
rule over its own claims.

## What a good contribution looks like

* A **new measured constant** — with the capture or disassembly that produced it,
  the exact command, and the output you read. Put the artifact under
  `fixtures/` if it can be published, and describe it in the crate's `README`
  or in `docs/` if it cannot.
* A **decoder fix** — with a failing test first that uses a frame from a real
  client. A test built from the decoder's own output proves nothing.
* A **negative test** — parsers here are checked on inputs they must *reject* as
  well as inputs they must accept. A parser that accepts everything passes a
  suite made only of valid frames.

## What will be asked to change

* A claim with no artifact, or an artifact nobody can re-run.
* A capture that has not been through `p2pwire-fixtures::redact_line`. It masks
  IPv4 literals into the RFC 5737 documentation ranges and masks printable runs
  in plaintext buffers. Key material is never masked — see the note in that
  crate for why.
* Redacting a fixture that exists to prove plaintext is in the clear. If a test's
  whole claim is "the keyword is readable on the wire", a masked capture cannot
  serve it; generate a synthetic fixture from the measured layout and use
  invented strings.

## Fixtures policy

Real captures stay private when they contain other people's addresses, file names
or search terms. The published fixture is the redacted form, and the redaction
counts are reported. A capture full of names that reports zero masked runs is a
bug in the redactor, not a clean capture.
