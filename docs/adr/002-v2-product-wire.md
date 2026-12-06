# ADR 002 — Promote LEP v2 to product wire

## Status

**Approved by maintainer (TheusHen / Matheus), 2026-12-06.** Approval is gated on
the evidence below; this ADR does not assert that conformance has run. Approval
is not agent self-approval.

## Context

LEP has had a frozen v2 reference (version byte `2`, version-bound HKDF
`laststate/latch/envelope/v2`, same 24-byte header, flags, CRC, TLV and security
layouts as v1). Every shipped product emitted v1 and no product emitted v2, so
the platform ran split: Latch v1 output, Relay/Trace/CLI/Simulator accepting
v2 but defaulting to v1 emission, and products carrying stale TLV tables.

## Decision

**LEP v2 is the single product wire.** All producers (Latch, Simulator, CLI,
Relay re-emission) emit version byte `2`. **v1 is legacy read-only**: decoders
must still accept v1 to read fielded firmware, but v2 producers never emit v1
and a gateway must not translate between versions (v1 and v2 derive distinct
keys by construction). Known flag mask `0x1F`. TLV types 1–24 in the registry,
including 16 CPU64, 23 POWERFAIL_SEAL, 24 CAPABILITIES; unknown TLVs skipped by
length. Latch ships this as `2.0.0-rc.1`.

## Consequences

- `spec/compatibility.md` updated; `FREEZE.md` states v2 frozen product wire.
- New consumers implement v2 emission; existing v1 consumers continue to decode.
- Conformance + cross-repo E2E (Latch→Relay→Trace, 1000 v2 envelopes,
  `ACK_STORED`) are the release gate before stable.

## Evidence gate

- Cross-language conformance (`conformance/runner/run.py`) green.
- Cross-repo E2E green.
- Vectors certified (`tools/verify_vendored.py`).
- No gate lowering. HIL/audit remain separately tracked.

## Rollback

v1 decode is retained; revert producer emission to v1 in a patch without
changing the registry. No data migration required because framing is unchanged.
