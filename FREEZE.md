# LEP v2.0.0 — Frozen reference

> v2 is a frozen reference specification. It is **not a shipped product wire**:
> all shipped products currently use v1 (see `laststate/docs/compatibility.md`).

> Decision 2026-08-26 (superseded 2026-11-30): LEP remains an **open standard /
> reference contract**, but Relay and Trace **are products (SKUs)**, not mere
> references. Latch 1.0 is the product for the device side. The authoritative
> commercial SKU tree is `laststate/docs/POSITIONING.md`; the authoritative
> wire-version contract is `laststate/docs/compatibility.md`.

- **Version:** `VERSION` = 2.0.0 (see `spec/lep-v2.md`, `spec/lep-v1.md`)
- **Rule:** no breaking changes without ADR + major bump. Golden hex in `test-vectors/` runs on every CI (`conformance/runner/run.py`, `implementations/go`).
- **Publishing:** LEP has no registry — `latch/library.json:5` and `idf_component.yml:4` publish Latch (which implements LEP), not the standalone protocol.
- **Next:** LEP v2.x only with additive TLVs (skippable). Any new TLV is documented in `spec/registry/tlv-types.md` first.
