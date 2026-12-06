# Compatibility

Header `version` is the wire major. Unknown major → reject. Unknown TLVs → skip by length. Unknown flag bits outside `0x1F` → reject.

## Versions

| Version | Status | Notes |
|--------:|--------|-------|
| 1 | Supported — **legacy read-only** (decode fielded envelopes; never emitted) | [`lep-v1.md`](lep-v1.md) |
| 2 | **Product wire** — emitted by Latch 2.x and consumed by Relay/Trace/CLI/Simulator | [`lep-v2.md`](lep-v2.md) |

v2 keeps the v1 fixed header layout, flags, CRC algorithm, TLV shape, and
security layouts. The only functional difference is the wire `version` byte
and the version-bound HKDF info label (§6.4 of [`lep-v2.md`](lep-v2.md)).

The buyer-facing matrix in `laststate/docs/compatibility.md` is authoritative
for what ships. As of 2026-12-06 every shipped product (Latch, Relay, Trace,
CLI, Simulator) **emits v2**; v1 is a frozen legacy format accepted for
decoding, never emitted. v2 was promoted to product wire per
[ADR 002](../docs/adr/002-v2-product-wire.md) plus a release gate.

**Compatibility rules:**

1. Product producers emit v2. v1 is **decode-only** for fielded firmware.
   A receiver MUST accept v1 for backward compatibility.
2. Receivers MUST NOT accept any other version.
3. Cross-version crypto is impossible by construction: v1 and v2 derive
   distinct keys from the same IKM (different HKDF info labels), so a v1
   sealed envelope can never verify as v2 and vice versa. This is a
   security feature, not a migration path. A gateway MUST NOT silently
   translate between versions.

## Flags

| Bit | Name |
|----:|------|
| 0 | AUTHENTICATED |
| 1 | ENCRYPTED |
| 2 | AEAD |
| 3 | TRUNCATED |
| 4 | COMPRESSED (gateway zstd only) |

Flag semantics are identical across v1 and v2.

## TLV types

New TLV types are **additive**. A type number that a receiver does not know
is skipped by its length field, so registering a new type never changes the
wire version and never invalidates an existing envelope.

| Type | Name | Registered | Notes |
|-----:|------|-----------|-------|
| 22 | ENVIRONMENT | v2.0.0 | Environmental context. |
| 23 | POWERFAIL_SEAL | v2.0.0 | 13-byte power-fail seal. Additive. Host-tested only — no physical brownout HIL evidence. Receivers that predate it skip type 23 by length. |
| 24 | CAPABILITIES | — | 8-byte capabilities/profile record (`encoding u8`, `profile u8`, `architecture u8`, `reserved u8`, `feature_bits u32 LE`). Additive; emitted by Latch when `LS_ENABLE_CAPABILITIES_TLV` is on. Unknown consumers skip by length. See `registry/tlv-types.md`. |

## Resolved product mismatches (historical)

| Topic | Resolution |
|-------|------------|
| Flag bit 3 | TRUNCATED (not compress) |
| Arch 3/4 | xtensa / linux |
| AEAD | 24B nonce + u32 key_id, XChaCha + HKDF |
| HMAC | header \|\| payload \|\| payload_crc |
| TLV 6/7 | BREADCRUMB / METRIC |

Older Relay builds that used bit3 as zstd or alternate AEAD packing need migration / dual-read.