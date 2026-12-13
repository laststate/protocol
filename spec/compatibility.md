# Compatibility

Header `version` is the wire major. Unknown major → reject. Unknown TLVs → skip by length. Unknown flag bits outside `0x3F` → reject.

## Versions

| Version | Status | Notes |
|--------:|--------|-------|
| 1 | Supported — **product wire contract** | [`lep-v1.md`](lep-v1.md) |
| 2 | Reference only — experimental, **not shipped by any product** | [`lep-v2.md`](lep-v2.md) |
| 3 | **Hybrid post-quantum** — negotiated suite; X25519 + ML-KEM-768 and Ed25519 + ML-DSA-65 | [`encryption.md`](encryption.md) |

v2 keeps the v1 fixed header layout, flags, CRC algorithm, TLV shape, and
security layouts. The only functional difference is the wire `version` byte
and the version-bound HKDF info label (§6.4 of [`lep-v2.md`](lep-v2.md)).

The buyer-facing matrix in `laststate/docs/compatibility.md` is authoritative
for what ships. As of 2026-11-29 every shipped product (Latch, Relay, Trace,
CLI, Simulator) emits/consumes **v1**; v2 is a frozen reference, not a default
for new producers. Promoting v2 requires an ADR plus a release gate.

**Compatibility rules:**

1. Product producers emit v1. A receiver may implement v2 validation as a
   reference capability, but that does not make v2 a product wire.
2. Receivers that support v2 MUST also accept v1.
3. Receivers MUST NOT accept any other version.
4. Cross-version crypto is impossible by construction: v1 and v2 derive
   distinct keys from the same IKM (different HKDF info labels), so a v1
   sealed envelope can never verify as v2 and vice versa. This is a
   security feature, not a migration path. A gateway MUST NOT silently
   translate between versions.
5. v3 uses a separate KDF label and a different metadata layout. A receiver
   with `MinVersion=3` refuses v1/v2 rather than downgrading. During migration
   the policy stays at `MinVersion=1` and v3 is offered only to peers that
   advertise the capability.

## Flags

| Bit | Name |
|----:|------|
| 0 | AUTHENTICATED |
| 1 | ENCRYPTED |
| 2 | AEAD |
| 3 | TRUNCATED |
| 4 | COMPRESSED (gateway zstd only) |
| 5 | HYBRID (v3 hybrid suite only) |

Flag semantics are identical across v1 and v2. Bit 5 is reserved on v1/v2 and
MUST be rejected there; on v3 it is required whenever security flags are set.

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