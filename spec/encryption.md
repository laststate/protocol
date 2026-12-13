# Encryption and Authentication (v2.0)

**Status:** Frozen — device path (Latch) is normative for all producers.
Applies to wire versions 1 and 2; the HKDF info label is bound to the
envelope's `version` byte (§6.4 of [`lep-v2.md`](lep-v2.md)).

## Flags

| Flag | Bit | Role |
|------|----:|------|
| AUTHENTICATED | 0 | Auth trailer present |
| ENCRYPTED | 1 | Payload ciphertext |
| AEAD | 2 | Metadata block present |

Rules: ENCRYPTED ↔ AEAD; AEAD requires AUTHENTICATED. TRUNCATED (3) and COMPRESSED (4) may combine with security flags.

```mermaid
flowchart TD
  P[Plain TLVs] --> A{security mode?}
  A -->|none| W1[header + payload + CRC]
  A -->|HMAC only| W2[header + payload + CRC + HMAC32]
  A -->|AEAD| W3[header + meta28 + ciphertext + CRC + tag16]
```

## AEAD — XChaCha20-Poly1305 (device path)

### Metadata (28 bytes)

| Offset | Size | Field |
|-------:|-----:|-------|
| 0 | 24 | Nonce (XChaCha20) |
| 24 | 4 | key_id u32 LE |

### Wire

| Region | Size |
|--------|-----:|
| Fixed header | 24 |
| Metadata | 28 |
| Ciphertext | payload_length |
| Payload CRC | 4 = CRC32(metadata \|\| ciphertext) |
| Poly1305 tag | 16 |

### Parameters

| Item | Value |
|------|-------|
| Algorithm | XChaCha20-Poly1305 |
| AAD | header(24) \|\| metadata(28) |
| IKM | 32-byte device key |
| KDF | HKDF-SHA256 |
| salt | key_id \|\| sequence \|\| event_id (12 bytes LE) |
| info (v1) | `laststate/latch/envelope/v1` (ASCII, no NUL) |
| info (v2) | `laststate/latch/envelope/v2` (ASCII, no NUL) |
| Output | 32-byte derived key |

The info label MUST be selected from the envelope's `version` byte. v1 and
v2 must never share a derived key.

MUST NOT reuse (derived_key, nonce). Implementations MUST verify tag before exposing plaintext.

Golden (v1): [`../test-vectors/crypto/aead-xchacha-v1.hex`](../test-vectors/crypto/aead-xchacha-v1.hex)  
Golden (v2): [`../test-vectors/crypto/aead-xchacha-v2.hex`](../test-vectors/crypto/aead-xchacha-v2.hex)

Test keys and nonces for these goldens are recorded in
[`../test-vectors/manifest.json`](../test-vectors/manifest.json) so any
implementation can reproduce them.

## Auth-only — HMAC-SHA-256

| Region | Size |
|--------|-----:|
| Header | 24 |
| Payload | N |
| Payload CRC | 4 |
| HMAC | 32 |

```
mac = HMAC-SHA-256(key, header || payload || payload_crc)
```

Key id is out of band (config). Prefer the same numeric id space as AEAD `key_id`.

Golden (v1): [`../test-vectors/crypto/hmac-auth-only-v1.hex`](../test-vectors/crypto/hmac-auth-only-v1.hex)  
Golden (v2): [`../test-vectors/crypto/hmac-auth-only-v2.hex`](../test-vectors/crypto/hmac-auth-only-v2.hex)

## Replay

```mermaid
flowchart TD
  R[Receive] --> V[Validate / Open]
  V --> D{policy}
  D -->|same event_id + same hash| ACK2[ACK_DUPLICATE]
  D -->|same event_id + different hash| REJ[reject]
  D -->|new sequence in window| ACC[accept]
```

Default sequence window size: **64**.

## v3 hybrid suite (post-quantum)

Version 3 adds a negotiated hybrid suite. The fixed 24-byte header and CRC
algorithm are unchanged. Bit 5 (`HYBRID`) marks the suite; it is only valid on
v3 envelopes, and a v3 envelope with security flags must set
`AUTHENTICATED | ENCRYPTED | AEAD | HYBRID` together.

### Key agreement

The sender generates an ephemeral X25519 key and encapsulates to the
recipient's ML-KEM-768 encapsulation key:

```
x25519 = ECDH(ephemeral_secret, recipient_x25519_public)
kem    = ML-KEM-768.Encapsulate(recipient_kem_public)
key    = HKDF-SHA256(salt, x25519 || kem_shared, info, 32)
salt   = header[0:20] || nonce || key_id
info   = "laststate/latch/hybrid/v3/kem"
```

`x25519` is 32 bytes and `kem_shared` is 32 bytes, so the HKDF input key
material is 64 bytes. Both contributions are required; if either provider
fails, the envelope is rejected. No primitive is implemented locally — Go uses
`crypto/ecdh` and `crypto/mlkem`; other consumers must use a maintained
provider implementing the same FIPS 203 operation.

### Metadata (4521 bytes)

| Offset | Size | Field |
|-------:|-----:|-------|
| 0 | 24 | Nonce |
| 24 | 4 | key_id u32 LE |
| 28 | 32 | X25519 ephemeral public key |
| 60 | 1088 | ML-KEM-768 ciphertext |
| 1148 | 64 | Ed25519 signature |
| 1212 | 3309 | ML-DSA-65 signature |

### Wire

| Region | Size |
|--------|-----:|
| Fixed header | 24 |
| Metadata | 4521 |
| Ciphertext | payload_length |
| Payload CRC | 4 = CRC32(metadata \|\| ciphertext) |
| Poly1305 tag | 16 |

AAD is `header(24) || metadata_prefix(1148)`. The signatures cover
`header || metadata_prefix || ciphertext`, each with its own domain-separated
label (`laststate/latch/hybrid/v3/ed25519`,
`laststate/latch/hybrid/v3/mldsa65`) and a NUL separator. Both signatures must
verify before decryption. The AEAD key remains 256 bits and XChaCha20-Poly1305
is unchanged.

### Negotiation

A receiver policy has a minimum version. `Negotiate` rejects version 0,
unknown versions and any version below the minimum. `StrictV3` sets the
minimum to 3, so a v1/v2 envelope is refused rather than silently downgraded.
Migration deployments keep `MinVersion=1` until every producer is on v3.

Golden: [`../test-vectors/crypto/hybrid-v3.hex`](../test-vectors/crypto/hybrid-v3.hex).

## Non-goals

- Gateway-only historical metadata packing (removed; use device path)
- Separate cipher suites for v1 and v2 (both use the same algorithms)
- Making the hybrid suite mandatory on constrained firmware; it is negotiated  
