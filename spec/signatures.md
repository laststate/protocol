# Latch Signatures Specification (Protocol)

**Status:** Draft  
**Version:** 0.1.0  
**Date:** 2026-08-16

## Overview

This document specifies the signature scheme used by Latch envelopes for telemetry integrity and authenticity.

## Signature Algorithm

Latch uses **Ed25519** for envelope signatures:

- **Algorithm:** Ed25519 (RFC 8032)
- **Key Type:** Public/private keypair
- **Signature Size:** 64 bytes
- **Hash:** SHA-512 (internal to Ed25519)

## Signature Process

1. **Serialize** the envelope body (TLV-encoded)
2. **Compute** Ed25519 signature over the serialized body
3. **Append** signature as TLV tag `0x01` (SIGNATURE)
4. **Include** public key as TLV tag `0x02` (SIGNING_KEY)

## Verification

1. **Extract** signature and public key from envelope
2. **Verify** Ed25519 signature against envelope body
3. **Reject** if signature is invalid

## Security Considerations

- Public keys should be rotated periodically
- Private keys must be stored securely (HSM recommended)
- Signature verification is mandatory before processing envelopes

## v3 hybrid signatures

v3 envelopes carry two signatures in the metadata block, not as TLVs:
Ed25519 (64 bytes) and ML-DSA-65 (3309 bytes, FIPS 204). Both sign the same
message — header, metadata prefix and ciphertext — with distinct domain labels
and a NUL separator:

```
message  = header || metadata_prefix || ciphertext
ed_sig   = Ed25519.Sign(ed_key, "laststate/latch/hybrid/v3/ed25519" || 0x00 || message)
ml_sig   = ML-DSA-65.Sign(ml_key, "laststate/latch/hybrid/v3/mldsa65" || 0x00 || message,
                          context = "laststate/lep/v3")
```

Verification requires both signatures. A single valid signature is not enough:
the classical signature protects against near-term implementation bugs in the
post-quantum verifier, and the post-quantum signature protects against a
cryptographically relevant quantum adversary. Signatures are verified before
decryption; a failure is reported as a corrupt envelope.

ML-DSA is available in the Go standard library from Go 1.27
(`crypto/mldsa`). Other consumers must use a maintained FIPS 204 provider; no
local implementation of the primitive is permitted.

## References

- [RFC 8032](https://tools.ietf.org/html/rfc8032) - Ed25519 Signature Scheme
- [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) - ML-DSA
- [Encryption Spec](encryption.md)
