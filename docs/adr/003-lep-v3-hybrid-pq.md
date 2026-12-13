# ADR 003: LEP v3 hybrid post-quantum suite

- Status: accepted
- Date: 2026-12-13

## Context

LEP v1/v2 use XChaCha20-Poly1305 with a device-held symmetric key and HMAC or
AEAD authentication. The symmetric data cipher is not affected by Shor's
algorithm, but the key establishment and long-lived signing identities are.
A migration path is needed that keeps fielded v1/v2 devices readable while
removing the single-algorithm dependency for new deployments.

## Decision

Wire version 3 adds a negotiated hybrid suite:

- Key agreement combines X25519 and ML-KEM-768 (FIPS 203) through HKDF-SHA256
  with a version-bound label and a salt of `header[0:20] || nonce || key_id`.
- Authentication carries both an Ed25519 and an ML-DSA-65 (FIPS 204) signature
  over `header || metadata_prefix || ciphertext`, each with its own domain
  label. Both must verify.
- Payload encryption stays XChaCha20-Poly1305 with a 256-bit derived key.
- Bit 5 of the flags byte marks the suite. It is invalid on v1/v2.
- A receiver policy carries a minimum version. `StrictV3` refuses v1/v2 so a
  gateway cannot downgrade a v3 peer. Migration deployments keep the minimum
  at v1 until provisioning is complete.

No cryptographic primitive is implemented locally. Go uses `crypto/ecdh`,
`crypto/mlkem` and `crypto/mldsa` from the standard library from Go 1.27.
Constrained Latch targets use a provider interface; the full suite is not
mandatory on firmware that cannot fit the ML-DSA signature.

## Consequences

A v3 envelope carries 4521 bytes of metadata before the ciphertext. That is
acceptable for gateway-to-backend traffic but not for every embedded target,
which is why the suite is negotiated rather than forced. Existing v1/v2
vectors remain valid and the conformance runner accepts all three versions.

The v3 golden vector is generated from public fixed seeds; its KEM ciphertext
and ephemeral X25519 key are fresh on each generation run. Interoperability is
proven by the reference codec opening the committed vector with the same seeds.
