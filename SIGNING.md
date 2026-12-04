# Signing & provenance scaffolding

This document describes signing/provenance **scaffolding**. Nothing here claims
a signed release, SLSA level, or sigstore bundle that has been produced. SLSA
build provenance and keyless signing **cannot be earned from a local
`scorecard --local` run**; they require a real remote run on a pushed tag.

## Release artifacts

`release.yml` produces `dist/lep-<tag>-vectors.tar.gz` plus
`dist/checksums.sha256` (SHA-256). `publish` also emits `base64-subjects` for
SLSA.

## SLSA provenance

`provenance` uses
`slsa-framework/slsa-github-generator/.github/workflows/generator_generic_slsa3.yml`
pinned to full commit SHA `f7dd8c54c2067bafc12ca7a55595d5ee9b75204a` (v2.1.0),
`id-token: write`, `contents: write`, `actions: read`, and `upload-assets:
true`. It emits an in-toto provenance attestation `*.intoto.jsonl`. **No SLSA
level is claimed until a pushed remote run verifies it.**

## Sigstore keyless signing

`sign` installs `sigstore/cosign-installer` pinned to full SHA
`881c63bd87e38389154debd8331404ce7ca8a3ab` (v4.1.4) with `id-token: write`. No
key material is committed. The exact `cosign sign-blob` invocation is left as
scaffolding. Verify with `cosign verify-blob`. Keyless signing requires a remote
run.

## Signed tags

Create signed tags with `git tag -s v<version>` (GPG) or
[gitsign](https://github.com/sigstore/gitsign) (sigstore). Verify with
`git verify-tag v<version>`. No tag signing is asserted from this repo locally.

## Human / org steps

- A human must push a `v*` tag to trigger `release.yml`.
- `publish_results: true` for Scorecard requires a pushed `main` run with
  `id-token: write`; a local `--local` run cannot publish a badge.
- Optional: enforce signed tags via branch/tag rulesets (org-gated; see
  BEST-PRACTICES-EVIDENCE.md human list).
