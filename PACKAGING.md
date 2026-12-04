# Packaging

This repo is a Go module monorepo. Packaging is **scaffolding**; nothing here
claims a published package unless it has been verified.

## Go module

- `implementations/go` module: `github.com/laststate/protocol/implementations/go`
- `tools/genvectors` module: `github.com/laststate/protocol/tools/genvectors`
  (with `replace ... => ../../implementations/go`)

## Go module tag

Go modules are distributed by git tag. For the root `v*` release tag, consumers
`go get github.com/laststate/protocol/implementations/go@vX.Y.Z` only if the tag
`vX.Y.Z` resolves the `implementations/go` module. Because this module lives in
a subdirectory, also create a **submodule tag** `implementations/go/vX.Y.Z` so
`go get github.com/laststate/protocol/implementations/go@vX.Y.Z` resolves. This
tagging is a human push step; it is not performed locally and not verified
until a remote `go get` succeeds.

## Packaging workflow

`.github/workflows/package.yml` runs tests/vet on a tag and documents tag
scaffolding. `.github/workflows/release.yml` produces release artifacts +
checksums + SLSA provenance + sigstore scaffolding. **No package registry
publish is asserted;** Scorecard `Packaging` may remain in-progress/N/A until a
remote run verifies a published artifact.

## Not claimed

- No published container image.
- No published binary package.
- No published module proxy version verified locally.
