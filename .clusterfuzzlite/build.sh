#!/bin/bash -eu
# ClusterFuzzLite build scaffolding for LEP Go fuzz targets.
# Fuzz targets are `FuzzXxx` in implementations/go/lep/*_test.go.
# Locally, `go test -fuzz=FuzzValidate -fuzztime=30s ./lep` works in
# implementations/go. OSS-Fuzz/ClusterFuzzLite Go builds use the gofuzz
# builder; this is scaffolding, not a verified remote CFL run.
cd /src/implementations/go
# `go test -fuzz=FuzzValidate -fuzztime=30s ./lep` works locally.
