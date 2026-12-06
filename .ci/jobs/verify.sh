#!/usr/bin/env bash
###############################################################################
# Source quality verification
# FR: Execute les vrais controles dans les workers CI sans acces de deploiement.
# EN: Runs actual checks on CI workers without deployment access.
# Called by: GitLab CI
# Calls: repository verification scripts
###############################################################################
set -euo pipefail
test -z "$(gofmt -l .)"
go run -mod=vendor ./scripts/release-examples
go vet ./...
go test -race ./...
go mod tidy
go mod vendor
./scripts/patch-ttl-cache-vendor.sh
git diff --exit-code -- go.mod go.sum vendor/
./scripts/check-licenses.sh
