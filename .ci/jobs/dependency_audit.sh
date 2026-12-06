#!/usr/bin/env bash
###############################################################################
# Go vulnerability audit
# FR: Recherche les vulnerabilites du code appele et de la bibliotheque standard.
# EN: Checks reachable code and standard-library vulnerabilities.
# Called by: GitLab CI
# Calls: current govulncheck
###############################################################################
set -euo pipefail
go run golang.org/x/vuln/cmd/govulncheck@latest ./...
