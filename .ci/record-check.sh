#!/usr/bin/env bash
###############################################################################
# Record a completed check
# FR: Lie le resultat reel de la commande au job, au pipeline et au commit testes.
# EN: Binds the actual command result to its job, pipeline and tested commit.
# Called by: source repository CI jobs
# Calls: bash, date
###############################################################################
set -euo pipefail
kind="${1:?check kind required}"
script="${2:?script path required}"
[[ "$kind" =~ ^(tests|lint|security)$ ]]
[[ "$CI_JOB_ID" =~ ^[0-9]+$ && "$CI_PIPELINE_ID" =~ ^[0-9]+$ ]]
[[ "$CI_COMMIT_SHA" =~ ^[0-9a-f]{40}$ && "$CI_JOB_NAME" =~ ^[A-Za-z0-9_.:-]+$ ]]
mkdir -p reports
record="reports/check-$CI_JOB_ID.json"
printf '{"kind":"%s","job":"%s","job_id":"%s","pipeline_id":"%s","commit":"%s","status":"unverified"}\n' \
  "$kind" "$CI_JOB_NAME" "$CI_JOB_ID" "$CI_PIPELINE_ID" "$CI_COMMIT_SHA" > "$record"
result=0
bash "$script" || result=$?
status=failed
if [[ "$result" == 0 ]]; then status=passed; fi
printf '{"kind":"%s","job":"%s","job_id":"%s","pipeline_id":"%s","commit":"%s","status":"%s","scanned_at":"%s"}\n' \
  "$kind" "$CI_JOB_NAME" "$CI_JOB_ID" "$CI_PIPELINE_ID" "$CI_COMMIT_SHA" "$status" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" > "$record"
exit "$result"
