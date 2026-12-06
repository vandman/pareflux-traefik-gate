#!/usr/bin/env bash
###############################################################################
# Source quality verification
# FR: Execute les vrais controles dans les workers CI sans acces de deploiement.
# EN: Runs actual checks on CI workers without deployment access.
# Called by: GitLab CI
# Calls: repository verification scripts
###############################################################################
set -euo pipefail
./scripts/ci-docker.sh compose --project-name "$COMPOSE_PROJECT_NAME" -f test/docker-compose.yml up --build --detach --wait
initial_status=000; for attempt in $(seq 1 30); do initial_status="$(curl --silent --output /dev/null --write-out '%{http_code}' --header 'Host: pareflux.localhost' http://127.0.0.1:${PAREFLUX_TEST_PORT:-18080}/ || true)"; if [ "$initial_status" = 200 ]; then break; fi; sleep 2; done; test "$initial_status" = 200
test "$(curl --silent --output /dev/null --write-out '%{http_code}' --header 'Host: pareflux.localhost' http://127.0.0.1:${PAREFLUX_TEST_PORT:-18080}/.env)" = 403
python3 test/security.integration.py
python3 test/forwarded.integration.py
python3 test/reload.integration.py
gateway_ip="$(./scripts/ci-docker.sh network inspect "${COMPOSE_PROJECT_NAME}_front" --format '{{(index .IPAM.Config 0).Gateway}}')"
./scripts/ci-docker.sh compose --project-name "$COMPOSE_PROJECT_NAME" -f test/docker-compose.yml exec -T crowdsec cscli decisions add --ip "$gateway_ip" --duration 5m --reason pareflux-ci
sleep 3
test "$(curl --silent --output /dev/null --write-out '%{http_code}' --header 'Host: pareflux.localhost' http://127.0.0.1:${PAREFLUX_TEST_PORT:-18080}/)" = 403
test "$(curl --silent --head --header 'Host: pareflux.localhost' http://127.0.0.1:${PAREFLUX_TEST_PORT:-18080}/ | tr -d '\r' | awk -F ': ' 'tolower($1) == "x-pareflux-remediation" {print $2}')" = ban
./scripts/ci-docker.sh compose --project-name "$COMPOSE_PROJECT_NAME" -f test/docker-compose.yml exec -T crowdsec cscli decisions delete --ip "$gateway_ip"
sleep 3
test "$(curl --silent --output /dev/null --write-out '%{http_code}' --header 'Host: pareflux.localhost' http://127.0.0.1:${PAREFLUX_TEST_PORT:-18080}/)" = 200
gateway_range="${gateway_ip%.*}.0/24"
./scripts/ci-docker.sh compose --project-name "$COMPOSE_PROJECT_NAME" -f test/docker-compose.yml exec -T crowdsec cscli decisions add --range "$gateway_range" --duration 5m --reason pareflux-ci-range
sleep 3
test "$(curl --silent --output /dev/null --write-out '%{http_code}' --header 'Host: pareflux.localhost' http://127.0.0.1:${PAREFLUX_TEST_PORT:-18080}/)" = 403
./scripts/ci-docker.sh compose --project-name "$COMPOSE_PROJECT_NAME" -f test/docker-compose.yml exec -T crowdsec cscli decisions delete --range "$gateway_range"
sleep 3
test "$(curl --silent --output /dev/null --write-out '%{http_code}' --header 'Host: pareflux.localhost' http://127.0.0.1:${PAREFLUX_TEST_PORT:-18080}/)" = 200
