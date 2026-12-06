#!/usr/bin/env python3
###############################################################################
# Native forwarded identity regression
# FR: Vérifie les lignes d'en-tête multiples avec un vrai ban CrowdSec et Traefik.
# EN: Verifies multiple header lines using a real CrowdSec ban and Traefik.
# Called by: CI integration job and developers
# Calls: disposable Compose stack, loopback HTTP and cscli
###############################################################################
import http.client
import os
from pathlib import Path
import subprocess
import time

root = Path(__file__).resolve().parents[1]
port = int(os.environ.get('PAREFLUX_TEST_PORT', '18080'))
project = os.environ.get('COMPOSE_PROJECT_NAME', 'pareflux-gate-test')
compose = [str(root / 'scripts/ci-docker.sh'), 'compose', '-p', project,
           '-f', str(root / 'test/docker-compose.yml')]
blocked, injected = '198.18.200.1', '198.18.200.2'


###############################################################################
# request
# FR: Écrit des lignes distinctes sur le réseau, sans fusion côté client.
# EN: Writes distinct wire header lines without client-side merging.
# Called by: checks below
# Calls: HTTPConnection
###############################################################################
def request(values):
    client = http.client.HTTPConnection('127.0.0.1', port, timeout=5)
    try:
        client.putrequest('GET', '/', skip_host=True)
        client.putheader('Host', 'pareflux.localhost')
        for value in values:
            client.putheader('X-Pareflux-Fixture-Client', value)
        client.endheaders()
        response = client.getresponse()
        response.read()
        return response.status
    finally:
        client.close()


###############################################################################
# wait_status
# FR: Attend la propagation du flux avant d'interpréter le résultat du contrôle.
# EN: Waits for stream propagation before interpreting the security check.
# Called by: checks below
# Calls: request
###############################################################################
def wait_status(expected):
    for _ in range(40):
        status = request([blocked])
        if status == expected:
            return
        time.sleep(.25)
    raise AssertionError(('Decision propagation', expected, status))


try:
    subprocess.run(compose + ['exec', '-T', 'crowdsec', 'cscli', 'decisions', 'add',
                   '--ip', blocked, '--duration', '2m', '--reason', 'pareflux-forwarded-regression'],
                   check=True, capture_output=True)
    wait_status(403)
    assert request([injected, blocked]) == 403, 'First header line hid the proxy-appended banned address'
    assert request([blocked, injected]) == 200, 'Forwarded header wire order changed'
    assert request([injected, 'invalid-ip']) == 403, 'Malformed final header line bypassed validation'
finally:
    subprocess.run(compose + ['exec', '-T', 'crowdsec', 'cscli', 'decisions', 'delete', '--ip', blocked],
                   check=True, capture_output=True)
wait_status(200)
print('PASS: native Traefik enforces the closest untrusted IP across multiple forwarded header lines')
