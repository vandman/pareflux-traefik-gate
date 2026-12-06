<!-- FR: Décrit les composants actuels de protection. EN: Describes current protection components. Called by: installation guide; Calls: runtime reference. -->
# PareFlux Gate architecture

[Installation](../README.md) · [Français](architecture.FR.md)

Gate runs inside Traefik. CrowdSec is a separate, required service: its local
API (LAPI) supplies blocking instructions. CrowdSec AppSec optionally examines
requests. The PareFlux Control console is optional and does not relay protection
calls.

## Components and connections

```mermaid
flowchart TB
    client["Visitor"] --> gate
    subgraph traefik["Traefik"]
        gate["PareFlux Gate"]
        store["stream/alone IP and range decisions"]
        ttl["Temporary live/captcha cache"]
        gate <--> store
        gate <--> ttl
    end
    lapi["CrowdSec LAPI :8080"] -->|"Stream synchronization"| store
    gate <-->|"live / none"| lapi
    gate <-->|"Optional inspection"| appsec["CrowdSec AppSec :7422"]
    gate --> backend["Protected application"]
    ttl <-.-> redis["Redis — optional"]
    control["PareFlux Control — optional console"] -.-> lapi
```

`alone` fills the same decision store from the CrowdSec Central API rather than
LAPI. It requires credentials and feed access and does not contain local bans.
Traefik must reach LAPI, AppSec and optional Redis over a private network; do not
publish their ports on the Internet. Gate uses a dedicated key mounted read-only
inside Traefik. Gate has no separate process or listening port.

## Engines and storage

Routes with identical resolved CrowdSec engine options share an engine, its
synchronization workers and its cache. A different address, rotated key or
changed certificate creates a separate engine. Initial synchronization precedes
healthy status; releasing the last configuration context stops its workers.

The stream/alone store indexes decisions by ID and IPv4/IPv6 prefix. It never
evicts an active ban to make room. The local TTL cache or Redis holds temporary
live lookup and captcha results; it cannot remove stream bans. Persistent
decisions remain in CrowdSec’s database, not Gate. After a restart, Gate reloads
them.

## Request handling

1. Traefik calls Gate when attached to the router or entrypoint.
2. Gate uses the network peer IP; forwarded identity is accepted only from an
   explicitly trusted proxy. A client exempted by `clientTrustedIps` bypasses
   IP bans only; enabled AppSec still inspects its requests.
3. `stream`/`alone` look up the IP and matching ranges in their decision store.
   `live` checks its cache then LAPI on a miss; `none` queries LAPI every time.
   `appsec` does not consult IP decisions.
4. A ban takes precedence over captcha, including overlapping ranges.
   Synchronization errors follow the configured failure policy.
5. When enabled, AppSec receives metadata and the bounded body, including cookies
   and `Authorization` for the trusted inspection engine. Bodyless requests are
   still inspected.
6. If permitted, Traefik forwards the request to the application.

## Failures and limits

Stream polls request full snapshots: this avoids losing changes during reloads
but transfers more data than incremental updates. The default interval is
60 seconds; shorter intervals increase CrowdSec and Traefik work.

Unexpired known bans remain enforced during an outage. Unknown clients are
refused after the failure threshold and grace by default. Actual store overflow
refuses them immediately. AppSec has a separate policy; inspection timeouts do
not receive outage grace.

Live clean answers are cached for 60 seconds by default; ban/captcha answers use
the smaller of the configured TTL and remaining decision duration. There is no
push invalidation. Live misses and every none lookup depend on LAPI latency and
refuse on query errors; stream needs memory for full snapshots. Middleware
failure/AppSec options enter the engine fingerprint, so distinct policies can
duplicate polling. A router policy cannot relax stricter entrypoint security
decisions; transport read deadlines are handled separately as described below.

AppSec defaults to a 1 MiB prefix and HTTP 413 for oversized bodies; explicit
partial inspection leaves the rest uninspected. Reading and inspection share a
3-second budget. Accepted requests preserve server deadlines by default
(`crowdsecAppsecReadTimeoutSeconds: 0`). Positive values explicitly replace them
with an absolute deadline from AppSec handling after IP checks. On inspection
expiry Gate interrupts stalled reads where `SetReadDeadline` is supported;
unsupported writers rely on server deadlines.

See [precise limits and policies](security-runtime.EN.md), the
[option reference](configuration.EN.md) and
[optional dashboard navigation](dashboard-menu.EN.md). Traefik logs can feed
CrowdSec detection after acquisition is configured; distinguish already blocked
responses using the remediation marker to avoid a detection loop.
