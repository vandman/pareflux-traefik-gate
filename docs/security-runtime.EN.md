<!-- FR: Explique les limites et preuves du moteur. EN: Explains engine limits and evidence. Called by: operators; Calls: configuration reference. -->
# Protection runtime and failure policies

[Français](security-runtime.FR.md) · [Configuration](configuration.EN.md)

## Engine lifecycle and decisions

Gate needs CrowdSec; Control is the optional console. Identical resolved upstream
configurations share one engine, synchronization workers and cache. Different
keys or certificates create separate engines. Releasing the last Traefik
configuration context cancels workers and outstanding HTTP calls.

Stream engines perform an initial synchronization before reporting healthy.
Every poll requests a full snapshot, avoiding lost incremental changes during
reloads or between consumers. The default interval is 60 seconds; shorter
intervals increase LAPI and Traefik/Yaegi work. `alone` polls the Central API
every two hours and uses the same decision store.

Active decisions are indexed by ID and IPv4/IPv6 prefix. Ban takes precedence
over captcha, including overlapping ranges. Removing one ID does not remove
another applicable decision. Malformed addresses, durations and unsupported
scopes are skipped and counted in logs and `skipped_decisions`.

The store never evicts active bans. `streamDecisionCapacity` defaults to 262144
(maximum 1000000). Overflow preserves known bans and **immediately refuses unknown
clients**, with an explicit error log, until a complete snapshot fits. Increasing
feed subscriptions therefore requires monitoring counts and sizing capacity.
There is no allow-unknown-on-overflow option.

Snapshots are decoded entry by entry; truncation, duplicate root keys or excessive
values never replace active decisions. JSON operations are limited to 64 KiB plus
native read-ahead buffering. Response size is limited to 512 bytes per configured
slot plus 1 MiB, with a 16 MiB minimum and 256 MiB maximum. An unusually large
response remains a synchronization error even if its decision count fits.

## Choosing live or stream

`live` avoids transferring a full decision feed but cache misses depend on LAPI
latency and availability. Clean results remain cached for `defaultDecisionSeconds`
(60 seconds by default); bans/captchas are cached for the smaller of their
remaining duration and that setting. At zero, neither bans nor clean
results are cached. There is no live push invalidation: adding or
removing a decision does not invalidate an existing cached answer. `none` removes
this cache delay and requires a LAPI lookup for every request. Existing cache
hits in `live` continue to work during a LAPI outage; misses refuse on query
failure, with no configurable live fail-open policy.

`stream` performs local IP/range lookups without waiting for LAPI per request,
but new or removed bans depend on the next successful full snapshot. It needs
memory for the complete feed and continues enforcing locally unexpired decisions
during an outage. Expiration removes the match even without a refresh; the
unknown-client outage policy then applies independently. Choose according to
feed size, decision freshness, request load and the required outage policy;
neither mode removes the separate AppSec dependency when inspection is enabled.

Failure and AppSec options belong to each middleware configuration and also enter
the engine fingerprint. Different policies can therefore create separate engines
and duplicate full-snapshot polling even against the same LAPI. A permissive
router middleware cannot relax a stricter middleware already attached to its
entrypoint: both execute when their policies differ. Scope distinct policies to
the appropriate routers or separate entrypoints; identical policies execute once.
This restriction concerns middleware security decisions, not transport deadlines.
Engine registration is logged at INFO with the mode and active engine count; reuse
is logged at DEBUG. Different policies or credentials explain additional engines;
logs never expose their fingerprint or credentials.

For live traffic, explicitly consider `httpTimeoutSeconds: 1` or `2` to bound
cache-miss latency (the shared LAPI/CAPI default remains 10 seconds). Keep
`defaultDecisionSeconds: 60` for a bounded cache delay, or choose `0` when every
request must query LAPI. For stream, choose `updateIntervalSeconds` for decision
freshness and use `crowdsecStreamUnreachableBlock` for the required outage behavior.
AppSec failure settings apply independently; none permits actual security bans.

```yaml
crowdsecMode: live
httpTimeoutSeconds: 2
defaultDecisionSeconds: 60
```

## Upstream failures

A refusal during an upstream failure protects traffic when Gate cannot verify
it; it does not necessarily mean that Gate itself crashed.

| Situation | Default behavior |
| --- | --- |
| Stream startup has never synchronized successfully | Refuse unknown clients |
| Stream outage after successful synchronization | Keep unexpired bans; refuse unknown clients only after **both** more than 3 consecutive failures and more than 60 seconds since last success |
| `updateMaxFailure: -1` | Disable the failure-count transition; the age grace alone does not make a previously healthy stream fail closed |
| AppSec connection establishment failure or HTTP 502/503/504 | After a successful inspection, allow grace while elapsed time is at most 60 seconds **or** the failure count is at most 3; after both are exceeded, refuse |
| AppSec inspection timeout, HTTP 500 or security refusal | No outage grace; refuse |
| Live/none LAPI query failure | Refuse |

`failureGraceSeconds` and `updateMaxFailure` change those defaults. Setting
`updateMaxFailure: -1` also leaves qualifying AppSec errors within grace after
an initial success. Setting `crowdsecStreamUnreachableBlock: false` allows
unknown clients during stream outages. `crowdsecAppsecUnreachableBlock: false`
permits connection establishment failures; `crowdsecAppsecFailureBlock: false`
permits HTTP 502/503/504. Neither permits inspection timeouts, HTTP 500 or attacks.
Do not confuse the configurable ban status with technical 408/413/503 responses.

## AppSec inspection

| Limit | Default / bound |
| --- | --- |
| Body prefix inspected | 1 MiB; configurable up to 16 MiB |
| Oversized body | HTTP 413 unless partial inspection is explicitly configured |
| Body reading plus inspection budget | 3 seconds; client cancellation propagates |
| Shared buffer memory | 64 MiB per Traefik process |
| Concurrent body readers | 1024 per Traefik process |
| Buffered bodies per client | 4 per IPv4 address or IPv6 /64; IPv6 /48 quota is four times that value |
| Client quota records | At most 4096; idle entries are removed |
| Post-inspection read deadline | `0`: preserve the existing server deadline; explicit positive values override it |

Bodyless requests still receive metadata inspection without consuming the body
quota. gRPC or WebSocket MIME/Upgrade headers do not exempt a body. Cookies and
`Authorization` are forwarded to the trusted AppSec engine so rules can inspect
those fields. Keep AppSec private, protect its transport across untrusted networks,
and disable sensitive-header logging. Proxy credentials are not forwarded.

One replay buffer uses progressively reserved 8 KiB chunks, up to the body limit
plus one detection byte. It is released after both AppSec and backend replay
writers finish consuming it, without waiting for the backend response. Four
parallel bodies share a quota behind an IPv4 NAT/CGNAT; adjust
`crowdsecAppsecMaxConcurrentPerClient` for legitimate parallel uploads while
considering the global limits.

By default, `crowdsecAppsecReadTimeoutSeconds: 0` preserves existing Traefik
read deadlines on accepted requests, including shorter deadlines. Keep a **finite
Traefik entrypoint read timeout**, for example 60 seconds, suited to upload size
and minimum transfer speed. On any inspection error, Gate expires
the read deadline immediately where supported, allowing stalled network readers
to release their slots, buffers and client quotas before more bytes arrive.

An explicit positive value opts into replacing transport deadlines. Its initial
deadline covers the inspection budget; an accepted request then gets an absolute
body deadline measured from AppSec handling after IP checks. It does not restart
after inspection or per chunk and can extend a shorter server deadline.
`SetReadDeadline` support is required (including through `Unwrap`). Unsupported
writers retain server deadlines; the inspection budget still refuses the request,
but an uninterruptible wrapped reader retains its bounded allocation until its
read actually ends. Server deadlines remain necessary for this limitation.

Reader admission and buffer bytes are separate bounds. Distributed clients can
still exhaust all readers (256 IPv4 addresses or 64 IPv6 /48 allocations at
four bodies per client), potentially until the entrypoint timeout. This limits
resource use; it is not a guarantee of availability against distributed floods.

Keep rejection on sensitive routes. Declare partial inspection only for precise
upload hosts, anchored paths and methods, for example:

```yaml
crowdsecAppsecBodyExceptions:
  - host: registry.example.org
    pathRegexp: '^/v2/.*/blobs/uploads(?:/.*)?$'
    methods: [POST, PATCH, PUT]
```

Up to 32 exceptions are accepted. They retain IP checks, metadata and prefix
inspection; remaining bytes are **not inspected**. Partial responses carry
`X-Pareflux-Appsec-Inspection: partial` and do not confirm full inspection in
dashboard status. `crowdsecAppsecBodyLimitAction: partial` applies to the whole
middleware, so reserve it for dedicated upload routes. A zero body limit inspects
metadata only. `crowdsecAppsecBodyExcludedContentTypes` defaults to `[]` and is
ignored; it cannot bypass inspection. Identical entrypoint/router protection
policies are executed once.

Body exceptions do not bypass AppSec content-type rules. An enabled CRS policy
can still reject `application/octet-stream`; configure accepted upload MIME types
in the AppSec ruleset as appropriate for the application.

## Cache and administration

TTL/Redis accelerates live lookups and captcha results only. Configurations use
separate versioned Redis namespaces; Redis eviction cannot remove stream bans.
The local TTL cache examines up to 64 positions for expired entries before
evicting its oldest entry. Beyond that window, a valid cached lookup or captcha
result may be evicted; active stream bans remain in their separate store.

Before enforcing outage refusals, configure a narrowly scoped, verified
`clientTrustedIps` management address if needed. It bypasses IP bans but remains subject to enabled AppSec inspection and its
outage policy. `forwardedHeadersTrustedIps` only permits a real upstream HTTP
proxy to provide visitor identity; it does not exempt its visitors. A NAT router
is not such a proxy. Never trust arbitrary public networks.

## Dashboard evidence and discovery

The dashboard separates Control connectivity, decision synchronization and this
request's AppSec inspection. An old healthy engine cannot confirm a new one.
Signed `range_decisions` refers only to the matching private menu engine: active
references, fresh synchronization, no failures and no overflow. Copy the actual
protection middleware's engine options into navigation instances.

Discovery requires a shared key of at least 32 bytes and a private registration
route restricted to Control. Requests and responses are HMAC signed, timestamped
and nonce-bound; replayed and expired announcements are rejected. Nonces remain
recorded for 120 seconds, covering the full timestamp acceptance window. Links expire
after 90 seconds without renewal even if an old health probe succeeded. No user
cookies or SSO credentials are exchanged. See the
[complete dashboard setup](dashboard-menu.EN.md).

## HTTP and Redis boundaries

LAPI and AppSec HTTP clients refuse redirects; a different destination cannot
receive their keys or validate an inspection. Plain HTTP exposes LAPI keys and
AppSec keys, cookies and `Authorization` to the network path. Use it only on an
isolated, trusted private network; use verified TLS across any untrusted boundary,
and never expose these endpoints publicly. Each transport allows at most 64
active connections per destination.

Live/none lookups follow visitor cancellation and engine shutdown. Concurrent
lookups for one IP share a result; cancellation of a waiting visitor does not
cancel another visitor's lookup. Each engine allows at most 64 distinct active
lookups; saturation returns HTTP 503 with `Retry-After: 1`.
LAPI query failures use the configured refusal status and `TECHNICAL_ISSUE`
reason; genuine decisions retain the `LAPI` reason and ban/captcha behavior.
The existing global dropped counter aggregates refusals counted by Gate,
including LAPI technical refusals, bans and captcha challenges. It has no
reason-specific breakdown and is not an exhaustive count of every 408/413/503
returned by the body inspection path.
When a visitor cancels during a LAPI lookup, that lookup writes no refusal or
remediation marker and increments no dropped counter. This guarantee does not
cover earlier cache-hit handling. An upstream HTTP timeout while the visitor remains connected
still produces a technical refusal.

Redis replies require CRLF and are limited to 1024-byte response lines and
64 KiB bulk values. Invalid or oversized replies fail the lookup before allocating
the declared bulk size. The configured Redis failure policy still applies.
