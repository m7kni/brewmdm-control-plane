---
kind: reference
reader: operator
---

# Control-plane monitoring

The control plane exports OTLP metrics, traces and structured logs. All three signals share one
resolved resource. Use `service.name` (default `brewmdm-control-plane`), `service.version`, and
`deployment.environment.name` to keep environments and releases separate. `service.instance.id` is
a fresh cryptographically random UUIDv4 for each process runtime, shared across its three signals;
it is not a hostname or the persisted installation identity and cannot be overridden.

## Closed resource environment configuration

Set `BREWMDM_TELEMETRY_ENVIRONMENT=preprod` on a pre-production daemon and
`BREWMDM_TELEMETRY_ENVIRONMENT=production` on the prod daemon. Keep
`BREWMDM_DEPLOYMENT_ENVIRONMENT=production` on both. The telemetry setting changes the exported
label only. It does not enable development behaviour, change service names or relabel the asset
sidecar.

`OTEL_SERVICE_NAME` takes precedence over `service.name` in `OTEL_RESOURCE_ATTRIBUTES`, which takes
precedence over the default. Allowed service names are `brewmdm-control-plane` and exactly
`brewmdm-control-plane-<environment>`, where the suffix matches `BREWMDM_DEPLOYMENT_ENVIRONMENT`,
not the telemetry label. Both supplied names are validated, even when one is shadowed. Gateway
request log identity fields use the same resolved resource.

`OTEL_RESOURCE_ATTRIBUTES` accepts only the following comma-separated `key=value` pairs:

| Key | Value and exported type |
| --- | --- |
| `service.name` | One of the service names above; string |
| `service.version` | Exact match to the application's release version; string |
| `deployment.environment.name` | Exact match to the effective telemetry label; string |
| `runtime.name` | `go`, matching the application runtime; string |
| `brewmdm.schema.version` | Canonical `1`; exported as integer 1, not string |

The last four fields are application-owned assertions, not overrides. Attribute values support
percent decoding; surrounding key/value whitespace is trimmed before decoding. `OTEL_SERVICE_NAME`
is trimmed but not percent-decoded. Empty environment variables mean no override. Unknown keys,
duplicate keys, empty values, malformed pairs/escapes and authority conflicts reject startup with
a fixed error before exporter construction, without reporting keys, supplied values or parser
causes. In particular, `service.instance.id`, host/process identity and arbitrary extra resource
attributes are not accepted. Do not put secrets or device identifiers in telemetry configuration.

## Refused configuration and startup observations

A daemon rejected by process-configuration validation cannot use the normal deployment identity.
Its failure-only telemetry runtime reserves `service.name=brewmdm-control-plane-bootstrap`,
`service.version=unknown`, `deployment.environment.name=unknown`, `runtime.name=go`, and integer
`brewmdm.schema.version=1`, with a private fresh random runtime UUID. This diagnostic identity is
not a deployment/version override and is not accepted by the normal resource configuration above.
Only this exceptional path ignores `OTEL_RESOURCE_ATTRIBUTES` and `OTEL_SERVICE_NAME`. The SDK
merges environment attributes even with an explicit resource, so these two identity inputs are
suppressed during provider construction and restored afterward; exporter endpoint/options remain
unchanged. No database, router or worker starts on this path. A typed configuration refusal carries
a closed key/rule, ends its step span, and flushes all three signals under the bounded shutdown
before the original configuration error still exits the process with status 1.

Exporter construction or delivery failure is an explicitly **undeliverable** boundary, not durable
error delivery. There is no stderr fallback, raw-error report or spool. A quiet failed process does
not prove that the collector received a refusal. Normal resource validation, precedence and global
diagnostic scrubbing are unchanged.

When both apply, an inner service cause takes precedence over `supervision.shutdown-timeout`
(see `cmd/brewmdmd/startup_observation.go`).

Successful daemon assembly emits one mounted-surface summary: MDM on/off, ADE enrolment mounted or
its closed not-mounted reason, DDM on/off, and asset origin configured/unconfigured (never its URL).
The summary does not report the owner ADE onboarding routes. Schema application emits
validated source digests before/after, committed forward steps and measured application duration.
Fresh authoritative creation applies zero forward steps. Unknown stored digests stay `unknown`;
a failed later transaction reports only the already committed checkpoint, never attempted steps.

## Browser diagnostics

To investigate a slow console journey, create a Grafana Frontend Observability application
named `brewmdm-console`. Limit its allowed origins to the console sites and turn off geolocation.
Set `BREWMDM_FARO_COLLECTOR_URL` to the application's public ingestion URL and restart the daemon.
Anyone loading the console can read that URL. Never substitute an administrative token.

For [masked session replay](https://grafana.com/docs/grafana-cloud/observe-and-act/monitor-applications/session-replay/),
restrict recording access, inform operators and obtain any required consent before setting
`BREWMDM_FARO_REPLAY_ENABLED=true`. The account menu shows the deployment setting.
Restart the daemon and reload existing tabs after changing either setting.
Set replay to `false` to retain diagnostics without recording. Remove both settings to stop collection.

The browser loads the SDK after an operator enters the console with a general session.
Sign-in and employee enrolment pages do not start it. Each page load or new operator gets
a fresh session ID. Long-running tabs renew their session on activity when nearing idle or lifetime
limits. Background polls do not extend the diagnostics session's idle clock.
All eligible sessions are sampled. Delivery depends on browser support,
connectivity and collector availability. A failed upload does not block console work.

1. In Frontend Observability, select the application, environment and release. Open a session.
   Look for the starting viewport group, display density and theme. Views and pages use stable
   route names, such as `fleet`. The browser sends no record paths, search terms or operator IDs.
2. Use `view_changed` to follow pages and `console.action` to locate navigation, searches and
   repeated clicks. Use Web Vitals, document and resource timings and error types to narrow the
   problem. Error fingerprints can identify the generated script position. Raw exception
   messages, stack traces and console output stay in the browser.
3. For a slow or failed `console.request`, inspect the initiating view
   (`request_view`), method, status and `duration_ms`. The event's `request_kind` and the
   client span's `request.kind` distinguish `background` polls from `foreground` requests.
   Status zero means no response arrived. The console omits authentication and step-up
   requests and adds no tracing headers. When you have a `request_id`, follow the steps below.
   Either trace may be absent if the backend sampled it out.
4. For recorded sessions, open the replay to inspect movement, clicks, scrolling and layout
   changes. A fixed stylesheet approximates the layout. Text is masked apart from approved
   navigation labels. The recorder excludes form values and original assets. Use the view
   and event list when a hidden control makes the replay hard to interpret.

### Match a browser request to a server trace

The browser and server have independent traces. Use the request ID from the browser event
to find the access log named `brewmdm.http.request.completed`. The log field is
`http.request.id` (often `http_request_id` in Loki). Check the release, environment, method,
route and response status. Use the same ID to find the spans in Tempo. Replace
`REQUEST_ID` in each TraceQL query.

```traceql
{ resource.service.name = "brewmdm-console" && span.request.id = "REQUEST_ID" }
```

```traceql
{ resource.service.name = "brewmdm-control-plane" && span.http.request.id = "REQUEST_ID" }
```

If you changed the server service name, use it in the second query. Use the server span's
trace ID and span ID to find the separate `brewmdm.request.completed` log. Check both IDs.
The access log can lack trace context. Several requests can share a route and timestamp.

## Health probes

`GET /healthz` proves that the process can serve HTTP. `GET /readyz` proves aggregate readiness:
it returns 200 only when this node is serving, the database answers, the database session can write
and the node has not been told to stop. Otherwise it returns 503. The JSON field
`status` is `ready` or `not-ready` and never says which check failed. Point a load balancer's health check at `/readyz` on each node.
`GET /readyz/database` reports `dependency` as `database` and `status` as `ready` or
`not-ready`. It never returns a host, database name, driver error or credential detail.
A future managed-device domain attaches as another named dependency without changing the database
contract or assuming that Homebrew is the only managed subject.

Start with an external probe every 30 seconds. Warn after two consecutive failures of `/healthz` or
`/readyz/database`; page when the condition persists for five minutes. A failing database probe
with a healthy process probe distinguishes a dependency incident from a process or routing incident.

### Why the unsigned check-in probe returns 400

A monitor can send an empty, unsigned `PUT /mdm/v1/checkin` to check that the device route
is reachable and refuses unauthenticated traffic. The expected response is HTTP 400
with an empty body. A 2xx response needs investigation. These probes never add to the
affected device count.

Check the `error.type` on the refusal log or the `cause` on `brewmdm.refusals`.
`checkin-signature-missing` means the request lacked a signature header.
`checkin-signature-refused` means a signature was supplied and refused.
The check-in policy counter groups both under `signature-refused`. Frequency alone
cannot tell you whether devices are affected.

### Device check-in warnings

**Settings > System** and the health banner count active devices with a check-in warning.
Open a device’s MDM enrolment to see the reason. The server verifies the signature
over the request body and matches the exact signing certificate to the current device
enrolment. A certificate refusal, including an expired or not yet valid certificate,
raises a warning immediately. A missing or invalid signature leaves no proof of identity.
Those refusals stay in telemetry. A zero count cannot rule out failures before authentication.

Other signed requests that return HTTP 4xx raise a warning on the second refusal since
the last successful CheckIn or Connect. A missing declaration, a GetToken policy
refusal and a UserAuthenticate exchange leave the warning unchanged. An empty HTTP 410
on the initial [UserAuthenticate](https://developer.apple.com/documentation/devicemanagement/user-authenticate)
declines management of that network user for the login session.

A successful CheckIn or Connect clears the warning across all servers. A service error
acknowledged with HTTP 200 leaves it in place. If the database is busy, the server
limits how long it waits to record or clear a warning. The device still receives the
original reply and the console may show stale information until the next check-in.

## Request signal

`brewmdm.http.server.requests` is a monotonic counter with the closed attributes
`http.request.method`, `http.route`, `http.response.status_code`, and, when present, `error.type`.
Start with these alerts:

- page when 5xx responses exceed 1% of at least 100 non-probe requests over five minutes;
- warn when any canonical route has five or more 5xx responses over five minutes;
- warn when a normally active environment records no non-probe request increments for 15 minutes.

The example dashboard in [`examples/otlp-control-plane-dashboard.json`](examples/otlp-control-plane-dashboard.json)
contains the corresponding rate, error-ratio, and route panels. Adapt label spellings only at the OTLP
backend boundary; do not rewrite application metric names. The request counter declares unit
`{request}` and the existing duration histogram `http.server.request.duration` declares unit `s`.

For a `checkin-body-refused` warning, look at `brewmdm.mdm.body_refusal` on the log or trace.
`too-large` means the declared length or the body exceeded the check-in size limit. Look for
`mdm.enrolment.id` in that log entry. It appears only when the server verified a TLS client
certificate and matched it to an active device enrolment. If a proxy terminates TLS, the server
may have no verified client certificate. The incomplete body cannot prove who sent it.

`read-failed` means the server could not finish reading the request. This warning has no enrolment id.

## Metric names, translation and reference inventory

The [Grafana Cloud OTLP format documentation](https://grafana.com/docs/grafana-cloud/send-data/otlp/otlp-format-considerations/)
and its linked [OTel Prometheus compatibility specification](https://github.com/open-telemetry/opentelemetry-specification/blob/v1.33.0/specification/compatibility/prometheus_and_openmetrics.md#sums)
were retrieved on 2026-11-03, before normalization. Under their documented default, dots become
underscores, units contribute suffixes, braced count units are omitted, and monotonic sums have one
`_total`: an existing `_total` suffix is retained, not doubled. The following source normalization
therefore preserves the documented default backend series and existing measurement values:

| Previous OTel instrument | Current OTel instrument | Unit | Default backend name |
| --- | --- | --- | --- |
| `brewmdm_mdm_layer_evaluations_total` | `brewmdm.mdm.layer.evaluations` | `{evaluation}` | `brewmdm_mdm_layer_evaluations_total` |
| `brewmdm_mdm_layer_withheld_revocations` | `brewmdm.mdm.layer.withheld.revocations` | `{revocation}` | `brewmdm_mdm_layer_withheld_revocations_total` |
| `brewmdm_mdm_layer_unit_rejections_total` | `brewmdm.mdm.layer.unit.rejections` | `{rejection}` | `brewmdm_mdm_layer_unit_rejections_total` |
| `brewmdm_mdm_layer_targeting_heads` | `brewmdm.mdm.layer.targeting.heads` | `{head}` | `brewmdm_mdm_layer_targeting_heads` |
| `brewmdm_mdm_layer_withheld_revocation_oldest_age_seconds` | `brewmdm.mdm.layer.withheld.revocation.oldest.age` | `s` | `brewmdm_mdm_layer_withheld_revocation_oldest_age_seconds` |
| `brewmdm.http.server.requests` (unchanged) | `brewmdm.http.server.requests` | `{request}` | `brewmdm_http_server_requests_total` |
| `brewmdm.mdm.asset.requests` (unchanged) | `brewmdm.mdm.asset.requests` | `{request}` | `brewmdm_mdm_asset_requests_total` |

The repository-owned reference inventory is the three request queries and starter alert conditions
in the example dashboard, and the request alerts in this guide. Their translated request series
remains correct and unchanged. No repository-owned executable alert/dashboard references the old
layer instrument names. A monitoring guide that you write for your own deployment
must distinguish the request instrument's OTel name from the translated backend name.
This inventory is source evidence, not an inventory of externally managed Grafana objects or an
observation of live series. Backend support-configured translation settings may differ from the
documented default; inspect those separately before changing external queries.

## Other instruments

These are the OTel instrument names before any backend translation.

| OTel instrument | Unit | Attributes | Kind | Measurement |
| --- | --- | --- | --- | --- |
| `brewmdm_db_pool_acquired` | `{connection}` | `db.pool.role` | Gauge | Reports the number of connections currently checked out. |
| `brewmdm_db_pool_idle` | `{connection}` | `db.pool.role` | Gauge | Reports the number of idle connections in the pool. |
| `brewmdm_db_pool_max` | `{connection}` | `db.pool.role` | Gauge | Reports the configured connection limit for the pool. |
| `brewmdm_db_pool_acquire_wait_cumulative_seconds` | `s` | `db.pool.role` | Gauge | Reports total time spent waiting for successful acquisitions when the pool was empty. |
| `brewmdm.report.digest.recipients` | `{recipient}` | `outcome` | Counter | Counts digest recipients by final outcome: `sent`, `failed`, or `suppressed` when the contact or its user was no longer eligible at dispatch. |
| `brewmdm.policy.key.unavailable` | `{device}` | None | Counter | Counts Macs that a policy publication left without new policy because the server cannot sign with the key they hold. The log line of the same name gives the key's epoch. |
| `brewmdm.refusals` | None | `surface`, `step`, `cause` | Counter | Counts recorded refusals, excluding caller cancellations of console reads. |
| `brewmdm.ade.failures` | None | `step`, `cause`, optional `http.response.status_code` | Counter | Counts recorded ADE failures, with the HTTP status when available. |
| `http.client.request.duration` | `s` | `server.address`, optional `http.response.status_code` | Histogram | Measures each instrumented outbound HTTP round trip through response body completion, close, cancellation or transport failure. |
| `mdm.push.attempts` | `{attempt}` | `mdm.push.outcome`, `error.stage`, `error.type` | Counter | Counts recorded MDM push outcomes before durable queue completion, including failures before a send. |
| `brewmdm.mdm.checkin.policy` | None | `reason`, `service`, `channel` | Counter | Counts check-in observations of refusals, unavailability and channels held by policy. |
| `brewmdm.nodes.live` | `{node}` | None | Gauge | Reports how many control plane nodes this node saw live at its last heartbeat, itself included. |
| `brewmdm.nodes.maintenance.lease.held` | `{lease}` | None | Gauge | Reports 1 while this node holds the maintenance lease and runs the scheduled work, and 0 otherwise. |
| `brewmdm.nodes.schema.current` | `{node}` | None | Gauge | Reports 1 while the committed schema is the one this node was built for and 0 otherwise. |
| `brewmdm.nodes.superseded.waiting` | `{node}` | None | Gauge | Reports 1 while this node keeps serving a schema a newer release has replaced, because no node of that release is serving yet, and 0 otherwise. |
| `brewmdm.nodes.handovers` | `{handover}` | `reason` | Counter | Counts the times this node stopped taking work while another node was serving, by reason: `shutdown` or `superseded`. |
| `brewmdm.delivery.deferred` | None | `reason` | Counter | Counts queued work handoffs deferred to the next check-in after exhausting the bounded recheck budget, by reason: `busy`, `timeout` or `unavailable`. |

The four pool gauges keep their underscore names because published metric names are contracts.
`brewmdm_db_pool_acquire_wait_cumulative_seconds` is cumulative over the lifetime of its pool, not
an instantaneous wait.

### Delivery timeout rate

With cumulative OTLP export (the default), the serving control plane publishes a zero for each
`brewmdm.delivery.deferred` reason before the first deferral. The asset sidecar and operator commands
do not initialise these series. Under the default Prometheus translation, measure timeout deferrals
per second by taking the rate for each instance before summing:

```promql
sum(rate(brewmdm_delivery_deferred_total{reason="timeout",deployment_environment_name="production"}[5m]))
```

The rate needs at least two samples. No data does not mean zero deferrals, and a measured zero is
not a readiness or traffic check. Do not replace missing samples with zero.

## Go runtime metrics

The runtime instrumentation uses its explicit telemetry meter provider, registered once before
provider publication. It exports `go.memory.used`, `go.memory.limit` (only when a limit exists),
`go.memory.allocated`, `go.memory.allocations`, `go.memory.gc.goal`, `go.goroutine.count`,
`go.processor.limit`, and `go.config.gogc`, with the package's declared byte/count/percent units.
These are numeric runtime measurements, not host or installation identity. The instrumentation
registers collection callbacks; it has no independent polling worker or stop handle. Telemetry
shutdown performs final metric collection and stops the SDK reader/export pipeline before
shutting down traces and then logs. No additional runtime scheduler producer is enabled.
The package's optional deprecated-metric environment switch is not needed; leave
`OTEL_GO_X_DEPRECATED_RUNTIME_METRICS` unset to use the current dot-named runtime instruments only.

## Maintenance signal

Poll the authenticated `GET /api/v1/maintenance/health` projection every five minutes from an Owner
session monitor. It returns four closed domains: `external_device_metadata`,
`quota`, `retention`, and `transient`. It adds `ade_device_sync` only when
Apple MDM is configured (the scheduled sync ships on with it) and a stored ADE token is associated with an ADE server. ADE sync is
`overdue` when a daily run has not been admitted within the grace in `api/ade-sync-limits.v1.json`.
Warn when any domain is `overdue`, has an `expired` lease, has a `lastErrorClass` other than `none`,
or reports `backlogState=possible`. Keep `unknown` distinct from healthy: it means there is not yet
enough durable evidence to classify the domain. See the
[maintenance health runbook](runbooks/maintenance-health.md) for durable read-back and triage.

## Background worker ticks

The closed background `worker.domain` values are `outbox`, `magic-link`, `recovery`, `report`,
`maintenance`, `maintenance-scheduler`, `mdm-layer-composer`, `service-certificate-renewal`,
`status-subscription-recomputation`, `ade-sync-scheduler`, `mdm-maintenance`, `mdm-push-dispatch`,
`mdm-profile-reconcile` and `mdm-enrolment-lock`. The last four record failed ticks only: a failed
tick is retried, waiting longer while the failures repeat (at most 5 minutes for `mdm-maintenance`,
1 minute for `mdm-enrolment-lock` and 30 seconds for the other two), so a steady `failed` count on
one of them is a persistent fault.

For the supervised maintenance and catalogue runners, the `maintenance` start, completion and
failure lifecycle observations are log lines only. They do not increment the tick counter, record
a tick duration or create a span. Separate per-tick observations can also use `maintenance`:
inventory rollup repair records tick outcomes, and automatic remediation, vetted command retention
and advisory refresh record failed ticks.

- `brewmdm.worker.ticks` (`{tick}`) counts each ended tick with `domain` and `outcome`: `idle` (a
  poll that found nothing to do), `completed`, `failed` or `interrupted`, plus `cause` on a failure.
  A maintenance scheduler domain that is not due records nothing; worker start and exit are log
  lines only and are not counted.
- `brewmdm.worker.tick.duration` (`s`) records each tick that did work, with `domain` and `outcome`,
  in second-scale buckets from 5 ms to 300 s.
- A tick that did work is one root span, `brewmdm.worker.<domain>`. A failure marks it Error and
  carries `error.type`; maintenance scheduler spans also carry `maintenance.domain`.
- A failed tick logs `brewmdm.worker.tick` at warn with `worker.domain`, `worker.outcome` and
  `error.type`. Idle, completed and interrupted ticks log at debug.

Causes are closed. `unavailable` is shared across workers. The maintenance scheduler uses the
bounded classes `task-failed`, `lease-renewal-failed`, `schedule-invalid` and `storage-unavailable`.
MDM push dispatch also uses `storage-unavailable`. A tick failure recorded while the worker's
context is already cancelled (process shutdown) is classified `interrupted`, never `failed`: it logs
at debug and its span is not Error. Maintenance scheduler
failures are recorded on these signals as well as in the durable run row that the health
projection reads; a store fault that prevents writing that row is still reported here as
`storage-unavailable`. No signal carries the error, a run identifier or any payload. Warn when
`brewmdm.worker.ticks{outcome="failed"}` increases for any domain over 15 minutes.

## Control plane nodes

Each control plane process is a node. A node records itself in the database when its start-up checks
pass, writes a heartbeat every 10 seconds on the database clock and removes its record on a clean
stop. A node is live while its last heartbeat is less than 30 seconds old. Settings > System lists the
nodes, and `GET /api/v1/system/nodes` returns the same view to a caller with `governance.read`.

A node that was told to stop, or that a newer release replaced, leaves the list once it is no longer
live. A node that disappears without stopping shows as not responding until a node started after it
has served for 15 minutes, or for 24 hours when none has. Give a stopping process at least 30 seconds
before the host kills it, for example with `stop_grace_period` in Compose: a process that is killed
first does not remove its record.

Every node exports the five `brewmdm.nodes.*` instruments above, so each series carries the
node's own `service.instance.id`, which is also the node id the console shows. With the default
translation the backend names are `brewmdm_nodes_live`, `brewmdm_nodes_maintenance_lease_held`,
`brewmdm_nodes_schema_current`, `brewmdm_nodes_superseded_waiting` and
`brewmdm_nodes_handovers_total`.

Alert on three conditions:

| Alert | Condition | For | Meaning |
| --- | --- | --- | --- |
| No maintenance lease holder | `sum(brewmdm_nodes_maintenance_lease_held) == 0` | 2 minutes | No node is running scheduled work. Check that a node is live and can write to the database. |
| Nodes on differing schemas | `min(brewmdm_nodes_schema_current) == 0` | 10 minutes | A node is still running against a schema it was not built for. During an upgrade this clears when the older node stops; if it persists, stop that node. |
| Scheduled work has stalled | `(sum(increase(brewmdm_worker_ticks_total{domain="status-subscription-recomputation",outcome!="failed",outcome!="interrupted"}[15m])) or vector(0)) == 0` | 5 minutes | A node can hold the lease and renew it while its MDM maintenance pass is stuck or keeps failing. Restart the node that Settings > System marks as running the scheduled work; another node then takes over. If the alert continues, the fault is not in that one node: look for `brewmdm.worker.tick` warnings in the log of the node that took over. |

Add the third alert only where MDM is configured: without MDM it always fires. It watches one step of the
maintenance pass, which runs about once a minute on the node that runs the scheduled work. The query counts
each time that step succeeds, including when it finds nothing to do, and leaves out failed ticks.
`or vector(0)` makes it fire when no success has been recorded at all. A pass can also fail after this step.
That does not fire this alert, but it records a failed `mdm-maintenance` tick, so also set the
[failed tick warning](#background-worker-ticks).

The first two expressions return no data when no node sends telemetry, so have your alerting treat missing
data as a fault. The third fires.

Scheduled work (the periodic sweeps, syncs and the daily advisory refresh) runs on one node: the one
that holds the maintenance lease. The holder renews the lease every 10 seconds, and the lease frees
itself 30 seconds after the last renewal. A holder that cannot renew stops its scheduled work after
25 seconds, before the lease can pass to another node. Every node without the lease asks for it every
10 seconds, so another node takes over within 45 seconds of the holder being lost. A deployment with
one node takes the lease when it starts and keeps it. The daily advisory refresh is due 24 hours after
the last stored one, so a restart or a new holder neither repeats it nor puts it off. Work that
devices and people wait on (requests, push delivery, the outbox, audit streaming) runs on every node.

Settings > System marks the node that runs the scheduled work. When no node has held the lease for 60
seconds the panel and the health strip say so.

A node that is told to stop while another node is serving reports not ready at once and keeps
answering requests for `system.shutdownDrainSeconds` (5 by default, set in Settings) before it shuts
down. Set that a little longer than the load balancer takes to act on a failed readiness check. A
deployment with one node does not wait.

A node serves only while the database schema is the one it was built for. When a node of a newer
release starts, it migrates the database and then begins to serve. Each older node sees both at its
next heartbeat, drains in the same way and exits with status 1, recorded as
`supervision.superseded`, so that its supervisor can replace it with the new image. The old image
does not start again on the migrated database. Between the migration and the end of the drain, an
older node can fail a request that touches a changed table.

If the newer node migrated the database and is not serving, the older nodes keep answering requests
and stop the scheduled work. Settings > System and the health strip say so, and
`brewmdm.nodes.superseded.waiting` reports 1. Get a node of the newer release serving to end it.

## Trace defaults

The default sampler keeps every application request trace but drops `/healthz`, `/readyz`, and
`/readyz/database` probe spans. A request's server span continues the inbound W3C trace: behind
Cloudflare, the edge's spans and the server's spans are one trace. The inbound sampled flag never
decides whether the server keeps a span. This keeps liveness traffic from dominating trace volume while
keeping every non-probe trace.

### Sampling ratio

`BREWMDM_TRACE_SAMPLE_RATIO` sets the share of request traces the server keeps and exports. It is a
plain decimal from `0` to `1` inclusive (`0`, `0.25`, `1`) and defaults to `1`, so an unset key
exports exactly what the server exported before the key existed. Any other value, including a
negative number, a number above `1`, an exponent or text, stops the server at start-up with a
configuration refusal for that key.

The sampler applies `TraceIDRatioBased(ratio)` behind the probe drop:

- A span under a local parent keeps that parent's decision. A root span, and a server span under an
  inbound `traceparent`, are judged by the ratio: an inbound sampled flag neither forces nor
  suppresses a trace. Below `1`, a caller that reaches the server directly and picks its trace id
  can pick the outcome; behind Cloudflare the trace id is the edge's. Inbound `tracestate` is not
  kept.
- The three probe paths are dropped at every ratio, even under a sampled remote parent.
- The decision comes from the trace id, so every span of one trace is kept or dropped together.

The OpenTelemetry sampler environment variables have no effect: the sampler is set in code. Sampling
here saves the cost of creating and exporting the spans. Backend retention and any tail sampling stay
outside the application.

### Database span names

Each database query inside a recorded trace is a client span named for its statement, with the same
value in `db.query.summary` and the statement's outer verb in `db.operation.name`. The name comes
from a registry generated at build time (`internal/dbquery/queries_generated.go`, produced by
`go generate ./internal/dbquery`), matched byte for byte against the SQL text; the span never carries
the SQL or its arguments.

- A generated query is named for its sqlc declaration, such as `AppendAuditEvent`.
- A handwritten statement passed as one string literal to `Query`, `QueryRow` or `Exec` is named
  `<package>.<function>`, or `<package>.<type>.<method>` for a method, with `#2`, `#3` for further
  statements in the same function in source order. Adding a statement above another one in the same
  function renames the later one at the next regeneration.
- A statement built by concatenation, or held in a variable, is not registered and stays `unknown`.

## Database pool size

The server opens one PostgreSQL pool per role, and each role has a default size when its connection
string does not name one:

| Role | Default size |
|---|---|
| `application` | four connections per CPU, never fewer than 16 or more than 32 |
| `delivery` | 4 |
| `receipt-maintenance` | 4 |
| `migration` (start-up only) | 4 |

Add `pool_max_conns=<n>` to a role's connection string, as a URL query parameter or a keyword,
to replace its default; a role whose string names it keeps exactly that size. The sizes across every
role and every server replica, counting the overlap of two servers during a rolling restart, must stay
under the database's `max_connections` with room left for the start-up migration, command-line
tools and an administrator. The defaults keep one server at no more than 40 connections. Each node
logs its own figures once at start, in the record `database connections configured for this control
plane node`: one size for each role and their total in `db.connections.total`. Multiply that total by
the number of nodes that can run at once.

Raise a pool when `brewmdm_db_pool_acquire_wait_cumulative_seconds` keeps rising while
`brewmdm_db_pool_acquired` equals `brewmdm_db_pool_max`: requests are waiting for a connection.
Compare these gauges for the same `db.pool.role`.
