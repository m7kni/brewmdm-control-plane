---
kind: reference
reader: integrator
---

# Audit log stream

BrewMDM can send every audit event, in order and as it happens, to one external log destination: a SIEM or log platform. An Owner sets it under **Activity > Audit log > Log stream destination** (`PUT /api/v1/audit-events/stream`). An audit export stays the way to fetch history; the stream starts at the moment it is configured and is not back-filled.

## Who can change it

Setting or replacing the destination seals a secret, so it needs a recently confirmed Owner session. If the proof has aged out, the server answers 403 `step-up-required` and the console asks for confirmation with the identity provider without leaving the page. Pausing, resuming and removing are routine. Every change writes an audit event in the same transaction: `audit.stream.configured`, `audit.stream.paused`, `audit.stream.resumed` and `audit.stream.removed`. Each names the acting user, the transport and the destination host, and says whether a secret was replaced. None carries the path, the query or the secret.

## Transports

- **HTTPS**: a `POST` of newline-delimited JSON (`application/x-ndjson`), one redacted audit event per line. The request carries `X-BrewMDM-Timestamp`, `X-BrewMDM-Signature` (lower-case hex HMAC-SHA-256 over `timestamp`, a newline and the body, keyed with the shared secret), `X-BrewMDM-Event-Count`, `X-BrewMDM-First-Event-Id` and `X-BrewMDM-Last-Event-Id`. Any 2xx is acceptance. Redirects are refused. The URL has no credentials, query or fragment.
- **Syslog over TLS**: RFC 5424 messages (facility 13, severity 6, the event type as the message id, the redacted JSON as the message) in RFC 5425 octet-counted frames. The collector's certificate must verify against the system roots. Delivery is write-accepted, not acknowledged: syslog has no acknowledgement, so a batch counts as delivered once the TLS write succeeded. A collector that accepts the connection and drops the data is not detected; use HTTPS where a delivery receipt matters.

The shared secret is held as a sealed value, shown to nobody after it is saved and sent to the sender only at delivery. It must be at least 16 bytes (`audit-stream-limits.v1.json`). Leaving it blank when changing the destination keeps the stored one. The URL path can carry a token, so it is write-only like the secret: a read returns the host (and port) and says whether a path is set. To change the path, enter the full URL again.

## What a line holds

`id`, `eventType`, `actorUserId`, `actorDeviceId`, `subjectId`, `occurredAt` and `data`. `data` goes through the same key-name masking as an audit export (`internal/auditexport`), so no secret value leaves.

## Delivery

Delivery comes from a durable queue. A database trigger adds each audit event to the queue in the same transaction that writes the event, so an event that commits late is delivered when it commits and is never passed over. Events are sent in queue order, and a row is removed only after the destination accepted its batch, so delivery is at-least-once: after an outage or a crash a receiver may see an event again and discards repeats by `id`. A failure is retried with doubling backoff (5 seconds, capped at 15 minutes, with jitter) and shows as a fixed reason: unreachable, timeout, TLS, rejected, unsafe destination, secret unavailable or too large. Pausing keeps queueing; resuming delivers everything that happened meanwhile. The delivery loop is its own supervised service, so a busy outbox cannot starve it.

By default the server will not deliver to a destination that resolves to a private, loopback, link-local, shared, benchmarking, reserved or multicast address, or to an IPv6 form that carries an IPv4 address (IPv4-compatible, NAT64 and 6to4).

## A destination that refuses one event

A 5xx or 429 answer, a bad credential or address (401, 403, 404), an unreachable host or a bad certificate never drops an event: the stream keeps retrying, and none of them counts towards a skip. Only content refusals (400, 415, 422, or 413 for size) are counted, and apart from every other failure. After 5 consecutive refusals of a whole batch the stream sends the first queued event on its own. If that event is refused 5 more times, the stream sends the next event on its own. Only when the destination accepts that one is the refused event skipped: a destination that refuses everything blocks the stream, and is reported as refusing, instead of draining the queue into a gap. An accepted batch clears the evidence, and so does a change of the queue head. The skip is recorded as a gap and the next marker line, `audit-stream.gap` with `reason` `refused` and `skippedEventIds`, is the receipt. The counts are in `audit-stream-limits.v1.json`.

## Stopping

Before a pause or a removal takes effect the destination gets one bounded, best-effort final notice: a contiguous prefix of the queue (at most five batches) up to and including the `audit.stream.paused` or `audit.stream.removed` fact, or the prefix alone when the fact is further back, so a pause never reorders events on resume. A removal that discards queued events sends a marker first (`reason` `removed`, `droppedEvents`), so the collector knows the feed has a hole. If the destination is down the pause or removal still succeeds. Queue rows left by events whose transactions were still open during a removal are dropped when the next destination is configured.

The loss sweep (events retention deleted before delivery) runs on every pass, including while paused, over the head of the queue in bounded steps.
