---
kind: reference
reader: integrator
---

# API: audit-events

Generated from the served OpenAPI document. See the [API reference](index.md) for authentication.

## `GET /api/v1/audit-events/emergency`

List retained emergency access events awaiting Owner acknowledgement

- Parameters:
    - `Sec-Fetch-Mode` (header, required). Fixed value: `cors`
    - `Sec-Fetch-Site` (header, required). Fixed value: `same-origin`
- Responses: 200 One page of exact event identifiers, kinds and times with a hasMore flag; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 503 Unavailable.

## `POST /api/v1/audit-events/emergency/{eventID}/acknowledge`

Record the Owner's acknowledgement of one emergency access event

- Parameters:
    - `Origin` (header, required). Must match the configured origin.
    - `Sec-Fetch-Mode` (header, required). Fixed value: `cors`
    - `Sec-Fetch-Site` (header, required). Fixed value: `same-origin`
    - `X-CSRF-Token` (header, required). Must match the paired CSRF cookie.
    - `eventID` (path, required)
- Responses: 204 The acknowledgement is recorded, including an already acknowledged event; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 503 Unavailable.

## `POST /api/v1/audit-events/export`

Download bounded and redacted raw audit evidence

- Agent credential: `audit.export`.
- Parameters:
    - `Origin` (header). Must match the configured origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
- Request body: `application/json` with `format` (required), `scope` (required).
- Responses: 201 Downloadable artifact; bound, truncation, retention and digest are disclosed in content and headers; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `GET /api/v1/audit-events/export-event-types`

List the closed audit event vocabulary

- Agent credential: `audit.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
- Responses: 200 Sorted closed event names; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `GET /api/v1/audit-events/exports`

List durable audit export jobs

- Agent credential: `audit.export`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
- Responses: 200 Latest durable jobs, including expired rows; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `GET /api/v1/audit-events/exports/{artifactID}`

Download a retained audit export artifact

- Agent credential: `audit.export`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `artifactID` (path, required)
- Responses: 200 Retained artifact; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `GET /api/v1/audit-events/people`

Find people for the audit actor filter

- Agent credential: `audit.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `q` (query)
- Responses: 200 Up to 50 person IDs and current display labels, without email addresses; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `DELETE /api/v1/audit-events/stream`

Remove the continuous audit log destination and its sealed secret

- Agent credential: `audit.export`.
- Parameters:
    - `Origin` (header). Must match the configured origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
- Responses: 204 Removed; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 404 No destination is configured; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `GET /api/v1/audit-events/stream`

Read the continuous audit log destination and its delivery status

- Agent credential: `audit.export`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
- Responses: 200 The destination; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 404 No destination is configured; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `PUT /api/v1/audit-events/stream`

Set the continuous audit log destination: an HTTPS endpoint receiving JSON lines or a syslog-over-TLS collector. The secret is sealed and never read back.

- Agent credential: `audit.export`.
- Parameters:
    - `Origin` (header). Must match the configured origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
- Request body: `application/json` with `endpoint` (required), `kind` (required), `secret`.
- Responses: 200 The destination; 400 Bad Request; 401 Unauthorized; 403 step-up-required: the signed-in Owner or Admin must recently confirm with the identity provider before the destination can be saved; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `POST /api/v1/audit-events/stream/pause`

Pause delivery; the cursor is kept

- Agent credential: `audit.export`.
- Parameters:
    - `Origin` (header). Must match the configured origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
- Responses: 200 The destination; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 404 No destination is configured; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `POST /api/v1/audit-events/stream/resume`

Resume delivery from the cursor

- Agent credential: `audit.export`.
- Parameters:
    - `Origin` (header). Must match the configured origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
- Responses: 200 The destination; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 404 No destination is configured; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `GET /api/v1/audit-events/timeline`

List metadata from an anchored 10,000-raw-event window by signed keyset cursor

- Agent credential: `audit.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `actor` (query). Actor UUID or system
    - `category` (query)
    - `cursor` (query). Opaque filter-bound keyset continuation
    - `device` (query). Device actor or subject ID
    - `eventId` (query). Exact event ID in the current timeline window. Can be combined only with from and until. Returns zero or one metadata row and no window or continuation token.
    - `eventNames` (query). Comma-separated exact stored event identifiers
    - `from` (query). Inclusive window start
    - `q` (query)
    - `until` (query). Exclusive window end
- Responses: 200 Up to 50 metadata rows, windowToken and nextCursor, hasMore and windowTruncated; retention and backdated insertions can change membership. Rows can include current display labels and a masked before/after pair; no raw payload is served. Scoped compliance export events carry exportSummary with only kind, scope and rowCount; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Unavailable.
