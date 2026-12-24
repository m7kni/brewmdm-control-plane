---
kind: reference
reader: integrator
---

# API: mdm-migration-waves

Generated from the served OpenAPI document. See the [API reference](index.md) for authentication.

## `GET /api/v1/mdm/migration-waves`

List open migration waves, newest first, with their devices counted by state. A migration wave is a planning list of serial numbers: it grants no enrolment or device authority.

- Agent credential: `fleet.read`.
- Parameters: `Sec-Fetch-Mode` (header), `Sec-Fetch-Site` (header), `X-CSRF-Token` (header), `closed` (query), `cursor` (query).
- Responses: 200 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `POST /api/v1/mdm/migration-waves`

Create a migration wave.

- Agent credential: `device-groups.manage`.
- Parameters: `Origin` (header), `Sec-Fetch-Mode` (header), `Sec-Fetch-Site` (header), `X-CSRF-Token` (header).
- Request body: `application/json` with `name` (required), `note`, `plannedDeadline`.
- Responses: 201 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 409 migration-wave-name-taken or too-many-open-migration-waves; 413 request-too-large; 429 Too Many Requests; 503 Unavailable.

## `GET /api/v1/mdm/migration-waves/apple-business-devices`

Read the devices of the last complete Apple Business list that are neither enrolled here nor in an open migration wave, in serial number order.

- Agent credential: `fleet.read`.
- Parameters: `Sec-Fetch-Mode` (header), `Sec-Fetch-Site` (header), `X-CSRF-Token` (header), `cursor` (query), `search` (query).
- Responses: 200 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `GET /api/v1/mdm/migration-waves/{waveId}`

Read a migration wave with its devices counted by state and reason, and what stands between it and moving them.

- Agent credential: `fleet.read`.
- Parameters: `Sec-Fetch-Mode` (header), `Sec-Fetch-Site` (header), `X-CSRF-Token` (header), `waveId` (path, required).
- Responses: 200 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 404 Migration wave not found; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `PUT /api/v1/mdm/migration-waves/{waveId}`

Replace an open migration wave's name, note and planned deadline.

- Agent credential: `device-groups.manage`.
- Parameters: `Origin` (header), `Sec-Fetch-Mode` (header), `Sec-Fetch-Site` (header), `X-CSRF-Token` (header), `waveId` (path, required).
- Request body: `application/json` with `expectedRevision` (required), `name` (required), `note` (required), `plannedDeadline` (required).
- Responses: 200 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 404 Migration wave not found; 409 migration-wave-changed, migration-wave-closed or migration-wave-name-taken; 413 request-too-large; 429 Too Many Requests; 503 Unavailable.

## `POST /api/v1/mdm/migration-waves/{waveId}/apple-business-activities`

Ask Apple Business to schedule, reschedule or cancel the migration of the next devices of an open migration wave, up to the most one Apple request takes. Repeat it while remainingDevices is above zero, and stop at the first outcome that is not submitted. A 202 is acceptance by Apple, not completion. Nothing is retried automatically. Requires mdm.ade.manage and device-groups.read.

- Agent credential: `mdm.ade.manage`.
- Parameters: `Origin` (header), `Sec-Fetch-Mode` (header), `Sec-Fetch-Site` (header), `X-CSRF-Token` (header), `waveId` (path, required).
- Request body: `application/json` with `confirmedServerId` (required), `expectedRevision` (required), `type` (required), `deadline`.
- Responses: 200 No device was ready, or Apple refused the request or its outcome is unknown; 202 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 404 Migration wave not found; 409 migration-wave-changed, migration-wave-closed, migration-wave-not-ready, migration-deadline-out-of-bounds, apple-business-service-changed or apple-business-not-connected; 413 request-too-large; 429 Too Many Requests; 503 Unavailable.

## `POST /api/v1/mdm/migration-waves/{waveId}/close`

Close a migration wave for good. Its devices stay readable and may join another open wave.

- Agent credential: `device-groups.manage`.
- Parameters: `Origin` (header), `Sec-Fetch-Mode` (header), `Sec-Fetch-Site` (header), `X-CSRF-Token` (header), `waveId` (path, required).
- Request body: `application/json`.
- Responses: 200 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 404 Migration wave not found; 409 migration-wave-closed; 413 request-too-large; 429 Too Many Requests; 503 Unavailable.

## `GET /api/v1/mdm/migration-waves/{waveId}/devices`

Read a migration wave's devices in serial number order, each with one state and reason derived from a single snapshot.

- Agent credential: `fleet.read`.
- Parameters: `Sec-Fetch-Mode` (header), `Sec-Fetch-Site` (header), `X-CSRF-Token` (header), `cursor` (query), `reason` (query), `state` (query), `waveId` (path, required).
- Responses: 200 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 404 Migration wave not found; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `POST /api/v1/mdm/migration-waves/{waveId}/devices`

Add devices to an open migration wave, as JSON or as text with one serial number per line and an optional comma and note. Serial numbers are trimmed and upper-cased. A device is in at most one open wave.

- Agent credential: `device-groups.manage`.
- Parameters: `Origin` (header), `Sec-Fetch-Mode` (header), `Sec-Fetch-Site` (header), `X-CSRF-Token` (header), `skipInvalid` (query), `waveId` (path, required).
- Request body: `application/json` with `devices` (required), `skipInvalid`.
- Request body: `text/csv`.
- Request body: `text/plain`.
- Responses: 200 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 404 Migration wave not found; 409 migration-wave-closed or too-many-migration-wave-devices; 413 request-too-large; 429 Too Many Requests; 503 Unavailable.

## `POST /api/v1/mdm/migration-waves/{waveId}/devices/remove`

Remove devices from a migration wave, open or closed.

- Agent credential: `device-groups.manage`.
- Parameters: `Origin` (header), `Sec-Fetch-Mode` (header), `Sec-Fetch-Site` (header), `X-CSRF-Token` (header), `waveId` (path, required).
- Request body: `application/json` with `serialNumbers` (required).
- Responses: 200 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 404 Migration wave not found; 409 Conflict; 413 request-too-large; 429 Too Many Requests; 503 Unavailable.
