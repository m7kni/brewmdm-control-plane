---
kind: reference
reader: integrator
---

# API: operation-campaigns

Generated from the served OpenAPI document. See the [API reference](index.md) for authentication.

## `GET /api/v1/operation-campaigns`

List operation campaigns, newest first

- Agent credential: `operations.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
    - `cursor` (query)
- Responses: 200 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `POST /api/v1/operation-campaigns`

An install of a package named in full, as owner/tap/package, adds that tap to a device that does not have it. Unless the tap is already set up, this also requires fleet-wide software.manage alongside operations.create. A tap is set up when the newest tap operation for its name used the default remote, or when the policy of every target device trusts it with that remote.

- Agent credential: `operations.create`.
- Parameters:
    - `Idempotency-Key` (header, required)
    - `Origin` (header). Must match the configured origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
- Request body: `application/json`.
- Responses: 201 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `GET /api/v1/operation-campaigns/{campaignId}`

Each entry in children gives the stage and batch numbers, operationId, operation state and targetCounts. Check targetCounts.failed even while a batch is active. Targets waiting for a later stage count towards pending on the campaign only.

- Agent credential: `operations.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
    - `campaignId` (path, required)
- Responses: 200 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 404 Not found; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `POST /api/v1/operation-campaigns/{campaignId}/cancel`

All-or-nothing cancellation. Refuses with 409 if any target is already running; use stop-remaining to cancel waiting devices while running devices finish.

- Agent credential: `operations.cancel`.
- Parameters:
    - `Idempotency-Key` (header, required)
    - `Origin` (header). Must match the configured origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
    - `campaignId` (path, required)
- Request body: `application/json`.
- Responses: 200 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 404 Not found; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `POST /api/v1/operation-campaigns/{campaignId}/promote`

promote one operation campaign

- Agent credential: `operations.create`.
- Parameters:
    - `Idempotency-Key` (header, required)
    - `Origin` (header). Must match the configured origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
    - `campaignId` (path, required)
- Request body: `application/json`.
- Responses: 200 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 404 Not found; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `POST /api/v1/operation-campaigns/{campaignId}/stop-remaining`

Cancels every queued, offered, or acknowledged target and prevents later stages from starting while leaving devices already running to finish.

- Agent credential: `operations.cancel`.
- Parameters:
    - `Idempotency-Key` (header, required)
    - `Origin` (header). Must match the configured origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
    - `campaignId` (path, required)
- Request body: `application/json`.
- Responses: 200 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 404 Not found; 409 Conflict; 429 Too Many Requests; 503 Unavailable.
