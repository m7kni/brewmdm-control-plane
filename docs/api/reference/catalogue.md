---
kind: reference
reader: integrator
---

# API: catalogue

Generated from the served OpenAPI document. See the [API reference](index.md) for authentication.

## `GET /api/v1/catalogue`

Read endpoint-neutral catalogue projection

- Agent credential: `catalogue.requests.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
    - `cursor` (query)
    - `direction` (query)
    - `kind` (query)
    - `required` (query)
    - `search` (query)
    - `selfInstallable` (query)
    - `sort` (query)
- Responses: 200 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `GET /api/v1/catalogue/availability/baseline`

Read the current control-plane catalogue availability baseline. No-bottle means no prebuilt binary for the exact platform and architecture; it does not prove the package cannot be installed.

- Agent credential: `catalogue.requests.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
- Responses: 200 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 404 Baseline is not available; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `GET /api/v1/catalogue/availability/disagreements`

List current endpoint-versus-baseline catalogue availability disagreements. Hard-refused is reserved for a package-manager refusal, not bottle absence.

- Agent credential: `catalogue.requests.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
    - `limit` (query)
- Responses: 200 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `GET /api/v1/catalogue/availability/package`

Read the built-in availability of one formula or cask for macOS and Linux on each architecture. It does not depend on any device. No-bottle means no prebuilt binary; it does not prove the package cannot be installed.

- Agent credential: `catalogue.requests.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
    - `identity` (query, required). The full name, such as homebrew/core/jq.
    - `kind` (query, required)
- Responses: 200 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `POST /api/v1/catalogue/presentation`

Replace the self-service presentation for a formula or cask. Omitted fields clear saved values. Requires catalogue.requests.manage.

- Agent credential: `catalogue.requests.manage`.
- Parameters:
    - `Origin` (header). Must match the configured origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
- Request body: `application/json` with `identity` (required), `kind` (required), `category`, `description`, `iconPNG`.
- Responses: 200 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `GET /api/v1/catalogue/requests`

List catalogue requests

- Agent credential: `catalogue.requests.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
    - `creatorKind` (query)
    - `cursor` (query)
    - `direction` (query)
    - `kind` (query)
    - `search` (query)
    - `sort` (query)
    - `state` (query)
- Responses: 200 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `POST /api/v1/catalogue/requests`

Create catalogue request

- Agent credential: `catalogue.requests.manage`.
- Parameters:
    - `Idempotency-Key` (header, required)
    - `Origin` (header). Must match the configured origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
- Request body: `application/json` with `identity` (required), `justification` (required), `kind` (required).
- Responses: 201 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `GET /api/v1/catalogue/requests/proposals/{proposalId}`

Read the exact approved catalogue request policy draft; requires catalogue.requests.read and policy.read

- Agent credential: `catalogue.requests.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
    - `proposalId` (path, required)
- Responses: 200 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 404 Approved policy proposal not found; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `POST /api/v1/catalogue/requests/{requestId}/approve`

Approve a catalogue request, optionally also activating the proposal

- Agent credential: `catalogue.requests.manage`.
- Parameters:
    - `Idempotency-Key` (header, required)
    - `Origin` (header). Must match the configured origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
    - `requestId` (path, required)
- Request body: `application/json` with `activateAgainstRevision`.
- Responses: 200 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `POST /api/v1/catalogue/requests/{requestId}/rebase`

Rebase a stale approved catalogue request draft onto the current active policy baseline

- Agent credential: `catalogue.requests.manage`.
- Parameters:
    - `Idempotency-Key` (header, required)
    - `Origin` (header). Must match the configured origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
    - `requestId` (path, required)
- Request body: `application/json`.
- Responses: 200 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `POST /api/v1/catalogue/requests/{requestId}/reject`

Reject catalogue request

- Agent credential: `catalogue.requests.manage`.
- Parameters:
    - `Idempotency-Key` (header, required)
    - `Origin` (header). Must match the configured origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
    - `requestId` (path, required)
- Request body: `application/json` with `rejectionReason` (required).
- Responses: 200 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `POST /api/v1/catalogue/requests/{requestId}/withdraw`

Withdraw caller catalogue request

- Agent credential: `catalogue.requests.manage`.
- Parameters:
    - `Idempotency-Key` (header, required)
    - `Origin` (header). Must match the configured origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
    - `requestId` (path, required)
- Request body: `application/json`.
- Responses: 204 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 Conflict; 429 Too Many Requests; 503 Unavailable.
