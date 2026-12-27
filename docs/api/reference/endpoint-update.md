---
kind: reference
reader: integrator
---

# API: endpoint-update

Generated from the served OpenAPI document. See the [API reference](index.md) for authentication.

## `PUT /api/v1/endpoint-update/packages/{manifestId}`

Store immutable package bytes for a verified endpoint update manifest

- Agent credential: `endpoint.update.manage`.
- Parameters:
    - `Origin` (header). Must match the configured origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
    - `manifestId` (path, required)
- Request body: `application/octet-stream`.
- Responses: 204 Stored; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 404 Not found; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `GET /api/v1/endpoint-update/releases`

List endpoint update releases

- Agent credential: `endpoint.update.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
    - `cursor` (query)
    - `direction` (query)
    - `search` (query)
    - `sort` (query)
    - `state` (query)
- Responses: 200 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `POST /api/v1/endpoint-update/releases`

Ingest one verified signed manifest per rollout ring

- Agent credential: `endpoint.update.manage`.
- Parameters:
    - `Origin` (header). Must match the configured origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
- Request body: `application/json` with `endpointUpdateVariant` (required), `manifests` (required).
- Responses: 201 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `GET /api/v1/endpoint-update/releases/{releaseId}`

Read one endpoint update release

- Agent credential: `endpoint.update.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
    - `releaseId` (path, required)
- Responses: 200 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 404 Not found; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `POST /api/v1/endpoint-update/releases/{releaseId}/halt`

Halt the rollout in every incomplete ring

- Agent credential: `endpoint.update.manage`.
- Parameters:
    - `Origin` (header). Must match the configured origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
    - `releaseId` (path, required)
- Request body: `application/json`.
- Responses: 200 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `POST /api/v1/endpoint-update/releases/{releaseId}/promote`

Promote the active rollout ring

- Agent credential: `endpoint.update.manage`.
- Parameters:
    - `Origin` (header). Must match the configured origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
    - `releaseId` (path, required)
- Request body: `application/json`.
- Responses: 200 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `POST /api/v1/endpoint-update/rollback-directives`

Persist an offline-signed rollback directive for verified serving

- Agent credential: `endpoint.update.manage`.
- Parameters:
    - `Origin` (header). Must match the configured origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
- Request body: `application/json` with `directiveId` (required), `expiresAt` (required), `fromManifestDigest` (required), `issuedAt` (required), `protocolVersion` (required), `rollbackFloor` (required), `rollbackTrustRootId` (required), `schemaId` (required), `signature` (required), `toManifestDigest` (required).
- Responses: 204 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Unavailable.
