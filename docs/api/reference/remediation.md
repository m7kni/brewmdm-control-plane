---
kind: reference
reader: integrator
---

# API: remediation

Generated from the served OpenAPI document. See the [API reference](index.md) for authentication.

## `GET /api/v1/remediation`

Read automatic remediation settings

- Agent credential: `remediation.manage`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
- Responses: 200 Audited settings; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `POST /api/v1/remediation/failure-halt/clear`

Clear automatic remediation failure halt

- Agent credential: `remediation.manage`.
- Parameters:
    - `Origin` (header). Must match the configured origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
- Responses: 204 Audited change; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `PUT /api/v1/remediation/global`

Set global remediation safety controls

- Agent credential: `remediation.manage`.
- Parameters:
    - `Origin` (header). Must match the configured origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
- Request body: `application/json` with `enabled` (required), `expectedRevision` (required), `manualHalted` (required), `maximumEvidenceAgeSeconds` (required), `minimumConfidence` (required), `minimumDwellSeconds` (required), `minimumSeverity` (required), `remediateKnownExploited` (required).
- Responses: 204 Audited change; 400 Bad request; 401 Unauthorized; 403 Forbidden; 409 Settings changed since expectedRevision; no change was saved; 429 Too Many Requests; 503 Service Unavailable.

## `PUT /api/v1/remediation/group-exclusions`

Set group automatic-remediation exclusion

- Agent credential: `remediation.manage`.
- Parameters:
    - `Origin` (header). Must match the configured origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
- Request body: `application/json` with `excluded` (required), `groupId` (required).
- Responses: 204 Audited change; 400 Bad request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `PUT /api/v1/remediation/package-exclusions`

Set package automatic-remediation exclusion

- Agent credential: `remediation.manage`.
- Parameters:
    - `Origin` (header). Must match the configured origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
- Request body: `application/json` with `excluded` (required), `identity` (required).
- Responses: 204 Audited change; 400 Bad request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `PUT /api/v1/remediation/promotions/{ring}`

Set explicit ring promotion

- Agent credential: `remediation.manage`.
- Parameters:
    - `Origin` (header). Must match the configured origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
    - `ring` (path, required)
- Request body: `application/json` with `enabled` (required), `reason` (required).
- Responses: 204 Audited change; 400 Bad request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `PUT /api/v1/remediation/rings/{ring}`

Set an explicit bounded remediation ring

- Agent credential: `remediation.manage`.
- Parameters:
    - `Origin` (header). Must match the configured origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
    - `ring` (path, required)
- Request body: `application/json` with `enabled` (required), `expectedRevision` (required), `rateWindowSeconds` (required), `waveLimit` (required).
- Responses: 204 Audited change; 400 Bad request; 401 Unauthorized; 403 Forbidden; 409 Settings changed since expectedRevision; no change was saved; 429 Too Many Requests; 503 Service Unavailable.
