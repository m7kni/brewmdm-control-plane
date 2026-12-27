---
kind: reference
reader: integrator
---

# API: mdm-ade

Generated from the served OpenAPI document. See the [API reference](index.md) for authentication.

## `GET /api/v1/mdm/ade/minimum-os-refusals`

Read retained ADE minimum macOS refusals

Browser FleetRead is rechecked in the same read-only snapshot as the retained reason slots. The response does not identify devices or attempts. No body, query, Content-Type, Content-Encoding or Idempotency-Key. This read does not admit enrolment or renew the browser session.

- Agent credential: `fleet.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
- Responses: 200 Configured floor and retained reason slots; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `GET /api/v1/mdm/ade/onboarding`

Manage an ADE token

Requires fresh browser authority or an Owner- or Admin-issued agent credential. Browser step-up is requested before upload admission. An admitted upload refusal returns upload-invalid.

- Agent credential: `mdm.ade.manage`.
- Parameters: `X-CSRF-Token` (header).
- Responses: 200 Authenticated ADE onboarding result; no-store; 400 Closed sanitized ADE onboarding refusal; early authentication may be bare; 401 Closed sanitized ADE onboarding refusal; early authentication may be bare; 403 Closed sanitized ADE onboarding refusal; early authentication may be bare; 409 Closed sanitized ADE onboarding refusal; early authentication may be bare; 429 Closed sanitized ADE onboarding refusal; early authentication may be bare; 503 Closed sanitized ADE onboarding refusal; early authentication may be bare.

## `POST /api/v1/mdm/ade/onboarding/recover`

Manage an ADE token

Requires fresh browser authority or an Owner- or Admin-issued agent credential. Browser step-up is requested before upload admission. An admitted upload refusal returns upload-invalid.

- Agent credential: `mdm.ade.manage`.
- Parameters:
    - `Origin` (header). Canonical instance HTTPS origin
    - `Sec-Fetch-Mode` (header). cors
    - `Sec-Fetch-Site` (header). same-origin
    - `X-CSRF-Token` (header)
- Request body: `application/json`.
- Responses: 200 Authenticated ADE onboarding result; no-store; 400 Closed sanitized ADE onboarding refusal; early authentication may be bare; 401 Closed sanitized ADE onboarding refusal; early authentication may be bare; 403 Closed sanitized ADE onboarding refusal; early authentication may be bare; 409 Closed sanitized ADE onboarding refusal; early authentication may be bare; 429 Closed sanitized ADE onboarding refusal; early authentication may be bare; 503 Closed sanitized ADE onboarding refusal; early authentication may be bare.

## `POST /api/v1/mdm/ade/onboarding/start`

Manage an ADE token

Requires fresh browser authority or an Owner- or Admin-issued agent credential. Browser step-up is requested before upload admission. An admitted upload refusal returns upload-invalid.

- Agent credential: `mdm.ade.manage`.
- Parameters:
    - `Idempotency-Key` (header, required)
    - `Origin` (header). Canonical instance HTTPS origin
    - `Sec-Fetch-Mode` (header). cors
    - `Sec-Fetch-Site` (header). same-origin
    - `X-CSRF-Token` (header)
- Request body: `application/json`.
- Responses: 200 Authenticated ADE onboarding result; no-store; 400 Closed sanitized ADE onboarding refusal; early authentication may be bare; 401 Closed sanitized ADE onboarding refusal; early authentication may be bare; 403 Closed sanitized ADE onboarding refusal; early authentication may be bare; 409 Closed sanitized ADE onboarding refusal; early authentication may be bare; 429 Closed sanitized ADE onboarding refusal; early authentication may be bare; 503 Closed sanitized ADE onboarding refusal; early authentication may be bare.

## `POST /api/v1/mdm/ade/onboarding/{id}/abandon`

Manage an ADE token

Requires fresh browser authority or an Owner- or Admin-issued agent credential. Browser step-up is requested before upload admission. An admitted upload refusal returns upload-invalid.

- Agent credential: `mdm.ade.manage`.
- Parameters:
    - `Idempotency-Key` (header, required)
    - `Origin` (header). Canonical instance HTTPS origin
    - `Sec-Fetch-Mode` (header). cors
    - `Sec-Fetch-Site` (header). same-origin
    - `X-CSRF-Token` (header)
    - `id` (path, required)
- Request body: `application/json` with `acknowledgePortalMayHaveChanged` (required), `expectedBaseVersion` (required).
- Responses: 204 Atomic activation or retained terminal replay; no-store, no body; 400 Closed sanitized ADE onboarding refusal; early authentication may be bare; 401 Closed sanitized ADE onboarding refusal; early authentication may be bare; 403 Closed sanitized ADE onboarding refusal; early authentication may be bare; 409 Closed sanitized ADE onboarding refusal; early authentication may be bare; 429 Closed sanitized ADE onboarding refusal; early authentication may be bare; 503 Closed sanitized ADE onboarding refusal; early authentication may be bare.

## `POST /api/v1/mdm/ade/onboarding/{id}/activate`

Manage an ADE token

Requires fresh browser authority or an Owner- or Admin-issued agent credential. Browser step-up is requested before upload admission. An admitted upload refusal returns upload-invalid.

- Agent credential: `mdm.ade.manage`.
- Parameters:
    - `Idempotency-Key` (header, required)
    - `Origin` (header). Canonical instance HTTPS origin
    - `Sec-Fetch-Mode` (header). cors
    - `Sec-Fetch-Site` (header). same-origin
    - `X-CSRF-Token` (header)
    - `id` (path, required)
- Request body: `application/json` with `acknowledgeAccountHintChange` (required), `candidateId` (required), `expectedServerUUID` (required).
- Responses: 204 Atomic activation or retained terminal replay; no-store, no body; 400 Closed sanitized ADE onboarding refusal; early authentication may be bare; 401 Closed sanitized ADE onboarding refusal; early authentication may be bare; 403 Closed sanitized ADE onboarding refusal; early authentication may be bare; 409 Closed sanitized ADE onboarding refusal; early authentication may be bare; 429 Closed sanitized ADE onboarding refusal; early authentication may be bare; 503 Closed sanitized ADE onboarding refusal; early authentication may be bare.

## `POST /api/v1/mdm/ade/onboarding/{id}/validate`

Manage an ADE token

Requires fresh browser authority or an Owner- or Admin-issued agent credential. Browser step-up is requested before upload admission. An admitted upload refusal returns upload-invalid.

- Agent credential: `mdm.ade.manage`.
- Parameters:
    - `Idempotency-Key` (header, required)
    - `Origin` (header). Canonical instance HTTPS origin
    - `Sec-Fetch-Mode` (header). cors
    - `Sec-Fetch-Site` (header). same-origin
    - `X-CSRF-Token` (header)
    - `id` (path, required)
- Request body: `application/json` with `p7m` (required).
- Responses: 200 Authenticated ADE onboarding result; no-store; 400 Closed sanitized ADE onboarding refusal; early authentication may be bare; 401 Closed sanitized ADE onboarding refusal; early authentication may be bare; 403 Closed sanitized ADE onboarding refusal; early authentication may be bare; 409 Closed sanitized ADE onboarding refusal; early authentication may be bare; 429 Closed sanitized ADE onboarding refusal; early authentication may be bare; 503 Closed sanitized ADE onboarding refusal; early authentication may be bare.

## `GET /api/v1/mdm/ade/token-status`

Read recorded ADE token setup status

Requires FleetRead reauthorized in a read-only database snapshot, either with same-origin Fetch Metadata and matching browser CSRF cookie/header or with a full-access Owner or Admin agent credential. No body, query, Content-Type, Content-Encoding or Idempotency-Key. Returns a null token when no token is registered, otherwise the registered server name, expiry, shared expiry window and the local sync verdict and times when a completed receipt is recorded. If the sync read fails, the token remains readable with an unavailable sync verdict and no sync times. For the Owner or Admin it also returns the current binding's recorded beta programme display metadata, last confirmed observation and last completed attempt, or unavailable status when not confirmed. Failed lookups may retain the last confirmed list. No provider call, credential material, inventory read or lifecycle action.

- Agent credential: `fleet.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
- Responses: 200 Authorized non-authorizing local snapshot; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Storage unavailable or bounded snapshot/response exceeded.
