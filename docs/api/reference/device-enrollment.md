---
kind: reference
reader: integrator
---

# API: device-enrollment

Generated from the served OpenAPI document. See the [API reference](index.md) for authentication.

## `GET /api/v1/device-enrollment/claims`

List proof-verified enrollment claims

- Agent credential: `device.approve`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
    - `choiceCursor` (query). Read the next page of suggested Macs alone, with no other parameter. The response has no claims or confirmations.
    - `confirmationCursor` (query). Read the next page of confirmed Mac matches alone, with no other parameter. The response has no claims or suggestions.
    - `cursor` (query)
    - `direction` (query)
    - `placement` (query)
    - `search` (query)
    - `sort` (query)
    - `state` (query)
- Responses: 200 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `POST /api/v1/device-enrollment/claims/{claimId}/approve`

Approve a proof-verified enrollment claim

- Agent credential: `approve_device_enrollment`.
- Parameters:
    - `Idempotency-Key` (header, required)
    - `Origin` (header). Must match the configured origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
    - `claimId` (path, required)
- Responses: 200 OK; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 405 Method Not Allowed; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `POST /api/v1/device-enrollment/claims/{claimId}/reject`

Reject a proof-verified enrollment claim

- Agent credential: `approve_device_enrollment`.
- Parameters:
    - `Idempotency-Key` (header, required)
    - `Origin` (header). Must match the configured origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
    - `claimId` (path, required)
- Responses: 200 OK; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 405 Method Not Allowed; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `GET /api/v1/device-enrollment/preauthorizations`

List pre-authorized enrollment capabilities

- Agent credential: `approve_device_enrollment`.
- Parameters:
    - `Content-Encoding` (header). Rejected when present.
    - `Content-Type` (header). Rejected when present.
    - `Idempotency-Key` (header). Rejected when present.
    - `Origin` (header). When present, exactly the configured canonical HTTPS origin. Same-origin browser GET requests may omit this header.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
    - `afterAuthorizationId` (query)
    - `limit` (query)
    - `state` (query)
    - `targetGroupId` (query)
- Responses: 200 200; 400 400; 401 401; 403 403; 409 Conflict; 429 Too Many Requests; 503 503.

## `POST /api/v1/device-enrollment/preauthorizations`

Mint pre-authorized enrollment capabilities

An Owner or Admin browser session may mint one-use or reusable pre-authorized enrollment capabilities. An agent credential may call this route only when its issuer gave it the agent:enrolment-preauthorizations scope at mint; each agent call must request count 1, maximumUses 1 and platform macos, matching the credential's fixed target group, endpoint update variant and placement, and expiring within both the grant's maximum lifetime and the credential's expiry.

- Agent credential: `approve_device_enrollment`.
- Parameters:
    - `Content-Encoding` (header). Rejected when present.
    - `Content-Type` (header, required). Fixed value: `application/json`. Exactly application/json.
    - `Origin` (header). The configured canonical HTTPS origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
- Request body: `application/json` with `count` (required), `endpointUpdateVariant` (required), `expiresAt` (required), `placement` (required), `targetGroupId` (required), `maximumUses`, `platform`.
- Responses: 201 201; 400 400; 401 401; 403 403; 404 404; 409 Conflict; 429 Too Many Requests; 503 503.

## `POST /api/v1/device-enrollment/preauthorizations/{authorizationId}/revoke`

Revoke a pre-authorized enrollment capability

- Agent credential: `approve_device_enrollment`.
- Parameters:
    - `Content-Encoding` (header). Rejected when present.
    - `Content-Type` (header, required). Fixed value: `application/json`. Exactly application/json.
    - `Idempotency-Key` (header). Rejected when present.
    - `Origin` (header). The configured canonical HTTPS origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
    - `authorizationId` (path, required)
- Request body: `application/json`.
- Responses: 200 200; 400 400; 401 401; 403 403; 404 404; 409 409; 429 Too Many Requests; 503 503.
