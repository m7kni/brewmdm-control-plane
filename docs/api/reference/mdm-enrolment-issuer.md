---
kind: reference
reader: integrator
---

# API: mdm-enrolment-issuer

Generated from the served OpenAPI document. See the [API reference](index.md) for authentication.

## `GET /api/v1/mdm/enrolment-issuer`

Read where enrolment identities come from: the built-in CA, or the operator's own CA reached over SCEP. Devices only ever talk to BrewMDM.

- Agent credential: `endpoint-secrets.manage`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must exactly match the paired CSRF cookie
- Responses: 200 The issuer status; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `PUT /api/v1/mdm/enrolment-issuer/external`

Save a draft external issuer, replacing any draft. A draft changes nothing until it is activated. The signed-in Owner or Admin must recently confirm with the identity provider. A full-access agent credential needs no confirmation. Idempotency-Key is rejected.

- Agent credential: `endpoint-secrets.manage`.
- Parameters:
    - `Origin` (header). Must be the console origin
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must exactly match the paired CSRF cookie
- Request body: `application/json` with `caCertificatesPem` (required), `displayName` (required), `url` (required), `caIdentifier`, `challenge`.
- Responses: 200 The draft; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `DELETE /api/v1/mdm/enrolment-issuer/external/activation`

Retire the active issuer. New enrolment identities return to the built-in CA; identities its CA issued keep working until they are renewed. The signed-in Owner or Admin must recently confirm with the identity provider. A full-access agent credential needs no confirmation. Idempotency-Key is rejected.

- Agent credential: `endpoint-secrets.manage`.
- Parameters:
    - `Origin` (header). Must be the console origin
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must exactly match the paired CSRF cookie
- Responses: 200 The retired issuer; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 409 No active issuer; 429 Too Many Requests; 503 Unavailable.

## `POST /api/v1/mdm/enrolment-issuer/external/activation`

Test the draft and, when the test passes, make it the active issuer, retiring the one it replaces. New SCEP enrolment identities then come from its CA; identities already issued are untouched and move at their next renewal. A failed test changes nothing and is reported in result. The signed-in Owner or Admin must recently confirm with the identity provider. A full-access agent credential needs no confirmation. Idempotency-Key is rejected.

- Agent credential: `endpoint-secrets.manage`.
- Parameters:
    - `Origin` (header). Must be the console origin
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must exactly match the paired CSRF cookie
- Request body: `application/json`.
- Responses: 200 The test result and the issuer: active when result is ok, still the draft otherwise; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 409 No draft, or it changed meanwhile; 429 Too Many Requests; 503 Unavailable.

## `GET /api/v1/mdm/enrolment-issuer/external/chain`

Download the uploaded chain, root first: the active issuer's, or the draft's when none is active.

- Agent credential: `endpoint-secrets.manage`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must exactly match the paired CSRF cookie
- Responses: 200 PEM certificates; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 404 No issuer; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `DELETE /api/v1/mdm/enrolment-issuer/external/drafts/{draftId}`

Discard the named saved draft issuer without changing the active CA. The signed-in Owner or Admin must recently confirm with the identity provider. A full-access agent credential needs no confirmation. Idempotency-Key is rejected.

- Agent credential: `endpoint-secrets.manage`.
- Parameters:
    - `Origin` (header). Must be the console origin
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must exactly match the paired CSRF cookie
    - `draftId` (path, required). The saved draft issuer to discard
- Responses: 204 The draft was discarded; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 409 No draft, or it changed meanwhile; 429 Too Many Requests; 503 Unavailable.

## `GET /api/v1/mdm/enrolment-issuer/external/revocations-due`

List the unexpired certificates an operator's CA issued that BrewMDM no longer accepts or never did, the longest-lived first. BrewMDM cannot revoke at that CA, so revoke them there. A certificate leaves the list when it expires. A page holds at most 200 (revocationsPage): read further pages with the after parameter.

- Agent credential: `endpoint-secrets.manage`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must exactly match the paired CSRF cookie
    - `after` (query). The next value of the page before. No other query parameter is accepted
- Responses: 200 Certificates to revoke at the CA; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `POST /api/v1/mdm/enrolment-issuer/external/test`

Test the connection to the draft's CA, or to the active issuer's when there is no draft: read its capabilities and certificates and check them against the uploaded chain. No certificate is requested. Idempotency-Key is rejected.

- Agent credential: `endpoint-secrets.manage`.
- Parameters:
    - `Origin` (header). Must be the console origin
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must exactly match the paired CSRF cookie
- Request body: `application/json`.
- Responses: 200 The test result; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 404 No draft and no active issuer; 409 Conflict; 429 Too Many Requests; 503 Unavailable.
