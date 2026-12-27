---
kind: reference
reader: integrator
---

# API: policy

Generated from the served OpenAPI document. See the [API reference](index.md) for authentication.

## `GET /api/v1/policy`

Read the current baseline policy. Requires paired session/CSRF cookies and matching CSRF header; Content-Encoding is absent.

- Agent credential: `policy.read`.
- Parameters:
    - `Origin` (header). When present, must exactly equal the configured canonical origin
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must exactly match the paired CSRF cookie
- Responses: 200 OK; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 405 Method Not Allowed; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `POST /api/v1/policy/activate`

Activate a baseline policy revision. Requires paired session/CSRF cookies and matching CSRF header; Content-Encoding is absent.

- Agent credential: `policy.activate`.
- Parameters:
    - `Content-Type` (header, required). Fixed value: `application/json`
    - `Idempotency-Key` (header, required)
    - `Origin` (header). When present, must exactly equal the configured canonical origin
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must exactly match the paired CSRF cookie
- Request body: `application/json` with `casks` (required), `expectedRevision` (required), `formulae` (required).
- Responses: 200 OK; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 405 Method Not Allowed; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `GET /api/v1/policy/revisions`

List activated policy revisions

- Agent credential: `policy.read`.
- Parameters:
    - `Origin` (header)
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
    - `casksAdmission` (query)
    - `cursor` (query)
    - `direction` (query)
    - `formulaeAdmission` (query)
    - `search` (query)
    - `sort` (query)
- Responses: 200 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 405 Method not allowed; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `GET /api/v1/policy/revisions/{revision}`

Read one activated policy revision

- Agent credential: `policy.read`.
- Parameters:
    - `Origin` (header)
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
    - `revision` (path, required)
- Responses: 200 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 404 Not found; 405 Method not allowed; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `GET /api/v1/policy/signing-key`

Read the keys that sign policy and how many devices depend on each. Whoever may retire a key can pass devicesForEpoch to list the active devices holding a retiring key instead. Each page contains up to 50 devices in device ID order. Pass nextCursor as cursor with the same epoch until nextCursor is null. No private key is ever returned.

- Agent credential: `policy.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must exactly match the paired CSRF cookie
    - `cursor` (query). Only with devicesForEpoch
    - `devicesForEpoch` (query)
- Responses: 200 The keys or a page of devices; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 404 No retiring key at that epoch; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `POST /api/v1/policy/signing-key/change`

Create a new policy signing key and make it active. The old key keeps signing for the Macs that hold it. Needs an Owner or Admin who has recently confirmed with the identity provider. An issuer's full-access agent credential needs no confirmation. Idempotency-Key is rejected: a repeat is refused with 409.

- Agent credential: `policy.activate`.
- Parameters:
    - `Origin` (header). Must be the console origin
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must exactly match the paired CSRF cookie
- Request body: `application/json` with `epoch` (required), `macsLeftBehind`.
- Responses: 200 Done; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 409 The keys or the number of Macs are not what the request names, or the key cannot be opened. Read them again; 429 Too Many Requests; 503 Unavailable.

## `GET /api/v1/policy/signing-key/profile`

Download the profile that tells the agent which server and policy signing key to accept, for Macs that another management server manages. This server sends it to the Macs it manages. Replace it there after each change of key.

- Agent credential: `policy.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must exactly match the paired CSRF cookie
- Responses: 200 Unsigned Apple configuration profile; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 404 No key yet; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `POST /api/v1/policy/signing-key/{epoch}/retire`

Stop using an old key and erase its private key. Refused while an enrolled device still holds the key, in its agent or in its script runner, because that part accepts no other. The key need not open. A device that holds it in both counts once, and a revoked device does not count. An agent takes the new key only when it is uninstalled and the Mac is enrolled again; then revoke the old record. A script runner takes it from the current trust profile or pin file, or after `brewmdm-script-runner reset-trust` is run as root on the Mac. Needs an Owner or Admin who has recently confirmed with the identity provider. An issuer's full-access agent credential needs no confirmation. Idempotency-Key is rejected: a repeat is refused with 409.

- Agent credential: `policy.activate`.
- Parameters:
    - `Origin` (header). Must be the console origin
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must exactly match the paired CSRF cookie
    - `epoch` (path, required)
- Request body: `application/json`.
- Responses: 200 Done; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 404 No such key; 409 signing-key-in-use: an enrolled device still holds the key. Otherwise the key is active or already stopped; 429 Too Many Requests; 503 Unavailable.

## `POST /api/v1/policy/terms/activate`

The upgrade-safety form requires recent proof on the same Owner or Admin browser session. It keeps all other policy terms unchanged. A refused tap remote answers 400: parameter gives its position in the list that was sent, such as tapTrustTerms.2.remote, and cause gives the reason.

- Agent credential: `policy.activate`.
- Parameters:
    - `Idempotency-Key` (header, required)
    - `Origin` (header). Must match the configured origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
- Request body: `application/json`.
- Responses: 200 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `GET /api/v1/policy/upgrade-deferrals`

List the newest accepted upgrade-safety reports on active devices, one per reported offer. Requires policy.activate. A report describes the last accepted state, not current upgrade activity or outcome.

- Agent credential: `policy.activate`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
- Responses: 200 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `GET /api/v1/policy/version-ceilings`

List version ceilings with the installed spread and newest available version

- Agent credential: `conformance.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
- Responses: 200 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `POST /api/v1/policy/version-ceilings/activate`

Replace the fleet version ceilings, sign and activate the policy

- Agent credential: `policy.activate`.
- Parameters:
    - `Idempotency-Key` (header, required)
    - `Origin` (header). Must match the configured origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
- Request body: `application/json` with `expectedRevision` (required), `versionCeilings` (required).
- Responses: 200 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Unavailable.
