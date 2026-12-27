---
kind: reference
reader: integrator
---

# API: brewfiles

Generated from the served OpenAPI document. See the [API reference](index.md) for authentication.

## `GET /api/v1/brewfiles`

List Brewfile policy inputs

- Agent credential: `brewfiles.manage`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
- Responses: 200 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `POST /api/v1/brewfiles`

Create a lossless Brewfile policy input

- Agent credential: `brewfiles.manage`.
- Parameters:
    - `Origin` (header). Must match the configured origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
- Request body: `application/json` with `authoritative` (required), `name` (required), `source` (required), `targetDeviceId`, `targetGroup`.
- Responses: 201 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 409 State conflict or code-owned resource; ownership refusals contain exactly error, resourceKey and sourceRevision; 429 Too Many Requests; 503 Unavailable.

## `GET /api/v1/brewfiles/search`

Search Brewfile names and IDs without reading their source. Requires brewfiles.manage in a browser session or a full-access Owner or Admin agent credential.

- Agent credential: `brewfiles.manage`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
    - `search` (query, required)
- Responses: 200 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `PUT /api/v1/brewfiles/{brewfileId}`

Revise an unmanaged or explicitly suspended Brewfile with a matching saved configuration revision. Preserves publication, compiled revision and delivery; conflicts do not retry automatically. Accepts exactly one of two credential modes. Browser mode: session and CSRF cookies with a matching X-CSRF-Token header and same-origin Origin, Sec-Fetch-Site and Sec-Fetch-Mode headers. Agent mode: an Authorization bearer credential from an agent-operations API token with the brewfiles.manage capability, sent with no cookie, X-CSRF-Token, Origin or Sec-Fetch header. A request that mixes the two, such as an Authorization header beside any browser credential or browser framing header, is refused with 400 before any credential is evaluated. Idempotency-Key headers are refused.

- Agent credential: `brewfiles.manage`.
- Parameters:
    - `Origin` (header). Must match the configured origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
    - `brewfileId` (path, required)
- Request body: `application/json` with `authoritative` (required), `expectedConfigurationRevision` (required), `name` (required), `source` (required), `targetDeviceId`, `targetGroup`.
- Responses: 200 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 409 Stale saved configuration revision, raced target, state conflict, or code-owned resource; no source revision is committed; 429 Too Many Requests; 503 Unavailable.

## `POST /api/v1/brewfiles/{brewfileId}/activate`

Compile and activate a Brewfile through signed policy activation

- Agent credential: `brewfiles.manage`.
- Parameters:
    - `Idempotency-Key` (header, required)
    - `Origin` (header). Must match the configured origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
    - `brewfileId` (path, required)
- Request body: `application/json` with `expectedRevision` (required).
- Responses: 200 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 409 Selector conflict, stale activation head, unqualified published contribution, state conflict, or code-owned resource; 429 Too Many Requests; 503 Unavailable.

## `GET /api/v1/brewfiles/{brewfileId}/history`

List per-device Brewfile policy delivery history

- Agent credential: `brewfiles.manage`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
    - `brewfileId` (path, required)
- Responses: 200 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `GET /api/v1/brewfiles/{brewfileId}/publication-adoption`

Browser session and double-submit CSRF are required, including on GET. Idempotency-Key is refused. Only positively witnessed fleet legacy publications are supported; unknown historical selectors remain refused. Adoption records prospective authority without publishing policy.

- Agent credential: `brewfiles.manage`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
    - `brewfileId` (path, required)
- Responses: 200 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 409 Stale review, already adopted source, or unqualified historical selector; 429 Too Many Requests; 503 Unavailable.

## `POST /api/v1/brewfiles/{brewfileId}/publication-adoption`

Browser session and double-submit CSRF are required, including on GET. Idempotency-Key is refused. Only positively witnessed fleet legacy publications are supported; unknown historical selectors remain refused. Adoption records prospective authority without publishing policy.

- Agent credential: `brewfiles.manage`.
- Parameters:
    - `Origin` (header). Must match the configured origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
    - `brewfileId` (path, required)
- Request body: `application/json` with `expectedConfigurationRevision` (required), `observedLegacyPolicyRevision` (required), `reviewed` (required), `sourceDigest` (required).
- Responses: 201 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 409 State conflict or code-owned resource; ownership refusals contain exactly error, resourceKey and sourceRevision; 429 Too Many Requests; 503 Unavailable.
