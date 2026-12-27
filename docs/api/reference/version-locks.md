---
kind: reference
reader: integrator
---

# API: version-locks

Generated from the served OpenAPI document. See the [API reference](index.md) for authentication.

## `GET /api/v1/version-locks`

List or compare immutable advisory version-lock manifests

Omit both query parameters to list manifests. To compare, send exactly one from and one to digest . The named sides define order and imply no upgrade direction.

- Agent credential: `fleet.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
    - `from` (query)
    - `to` (query)
- Responses: 200 Manifests, or formula version/revision differences for the two requested manifests; 400 Invalid request or comparison selectors; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 No complete comparison is available.

## `GET /api/v1/version-locks/assignments`

Read signed advisory assignments separately from observed inventory drift

- Agent credential: `fleet.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
- Responses: 200 Assignments; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `POST /api/v1/version-locks/brewfiles/{brewfileId}/revisions/{configurationRevision}`

Generate an advisory version lock from a saved Brewfile and a signed Homebrew snapshot

- Agent credential: `brewfiles.manage`.
- Parameters:
    - `Origin` (header). Must match the configured origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
    - `brewfileId` (path, required)
    - `configurationRevision` (path, required)
- Request body: `application/json`.
- Responses: 200 Generated manifest or identical existing manifest; 400 Invalid request; 401 Browser authentication required; 403 Browser Brewfile management authority required; 404 Brewfile not found; 409 Brewfile changed or source digest does not match; 422 Snapshot or Brewfile cannot produce a complete bottled formula closure; 429 Too Many Requests; 503 Generation unavailable.

## `GET /api/v1/version-locks/drift`

Read conservative inventory-derived version-lock drift

- Agent credential: `fleet.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
- Responses: 200 Drift; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `GET /api/v1/version-locks/group-locks`

Read each device group's current advisory version lock

- Agent credential: `fleet.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
- Responses: 200 Group locks; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `PUT /api/v1/version-locks/group-locks/{groupId}`

Lock a device group to an advisory version-lock manifest, or withdraw its lock

The lock follows the group's current committed membership and changes no signed effective policy. Asking for the lock the group already has, or withdrawing a lock it does not have, succeeds with changed false whatever expectedRevision says. Any other change must name the group's current lock revision (0 for a group never locked).

- Agent credential: `policy.activate`.
- Parameters:
    - `Origin` (header). Must match the configured origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
    - `groupId` (path, required)
- Request body: `application/json` with `expectedRevision` (required), `manifestDigest` (required).
- Responses: 200 The group's lock after the request; 400 Invalid request; 401 Unauthorized; 403 Policy activation authority required; 404 Group or manifest not found; 409 group-lock-changed: the lock changed after it was read; stale-source: the manifest's Brewfile has changed since generation; 429 Too Many Requests; 503 Service unavailable.
