---
kind: reference
reader: integrator
---

# API: scim

Generated from the served OpenAPI document. See the [API reference](index.md) for authentication.

## `POST /api/v1/scim/credentials/rotate`

Rotate the SCIM bearer and display it once

- Parameters:
    - `Origin` (header, required). Must match the configured origin.
    - `Sec-Fetch-Mode` (header, required). Fixed value: `cors`
    - `Sec-Fetch-Site` (header, required). Fixed value: `same-origin`
    - `X-CSRF-Token` (header, required). Must match the paired CSRF cookie.
- Responses: 201 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 503 Unavailable.

## `POST /api/v1/scim/group-mappings/preview`

Preview effective console role changes for an SCIM mapping without saving it

Requires identity.manage in a general browser session or a full-access Owner or Admin agent credential.

- Agent credential: `identity.manage`.
- Parameters:
    - `Origin` (header)
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
- Request body: `application/json`.
- Responses: 200 Read; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 404 Resource not found; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `PUT /api/v1/scim/group-mappings/{externalGroupId}`

Set the role for an external SCIM group

- Agent credential: `identity.manage`.
- Parameters:
    - `Origin` (header). Must match the configured origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
    - `externalGroupId` (path, required)
- Request body: `application/json`.
- Responses: 204 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 404 Resource not found; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `GET /api/v1/scim/status`

Read SCIM setup, group mappings and recent verified requests (no bearer material)

Requires identity.manage in a general browser session or a full-access Owner or Admin agent credential.

- Agent credential: `identity.manage`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
- Responses: 200 Read; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `GET /scim/v2/Groups`

List SCIM groups by displayName or externalId

- Responses: 200 Listed; 400 Bad Request; 401 Unauthorized; 409 Conflict; 503 Unavailable.

## `POST /scim/v2/Groups`

Accept directory group membership without requiring a console role mapping

- Responses: 201 Created; 400 Bad Request; 401 Unauthorized; 409 Conflict; 503 Unavailable.

## `DELETE /scim/v2/Groups/{id}`

Remove a pushed directory group

- Parameters: `id` (path, required).
- Responses: 204 Removed; 400 Bad Request; 401 Unauthorized; 409 Conflict; 503 Unavailable.

## `GET /scim/v2/Groups/{id}`

Get a SCIM group

- Parameters: `id` (path, required).
- Responses: 200 Retrieved; 400 Bad Request; 401 Unauthorized; 404 Not Found; 409 Conflict; 503 Unavailable.

## `PATCH /scim/v2/Groups/{id}`

Patch pushed SCIM group membership

- Parameters: `id` (path, required).
- Responses: 200 Patched; 400 Bad Request; 401 Unauthorized; 404 Not Found; 409 Conflict; 503 Unavailable.

## `PUT /scim/v2/Groups/{id}`

Replace pushed directory group membership

- Parameters: `id` (path, required).
- Responses: 200 Replaced; 400 Bad Request; 401 Unauthorized; 409 Conflict; 503 Unavailable.

## `GET /scim/v2/ResourceTypes`

SCIM resource types

- Responses: 200 Listed; 400 Bad Request; 401 Unauthorized; 409 Conflict; 503 Unavailable.

## `GET /scim/v2/Schemas`

SCIM schemas

- Responses: 200 Listed; 400 Bad Request; 401 Unauthorized; 409 Conflict; 503 Unavailable.

## `GET /scim/v2/ServiceProviderConfig`

SCIM provider capabilities

- Responses: 200 Discovered; 400 Bad Request; 401 Unauthorized; 409 Conflict; 503 Unavailable.

## `GET /scim/v2/Users`

List SCIM users by userName or immutable externalId

- Responses: 200 Listed; 400 Bad Request; 401 Unauthorized; 409 Conflict; 503 Unavailable.

## `POST /scim/v2/Users`

Correlate an existing OIDC identity for SCIM provisioning

- Responses: 201 Created; 400 Bad Request; 401 Unauthorized; 404 Not Found; 409 Conflict; 503 Unavailable.

## `DELETE /scim/v2/Users/{id}`

Deactivate a user and terminate active sessions without deleting evidence

- Parameters: `id` (path, required).
- Responses: 204 Deactivated; 400 Bad Request; 401 Unauthorized; 404 Not Found; 409 Conflict; 503 Unavailable.

## `GET /scim/v2/Users/{id}`

Get a SCIM user

- Parameters: `id` (path, required).
- Responses: 200 Retrieved; 400 Bad Request; 401 Unauthorized; 404 Not Found; 409 Conflict; 503 Unavailable.

## `PATCH /scim/v2/Users/{id}`

Patch a SCIM user including active-state deactivation

- Parameters: `id` (path, required).
- Responses: 200 Patched; 400 Bad Request; 401 Unauthorized; 404 Not Found; 409 Conflict; 503 Unavailable.

## `PUT /scim/v2/Users/{id}`

Replace a SCIM user

- Parameters: `id` (path, required).
- Responses: 200 Replaced; 204 No Content; 400 Bad Request; 401 Unauthorized; 404 Not Found; 409 Conflict; 503 Unavailable.
