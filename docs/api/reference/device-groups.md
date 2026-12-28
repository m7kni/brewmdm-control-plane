---
kind: reference
reader: integrator
---

# API: device-groups

Generated from the served OpenAPI document. See the [API reference](index.md) for authentication.

## `GET /api/v1/device-groups`

List revisioned static device groups Send exactly Accept: text/csv to export matching rows without a cursor. The export uses the same filters and credential as JSON. Where a scoped read token is accepted, the same scoped filters and projection apply. Export count and cap headers are present only on CSV responses.

- Agent credential: `device-groups.read`.
- Parameters:
    - `BrewMDM-Export-Columns` (header). When exporting CSV, optionally select these columns as a comma-separated list in output order: name, id, kind, description, currentRevision, memberCount, endpointCount, updatedAt. The default is all exportable columns for the credential.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
    - `cursor` (query)
    - `search` (query)
- Responses: 200 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `POST /api/v1/device-groups`

Create a revisioned static device group

- Agent credential: `device-groups.manage`.
- Parameters:
    - `Idempotency-Key` (header, required). Send one non-empty visible ASCII value without spaces. Reuse it only for an exact retry.
    - `Origin` (header). Must match the configured origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
- Request body: `application/json` with `endpointIds` (required), `name` (required), `description`, `enrolmentIds`.
- Responses: 201 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 409 State conflict or code-owned resource; ownership refusals contain exactly error, resourceKey and sourceRevision; 429 Too Many Requests; 503 Unavailable.

## `GET /api/v1/device-groups/rule/options`

List the dynamic-rule predicates accepted by this control plane

- Agent credential: `device-groups.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
- Responses: 200 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `POST /api/v1/device-groups/rule/preview`

Preview a dynamic rule's matching, non-matching and unknown subjects without saving

- Agent credential: `device-groups.read`.
- Parameters:
    - `Origin` (header). Must match the configured origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
- Request body: `application/json`.
- Responses: 200 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `DELETE /api/v1/device-groups/{groupId}`

Delete an unused device group

- Agent credential: `device-groups.manage`.
- Parameters:
    - `If-Match` (header). Required for an agent credential, optional for a browser session. Send the currentRevision from the group read as one quoted positive decimal integer.
    - `Origin` (header). Must match the configured origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
    - `groupId` (path, required)
- Responses: 204 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 404 Group not found; 409 Group in use (reason may be agent-rollout-enabled or agent-enrolment-history), retained references, code-owned resource, or stale-group-revision if the If-Match revision is no longer current; 429 Too Many Requests; 503 Unavailable.

## `GET /api/v1/device-groups/{groupId}`

Read the current exact group revision

- Agent credential: `device-groups.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
    - `groupId` (path, required)
- Responses: 200 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `GET /api/v1/device-groups/{groupId}/agent-rollout`

Read a device group's automatic agent rollout setting. A group that never saved one is off at revision 0.

- Agent credential: `device-groups.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
    - `groupId` (path, required)
- Responses: 200 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 404 Group not found; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `PUT /api/v1/device-groups/{groupId}/agent-rollout`

Turn a device group's automatic agent rollout on with a target group, change its target, or turn it off. A person must be an Owner or Admin and confirms their sign-in in place when the server asks for it; an agent credential needs its issuer's enrolment approval and group management authority. Asking for the setting the group already has succeeds with changed false whatever expectedRevision says. Any other change must name the current revision (0 for a setting never saved).

- Agent credential: `approve_device_enrollment`.
- Parameters:
    - `Origin` (header). Must match the configured origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
    - `groupId` (path, required)
- Request body: `application/json` with `enabled` (required), `expectedRevision` (required), `targetGroupId` (required).
- Responses: 200 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; confirm in place if step-up is required; 404 Group or target group not found; 409 agent-rollout-changed: the setting changed after it was read; 422 agent-rollout-target-unavailable: the target is a dynamic group or a group a secret is delivered to; 429 Too Many Requests; 503 Unavailable.

## `GET /api/v1/device-groups/{groupId}/agent-rollout/deliveries`

List the automatic agent enrolments a device group's rollout setting started, newest first. No enrolment token is ever returned.

- Agent credential: `device-groups.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
    - `cursor` (query). nextCursor of the previous page.
    - `groupId` (path, required)
- Responses: 200 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 404 Group not found; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `POST /api/v1/device-groups/{groupId}/app-removals`

Name the apps and Mac profiles that a group edit would remove, without saving it. Send the new rule, or the members as a revision takes them. Items kept by another assignment are left out. The preview is advisory.

- Agent credential: `device-groups.manage`.
- Parameters:
    - `Origin` (header). Must match the configured origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
    - `groupId` (path, required)
- Request body: `application/json`.
- Responses: 200 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 State conflict or code-owned resource; ownership refusals contain exactly error, resourceKey and sourceRevision; 429 Too Many Requests; 503 Unavailable.

## `GET /api/v1/device-groups/{groupId}/assigned-items`

Read assigned items for one device group under group read and each item's existing source authority

- Agent credential: `device-groups.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
    - `groupId` (path, required)
- Responses: 200 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 404 Group unavailable; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `DELETE /api/v1/device-groups/{groupId}/diagnostics-levels`

Clear one device group's diagnostics configuration

- Agent credential: `diagnostics.manage`.
- Parameters:
    - `Origin` (header). Must match the configured origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
    - `groupId` (path, required)
- Responses: 204 Audited configuration clear; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `GET /api/v1/device-groups/{groupId}/diagnostics-levels`

Read one device group's diagnostics configuration

- Agent credential: `endpoint.update.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
    - `groupId` (path, required)
- Responses: 200 Resolved diagnostics configuration; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `PUT /api/v1/device-groups/{groupId}/diagnostics-levels`

Set one device group's diagnostics configuration

- Agent credential: `diagnostics.manage`.
- Parameters:
    - `Origin` (header). Must match the configured origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
    - `groupId` (path, required)
- Request body: `application/json` with `expiresInSeconds` (required), `levels` (required).
- Responses: 204 Audited configuration change; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `POST /api/v1/device-groups/{groupId}/revisions`

Append an immutable group revision

- Agent credential: `device-groups.manage`.
- Parameters:
    - `Idempotency-Key` (header, required). Send one non-empty visible ASCII value without spaces. Reuse it only for an exact retry.
    - `Origin` (header). Must match the configured origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
    - `groupId` (path, required)
- Request body: `application/json` with `endpointIds` (required), `name` (required), `description`, `enrolmentIds`, `expectedRevision`.
- Responses: 200 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 State conflict, stale-group-revision when expectedRevision is no longer current, or code-owned resource; ownership refusals contain exactly error, resourceKey and sourceRevision; 429 Too Many Requests; 503 Unavailable.

## `GET /api/v1/device-groups/{groupId}/revisions/{revision}`

Read an exact immutable group revision

- Agent credential: `device-groups.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
    - `groupId` (path, required)
    - `revision` (path, required)
- Responses: 200 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `GET /api/v1/device-groups/{groupId}/rule`

Inspect the saved bounded dynamic membership rule

- Agent credential: `device-groups.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
    - `groupId` (path, required)
- Responses: 200 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `POST /api/v1/device-groups/{groupId}/rule`

Save a bounded dynamic membership rule

- Agent credential: `device-groups.manage`.
- Parameters:
    - `Origin` (header). Must match the configured origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
    - `groupId` (path, required)
- Request body: `application/json`.
- Responses: 200 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 State conflict or code-owned resource; ownership refusals contain exactly error, resourceKey and sourceRevision; 429 Too Many Requests; 503 Unavailable.

## `POST /api/v1/device-groups/{groupId}/rule/evaluate`

Evaluate a dynamic rule into an immutable membership revision

- Agent credential: `device-groups.manage`.
- Parameters:
    - `Origin` (header). Must match the configured origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
    - `groupId` (path, required)
- Request body: `application/json`.
- Responses: 200 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 State conflict or code-owned resource; ownership refusals contain exactly error, resourceKey and sourceRevision; 429 Too Many Requests; 503 Unavailable.
