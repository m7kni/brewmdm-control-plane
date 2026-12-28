---
kind: reference
reader: integrator
---

# API: other

Generated from the served OpenAPI document. See the [API reference](index.md) for authentication.

## `GET /api/v1/admission/quotas`

Read the closed non-numeric admission status projection

- Agent credential: `governance.read`.
- Parameters:
    - `Origin` (header). When present, must exactly equal the configured canonical origin
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must exactly match the paired CSRF cookie
- Responses: 200 Success; 400 Closed failure; 401 Closed failure; 403 Closed failure; 405 Method not allowed; 409 Conflict; 429 Too Many Requests; 503 Closed failure.

## `GET /api/v1/advisory/health`

Read advisory provider health

- Agent credential: `fleet.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
- Responses: 200 Provider health; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `GET /api/v1/auth/oidc/callback`

Complete OIDC sign-in or confirm the existing session for an in-place step-up

- Responses: 303 Browser redirect; 400 Closed failure; 401 Closed failure; 405 Method not allowed.

## `GET /api/v1/auth/oidc/start`

Begin OIDC authorization with PKCE, state and nonce

- Responses: 303 Browser redirect; 400 Closed failure; 405 Method not allowed; 429 Closed failure; 503 Closed failure.

## `GET /api/v1/brew-configuration`

List immutable Brew configuration revisions

- Agent credential: `brew-configuration.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
- Responses: 200 Configuration revisions; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `POST /api/v1/brew-configuration`

Publish an immutable Brew configuration revision

- Agent credential: `brew-configuration.manage`.
- Parameters:
    - `Origin` (header). Must match the configured origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
- Request body: `application/json` with `settings` (required), `targetGroup` (required), `proxy`.
- Responses: 201 Created; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `GET /api/v1/brew-configuration/effective`

List intended and reported effective Brew configuration

- Agent credential: `brew-configuration.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
- Responses: 200 Endpoint configuration state; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `GET /api/v1/command-analytics/devices/{deviceID}`

Read command activity for a device

- Agent credential: `commands.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
    - `deviceID` (path, required)
- Responses: 200 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 404 Resource not found; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `POST /api/v1/command-analytics/exports`

Download bounded command-analytics aggregates

- Agent credential: `commands.read`.
- Parameters:
    - `Origin` (header). Must match the configured origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
- Request body: `application/json` with `format` (required), `scope` (required).
- Responses: 201 Downloadable aggregate artifact; scope, bound, truncation, retention and digest are disclosed in content and headers; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `GET /api/v1/command-analytics/fleet`

List command activity across the fleet

- Agent credential: `commands.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
    - `deviceId` (query)
- Responses: 200 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `GET /api/v1/command-analytics/user-origin/control`

Read fleet user-origin command analytics control

- Agent credential: `commands.read`.
- Parameters: `X-CSRF-Token` (header).
- Responses: 200 Current persisted control state; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `PUT /api/v1/command-analytics/user-origin/control`

Enable or disable user-origin command analytics

Requires exact Owner or Admin authority, as a browser session or an admitted Owner or Admin agent credential. Disabling clears the collected user-origin analytics. Audit records the action and actor without the requested setting value.

- Agent credential: any Owner or Admin credential.
- Parameters:
    - `Origin` (header). Must match the configured origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
- Request body: `application/json` with `enabled` (required).
- Responses: 204 Updated; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `GET /api/v1/commands`

List read-only command invocations, newest first

- Agent credential: `commands.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
    - `before` (query). The nextCursor of the previous page; lists older invocations.
- Responses: 200 OK; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `POST /api/v1/commands`

Run an allowlisted read-only command

- Agent credential: `commands.run`.
- Parameters:
    - `Origin` (header). Must match the configured origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
- Request body: `application/json` with `subcommand` (required), `targetEndpointIds`, `targetGroup`, `target`.
- Responses: 201 Created. leftOut names each requested Mac that was left out, with the reason; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 404 Group revision not found; 409 The target state changed, a device cannot run the command, or the server lost the policy signing key for every selected Mac (policy-key-lost); 429 Too Many Requests; 503 Service Unavailable.

## `GET /api/v1/conformance`

List observation-backed licence and tap conformance findings

- Agent credential: `conformance.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
- Responses: 200 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `POST /api/v1/conformance/remediate`

Explicitly create an ordinary uninstall operation for an observed forbidden package

- Agent credential: `operations.create`.
- Parameters:
    - `Idempotency-Key` (header, required)
    - `Origin` (header). Must match the configured origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
- Request body: `application/json` with `endpointIds` (required), `identity` (required), `kind` (required).
- Responses: 201 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `GET /api/v1/custom-attributes`

List custom attribute definitions and agent or script observations

- Agent credential: `custom-attributes.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
    - `deviceId` (query). One canonical lower-case, non-zero endpoint UUID. Limits observations to that endpoint and omits scripts from definition metadata. A device-group scoped caller may read only permitted devices; omit for the fleet-wide list. Empty, repeated or unknown parameters are rejected.
- Responses: 200 Custom attributes; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 404 Device not found; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `POST /api/v1/custom-attributes`

Publish a custom attribute definition revision

- Agent credential: `custom-attributes.manage`.
- Parameters:
    - `Origin` (header). Must match the configured origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
- Request body: `application/json` with `definitions` (required), `expectedRevision` (required).
- Responses: 201 Created; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 409 Conflict: the definitions changed since expectedRevision; 429 Too Many Requests; 503 Service Unavailable.

## `PUT /api/v1/custom-attributes/values`

Set or clear a device's admin-set custom attribute

- Agent credential: `custom-attributes.manage`.
- Parameters:
    - `Origin` (header). Must match the configured origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
- Request body: `application/json` with `definitionId` (required), `deviceId` (required), `subjectKind` (required), `value` (required).
- Responses: 204 Recorded; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `POST /api/v1/custom-attributes/values/import`

Import admin-set custom attribute values from CSV

- Agent credential: `custom-attributes.manage`.
- Parameters:
    - `Origin` (header). Must match the configured origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
- Request body: `application/json` with `csv` (required).
- Responses: 204 Recorded; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `GET /api/v1/dashboard`

Read capability-gated fleet dashboard aggregates

- Agent credential: `fleet.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
- Responses: 200 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `GET /api/v1/device-details/export`

Download every active device's operator details as the CSV file an import accepts. 409 means no one import takes the whole export: request it in parts

- Agent credential: `fleet.metadata.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
    - `part` (query). Download one file of several, each of which an import accepts whole: first, then the value of X-BrewMDM-Device-Details-Next-Part until a response has none. 409 means one device is more than an import takes
- Responses: 200 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `POST /api/v1/device-details/import`

Apply exactly the previewed plan of a CSV file in one transaction. Requires Idempotency-Key. 409 means the plan is stale or the key was reused with a different request

- Agent credential: `fleet.metadata.manage`.
- Parameters:
    - `Idempotency-Key` (header, required)
    - `Origin` (header). Must match the configured origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
- Request body: `application/json` with `csv` (required), `planDigest` (required).
- Responses: 200 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `POST /api/v1/device-details/import/preview`

Validate a CSV file keyed by serial number against the fleet and return the plan an import would apply. Writes no device metadata and rejects Idempotency-Key

- Agent credential: `fleet.metadata.manage`.
- Parameters:
    - `Origin` (header). Must match the configured origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
- Request body: `application/json` with `csv` (required).
- Responses: 200 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `POST /api/v1/device-messages/{targetKind}/{targetId}`

Queue a literal notice for a Mac or group

- Agent credential: `operations.create`.
- Parameters:
    - `Idempotency-Key` (header, required)
    - `Origin` (header)
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the CSRF cookie
    - `targetId` (path, required)
    - `targetKind` (path, required)
- Request body: `application/json` with `body` (required), `title` (required), `deadlineText`.
- Responses: 201 Queued, not yet displayed or acknowledged; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `POST /api/v1/device-retirements`

Explicitly retire an exact list of managed endpoints. Requires paired session/CSRF cookies, an exact matching CSRF header, and canonical same-origin browser metadata; Content-Encoding is absent.

- Agent credential: `device.revoke`.
- Parameters:
    - `Idempotency-Key` (header, required)
    - `Origin` (header). Must exactly equal the configured canonical origin
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must exactly match the paired CSRF cookie
- Request body: `application/json` with `deviceIds` (required).
- Responses: 200 OK; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 405 Method Not Allowed; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `POST /api/v1/device-tags`

Add and remove free-form tags on one or more devices in one transaction. All devices change or none does. A repeat changes nothing, so it rejects Idempotency-Key

- Agent credential: `fleet.metadata.manage`.
- Parameters:
    - `Origin` (header). Must match the configured origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
- Request body: `application/json` with `add` (required), `deviceIds` (required), `remove` (required).
- Responses: 200 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `DELETE /api/v1/diagnostics-levels`

Clear the fleet diagnostics default

- Agent credential: `diagnostics.manage`.
- Parameters:
    - `Origin` (header). Must match the configured origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
- Responses: 204 Audited configuration clear; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `GET /api/v1/diagnostics-levels`

Read the fleet diagnostics default

- Agent credential: `endpoint.update.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
- Responses: 200 Resolved diagnostics configuration; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `PUT /api/v1/diagnostics-levels`

Set the fleet diagnostics default

- Agent credential: `diagnostics.manage`.
- Parameters:
    - `Origin` (header). Must match the configured origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
- Request body: `application/json` with `expiresInSeconds` (required), `levels` (required).
- Responses: 204 Audited configuration change; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `GET /api/v1/diagnostics-levels/overrides`

List active group and device diagnostics overrides

- Agent credential: `endpoint.update.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
    - `deviceAfter` (query)
    - `groupAfter` (query)
- Responses: 200 Bounded active override pages; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `POST /api/v1/directory-users/search`

Find the directory users who hold or have held a device, by name, without placing a name in a URL Send exactly Accept: text/csv to export matching rows without a cursor. The export uses the same filters and credential as JSON. Where a scoped read token is accepted, the same scoped filters and projection apply. Export count and cap headers are present only on CSV responses.

- Agent credential: `fleet.metadata.read`.
- Parameters:
    - `BrewMDM-Export-Columns` (header). When exporting CSV, optionally select these columns as a comma-separated list in output order: displayName, userName, provider, directoryActive, currentDevices. The default is all exportable columns for the credential.
    - `Origin` (header). Must match the configured origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
- Request body: `application/json` with `cursor`, `search`.
- Responses: 200 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `GET /api/v1/directory-users/{directoryUserId}`

Read a directory user and the devices assigned to them, current ones first

- Agent credential: `fleet.metadata.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
    - `cursor` (query)
    - `directoryUserId` (path, required)
- Responses: 200 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 404 No directory user with a device has this identity; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `GET /api/v1/endpoint-secrets`

List write-only endpoint secret metadata

- Agent credential: `endpoint-secrets.manage`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
- Responses: 200 Success; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `POST /api/v1/endpoint-secrets`

Set a write-only endpoint secret

- Agent credential: `endpoint-secrets.manage`.
- Parameters:
    - `Origin` (header). Must match the configured origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
- Request body: `application/json` with `displayName` (required), `environmentVariableName` (required), `targets` (required), `value` (required).
- Responses: 201 Success; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `DELETE /api/v1/endpoint-secrets/{secretId}`

Delete an endpoint secret

- Agent credential: `endpoint-secrets.manage`.
- Parameters:
    - `Origin` (header). Must match the configured origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
    - `secretId` (path, required)
- Responses: 204 Deleted; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `GET /api/v1/endpoint-secrets/{secretId}`

Read write-only endpoint secret metadata

- Agent credential: `endpoint-secrets.manage`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
    - `secretId` (path, required)
- Responses: 200 Success; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `POST /api/v1/endpoint-secrets/{secretId}/rotate`

Rotate a write-only endpoint secret

- Agent credential: `endpoint-secrets.manage`.
- Parameters:
    - `Origin` (header). Must match the configured origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
    - `secretId` (path, required)
- Request body: `application/json` with `value` (required).
- Responses: 200 Success; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `GET /api/v1/exports`

List durable export history

- Agent credential: `fleet.read`.
- Parameters: `X-CSRF-Token` (header).
- Responses: 200 Export history; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `POST /api/v1/exports`

Materialize an immutable fleet read-model export

The compliance-posture-devices model requires both reports.read and fleet.read for creation, history and download.

- Agent credential: `fleet.read`.
- Parameters: `Idempotency-Key` (header, required), `Origin` (header), `X-CSRF-Token` (header).
- Request body: `application/json` with `model` (required).
- Responses: 201 Created; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 413 The export is larger than the largest file an export can be; 429 Too Many Requests; 503 Service Unavailable.

## `GET /api/v1/exports/{exportID}/{format}`

Download a stored export artifact

- Agent credential: `fleet.read`.
- Parameters: `X-CSRF-Token` (header), `exportID` (path, required), `format` (path, required).
- Responses: 200 Stored artifact; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `GET /api/v1/external-device-metadata/providers`

List external inventory providers

- Agent credential: `fleet.metadata.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
- Responses: 200 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `GET /api/v1/external-device-metadata/providers/{providerConfigurationId}/devices`

List provider devices by correlation status

- Agent credential: `fleet.metadata.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
    - `providerConfigurationId` (path, required)
    - `status` (query)
- Responses: 200 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 404 Resource not found; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `GET /api/v1/external-device-metadata/providers/{providerConfigurationId}/uncorrelated/endpoints`

List endpoints without a matching provider device

- Agent credential: `fleet.metadata.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
    - `providerConfigurationId` (path, required)
- Responses: 200 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 404 Resource not found; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `GET /api/v1/governance/retention-policy`

Read the effective stated retention policy

- Agent credential: `governance.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must exactly match the paired CSRF cookie
- Responses: 200 Effective per-data-class policy and retention write availability; 400 Invalid browser request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Service unavailable.

## `PUT /api/v1/governance/retention-policy`

Replace selected retention windows with an audited revision

Requires an active browser session with governance mutation capability bound to a passkey credential; no passkey step-up is needed. An Owner must use a native Owner credential; an OIDC session is not accepted.

- Agent credential: `governance.mutate`.
- Parameters:
    - `Idempotency-Key` (header, required)
    - `Origin` (header)
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must exactly match the paired CSRF cookie
- Request body: `application/json` with `changes` (required), `confirmShortening` (required), `expectedRevision` (required), `reason` (required).
- Responses: 200 Updated policy; 400 Invalid bounds or request; 401 Unauthorized; 403 Session does not meet the retention write authority rule; 409 Revision conflict or unconfirmed shortening; 429 Too Many Requests; 503 Service unavailable.

## `POST /api/v1/homebrew-mirror-assignments`

Publish immutable Homebrew mirror assignment targets

- Agent credential: `policy.activate`.
- Parameters:
    - `Idempotency-Key` (header, required)
    - `Origin` (header). Must match the configured origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
- Request body: `application/json` with `assignment` (required), `endpointIds` (required).
- Responses: 201 Created; 400 Bad request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Service unavailable.

## `GET /api/v1/homebrew-mirror-assignments/endpoints/{deviceId}`

Read mirror assignment intent and exact clear evidence for one endpoint

- Agent credential: `policy.activate`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
    - `deviceId` (path, required)
- Responses: 200 Current endpoint assignment intent; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 404 Active endpoint not found; 409 Conflict; 429 Too Many Requests; 503 Service unavailable.

## `DELETE /api/v1/homebrew-mirror-assignments/endpoints/{deviceId}/{assignmentId}/{assignmentRevision}`

Withdraw the exact current mirror assignment from one endpoint

- Agent credential: `policy.activate`.
- Parameters:
    - `Idempotency-Key` (header, required)
    - `If-Match` (header, required)
    - `Origin` (header). Must match the configured origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
    - `assignmentId` (path, required)
    - `assignmentRevision` (path, required)
    - `deviceId` (path, required)
- Responses: 200 Committed withdrawal or historical replay; use the scoped read for current intent; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 404 Active endpoint not found; 409 Expected assignment or replay key conflicts, or a mirror-admitted attempt is in flight. In-flight conflicts can be retried after the attempt finishes; 429 Too Many Requests; 503 Service unavailable.

## `POST /api/v1/homebrew-mirror-materialisation-jobs`

Create an immutable server-authored mirror materialisation job

- Agent credential: `policy.activate`.
- Parameters:
    - `Origin` (header)
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must exactly match the paired CSRF cookie
- Request body: `application/json` with `artefactSha256` (required), `assignmentDigest` (required), `assignmentId` (required), `assignmentRevision` (required), `bottleTag` (required), `formulaName` (required), `materialisationPlanDigest` (required), `materialisationPlanId` (required), `mirrorUrl` (required), `upstreamUrl` (required).
- Responses: 201 Materialisation job created; 400 Invalid request; 401 Owner or Admin authority required; 403 Forbidden; 409 Assignment coordinates are no longer current or the job already exists; 429 Too Many Requests; 503 Service unavailable.

## `POST /api/v1/homebrew-mirror-materialisation-jobs/claim`

Claim one immutable mirror materialisation job with generation fencing

- Request body: `application/json`.
- Responses: 200 Materialisation job claimed; 400 Invalid request; 401 Unauthorized; 409 No claimable job; 503 Service unavailable.

## `POST /api/v1/homebrew-mirror-materialisations`

Record a customer-operated mirror materialisation

- Request body: `application/json` with `artefactSha256` (required), `bottleTag` (required), `claimLeaseGeneration` (required), `claimLeaseId` (required), `formulaName` (required), `materialisationJobDigest` (required), `materialisationJobId` (required), `materialisationPlanDigest` (required), `materialisationPlanId` (required), `materialisationRecordId` (required), `mirrorUrl` (required), `receiptId` (required), `servedArtefactSha256` (required), `servedUrl` (required), `upstreamArtefactSha256` (required), `upstreamUrl` (required).
- Responses: 201 Materialisation recorded; 400 Invalid request; 401 Unauthorized; 409 Receipt does not match the current claimed materialisation job; 503 Service unavailable.

## `POST /api/v1/homebrew-mirror-materialiser-credentials`

Issue a dedicated customer-operated materialiser credential

Issue a mirror materialiser credential for up to 24 hours. When an agent credential issues it, it expires no later than that credential and stops working as soon as the issuing credential is revoked.

- Agent credential: `policy.activate`.
- Parameters:
    - `Origin` (header)
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must exactly match the paired CSRF cookie
- Request body: `application/json`.
- Responses: 201 Materialiser credential issued; 400 Invalid request; 401 Owner or Admin authority with a fresh passkey proof required (minting reveals a bearer token); 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Service unavailable.

## `POST /api/v1/homebrew-mirror-materialiser-credentials/{credentialId}/revoke`

Revoke a customer-operated materialiser credential

- Agent credential: `policy.activate`.
- Parameters:
    - `Origin` (header)
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must exactly match the paired CSRF cookie
    - `credentialId` (path, required)
- Request body: `application/json`.
- Responses: 204 Materialiser credential revoked; 400 Invalid request; 401 Owner or Admin authority required; 403 Forbidden; 409 Credential is absent, already revoked, or belongs to another owner; 429 Too Many Requests; 503 Service unavailable.

## `POST /api/v1/homebrew-mirror-pins`

Read the current pins for a customer's online mirror objects

- Request body: `application/json` with `mirrorBaseUrl` (required).
- Responses: 200 Known flat online objects and their current reasons; 400 Invalid request; 401 Unauthorized; 503 Pin snapshot unavailable.

## `GET /api/v1/maintenance-windows`

List named maintenance windows

- Agent credential: `operations.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
- Responses: 200 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `POST /api/v1/maintenance-windows`

Create a named maintenance window

- Agent credential: `operations.create`.
- Parameters:
    - `Origin` (header). Must match the configured origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
- Request body: `application/json` with `kind` (required), `name` (required), `scope` (required), `timeBasis` (required), `endMinute`, `fixedEnd`, `fixedStart`, `fixedTimezone`, `localEnd`, `localStart`, `startMinute`, `weekdays`.
- Responses: 201 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `DELETE /api/v1/maintenance-windows/{windowId}`

Delete a maintenance window

- Agent credential: `operations.create`.
- Parameters:
    - `Origin` (header). Must match the configured origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
    - `windowId` (path, required)
- Responses: 204 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `PUT /api/v1/maintenance-windows/{windowId}`

Enable or disable a maintenance window

- Agent credential: `operations.create`.
- Parameters:
    - `Origin` (header). Must match the configured origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
    - `windowId` (path, required)
- Request body: `application/json` with `enabled` (required).
- Responses: 200 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `GET /api/v1/maintenance/health`

Read the closed secret-free maintenance health projection

- Agent credential: `governance.read`.
- Parameters:
    - `Origin` (header). When present, must exactly equal the configured canonical origin
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must exactly match the paired CSRF cookie
- Responses: 200 Success; 400 Closed failure; 401 Closed failure; 403 Closed failure; 405 Method not allowed; 409 Conflict; 429 Too Many Requests; 503 Closed failure.

## `POST /api/v1/mcp`

Read masked fleet and policy data over MCP

Stateless Streamable HTTP with JSON replies. Call tools/list to discover the tools covered by the current issuer and the token's read scopes or selected actions. Selected tokens use the same device limits as the corresponding GET. No SSE, browser session or agent credential is accepted.

- Parameters: `MCP-Protocol-Version` (header).
- Request body: `application/json` with `jsonrpc` (required), `method` (required), `id`, `params`.
- Responses: 200 JSON-RPC response, including tool errors; 202 Notification accepted; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 409 Credential use is busy; 413 Request body exceeds the MCP limit; 429 Too Many Requests; 503 Service Unavailable.

## `GET /api/v1/oidc/admission`

Read the current just-in-time admission policy and its revision (access.read required). Send no query, body, Content-Type or Content-Encoding. When the delegated agent credential is listed as an alternative, use it without cookies, X-CSRF-Token, Origin or Fetch Metadata headers.

- Agent credential: `access.read`.
- Parameters:
    - `Origin` (header). When present, must exactly equal the configured canonical origin
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must exactly match the paired CSRF cookie
- Responses: 200 Success; 400 Closed failure; 401 Closed failure; 403 Closed failure; 405 Method not allowed; 409 Conflict; 429 Too Many Requests; 503 Closed failure.

## `PUT /api/v1/oidc/admission`

Replace the just-in-time admission policy at the expected revision. The signed-in Owner or Admin must recently confirm with the identity provider. Enabling admission requires confirming that the provider already restricts application assignment.

- Parameters:
    - `Origin` (header, required). Must exactly equal the configured canonical origin
    - `Sec-Fetch-Mode` (header, required). Fixed value: `cors`
    - `Sec-Fetch-Site` (header, required). Fixed value: `same-origin`
    - `X-CSRF-Token` (header, required). Must exactly match the paired CSRF cookie
- Request body: `application/json` with `expectedRevision` (required), `jitEnabled` (required), `providerAssignmentRestricted` (required).
- Responses: 200 Success; 400 Closed failure; 401 Closed failure; 403 Forbidden; step-up-required when only the step-up window has closed; 405 Method not allowed; 409 The expected revision is stale; nothing was changed; 503 Closed failure.

## `GET /api/v1/oidc/connection`

Read the active secret-safe OIDC connection

- Agent credential: `access.read`.
- Parameters:
    - `Origin` (header). When present, must exactly equal the configured canonical origin
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must exactly match the paired CSRF cookie
- Responses: 200 Success; 400 Closed failure; 401 Closed failure; 403 Closed failure; 405 Method not allowed; 409 Conflict; 429 Too Many Requests; 503 Closed failure.

## `GET /api/v1/onboarding`

Read the owner onboarding checklist

- Agent credential: `fleet.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
- Responses: 200 Current checklist; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `POST /api/v1/onboarding/dismiss`

Dismiss the owner onboarding checklist

- Agent credential: `operations.create`.
- Parameters:
    - `Origin` (header). Must match the configured origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
- Responses: 204 Dismissed; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `GET /api/v1/openapi.json`

OpenAPI document

- Responses: 200 Success; 405 Method not allowed; 503 Service Unavailable.

## `GET /api/v1/operation-campaigns`

List operation campaigns, newest first

- Agent credential: `operations.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
    - `cursor` (query)
- Responses: 200 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `POST /api/v1/operation-campaigns`

An install of a package named in full, as owner/tap/package, adds that tap to a device that does not have it. Unless the tap is already set up, this also requires fleet-wide software.manage alongside operations.create. A tap is set up when the newest tap operation for its name used the default remote, or when the policy of every target device trusts it with that remote.

- Agent credential: `operations.create`.
- Parameters:
    - `Idempotency-Key` (header, required)
    - `Origin` (header). Must match the configured origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
- Request body: `application/json`.
- Responses: 201 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `GET /api/v1/operation-campaigns/{campaignId}`

Each entry in children gives the stage and batch numbers, operationId, operation state and targetCounts. Check targetCounts.failed even while a batch is active. Targets waiting for a later stage count towards pending on the campaign only.

- Agent credential: `operations.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
    - `campaignId` (path, required)
- Responses: 200 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 404 Not found; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `POST /api/v1/operation-campaigns/{campaignId}/cancel`

cancel one operation campaign

- Agent credential: `operations.cancel`.
- Parameters:
    - `Idempotency-Key` (header, required)
    - `Origin` (header). Must match the configured origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
    - `campaignId` (path, required)
- Request body: `application/json`.
- Responses: 200 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 404 Not found; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `POST /api/v1/operation-campaigns/{campaignId}/promote`

promote one operation campaign

- Agent credential: `operations.create`.
- Parameters:
    - `Idempotency-Key` (header, required)
    - `Origin` (header). Must match the configured origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
    - `campaignId` (path, required)
- Request body: `application/json`.
- Responses: 200 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 404 Not found; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `GET /api/v1/operation-schedules`

List one-off UTC operation schedules

- Agent credential: `operations.read`.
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

## `POST /api/v1/operation-schedules`

An install of a package named in full, as owner/tap/package, adds that tap to a device that does not have it. Unless the tap is already set up, this also requires fleet-wide software.manage alongside operations.create. A tap is set up when the newest tap operation for its name used the default remote, or when the policy of every target device trusts it with that remote. The schedule checks this again when it runs.

- Agent credential: `operations.create`.
- Parameters:
    - `Idempotency-Key` (header, required)
    - `Origin` (header). Must match the configured origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
- Request body: `application/json`.
- Responses: 201 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `GET /api/v1/operation-schedules/{scheduleId}`

Read one exact operation schedule

- Agent credential: `operations.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
    - `scheduleId` (path, required)
- Responses: 200 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 404 Not found; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `POST /api/v1/operation-schedules/{scheduleId}/cancel`

Cancel one pending operation schedule

- Agent credential: `operations.cancel`.
- Parameters:
    - `Idempotency-Key` (header, required)
    - `Origin` (header). Must match the configured origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
    - `scheduleId` (path, required)
- Request body: `application/json`.
- Responses: 200 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 404 Not found; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `POST /api/v1/operation-schedules/{scheduleId}/maintenance-override`

Override a maintenance window for one pending schedule

- Agent credential: `operations.create`.
- Parameters:
    - `Origin` (header). Must match the configured origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
    - `scheduleId` (path, required)
- Request body: `application/json` with `confirmation` (required), `reason` (required).
- Responses: 204 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `GET /api/v1/operations`

List immutable Owner operations Send exactly Accept: text/csv to export matching rows without a cursor. The export uses the same filters and credential as JSON. Where a scoped read token is accepted, the same scoped filters and projection apply. Export count and cap headers are present only on CSV responses.

- Agent credential: `operations.read`.
- Parameters:
    - `BrewMDM-Export-Columns` (header). When exporting CSV, optionally select these columns as a comma-separated list in output order: operationId, operation.kind, operation.target.kind, operation.target.identity, state, createdAt, targetCounts.queued, targetCounts.offered, targetCounts.acknowledged, targetCounts.running, targetCounts.succeeded, targetCounts.failed, targetCounts.cancelled, targetCounts.expired, targetCounts.targetAuthorityRevoked. The default is all exportable columns for the credential.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
    - `cursor` (query)
    - `direction` (query)
    - `endpointId` (query)
    - `from` (query)
    - `search` (query)
    - `sort` (query)
    - `state` (query)
    - `to` (query)
- Responses: 200 OK; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 405 Method Not Allowed; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `POST /api/v1/operations`

An install of a package named in full, as owner/tap/package, adds that tap to a device that does not have it. Unless the tap is already set up, this also requires fleet-wide software.manage alongside operations.create. A tap is set up when the newest tap operation for its name used the default remote, or when the policy of every target device trusts it with that remote. A full-access agent credential can request a direct Linux formula operation on one active device. Use homebrew-install, homebrew-upgrade or homebrew-uninstall with a tap-qualified formula and one targetEndpointIds entry. The Linux agent needs a live session with the contained executor and its signed policy. Installs and upgrades require a current bottle for the device architecture and must satisfy version ceilings. Version locks are advisory. The agent checks upgrade holds. Linux targets cannot be scheduled or selected in bulk.

- Agent credential: `operations.create`.
- Parameters:
    - `Idempotency-Key` (header, required)
    - `Origin` (header). Must match the configured origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
- Request body: `application/json` with `operation` (required), `schemaVersion` (required), `targetEndpointIds`, `targetGroup`.
- Responses: 201 Created; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 405 Method Not Allowed; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `GET /api/v1/operations/{operationId}`

Read an immutable Owner operation

- Agent credential: `operations.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
    - `cursor` (query)
    - `direction` (query)
    - `operationId` (path, required)
    - `search` (query)
    - `sort` (query)
    - `state` (query)
    - `terminalDisposition` (query)
- Responses: 200 OK; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 405 Method Not Allowed; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `POST /api/v1/operations/{operationId}/cancel`

Cancel an Owner operation before execution starts

- Agent credential: `operations.cancel`.
- Parameters:
    - `Idempotency-Key` (header, required)
    - `Origin` (header). Must match the configured origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
    - `operationId` (path, required)
- Request body: `application/json`.
- Responses: 200 OK; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 405 Method Not Allowed; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `GET /api/v1/package-taxonomy/packages`

List package views filtered by category

- Agent credential: `fleet.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
    - `kind` (query, required)
    - `tag` (query, required)
- Responses: 200 Filtered packages; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `GET /api/v1/package-taxonomy/packages/{kind}/{identity}`

Read one package's automatic and effective categories

- Agent credential: `fleet.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
    - `identity` (path, required). Percent-encoded package identity, for example homebrew%2Fcore%2Fopenssl
    - `kind` (path, required)
- Responses: 200 Package categories; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 404 Package unknown; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `DELETE /api/v1/package-taxonomy/packages/{kind}/{identity}/override`

Clear a package's correction so the automatic categories apply again

- Agent credential: `fleet.metadata.manage`.
- Parameters:
    - `Origin` (header). Must match the configured origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
    - `identity` (path, required). Percent-encoded package identity, for example homebrew%2Fcore%2Fopenssl
    - `kind` (path, required)
- Responses: 200 Override changed; 400 Invalid request; 401 Unauthorized; 403 Forbidden: the session lacks fleet.metadata.manage; 404 Package unknown, or no override to clear; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `PUT /api/v1/package-taxonomy/packages/{kind}/{identity}/override`

Replace a package's categories with an operator correction

- Agent credential: `fleet.metadata.manage`.
- Parameters:
    - `Origin` (header). Must match the configured origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
    - `identity` (path, required). Percent-encoded package identity, for example homebrew%2Fcore%2Fopenssl
    - `kind` (path, required)
- Request body: `application/json` with `tags` (required).
- Responses: 200 Override changed; 400 Invalid request; 401 Unauthorized; 403 Forbidden: the session lacks fleet.metadata.manage; 404 Package unknown, or no override to clear; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `GET /api/v1/package-taxonomy/tags`

List package categories with installed-device counts

- Agent credential: `fleet.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
- Responses: 200 Category counts; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `GET /api/v1/policy-assignment-state`

Read selected effective-policy assignment state for active endpoints

- Agent credential: `fleet.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
    - `endpointId` (query)
- Responses: 200 Policy assignment states and fleet count; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `GET /api/v1/report-recipients`

List selectable report recipients, oldest contact first. A page can hold fewer than its bound: follow nextCursor until it is null.

- Agent credential: `reports.read`.
- Parameters:
    - `cursor` (query). The nextCursor of the page before. Any other value is 400.
- Responses: 200 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `GET /api/v1/report-schedules`

List report schedules

- Agent credential: `reports.read`.
- Parameters: `cursor` (query), `direction` (query), `search` (query), `sort` (query), `type` (query).
- Responses: 200 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `POST /api/v1/report-schedules`

Create report schedule

- Agent credential: `reports.manage`.
- Parameters:
    - `Idempotency-Key` (header, required)
    - `Origin` (header). Must match the configured origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
- Request body: `application/json` with `recipientEmailIdentityIds` (required), `types` (required), `windowSeconds` (required), `attachCsv`, `cadenceSeconds`, `localMonthDay`, `localTime`, `localWeekday`, `scheduleKind`, `timeZone`.
- Responses: 200 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `GET /api/v1/report-schedules/next-run`

Preview the next run of a daily, weekly or monthly report schedule

- Agent credential: `reports.read`.
- Parameters:
    - `localMonthDay` (query). Required for monthly; absent otherwise. If this day is missing in a month, the schedule runs on that month's last day.
    - `localTime` (query, required). Required for daily, weekly and monthly; absent for interval.
    - `localWeekday` (query). 0 is Sunday. Required for weekly; absent otherwise.
    - `scheduleKind` (query, required)
    - `timeZone` (query, required). IANA time zone name. Required for daily, weekly and monthly; absent for interval.
- Responses: 200 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `DELETE /api/v1/report-schedules/{scheduleId}`

Delete report schedule

- Agent credential: `reports.manage`.
- Parameters:
    - `Idempotency-Key` (header, required)
    - `Origin` (header). Must match the configured origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
    - `scheduleId` (path, required)
- Responses: 204 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `PUT /api/v1/report-schedules/{scheduleId}`

Update report schedule

- Agent credential: `reports.manage`.
- Parameters:
    - `Idempotency-Key` (header, required)
    - `Origin` (header). Must match the configured origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
    - `scheduleId` (path, required)
- Request body: `application/json` with `expectedUpdatedAt` (required), `recipientEmailIdentityIds` (required), `types` (required), `windowSeconds` (required), `attachCsv`, `cadenceSeconds`, `localMonthDay`, `localTime`, `localWeekday`, `scheduleKind`, `timeZone`.
- Responses: 200 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `GET /api/v1/reports`

Read report metadata

- Agent credential: `reports.read`.
- Responses: 200 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `GET /api/v1/reports/{type}`

The custom-attributes report requires both reports.read and custom-attributes.read. It shows a current snapshot of typed agent and script observations for active Macs, not a historical window or policy eligibility. Stale rows can retain the last value with an unknown source after a script failure. Failed and no-value rows have no value. Masking omits sensitive values by attribute name. The report cannot be scheduled.  The JSON answer has at most maximumRowsPerReport rows and about maximumExportBytes bytes. A longer report continues with nextCursor. Every page keeps the generatedAt time of the first one but reads the fleet again. It starts after the last row sent, also when that row is gone. A row whose own name or date changed between two pages can come twice or not at all. The CSV has every row, from one snapshot, with no limit.

- Agent credential: `reports.read`.
- Parameters:
    - `cursor` (query). For JSON only. The nextCursor of the page before.
    - `end` (query, required)
    - `format` (query)
    - `start` (query, required). Start of the reporting window, before end. See GET /api/v1/reports for the maximum window.
    - `titleId` (query). For title-patch only. A single, canonical catalogue item UUID limits the JSON or CSV to that title and its assigned Macs. On a Mac where App Auto-Patch holds the title, patcherProgress is publisher-changed when another team signed the installed app than the reviewed definition expects. patcherDetail then names both teams and says what to do, and otherwise is null. Without it, the report also lists each installed Homebrew formula and cask, and each managed iPhone and iPad app, with device, up-to-date and outdated counts.
    - `type` (path, required)
- Responses: 200 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 404 Catalogue item not found; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `GET /api/v1/retention/policy`

Read the revisioned retention and maintenance policy

- Agent credential: `governance.read`.
- Parameters:
    - `Origin` (header). When present, must exactly equal the configured canonical origin
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must exactly match the paired CSRF cookie
- Responses: 200 Success; 400 Closed failure; 401 Closed failure; 403 Closed failure; 405 Method not allowed; 409 Conflict; 429 Too Many Requests; 503 Closed failure.

## `POST /api/v1/retention/policy`

Update the retention and maintenance policy with Owner or Admin authority

- Agent credential: `governance.mutate`.
- Parameters:
    - `Idempotency-Key` (header, required)
    - `Origin` (header). Must exactly equal the configured canonical origin
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must exactly match the paired CSRF cookie
- Request body: `application/json` with `expectedRevision` (required), `historyRetentionDays` (required), `maintenanceBatchSize` (required), `maintenanceCadenceSeconds` (required), `rawEvidenceRetentionDays` (required).
- Responses: 200 Success; 400 Closed failure; 401 Closed failure; 403 Closed failure; 405 Method not allowed; 409 Closed failure; 429 Too Many Requests; 503 Closed failure.

## `GET /api/v1/retention/preview`

Preview the effect of the current retention policy

- Agent credential: `governance.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
- Responses: 200 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `POST /api/v1/sbom-artifacts`

Create and download a bounded signed SBOM artifact

- Agent credential: `sbom.export`.
- Parameters:
    - `Origin` (header). Must match the configured origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
- Request body: `application/json` with `format` (required), `scope` (required).
- Responses: 200 Created signed SBOM ZIP; 201 Created signed SBOM ZIP; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `GET /api/v1/sbom-artifacts/{artifactId}`

Download a retained signed SBOM artifact

- Agent credential: `sbom.export`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
    - `artifactId` (path, required)
- Responses: 200 Signed SBOM ZIP; 201 Signed SBOM ZIP; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `GET /api/v1/sbom-verifier-metadata`

Download standalone SBOM verifier metadata

- Agent credential: `sbom.verifier-metadata.export`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
- Responses: 200 Canonical verifier metadata; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `GET /api/v1/system/info`

System information

- Responses: 200 Success; 405 Method not allowed.

## `GET /api/v1/system/nodes`

Read the control plane nodes that serve this deployment

- Agent credential: `governance.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
- Responses: 200 The node registry; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `POST /api/v1/tap-operations`

Author one immutable public tap operation

Tap operations are switched off: a valid request is refused with 409 and nothing is queued. Adding or changing a tap requires fleet-wide software.manage alone (without operations.create); using an already-configured tap requires operations.create.

- Agent credential: `software.manage`.
- Parameters:
    - `Idempotency-Key` (header, required)
    - `Origin` (header)
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
- Request body: `application/json` with `schemaVersion` (required), `tap` (required), `targetEndpointIds`, `targetGroup`.
- Responses: 201 Tap operation authored; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `GET /api/v1/taps`

List taps observed in the current fleet inventory

- Agent credential: `fleet.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
- Responses: 200 Observed taps; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `GET /api/v1/ubuntu-security-updates`

List authorised Ubuntu security update requests within the caller's device scope

- Agent credential: `operations.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
    - `beforeRunId` (query). Run ID of the previous page's last row; requires before
    - `before` (query). Created timestamp of the previous page's last row; requires beforeRunId
    - `deviceId` (query). Filter to one device ID
    - `limit` (query). Maximum rows in this page
    - `state` (query). Filter to one closed request lifecycle state
- Responses: 200 OK; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `GET /api/v1/ubuntu-security-updates/{runId}`

Read one Ubuntu security update request, showing its APT transaction outcome separately from latest host inventory

- Agent credential: `operations.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
    - `runId` (path, required)
- Responses: 200 OK; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `POST /api/v1/ubuntu-security-updates/{runId}/cancel`

Cancel a queued Ubuntu security update request before delivery to the host

- Agent credential: `operations.cancel`.
- Parameters:
    - `Origin` (header). Must match the configured origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
    - `runId` (path, required)
- Request body: `application/json`.
- Responses: 200 OK; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `GET /api/v1/vetted-commands`

List saved compliance checks and their two most recent runs

- Agent credential: `commands.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
- Responses: 200 OK; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `POST /api/v1/vetted-commands`

Save a check using the closed read-only command vocabulary

Requires a fleet-wide Owner or Admin with vetted-commands.manage.

- Agent credential: `vetted-commands.manage`.
- Parameters:
    - `Origin` (header). Must match the configured origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
- Responses: 201 Created; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `PUT /api/v1/vetted-commands/{checkId}/groups`

Replace the groups a saved check is assigned to, each frozen at its current revision

Requires a fleet-wide Owner or Admin with vetted-commands.manage.

- Agent credential: `vetted-commands.manage`.
- Parameters:
    - `Origin` (header). Must match the configured origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
    - `checkId` (path, required)
- Request body: `application/json` with `groupIds` (required).
- Responses: 200 Assigned groups; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `POST /api/v1/vetted-commands/{checkId}/runs`

Run a saved check through the containment coordinator

Requires vetted-commands.run, commands.run and commands.read on one assignment covering every default and pinned target. Results and skipped targets respect device access.

- Agent credential: `vetted-commands.run`.
- Parameters:
    - `Origin` (header). Must match the configured origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
    - `checkId` (path, required)
- Responses: 201 Created. leftOut lists visible skipped Macs and their reasons; 400 Invalid command targets; 401 Unauthorized; 403 Forbidden; 409 The target state changed, a device cannot run the command, or the server lost the policy signing key for every selected Mac (policy-key-lost); 429 Too Many Requests; 503 Service Unavailable.

## `POST /api/v1/vetted-commands/{checkId}/schedules/{scheduleId}`

Schedule a saved check in an existing operation window

Requires a fleet-wide Owner or Admin with vetted-commands.manage.

- Agent credential: `vetted-commands.manage`.
- Parameters:
    - `Origin` (header). Must match the configured origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
    - `checkId` (path, required)
    - `scheduleId` (path, required)
- Responses: 204 Associated; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `GET /api/v1/vulnerabilities`

Read the latest fleet advisory assessment

- Agent credential: `vulnerabilities.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
- Responses: 200 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `GET /api/v1/vulnerabilities/changes`

List append-only finding transitions

- Agent credential: `vulnerabilities.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
    - `q` (query)
    - `state` (query, required)
- Responses: 200 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `GET /api/v1/vulnerabilities/packages`

List current findings grouped for package-first console depth

- Agent credential: `vulnerabilities.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
- Responses: 200 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `POST /api/v1/vulnerabilities/risk-acceptances`

Accept a retained CVE risk as Owner or Admin until expiresAt. Optional packageKind and packageIdentity must be supplied together; groupId limits coverage to current members. Both scopes can be combined. The change is audited and contacts no devices.

- Agent credential: `identity.manage`.
- Parameters:
    - `Origin` (header). Must match the configured origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
- Request body: `application/json` with `advisoryId` (required), `expiresAt` (required), `reason` (required), `groupId`, `packageIdentity`, `packageKind`.
- Responses: 201 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 404 No retained finding matches the requested scope; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `GET /api/v1/vulnerabilities/trend`

Read reported vulnerability findings and completeness over available provider refreshes

- Agent credential: `vulnerabilities.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
- Responses: 200 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `GET /app/v1/device`

Management app: the session's device and compliance. Device origin only.

- Responses: 200 Success; 401 Session is not accepted; 503 Unavailable.

## `GET /app/v1/notices`

Management app: notices sent to the session's device. Device origin only.

- Responses: 200 Success; 401 Session is not accepted; 503 Unavailable.

## `POST /app/v1/notices/{id}/read`

Management app: record a notice as read. Device origin only.

- Parameters: `id` (path, required).
- Responses: 200 Success; 401 Session is not accepted; 404 Not a notice of this device; 503 Unavailable.

## `GET /app/v1/organisation`

Management app: organisation and support contact. Device origin only.

- Responses: 200 Success; 401 Session is not accepted; 503 Unavailable.

## `POST /app/v1/session`

Management app: exchange a bootstrap for a session. Device origin only.

- Request body: `application/json` with `bootstrap` (required), `schemaVersion` (required).
- Responses: 200 Session; 401 Refused; 429 Rate limited; the value is not spent; 503 Unavailable; the value is not spent.

## `GET /healthz`

Liveness

- Responses: 200 Success; 405 Method not allowed.

## `GET /readyz`

Readiness

- Responses: 200 Success; 405 Method not allowed; 503 Service Unavailable.
