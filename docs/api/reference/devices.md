---
kind: reference
reader: integrator
---

# API: devices

Generated from the served OpenAPI document. See the [API reference](index.md) for authentication.

## `GET /api/v1/devices`

List managed devices. Requires paired session/CSRF cookies and matching CSRF header; Content-Encoding is absent. Send exactly Accept: text/csv to export matching rows without a cursor. The export uses the same filters and credential as JSON. Where a scoped read token is accepted, the same scoped filters and projection apply. Export count and cap headers are present only on CSV responses. The session and full-access agent CSV excludes devices hidden by the MDM inactivity preference unless showHidden=1 is supplied. This option is not accepted on JSON or scoped-token reads. A capped CSV reports only the data rows in the file, not the total matching count.

- Agent credential: `fleet.read`.
- Parameters:
    - `BrewMDM-Export-Columns` (header). When exporting CSV, optionally select these columns as a comma-separated list in output order: id, name, platform, placement, authorityStatus, liveness, lastSeenAt, createdAt, retiredAt, updateRing, facts.osVersion, mdmEnrolment.status. The default is all exportable columns for the credential. For a scoped read token the available columns are: id, platform, authorityStatus, liveness, lastSeenAt, createdAt, retiredAt, mdmEnrolment.status.
    - `Origin` (header). When present, must exactly equal the configured canonical origin
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must exactly match the paired CSRF cookie
    - `agentReleaseMismatch` (query)
    - `cursor` (query)
    - `direction` (query)
    - `enrolmentType` (query)
    - `group` (query). Device group id. Requires device-groups.read.
    - `leaseEndsWithinDays` (query). Devices whose lease ends from today through this many days ahead, in UTC. 0 means today. Requires fleet.metadata.read.
    - `licenseUnknown` (query)
    - `license` (query)
    - `liveness` (query)
    - `osVersion` (query)
    - `placement` (query)
    - `platform` (query)
    - `policyDeviation` (query)
    - `retired` (query). Browser sessions use true to list only retired devices or false to omit retired devices. An omitted filter includes both. Read-scoped API tokens accept true or omission.
    - `ring` (query)
    - `search` (query)
    - `sort` (query)
    - `status` (query)
    - `supervised` (query)
    - `tag` (query). A free-form device tag, matched whole and without regard to case. Requires fleet.metadata.read.
    - `user` (query). Assigned user or custodian label. Requires fleet.metadata.read.
    - `view` (query). Browser JSON only. The compliance view batches newest-first devices without check-in history. Requires sort=createdAt and direction=desc. Only cursor and policyDeviation=true may accompany these controls. Follow nextCursor even on a short page.
    - `vulnerabilityAdvisoryId` (query)
    - `vulnerabilityIdentity` (query)
    - `vulnerabilityKind` (query)
    - `warrantyEndsWithinDays` (query). Devices whose warranty ends from today through this many days ahead, in UTC. 0 means today. Requires fleet.metadata.read.
- Responses: 200 OK; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 405 Method Not Allowed; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `GET /api/v1/devices/{deviceId}`

Read a managed device. Requires paired session/CSRF cookies and matching CSRF header; Content-Encoding is absent.

- Agent credential: `fleet.read`.
- Parameters:
    - `Origin` (header). When present, must exactly equal the configured canonical origin
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must exactly match the paired CSRF cookie
    - `deviceId` (path, required)
- Responses: 200 OK; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 405 Method Not Allowed; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `GET /api/v1/devices/{deviceId}/ade`

Read ADE record alongside independently attributed enrollment

FleetRead reauthorized with projection in one read-only repeatable-read snapshot. DB-clock local observation recency only; no provider call, lifecycle authority or retained-lock guarantee. Assignment and enrollment are independent. No bridge means unknown, not no MDM enrollment; qualified pending means no completed ADE lineage only and may coexist with active. Current signer/issued lineage/authentication generation/enabled actual UUID/channel are required for active. Competing origins fail closed as conflict; no timestamp winner. Positive deletion retained across reset does not retire active enrollment. MDM-to-agent attribution independently requires complete current tuples. No body, Content-Type, Content-Encoding or Idempotency-Key; matching browser CSRF cookie/header even for GET; same-origin Fetch Metadata. No secret material or private handles.

- Agent credential: `fleet.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
    - `deviceId` (path, required)
- Responses: 200 Authorized non-authorizing local snapshot; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 404 Record not found; 409 Conflict; 429 Too Many Requests; 503 Storage unavailable or bounded snapshot/response exceeded.

## `GET /api/v1/devices/{deviceId}/attachments`

List files attached to a device record together with the protocol bounds

- Agent credential: `fleet.metadata.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
    - `deviceId` (path, required)
- Responses: 200 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `POST /api/v1/devices/{deviceId}/attachments`

Attach one file to a device record within the protocol size and count bounds as multipart/form-data (file part). Audited without recording the file name or contents

- Agent credential: `fleet.metadata.manage`.
- Parameters:
    - `Origin` (header). Must match the configured origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
    - `deviceId` (path, required)
- Request body: `multipart/form-data` with `file` (required).
- Responses: 201 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 413 Attachment exceeds size bound; 429 Too Many Requests; 503 Unavailable.

## `DELETE /api/v1/devices/{deviceId}/attachments/{attachmentId}`

Delete an attached file from a device record. Audited without recording the file name or contents

- Agent credential: `fleet.metadata.manage`.
- Parameters:
    - `Origin` (header). Must match the configured origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
    - `attachmentId` (path, required)
    - `deviceId` (path, required)
- Responses: 204 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `GET /api/v1/devices/{deviceId}/attachments/{attachmentId}/content`

Download the stored bytes of one device attachment

- Agent credential: `fleet.metadata.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
    - `attachmentId` (path, required)
    - `deviceId` (path, required)
- Responses: 200 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `GET /api/v1/devices/{deviceId}/compliance/homebrew`

Read current Homebrew compliance state. Requires paired session/CSRF cookies and matching CSRF header; Content-Encoding is absent.

- Agent credential: `fleet.read`.
- Parameters:
    - `Origin` (header). When present, must exactly equal the configured canonical origin
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must exactly match the paired CSRF cookie
    - `deviceId` (path, required)
- Responses: 200 OK; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 405 Method Not Allowed; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `GET /api/v1/devices/{deviceId}/compliance/homebrew/breach`

Review the current Homebrew breach and preview the clearance for this device. A smart group change of unavailable means that directory data prevents a membership prediction for that group. Requires an Owner or Admin.

- Parameters:
    - `Sec-Fetch-Mode` (header, required). Fixed value: `cors`
    - `Sec-Fetch-Site` (header, required). Fixed value: `same-origin`
    - `X-CSRF-Token` (header, required)
    - `deviceId` (path, required)
- Responses: 200 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 404 Breach or device unavailable; 409 Conflict; 503 Unavailable.

## `POST /api/v1/devices/{deviceId}/compliance/homebrew/breach/clear`

Record why the reviewed Homebrew breach was cleared. Requires an Owner or Admin. A different current breach returns 409.

- Parameters:
    - `Origin` (header, required)
    - `Sec-Fetch-Mode` (header, required). Fixed value: `cors`
    - `Sec-Fetch-Site` (header, required). Fixed value: `same-origin`
    - `X-CSRF-Token` (header, required)
    - `deviceId` (path, required)
- Request body: `application/json` with `executionId` (required), `reason` (required).
- Responses: 200 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 404 Breach or device unavailable; 409 Conflict; 503 Unavailable.

## `GET /api/v1/devices/{deviceId}/compliance/homebrew/history`

Read Homebrew compliance history

- Agent credential: `fleet.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
    - `cursor` (query)
    - `deviceId` (path, required)
    - `direction` (query)
    - `operation` (query)
    - `outcome` (query)
    - `search` (query)
    - `sort` (query)
    - `status` (query)
- Responses: 200 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `GET /api/v1/devices/{deviceId}/custodians`

List effective-dated custodian assignments

- Agent credential: `fleet.metadata.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
    - `cursor` (query)
    - `deviceId` (path, required)
- Responses: 200 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `POST /api/v1/devices/{deviceId}/custodians`

Assign a non-authoritative device custodian label

- Agent credential: `fleet.metadata.manage`.
- Parameters:
    - `Idempotency-Key` (header, required)
    - `Origin` (header). Must match the configured origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
    - `deviceId` (path, required)
- Request body: `application/json` with `label` (required).
- Responses: 200 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `GET /api/v1/devices/{deviceId}/details`

Read a device's operator details beside what Apple Business reports for it

- Agent credential: `fleet.metadata.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
    - `deviceId` (path, required)
- Responses: 200 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `POST /api/v1/devices/{deviceId}/details`

Set or clear just the logical name, or replace a device's directly editable details, including purchasing. Null clears a field; omission from a details replacement also clears a purchasing field. Requires Idempotency-Key

- Agent credential: `fleet.metadata.manage`.
- Parameters:
    - `Origin` (header). Must match the configured origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
    - `deviceId` (path, required)
- Request body: `application/json`.
- Responses: 200 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `DELETE /api/v1/devices/{deviceId}/diagnostics-levels`

Clear one device's resolved diagnostics configuration

- Agent credential: `diagnostics.manage`.
- Parameters:
    - `Origin` (header). Must match the configured origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
    - `deviceId` (path, required)
- Responses: 204 Audited configuration clear; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `GET /api/v1/devices/{deviceId}/diagnostics-levels`

Read one device's resolved diagnostics configuration

- Agent credential: `endpoint.update.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
    - `deviceId` (path, required)
- Responses: 200 Resolved diagnostics configuration; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `PUT /api/v1/devices/{deviceId}/diagnostics-levels`

Set one device's resolved diagnostics configuration

- Agent credential: `diagnostics.manage`.
- Parameters:
    - `Origin` (header). Must match the configured origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
    - `deviceId` (path, required)
- Request body: `application/json` with `expiresInSeconds` (required), `levels` (required).
- Responses: 204 Audited configuration change; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `POST /api/v1/devices/{deviceId}/directory`

Assign a device to a directory user matched to exactly one active SCIM identity, mark it shared, or clear it. A routine owner write: no step-up. 422 means the user matched no identity or several; nothing is recorded

- Agent credential: `fleet.metadata.manage`.
- Parameters:
    - `Idempotency-Key` (header, required)
    - `Origin` (header). Must match the configured origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
    - `deviceId` (path, required)
- Request body: `application/json` with `action` (required), `userName`.
- Responses: 200 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 Conflict; 422 Directory user unresolved; 429 Too Many Requests; 503 Unavailable.

## `GET /api/v1/devices/{deviceId}/effective-policy`

Explain the exact signed-policy baseline selected for one device

- Agent credential: `policy.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
    - `deviceId` (path, required)
- Responses: 200 Effective policy explanation; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 404 Not found; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `GET /api/v1/devices/{deviceId}/endpoint-log-stream`

Read one device's endpoint log-stream configuration

- Agent credential: `diagnostics.manage`.
- Parameters:
    - `X-CSRF-Token` (header). Must exactly match the paired CSRF cookie
    - `deviceId` (path, required)
- Responses: 200 Configuration; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 405 Method not allowed; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `PUT /api/v1/devices/{deviceId}/endpoint-log-stream`

Configure one device's diagnostic endpoint log stream

- Agent credential: `diagnostics.manage`.
- Parameters:
    - `Content-Type` (header, required). Fixed value: `application/json`
    - `Origin` (header)
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must exactly match the paired CSRF cookie
    - `deviceId` (path, required)
- Request body: `application/json` with `expectedRevision` (required), `expiresInSeconds` (required), `state` (required).
- Responses: 200 Persisted configuration; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 405 Method not allowed; 409 Configuration revision conflict; 429 Too Many Requests; 503 Unavailable.

## `GET /api/v1/devices/{deviceId}/endpoint-log-stream/records`

Query one device's bounded endpoint log stream

- Agent credential: `diagnostics.manage`.
- Parameters:
    - `X-CSRF-Token` (header). Must exactly match the paired CSRF cookie
    - `cause` (query). An exact resolve cause must be the sole cause value. It matches retained diagnostic evidence only; matching V1 records still show invalid-response. An empty exact result means no retained exact match. If the exact read is unavailable, try a narrower time window.
    - `component` (query)
    - `deviceId` (path, required)
    - `disposition` (query)
    - `event` (query)
    - `from` (query, required)
    - `stage` (query)
    - `to` (query, required)
- Responses: 200 Endpoint log records; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 405 Method not allowed; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `GET /api/v1/devices/{deviceId}/endpoint-update`

Read the latest endpoint update assignment, or null if none exists

- Agent credential: `endpoint.update.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
    - `deviceId` (path, required)
- Responses: 200 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `POST /api/v1/devices/{deviceId}/erase`

Erase collected data for one retired or revoked device

Permanently deletes one revoked device record and its collected device-scoped data (inventory, facts, analytics, logs, notes, details, command and operation history, keys and sessions) in one transaction, appending one device.erased audit event while preserving prior audit events and raw audit exports. Browser requests require a built-in Owner or Admin session with fresh identity-provider step-up proof (returns 403 step-up-required when only the confirmation window has elapsed), paired session and CSRF cookies, an exact matching X-CSRF-Token header and canonical same-origin JSON. Bearer requests require an agent:operations credential whose issuer is currently a built-in Owner or Admin. Omit browser authentication and transport headers for these requests. Both modes require confirmDeviceName to equal the stored device name and reject Content-Encoding and Idempotency-Key. Refuses without mutation when the device still holds active authority, when pre-authorised enrolment recovery still names it, when MDM still manages it, when a Brewfile targets it, or when unfinished work still references it. A repeat returns 404.

- Agent credential: any Owner or Admin credential.
- Parameters:
    - `Origin` (header). Required for browser requests; must exactly equal the configured canonical origin
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`. Required for browser requests
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`. Required for browser requests
    - `X-CSRF-Token` (header). Required for browser requests; must exactly match the paired CSRF cookie
    - `deviceId` (path, required)
- Request body: `application/json` with `confirmDeviceName` (required).
- Responses: 200 Device data erased; 400 Invalid request, disallowed header or missing confirmation name; 401 Invalid browser session, CSRF or bearer credential; 403 Insufficient authority; returns step-up-required when only the browser confirmation window has elapsed; 404 Device not found or already erased; 405 Method Not Allowed; 409 Device still active, typed confirmation mismatch, pre-authorised enrolment recovery still open, or blocking references remain; 429 Bearer credential rate limit exceeded; 503 Service Unavailable.

## `GET /api/v1/devices/{deviceId}/external-device-metadata`

Read external inventory for a device

- Agent credential: `fleet.metadata.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
    - `deviceId` (path, required)
    - `providerConfigurationId` (query, required)
- Responses: 200 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 404 Resource not found; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `GET /api/v1/devices/{deviceId}/facts`

Read current device facts

- Agent credential: `fleet.read`.
- Parameters: `X-CSRF-Token` (header), `deviceId` (path, required).
- Responses: 200 OK; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `GET /api/v1/devices/{deviceId}/inventory/homebrew`

Read current Homebrew inventory. Requires paired session/CSRF cookies and matching CSRF header; Content-Encoding is absent.

- Agent credential: `fleet.read`.
- Parameters:
    - `Origin` (header). When present, must exactly equal the configured canonical origin
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must exactly match the paired CSRF cookie
    - `cursor` (query)
    - `deviceId` (path, required)
    - `direction` (query)
    - `kind` (query)
    - `outdated` (query)
    - `search` (query)
    - `sort` (query)
- Responses: 200 OK; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 405 Method Not Allowed; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `GET /api/v1/devices/{deviceId}/inventory/homebrew/history`

Read Homebrew inventory history

- Agent credential: `fleet.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
    - `changesComplete` (query)
    - `cursor` (query)
    - `deviceId` (path, required)
    - `direction` (query)
    - `projectionOutcome` (query)
    - `search` (query)
    - `sort` (query)
- Responses: 200 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `GET /api/v1/devices/{deviceId}/inventory/homebrew/history/diff`

Compare two retained Homebrew inventory history points

- Agent credential: `fleet.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
    - `changeKind` (query)
    - `cursor` (query)
    - `deviceId` (path, required)
    - `direction` (query)
    - `fromObservationId` (query, required)
    - `kind` (query)
    - `search` (query)
    - `sort` (query)
    - `toObservationId` (query, required)
- Responses: 200 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `GET /api/v1/devices/{deviceId}/mdm`

Read device MDM channels and typed device-reported facts

Existing authorized device read. Each declarative channel includes the typed registry of its platform: the complete v5 registry for an iPhone, and the presentation-only v6 Mac view (the v5 items without the iOS-only ones) for a Mac; retained v2 remains independently documented/readable; absent evidence is explicitly unreported with null provenance. Observation timestamps are server receipt/application time, not device measurement time or channel lastReportAt. Partial/invalid lists cannot prove absence; managed certificates/accounts are not exhaustive inventories and declarative packages are not Homebrew inventory. Certificate DER is excluded from the typed document; raw statusFacts remain unchanged; only SecurityInfo/SecurityInfo/FirewallSettings has a new closed v1 inventory envelope. Background-task values report registration, never execution or enforcement; launchd program arguments are excluded from the safe projection. Response-byte budgeting includes typed bytes and does not truncate device facts. Agent package history is bounded and current-first, with truncation indicated separately. No device-recorded/live proof is implied. Status subscription authoring and typed ingestion ship on with MDM.

- Agent credential: `fleet.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the CSRF cookie, including on GET.
    - `deviceId` (path, required)
    - `view` (query). Use identity for just the correlated device-channel enrolment ID. Omit for the full device view.
- Responses: 200 Authorised full device view, or device identity when view=identity; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 404 Device not found; 409 Conflict; 429 Too Many Requests; 503 Read unavailable or byte budget exceeded.

## `GET /api/v1/devices/{deviceId}/mdm/security-baseline`

Read native security-baseline resulting observations

Existing authenticated FleetRead device-read snapshot and byte refusal apply. Eight Mac controls are represented independently. Unsupported Apple resulting state is unavailable with null value/provenance, never declaration/profile acceptance. Background-task and managed-login-item values mean registration only, not running, successful execution or policy enforcement. Firewall settings are authenticated SecurityInfo inventory; missing fields are unknown and observed false is retained. Inventory timestamps are server receipt times and have no DDM reportId. Retained element provenance remains independent of list update time. No query is auto-enqueued and no posture/freshness/compliance verdict is invented.

- Agent credential: `fleet.read`.
- Parameters: `X-CSRF-Token` (header), `deviceId` (path, required).
- Responses: 200 Versioned native-observation readback; not a compliance verdict; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 404 Device not found; 409 Conflict; 429 Too Many Requests; 503 Read unavailable or byte budget exceeded.

## `GET /api/v1/devices/{deviceId}/messages`

List companion notices and recorded display or acknowledgement receipts for a device

- Agent credential: `operations.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the CSRF cookie
    - `deviceId` (path, required)
- Responses: 200 Device notices and receipts; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `GET /api/v1/devices/{deviceId}/notes`

List console-only operator notes

- Agent credential: `fleet.metadata.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
    - `cursor` (query)
    - `deviceId` (path, required)
- Responses: 200 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `POST /api/v1/devices/{deviceId}/notes`

Create a console-only operator note

- Agent credential: `fleet.metadata.manage`.
- Parameters:
    - `Idempotency-Key` (header, required)
    - `Origin` (header). Must match the configured origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
    - `deviceId` (path, required)
- Request body: `application/json` with `body` (required).
- Responses: 200 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `POST /api/v1/devices/{deviceId}/notes/search`

Search note bodies without placing private text in a URL

- Agent credential: `fleet.metadata.read`.
- Parameters:
    - `Origin` (header). Must match the configured origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
    - `deviceId` (path, required)
- Request body: `application/json` with `search` (required), `cursor`.
- Responses: 200 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `POST /api/v1/devices/{deviceId}/notes/{noteId}/redact`

Redact every presentation copy of an operator note body

- Agent credential: `fleet.metadata.redact`.
- Parameters:
    - `Idempotency-Key` (header, required)
    - `Origin` (header). Must match the configured origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
    - `deviceId` (path, required)
    - `noteId` (path, required)
- Responses: 200 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `POST /api/v1/devices/{deviceId}/notes/{noteId}/supersede`

Supersede an operator note body

- Agent credential: `fleet.metadata.manage`.
- Parameters:
    - `Idempotency-Key` (header, required)
    - `Origin` (header). Must match the configured origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
    - `deviceId` (path, required)
    - `noteId` (path, required)
- Request body: `application/json` with `body` (required).
- Responses: 200 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `GET /api/v1/devices/{deviceId}/packages/adoption`

Read required-package adoption and provenance

- Agent credential: `fleet.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
    - `deviceId` (path, required)
- Responses: 200 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `POST /api/v1/devices/{deviceId}/revoke`

Revoke all authority for a managed endpoint

- Agent credential: any Owner or Admin credential.
- Parameters:
    - `Idempotency-Key` (header, required)
    - `Origin` (header). Must match the configured origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
    - `deviceId` (path, required)
- Request body: `application/json`.
- Responses: 200 OK; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 405 Method Not Allowed; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `GET /api/v1/devices/{deviceId}/script-runs`

Read a device's recorded script runs. The first unfiltered page includes scripts waiting for sign-in (waitingForUser) and recent Run now withdrawals (closedRequests). Set failed=true to keep only failures

- Agent credential: `scripts.run`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
    - `beforeDeviceId` (query). Device ID of the last row; requires before and beforeRunId, and must match the path device when listing by device
    - `beforeRunId` (query). Run ID of the last row; requires before and beforeDeviceId
    - `before` (query). Exclusive receivedAt cutoff alone; with both boundary IDs, continue after that row in receivedAt descending, runId ascending, deviceId ascending order
    - `deviceId` (path, required)
    - `failed` (query). Keep only failed runs when true
    - `limit` (query). Maximum rows in this page
- Responses: 200 OK; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `GET /api/v1/devices/{deviceId}/setup-progress`

Read the setup tasks of the Mac enrolment an agent device is matched with

Requires fleet.read reauthorized in the read snapshot. Always lists four tasks in order: enrolment, agent, policy and software. Nothing is stored for this read: each state comes from evidence of the device channel's current authentication generation, so a wiped Mac starts again and evidence from before the wipe completes nothing. There is no overall verdict, and enrolment alone completes no other task. The agent task is not-required unless the Mac is matched with an agent or an agent package was requested for it. The policy task on an MDM-only Mac uses the first profile install the Mac acknowledged or declaration it reported valid. A match, endpoint liveness and package delivery do not establish authenticated agent contact for this enrolment and generation. Unproven contact is unknown without a time or source. Agent policy acknowledgement requires its own generation-bound evidence; otherwise it is unknown. The software task reports the least advanced required item: a catalogue item assigned to the Mac, or, where none is assigned, a one-off signed package delivered to it (source delivery). Self-service packages are never required. A queued, sent or acknowledged install is waiting; only an observed version is done, and that is the expected version or, for a catalogue item, a newer one. failed means the Mac or the server refused it, expired means its time ran out, and no-contact means the task has waited 3600 seconds on a device that has not been in contact in that time. evidencedAt is when the reported evidence was made, null when there is none. required and observed count the evaluated items, at most 25, and truncated says more are required. Query, body, Content-Type, Content-Encoding and Idempotency-Key are refused.

- Agent credential: `fleet.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
    - `deviceId` (path, required)
- Responses: 200 The four setup tasks; 400 Invalid request; 401 Unauthenticated; 403 Forbidden; 404 No such Mac enrolment or no unique agent-to-Mac match; 409 Conflict; 429 Too Many Requests; 503 Unavailable or over budget.

## `GET /api/v1/devices/{deviceId}/timeline`

Read device enrollment and check-in timeline

- Agent credential: `fleet.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
    - `cursor` (query)
    - `deviceId` (path, required)
    - `direction` (query)
    - `kind` (query)
    - `search` (query)
    - `sort` (query)
- Responses: 200 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `GET /api/v1/devices/{deviceId}/ubuntu-security-updates`

Read an Ubuntu host's security update readiness, verified assessment with linked upgrades, active request and recent runs

- Agent credential: `fleet.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
    - `deviceId` (path, required)
- Responses: 200 OK; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `POST /api/v1/devices/{deviceId}/ubuntu-security-updates`

Queue an authorised Ubuntu 24.04 security update request for an exact reviewed package list

- Agent credential: `operations.create`.
- Parameters:
    - `Idempotency-Key` (header, required)
    - `Origin` (header). Must match the configured origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
    - `deviceId` (path, required)
- Request body: `application/json` with `observationId` (required), `requestedPackages` (required), `reviewedPackages` (required).
- Responses: 200 OK; 201 Created; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `POST /api/v1/devices/{deviceId}/ubuntu-security-updates/plan`

Compute the exact reviewed Ubuntu security update plan, separating requested packages from linked dependency upgrades

- Agent credential: `operations.create`.
- Parameters:
    - `Origin` (header). Must match the configured origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
    - `deviceId` (path, required)
- Request body: `application/json` with `observationId` (required), `requestedPackages` (required).
- Responses: 200 OK; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `PUT /api/v1/devices/{deviceId}/update-ring`

Assign a device to a closed endpoint update ring

- Agent credential: `fleet.ring.manage`.
- Parameters:
    - `Origin` (header). Must match the configured origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
    - `deviceId` (path, required)
- Request body: `application/json` with `ring` (required).
- Responses: 204 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 404 Not found; 409 Conflict; 429 Too Many Requests; 503 Unavailable.
