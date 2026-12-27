---
kind: reference
reader: integrator
---

# API: mdm-profile-editors

Generated from the served OpenAPI document. See the [API reference](index.md) for authentication.

## `POST /api/v1/mdm/profile-editors/custom-preferences`

Author a third-party managed preference domain and persist its route intent

Requires operations.create covering the target enrolment and any existing assignments of the identifier, revalidated inside one locked transaction. The server validates the domain and typed dictionary, serialises an unsigned profile with one payload typed by the domain and queues it through the profile intent route, which selects the imperative or declarative legacy-profile route. macOS targets only. The App Auto-Patch and patcher domains are refused with 400 (reserved-patcher-domain): use the App Auto-Patch settings instead. Acceptance does not establish device effect.

- Agent credential: `operations.create`.
- Parameters:
    - `Idempotency-Key` (header, required)
    - `Origin` (header)
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
- Request body: `application/json` with `displayName` (required), `domain` (required), `enrolmentId` (required), `profileIdentifier` (required), `values` (required), `valueTypes`.
- Responses: 202 Profile intent persisted, device effect not established; 400 Invalid request, or a refused Apple or patcher domain; 401 Unauthorized; 403 Forbidden; 409 Identity or idempotency conflict; 429 Too Many Requests; 503 Dependency unavailable.

## `POST /api/v1/mdm/profile-editors/filevault`

Save FileVault document under instance escrow custody

Requires fresh operations.create confirmation on a browser session covering the target enrolment or a live agent credential with operations.create. The first qualifying save may set up escrow through the existing custody service. The document and setup audit commit together. The editor does not reveal a recovery key or replace an escrow epoch.

- Agent credential: `operations.create`.
- Parameters:
    - `Idempotency-Key` (header, required)
    - `Origin` (header)
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
- Request body: `application/json` with `displayName` (required), `enrolmentId` (required), `payload` (required), `profileIdentifier` (required), `documentId`.
- Responses: 202 FileVault document and assignment saved; device effect not established; 400 Invalid request; 401 Unauthorized; 403 Fresh operations.create or Owner or Admin authority required for mutations; 409 Conflicting source, changed held count, or an ineligible or busy rotation target; 429 Too Many Requests; 503 Dependency unavailable.

## `GET /api/v1/mdm/profile-editors/filevault/schema`

Read the generated FileVault profile fields, optionally evaluated for an enrolment

- Agent credential: `operations.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
    - `enrolmentId` (query)
- Responses: 200 Generated field support; omits target when enrolmentId is not supplied; 400 Invalid request; 401 Unauthorized; 403 Fresh operations.create or Owner or Admin authority required for mutations; 409 Conflicting source, changed held count, or an ineligible or busy rotation target; 429 Too Many Requests; 503 Dependency unavailable.

## `GET /api/v1/mdm/profile-editors/filevault/{documentId}`

Read a FileVault editor document without certificate bytes

- Agent credential: `operations.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
    - `documentId` (path, required)
- Responses: 200 Current editor document; 400 Invalid request; 401 Unauthorized; 403 Fresh operations.create or Owner or Admin authority required for mutations; 404 Document not found or not visible; 409 Conflicting source, changed held count, or an ineligible or busy rotation target; 429 Too Many Requests; 503 Dependency unavailable.

## `GET /api/v1/mdm/profile-editors/filevault/{documentId}/revisions/{revisionId}/mobileconfig`

Download an exact saved FileVault editor revision

Requires operations.read. Returns the original unsigned authoring bytes for the named document revision, not unsaved edits or evidence of a device delivery. Unavailable or ineligible bytes return 404. A revision with no profile bytes, such as a FileVault exclusion, cannot be downloaded. Successful access is audited against the stored profile and editor revision.

- Agent credential: `operations.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
    - `documentId` (path, required)
    - `revisionId` (path, required)
- Responses: 200 Exact saved authoring bytes; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 404 The saved revision is not available to download; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `PUT /api/v1/mdm/profile-editors/filevault/{documentId}/rotation-schedule`

Set or clear the scheduled FileVault personal recovery key rotation interval of one FileVault document

Requires fresh operations.create confirmation covering the document's target, double-submit CSRF and canonical same-origin JSON; no Idempotency-Key, since setting the interval it already has changes nothing. Published only while FileVault escrow is enabled. intervalMonths sets the interval in whole months within the fileVaultRotationInterval bounds of api/admin-api-limits.v1.json; an empty object clears it. An exclusion document cannot carry one. The server then queues RotateFileVaultKey through the on-demand rotation custody for each device whose effective FileVault document this is, once its current escrowed key is that many calendar months old (UTC), retrying a failed attempt once a retry spacing, and raises one mdm.filevault.rotation-alarm notification per due cycle for a failed attempt and one for a rotation still not done after the overdue grace. Each change writes one mdm.filevault.rotation-schedule-set audit event (document id and interval only).

- Agent credential: `operations.create`.
- Parameters:
    - `Origin` (header)
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
    - `documentId` (path, required)
- Request body: `application/json` with `intervalMonths`.
- Responses: 200 The document's rotation interval; 400 Invalid request; 401 Unauthorized; 403 Fresh operations.create or Owner or Admin authority required for mutations; 409 Conflicting source, changed held count, or an ineligible or busy rotation target; 429 Too Many Requests; 503 Dependency unavailable.

## `POST /api/v1/mdm/profile-editors/pppc`

Create or revise a PPPC document and persist its route intent

Requires fresh operations.create authority revalidated inside one locked transaction. Saves immutable profile/document history and a desired assignment. Acceptance does not establish device effect. Replays bind actor, source, enrolment and exact bytes and return the original response. Use a browser session with CSRF or an Owner- or Admin-issued agent:operations credential without browser headers or cookies. Use a custom profile identifier; the server assigns the compiled identifier.

- Agent credential: `operations.create`.
- Parameters:
    - `Idempotency-Key` (header, required)
    - `Origin` (header)
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
- Request body: `application/json` with `displayName` (required), `enrolmentId` (required), `payload` (required), `profileIdentifier` (required), `documentId`.
- Responses: 202 Document revision and assignment persisted, device effect not established; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 409 Identity or idempotency conflict; 429 Too Many Requests; 503 Dependency unavailable.

## `POST /api/v1/mdm/profile-editors/pppc/restore/{enrolmentId}`

Restore an enrolment-targeted PPPC resource from a fleet export

Requires fresh operations.create authority with browser session and CSRF cookies, or a full-access Owner or Admin agent credential. Send one exported PPPC resource file, not the fleet root or transport envelope. The path enrolment is the destination; the resource's source enrolment is not applied. An existing assignment identity is a 409, not an update. A 202 reports evaluation_pending, not installation.

- Agent credential: `operations.create`.
- Parameters:
    - `Idempotency-Key` (header, required)
    - `Origin` (header)
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
    - `enrolmentId` (path, required)
- Request body: `application/json` with `apiVersion` (required), `desiredState` (required), `key` (required), `kind` (required), `spec` (required).
- Responses: 202 Document revision and assignment persisted, device effect not established; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 409 Identity or idempotency conflict; 429 Too Many Requests; 503 Dependency unavailable.

## `GET /api/v1/mdm/profile-editors/pppc/schema`

Read the generated PPPC editor descriptor, optionally evaluated for an enrolment

Requires operations.read. Use a browser session with CSRF, or an Owner- or Admin-issued agent:operations credential. For bearer requests omit browser headers and cookies. Content-Type and a request body are forbidden.

- Agent credential: `operations.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
    - `enrolmentId` (query)
- Responses: 200 Generated descriptor and optional target availability; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 409 Identity or idempotency conflict; 429 Too Many Requests; 503 Dependency unavailable.

## `GET /api/v1/mdm/profile-editors/pppc/{documentId}`

Read the current immutable PPPC document revision

Requires operations.read and the paired browser session and CSRF cookies. Content-Type and a request body are forbidden.

- Agent credential: `operations.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
    - `documentId` (path, required)
- Responses: 200 Current PPPC document with immutable revision history; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 404 Document not found or not visible; 409 Identity or idempotency conflict; 429 Too Many Requests; 503 Dependency unavailable.

## `GET /api/v1/mdm/profile-editors/pppc/{documentId}/revisions/{revisionId}/mobileconfig`

Download an exact saved privacy settings editor revision

Requires operations.read. Returns the original unsigned authoring bytes for the named document revision, not unsaved edits or evidence of a device delivery. Unavailable or ineligible bytes return 404. A revision with no profile bytes, such as a FileVault exclusion, cannot be downloaded. Successful access is audited against the stored profile and editor revision.

- Agent credential: `operations.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
    - `documentId` (path, required)
    - `revisionId` (path, required)
- Responses: 200 Exact saved authoring bytes; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 404 The saved revision is not available to download; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `POST /api/v1/mdm/profile-editors/sysext`

Create or revise a system-extensions document and persist its route intent

Requires fresh operations.create authority revalidated inside one locked transaction. Saves immutable profile/document history and a desired assignment. Acceptance does not establish device effect. Replays bind actor, source, enrolment and exact bytes and return the original response.

- Agent credential: `operations.create`.
- Parameters:
    - `Idempotency-Key` (header, required)
    - `Origin` (header)
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
- Request body: `application/json` with `displayName` (required), `enrolmentId` (required), `payload` (required), `profileIdentifier` (required), `documentId`.
- Responses: 202 Document and assignment persisted, device effect not established; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 409 Identity or idempotency conflict; 429 Too Many Requests; 503 Dependency unavailable.

## `GET /api/v1/mdm/profile-editors/sysext/schema`

Read the generated system-extensions editor descriptor, optionally evaluated for an enrolment

Requires operations.read and the paired browser session and CSRF cookies. Content-Type and a request body are forbidden.

- Agent credential: `operations.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
    - `enrolmentId` (query)
- Responses: 200 Generated descriptor and optional target availability; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 409 Identity or idempotency conflict; 429 Too Many Requests; 503 Dependency unavailable.

## `GET /api/v1/mdm/profile-editors/sysext/{documentId}`

Read the current immutable system-extensions document revision

Requires operations.read and the paired browser session and CSRF cookies. Content-Type and a request body are forbidden.

- Agent credential: `operations.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
    - `documentId` (path, required)
- Responses: 200 Current system-extensions document and revision history; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 404 Document not found or not visible; 409 Identity or idempotency conflict; 429 Too Many Requests; 503 Dependency unavailable.

## `GET /api/v1/mdm/profile-editors/sysext/{documentId}/revisions/{revisionId}/mobileconfig`

Download an exact saved system extensions editor revision

Requires operations.read. Returns the original unsigned authoring bytes for the named document revision, not unsaved edits or evidence of a device delivery. Unavailable or ineligible bytes return 404. A revision with no profile bytes, such as a FileVault exclusion, cannot be downloaded. Successful access is audited against the stored profile and editor revision.

- Agent credential: `operations.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
    - `documentId` (path, required)
    - `revisionId` (path, required)
- Responses: 200 Exact saved authoring bytes; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 404 The saved revision is not available to download; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.
