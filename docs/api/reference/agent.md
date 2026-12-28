---
kind: reference
reader: integrator
---

# API: agent

Generated from the served OpenAPI document. See the [API reference](index.md) for authentication.

## `POST /agent/v1/app-reporting/definition-files`

Submit one reading of the exact locations in a scope: the path, size and SHA-256 digest of each regular file that is there, in path order. Leave out a file that is not there. The reading carries no owner, group or mode and never proves that a title is installed. An exact retry changes nothing.

- Parameters:
    - `BrewMDM-Definition-Reader` (header). Fixed value: `shared-labels-v1`. Send once on each page and receipt if this agent can read the shared App Auto-Patch definitions. A scope request without this declaration withdraws previous support. Only the original Audacity locations are available without it.
- Request body: `application/json` with `attemptId` (required), `files` (required), `observedAt` (required), `protocolVersion` (required), `schemaId` (required), `scopeId` (required).
- Responses: 204 Reading accepted or unchanged; 400 Invalid receipt; 401 Unauthorized; 409 Not a current scope, or a file outside it; 503 Unavailable.

## `GET /agent/v1/app-reporting/definition-files/scope`

Read the reviewed definition file locations this Mac may read now. Send no body. Follow nextAfter until null, even if a page has no scopes. A scope names one sent package and ends with a later send, a new pairing or withdrawn consent. It is not execution authority.

- Parameters:
    - `BrewMDM-Definition-Reader` (header). Fixed value: `shared-labels-v1`. Send once on each page and receipt if this agent can read the shared App Auto-Patch definitions. A scope request without this declaration withdraws previous support. Only the original Audacity locations are available without it.
    - `after` (query)
- Responses: 200 Current definition file scopes; 400 Invalid request; 401 Unauthorized; 409 Conflict; 503 Unavailable.

## `POST /agent/v1/app-reporting/patcher-progress`

Submit one bounded observation for the exact scope. A report never proves an installed version or causes an action. Older valid retries do not advance freshness. Version 2 adds the team that signed the installed app, as the Mac read it at sampledAt. The server compares it with the reviewed definition.

- Request body: `application/json`.
- Responses: 204 Observation accepted or unchanged; 400 Invalid receipt; 401 Unauthorized; 409 Not a current reporting scope or source time; 503 Unavailable.

## `POST /agent/v1/app-reporting/pending-app`

Submit one bounded observation for the exact scope. A report never proves an installed version or causes an action. Older valid retries do not advance freshness.

- Request body: `application/json` with `bundleIdentifier` (required), `evidence` (required), `protocolVersion` (required), `sampledAt` (required), `schemaId` (required), `scopeId` (required).
- Responses: 204 Observation accepted or unchanged; 400 Invalid receipt; 401 Unauthorized; 409 Not a current reporting scope or source time; 503 Unavailable.

## `GET /agent/v1/app-reporting/scope`

Read this Mac's current reporting scopes. Send no body. Follow nextAfter until null, even if a page has no grants. A scope is not execution authority.

- Parameters: `after` (query).
- Responses: 200 Current scopes; 400 Invalid request; 401 Unauthorized; 409 Conflict; 503 Unavailable.

## `POST /agent/v1/authentication/challenges`

Create a device authentication challenge

- Responses: 200 OK; 400 Bad Request; 401 Unauthorized; 405 Method Not Allowed; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `POST /agent/v1/authentication/session`

Issue a bound device session

- Parameters: `Idempotency-Key` (header, required).
- Responses: 200 OK; 400 Bad Request; 401 Unauthorized; 405 Method Not Allowed; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `POST /agent/v1/brew-configuration/acknowledgements`

Acknowledge receipt of a Brew configuration document

- Request body: `application/json` with `digest` (required), `revision` (required).
- Responses: 204 Recorded; 400 Bad Request; 401 Unauthorized; 503 Service Unavailable.

## `GET /agent/v1/brew-configuration/effective`

Fetch the selected Brew configuration document

- Responses: 200 Selected configuration; 400 Bad Request; 401 Unauthorized; 503 Service Unavailable.

## `POST /agent/v1/brew-configuration/effective`

Report effective Brew configuration

- Request body: `application/json`.
- Responses: 204 Recorded; 400 Bad Request; 401 Unauthorized; 503 Service Unavailable.

## `POST /agent/v1/catalogue/managed-items/query`

Read the managed items an administrator offers this Mac in self-service, and the local user's latest request for each. A schemaVersion 1 query gets a version 1 page and a schemaVersion 2 query a version 2 page, which adds each item's description, category and icon and accepts a category filter. A schemaVersion 3 query gets a version 3 page, which also lists licensed App Store apps in storeItems. A schemaVersion 4 query gets a version 4 page, which adds installState and, when known, installedVersion to each item from the Mac's latest app inventory. A cursor continues only a query of its own version. Items are in ascending UUID order. Follow nextCursor until null. Each encoded JSON page is at most 2097152 bytes in version 1, 4194304 bytes in version 2, 4194304 bytes in version 3 and 4194304 bytes in version 4.

- Request body: `application/json`.
- Responses: 200 Success; 400 Invalid request; 401 Unauthorized; 409 Conflict; 503 Unavailable.

## `POST /agent/v1/catalogue/managed-items/requests`

Submit the itemId, offerId and revisionId displayed from the catalogue query (Idempotency-Key required). The server queues any MDM delivery; the daemon executes nothing. Without a fresh inventory answer from the Mac a request that needs no approval is recorded as awaiting-inventory and the Mac is asked; the same local user's next submission for that selection, with a new Idempotency-Key, decides the delivery. A licensed App Store app takes a schemaVersion 3 selection with no revisionId; the Apps and Books licence and install follow from the assignment that offers it. 200 replays a submission or returns an open request for the same selection.

- Parameters: `Idempotency-Key` (header, required).
- Request body: `application/json`.
- Responses: 200 Replayed or open request; 201 Success; 400 Invalid request; 401 Unauthorized; 404 No current offer for this item on this Mac; refresh the catalogue; 409 The displayed offer or revision is no longer current, or the request conflicts with an existing request or delivery. Refresh the catalogue before asking again; 429 The local user's request quota is spent; 503 Unavailable.

## `POST /agent/v1/catalogue/query`

Read the endpoint catalogue and caller-scoped request outcomes

- Request body: `application/json` with `localUser` (required), `schemaVersion` (required), `includePresentation`.
- Responses: 200 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 503 Unavailable.

## `POST /agent/v1/catalogue/requests`

Create a caller-scoped catalogue request

- Parameters: `Idempotency-Key` (header, required).
- Request body: `application/json` with `justification` (required), `localUser` (required), `package` (required), `schemaVersion` (required).
- Responses: 201 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `POST /agent/v1/catalogue/self-installs`

Request a policy-authorised normal operation

- Parameters: `Idempotency-Key` (header, required).
- Request body: `application/json` with `localUser` (required), `package` (required), `schemaVersion` (required).
- Responses: 201 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `POST /agent/v1/command-analytics`

Accept authenticated bounded command aggregates

- Request body: `application/json` with `counters` (required), `hashRevision` (required), `truncated` (required), `windowEndedAt` (required), `windowStartedAt` (required).
- Responses: 204 Recorded; 400 Bad Request; 401 Unauthorized; 413 Payload Too Large; 503 Service Unavailable.

## `POST /agent/v1/command-analytics/user-origin`

Accept authenticated user-origin bounded command aggregates

- Request body: `application/json` with `counters` (required), `hashRevision` (required), `truncated` (required), `windowEndedAt` (required), `windowStartedAt` (required).
- Responses: 204 Recorded; 400 Bad Request; 401 Unauthorized; 409 Administrator disabled user-origin collection; 503 Service Unavailable.

## `PUT /agent/v1/command-analytics/user-origin/status`

Report user-origin collector availability

- Request body: `application/json` with `status` (required).
- Responses: 204 Recorded; 400 Bad Request; 401 Unauthorized; 409 Administrator disabled user-origin collection; 503 Service Unavailable.

## `POST /agent/v1/device-facts`

Accept authenticated device facts

- Parameters:
    - `Authorization` (header, required)
    - `Content-Type` (header, required). Fixed value: `application/json`
- Request body: `application/json`.
- Responses: 200 OK; 400 Bad Request; 401 Unauthorized; 409 Conflict; 413 Request Entity Too Large; 503 Service Unavailable.

## `POST /agent/v1/device-key-rotation/challenges`

Create paired device key rotation challenges

- Parameters: `Authorization` (header, required).
- Request body: `application/json` with `messageType` (required), `proposedPublicKey` (required), `protocolVersion` (required).
- Responses: 200 OK; 400 Bad Request; 401 Unauthorized; 405 Method Not Allowed; 409 Conflict; 503 Service Unavailable.

## `POST /agent/v1/device-key-rotation/complete`

Complete an authorized device key rotation

- Parameters: `Authorization` (header, required), `BrewMDM-Lifecycle-Operation-Id` (header, required), `Idempotency-Key` (header, required).
- Request body: `application/json` with `authorizeProof` (required), `messageType` (required), `possessionProof` (required), `protocolVersion` (required).
- Responses: 200 OK; 400 Bad Request; 401 Unauthorized; 405 Method Not Allowed; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `POST /agent/v1/endpoint-log-stream/batches`

Accept one authenticated endpoint log batch

- Parameters:
    - `Content-Encoding` (header, required). Fixed value: `gzip`
    - `Content-Type` (header, required). Fixed value: `application/json`
- Request body: `application/json` with `batchId` (required), `firstSequence` (required), `lastSequence` (required), `lossIntervals` (required), `lossLedgerSha256` (required), `protocolVersion` (required), `recordCount` (required), `resourceLogs` (required), `schemaId` (required), `signature` (required), `uncompressedPayloadSha256` (required).
- Responses: 200 Batch receipt; 400 Invalid request; 401 Unauthorized; 405 Method not allowed; 503 Unavailable.

## `GET /agent/v1/endpoint-log-stream/configuration`

Read the authenticated endpoint's effective log-stream configuration

- Responses: 200 Configuration; 400 Invalid request; 401 Unauthorized; 405 Method not allowed; 503 Unavailable.

## `POST /agent/v1/endpoint-update/outcomes`

Record the authenticated device's terminal outcome for its current assigned update

- Request body: `application/json` with `manifestId` (required), `outcome` (required).
- Responses: 204 Recorded; 400 Invalid request; 401 Unauthorized; 409 Conflict; 503 Unavailable.

## `GET /agent/v1/endpoint-update/packages/{manifestId}`

Download the authenticated device's exact authorized immutable endpoint update package

- Parameters: `manifestId` (path, required).
- Responses: 200 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 503 Unavailable.

## `GET /agent/v1/endpoint-update/resolve`

Resolve the signed endpoint update manifest assigned to the authenticated device

- Responses: 200 Success; 400 Invalid request; 401 Unauthorized; 409 Conflict; 503 Unavailable.

## `POST /agent/v1/endpoint-update/stages`

Record durable staging for the authenticated device's current assigned update

- Request body: `application/json` with `manifestId` (required).
- Responses: 204 Recorded; 400 Invalid request; 401 Unauthorized; 409 Conflict; 503 Unavailable.

## `POST /agent/v1/enrollment/challenges`

Create the approved claim-consumption challenge

- Parameters:
    - `Authorization` (header, required). Exact singleton BrewMDM-Claim credential
    - `BrewMDM-Claim-Id` (header, required)
    - `Content-Type` (header, required). Fixed value: `application/json`
- Request body: `application/json`.
- Responses: 200 OK; 400 Bad Request; 401 Unauthorized; 405 Method Not Allowed; 503 Service Unavailable.

## `POST /agent/v1/enrollment/claims`

Create an interactive or pre-authorised enrollment claim

- Parameters:
    - `Content-Type` (header, required). Fixed value: `application/json`
- Request body: `application/json`.
- Responses: 200 OK; 201 Created; 400 Bad Request; 403 Forbidden; 404 Not Found; 405 Method Not Allowed; 429 Too Many Requests; 503 Service Unavailable.

## `POST /agent/v1/enrollment/complete`

Verify a device-authentication-v2 preapproval proof when Idempotency-Key is absent, or complete enrollment with enrollment-commitment-v1 when it is present. A version 3 claim uses enrollment-commitment-v2 and gets a receipt that repeats its platform and custody.

- Parameters:
    - `Authorization` (header, required). Exact singleton BrewMDM-Claim credential
    - `BrewMDM-Claim-Id` (header, required)
    - `Content-Type` (header, required). Fixed value: `application/json`
    - `Idempotency-Key` (header)
- Request body: `application/json`.
- Responses: 200 OK; 204 No Content; 400 Bad Request; 401 Unauthorized; 405 Method Not Allowed; 409 Conflict; 503 Service Unavailable.

## `POST /agent/v1/enrollment/reader-selection`

Only 204 permits starting ordinary enrolment. A stale or withdrawn selection is refused. Absent on device-only origins.

- Parameters:
    - `Authorization` (header, required). Exact singleton BrewMDM-Claim credential
    - `BrewMDM-Claim-Id` (header, required)
    - `Content-Type` (header, required). Fixed value: `application/json`
- Request body: `application/json`.
- Responses: 200 OK; 204 No Content; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 405 Method Not Allowed.

## `POST /agent/v1/homebrew-mirror-artefact-admission-grants`

Issue a short-lived signed grant for an admitted mirror artefact operation

- Request body: `application/json` with `artefactSha256` (required), `assignmentDigest` (required), `assignmentId` (required), `assignmentRevision` (required), `bottleTag` (required), `deliveryAttemptId` (required), `formulaName` (required), `materialisationJobDigest` (required), `materialisationJobId` (required), `materialisationPlanDigest` (required), `materialisationPlanId` (required), `mirrorUrl` (required), `offerDigest` (required), `operationId` (required), `protocolVersion` (required), `schemaId` (required).
- Responses: 200 Signed mirror artefact admission grant; 400 Invalid request; 401 Unauthorized; 409 Verified mirror artefact unavailable; 503 Service or signing root unavailable.

## `POST /agent/v1/homebrew-mirror-artefact-admissions`

Admit an artefact operation only when its verified mirror artefact is available

- Request body: `application/json` with `artefactSha256` (required), `assignmentDigest` (required), `assignmentId` (required), `assignmentRevision` (required), `bottleTag` (required), `deliveryAttemptId` (required), `formulaName` (required), `materialisationJobDigest` (required), `materialisationJobId` (required), `materialisationPlanDigest` (required), `materialisationPlanId` (required), `mirrorUrl` (required), `offerDigest` (required), `operationId` (required), `protocolVersion` (required), `schemaId` (required).
- Responses: 204 Artefact operation admitted; 400 Invalid request; 401 Unauthorized; 409 Verified mirror artefact unavailable; 503 Service unavailable.

## `POST /agent/v1/homebrew-mirror-artefact-offers`

Resolve the admission tuple of the verified mirror object for a remote formula operation

- Request body: `application/json` with `bottleTag` (required), `deliveryAttemptId` (required), `offerDigest` (required), `operationId` (required), `protocolVersion` (required), `schemaId` (required).
- Responses: 200 Admission tuple to post unchanged to the admission route; 400 Invalid request; 401 Unauthorized; 409 No verified mirror artefact is admissible; 503 Service unavailable.

## `GET /agent/v1/homebrew-mirror-assignment/effective`

Fetch the selected immutable Homebrew mirror assignment

- Responses: 200 Assignment; 204 The endpoint has no current assignment; 400 Invalid request; 401 Unauthorized; 409 Conflict; 503 Service unavailable.

## `POST /agent/v1/homebrew-mirror-assignment/effective`

Report selected or cleared Homebrew mirror assignment state

- Request body: `application/json` with `assignmentDigest` (required), `assignmentId` (required), `assignmentRevision` (required), `deviceId` (required), `effectiveState` (required), `instanceId` (required), `materialisationPlanDigest` (required), `materialisationPlanId` (required), `protocolVersion` (required), `reportId` (required), `schemaId` (required), `transitionedAt` (required).
- Responses: 204 Recorded; 400 Invalid request; 401 Unauthorized; 409 Conflict; 503 Service unavailable.

## `POST /agent/v1/homebrew-mirror-assignment/receipts`

Record durable mirror assignment retention

- Request body: `application/json` with `assignmentDigest` (required), `assignmentId` (required), `assignmentRevision` (required), `deviceId` (required), `instanceId` (required), `materialisationPlanDigest` (required), `materialisationPlanId` (required), `protocolVersion` (required), `receiptId` (required), `retainedAt` (required), `schemaId` (required).
- Responses: 204 Recorded; 400 Invalid request; 401 Unauthorized; 409 Conflict; 503 Service unavailable.

## `POST /agent/v1/inventory/homebrew/snapshots`

Accept an authenticated Homebrew inventory observation. Authorization is resolved before the body is read; Content-Encoding and Idempotency-Key must be absent.

- Parameters:
    - `Authorization` (header, required). Exact singleton Bearer device-session credential
    - `Content-Type` (header, required). Fixed value: `application/json`. Exact singleton media type; Content-Encoding and Idempotency-Key must be absent
- Request body: `application/json` with `agentVersion` (required), `collectedAt` (required), `contentHash` (required), `content` (required), `endpointUpdateVariant` (required), `sourceVersions` (required).
- Responses: 200 OK; 400 Bad Request; 401 Unauthorized; 405 Method Not Allowed; 409 Conflict; 413 Request Entity Too Large; 503 Service Unavailable.

## `GET /agent/v1/notices/pending-native-updates`

Read live pending native updates before first send from the bound agent origin

- Responses: 200 Read-only pending native updates and last process observation; 400 Bad Request; 401 Unauthorized; 503 Service Unavailable.

## `POST /agent/v1/notices/query`

Read literal notices and pending changes from the bound agent origin

- Request body: `application/json` with `localUser` (required), `schemaVersion` (required).
- Responses: 200 Device notices; 400 Bad Request; 401 Unauthorized; 503 Service Unavailable.

## `POST /agent/v1/notices/receipts`

Report display or acknowledgement to the bound agent origin

- Request body: `application/json` with `event` (required), `localUser` (required), `messageId` (required), `schemaVersion` (required).
- Responses: 200 Recorded receipt; 400 Bad Request; 401 Unauthorized; 404 Not Found; 409 Conflict; 503 Service Unavailable.

## `POST /agent/v1/operations/poll`

Long-poll the exact persisted offer for an authenticated endpoint

- Responses: 200 OK; 204 No Content; 400 Bad Request; 401 Unauthorized; 405 Method Not Allowed; 503 Service Unavailable.

## `GET /agent/v1/operations/stream`

Stream exact persisted offers for an authenticated endpoint

- Responses: 101 Switching Protocols; 400 Bad Request; 401 Unauthorized; 405 Method Not Allowed; 503 Service Unavailable.

## `POST /agent/v1/operations/{operationId}/acknowledgements`

Acknowledge durable receipt and preflight evidence for an exact offer

- Parameters:
    - `Content-Type` (header, required). Fixed value: `application/json`
    - `operationId` (path, required)
- Request body: `application/json` with `acknowledgedAt` (required), `deliveryAttemptId` (required), `journalDigest` (required), `offerDigest` (required), `operationId` (required), `protocolVersion` (required), `schemaId` (required).
- Responses: 200 OK; 400 Bad Request; 401 Unauthorized; 405 Method Not Allowed; 409 Conflict; 413 Request Entity Too Large; 503 Service Unavailable.

## `POST /agent/v1/operations/{operationId}/output-chunks`

Persist one bounded redacted output chunk

- Parameters:
    - `Content-Type` (header, required). Fixed value: `application/json`
    - `operationId` (path, required)
- Request body: `application/json` with `deliveryAttemptId` (required), `offerDigest` (required), `operationId` (required), `ordinal` (required), `payloadDigest` (required), `payload` (required), `protocolVersion` (required), `schemaId` (required).
- Responses: 200 OK; 400 Bad Request; 401 Unauthorized; 405 Method Not Allowed; 409 Conflict; 413 Request Entity Too Large; 503 Service Unavailable.

## `POST /agent/v1/operations/{operationId}/results`

Commit the exact report-bound operation result

- Parameters:
    - `Content-Type` (header, required). Fixed value: `application/json`
    - `operationId` (path, required)
- Request body: `application/json` with `completedAt` (required), `containmentReportDigest` (required), `deliveryAttemptId` (required), `journalDigest` (required), `offerDigest` (required), `operationId` (required), `outputManifest` (required), `postStateDigest` (required), `protocolVersion` (required), `schemaId` (required).
- Responses: 200 OK; 400 Bad Request; 401 Unauthorized; 405 Method Not Allowed; 409 Conflict; 413 Request Entity Too Large; 503 Service Unavailable.

## `POST /agent/v1/operations/{operationId}/starts`

Commit the final authority and policy interlock before process launch

- Parameters:
    - `Content-Type` (header, required). Fixed value: `application/json`
    - `operationId` (path, required)
- Request body: `application/json` with `deliveryAttemptId` (required), `journalDigest` (required), `offerDigest` (required), `operationId` (required), `policyIdentity` (required), `preStateDigest` (required), `protocolVersion` (required), `requestedAt` (required), `schemaId` (required).
- Responses: 200 OK; 400 Bad Request; 401 Unauthorized; 405 Method Not Allowed; 409 Conflict; 413 Request Entity Too Large; 503 Service Unavailable.

## `POST /agent/v1/policy/application-acknowledgements`

Report the authenticated endpoint's policy application outcome

- Parameters:
    - `BrewMDM-Policy-Delivery-ID` (header). Echo the single initial field from the verified successful effective-policy fetch for this report. Not a credential or part of the V1 body. Absence uses legacy receipt admission; lists, repeats and trailers are invalid.
- Request body: `application/json` with `acknowledgementId` (required), `effectiveRevision` (required), `occurredAt` (required), `outcome` (required), `protocolVersion` (required), `schemaId` (required), `reason`.
- Responses: 200 Committed, or exact historical replay (including delivery header presence and value) at the original server receipt time; 400 Invalid V1 body or framing, or a malformed, repeated or trailered delivery field; 401 Unauthorized; 409 A conflicting acknowledgement ID, an undelivered revision on the legacy path, or a delivery ID that is not current for the authenticated endpoint and supplied revision. None is retryable with the same inputs; 503 A dependency is unavailable, including a contended MDM channel for a new ID-bearing report. Retry the original V1 body and delivery field unchanged.

## `GET /agent/v1/policy/effective`

Fetch the exact current device-bound effective-policy document. The request has no body; Content-Type, Content-Encoding and Idempotency-Key must be absent.

- Parameters:
    - `Authorization` (header, required). Exact singleton Bearer device-session credential
- Responses: 200 OK; 400 Bad Request; 401 Unauthorized; 404 Not Found; 405 Method Not Allowed; 503 Service Unavailable.

## `POST /agent/v1/policy/homebrew/containment-reports`

Accept authenticated Homebrew containment evidence. Authorization is resolved before the body is read; Content-Encoding and Idempotency-Key must be absent.

- Parameters:
    - `Authorization` (header, required). Exact singleton Bearer device-session credential
    - `Content-Type` (header, required). Fixed value: `application/json`. Exact singleton media type; Content-Encoding and Idempotency-Key must be absent
- Request body: `application/json` with `authenticatedEnvelopeDigest` (required), `effectiveRevision` (required), `executionId` (required), `operation` (required), `outcome` (required), `planDigest` (required), `postStateDigest` (required), `preStateDigest` (required), `protocolVersion` (required), `schemaId` (required), `target` (required), `unexpectedChanges` (required).
- Responses: 200 OK; 400 Bad Request; 401 Unauthorized; 405 Method Not Allowed; 409 Conflict; 413 Request Entity Too Large; 503 Service Unavailable.

## `POST /agent/v1/policy/trust-bootstrap`

Issue the exact enrollment-bound policy trust-bootstrap document. The request has no body; Content-Type, Content-Encoding and Idempotency-Key must be absent.

- Parameters:
    - `Authorization` (header, required). Exact singleton Bearer device-session credential
- Responses: 200 OK; 400 Bad Request; 401 Unauthorized; 405 Method Not Allowed; 503 Service Unavailable.

## `POST /agent/v1/runtime-surface-status`

Report the authenticated endpoint daemon's runtime-surface state

- Request body: `application/json` with `protocolVersion` (required), `reportedAtUnixMilliseconds` (required), `schemaId` (required), `state` (required).
- Responses: 200 Current projection; 400 Bad Request; 401 Unauthorized; 409 Conflict; 413 Request Entity Too Large; 503 Service Unavailable.

## `POST /agent/v1/scripts/results`

Accept one bounded script run record matched to an issued policy entry

- Request body: `application/json`.
- Responses: 200 OK; 400 Bad Request; 401 Unauthorized; 404 Not Found; 405 Method Not Allowed; 409 Conflict; 413 Request Entity Too Large; 503 Service Unavailable.

## `GET /agent/v1/setup-progress`

Read setup progress for the Mac behind the device session

Requires one verified match to a current Mac enrolment. A session issued before the current Authenticate is refused. Accepts no device selector, query or body. Lists enrolment, agent, policy and software in that order, without console identifiers or reason codes.

- Responses: 200 The four setup tasks; 400 Bad Request; 401 Unauthorized; 404 Not Found; 503 Service Unavailable.

## `POST /agent/v1/tap-trust-application-reports`

Record the managed taps a Mac trusts under its current policy

- Request body: `application/json` with `deviceId` (required), `instanceId` (required), `observedAt` (required), `policyIdentity` (required), `protocolVersion` (required), `schemaId` (required), `state` (required), `appliedTaps`.
- Responses: 200 Committed or replayed; 400 Invalid report; 401 Unauthorized; 409 The policy or a newer report has replaced this one; 503 Service unavailable.

## `POST /agent/v1/ubuntu-security-updates/results`

Record idempotent APT execution evidence matched to a persisted signed Ubuntu security update request

- Request body: `application/json`.
- Responses: 200 OK; 400 Bad Request; 401 Unauthorized; 409 Conflict; 422 Unprocessable Entity; 503 Service Unavailable.

## `PUT /agent/v1/ubuntu-security-updates/status`

Report Ubuntu security update runner readiness, local switch state and verified noble-security assessment

- Request body: `application/json`.
- Responses: 204 No Content; 400 Bad Request; 401 Unauthorized; 409 Conflict; 422 Unprocessable Entity; 503 Service Unavailable.

## `GET /agent/v1/ubuntu-security-updates/work`

Poll for one signed Ubuntu 24.04 security update envelope for the authenticated Linux device

- Responses: 200 OK; 204 No Content; 400 Bad Request; 401 Unauthorized; 409 Conflict; 422 Unprocessable Entity; 503 Service Unavailable.

## `POST /agent/v1/upgrade-safety/status`

Report the authenticated endpoint's upgrade-safety deferral status

- Request body: `application/json`.
- Responses: 200 Committed or replayed; 400 Bad Request; 401 Unauthorized; 409 The status conflicts with its chain or names no retained upgrade offer; 410 The replay coordinate was compacted or its terminal retention expired; 413 Request Entity Too Large; 503 Service Unavailable.

## `POST /agent/v1/version-lock/application-receipts`

Record a device-key-signed version-lock application receipt

- Request body: `application/json` with `deviceAuthorityVersion` (required), `deviceId` (required), `deviceKeyFingerprint` (required), `deviceKeyId` (required), `effectiveRevision` (required), `instanceId` (required), `manifestDigest` (required), `occurredAt` (required), `outcome` (required), `protocolVersion` (required), `receiptId` (required), `schemaId` (required), `signature` (required), `reason`.
- Responses: 200 Committed or replayed; 400 Invalid receipt; 401 Unauthorized; 409 Assignment or replay conflict; 503 Service unavailable.

## `GET /api/v1/agent/commands`

Lease the next read-only command

- Responses: 200 Offer; 204 No command available; 400 Bad Request; 401 Unauthorized; 503 Service Unavailable.

## `POST /api/v1/agent/commands`

Ingest command output, result, or failure

- Request body: `application/json`.
- Responses: 200 Accepted; 400 Bad Request; 401 Unauthorized; 503 Service Unavailable.

## `GET /api/v1/agent/custom-attributes`

Fetch agent custom attribute definitions

- Responses: 200 Definitions; 400 Bad Request; 401 Unauthorized; 503 Service Unavailable.

## `POST /api/v1/agent/custom-attributes`

Report inert custom attribute values

- Request body: `application/json` with `collectedAt` (required), `hashRevision` (required), `values` (required).
- Responses: 200 Recorded; 400 Bad Request; 401 Unauthorized; 503 Service Unavailable.

## `POST /api/v1/agent/dependency-edges`

Accept authenticated Homebrew dependency edges

- Request body: `application/json` with `collectedAt` (required), `hashRevision` (required), `packages` (required).
- Responses: 200 Accepted; 400 Bad Request; 401 Unauthorized; 413 Payload Too Large; 503 Service Unavailable.

## `GET /api/v1/agent/endpoint-secrets`

Deliver operation-scoped endpoint secrets

- Parameters: `deliveryAttemptId` (query, required), `offerDigest` (query, required), `operationId` (query, required).
- Responses: 200 Delivery; 204 No applicable bindings; 400 Bad Request; 401 Unauthorized; 409 Authoritative state unavailable; 503 Service Unavailable.

## `POST /api/v1/agent/endpoint-secrets`

Accept an endpoint secret receipt

- Request body: `application/json` with `acceptedAt` (required), `bindings` (required), `deliveryAttemptId` (required), `deliveryId` (required), `offerDigest` (required), `operationId` (required), `protocolVersion` (required), `schemaId` (required).
- Responses: 200 Receipt; 400 Bad Request; 401 Unauthorized; 409 Authoritative state unavailable; 503 Service Unavailable.

## `POST /api/v1/agent/install-candidate-licence-evidence`

Ingest verbatim install-candidate licence evidence

- Request body: `application/json` with `candidate` (required), `closureComplete` (required), `collectedAt` (required), `observationId` (required), `packages` (required), `protocolVersion` (required), `schemaId` (required).
- Responses: 200 Evidence retained; 400 Bad Request; 401 Unauthorized; 409 Conflict; 413 Payload Too Large; 503 Service Unavailable.
