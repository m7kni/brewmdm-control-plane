---
kind: reference
reader: integrator
---

# API: mdm-apps-catalogue

Generated from the served OpenAPI document. See the [API reference](index.md) for authentication.

## `GET /api/v1/mdm/apps-catalogue`

Read the iOS apps catalogue and recorded Apps and Books licence observations

FleetRead reauthorized in one read-only repeatable-read snapshot. Authored apps and local recorded observations only; no Apple call, freshness threshold, availability, reservation or installation authority. Asset and metadata observations are separate. No observation is coverage missing with a null snapshot, never an empty success. One recorded Get Assets page is partial. A failed refresh keeps the retained snapshot and its recordedAt and marks only the latest attempt unavailable. No body, query, Content-Type, Content-Encoding or Idempotency-Key; matching browser CSRF cookie/header even for GET; same-origin Fetch Metadata. No token, mdmInfo or upstream body.

- Agent credential: `fleet.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
- Responses: 200 Authorized non-authorizing local observation; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Storage unavailable or bounded response exceeded.

## `GET /api/v1/mdm/apps-catalogue/assignments`

Read the groups each Apps and Books asset is assigned to, with ledger counts

FleetRead reauthorized in one read-only repeatable-read snapshot. Counts are licence assignments per device serial or Managed Apple Account. Devices under User Enrolment share one licence per app and account in the same library. Deployed is an Apple-confirmed licence, never an installation.

- Agent credential: `fleet.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
    - `includeConfiguration` (query). Fixed value: `true`. Also return assignment IDs, current Library coverage and credential references for authorised groups. Requires operations.create as well as FleetRead. Omit for the ordinary view.
- Responses: 200 Assignments; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `PUT /api/v1/mdm/apps-catalogue/assignments`

Replace an Apps and Books asset's groups or set one direct device assignment

Needs operations.create. Group edits replace only group assignments. Withdrawing an opted-in static group may also queue a management check; the saved option on the withdrawn group applies. Each group whose assignment is created, changed or withdrawn gets one audit event with its options before and after, and an unchanged save writes none. Audit records the check command UUID for outcome lookup. A direct edit cannot mix group fields. Assigning a device adds required intent and authorises licence allocation. Ordinary direct withdrawal does not request command-route uninstall. Review or confirm uninstall only for a direct assignment that opted in and has a current acknowledged command install. This needs device.destructive in addition to operations.create. Use previewRemoval to review the exact app and device without writing. Supply that review's confirmation to retire the assignment and queue a management check only if nothing else needs the app. A refusal leaves the assignment unchanged. Read the receipt using the managed app removal outcomes route.

- Agent credential: `operations.create`.
- Parameters:
    - `Origin` (header). Must match the configured origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
- Request body: `application/json`.
- Responses: 200 Reviewed direct withdrawal, no changes; 202 Direct assignment withdrawn, management check queued; 204 Assignment saved; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 State conflict or code-owned resource; ownership refusals contain exactly error, resourceKey and sourceRevision; 429 Too Many Requests; 503 Service Unavailable.

## `GET /api/v1/mdm/apps-catalogue/assignments/devices`

Read per-device Apps and Books licence evidence for one assigned asset

Current direct and group assignments and active devices previously handled by this licence assignment, in enrolment ID order. Reauthorizes FleetRead in a read-only snapshot. The exact library, app and pricing parameter select Apple ledger evidence. A prepared job is not proof of submission; no state here proves installation. Follow nextAfter for the next page, or select one exact enrolmentId instead of after. Unless one enrolmentId is selected, optionalWithoutManagementApp counts the targeted iPhones and iPads that carry this app as Optional and whose current managed app report does not show the management app (not-configured or not-reported, as in managementApp), and lists them. This count is advice only and does not govern publication. Check the assigned app's licence and delivery state separately; this count does not indicate whether a device can show the offer.

- Agent credential: `fleet.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
    - `adamId` (query, required)
    - `after` (query)
    - `enrolmentId` (query)
    - `pricingParam` (query, required)
    - `unitId` (query, required)
- Responses: 200 Device licence evidence; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `GET /api/v1/mdm/apps-catalogue/configurations`

List app configurations or read assignment and delivery metadata (operations.create)

- Agent credential: `operations.create`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie. Omit browser headers and cookies for bearer requests.
    - `afterId` (query). Cursor for the selected bundle-scoped view.
    - `after` (query). Revision-list cursor. Omit for a bundle-scoped view.
    - `bundleIdentifier` (query). Selects a bundle-scoped view. Omit to list revisions.
    - `view` (query). Requires bundleIdentifier. Defaults to deliveries.
- Responses: 200 Metadata only. Pass next as after for the revision list, or as afterId for a bundle-scoped view; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `POST /api/v1/mdm/apps-catalogue/configurations`

Save or assign a write-only app configuration (operations.create)

Use expectedRevision zero to create, otherwise the current revision. A stale revision returns 409. Saving advances existing assignments to the new revision. Assignment edits change one target's coverage, not acknowledgement. Direct assignments refuse ineligible targets and declaratively managed targets without a supported managed install.

- Agent credential: `operations.create`.
- Parameters:
    - `Origin` (header). Must match the console origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie. Omit browser headers and cookies for bearer requests.
- Request body: `application/json`.
- Responses: 200 New immutable revision or recorded assignment edit; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `GET /api/v1/mdm/apps-catalogue/installs`

Read the Apps and Books installs assignments created for one device

Reauthorizes FleetRead in a read-only snapshot. Each row is one assigned app and its outcome: waiting on a verified bundle identifier or licence, blocked, the state of the queued InstallApplication command, or, on devices that take the app.managed declaration, what the device reported for it. Acknowledged is the device accepting the command, not proof of installation; installed is the device reporting the app managed. For an iPhone or iPad, managementApp says whether the management app that shows Optional offers is installed; it is advice only and an Optional assignment is never refused for it.

- Agent credential: `fleet.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
    - `enrolmentId` (query, required)
- Responses: 200 Device installs; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `GET /api/v1/mdm/apps-catalogue/locations`

Read the recorded state of each Apps and Books location registration

FleetRead reauthorized in one read-only repeatable-read snapshot. Routed exactly where location registration is. No Apple call and no token, token fingerprint or sealed record. Same transport contract as the catalogue read.

- Agent credential: `fleet.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
- Responses: 200 Recorded registrations; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `POST /api/v1/mdm/apps-catalogue/locations`

Set up a dedicated Apple Apps and Books location

Requires a fresh native Owner or Admin session or an issued live Owner or Admin agent grant. Accepts the complete encoded content token. With preview true, reads Apple's location name, expiry and identifier without claiming the location or storing the token. Registration derives the identifier again from Apple and claims the confirmed exclusive location. Foreign clients or notifications on an unclaimed location are refused. An already registered location accepts an exact token replay only; a different token requires credential renewal. An admitted claim may finish at Apple, and activation requires live Owner or Admin authority. Asset refresh reports a partial catalogue observation separately from credential activation. Retry an uncertain provider result with the same token to recheck remote ownership. If the original token expired or was revoked, set recoverIncomplete to true and supply a replacement token. A fresh Owner or Admin session or a live Owner or Admin agent credential can finish registration once Apple confirms the same server still owns the selected location.

- Agent credential: `operations.create`.
- Parameters:
    - `Origin` (header)
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
- Request body: `application/json`.
- Responses: 200 Location preview or completed registration receipt; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `POST /api/v1/mdm/apps-catalogue/locations/{unitId}/renew`

Renew the Apple Apps and Books token for an existing location

Requires an Owner or Admin browser session with recent confirmation, or an issuer's agent credential. Apple must report the selected location and this server's existing claim for the new token. No new claim is sent. The active credential and expiry change in place; assignments and ledger history are retained. If catalogue refresh is pending the server retries it on its normal schedule. No Content-Encoding, Idempotency-Key or query.

- Agent credential: any Owner or Admin credential.
- Parameters:
    - `Origin` (header)
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
    - `unitId` (path, required)
- Request body: `application/json` with `contentToken` (required).
- Responses: 200 Credential renewed; catalogue refresh recorded or pending; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `POST /api/v1/mdm/apps-catalogue/removals`

Review or request removal of a managed app from one device or group

Requires device.destructive. Omit confirmation to review the current device enrolments without queuing anything. Supply the returned confirmation for the same app and target, with fresh browser authority or an admitted Owner or Admin agent grant, to queue management checks. A 409 reports a changed selection, blocking intent or no eligible targets. Does not withdraw intent, reclaim a licence or run package removal. No query or Idempotency-Key.

- Agent credential: `device.destructive`.
- Parameters:
    - `Origin` (header). Must match the configured origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
- Request body: `application/json` with `bundleIdentifier` (required), `targetId` (required), `targetKind` (required), `confirmation`.
- Responses: 200 Target preview, no commands queued; 202 Queued management checks; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `GET /api/v1/mdm/apps-catalogue/removals/{removalId}`

Read device outcomes for a managed app removal request

Requires FleetRead. Acknowledged is a device command result, not a later observation of what is installed.

- Agent credential: `fleet.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
    - `removalId` (path, required)
- Responses: 200 Check and command outcomes; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.
