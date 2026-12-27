---
kind: reference
reader: integrator
---

# API: mdm-package-catalogue

Generated from the served OpenAPI document. See the [API reference](index.md) for authentication.

## `GET /api/v1/mdm/package-catalogue`

Read the managed package catalogue

Requires a browser session holding fleet.read. Returns whether package admission is enabled on this deployment, the publisher teams it trusts, and the catalogue items by display name, at most 50. If search is supplied, only matching items count towards the limit or truncation.

- Agent credential: `fleet.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
    - `search` (query). Trimmed, literal, case-insensitive substring on the display name, installer identifier, app bundle identifier or item ID. Omit or send blank to browse.
- Responses: 200 Catalogue; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `GET /api/v1/mdm/package-catalogue/definitions`

Read App Auto-Patch definitions packages

Requires fleet.read. Returns the files a definitions package must install and the packages admitted so far, newest first, at most 50. These packages never appear in the app catalogue.

- Agent credential: `fleet.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
- Responses: 200 Reviewed files and packages; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `POST /api/v1/mdm/package-catalogue/definitions`

Upload an App Auto-Patch definitions package

Requires a credential-backed browser session holding software.manage, the paired session and CSRF cookies, Origin, Sec-Fetch-Site same-origin and Sec-Fetch-Mode cors, or an agent credential admitted for software.manage (a bearer, with none of those browser headers). No query, Content-Encoding, Range or Idempotency-Key: the request is idempotent by its own content. An agent's effect is recorded against its credential use. The body is a signed flat package, streamed. The archive, signature, trust and publisher checks are those of any catalogue package. Its payload must also install exactly the reviewed files: the same full paths and bytes, owned by root:wheel, writable only by root, with the updater script executable, and no script, app, link or other file. Refusal reason target means the payload differs. Records an unapproved revision that sends nothing. The same bytes return the existing revision with 200. An installer identifier that belongs to a live app is 409. A retired item does not count. Appends mdm.package-catalogue.item-created for a new identifier and mdm.package-catalogue.revision-admitted.

- Agent credential: `software.manage`.
- Parameters:
    - `Content-Digest` (header)
    - `Origin` (header). Must match the configured origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
- Request body: `application/octet-stream`.
- Responses: 200 The same bytes are already recorded; 201 Admitted; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 Conflict; 422 Package refused; 429 Too Many Requests; 503 Service Unavailable.

## `POST /api/v1/mdm/package-catalogue/definitions/{itemId}/revisions/{revisionId}/approval`

Approve an App Auto-Patch definitions package

Requires a credential-backed browser session holding software.manage, the paired session and CSRF cookies, Origin, Sec-Fetch-Site same-origin and Sec-Fetch-Mode cors, or an agent credential admitted for software.manage (a bearer, with none of those browser headers). No query, Content-Encoding, Range or Idempotency-Key: the request is idempotent by its own content. An agent's effect is recorded against its credential use. Names the exact revision and its digest; another digest is 409, and so is a package that no longer holds the files under review. Approving an approved package returns it unchanged. An App Auto-Patch assignment recorded afterwards uses the newest approved package. An earlier assignment must be recorded again. Appends mdm.package-catalogue.revision-approved.

- Agent credential: `software.manage`.
- Parameters:
    - `Origin` (header). Must match the configured origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
    - `itemId` (path, required)
    - `revisionId` (path, required)
- Request body: `application/json` with `packageSha256` (required).
- Responses: 200 Approved; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `POST /api/v1/mdm/package-catalogue/items`

Add a catalogue item

Requires a credential-backed browser session holding software.manage, the paired session and CSRF cookies, Origin, Sec-Fetch-Site same-origin and Sec-Fetch-Mode cors, or an agent credential admitted for software.manage (a bearer, with none of those browser headers). No query, Content-Encoding, Range or Idempotency-Key: the request is idempotent by its own content. An agent's effect is recorded against its credential use. The publisher must be one of the trusted publisherTeams. No two items manage the same installer identifier or target bundle: the same item again returns it with 200, any other item holding either is 409. 503 while admission is unavailable. Appends mdm.package-catalogue.item-created.

- Agent credential: `software.manage`.
- Parameters:
    - `Origin` (header). Must match the configured origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
- Request body: `application/json` with `displayName` (required), `installerIdentifier` (required), `publisherTeamId` (required), `targetBundleIdentifier` (required), `targetVersionField` (required).
- Responses: 200 The same item already exists; 201 Created; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `POST /api/v1/mdm/package-catalogue/items/from-package`

Add an item from verified package bytes

Requires a credential-backed browser session holding software.manage, the paired session and CSRF cookies, Origin, Sec-Fetch-Site same-origin and Sec-Fetch-Mode cors, or an agent credential admitted for software.manage (a bearer, with none of those browser headers). No query, Content-Encoding, Range or Idempotency-Key: the request is idempotent by its own content. An agent's effect is recorded against its credential use. Send the metadata part as a JSON string followed by the same package bytes. The server rechecks the digest, trust and chosen inventory field before creating the item and its first unapproved revision together.

- Agent credential: `software.manage`.
- Parameters:
    - `Origin` (header). Must match the configured origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
- Request body: `multipart/form-data` with `metadata` (required), `package` (required).
- Responses: 200 Already added; 201 Added; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 Conflict; 422 Package refused; 429 Too Many Requests; 503 Service Unavailable.

## `POST /api/v1/mdm/package-catalogue/items/inspection`

Inspect a signed package before adding it

Requires a credential-backed browser session holding software.manage, the paired session and CSRF cookies, Origin, Sec-Fetch-Site same-origin and Sec-Fetch-Mode cors, or an agent credential admitted for software.manage (a bearer, with none of those browser headers). No query, Content-Encoding, Range or Idempotency-Key: the request is idempotent by its own content. An agent's effect is recorded against its credential use. Checks the full archive, installer signature, trust and publisher policy before returning bundles, versions and the package digest. Does not store a package or create an item. An unreadable or ambiguous inventory target is refused.

- Agent credential: `software.manage`.
- Parameters:
    - `Content-Digest` (header). Optional SHA-256 digest of the uploaded package.
    - `Origin` (header). Must match the configured origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
- Request body: `application/octet-stream`.
- Responses: 200 Verified preview; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 Conflict; 422 Package refused; 429 Too Many Requests; 503 Service Unavailable.

## `GET /api/v1/mdm/package-catalogue/items/{itemId}`

Read a catalogue item and its revision history

Requires a browser session holding fleet.read. Revisions newest first, at most 50; pass nextRevisionsBefore as revisionsBefore for older ones. Promotions newest first.

- Agent credential: `fleet.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
    - `itemId` (path, required)
    - `revisionsBefore` (query)
- Responses: 200 Item; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `GET /api/v1/mdm/package-catalogue/items/{itemId}/assignment-status`

Read assignment status

Requires a browser session holding fleet.read. For each assigned enrolment, at most 100 per page by enrolment ID: the desired revision, the latest delivery attempt with its queued, acknowledged and verified facts, the latest settled installed-application observation, and one state. waiting-for-prerequisite includes the first unmet condition and its available source time. Acknowledgement alone never makes a state verified. Queues nothing.

- Agent credential: `fleet.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
    - `after` (query)
    - `itemId` (path, required)
- Responses: 200 Status; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `GET /api/v1/mdm/package-catalogue/items/{itemId}/assignments`

Read a catalogue item's assignments

Requires a browser session holding fleet.read. Live assignments first, newest first, at most 50.

- Agent credential: `fleet.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
    - `itemId` (path, required)
- Responses: 200 Assignments; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `POST /api/v1/mdm/package-catalogue/items/{itemId}/assignments`

Assign a catalogue item

Requires a credential-backed browser session holding operations.create, the paired session and CSRF cookies, Origin, Sec-Fetch-Site same-origin and Sec-Fetch-Mode cors, or an agent credential admitted for operations.create (a bearer, with none of those browser headers). No query, Content-Encoding, Range or Idempotency-Key: the request is idempotent by its own content. An agent's effect is recorded against its credential use. Assigns the item to one enrolment or one device group, fixed to an approved revision or following approved releases. Optionally names a catalogue app that must already be installed and/or a minimum macOS version. All prerequisites on overlapping assignments must pass. This does not assign the prerequisite app. Cycles among live assignments return 409 prerequisite-cycle. The same live assignment for the target returns it with 200; a different live intent for the same target is 409 (withdraw it first), and so is an unapproved revision. An item already holding 100 live assignments is 409 with error assignment-limit. An item whose delivery route is not command is 409 with error delivery-route. A new update-only, release-delay or deadline policy for a non-feed title with a documented vendor updater is 409 unsupported-update-owner with reason vendor-self-update; existing assignments remain in effect. Nothing is queued: reconciliation does that. Appends mdm.package-catalogue.assignment-set.

- Agent credential: `operations.create`.
- Parameters:
    - `Origin` (header). Must match the configured origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
    - `itemId` (path, required)
- Request body: `application/json` with `targetId` (required), `targetKind` (required), `versionPolicy` (required), `deadlineDays`, `minimumOsVersion`, `mode`, `prerequisiteItemId`, `releaseDelayDays`, `revisionId`.
- Responses: 200 The same assignment already exists; 201 Assigned; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 State conflict or code-owned resource; ownership refusals contain exactly error, resourceKey and sourceRevision; 429 Too Many Requests; 503 Service Unavailable.

## `POST /api/v1/mdm/package-catalogue/items/{itemId}/assignments/{assignmentId}/withdrawal`

Withdraw a catalogue assignment

Requires a credential-backed browser session holding operations.create, the paired session and CSRF cookies, Origin, Sec-Fetch-Site same-origin and Sec-Fetch-Mode cors, or an agent credential admitted for operations.create (a bearer, with none of those browser headers). No query, Content-Encoding, Range or Idempotency-Key: the request is idempotent by its own content. An agent's effect is recorded against its credential use. Records the one withdrawal; withdrawing a withdrawn assignment returns it unchanged. Later reconciliation ignores it. It neither uninstalls nor recalls a delivery already queued. Appends mdm.package-catalogue.assignment-withdrawn.

- Agent credential: `operations.create`.
- Parameters:
    - `Origin` (header). Must match the configured origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
    - `assignmentId` (path, required)
    - `itemId` (path, required)
- Request body: `application/json`.
- Responses: 200 Withdrawn; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 State conflict or code-owned resource; ownership refusals contain exactly error, resourceKey and sourceRevision; 429 Too Many Requests; 503 Service Unavailable.

## `GET /api/v1/mdm/package-catalogue/items/{itemId}/curated-policy`

Read the release policy for a catalogue item

- Agent credential: `fleet.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
    - `itemId` (path, required)
- Responses: 200 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 404 Resource not found; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `POST /api/v1/mdm/package-catalogue/items/{itemId}/curated-policy`

Set the release policy against the last observed change

- Agent credential: `operations.create`.
- Parameters:
    - `Origin` (header). Must match the configured origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
    - `itemId` (path, required)
- Request body: `application/json` with `curatedTitleId` (required), `expectedPolicyChangeId` (required), `policy` (required).
- Responses: 200 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 404 Resource not found; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `POST /api/v1/mdm/package-catalogue/items/{itemId}/delivery-retries`

Reset spent catalogue delivery budgets

Requires a credential-backed browser session holding operations.create, the paired session and CSRF cookies, Origin, Sec-Fetch-Site same-origin and Sec-Fetch-Mode cors, or an agent credential admitted for operations.create (a bearer, with none of those browser headers). No query, Content-Encoding, Range or Idempotency-Key: the request is idempotent by its own content. An agent's effect is recorded against its credential use. Resets only a named delivery that is still the latest attempt at the wanted revision, still exhausted and still assigned. Without assignmentId exactly one delivery is allowed. With assignmentId, only current members of that assignment are considered. Targets that no longer qualify are unchanged. Each reset appends mdm.package-catalogue.delivery-retried. No command is queued here; normal reconciliation applies. Targets commit separately; retry the same IDs safely if a request is interrupted.

- Agent credential: `operations.create`.
- Parameters:
    - `Origin` (header). Must match the configured origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
    - `itemId` (path, required)
- Request body: `application/json` with `deliveryIds` (required), `assignmentId`.
- Responses: 200 Budgets reset; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `POST /api/v1/mdm/package-catalogue/items/{itemId}/delivery-route`

Select the delivery route that owns a catalogue item

Requires a credential-backed browser session holding operations.create, the paired session and CSRF cookies, Origin, Sec-Fetch-Site same-origin and Sec-Fetch-Mode cors, or an agent credential admitted for operations.create (a bearer, with none of those browser headers). No query, Content-Encoding, Range or Idempotency-Key: the request is idempotent by its own content. An agent's effect is recorded against its credential use. One route owns each title. command delivers with the MDM install command: standing assignments, one-off installs and Self Service requests. declaration publishes an optional Apple package declaration to a selected supervised Mac. patcher reserves the item for App Auto-Patch without enabling the provider or assigning a Mac. BrewMDM queues no native install command or declaration for the item. Every other route refuses the item with 409 delivery-route. A change is refused with 409 delivery-route-held while the item has a live standing assignment, self-service offer or reserved, active or stopping patcher title claim. Reserving the item for patching also waits while a sent native catalogue install is in progress or still being verified. A change is refused with 409 scripts-attached while scripts are attached. Withdrawal uninstalls nothing and does not recall a delivery already sent. A change appends mdm.package-catalogue.delivery-route-changed. Selecting the current route returns the item without appending another event.

- Agent credential: `operations.create`.
- Parameters:
    - `Origin` (header). Must match the configured origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
    - `itemId` (path, required)
- Request body: `application/json` with `deliveryRoute` (required).
- Responses: 200 Catalogue item; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `POST /api/v1/mdm/package-catalogue/items/{itemId}/install`

Install an approved catalogue revision on one Mac

Requires a fresh browser session with operations.create (the paired cookies and CSRF header, and same-origin Fetch Metadata and Origin) or a full-access Owner or Admin agent credential, which installs with its issuer's authority. The Mac needs issued install and installed-application query rights. Without revisionId the server uses the item's currently promoted approved release. The server decides all package metadata and queues one enterprise application delivery, not a standing assignment. An item whose delivery route is not command is 409 with error delivery-route. The item's scripts run around the install as they do for an assignment, with one try each. With a pre-install script the receipt says waiting-for-script and the package goes only after the script exits 0; follow it at mac-requests. A script that needs approval again is 409 script-approval-needed and a Mac that cannot run scripts is 409 script-agent-needed. A second install while one is open is 409. A Mac below the macOS minimum that the package names is 409 with error os-below-minimum, and one whose macOS version is not known is 409 with error os-inventory-unavailable. The receipt does not prove installation; read the enrolment's application deliveries for acknowledgement and inventory verification.

- Agent credential: `operations.create`.
- Parameters:
    - `Idempotency-Key` (header, required). One key per browser submission. Retrying the same selection returns the original receipt, even after a promotion. Reuse for a different request returns 409.
    - `Origin` (header). Must match the configured origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
    - `itemId` (path, required)
- Request body: `application/json` with `enrolmentId` (required), `revisionId`.
- Responses: 202 Queued; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `GET /api/v1/mdm/package-catalogue/items/{itemId}/mac-requests`

Read the installs and uninstalls that people asked for on one Mac

Requires fleet.read. Lists the item's latest uninstalls and the one-off and self-service installs that run scripts, newest first. An install without scripts is only in the enrolment's application deliveries.

- Agent credential: `fleet.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
    - `itemId` (path, required)
- Responses: 200 Asks; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `POST /api/v1/mdm/package-catalogue/items/{itemId}/patcher-label`

Map a patcher label to a catalogue item

Requires a credential-backed browser session holding operations.create, the paired session and CSRF cookies, Origin, Sec-Fetch-Site same-origin and Sec-Fetch-Mode cors, or an agent credential admitted for operations.create (a bearer, with none of those browser headers). No query, Content-Encoding, Range or Idempotency-Key: the request is idempotent by its own content. An agent's effect is recorded against its credential use. A label requires the patcher delivery route. Neither thirdpartypatcher nor appautopatch can manage itself. Send null to clear the mapping on any route. A live item must have exclusive use of its label. A reserved, active or stopping claim prevents changes. A change appends mdm.package-catalogue.patcher-label-changed. This does not assign software or start a rollout.

- Agent credential: `operations.create`.
- Parameters:
    - `Origin` (header). Must match the configured origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
    - `itemId` (path, required)
- Request body: `application/json` with `patcherLabel` (required).
- Responses: 200 Catalogue item; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `POST /api/v1/mdm/package-catalogue/items/{itemId}/presentation`

Replace catalogue item presentation

Requires a credential-backed browser session holding operations.create, the paired session and CSRF cookies, Origin, Sec-Fetch-Site same-origin and Sec-Fetch-Mode cors, or an agent credential admitted for operations.create (a bearer, with none of those browser headers). No query, Content-Encoding, Range or Idempotency-Key: the request is idempotent by its own content. An agent's effect is recorded against its credential use. Omitted fields are cleared. This does not change installer identity, approved revisions or offer eligibility.

- Agent credential: `operations.create`.
- Parameters:
    - `Origin` (header). Must match the configured origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
    - `itemId` (path, required)
- Request body: `application/json` with `category`, `description`, `iconPNG`.
- Responses: 200 Saved presentation; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `POST /api/v1/mdm/package-catalogue/items/{itemId}/promotion`

Promote an approved revision

Requires a credential-backed browser session holding software.manage, the paired session and CSRF cookies, Origin, Sec-Fetch-Site same-origin and Sec-Fetch-Mode cors, or an agent credential admitted for software.manage (a bearer, with none of those browser headers). No query, Content-Encoding, Range or Idempotency-Key: the request is idempotent by its own content. An agent's effect is recorded against its credential use. Makes the named approved revision the item's active revision in one transaction and records the promotion. An unapproved revision or another digest is 409. Promoting the active revision returns the item unchanged. Appends mdm.package-catalogue.revision-promoted.

- Agent credential: `software.manage`.
- Parameters:
    - `Origin` (header). Must match the configured origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
    - `itemId` (path, required)
- Request body: `application/json` with `packageSha256` (required), `revisionId` (required).
- Responses: 200 Promoted; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `POST /api/v1/mdm/package-catalogue/items/{itemId}/reconciliation`

Reconcile a catalogue item's assignments

Requires a credential-backed browser session holding operations.create, the paired session and CSRF cookies, Origin, Sec-Fetch-Site same-origin and Sec-Fetch-Mode cors, or an agent credential admitted for operations.create (a bearer, with none of those browser headers). No query, Content-Encoding, Range or Idempotency-Key: the request is idempotent by its own content. An agent's effect is recorded against its credential use. Evaluates one page of assigned enrolments (at most 100) and, where fresh inventory proves the app missing or at an older comparable version and all assignment prerequisites are met, queues exactly one delivery of the desired revision through the enterprise application delivery contract, each with its mdm.application.delivery-requested audit fact. Never queues beside an attempt in progress, never downgrades, and retries only after an attempt ended and a newer observation supports it, at most 3 attempts for the revision in its current budget period. Asks a Mac for inventory when no fresh answer decides. 503 while delivery is unavailable.

- Agent credential: `operations.create`.
- Parameters:
    - `Origin` (header). Must match the configured origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
    - `itemId` (path, required)
- Request body: `application/json` with `after`.
- Responses: 200 Reconciled; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `POST /api/v1/mdm/package-catalogue/items/{itemId}/release-check`

Check a reviewed upstream release

Requires operations.create. The server selects a reviewed source by exact item identity and fetches only its metadata. Records an observation or a failed check, or returns unsupported if no source matches. No package is downloaded, staged, approved or promoted. No URLs or credentials are accepted in the request.

- Agent credential: `operations.create`.
- Parameters:
    - `Origin` (header). Must match the configured origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
    - `itemId` (path, required)
- Request body: `application/json`.
- Responses: 200 Release observation; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 Conflict; 429 All vendor fetch slots are occupied; 503 Service Unavailable.

## `GET /api/v1/mdm/package-catalogue/items/{itemId}/release-source`

Read the release source and recent checks

Shows source hosts, not full URLs. An upstream observation without a revision ID is metadata, not a verified installer.

- Agent credential: `fleet.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
    - `itemId` (path, required)
- Responses: 200 Release source and checks; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `POST /api/v1/mdm/package-catalogue/items/{itemId}/release-source`

Save or clear a custom HTTPS release source

Requires a credential-backed browser session holding software.manage, the paired session and CSRF cookies, Origin, Sec-Fetch-Site same-origin and Sec-Fetch-Mode cors, or an agent credential admitted for software.manage (a bearer, with none of those browser headers). No query, Content-Encoding, Range or Idempotency-Key: the request is idempotent by its own content. An agent's effect is recorded against its credential use. This is an on-demand installer URL for an item without a reviewed source. An empty sourceUrl clears the source. A digest, when supplied, pins the signed PKG bytes. Saving does not fetch or approve the installer. Stage from the saved source using the revisions operation.

- Agent credential: `software.manage`.
- Parameters:
    - `Origin` (header). Must match the configured origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
    - `itemId` (path, required)
- Request body: `application/json` with `sourceUrl` (required), `packageSha256`.
- Responses: 200 Source saved or cleared; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `POST /api/v1/mdm/package-catalogue/items/{itemId}/rename`

Rename a catalogue item

Requires a credential-backed browser session holding operations.create, the paired session and CSRF cookies, Origin, Sec-Fetch-Site same-origin and Sec-Fetch-Mode cors, or an agent credential admitted for operations.create (a bearer, with none of those browser headers). No query, Content-Encoding, Range or Idempotency-Key: the request is idempotent by its own content. An agent's effect is recorded against its credential use. Changes only the display name, with the same name validation as create. Installer, publisher, inventory target, revisions, assignments and approval are unchanged. A change appends mdm.package-catalogue.item-renamed. Repeating the current name returns the item without appending another event.

- Agent credential: `operations.create`.
- Parameters:
    - `Origin` (header). Must match the configured origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
    - `itemId` (path, required)
- Request body: `application/json` with `displayName` (required).
- Responses: 200 Catalogue item; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `POST /api/v1/mdm/package-catalogue/items/{itemId}/retirement`

Retire a catalogue item

Requires a credential-backed browser session holding operations.create, the paired session and CSRF cookies, Origin, Sec-Fetch-Site same-origin and Sec-Fetch-Mode cors, or an agent credential admitted for operations.create (a bearer, with none of those browser headers). No query, Content-Encoding, Range or Idempotency-Key: the request is idempotent by its own content. An agent's effect is recorded against its credential use. Stops new deployment for all revisions and cancels pending installs. Previously dispatched work can still finish. Does not uninstall software or erase catalogue history.

- Agent credential: `operations.create`.
- Parameters:
    - `Origin` (header). Must match the configured origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
    - `itemId` (path, required)
- Request body: `application/json`.
- Responses: 200 Retired item; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `POST /api/v1/mdm/package-catalogue/items/{itemId}/revisions`

Upload or import a package revision

Requires a credential-backed browser session holding software.manage, the paired session and CSRF cookies, Origin, Sec-Fetch-Site same-origin and Sec-Fetch-Mode cors, or an agent credential admitted for software.manage (a bearer, with none of those browser headers). No query, Content-Encoding, Range or Idempotency-Key: the request is idempotent by its own content. An agent's effect is recorded against its credential use. With Content-Type application/json the body names sourceUrl, an HTTPS vendor URL, and optionally packageSha256: the server fetches it (at most five HTTPS redirects, public addresses only, a host name of ASCII letters, digits, dots and hyphens, at least 2 MiB/s on average after 30 seconds). The response may be a flat PKG or a ZIP containing exactly one regular PKG; packageSha256 names the PKG bytes, never the ZIP. A failed fetch returns 422 source-unavailable, stores nothing and appends a revision-refused event (reason source-unavailable, or source-address for a non-public address). At most two imports run at once; another is 429 import-busy. The final URL is recorded as the revision's sourceUrl only for a directly fetched PKG, when it has no query and names the verified version. A PKG from a ZIP uses hosted delivery; archiveSource records the origin and fingerprints of the wrapper separately. DMGs are not supported. Alternatively, a JSON body containing only curatedTitleId checks the reviewed metadata source for the matching item, then imports the reviewed installer only if its signed app version matches. Neither import approves nor promotes a revision. With Content-Type application/octet-stream the body is the flat package, streamed. Authority is checked before any byte is read. The server verifies the archive's table of contents digest, its signature, the certificate chain to the deployment's trust roots as a Developer ID Installer of the item's publisher team, every archived file digest, the installer identifier and the selected app bundle version; only then are the exact bytes stored and recorded. The same bytes return the existing revision with 200; changed bytes are a new revision with 201. A refused package is 422 with a closed reason and stores nothing. An optional Content-Digest (sha-256) must match the received bytes. Appends one mdm.package-catalogue.revision-admitted or revision-refused audit event.

- Agent credential: `software.manage`.
- Parameters:
    - `Content-Digest` (header)
    - `Origin` (header). Must match the configured origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
    - `itemId` (path, required)
- Request body: `application/json`.
- Request body: `application/octet-stream`.
- Responses: 200 The same bytes are already this revision; 201 Admitted; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 Conflict; 422 Package refused, or its vendor URL unavailable; 429 The server is already importing as many vendor URLs as it allows at once; 503 Service Unavailable.

## `POST /api/v1/mdm/package-catalogue/items/{itemId}/revisions/{revisionId}/approval`

Approve a package revision

Requires a credential-backed browser session holding software.manage, the paired session and CSRF cookies, Origin, Sec-Fetch-Site same-origin and Sec-Fetch-Mode cors, or an agent credential admitted for software.manage (a bearer, with none of those browser headers). No query, Content-Encoding, Range or Idempotency-Key: the request is idempotent by its own content. An agent's effect is recorded against its credential use. Names the exact revision and its digest; another digest is 409. Approving an approved revision returns it unchanged. Approval does not change the active revision. Appends mdm.package-catalogue.revision-approved.

- Agent credential: `software.manage`.
- Parameters:
    - `Origin` (header). Must match the configured origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
    - `itemId` (path, required)
    - `revisionId` (path, required)
- Request body: `application/json` with `packageSha256` (required).
- Responses: 200 Approved; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `GET /api/v1/mdm/package-catalogue/items/{itemId}/revisions/{revisionId}/package`

Download a revision's exact package bytes

Requires a browser session holding fleet.read. Serves the stored bytes of the revision after checking them whole against the recorded size and SHA-256, as an attachment with Content-Digest. A missing or damaged object is 503, never other bytes. This is an operator read-back, not a device delivery route.

- Agent credential: `fleet.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
    - `itemId` (path, required)
    - `revisionId` (path, required)
- Responses: 200 Package bytes; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `POST /api/v1/mdm/package-catalogue/items/{itemId}/revisions/{revisionId}/retirement`

Retire a catalogue revision

Requires a credential-backed browser session holding operations.create, the paired session and CSRF cookies, Origin, Sec-Fetch-Site same-origin and Sec-Fetch-Mode cors, or an agent credential admitted for operations.create (a bearer, with none of those browser headers). No query, Content-Encoding, Range or Idempotency-Key: the request is idempotent by its own content. An agent's effect is recorded against its credential use. Confirms the exact digest. Cancels pending installs for this revision and clears the active pointer only if it names this revision. Followers wait for a later explicit promotion; nothing is uninstalled.

- Agent credential: `operations.create`.
- Parameters:
    - `Origin` (header). Must match the configured origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
    - `itemId` (path, required)
    - `revisionId` (path, required)
- Request body: `application/json` with `packageSha256` (required).
- Responses: 200 Retired revision; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `GET /api/v1/mdm/package-catalogue/items/{itemId}/script-steps/{stepId}/output`

Read what a package script printed

Requires fleet.read and scripts.run. Returns what the Mac reported for one step, with values masked on the Mac by name. 404 when the Mac sent no result, or when the output has expired.

- Agent credential: `fleet.read`.
- Parameters:
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
    - `itemId` (path, required)
    - `stepId` (path, required)
- Responses: 200 Script output; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `POST /api/v1/mdm/package-catalogue/items/{itemId}/script-steps/{stepId}/retry`

Allow a failed package script more attempts

Requires a credential-backed browser session holding operations.create, the paired session and CSRF cookies, Origin, Sec-Fetch-Site same-origin and Sec-Fetch-Mode cors, or an agent credential admitted for operations.create (a bearer, with none of those browser headers). No query, Content-Encoding, Range or Idempotency-Key: the request is idempotent by its own content. An agent's effect is recorded against its credential use. Names the exact failed step. It is reset only while it is still the latest failure, its attempts are spent and the Mac is still assigned; otherwise reset is false. A reset appends mdm.package-catalogue.delivery-retried with scriptStepId. Only the script runs again. A package that is already installed is not sent.

- Agent credential: `operations.create`.
- Parameters:
    - `Origin` (header). Must match the configured origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
    - `itemId` (path, required)
    - `stepId` (path, required)
- Request body: `application/json`.
- Responses: 200 Attempts reset; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `POST /api/v1/mdm/package-catalogue/items/{itemId}/scripts`

Attach library scripts to a catalogue item

Requires a credential-backed browser session holding software.manage, the paired session and CSRF cookies, Origin, Sec-Fetch-Site same-origin and Sec-Fetch-Mode cors, or an agent credential admitted for software.manage (a bearer, with none of those browser headers). No query, Content-Encoding, Range or Idempotency-Key: the request is idempotent by its own content. An agent's effect is recorded against its credential use. Also needs fleet-wide scripts.manage (with scripts.run and fleet.read) on the same role assignment. Replaces all three scripts: null detaches one. preInstall runs on a Mac before its package is sent, and the package is sent only after the script exits 0. postInstall runs after inventory shows the wanted version, for packages sent while it was attached. uninstall runs only when someone asks for an uninstall on one Mac. Naming a script approves that exact revision. When the script is revised or archived, nothing is sent until someone approves its new revision or detaches it. Only the command route runs scripts: another route is 409 delivery-route. A revision that is not the latest is 409 script-changed. An archived script, a custom attribute's script, one that does not run as root or one that current rules refuse is 409 script-unavailable. The scripts also run around one-off and self-service installs. While scripts are attached, a route change is 409 scripts-attached, because on the other routes the Mac installs without asking BrewMDM first. A change appends mdm.package-catalogue.scripts-changed. Repeating the current choice appends nothing.

- Agent credential: `software.manage`.
- Parameters:
    - `Origin` (header). Must match the configured origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
    - `itemId` (path, required)
- Request body: `application/json` with `postInstall` (required), `preInstall` (required), `uninstall` (required).
- Responses: 200 Attached scripts; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `GET /api/v1/mdm/package-catalogue/items/{itemId}/self-service-offers`

Read a catalogue item's self-service offers

Requires fleet.read. Live offers first, newest first, at most 50. Pass systemViewEnrolmentId to also read a target preflight. This does not publish or select a fallback. An unknown, retired or non-device enrolment returns 404.

- Agent credential: `fleet.read`.
- Parameters:
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
    - `itemId` (path, required)
    - `systemViewEnrolmentId` (query). Canonical device enrolment UUID. Adds systemViewReadiness to the response.
- Responses: 200 Offers; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `POST /api/v1/mdm/package-catalogue/items/{itemId}/self-service-offers`

Offer a catalogue item in self-service

Requires a browser session holding operations.create (the same authority as assigning it) or an agent credential admitted for operations.create. Offers the item to one device group, fixed to an approved revision or following approved releases, with or without administrative approval. An offer without approval must be fixed (400 otherwise). It is a standing choice: it stays live when the person or the agent credential that made it loses access, until it is withdrawn. Macs in the group whose enrolment can take a catalogue delivery list it; nothing is installed until a Mac asks. A Mac a standing assignment of the item covers is offered nothing: the assignment is its one delivery owner. One delivery route owns each item: a companion offer needs the route command and a System View offer needs declaration, otherwise 409 with error delivery-route. The item's scripts run around the install. A request from a Mac that cannot run them is refused. For a System View offer, a Mac below the macOS minimum that the package names is 409 with error os-below-minimum, and one whose macOS version is not known is 409 with error os-inventory-unavailable. A companion offer is still made for such a Mac, which cannot request it until it reports a new enough version. The same live offer for the group returns it with 200; a different live offer for the group, or an unapproved revision, is 409. An item already holding 100 live offers is 409 with error assignment-limit. Appends mdm.self-service.offer-set.

- Agent credential: `operations.create`.
- Parameters:
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
    - `itemId` (path, required)
- Request body: `application/json` with `approval` (required), `groupId` (required), `versionPolicy` (required), `refreshSystemView`, `revisionId`, `systemViewEnrolmentId`.
- Responses: 200 The same offer already exists; 201 Offered; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `POST /api/v1/mdm/package-catalogue/items/{itemId}/self-service-offers/{offerId}/withdrawal`

Withdraw a self-service offer

Requires a browser session holding operations.create or an agent credential admitted for operations.create. Records the one withdrawal; withdrawing a withdrawn offer returns it unchanged. Macs stop listing the item and an undecided request under it can no longer be approved. It neither uninstalls nor recalls a delivery already queued. Appends mdm.self-service.offer-withdrawn.

- Agent credential: `operations.create`.
- Parameters:
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
    - `itemId` (path, required)
    - `offerId` (path, required)
- Request body: `application/json`.
- Responses: 200 Withdrawn; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `POST /api/v1/mdm/package-catalogue/items/{itemId}/uninstall`

Uninstall a catalogue item from one Mac

Requires a credential-backed browser session holding software.manage, the paired session and CSRF cookies, Origin, Sec-Fetch-Site same-origin and Sec-Fetch-Mode cors, or an agent credential admitted for software.manage (a bearer, with none of those browser headers). No query, Content-Encoding, Range or Idempotency-Key: the request is idempotent by its own content. An agent's effect is recorded against its credential use. Runs the item's approved uninstall script on the Mac as root, once. Nothing else uninstalls: withdrawing an assignment or an offer, or retiring the item, leaves the app in place. The script exiting 0 is not proof; the uninstall is done when later inventory does not list the app. Follow it at mac-requests. While an uninstall is open on the Mac, asking again returns it. An item with no uninstall script is 409 uninstall-script-missing, and a Mac that an assignment of the item covers is 409 assigned. A script that needs approval again is 409 script-approval-needed and a Mac that cannot run scripts is 409 script-agent-needed. An open install on the Mac is 409. Appends managed-script.run-requested.

- Agent credential: `software.manage`.
- Parameters:
    - `Origin` (header). Must match the configured origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
    - `itemId` (path, required)
- Request body: `application/json` with `enrolmentId` (required).
- Responses: 202 Asked; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.
