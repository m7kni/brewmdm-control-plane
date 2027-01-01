---
kind: reference
reader: integrator
---

# API: mdm-declarations

Generated from the served OpenAPI document. See the [API reference](index.md) for authentication.

## `GET /api/v1/mdm/declarations`

Read configured declarations and per-enrolment delivery evidence

Requires the existing fleet.read capability (owner, admin, operator and auditor). The optional canonical declarationId restricts the bounded read to one declaration. Assignment, the last payload response in the current authentication generation and the declaration-specific device observation are independent; none substitutes for another. The installation database is the isolation boundary; no tenant selector is accepted. Payloads, assets and credentials are not returned.

- Agent credential: `fleet.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
    - `declarationId` (query)
- Responses: 200 Bounded configured intent; partial means truncation or a missing current revision, not successful device application; 400 Invalid request; 401 Unauthenticated; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Unavailable; no empty collection is substituted.

## `POST /api/v1/mdm/declarations`

Save an immutable MDM declaration revision

Requires a credential-backed OperationsCreate browser session. A declaration that can carry an administrator's own code also requires an Owner or Admin holding fleet-wide operations.create and software.manage (never a delegated custom role): com.apple.configuration.services.background-tasks, com.apple.asset.data, com.apple.configuration.package, and com.apple.configuration.app.managed when it names a ManifestURL. Assignments are additive, with at most 64 supplied plus persisted targets in the union. A create needs a target; an edit may supply an empty array only with an existing assignment. Immutable declaration identity must match on edits, and a duplicate revision or identifier conflicts. Outer JSON member order/whitespace and target-array order do not change request identity; changing whitespace, member order or numeric spelling within the decoded payload under the same key conflicts. Use the dedicated sync request with a new key for an explicit device sync. Browser authentication, including every replay, requires a credential-backed OperationsCreate session (Owner, Admin or Operator under the current capability matrix), the paired session/CSRF cookies and X-CSRF-Token. Requests have no query string or Content-Encoding header. A key belongs to the actor across all four routes and survives session refresh; reuse with a different operation, target or request is a 409. Success receipts do not expire, replay returns the original status/body without new effects or audit, and failed transactions leave the key retryable. Deadline continuity persists per enrolment and normalized OS version through full withdrawal and retarget until that enrolment ends. A new enrolment identity starts fresh. Distinct-build supplemental additions remain allowed while earlier enforcements stay live. Later deadlines require exact inline Owner/Admin acknowledgements; deferral-day increases do not. Approval-bearing requests are single-use and return 409 on replay, unlike ordinary durable receipt replay. A declaration whose stored display name the display name rule now refuses answers 409 with cause display-name-needs-repair until it is renamed or cleared. For com.apple.asset.data only, reference an already-public, non-secret file without uploading it. The inner payload contains only Authentication (Type set to None) and Reference (DataURL, ContentType, positive integer Size in bytes and lowercase hexadecimal Hash-SHA-256). The URL must use HTTPS with a separate DNS hostname from the private asset listener and no user info, query or fragment. BrewMDM neither fetches nor hosts the file. A revision cannot change an asset's delivery mode. A save of a declaration whose stored revision holds protected relay headers says in protectedValues what becomes of each one, or is refused naming the first it passes over. A save that supplies or keeps a protected value requires an Owner or Admin, or their agent credential, and assigns the revision to its retained and new targets. The existing total body cap includes protectedValues. Each enrolment may receive at most one com.apple.configuration.softwareupdate.settings declaration across native and cohort assignments. Save (including revisions adding targets) and Assign refuse a different settings declaration identity with 409 invalid-state, without changing revisions or assignments. Re-attaching the same settings identity is idempotent. One settings declaration may coexist with valid enforcement declarations; Notifications, Deferrals (including increased deferral days) and AutomaticActions do not independently cause a conflict.

- Agent credential: `operations.create`.
- Parameters:
    - `Idempotency-Key` (header, required). Exactly one visible ASCII key with no commas or spaces; replays the exact durable response for this actor and request.
    - `Origin` (header). Must equal the configured canonical HTTPS console origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
- Request body: `application/json` with `class` (required), `enrolmentIds` (required), `identifier` (required), `payload` (required), `type` (required), `asset`, `deadlineAcknowledgements`, `declarationId`, `displayName`, `protectedValues`.
- Responses: 200 Accepted; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 409 State conflict, including a different softwareupdate.settings declaration already assigned to any affected enrolment (native or cohort). No revision or assignment is committed on refusal; 429 Too Many Requests; 503 Dependency unavailable.

## `POST /api/v1/mdm/declarations/assignments`

Assign an MDM declaration

Requires OperationsCreate authority. Assigning a protected relay also requires an Owner or Admin or their agent credential. The target is validated and its persisted manifest/token is recomputed in the same transaction; replay returns the durable response without a second effect. Browser authentication, including every replay, requires a credential-backed OperationsCreate session (Owner, Admin or Operator under the current capability matrix), the paired session/CSRF cookies and X-CSRF-Token. Requests have no query string or Content-Encoding header. A key belongs to the actor across all four routes and survives session refresh; reuse with a different operation, target or request is a 409. Success receipts do not expire, replay returns the original status/body without new effects or audit, and failed transactions leave the key retryable. Deadline continuity persists per enrolment and normalized OS version through full withdrawal and retarget until that enrolment ends. A new enrolment identity starts fresh. Distinct-build supplemental additions remain allowed while earlier enforcements stay live. Later deadlines require exact inline Owner/Admin acknowledgements; deferral-day increases do not. Approval-bearing requests are single-use and return 409 on replay, unlike ordinary durable receipt replay. Each enrolment may receive at most one com.apple.configuration.softwareupdate.settings declaration across native and cohort assignments. Save (including revisions adding targets) and Assign refuse a different settings declaration identity with 409 invalid-state, without changing revisions or assignments. Re-attaching the same settings identity is idempotent. One settings declaration may coexist with valid enforcement declarations; Notifications, Deferrals (including increased deferral days) and AutomaticActions do not independently cause a conflict.

- Agent credential: `operations.create`.
- Parameters:
    - `Idempotency-Key` (header, required). Exactly one visible ASCII key with no commas or spaces; replays the exact durable response for this actor and request.
    - `Origin` (header). Must equal the configured canonical HTTPS console origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
- Request body: `application/json` with `declarationId` (required), `enrolmentId` (required), `deadlineAcknowledgements`.
- Responses: 200 Accepted; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 409 State conflict, including a different softwareupdate.settings declaration already assigned to any affected enrolment (native or cohort). No revision or assignment is committed on refusal; 429 Too Many Requests; 503 Dependency unavailable.

## `POST /api/v1/mdm/declarations/unassignments`

Unassign an MDM declaration

Requires OperationsCreate authority. Removing the final assignment leaves an enabled channel with an empty manifest; replay returns the durable response without a second effect. An assignment owned by a cohort (assignments[].ownership is cohort on the declarations read) is refused with 409 invalid-state and cause cohort-owned-assignment, changing nothing; only the cohort's own withdrawal removes it. An assignment owned by a fleet-wide layer assignment (ownership all-devices) is refused the same way with cause standing-owned-assignment. A direct assignment of a declaration a fleet-wide assignment already delivers to the enrolment takes that row over. Browser authentication, including every replay, requires a credential-backed OperationsCreate session (Owner, Admin or Operator under the current capability matrix), the paired session/CSRF cookies and X-CSRF-Token. Requests have no query string or Content-Encoding header. A key belongs to the actor across all four routes and survives session refresh; reuse with a different operation, target or request is a 409. Success receipts do not expire, replay returns the original status/body without new effects or audit, and failed transactions leave the key retryable. Deadline continuity persists per enrolment and normalized OS version through full withdrawal and retarget until that enrolment ends. A new enrolment identity starts fresh. Distinct-build supplemental additions remain allowed while earlier enforcements stay live. Later deadlines require exact inline Owner/Admin acknowledgements; deferral-day increases do not. Approval-bearing requests are single-use and return 409 on replay, unlike ordinary durable receipt replay.

- Agent credential: `operations.create`.
- Parameters:
    - `Idempotency-Key` (header, required). Exactly one visible ASCII key with no commas or spaces; replays the exact durable response for this actor and request.
    - `Origin` (header). Must equal the configured canonical HTTPS console origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
- Request body: `application/json` with `declarationId` (required), `enrolmentId` (required), `deadlineAcknowledgements`.
- Responses: 200 Accepted; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Dependency unavailable.

## `POST /api/v1/mdm/declarations/upload`

Upload the file of an MDM asset declaration

Saves a file-backed, MDM-authenticated asset declaration with its file sent as raw bytes, for files larger than the JSON save can carry. Send multipart/form-data with exactly two parts in this order: declaration, the save JSON (class asset, without asset, protectedValues or deadlineAcknowledgements), then file, with a filename and a Content-Type that is the asset's media type. Without declarationId it creates the asset and needs a target; with declarationId it replaces the file under the same identifier with a new revision, and earlier revisions keep their bytes, so a device holding the earlier Reference can still fetch it. Credential files are sealed at rest and their Reference omits size and digest. Limits depend on the content, from api/admin-api-limits.v1.json: a credential, or a com.apple.asset.data file of a JSON, property list, XML or text media type, is at most 1048576 bytes (declarationAssetBytes); any other com.apple.asset.data file, such as a service or background-task archive, is at most 67108864 bytes (declarationArchiveAssetBytes). Inline assets and explicitly public data references take no file. The request is authorised for operations.create before its body is read. A com.apple.asset.data file also requires an Owner or Admin holding fleet-wide operations.create and software.manage (never a delegated custom role), checked before anything is stored. The whole multipart body is also capped at declarationArchiveAssetBytes plus the browser authentication outer ingress budget for metadata and framing. Browser authentication, including every replay, requires a credential-backed OperationsCreate session (Owner, Admin or Operator under the current capability matrix), the paired session/CSRF cookies and X-CSRF-Token. Requests have no query string or Content-Encoding header. A key belongs to the actor across all four routes and survives session refresh; reuse with a different operation, target or request is a 409. Success receipts do not expire, replay returns the original status/body without new effects or audit, and failed transactions leave the key retryable.

- Agent credential: `operations.create`.
- Parameters:
    - `Idempotency-Key` (header, required). Exactly one visible ASCII key with no commas or spaces; replays the exact durable response for this actor and request.
    - `Origin` (header). Must equal the configured canonical HTTPS console origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
- Request body: `multipart/form-data` with `declaration` (required), `file` (required).
- Responses: 200 Accepted; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Dependency unavailable.

## `GET /api/v1/mdm/declarations/{declarationId}/assignments`

Page the enrolments one declaration is assigned to

Requires the existing fleet.read capability (owner, admin, operator and auditor), reauthorized in the page transaction. Every assignment of the declaration is listed, direct and cohort-owned, in ascending enrolment UUID order, pageItems at a time. A declaration with no assignments returns an empty page; an unknown declaration is a 404. The single optional cursor is the last returned canonical lowercase enrolment UUID, which is nextCursor; a null nextCursor is the last page. Unknown or duplicate query members, a malformed cursor, a body, Content-Type or Idempotency-Key are a 400. The read is value-free: no payload, asset, credential, device name or channel report. No cross-page snapshot under concurrent assignment changes. The serialized page is bounded by responseBytes.

- Agent credential: `fleet.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
    - `cursor` (query)
    - `declarationId` (path, required)
- Responses: 200 One page of assignments; no-store; 400 Invalid request; 401 Unauthenticated; 403 Forbidden; 404 Unknown declaration; 409 Conflict; 429 Too Many Requests; 503 Unavailable or response bound exceeded; no empty page is substituted.

## `PUT /api/v1/mdm/declarations/{declarationId}/display-name`

Rename an MDM declaration without a new revision

Changes or clears the display name of one operator-authored declaration in place. No revision is created, no revision or revision author changes, and nothing is sent to a device: the name is console text. A non-empty displayName sets the name and an empty one clears it; a request that would leave the stored name as it is succeeds without a change or an audit event, and a missing displayName is a 400 that changes nothing. Requires a credential-backed OperationsCreate browser session (no passkey step-up; Owner, Admin or Operator under the current capability matrix), the paired session/CSRF cookies and X-CSRF-Token. The route replaces state, so it rejects an Idempotency-Key. Requests have no query string or Content-Encoding header. A real change writes one value-free mdm.declaration.renamed audit event naming the actor and the declaration, never the name. An unknown declaration is a 409 and one not authored through the operator route is a 400; both leave the name unchanged.

- Agent credential: `operations.create`.
- Parameters:
    - `Origin` (header). Must equal the configured canonical HTTPS console origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
    - `declarationId` (path, required). Canonical non-zero UUID text.
- Request body: `application/json` with `displayName` (required).
- Responses: 200 Accepted; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Dependency unavailable.

## `GET /api/v1/mdm/declarations/{declarationId}/document`

Reopen the current operator document of an editable declaration

Requires fresh native Owner or Admin authority re-resolved and locked in the same transaction as the current revision read; fleet.read and operations.create alone are insufficient. Only the fourteen admitted productivity/privacy configuration types, package configurations, management properties, organisation information, and supported file-backed data and credential assets or explicitly public data references, with operator origin and no cohort-owned assignment, are admitted. A package, properties or organisation information payload holding a member the masking list hides is refused whole. For a private asset the payload projects only MDM authentication, the base media type and any supported keychain accessibility setting. No private locator, file bytes, credential value, size or digest is returned. Public data references retain their public URL and integrity metadata without a fetch. Screen-sharing credential references remain identifiers. No revision selector, query, body, Content-Type or Idempotency-Key is accepted. The broad collection remains payload-free.

- Agent credential: `operations.create`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
    - `declarationId` (path, required)
- Responses: 200 Current document or asset edit metadata; no-store; 400 Invalid request; 401 Unauthenticated; 403 Fresh native Owner or Admin authority required; 404 No admitted current operator document. A known blocked document can identify its edit restriction by reason; 409 Conflict; 429 Too Many Requests; 503 Unavailable.
