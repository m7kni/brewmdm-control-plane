---
kind: reference
reader: integrator
---

# API: mdm-layer-assignments

Generated from the served OpenAPI document. See the [API reference](index.md) for authentication.

## `GET /api/v1/mdm/layer-assignments`

Page the standing group profile assignments

- Agent credential: `operations.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
    - `assignmentId` (query). Return only this active assignment, if visible. Cannot be combined with cursor.
    - `cursor` (query)
- Responses: 200 Page the standing group profile assignments; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `POST /api/v1/mdm/layer-assignments`

Create a layer assignment

A rawBase64 claim for a recognised settings-form profile or an unmodified benchmark shipped by BrewMDM uses operations.create, subject to the assignment's target and profile edit checks. A rawBase64 claim for a custom profile requires a fleet-wide Owner or Admin holding operations.create and software.manage (never a delegated custom role). The same custom-profile authority is required if the latest stored profile under the settings-form profile's identifier is custom. A claim that names a stored profile does not import a file. An explicit all-devices profile selector reaches eligible current and future device enrolments, optionally limited to macOS or iOS (including iPadOS). An iOS selector can exclude existing device groups whose current members do not receive this assignment. Device overrides still take precedence. It is not a cohort. For a group selector, claim.libraryProfileId pins exactly one existing library revision by its profile UUID. The group must be static and have a layer priority. This form needs operations.create and fleet.read, takes no other claim fields, and never follows newer library revisions. An exact retry with the same Idempotency-Key returns the original receipt. A standing all-devices library reference has its existing follow-up behaviour. With authoringKind native-declaration, a declarationId assigns a saved native declaration to eligible device enrolments, optionally limited to macOS, iOS (including iPadOS), tvOS, watchOS or visionOS, less the current members of excluded groups. It does not include User Enrollment. It follows the declaration's current revision, and device and group assignments of the same declaration take precedence. Each enrolment receives it at its next manifest evaluation, at the latest within the next maintenance sweep, which also tells the device to synchronise. Retract it with a revision of state retracted; it accepts no other revision.

- Agent credential: `operations.create`.
- Parameters:
    - `Idempotency-Key` (header, required)
    - `Origin` (header)
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
- Request body: `application/json` with `authoringKind` (required), `claim` (required), `displayName` (required), `selector` (required).
- Responses: 201 Create a layer assignment; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 Conflict (invalid-state). An existing group without a layer priority returns cause group-priority-unset. A raw opaque claim for a device or group can return cause profile-uuid-reused if a target has already materialised the same UUID with different bytes; 422 Unprocessable Entity; 429 Too Many Requests; 503 Service Unavailable.

## `POST /api/v1/mdm/layer-assignments/group-preview`

Preview a stored profile revision for a static group

Count currently eligible Macs, iPhones and iPads, ineligible enrolments and members without a verified MDM link. This requires operations.create, fleet.read and device-groups.read. The preview makes no assignment. Group priority, individual settings and later membership changes can affect delivery.

- Agent credential: `operations.create`.
- Parameters:
    - `Idempotency-Key` (header, required)
    - `Origin` (header)
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
- Request body: `application/json` with `groupId` (required), `libraryProfileId` (required).
- Responses: 200 Preview a stored profile revision for a static group; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 Conflict; 422 Unprocessable Entity; 429 Too Many Requests; 503 Service Unavailable.

## `POST /api/v1/mdm/layer-assignments/mobile-preview`

Preview eligible iPhone and iPad targets

Read-only. Requires operations.create and fleet.read, plus device-groups.read if exclusions are supplied. Eligible is the current eligible count after exclusions; excluded counts otherwise eligible enrolments in a selected group. Both are targeting evidence, not a frozen publication, precedence check or proof of delivery.

- Agent credential: `operations.create`.
- Parameters:
    - `Idempotency-Key` (header, required)
    - `Origin` (header)
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
- Request body: `application/json` with `libraryProfileId` (required), `excludeGroupIds`.
- Responses: 200 Preview eligible iPhone and iPad targets; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 Conflict; 422 Unprocessable Entity; 429 Too Many Requests; 503 Service Unavailable.

## `GET /api/v1/mdm/layer-assignments/{assignmentId}`

Read a layer assignment

- Agent credential: `operations.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
    - `assignmentId` (path, required)
- Responses: 200 Read a layer assignment; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `GET /api/v1/mdm/layer-assignments/{assignmentId}/members`

Page the current and removed members of a group layer assignment with their latest delivery state

- Agent credential: `operations.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
    - `assignmentId` (path, required)
    - `cursor` (query)
- Responses: 200 Page the current and removed members of a group layer assignment with their latest delivery state; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `POST /api/v1/mdm/layer-assignments/{assignmentId}/revisions`

Revise a layer assignment

Revise an ordinary layer assignment. A rawBase64 claim for a recognised settings-form profile or an unmodified benchmark shipped by BrewMDM uses operations.create, subject to the assignment's target and profile edit checks. A rawBase64 claim for a custom profile requires a fleet-wide Owner or Admin holding operations.create and software.manage (never a delegated custom role). The same custom-profile authority is required if the latest stored profile under the settings-form profile's identifier is custom. A native-declaration all-devices assignment accepts only state retracted. A group-published layer cannot be revised directly: a 409 directs the caller to the owning publication. A raw opaque claim for a device or group can return 409 with cause profile-uuid-reused if a target has already materialised the same UUID with different bytes. A libraryProfileId re-pins a standing all-devices selector to another immutable library revision and needs fleet.read; it replaces all other claim fields. On that selector the pin is a floor: the selector also serves later revisions of the file, so pinning an earlier revision does not roll back. To roll back, upload a new revision. An individual group library assignment takes two checked revisions, each with expectedRevision from the assignment read. To move it to another library revision in place, send only claim.libraryProfileId and expectedRevision. The assignment keeps its UUID, the group must still be static, and the new pin is exact: it never follows newer library revisions. To retract it, send only state retracted and expectedRevision. The same checked retraction also works for other active, ordinary group profile claims. The server checks the current revision inside the write transaction. An exact retry with the same Idempotency-Key returns the original receipt; a stale new request returns 409 with cause stale-assignment-revision. A group library claim without expectedRevision is refused, and so is a new pin on a retracted assignment. Neither revision deletes the group, a library revision or a sibling assignment.

- Agent credential: `operations.create`.
- Parameters:
    - `Idempotency-Key` (header, required)
    - `Origin` (header)
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
    - `assignmentId` (path, required)
- Request body: `application/json` with `claim`, `expectedRevision`, `state`.
- Responses: 202 Revise a layer assignment; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 State conflict, or an assignment owned by Git, which contains exactly error, resourceKey and sourceRevision until its ownership is suspended. State conflicts include stale-assignment-revision when a checked retraction or library pin no longer matches the current revision, and profile-uuid-reused when a current group member has already materialised the new library revision's profile UUID with different bytes; 422 Unprocessable Entity; 429 Too Many Requests; 503 Service Unavailable.
