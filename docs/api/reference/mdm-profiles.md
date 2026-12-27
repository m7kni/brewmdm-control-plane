---
kind: reference
reader: integrator
---

# API: mdm-profiles

Generated from the served OpenAPI document. See the [API reference](index.md) for authentication.

## `POST /api/v1/mdm/profiles`

Import a raw configuration profile or upload it to an enrolment

Browser uploads require fresh operations.create authority. An Owner or Admin with recent identity-provider confirmation may use this raw upload route. A custom profile also requires a fleet-wide Owner or Admin holding operations.create and software.manage (never a delegated custom role). A profile is custom unless it holds exactly one payload of a type in Apple's schema, other than com.apple.ManagedClient.preferences, and no profile keys beyond PayloadContent, PayloadDisplayName, PayloadIdentifier, PayloadScope, PayloadType, PayloadUUID and PayloadVersion. An upload without enrolmentId, one with interactive presentation and one that replaces a custom profile require it whatever they hold. Without enrolmentId, an upload by a browser or an Owner- or Admin-issued agent credential stores a new unassigned profile for later group assignment. Omitting the target does not queue delivery or replace an existing profile. Target-specific validation happens when evaluating an assignment. With enrolmentId, an agent credential uploads and replaces profiles under the same rules as its issuer. FileVault escrow and FileVault enablement payloads can't be uploaded as raw profiles. Refusal occurs before storage and before idempotency replay. A payload type or key the generated Apple schema marks supervised-only is refused with 400 and named in payloadType, and in parameter when the key path is short and made of safe characters, when the target is explicitly unsupervised (requires-supervision) or its supervision is unknown (requires-known-supervision). A key or payload type the target's platform does not offer (unavailable-on-platform), that its OS version removed (removed-at-os, with replacement when the generated metadata names one) or that Apple's schema does not define (unknown-key) is refused with 400 and named in payloadType, and in parameter when the key path is short and made of safe characters (otherwise parameter is omitted, never truncated). PayloadEnabled, which vendor profiles often carry, is accepted when it is true. Any other value is refused with 400 (payload-enabled-not-true), because Apple documents no effect for it. A profile that carries App Auto-Patch or other patcher preferences is refused with 400 (reserved-patcher-domain). Use the App Auto-Patch settings instead.

- Agent credential: `operations.create`.
- Parameters:
    - `Idempotency-Key` (header, required)
    - `Origin` (header). Required for browser sessions (omit for an agent credential).
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`. Required for browser sessions (omit for an agent credential).
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`. Required for browser sessions (omit for an agent credential).
    - `X-CSRF-Token` (header). Required for browser sessions (omit for an agent credential).
- Request body: `application/json` with `profile` (required), `enrolmentId`, `presentation`, `visibleName`.
- Responses: 201 Profile saved to the library without any assignment; 202 Profile queued for evaluation or delivery. A layer receipt is not a decision to deliver; 400 Invalid profile, reserved compiled PPPC identifier, refused raw FileVault payload, a payload or key that requires supervision the target does not have, or a payload or key the target platform, its OS version or the generated Apple schema does not offer; 401 Unauthorized; 403 Forbidden; 409 Conflict. A library import cannot reuse an existing profile identifier or reuse its request key with different bytes. A targeted opaque profile cannot reuse a materialised profile UUID with different bytes (cause profile-uuid-reused). An identical device PPPC claim under another assignment is not stored and returns duplicate-layer-claim with the setting key and existing claimant; 429 Too Many Requests; 503 Dependency unavailable.

## `GET /api/v1/mdm/profiles/enrolments/{enrolmentId}`

List profile deliveries for an enrolment

Requires operations.read. Match a layer upload by layerAssignmentId and layerRevision. evaluation_withheld means the latest layer evaluation considered that revision but a conflict blocked it; layerConflict names the first blocking key and its claimants. evaluation_selected means the accepted layer generation contains the revision, not that the device applied it. evaluation_pending does not establish selection or delivery. Rejected means the compiler refused the exact current revision for this device without replacing the accepted generation. rejectionReason distinguishes UUID reuse, failed target validation and potential overlap with an interactive offer. The list includes rejected standing profile revisions as well as device-scoped assignments. Mutation receipts still report evaluation_pending.

- Agent credential: `operations.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
    - `enrolmentId` (path, required)
- Responses: 200 Profile deliveries; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `GET /api/v1/mdm/profiles/enrolments/{enrolmentId}/assignments/{assignmentId}/revisions/{revision}/profiles/{profileId}/mobileconfig`

Download a delivered configuration profile assignment revision

Requires operations.read and device-secrets.reveal in the enrolment scope. An agent also needs agent:device-secrets. Returns the exact unsigned profile verified against a sent InstallProfile command or an authenticated declarative profile fetch for the requested assignment revision. Declarative fetches must belong to the enrolment's current authentication generation. Personalised bytes are available only for retained send attempts. Successful access is audited.

- Agent credential: `operations.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
    - `assignmentId` (path, required)
    - `enrolmentId` (path, required)
    - `profileId` (path, required)
    - `revision` (path, required)
- Responses: 200 Exact dispatched or fetched profile bytes; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 404 The assignment revision is unavailable; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `GET /api/v1/mdm/profiles/enrolments/{enrolmentId}/deliveries/{deliveryId}/mobileconfig`

Download an eligible delivered configuration profile

Requires operations.read. Returns exact unsigned bytes proved by a recorded InstallProfile dispatch or an authenticated declarative profile fetch in the enrolment's current authentication generation. A declarative reference is not a fetch, and a fetch does not prove installation. Within the target device scope, admins with device-secrets.reveal can also download profiles containing credentials and personalised bytes retained for the current send attempt. Agent credentials need agent:device-secrets for this access. Unavailable bytes return 404, never a redacted or reconstructed copy. Successful access is audited against the stored profile revision and delivery.

- Agent credential: `operations.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
    - `deliveryId` (path, required)
    - `enrolmentId` (path, required)
- Responses: 200 Exact dispatched or fetched profile bytes; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 404 The delivery is not available to download; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `GET /api/v1/mdm/profiles/enrolments/{enrolmentId}/delivery-actions`

Read current profile delivery actions with recorded device refusals

Requires operations.read. A refusal remains visible after retry and is not current installation evidence.

- Agent credential: `operations.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
    - `enrolmentId` (path, required)
- Responses: 200 Profile delivery issues; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `POST /api/v1/mdm/profiles/enrolments/{enrolmentId}/delivery-actions/{actionId}/retry`

Request a retry of one failed or parked profile delivery action

Requires fresh operations.create. The command UUID must match the current failed attempt. A retry resets the refusal budget without changing the assignment or removing previous evidence.

- Agent credential: `operations.create`.
- Parameters:
    - `Origin` (header)
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
    - `actionId` (path, required)
    - `enrolmentId` (path, required)
- Request body: `application/json` with `failedCommandUuid` (required).
- Responses: 202 Retry requested. The delivery worker will recheck the current assignment before sending another command; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `POST /api/v1/mdm/profiles/library/{profileId}/form-revisions`

Save a server-rendered settings-form revision or local copy of a library profile

Requires operations.create. Validates and renders settings on the server with no raw file input. When copy is false, a limited caller may edit only when at least one current assignment exists and every current and proposed assignment targets a named group covered by a complete role assignment; shared, unassigned and fleet-wide items require fleet-wide operations.create. When copy is true, creates a distinct identifier and authorised group assignments together while preserving the original and all import restrictions.

- Agent credential: `operations.create`.
- Parameters:
    - `Idempotency-Key` (header, required)
    - `Origin` (header). Required for browser sessions (omit for an agent credential).
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`. Required for browser sessions (omit for an agent credential).
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`. Required for browser sessions (omit for an agent credential).
    - `X-CSRF-Token` (header). Required for browser sessions (omit for an agent credential).
    - `profileId` (path, required)
- Request body: `application/json` with `copy` (required), `expectedRevision` (required), `groupIds` (required), `reinstall` (required), `settings` (required).
- Responses: 201 Form revision or local copy stored; 400 Invalid request or settings; 401 Unauthorized; 403 Forbidden; 404 Profile not found or not visible; 409 Conflict: stale expectedRevision, archived profile, identical content, missing group layer priority or a Git-owned assignment. A code-owned response identifies the resource key and source revision; 429 Too Many Requests; 503 Dependency unavailable.

## `POST /api/v1/mdm/profiles/library/{profileId}/revisions`

Replace a library profile with a new file

Requires a fleet-wide Owner or Admin browser session holding operations.create and software.manage (never a delegated custom role) or an Owner- or Admin-issued agent credential. profileId is any stored revision of the library profile. The file must keep the profile's PayloadIdentifier and differ from the current revision, and its PayloadUUID must not reuse an earlier revision's with different bytes (cause profile-uuid-reused). No target is chosen and nothing is delivered by this call. The response lists the assignments that still serve an earlier revision; the reinstall choice is recorded on the revision, so a later publication of a listed workload follows it.

- Agent credential: `operations.create`.
- Parameters:
    - `Idempotency-Key` (header, required)
    - `Origin` (header). Required for browser sessions (omit for an agent credential).
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`. Required for browser sessions (omit for an agent credential).
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`. Required for browser sessions (omit for an agent credential).
    - `X-CSRF-Token` (header). Required for browser sessions (omit for an agent credential).
    - `profileId` (path, required)
- Request body: `application/json` with `expectedRevision` (required), `profile` (required), `reinstall` (required).
- Responses: 201 New revision stored. A replay with the same key and file returns the same revision; 400 Invalid request or profile, including a different PayloadIdentifier; 401 Unauthorized; 403 Forbidden; 404 profileId is not a library profile revision; 409 Conflict: a stale expectedRevision, an archived profile, a file identical to the current revision, a reused PayloadUUID (cause profile-uuid-reused), or the request key reused with a different file; 429 Too Many Requests; 503 Dependency unavailable.

## `POST /api/v1/mdm/profiles/removals`

Queue removal of a configuration profile

Removing a BrewMDM-assigned profile requires operations.create authority. Removing an ordinary unassigned profile requires native Owner or Admin authority; neither needs step-up. This route refuses the exact BrewMDM management profile identifier. Use RemoveManagement on the enrolment's remote-operations route to remove the management profile. Authority is revalidated inside the write transaction. The target must allow installation/removal. A direct removal queues a command; an ordinary layer retraction is recorded for evaluation, with no command queued yet. A group-published layer cannot be retracted directly: a 409 directs the caller to the owning publication. Device completion is reported on the MDM command channel.

- Agent credential: `operations.create`.
- Parameters:
    - `Idempotency-Key` (header, required)
    - `Origin` (header)
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
- Request body: `application/json` with `enrolmentId` (required), `payloadIdentifier` (required).
- Responses: 202 Removal queued; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 409 Target unavailable or idempotency conflict; 429 Too Many Requests; 503 Dependency unavailable.

## `POST /api/v1/mdm/profiles/restore/{enrolmentId}`

Restore an uploaded profile from a fleet export to an enrolment

Requires operations.create covering the destination enrolment when both the restored profile and any latest stored revision under its identifier pass FromSettingsForm; otherwise requires a fleet-wide Owner or Admin session holding operations.create and software.manage (never a delegated custom role) or a full-access Owner or Admin agent credential. Send one exported MDMProfile resource file, not the fleet root or transport envelope. The path enrolment is the destination; the resource's source enrolments and groups are references only and are never applied. The profile passes the same validation as an ordinary upload. Restore is create-only. A 202 reports evaluation_pending, not installation: read the enrolment's profile list for its evaluation.

- Agent credential: `operations.create`.
- Parameters:
    - `Idempotency-Key` (header, required)
    - `Origin` (header). Required for browser sessions (omit for an agent credential).
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`. Required for browser sessions (omit for an agent credential).
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`. Required for browser sessions (omit for an agent credential).
    - `X-CSRF-Token` (header). Required for browser sessions (omit for an agent credential).
    - `enrolmentId` (path, required)
- Request body: `application/json` with `apiVersion` (required), `desiredState` (required), `key` (required), `kind` (required), `spec` (required).
- Responses: 202 Profile queued for evaluation or delivery. A layer receipt is not a decision to deliver; 400 Invalid profile, reserved compiled PPPC identifier, refused raw FileVault payload, a payload or key that requires supervision the target does not have, or a payload or key the target platform, its OS version or the generated Apple schema does not offer; 401 Unauthorized; 403 Forbidden; 409 Conflict. The destination already has this profile's assignment identity, current or retracted, so restore does not replace it; or the exported profile has masked values (cause profile-backup-masked). Enter the masked values in the profile and upload it with the ordinary upload route; 429 Too Many Requests; 503 Dependency unavailable.

## `GET /api/v1/mdm/profiles/revisions/{profileId}/mobileconfig`

Download an exact saved configuration profile revision

Requires operations.read. Returns the original unsigned bytes for the profile revision shown in the configuration library, not a device delivery. Ineligible or unavailable bytes return 404. Successful access is audited against the stored revision. The enrolment profile signer does not sign configuration profile downloads.

- Agent credential: `operations.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
    - `profileId` (path, required)
- Responses: 200 Exact saved authoring bytes; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 404 The saved revision is not available to download; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.
