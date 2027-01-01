---
kind: reference
reader: integrator
---

# API: mdm

Generated from the served OpenAPI document. See the [API reference](index.md) for authentication.

## `POST /api/v1/mdm/ade-device-sync`

Sync device assignments for the configured ADE server

A browser call requires a live Owner or Admin session, same-origin Fetch Metadata and matching CSRF cookie/header. When bearer authentication is advertised, a full-access agent credential acts as its live issuer and sends no browser headers or cookies. Accepts only an empty JSON object; no query or Idempotency-Key. An admitted request is audited before calling the provider and starts the cooldown for this server, even if the sync fails. Agent admissions link the audit to the exact credential use. A 204 means the device observations and checkpoint committed together. This does not commission or renew a token.

- Agent credential: any Owner or Admin credential.
- Parameters:
    - `Origin` (header). Must match the configured origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
- Request body: `application/json`.
- Responses: 204 Device observations and checkpoint committed; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 This server's manual sync is cooling down; no provider call was made; 503 Credential, provider or storage unavailable.

## `GET /api/v1/mdm/ade-devices`

List ADE observations with independent enrollment lineage

FleetRead reauthorized with projection in one read-only repeatable-read snapshot. DB-clock local observation recency only; no provider call, lifecycle authority or retained-lock guarantee. Assignment and enrollment are independent. No bridge means unknown, not no MDM enrollment; qualified pending means no completed ADE lineage only and may coexist with active. Current signer/issued lineage/authentication generation/enabled actual UUID/channel are required for active. Competing origins fail closed as conflict; no timestamp winner. Positive deletion retained across reset does not retire active enrollment. MDM-to-agent attribution independently requires complete current tuples. No body, Content-Type, Content-Encoding or Idempotency-Key; matching browser CSRF cookie/header even for GET; same-origin Fetch Metadata. No secret material or private handles. The filtered view combines supplied predicates before pagination. Repeat the same filters with the continuation cursor. The count is independent of the filters and cursor. A profile is absent when its reported status is empty or removed, or the profile UUID is null or empty.

- Agent credential: `fleet.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
    - `assignment` (query). Filtered view only. Exact observed assignment state.
    - `cursor` (query). Continuation from the same view and filters.
    - `enrolment` (query). Filtered view only. Enrolled is active even when a pending attempt coexists. Awaiting is assigned with pending or unknown ADE enrolment, not a statement about other MDM enrolments.
    - `model` (query). Filtered view only. Exact observed model.
    - `profile` (query). Filtered view only. none or profile: followed by the exact observed profile UUID.
    - `search` (query). Without view only. Literal, case-insensitive match on serial, model or record ID before pagination.
    - `serial` (query). Filtered view only. Trimmed literal, case-insensitive serial substring.
    - `view` (query). Select the filtered page with fleetNoProfileCount. Cannot be combined with search.
- Responses: 200 Authorized non-authorizing local snapshot; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 404 Record not found; 409 Conflict; 429 Too Many Requests; 503 Storage unavailable or bounded snapshot/response exceeded.

## `GET /api/v1/mdm/ade-devices/{recordId}`

Read ADE record alongside independently attributed enrollment

FleetRead reauthorized with projection in one read-only repeatable-read snapshot. DB-clock local observation recency only; no provider call, lifecycle authority or retained-lock guarantee. Assignment and enrollment are independent. No bridge means unknown, not no MDM enrollment; qualified pending means no completed ADE lineage only and may coexist with active. Current signer/issued lineage/authentication generation/enabled actual UUID/channel are required for active. Competing origins fail closed as conflict; no timestamp winner. Positive deletion retained across reset does not retire active enrollment. MDM-to-agent attribution independently requires complete current tuples. No body, Content-Type, Content-Encoding or Idempotency-Key; matching browser CSRF cookie/header even for GET; same-origin Fetch Metadata. No secret material or private handles.

- Agent credential: `fleet.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
    - `recordId` (path, required). Canonical unpadded base64url UTF-8 public provider serial; no channel or challenge identifier.
- Responses: 200 Authorized non-authorizing local snapshot; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 404 Record not found; 409 Conflict; 429 Too Many Requests; 503 Storage unavailable or bounded snapshot/response exceeded.

## `GET /api/v1/mdm/ade-local-admin-policies`

Read every macOS ADE profile's managed local administrator policy

Requires a live browser session holding fleet.read and double-submit CSRF. Value-free. Lists every macOS ADE profile, those holding a policy first. A policy always creates one managed local administrator through AccountConfiguration while Setup Assistant awaits configuration, and chooses a standard or administrator primary account and a hidden or visible managed administrator. awaitDeviceConfigured false means the profile cannot take a policy. revision is the policy's revision (0 with no policy); a save names it as expectedRevision. conflicts lists every active enrolment of devices the profile is assigned to whose own UserList answer already reports an account with the managed short name and which got no managed administrator: AccountConfiguration only runs in Setup Assistant, so such a Mac keeps its existing account. lateReleaseCount is how many enrolled Macs of the profile were released from Setup Assistant before the policy existed, counted only on positive evidence in the Mac's current Authenticate generation (a DeviceConfigured queued after that generation began and before the policy's first save, no account created, profile still assigned); it names no Mac and is 0 when the evidence is unknown, older, unassigned or the policy has been revised.

- Agent credential: `fleet.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
- Responses: 200 Policies; 400 Invalid request or ineligible target; 401 Invalid browser session or CSRF; 403 fleet.read required; 409 Unknown target or conflicting custody state; 429 Too Many Requests; 503 Unavailable.

## `POST /api/v1/mdm/ade-local-admin-policies`

Save one macOS ADE profile's managed local administrator policy

Requires a live Owner or Admin browser session with recent confirmation from the identity provider, double-submit CSRF and canonical same-origin JSON. No field has a default: the operator names the account. The profile must be a macOS profile with await_device_configured. expectedRevision is the revision the administrator's read showed (0 when the profile had no policy); if the stored revision differs, another save came first and this one is refused with 409 and changes nothing. A saved policy has the next revision and applies to AccountConfiguration commands queued afterwards; a queued command keeps the account it was created with. One mdm.local-admin.policy-saved audit event (profile, primary account role, hidden, interval; never the account name) is appended. Idempotency-Key is refused: saving is a replace.

- Agent credential: any Owner or Admin credential.
- Request body: `application/json` with `adminFullName` (required), `adminHidden` (required), `adminShortName` (required), `expectedRevision` (required), `primaryAccount` (required), `profileUuid` (required), `rotationIntervalDays` (required), `serverId` (required).
- Responses: 200 Saved policy; 400 Invalid request or ineligible target; 401 Invalid browser session or CSRF; 403 Owner or Admin role and recent identity-provider confirmation required. If only the confirmation is missing or too old, returns step-up-required; confirm in place before retrying; 409 Unknown profile, or expectedRevision is not the stored revision; 429 Too Many Requests; 503 Unavailable.

## `GET /api/v1/mdm/ade-profile-changes/{changeId}`

Read one profile change and its selected devices

fleet.read. result is what Apple answered for the device in this change. observedProfileUuid is the profile the last sync reports now. unansweredRequest is true while any assignment request that named the device has no recorded answer.

- Agent credential: `fleet.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
    - `changeId` (path, required)
- Responses: 200 Success; 400 Invalid request or definition; 401 Unauthorized; 403 Forbidden; 404 Record not found; 409 Conflict; 429 Too Many Requests; 503 Storage unavailable or bounded response exceeded.

## `POST /api/v1/mdm/ade-profile-defaults/{platform}`

Set or clear the default Automated Device Enrolment profile for a platform

mdm.ade.manage in a live browser session or through a full-access Owner or Admin agent credential. Select an active profile defined here for the named platform, or send null to clear. Queues the default for eligible devices with no profile without replacing existing or pending assignments. No Idempotency-Key.

- Agent credential: `mdm.ade.manage`.
- Parameters:
    - `Origin` (header). Must match the configured origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
    - `platform` (path, required)
- Request body: `application/json` with `profileId` (required).
- Responses: 200 Success; 400 Invalid request or definition; 401 Unauthorized; 403 Forbidden; 404 Record not found; 409 State conflict or code-owned resource; ownership refusals contain exactly error, resourceKey and sourceRevision; 429 Too Many Requests; 503 Storage unavailable or bounded response exceeded.

## `GET /api/v1/mdm/ade-profile-options/{platform}`

List Setup Assistant releases for a platform

fleet.read. The first entry is the newest supported public release.

- Agent credential: `fleet.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
    - `platform` (path, required)
- Responses: 200 Success; 400 Invalid request or definition; 401 Unauthorized; 403 Forbidden; 404 Record not found; 409 Conflict; 429 Too Many Requests; 503 Storage unavailable or bounded response exceeded.

## `GET /api/v1/mdm/ade-profile-options/{platform}/{release}`

List the Setup Assistant panes a profile may skip

fleet.read. The panes the definition service accepts for this platform and major.minor release, with what a person sees when a pane is kept.

- Agent credential: `fleet.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
    - `platform` (path, required)
    - `release` (path, required)
- Responses: 200 Success; 400 Invalid request or definition; 401 Unauthorized; 403 Forbidden; 404 Record not found; 409 Conflict; 429 Too Many Requests; 503 Storage unavailable or bounded response exceeded.

## `GET /api/v1/mdm/ade-profiles`

List Automated Device Enrolment profiles, observed profiles defined elsewhere and recent changes

fleet.read. One read-only snapshot of local records: no provider call. observedDevices counts devices whose last sync reported the profile assigned or pushed. defaultEligibleDevices counts the devices a new default could queue by platform at this snapshot. Unmatched profiles and changes come with the first page only.

- Agent credential: `fleet.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
    - `cursor` (query). Canonical unpadded base64url of the profile identifier or device serial.
- Responses: 200 Success; 400 Invalid request or definition; 401 Unauthorized; 403 Forbidden; 404 Record not found; 409 Conflict; 429 Too Many Requests; 503 Storage unavailable or bounded response exceeded.

## `POST /api/v1/mdm/ade-profiles`

Request a new Automated Device Enrolment profile

mdm.ade.manage in a live browser session or through a full-access Owner or Admin agent credential. Records a pending change with its audit event and answers at once. A worker then defines the profile at Apple, after checking the authority and the account again. The profile URL is the server's own. All four booleans are required. A support contact field that is absent takes the organisation's support contact; null means none. changeId is chosen by the caller: the same request repeated answers the same change. No Idempotency-Key.

- Agent credential: `mdm.ade.manage`.
- Parameters:
    - `Origin` (header). Must match the configured origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
- Request body: `application/json` with `awaitDeviceConfigured` (required), `changeId` (required), `department` (required), `isMandatory` (required), `isMdmRemovable` (required), `isSupervised` (required), `osMajor` (required), `osMinor` (required), `platform` (required), `profileName` (required), `skipSetupItems` (required), `autoAdvanceSetup`, `language`, `lockPrimaryAccount`, `prefillPrimaryAccount`, `region`, `requireSignIn`, `supportEmailAddress`, `supportPhoneNumber`.
- Responses: 202 Success; 400 Invalid request or definition; 401 Unauthorized; 403 Forbidden; 404 Record not found; 409 No stored token, a change in progress, a reused change identifier, or a device the last sync does not hold; 429 Too Many Requests; 503 Storage unavailable or bounded response exceeded.

## `POST /api/v1/mdm/ade-profiles/restore/{changeId}`

Review or restore an ADE profile definition from a fleet backup

Requires mdm.ade.manage. Plan reads but queues nothing. Definitions-only requires the reviewed digest and an explicitly active source definition. The destination writer sets its own enrolment URL. Source provider references and device selection are never applied. Assignment restore is unavailable. No Idempotency-Key.

- Agent credential: `mdm.ade.manage`.
- Parameters:
    - `Origin` (header)
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
    - `changeId` (path, required)
- Request body: `application/json`.
- Responses: 200 Read-only review of the backed-up definition; 202 Success; 400 Invalid request or definition; 401 Unauthorized; 403 Forbidden; 404 Record not found; 409 The review is stale, the definition is not restorable, or the destination writer refused the change; 429 Too Many Requests; 503 Storage unavailable or bounded response exceeded.

## `POST /api/v1/mdm/ade-profiles/{recordId}/assignments`

Request assignment of a recorded profile to selected devices

Requires mdm.ade.manage in a live browser session or a full-access credential issued by an authorised Owner or Admin. Records a pending change with its devices and audit event and answers at once. A worker then syncs, assigns, and syncs again for the readback. Read the change for the per-device result: only completed means every selected device was accepted, partial means some were, and unknown means an answer was lost and nothing is sent again. No Idempotency-Key.

- Agent credential: `mdm.ade.manage`.
- Parameters:
    - `Origin` (header). Must match the configured origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
    - `recordId` (path, required). Canonical unpadded base64url of the profile identifier or device serial.
- Request body: `application/json` with `changeId` (required), `deviceIds` (required).
- Responses: 202 Success; 400 Invalid request or definition; 401 Unauthorized; 403 Forbidden; 404 Record not found; 409 No stored token, a change in progress, a reused change identifier, or a device the last sync does not hold; 429 Too Many Requests; 503 Storage unavailable or bounded response exceeded.

## `POST /api/v1/mdm/ade-profiles/{recordId}/retirement`

Retire an unused Automated Device Enrolment profile

Requires mdm.ade.manage in a live browser session or through a full-access Owner or Admin agent credential. Hides a locally defined profile without deleting its history or calling Apple. Clear the platform default before retiring it. A profile in use cannot be retired. A repeat preserves the first retirement and its attribution. No Idempotency-Key.

- Agent credential: `mdm.ade.manage`.
- Parameters:
    - `Origin` (header). Must match the configured origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
    - `recordId` (path, required). Canonical unpadded base64url of the profile identifier or device serial.
- Request body: `application/json`.
- Responses: 204 Success; 400 Invalid request or definition; 401 Unauthorized; 403 Forbidden; 404 Record not found; 409 No stored token, a configured default, or a profile in use; 429 Too Many Requests; 503 Storage unavailable or bounded response exceeded.

## `POST /api/v1/mdm/apple-business/device-activities`

Check the connection, look up an Apple Business organisation device, assign it to or unassign it from this service, or schedule, update or cancel its migration. A 202 is acceptance by Apple, not completion. Requires mdm.ade.manage

- Agent credential: `mdm.ade.manage`.
- Request body: `application/json`.
- Responses: 200 Connection status, a lookup result, or an activity refused by Apple or with an unknown outcome; 202 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `POST /api/v1/mdm/applications`

Queue an enterprise application for an enrolled Mac

- Agent credential: `software.manage`.
- Parameters:
    - `Idempotency-Key` (header). Optional, shared with POST /api/v1/mdm/applications: one visible ASCII value of 16 to 256 bytes, scoped to the requester (a browser user, or one agent credential). For a requester who still has software.manage authority, replaying a key with the same request returns the original 202 receipt and queues nothing new; the same key with a different request, or on the other delivery route, is a 409 and queues nothing. Without a key each authorised request queues a new delivery.
    - `Origin` (header). Must match the configured origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
- Request body: `application/json` with `bundleIdentifier` (required), `chunkSHA256s` (required), `chunkSize` (required), `enrolmentId` (required), `expectedVersion` (required), `packageUrl` (required), `sha256` (required), `size` (required).
- Responses: 202 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 404 Enrolment or issued access rights not found; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `POST /api/v1/mdm/applications/agent`

Deliver the agent package to an enrolled Mac

Records the trusted operator's explicit assertion that this package is the agent; the package URL, hashes, bundle identifier and expected version are operator supplied and are not server-verified. The route is chosen from canonical enrolment evidence, not configuration. Every agent delivery first needs a macOS device-channel system enrolment with known supervision (otherwise 400) and a current-generation acknowledged DeviceInformation IsSupervised witness (otherwise 503). Then an unsupervised enrolment keeps the InstallEnterpriseApplication command (route command, state pending); a supervised enrolment on macOS 26 or later with DDM enabled and the package configuration advertised receives a desired com.apple.configuration.package declaration (route declaration, state declared, no command). A supervised enrolment that does not qualify is refused and never falls back to the command: 400 when the OS version does not support the package declaration, a non-retryable 409 when declarative management is not enabled, or 503 when the capability is not advertised or the declaration adapter is absent. A receipt is acknowledgement of intent only, never evidence that the agent is installed. A new version with different package bytes replaces the prior declaration pair for the same enrolment and bundle, without uninstalling the package or removing its receipts. Retrying the exact current package needs a current confirmed failure for that declaration. Requires a credential-backed browser session holding fleet-wide software.manage, the paired session/CSRF cookies and X-CSRF-Token; the enrolment must hold issued access rights covering the install and installed-application query (a missing rights row is 404, a mask lacking either right is 403). An optional Idempotency-Key, shared with the generic route, returns the original receipt for an exact replay, including after replacement. Each accepted delivery appends one mdm.application.delivery-requested audit event attributed to the requester. Requests have no query string. Fresh-Mac sequence: the same route delivers the BrewMDM preparation package (a bundle identifier ending .homebrew-preparation) and Homebrew's official installer (sh.brew.homebrew), and the agent follows them. A Homebrew delivery must equal the installer approved in Settings (mdm.homebrewInstaller.pin): Homebrew's own release download URL for that version, its SHA-256 and size, and one whole-file chunk of that digest; it needs the declaration route and a preparation package requested since the Mac last enrolled, otherwise a non-retryable 409. On a supervised Mac, Homebrew requested before the preparation package is reported installed, or the agent requested before a requested Homebrew is reported installed, is accepted as state held (route declaration, no declaration yet) and published by the server, under the same delivery id, once the Mac's package status reports the step before it installed. A new request for the same step replaces a held one.

- Agent credential: `software.manage`.
- Parameters:
    - `Idempotency-Key` (header). Optional, shared with POST /api/v1/mdm/applications: one visible ASCII value of 16 to 256 bytes, scoped to the requester (a browser user, or one agent credential). For a requester who still has software.manage authority, replaying a key with the same request returns the original 202 receipt and queues nothing new; the same key with a different request, or on the other delivery route, is a 409 and queues nothing. Without a key each authorised request queues a new delivery.
    - `Origin` (header). Must equal the configured canonical HTTPS console origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
- Request body: `application/json` with `bundleIdentifier` (required), `chunkSHA256s` (required), `chunkSize` (required), `enrolmentId` (required), `expectedVersion` (required), `packageUrl` (required), `sha256` (required), `size` (required).
- Responses: 202 Accepted; 400 Invalid request, or enrolment evidence that cannot support an agent delivery (not a macOS device-channel system enrolment, unknown supervision, or a supervised OS version without the package declaration); 401 Invalid browser session or CSRF; 403 software.manage authority missing, or issued access-rights mask lacks the install or installed-application query right; 404 Unknown, disabled or checked-out enrolment, or no issued access-rights row; 409 Declarative management is not enabled for the supervised enrolment, the proposed replacement or retry does not qualify, the previous declaration pair is inconsistent, or an Idempotency-Key was reused for a different request; 429 Too Many Requests; 503 Agent delivery unavailable: no current-generation supervision witness, or a supervised enrolment whose capability is not advertised or whose declaration adapter is absent.

## `GET /api/v1/mdm/baseline/bindings`

Page the value-free summaries of stored tenant binding revisions

- Agent credential: `endpoint-secrets.manage`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must exactly match the paired CSRF cookie
    - `cursor` (query)
    - `limit` (query)
- Responses: 200 Page the value-free summaries of stored tenant binding revisions; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 404 Revision not published; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `PUT /api/v1/mdm/baseline/bindings`

Save a new immutable tenant binding revision (write-only). Needs a fresh native Owner or Admin session; the body is capped by mdmBaselineBindingRequestBytes and no response or error echoes a value. Idempotency-Key is rejected.

- Agent credential: `endpoint-secrets.manage`.
- Parameters:
    - `Origin` (header). Must be the console origin
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must exactly match the paired CSRF cookie
- Request body: `application/json` with `pppc` (required), `values` (required).
- Responses: 200 The stored revision's value-free summary; 400 Invalid request or binding; 401 Unauthorized; 403 Forbidden: not a fresh native Owner or Admin session; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `GET /api/v1/mdm/baseline/revisions`

List the published baseline revisions

- Agent credential: `fleet-config:export`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must exactly match the paired CSRF cookie
- Responses: 200 List the published baseline revisions; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 404 Revision not published; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `GET /api/v1/mdm/baseline/revisions/{from}/diff/{to}`

Download the deterministic diff between two published revisions

- Agent credential: `fleet-config:export`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must exactly match the paired CSRF cookie
    - `from` (path, required)
    - `to` (path, required)
- Responses: 200 Download the deterministic diff between two published revisions; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 404 Revision not published; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `GET /api/v1/mdm/baseline/revisions/{revision}/templates/{template}/export`

Download the deterministic allowlisted export of one published revision and template

- Agent credential: `fleet-config:export`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must exactly match the paired CSRF cookie
    - `revision` (path, required)
    - `template` (path, required)
- Responses: 200 Download the deterministic allowlisted export of one published revision and template; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 404 Revision not published; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `POST /api/v1/mdm/beta-choice`

Set or withdraw a device beta programme choice

Owner or Admin only. Select the exact programme title for offer or require. Send an empty programme for disallow or none (withdraw). Requiring a programme does not install a beta. A macOS require choice may add minimumOSVersion and minimumBuildVersion together; ADE enrolment then asks a Mac below that version to install that beta build first. Omit both, or send both empty, for no minimum. A change or clear replaces the choice.

- Agent credential: any Owner or Admin credential.
- Parameters:
    - `Origin` (header). Must match the configured origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
- Request body: `application/json` with `operatingSystem` (required), `policyMode` (required), `programme` (required), `serialNumber` (required), `minimumBuildVersion`, `minimumOSVersion`.
- Responses: 204 Choice committed; 400 Invalid or ineligible choice; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `GET /api/v1/mdm/configuration-rollouts`

listMDMConfigurationRollouts

- Agent credential: `operations.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
    - `status` (query)
- Responses: 200 Cohort response; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `POST /api/v1/mdm/configuration-rollouts`

startMDMConfigurationRollout

- Parameters:
    - `Idempotency-Key` (header, required)
    - `Origin` (header, required)
    - `Sec-Fetch-Mode` (header, required). Fixed value: `cors`
    - `Sec-Fetch-Site` (header, required). Fixed value: `same-origin`
    - `X-CSRF-Token` (header, required)
- Request body: `application/json` with `finalPreviewId` (required), `maximumFailurePercent` (required), `pilotPreviewId` (required), `progression` (required), `waitMinutes` (required).
- Responses: 200 Cohort response; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 Conflict; 503 Service Unavailable.

## `GET /api/v1/mdm/configuration-rollouts/{rolloutId}`

readMDMConfigurationRollout

- Agent credential: `operations.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
    - `rolloutId` (path, required)
- Responses: 200 Cohort response; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `POST /api/v1/mdm/configuration-rollouts/{rolloutId}/approve`

approveMDMConfigurationRollout

- Parameters:
    - `Idempotency-Key` (header, required)
    - `Origin` (header, required)
    - `Sec-Fetch-Mode` (header, required). Fixed value: `cors`
    - `Sec-Fetch-Site` (header, required). Fixed value: `same-origin`
    - `X-CSRF-Token` (header, required)
    - `rolloutId` (path, required)
- Request body: `application/json`.
- Responses: 200 Cohort response; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 Conflict; 503 Service Unavailable.

## `POST /api/v1/mdm/configuration-withdrawals`

Withdraw a configuration from every direct, layer and cohort target as one audited operation

Takes a declaration id or a profile PayloadIdentifier and a cohort preview. Under the target mutation lock it withdraws every direct assignment, layer claim and cohort grant of the configuration, writes one receipt and one audit event, and keeps the configuration and its revisions. A preview whose sources moved is refused with 409. A withdrawal that would move an enforced update deadline later is refused with 409 withdrawal-blocked-by-update-deadline unless it carries deadlineAcknowledgements. A replay with the same Idempotency-Key returns the stored result and withdraws nothing again. An issued Owner or Admin agent credential has its own key namespace and is linked to the receipt and audit; the request does not bypass target eligibility or protections on restricted profiles.

- Agent credential: `operations.create`.
- Parameters:
    - `Idempotency-Key` (header, required)
    - `Origin` (header)
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
- Request body: `application/json` with `previewId` (required), `setToken` (required), `deadlineAcknowledgements`, `declarationId`, `payloadIdentifier`.
- Responses: 200 Configuration withdrawn; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 Conflict; 422 Unprocessable Entity; 429 Too Many Requests; 503 Service Unavailable.

## `GET /api/v1/mdm/configuration-withdrawals/preview`

Read the exact target set a configuration withdrawal would remove

Returns the target count per kind, the distinct device count and a token over the exact set. It also names the update-deadline extensions the withdrawal would cause (updateDeadlines), which it will refuse until each is acknowledged. It changes nothing. Exactly one of declarationId and payloadIdentifier is required.

- Agent credential: `operations.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
    - `declarationId` (query)
    - `payloadIdentifier` (query)
- Responses: 200 Exact target set; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `GET /api/v1/mdm/credential-alarms`

Read current instance credential expiry alarms

fleet.read reauthorized against a live general session in one read-only repeatable-read snapshot; a fresh session is not required. Returns kind, expiresAt, window and recordedAt per alarmed credential and nothing else: no account hint, server identity, topic, host, token or certificate material. The tls-chain kind is the earliest expiry across the TLS chains the public origins present, from the latest handshake observation. The apple-business-api kind is the configured custody expiry of the customer's Apple Business API key, from the latest custody observation. The apps-and-books-token kind is the earliest active custody record expiry across the Apps and Books locations. A renewed credential's earlier claims are excluded. No body, query, Content-Type, Content-Encoding or Idempotency-Key; matching browser CSRF cookie/header even for GET; same-origin Fetch Metadata.

- Agent credential: `fleet.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
- Responses: 200 Current instance credential expiry alarms; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Storage unavailable or bounded response exceeded.

## `GET /api/v1/mdm/declaration-drift`

Page the declaration-drift verdict of every active macOS enrolment

Requires the existing fleet.read capability (owner, admin, operator and auditor), reauthorized in the page transaction. One verdict per active macOS enrolment (a device channel and a user channel are separate rows), in ascending enrolment UUID order, pageItems at a time, computed in one query from the same drift derivation as the device evidence declarative channel drift (converged reads in-sync). The single optional cursor is the last returned canonical lowercase enrolment UUID, which is nextCursor; a null nextCursor is the last page. Unknown or duplicate query members, a malformed cursor, a body, Content-Type or Idempotency-Key are a 400. The read is value-free: no declaration identifier, token, payload or device name. No cross-page snapshot under concurrent changes. The serialized page is bounded by responseBytes.

- Agent credential: `fleet.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
    - `cursor` (query)
- Responses: 200 One bounded page of verdicts; no-store; 400 Invalid request; 401 Unauthenticated; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Unavailable; no empty page is substituted.

## `GET /api/v1/mdm/device-correlations/suggestions`

Page suggested Mac links and all their matching agents

Supply at most one of deviceId, enrolmentId or cursor. Without a record ID, follow nextCursor until absent. A page can have no remaining matches and still have a next page.

- Agent credential: `device-groups.manage`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
    - `cursor` (query)
    - `deviceId` (query)
    - `enrolmentId` (query)
- Responses: 200 Page suggested Mac links and all their matching agents; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `POST /api/v1/mdm/device-correlations/{deviceChannelId}/resolutions`

Resolve device correlation

- Agent credential: `device-groups.manage`.
- Parameters:
    - `Idempotency-Key` (header, required)
    - `Origin` (header)
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
    - `deviceChannelId` (path, required)
- Request body: `application/json` with `agentDeviceId` (required), `expectedAgentDeviceId`.
- Responses: 200 Resolve device correlation; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 Conflict; 422 Unprocessable Entity; 429 Too Many Requests; 503 Service Unavailable.

## `GET /api/v1/mdm/device-groups/{groupId}/layer-priority`

Read group layer priority

Read the current layer priority of one device group by its UUID. A group that has no priority returns priority null and priorityRevision 0. setInGit is true while Git sets the priority, which makes it read-only here. A group that does not exist returns 404. The read changes nothing.

- Agent credential: `operations.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
    - `groupId` (path, required)
- Responses: 200 Read group layer priority; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `PUT /api/v1/mdm/device-groups/{groupId}/layer-priority`

Set group layer priority

Set the layer priority of one device group. With expectedPriorityRevision the server compares the group's current priority revision inside the write transaction: 0 expects a group with no priority. An exact retry with the same Idempotency-Key returns the original receipt; a stale new request returns 409 with cause stale-priority-revision and changes nothing. Without expectedPriorityRevision the write is unconditional.

- Agent credential: `operations.create`.
- Parameters:
    - `Idempotency-Key` (header, required)
    - `Origin` (header)
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
    - `groupId` (path, required)
- Request body: `application/json` with `priority` (required), `expectedPriorityRevision`.
- Responses: 200 Set group layer priority; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 State conflict, or a priority set in Git, which contains exactly error, resourceKey and sourceRevision until the group's Git ownership is suspended. State conflicts include stale-priority-revision when expectedPriorityRevision is no longer the group's priority revision; 422 Unprocessable Entity; 429 Too Many Requests; 503 Service Unavailable.

## `POST /api/v1/mdm/device-groups/{groupId}/layer-priority/restore`

Restore an initial group layer priority from a fleet export

Send one MDMLayerPriority resource file, not the fleet root. The path group is the destination; the resource's source group is not resolved. Requires operations.create. A 202 records a priority revision and queues evaluation, not device delivery. Read the affected enrolment configuration for its evaluated selection or conflict.

- Agent credential: `operations.create`.
- Parameters:
    - `Idempotency-Key` (header, required)
    - `Origin` (header)
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
    - `groupId` (path, required)
- Request body: `application/json` with `apiVersion` (required), `desiredState` (required), `key` (required), `kind` (required), `spec` (required).
- Responses: 202 Restore an initial group layer priority from a fleet export; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 Conflict (invalid-state). A group with an existing priority returns cause group-priority-already-set. Reusing the key with different details also conflicts. A priority set in Git returns exactly error, resourceKey and sourceRevision; 429 Too Many Requests; 503 Service Unavailable.

## `POST /api/v1/mdm/enrolment-channel-releases`

Release an MDM device channel for re-enrolment

Checks out and disables every enrolment on the selected device-channel enrolment's channel that is not already checked out, with the device and subordinate user channels, so that a fresh profile from another issuance may Authenticate onto it. Use it when the device can no longer send CheckOut: a profile removed while offline, or an erased device. Without CheckOut or a release, a non-ADE Authenticate from another issuance lineage onto a channel with a live identity is refused and audited. Release writes no tombstone and revokes no identity or lineage. An identity refused for this channel before the release was not revoked by that refusal, so it may Authenticate after the release. Retired and ADE channels are refused as 409, as is a target already checked out. No Apple command or APNs wake-up is sent. Exact replay returns the same immutable receipt without new effects. Every request and replay requires native Owner authority on the signed-in session (no passkey step-up), or OIDC Owner authority where the instance signs in through its identity provider; other identity-provider, recovery, disabled, revoked or expired sessions are denied. Exactly one application/json Content-Type is required. Body limit is 4096 bytes; unknown or duplicate keys, trailing JSON, query strings, Authorization and Content-Encoding are refused. Unknown, user-channel, already-retired and provenance-ineligible retirement targets share an opaque 409. Idempotency actor/request mismatch is also 409. No response is cached.

- Agent credential: `identity.manage`.
- Parameters:
    - `Idempotency-Key` (header, required). Exactly one visible ASCII value without commas or spaces; separate issuance, retirement, channel-release and hold-end namespaces, bound to the authorizing user and request.
    - `Origin` (header). Exact configured canonical HTTPS console origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
- Request body: `application/json` with `enrolmentId` (required), `receiptOnly`.
- Responses: 200 Committed channel release receipt or exact replay; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `POST /api/v1/mdm/enrolment-hold-ends`

End a first-enrolment hold early

Ends the 15-minute hold that refused the named issuance's identity on a device channel with no enrolment yet: a device whose first install stalled after Authenticate, then refused a second, freshly issued profile. It revokes the identities whose associations hold the channel, which never sent TokenUpdate, so the refused identity may Authenticate. Only the hold that the issuance's retryNotBefore reports qualifies; a hold on an enrolled channel ends by CheckOut, a channel release or retirement. A target with no matching current hold, a retired channel and an ADE channel are refused as 409. No Apple command or APNs wake-up is sent. Exact replay returns the same immutable receipt without new effects. Every request and replay requires native Owner authority on the signed-in session (no passkey step-up), or OIDC Owner authority where the instance signs in through its identity provider; other identity-provider, recovery, disabled, revoked or expired sessions are denied. Exactly one application/json Content-Type is required. Body limit is 4096 bytes; unknown or duplicate keys, trailing JSON, query strings, Authorization and Content-Encoding are refused. Unknown, user-channel, already-retired and provenance-ineligible retirement targets share an opaque 409. Idempotency actor/request mismatch is also 409. No response is cached.

- Agent credential: `identity.manage`.
- Parameters:
    - `Idempotency-Key` (header, required). Exactly one visible ASCII value without commas or spaces; separate issuance, retirement, channel-release and hold-end namespaces, bound to the authorizing user and request.
    - `Origin` (header). Exact configured canonical HTTPS console origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
- Request body: `application/json` with `issuanceId` (required).
- Responses: 200 Committed hold end receipt or exact replay; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `POST /api/v1/mdm/enrolment-identity-renewals`

Request an attested identity during OTA renewal

Use identity.acmeReplacementRevision as expectedIdentity. Queues an in-place InstallProfile for an eligible SCEP device only. ADE, stale and pending targets return 409. Reusing the same key and request returns the same command, not proof of adoption. Every request and replay requires native Owner authority on the signed-in session (no passkey step-up), or OIDC Owner authority where the instance signs in through its identity provider; other identity-provider, recovery, disabled, revoked or expired sessions are denied. Exactly one application/json Content-Type is required. Body limit is 4096 bytes; unknown or duplicate keys, trailing JSON, query strings, Authorization and Content-Encoding are refused. Unknown, user-channel, already-retired and provenance-ineligible retirement targets share an opaque 409. Idempotency actor/request mismatch is also 409. No response is cached.

- Agent credential: `identity.manage`.
- Parameters:
    - `Idempotency-Key` (header, required). Exactly one visible ASCII value without commas or spaces; separate issuance, retirement, channel-release and hold-end namespaces, bound to the authorizing user and request.
    - `Origin` (header). Exact configured canonical HTTPS console origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
- Request body: `application/json` with `enrolmentId` (required), `expectedIdentity` (required), `targetProtocol` (required).
- Responses: 200 Queued command or exact replay; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `GET /api/v1/mdm/enrolment-links`

List device enrolment links

- Agent credential: `mdm.enrolment-links.manage`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`. Required for browser sessions (omit for an agent credential).
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`. Required for browser sessions (omit for an agent credential).
    - `X-CSRF-Token` (header). Required for browser sessions (omit for an agent credential).
    - `after` (query)
- Responses: 200 Metadata only; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `POST /api/v1/mdm/enrolment-links`

Create a sendable device enrolment link

Expiry must be in the future, no more than 2592000 seconds from creation. Omit maxUses for no download limit. Browser requests must be same-origin. Sign-in uses the existing enrolment portal and its admission rules (portal configured: true).

- Agent credential: `mdm.enrolment-links.manage`.
- Parameters:
    - `Idempotency-Key` (header, required)
    - `Origin` (header). Required for browser sessions (omit for an agent credential).
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`. Required for browser sessions (omit for an agent credential).
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`. Required for browser sessions (omit for an agent credential).
    - `X-CSRF-Token` (header). Required for browser sessions (omit for an agent credential).
- Request body: `application/json` with `expiresAt` (required), `platform` (required), `maxUses`, `requireSignIn`.
- Responses: 200 Exact replay with metadata only; 201 New link with its one-time share URL; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `POST /api/v1/mdm/enrolment-links/{linkId}/revoke`

Revoke a device enrolment link

- Agent credential: `mdm.enrolment-links.manage`.
- Parameters:
    - `Idempotency-Key` (header, required)
    - `Origin` (header). Required for browser sessions (omit for an agent credential).
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`. Required for browser sessions (omit for an agent credential).
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`. Required for browser sessions (omit for an agent credential).
    - `X-CSRF-Token` (header). Required for browser sessions (omit for an agent credential).
    - `linkId` (path, required)
- Request body: `application/json`.
- Responses: 204 Link revoked or already revoked; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `GET /api/v1/mdm/enrolment-profiles`

List recently issued MDM enrolment profiles

The newest issued profiles with who issued each one and whether a device has used it. A browser can see a matched timed refusal for its issuer's latest browser issuance. Carries no profile, challenge or digest. An agent credential sees only the profiles it issued.

- Agent credential: `identity.manage`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
- Responses: 200 Recently issued profiles, newest first; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `POST /api/v1/mdm/enrolment-profiles`

Issue an audited MDM enrolment profile

The body names the platform; the profile is the downloadable profile-based enrolment for it. A replay naming another platform is a 409. Each new key creates a request-time signed profile with a fresh single-use SCEP challenge expiring exactly 15 minutes after its database-clock issuance time. This is challenge acceptance expiry, not installed-profile or certificate expiry. Only the initial 201 delivers CMS bytes. Exact replay returns 200 with the immutable receipt, delivery not-reissued and profile null, even after challenge expiry; it never signs again or extends expiry. After a lost response use a new key for a separate audited issuance. No download URL or recovery of the old profile is provided. An agent credential may issue a profile only when its issuer gave it the agent:enrolment-profiles capability when minting it, and only while that issuer could still issue one; it is then recorded as issued by that issuer through that credential. Its keys are a separate idempotency namespace, and at most 10 profiles are issued per credential in 900 seconds (429 with Retry-After past that; a replay is never counted). A profile a credential issued stops being accepted if the credential is revoked or expires, or its issuer loses Owner or Admin authority, before a device uses it. Every request and replay requires native Owner authority on the signed-in session (no passkey step-up), or OIDC Owner authority where the instance signs in through its identity provider; other identity-provider, recovery, disabled, revoked or expired sessions are denied. Exactly one application/json Content-Type is required. Body limit is 4096 bytes; unknown or duplicate keys, trailing JSON, query strings, Authorization and Content-Encoding are refused. Unknown, user-channel, already-retired and provenance-ineligible retirement targets share an opaque 409. Idempotency actor/request mismatch is also 409. No response is cached.

- Agent credential: `identity.manage`.
- Parameters:
    - `Idempotency-Key` (header, required). Exactly one visible ASCII value without commas or spaces; separate issuance, retirement, channel-release and hold-end namespaces, bound to the authorizing user and request.
    - `Origin` (header). Exact configured canonical HTTPS console origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
- Request body: `application/json` with `platform` (required).
- Responses: 200 Receipt-only replay; profile is not reissued; 201 One-time signed profile delivery; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `GET /api/v1/mdm/enrolment-rebind-refusals`

Read refused MDM re-enrolments

FleetRead is reauthorized in a read-only repeatable-read snapshot. Each page scans at most pageItems device channels and current approval requests, including correlated devices. It reports the latest retained hold refusal per channel and each pending or approved return separately. A page may be empty with a nextCursor; continue until null. The opaque SHA-256 scan cursor is never a channel name or an enrolment UUID. Audit subjectKind/subjectId retain the actual subject. enrolmentId is the current real device enrolment, or null before its first TokenUpdate; never use subjectId as a release target. channelHold is current, not the state at refusal, and null for retirement. lastRefusedAt is the latest retained audit time, not every retry: refusal audits are deduplicated per certificate/subject/hour. A released hold does not un-revoke a refused certificate; install a freshly issued profile. The complete response envelope is responseBytes bounded with adaptive cutting; an unfit row is unavailable. Strict browser GET rules apply; only an optional singleton cursor is accepted. No raw channel names, certificate digests or identity material are exposed.

- Agent credential: `fleet.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
    - `cursor` (query)
- Responses: 200 Authorized enrolment read; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 404 Enrolment not found; 409 Conflict; 429 Too Many Requests; 503 Unavailable or response budget exceeded.

## `POST /api/v1/mdm/enrolment-rebind-requests/{requestId}/approve`

Approve one re-enrolment

A fresh Owner or Admin browser session with identity.manage may approve one refused identity for the named enrolment. The request ID identifies the approval on retry. Expiry, consumption or a changed enrolment returns 409. Approval does not release a hold.

- Parameters:
    - `Idempotency-Key` (header, required). Exactly one visible ASCII value without commas or spaces; separate issuance, retirement, channel-release and hold-end namespaces, bound to the authorizing user and request.
    - `Origin` (header, required). Exact configured canonical HTTPS console origin.
    - `Sec-Fetch-Mode` (header, required). Fixed value: `cors`
    - `Sec-Fetch-Site` (header, required). Fixed value: `same-origin`
    - `X-CSRF-Token` (header, required). Must match the paired CSRF cookie.
    - `requestId` (path, required). Canonical non-zero UUID text.
- Request body: `application/json` with `enrolmentId` (required).
- Responses: 200 Approved request or current replay; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `POST /api/v1/mdm/enrolment-retirements`

Permanently retire an MDM channel server-side

Irreversible retirement covers the selected device-channel enrolment and every subordinate user channel, with a channel tombstone and permanent issuance-lineage tombstones. There is no restore contract, but the device may enrol again from a freshly issued, non-ADE profile: that Authenticate reinstates the channel on its existing enrolment record, keeps this receipt as history and revokes every identity this retirement named. Until then identities and provenance are archived, not revoked: identityDisposition is retired-enrolment-denied, never certificate revocation. Pending commands are parked without acknowledgement. No Apple unenrol command, APNs wake-up, HTTP 401 unenrol signal or endpoint-agent retirement is sent. Installed profiles and keys may remain on the device. Denial applies from commit; already-authorized reads or already-sent commands are not retroactively cancelled. Exact replay returns the same immutable receipt without new effects; a different key for the retired target conflicts. Every request and replay requires native Owner authority on the signed-in session (no passkey step-up), or OIDC Owner authority where the instance signs in through its identity provider; other identity-provider, recovery, disabled, revoked or expired sessions are denied. Exactly one application/json Content-Type is required. Body limit is 4096 bytes; unknown or duplicate keys, trailing JSON, query strings, Authorization and Content-Encoding are refused. Unknown, user-channel, already-retired and provenance-ineligible retirement targets share an opaque 409. Idempotency actor/request mismatch is also 409. No response is cached.

- Agent credential: `identity.manage`.
- Parameters:
    - `Idempotency-Key` (header, required). Exactly one visible ASCII value without commas or spaces; separate issuance, retirement, channel-release and hold-end namespaces, bound to the authorizing user and request.
    - `Origin` (header). Exact configured canonical HTTPS console origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
- Request body: `application/json` with `enrolmentId` (required), `receiptOnly`.
- Responses: 200 Committed server-side retirement receipt or exact replay; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `POST /api/v1/mdm/filevault/devices/{deviceChannelId}/anomalies/{anomalyAuditId}/resolve`

Resolve one FileVault anomaly as a recently confirmed Owner or Admin; shred held keys only when last open anomaly closes

- Agent credential: any Owner or Admin credential.
- Parameters:
    - `Origin` (header)
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
    - `anomalyAuditId` (path, required)
    - `deviceChannelId` (path, required)
- Request body: `application/json` with `heldCount` (required).
- Responses: 200 Committed resolution and shred count; 400 Invalid request; 401 Unauthorized; 403 Fresh operations.create or Owner or Admin authority required for mutations; 409 Conflicting source, changed held count, or an ineligible or busy rotation target; 429 Too Many Requests; 503 Dependency unavailable.

## `POST /api/v1/mdm/filevault/devices/{deviceChannelId}/recovery-key/reveal`

Reveal a FileVault personal recovery key

For browser sessions: Requires device-secrets.reveal (Owner and Admin presets only, never custom roles) and the session's shared step-up window: an identity-provider confirmation inside the fresh-authentication lifetime. An older one is refused 403 step-up-required and the console confirms in place, after which further reveals in the window do not ask again. The body carries the reason alone. Only the current key attested in the device's live authentication generation is ever returned. One mdm.filevault.prk-revealed audit event with no key material and revealed_since_rotation commit before the key is returned. The response is never cached. A live Owner- or Admin-issued agent credential with the explicit Device secrets grant can instead submit only approvalId, from the same issuer's one-use approval for this device and escrow generation. Do not send cookies, CSRF, Origin or Fetch Metadata headers with the bearer. The server rechecks and consumes the approval in the reveal transaction.

- Agent credential: `device-secrets.reveal`.
- Parameters: `deviceChannelId` (path, required).
- Request body: `application/json`.
- Responses: 200 The escrowed recovery key; 400 Invalid request or reason code; 401 Invalid browser session, CSRF or agent credential; 403 Device-secrets reveal and current step-up for a browser session, or a live Device secrets agent grant with an eligible one-use approval. Only a browser session can receive step-up-required; 409 Conflict; 429 Too Many Requests; 503 Dependency unavailable, or a reveal commit that failed or whose outcome is unknown; never retryable.

## `POST /api/v1/mdm/filevault/devices/{deviceChannelId}/recovery-key/rotations`

Queue an on-demand FileVault personal recovery key rotation as Owner or Admin

Requires recent confirmation on the current browser session (with the identity provider on an OIDC-only server, otherwise with the native Owner credential), double-submit CSRF and canonical same-origin JSON with an empty object body. Published only while FileVault escrow is enabled. The device must have an escrowed_verified or stale FileVault verdict with a current escrow record, no open anomaly, no rotation in flight, DeviceLockAndRemovePasscode issued and a macOS device-channel target Apple's tables allow RotateFileVaultKey on. The queued command holds only a sealed placeholder; the current recovery key is opened only when the connect queue builds the command for the device. The command acknowledgement does not finish the rotation: the new key must be escrowed and verified. 202 means queued for 24 hours, never executed. One mdm.filevault.rotation-requested audit event (rotation id and from-generation, never a key) commits with the request. The response never carries key material.

- Agent credential: any Owner or Admin credential.
- Parameters:
    - `Origin` (header)
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
    - `deviceChannelId` (path, required)
- Request body: `application/json`.
- Responses: 202 Queued rotation receipt; 400 Invalid request; 401 Unauthorized; 403 Owner or Admin role and recent confirmation required. Returns step-up-required when only the confirmation is too old; confirm in place before retrying; 409 Conflicting source, changed held count, or an ineligible or busy rotation target; 429 Too Many Requests; 503 Dependency unavailable.

## `GET /api/v1/mdm/filevault/enrolments/{enrolmentId}/anomalies`

Read open FileVault anomalies and unrevealable held count

- Agent credential: `operations.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
    - `enrolmentId` (path, required)
- Responses: 200 Current anomaly confirmation facts; 400 Invalid request; 401 Unauthorized; 403 Fresh operations.create or Owner or Admin authority required for mutations; 409 Conflicting source, changed held count, or an ineligible or busy rotation target; 429 Too Many Requests; 503 Dependency unavailable.

## `GET /api/v1/mdm/fleet-certificates`

Read the fleet certificate expiry report

Requires fleet.read through a live browser session or a full-access Owner or Admin agent credential. Narrow fleet read tokens are not accepted. Issuer and profile references remain masked grouping keys. Certificate common names are limited to device enrolments readable in detail; full distinguished names and certificate bytes are not returned.

- Agent credential: `fleet.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
    - `cursor` (query). Continuation from the previous page.
    - `issuer` (query). Exact masked issuer reference.
    - `profile` (query). Exact masked certificate profile reference.
    - `state` (query)
- Responses: 200 Current fleet certificates, earliest expiry first; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `GET /api/v1/mdm/group-setting-overlaps`

Warn which members of groups already have a setting the payload being assigned to the groups also sets

Requires fleet.read and device-groups.read together, reauthorized in the read snapshot before anything is resolved, and operations.read too with layerAssignmentId; a read-scoped token is never enough. Names the payload by layerAssignmentId (a standing group or all-devices profile assignment; the persisted selector is the target, and no other parameter is accepted) or by kind and sourceId (the declaration, or the one stored profile, a cohort workload has as its source) with one or more groupId (a cohort publish's included groups; excludeGroupId members are left out). It compares the payload with what each member of the groups already has assigned and lists each setting both set, naming both payloads and the Apple key each writes. For an iPhone or iPad member, singleCopyClashes names each payload type Apple allows only once that the payload and a profile the member already has both carry, so only one can install. affected lists only members with such a setting or payload type. members counts the enabled device enrolments the assignment reaches through its groups: those matched to a group endpoint and agentless members, for a cohort publish only the macOS ones of a dynamic group. checked is how many were compared, at most 50, and truncated says the read's bounds left some out. unmatched counts group devices with no such enrolment, agentless the agentless members the assignment does not reach, and held, for a standing group profile assignment, the members that still have a direct profile assignment, onto which the layer evaluation does not apply a group profile: none of these is compared. uncomparable counts checked members that also have an assigned payload whose settings cannot be read or that holds managed preference domains, which can set what the payload sets and are not compared. comparison is full, partial when the payload also sets something that is not compared (such as a custom preference domain), or none when it sets nothing that can be compared, and then no member is. pending is true while work that can change what a checked member has assigned is queued, withheld, refused or blocked. An empty affected list is proof of no overlap only when comparison is full, pending is false, truncated is false and uncomparable is 0, and then only for the checked members. For standing all-devices, coverage includes only bounded, already evaluated enrolments, not future eligibility. layerIdentityOverlaps names the exact competing revisions and selected, suppressed or conflict outcome for the same canonical layer key. It is separate from Apple-key overlap and is not proof of delivery. Key names only, never a value. fleetClaims, for a cohort publish of a declaration, lists each member whose latest settled evaluation also took in a current all-devices native assignment of the same declaration (assignment id and revision, key name only); it is evaluation evidence, not proof of delivery. It never refuses an assignment.

- Agent credential: `fleet.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
    - `excludeGroupId` (query)
    - `groupId` (query)
    - `kind` (query)
    - `layerAssignmentId` (query)
    - `sourceId` (query)
- Responses: 200 The overlaps and the honest evaluation state; 400 Invalid request; 401 Unauthenticated; 403 Forbidden; 404 Missing payload, assignment or group; 409 Conflict; 429 Too Many Requests; 503 Unavailable or over budget.

## `GET /api/v1/mdm/inactive-retirement/candidates`

List enrolments inactive past the threshold, for review

Read-only. With the threshold off the list is empty. Excluded enrolments are never listed; enrolments whose exclusion cannot be proven are withheld and counted. No body, query, Content-Type or Idempotency-Key. Requires native Owner or Admin authority on the signed-in session on every request (no passkey step-up); OIDC, recovery, disabled, revoked or expired sessions are denied. No response is cached.

- Agent credential: `identity.manage`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie; required on GET too.
- Responses: 200 OK; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `POST /api/v1/mdm/inactive-retirement/retirements`

Retire the reviewed inactive enrolments the administrator confirms

Re-evaluates every confirmed enrolment at confirm time, then retires each eligible one exactly once through the existing enrolment retirement service (same receipt, tombstones and audit event as a single retirement; no certificate revocation, no data erasure). An enrolment that checked in since, is excluded, already retired, unproven or ineligible is skipped and reported. 409 when the threshold is off. Retirement is irreversible. Requires native Owner or Admin authority on the signed-in session on every request (no passkey step-up); OIDC, recovery, disabled, revoked or expired sessions are denied. No response is cached.

- Agent credential: `identity.manage`.
- Parameters:
    - `Content-Type` (header, required). Fixed value: `application/json`
    - `Idempotency-Key` (header, required). Exactly one visible ASCII value without commas or spaces. Each enrolment's retirement derives its own key from it.
    - `Origin` (header). Exact configured canonical HTTPS console origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie; required on GET too.
- Request body: `application/json` with `enrolmentIds` (required).
- Responses: 200 OK; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `GET /api/v1/mdm/inactive-retirement/settings`

Read the inactive-enrolment retirement threshold

Returns the owner-set threshold (0 is off, the default), the excluded static device groups, the revision and the allowed day range. No body, query, Content-Type or Idempotency-Key. Requires native Owner or Admin authority on the signed-in session on every request (no passkey step-up); OIDC, recovery, disabled, revoked or expired sessions are denied. No response is cached.

- Agent credential: `identity.manage`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie; required on GET too.
- Responses: 200 OK; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `PUT /api/v1/mdm/inactive-retirement/settings`

Set the inactive-enrolment retirement threshold

Replaces the threshold and exclusions under optimistic concurrency on expectedRevision. Retires nothing. Idempotency-Key is rejected; the revision makes a repeat harmless. A threshold outside the allowed range, an unknown or dynamic group is a 400; a stale revision is a 409. Requires native Owner or Admin authority on the signed-in session on every request (no passkey step-up); OIDC, recovery, disabled, revoked or expired sessions are denied. No response is cached.

- Agent credential: `identity.manage`.
- Parameters:
    - `Content-Type` (header, required). Fixed value: `application/json`
    - `Idempotency-Key` (header, required)
    - `Origin` (header). Exact configured canonical HTTPS console origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie; required on GET too.
- Request body: `application/json` with `excludedGroupIds` (required), `expectedRevision` (required), `thresholdDays` (required).
- Responses: 200 OK; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `POST /api/v1/mdm/inventory-queries`

Queue an inventory query for an enrolment

- Agent credential: `operations.create`.
- Parameters:
    - `Origin` (header). Must match the configured origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
- Request body: `application/json` with `enrolmentId` (required), `requestType` (required).
- Responses: 202 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 404 Enrolment not found; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `GET /api/v1/mdm/layering/composer`

Read layer composer pause

- Agent credential: `operations.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
- Responses: 200 Read layer composer pause; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `PUT /api/v1/mdm/layering/composer`

Set layer composer pause

- Agent credential: `operations.create`.
- Parameters:
    - `Idempotency-Key` (header, required)
    - `Origin` (header)
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
- Request body: `application/json` with `paused` (required), `reason`.
- Responses: 200 Set layer composer pause; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 Conflict; 422 Unprocessable Entity; 429 Too Many Requests; 503 Service Unavailable.

## `POST /api/v1/mdm/onboarding/recover`

Recover the pending push certificate request

- Agent credential: any Owner or Admin credential.
- Parameters:
    - `Origin` (header). Must match the configured origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
- Request body: `application/json`.
- Responses: 200 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `POST /api/v1/mdm/onboarding/start`

Start a push certificate request

- Agent credential: any Owner or Admin credential.
- Parameters:
    - `Idempotency-Key` (header, required)
    - `Origin` (header). Must match the configured origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
- Request body: `application/json`.
- Responses: 200 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `GET /api/v1/mdm/onboarding/status`

Check push certificate setup and readiness

- Agent credential: `operations.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
- Responses: 200 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `POST /api/v1/mdm/onboarding/{id}/certificate`

Import the returned MDM push certificate

Requires an active Owner or Admin. No additional confirmation is needed because the push private key never leaves custody. Enrolment approval alone is insufficient. A topic-changing renewal is refused with mdm-push-topic-changed; a wrong certificate or other conflict remains invalid-state. No certificate is changed on refusal. No Idempotency-Key is required.

- Agent credential: any Owner or Admin credential.
- Parameters:
    - `Origin` (header). Canonical instance HTTPS origin
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
    - `id` (path, required)
- Request body: `application/json` with `accountHint` (required), `certificate` (required).
- Responses: 204 Certificate saved; no body; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `GET /api/v1/mdm/profile-targets/{profileId}`

Page the enrolments a profile has been delivered to

Requires the existing operations.read capability, reauthorized in the page transaction. Lists one row per enrolment that has a delivery of any revision of the profile's PayloadIdentifier, in ascending enrolment UUID order, pageItems at a time, each with its latest delivery: the revision, the time BrewMDM queued it (requestedAt), the time the queue dispatched it (sentAt), the queue state, and the device's own command result status and time. Each time is null until it has happened and none is inferred from another. The row is the latest receipt, not proof that the profile is currently installed. An unknown profile is a 404. The single optional cursor is the last returned canonical lowercase enrolment UUID, which is nextCursor; a null nextCursor is the last page. Unknown or duplicate query members, a malformed cursor, a body, Content-Type or Idempotency-Key are a 400. The read is value-free: no payload, command body or raw device result. No cross-page snapshot under concurrent delivery changes. The serialized page is bounded by responseBytes.

- Agent credential: `operations.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
    - `cursor` (query)
    - `profileId` (path, required)
- Responses: 200 One page of profile targets; no-store; 400 Invalid request; 401 Unauthenticated; 403 Forbidden; 404 Unknown profile; 409 Conflict; 429 Too Many Requests; 503 Unavailable or response bound exceeded; no empty page is substituted.

## `GET /api/v1/mdm/self-service/requests`

Read self-service requests

Requires a browser session holding fleet.read. Requests from Macs for signed packages, at most 50 per page, each with its state, when it began and why it failed or was rejected: those awaiting approval first, then the rest, newest first in each, so every request still to be decided is reached. Pass deviceId or enrolmentId to read one Mac's requests, search to match app or Mac name, and state to narrow to awaiting-approval or other requests, repeating them with each cursor. Follow nextCursor until it is null. A newer request never moves a later page; a request decided between two pages may be read again with its new state. A confirmed request has current evidence of the expected item and version.

- Agent credential: `fleet.read`.
- Parameters:
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
    - `cursor` (query). The nextCursor of the page before. Any other value, and one whose request is gone, is 400: read again from the first page.
    - `deviceId` (query). Read only the requests of one Mac, by its agent device. Not together with enrolmentId.
    - `enrolmentId` (query). Read only the requests of one Mac, by its MDM enrolment. Not together with deviceId.
    - `search` (query). Case-insensitive literal search by app name or Mac name. Repeat it with each cursor.
    - `state` (query). Narrow to requests awaiting approval, or to all other requests. Repeat it with each cursor.
- Responses: 200 Requests; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `POST /api/v1/mdm/self-service/requests/{requestId}/approval`

Approve a self-service request

Requires a browser session holding operations.create or an agent credential admitted for operations.create. Records the one approval and queues the request's one delivery through the enterprise application producer (appending mdm.application.delivery-requested and mdm.self-service.approved). Approving an approved request returns it and queues nothing. While the Mac has no fresh inventory answer nothing is approved: the Mac is asked for one and the request is returned still awaiting-approval with reason awaiting-inventory, to be approved once it has answered. 409 when the request is rejected, needs no approval or was replaced by a later one, its offer was withdrawn, a standing assignment delivers the item to the Mac, the Mac's fresh answer reports a newer version or one that cannot be compared, the revision has no vendor URL and this server no hosted origin, or the Mac can no longer take it; the cause says which. An agent credential approves with its issuer's authority, and 403 means that the caller may not approve. A Mac below the macOS minimum that the package names is 409 with error os-below-minimum, and one whose macOS version is not known is 409 with error os-inventory-unavailable. 503 while delivery is unavailable.

- Agent credential: `operations.create`.
- Parameters:
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
    - `requestId` (path, required)
- Request body: `application/json`.
- Responses: 200 Approved, or still awaiting approval while the Mac has no fresh inventory answer; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `POST /api/v1/mdm/self-service/requests/{requestId}/rejection`

Reject a self-service request

Requires a browser session holding operations.create or an agent credential admitted for operations.create. Records the one rejection with a one-line reason the requester and the console see. Rejecting a rejected request returns it unchanged; an approved request, or one that needs no approval, is 409. Appends mdm.self-service.rejected without the reason.

- Agent credential: `operations.create`.
- Parameters:
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
    - `requestId` (path, required)
- Request body: `application/json` with `reason` (required).
- Responses: 200 Rejected; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `GET /api/v1/mdm/self-service/store-requests`

Read App Store requests

Requires fleet.read. Requests from Macs for licensed App Store apps that a group assignment makes optional, newest first, at most 50 per page, each with its state, when it began and why it is held or failed. They need no approval. Pass deviceId or enrolmentId to read one Mac's requests, and search to match app or Mac name, repeating them with each cursor. Follow nextCursor until it is null.

- Agent credential: `fleet.read`.
- Parameters:
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
    - `cursor` (query). The nextCursor of the page before. A value in any other form is 400.
    - `deviceId` (query). Read only the requests of one Mac, by its agent device. Not together with enrolmentId.
    - `enrolmentId` (query). Read only the requests of one Mac, by its MDM enrolment. Not together with deviceId.
    - `search` (query). Case-insensitive literal search by app name or Mac name. Repeat it with each cursor.
- Responses: 200 Requests; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `GET /api/v1/mdm/service-ca`

Read the built-in service CA: the pending request's CSR and the active issuing CA with its chain.

- Agent credential: `endpoint-secrets.manage`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must exactly match the paired CSRF cookie
- Responses: 200 The built-in CA; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `PUT /api/v1/mdm/service-ca/issuing-certificate`

Activate the pending request with the issuing certificate the offline root signed for its key, and that root. The previous issuing CA, if any, signs nothing new but keeps publishing its CRL. The signed-in Owner or Admin must recently confirm with the identity provider. Idempotency-Key is rejected.

- Agent credential: `endpoint-secrets.manage`.
- Parameters:
    - `Origin` (header). Must be the console origin
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must exactly match the paired CSRF cookie
- Request body: `application/json` with `issuerCertificate` (required), `rootCertificate` (required).
- Responses: 200 The active issuing CA; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 404 No pending request; 409 The pending request changed meanwhile; 429 Too Many Requests; 503 Unavailable.

## `POST /api/v1/mdm/service-ca/issuing-requests`

Generate a new issuing key on the instance, seal it under the instance key and return its CSR. Replaces a pending request; an active issuing CA keeps signing until the new one is activated. The signed-in Owner or Admin must recently confirm with the identity provider. Idempotency-Key is rejected.

- Agent credential: `endpoint-secrets.manage`.
- Parameters:
    - `Origin` (header). Must be the console origin
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must exactly match the paired CSRF cookie
- Request body: `application/json`.
- Responses: 201 The pending request; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `GET /api/v1/mdm/service-certificates`

List service certificate configurations and their delivery states. The challenge is never returned.

- Agent credential: `endpoint-secrets.manage`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must exactly match the paired CSRF cookie
- Responses: 200 Configurations; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `PUT /api/v1/mdm/service-certificates/{slug}`

Save a new immutable configuration revision. With operations.create, send groupIds to publish this revision, send an empty array to clear the assignment, or omit groupIds to keep the published revision. The signed-in Owner or Admin must recently confirm with the identity provider: a save seals the challenge or binds the sealed one to the new settings. Idempotency-Key is rejected.

- Agent credential: `endpoint-secrets.manage`.
- Parameters:
    - `Origin` (header). Must be the console origin
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must exactly match the paired CSRF cookie
    - `slug` (path, required)
- Request body: `application/json` with `caUrl` (required), `displayName` (required), `issuerOwner` (required), `keySize` (required), `keyUsage` (required), `recoveryBoundaryAcknowledged` (required), `renewalWindowDays` (required), `soleManagementRoute` (required), `subjectAltName` (required), `subject` (required), `validityDays` (required), `acme`, `builtIn`, `challenge`, `channel`, `groupIds`, `issuer`, `trustAnchors`, `vpn`, `wifi`.
- Responses: 200 The stored revision, value-free; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 409 Configuration limit reached or a selected group no longer exists; 429 Too Many Requests; 503 Unavailable.

## `POST /api/v1/mdm/service-certificates/{slug}/deliveries`

Queue the configuration's latest revision to one Mac, iPhone or iPad device enrolment (never User Enrollment) as one profile. A user-channel configuration goes to the Mac's one current user channel: name the Mac's device enrolment, or the user-channel enrolment when the Mac has several. The profile is (trusted roots, then the identity, then its Wi-Fi and VPN). The payloads must be admitted by Apple's schema for that enrolment, including its OS version and supervision. Needs a current Owner or Admin session; no separate confirmation. Idempotency-Key is rejected.

- Agent credential: `operations.create`.
- Parameters:
    - `Origin` (header). Must be the console origin
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must exactly match the paired CSRF cookie
    - `slug` (path, required)
- Request body: `application/json` with `enrolmentId` (required), `recoveryBoundaryAcknowledged` (required).
- Responses: 202 Queued; 400 Invalid request; parameter deviceTemplateValues when the device or user does not report a value the templates name, userChannel when a user-channel configuration names a Mac with no current user channel, userChannelEnrolment when the Mac has several and the request must name one; 401 Unauthorized; 403 Forbidden; 404 Configuration not found; 409 Delivery pending or target not eligible; 429 Too Many Requests; 503 Unavailable.

## `POST /api/v1/mdm/service-certificates/{slug}/revocations`

Revoke built-in certificates for the pair or record that the external CA revoked the certificate one enrolment's newest installed generation carries. Nothing is sent to the device; automatic renewal of that generation stops until the configuration is delivered again. Needs a current Owner or Admin session; no separate confirmation. Idempotency-Key is rejected.

- Agent credential: `operations.create`.
- Parameters:
    - `Origin` (header). Must be the console origin
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must exactly match the paired CSRF cookie
    - `slug` (path, required)
- Request body: `application/json` with `enrolmentId` (required).
- Responses: 200 Recorded; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 404 Configuration not found; 409 No outstanding built-in certificate or unrevoked installation on that enrolment; 429 Too Many Requests; 503 Unavailable.

## `GET /api/v1/mdm/uncorrelated-enrolments`

List enrolments without a linked agent

- Agent credential: `fleet.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
- Responses: 200 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `GET /api/v1/mdm/update-latest`

Read the enforce-latest intents and what they resolve to

Returns each cohort's intent, its compare-and-set revision, the target already accepted, and a preview of what the intent resolves to against the current update catalogue. Read-only: nothing is stored or sent. No body, query, Content-Type or Idempotency-Key. Requires the operations.read capability. No response is cached.

- Agent credential: `operations.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie; required on GET too.
- Responses: 200 OK; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `POST /api/v1/mdm/update-latest/resolutions`

Re-resolve every enforce-latest intent against the current catalogue

Resolves each stored cohort independently and stores each resolved target as the cohort's accepted target. A cohort whose target would extend an existing deadline is held on its prior target and reports the exact hold; an acknowledgement of exactly that version and deadline pair, with a reason, releases it and records the existing acknowledgement fact. Each successfully evaluated cohort also records its scope, stored resolution revision and whether it changed; a refused cohort creates no resolution fact. A cohort whose devices need several enforcements is reported grouped and each hardware group's resolution, hold and acknowledged extension is stored as that group's own target, so its deadline stays fixed across later runs. Nothing is published to a device: publication stays with the cohort publish routes. 409 when the catalogue is not current, the device list is partial, or the Idempotency-Key was used for a different request. Requires operations.create in a live browser session or a full-access Owner or Admin agent credential; an acknowledgement additionally requires a live Owner or Admin. No response is cached.

- Agent credential: `operations.create`.
- Parameters:
    - `Content-Type` (header, required). Fixed value: `application/json`
    - `Idempotency-Key` (header, required). Exactly one visible ASCII value without commas or spaces. Keys are scoped to the signed-in user for browser requests and to the exact credential for bearer requests. While its receipt is retained, a completed call with the same key and body returns the first response unchanged without resolving or adding resolution facts; the same key with a different body is a 409. A call refused before any cohort ran (400, 401, 403, 409) records no resolution fact. A 503 can follow cohorts that already committed, when a transaction outcome could not be confirmed or their receipt could not be stored: retry with the same key, which replays a stored receipt or resolves again. Unconfirmed outcomes are never returned as refused cohorts or saved in a receipt. Receipts are transient replay state retained for the protocol maintenance window; once pruned, the same key resolves again. A client that disconnects mid-call does not stop it: the cohorts and the receipt complete, and a retry replays them.
    - `Origin` (header). Exact configured canonical HTTPS console origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie; required on GET too.
- Request body: `application/json` with `acknowledgements` (required).
- Responses: 200 OK; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `PUT /api/v1/mdm/update-latest/{role}`

Set a cohort's enforce-latest intent

Replaces the cohort's delay, device-local deadline time and major-upgrade mode under optimistic concurrency on expectedRevision, and records one audit event when anything changed. A group scope takes groupPriority; role defaults omit it. Stores no target and publishes nothing. Idempotency-Key is rejected; the revision makes a repeat harmless. A delay beyond the limit, a malformed time, an unknown mode or scope is a 400; a stale revision or missing device group is a 409. Requires the operations.create capability on a fresh session. No response is cached.

- Agent credential: `operations.create`.
- Parameters:
    - `Content-Type` (header, required). Fixed value: `application/json`
    - `Idempotency-Key` (header, required)
    - `Origin` (header). Exact configured canonical HTTPS console origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie; required on GET too.
    - `role` (path, required). A default enrolment role or the UUID of one device group.
- Request body: `application/json` with `deadlineTime` (required), `delayDays` (required), `expectedRevision` (required), `groupPriority`, `majorUpgrades`.
- Responses: 200 OK; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `POST /api/v1/mdm/update-latest/{role}/groups/{groupKey}/major-withdrawals`

Withdraw a stored group's enforcement from devices on a lower major

Exclude mode only: removes the named devices from the stored group record, records one mdm.update-latest.major-withdrawn audit event, and advances the cohort resolution revision. Each device must be in the record, in the cohort now, and report a major version below the group's; otherwise nothing changes and the call is a 409, as is a stale expectedResolutionRevision or a cohort that includes major upgrades. Nothing is sent to a device here: the next prepared preview shows the withdrawal and the cohort publish applies it. Idempotency-Key is rejected. Requires the operations.create capability on a fresh session and a live Owner or Admin. No response is cached.

- Agent credential: `operations.create`.
- Parameters:
    - `Content-Type` (header, required). Fixed value: `application/json`
    - `Idempotency-Key` (header, required)
    - `Origin` (header). Exact configured canonical HTTPS console origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie; required on GET too.
    - `groupKey` (path, required). A stored hardware group's key: its normalized OS version.
    - `role` (path, required). A default enrolment role or the UUID of one device group.
- Request body: `application/json` with `deviceIds` (required), `expectedResolutionRevision` (required).
- Responses: 200 OK; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `POST /api/v1/mdm/update-latest/{role}/groups/{groupKey}/publications`

Prepare a stored enforce-latest group for publication

Saves the stored group record's accepted target as an operator-origin enforcement declaration (reused when unchanged) and returns a cohort preview of the group's one update workload, which includes only the group's link. Stored members must still match the winning group or the default role. Publishes nothing: the owner publishes the preview through the cohort publish route. A group with no stored record (provisional) or a held record is a 409; so is a cohort with no intent. The body is an empty object; Idempotency-Key is rejected. Requires the operations.create capability on a fresh session. No response is cached.

- Agent credential: `operations.create`.
- Parameters:
    - `Content-Type` (header, required). Fixed value: `application/json`
    - `Idempotency-Key` (header, required)
    - `Origin` (header). Exact configured canonical HTTPS console origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie; required on GET too.
    - `groupKey` (path, required). A stored hardware group's key: its normalized OS version.
    - `role` (path, required). A default enrolment role or the UUID of one device group.
- Request body: `application/json`.
- Responses: 200 OK; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.
