---
kind: reference
reader: integrator
---

# API: mdm-enrolments

Generated from the served OpenAPI document. See the [API reference](index.md) for authentication.

## `GET /api/v1/mdm/enrolments`

List MDM-only device enrolments by state

FleetRead is reauthorized in the page transaction. Device-channel enrolments without a verified agent link, filtered by the optional state parameter; an absent state lists active enrolments only. State is a closed set and equals the state each listed enrolment reports: active, disabled (not enabled and not checked out), checked-out, retired, or all of them. A retired enrolment is listed only under retired and all, even when it is also checked out. Ascending UUID keyset; single nonempty cursor is the last returned canonical enrolment UUID, and state and search are repeated on each page request. Search is literal, case-insensitive and applies before pagination to the displayed name, ID, OS version and visible serial number, and for browser sessions to the existing inventory search terms. Reject unknown/duplicate parameters, a state outside the closed set and strict GET violations. SQL reads pageItems+1; the full serialized wrapper is responseBytes bounded with adaptive cutting. Refuse a row that cannot fit. No cross-page snapshot under concurrent updates. Internal channels and credentials are excluded, and User Enrollment serials are not searched.

- Agent credential: `fleet.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
    - `cursor` (query)
    - `search` (query)
    - `state` (query)
- Responses: 200 Authorized enrolment read; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 404 Enrolment not found; 409 Conflict; 429 Too Many Requests; 503 Unavailable or response budget exceeded.

## `GET /api/v1/mdm/enrolments/{enrolmentId}`

Read an exact MDM device enrolment

Exact enrolment UUID, never serial matching or agent ownership. FleetRead and strict browser GET rules match the list. Disabled/retired enrolments remain readable with actions disabled. Inventory requires exact current acknowledged queue/result ownership. UUID survives Authenticate, and retained typed DDM facts lack a provable generation witness, so declarativeStatus is unavailable with the unreported typed shape. Availability includes canonical generated schema, issued rights, fresh session and composed runtime. Mutations reauthorize their own guards. Generic iOS remote actions are unavailable; supervised Lost Mode actions are listed under lostMode and use their own routes. Pass view=eligibility to read the enrolment, actions, Lost Mode and any unique verified agent link without inventory, certificates, command history or declarative evidence.

- Agent credential: `fleet.read`.
- Parameters:
    - `Prefer` (header). Fixed value: `return-to-service-choices`. Request the Return to Service readback on the existing action. ADE and profile re-enrolment are qualified independently. The action gives eligible stored Wi-Fi choices for each available mode, or a bounded refusal if neither is available. This GET does not queue a command, issue a profile or refresh evidence.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
    - `enrolmentId` (path, required)
    - `view` (query). Select the lighter eligibility and identity projection without inventory, certificates, command history or declarative evidence.
- Responses: 200 Authorized enrolment read; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 404 Enrolment not found; 409 Conflict; 429 Too Many Requests; 503 Unavailable or response budget exceeded.

## `GET /api/v1/mdm/enrolments/{enrolmentId}/activation-lock`

Read Activation Lock state and bypass-code custody for an enrolment's device

Requires a live browser session holding fleet.read and double-submit CSRF. Never returns the bypass code. Custody follows the device's MDM Authenticate generation: custody is not-watched before the device is seen supervised, pending while the server is fetching the device-generated code, escrowed once a code from the current generation is sealed, missed when the retrieval window (15 days from that Authenticate, Apple's iPhone and iPad bound) ended without one, missed-baseline when the device was first seen already past its window (no alarm), and exhausted when a Mac (no documented window, asked with exponential backoff) left its last allowed fetch unanswered. escrowCurrent is false when the kept code came from an earlier Authenticate generation; a new Authenticate restarts custody. For iPhone and iPad, activationLockEnabled is the DeviceInformation report, null when not reported. For a Mac, the DeviceInformation fields are null and macObservation gives the persisted Apple Business result. This GET does not contact Apple.

- Agent credential: `fleet.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
    - `enrolmentId` (path, required)
- Responses: 200 Custody and state; 400 Invalid request; 401 Invalid browser session or CSRF; 403 fleet.read required; 409 Unknown enrolment; 429 Too Many Requests; 503 Unavailable.

## `POST /api/v1/mdm/enrolments/{enrolmentId}/activation-lock/bypass-code/reveal`

Reveal the escrowed Activation Lock bypass code

Requires device-secrets.reveal (Owner and Admin presets only, never custom roles) and the session's shared step-up window: an identity-provider confirmation inside the fresh-authentication lifetime. An older one is refused 403 step-up-required and the console confirms in place, after which further reveals in the window do not ask again. The body carries the reason alone. One mdm.activation-lock.bypass-code-revealed audit event (escrow id, reason code, step-up step-up-window, never the code) is appended in the reveal transaction; if it cannot be written the reveal fails and returns nothing. Works for a disabled, checked-out or retired enrolment. Response is Cache-Control: no-store.

- Agent credential: `device-secrets.reveal`.
- Parameters: `enrolmentId` (path, required).
- Request body: `application/json` with `reasonCode` (required).
- Responses: 200 The escrowed code; 400 Invalid request or reason code; 401 Invalid browser session or CSRF; 403 device-secrets.reveal and a current step-up window required; error step-up-required when only the window has closed; 409 Unknown enrolment or no escrowed code; 429 Too Many Requests; 503 Unavailable.

## `POST /api/v1/mdm/enrolments/{enrolmentId}/activation-lock/policy`

Queue whether user-linked Activation Lock is allowed on a supervised device

Requires a fresh native Owner or Admin session, double-submit CSRF and canonical same-origin JSON. Queues Settings with the MDMOptions item carrying only ActivationLockAllowedWhileSupervised, for a supervised iOS, iPadOS or macOS device channel whose issued rights include AllowSettings. allowedWhileSupervised true is refused with 409 until a bypass code is escrowed. 202 means queued, never executed. Idempotency-Key is actor-scoped; equal replay returns the original receipt, a different request conflicts.

- Agent credential: any Owner or Admin credential.
- Parameters: `Idempotency-Key` (header, required), `enrolmentId` (path, required).
- Request body: `application/json` with `allowedWhileSupervised` (required).
- Responses: 202 Queued receipt (enrolmentId, commandUuid, allowedWhileSupervised, state, requestedAt); 400 Invalid request or ineligible target; 401 Invalid browser session or CSRF; 403 Fresh native Owner or Admin step-up required; 409 Inactive target, no escrowed code for allow, or idempotency conflict; 429 Too Many Requests; 503 Unavailable.

## `POST /api/v1/mdm/enrolments/{enrolmentId}/activation-lock/server-bypass-code`

Enable organisation-linked Activation Lock

Requires governance.mutate (Owner and Admin presets), the authority that changes the mdm.ade.activationLock setting, on an eligible supervised ADE iPhone or iPad. It needs no step-up. Confirm explicitly. Supply the previous confirmation ID only for a reconfirmed unknown outcome. The response describes this attempt. A device that cannot take the request is refused 409 invalid-state with cause set to one of the serverUnavailable reasons of the status read.

- Agent credential: `governance.mutate`.
- Parameters: `enrolmentId` (path, required).
- Request body: `application/json` with `confirmed` (required), `retryConfirmationId`.
- Responses: 200 Attempt outcome; 400 Invalid request or target; 401 Invalid session or CSRF; 403 governance.mutate required; 409 Attempt or binding changed, or the device is unavailable (cause names the closed reason); 429 Too Many Requests; 503 Unavailable.

## `POST /api/v1/mdm/enrolments/{enrolmentId}/activation-lock/server-bypass-code/reveal`

Reveal the server-created Activation Lock bypass code

Requires device-secrets.reveal (Owner and Admin presets only, never custom roles) and the session's shared step-up window: an identity-provider confirmation inside the fresh-authentication lifetime. An older one is refused 403 step-up-required and the console confirms in place, after which further reveals in the window do not ask again. The body carries the reason alone. The server code is returned only after a source-specific audit commits. Response is Cache-Control: no-store.

- Agent credential: `device-secrets.reveal`.
- Parameters: `enrolmentId` (path, required).
- Request body: `application/json` with `reasonCode` (required).
- Responses: 200 The escrowed code; 400 Invalid request or reason code; 401 Invalid browser session or CSRF; 403 device-secrets.reveal and a current step-up window required; error step-up-required when only the window has closed; 409 Unknown enrolment or no escrowed code; 429 Too Many Requests; 503 Unavailable.

## `GET /api/v1/mdm/enrolments/{enrolmentId}/ade`

Read ADE record alongside independently attributed enrollment

FleetRead reauthorized with projection in one read-only repeatable-read snapshot. DB-clock local observation recency only; no provider call, lifecycle authority or retained-lock guarantee. Assignment and enrollment are independent. No bridge means unknown, not no MDM enrollment; qualified pending means no completed ADE lineage only and may coexist with active. Current signer/issued lineage/authentication generation/enabled actual UUID/channel are required for active. Competing origins fail closed as conflict; no timestamp winner. Positive deletion retained across reset does not retire active enrollment. MDM-to-agent attribution independently requires complete current tuples. No body, Content-Type, Content-Encoding or Idempotency-Key; matching browser CSRF cookie/header even for GET; same-origin Fetch Metadata. No secret material or private handles.

- Agent credential: `fleet.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
    - `enrolmentId` (path, required)
- Responses: 200 Authorized non-authorizing local snapshot; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 404 Record not found; 409 Conflict; 429 Too Many Requests; 503 Storage unavailable or bounded snapshot/response exceeded.

## `POST /api/v1/mdm/enrolments/{enrolmentId}/agent-rollout/retry`

Start another automatic agent enrolment on one Mac now. It needs the same authority as changing the rollout setting: a person must be an Owner or Admin and confirms their sign-in in place when the server asks for it. The Mac must still qualify.

- Agent credential: `approve_device_enrollment`.
- Parameters:
    - `Origin` (header). Must match the configured origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
    - `enrolmentId` (path, required)
- Responses: 202 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; confirm in place if step-up is required; 404 MDM enrolment not found; 409 agent-rollout-in-progress: one is already running on this Mac. agent-rollout-not-eligible: the Mac does not qualify now; 429 Too Many Requests; 503 Unavailable.

## `GET /api/v1/mdm/enrolments/{enrolmentId}/app-auto-patch`

Read App Auto-Patch on one Mac

Requires fleet.read. The Mac's own row of the App Auto-Patch assignments, with the titles App Auto-Patch holds there now. A title is reserved before it starts, active while App Auto-Patch may update it, and stopping until the Mac has gone back to ignoring it. lastReportAt is when the Mac's agent last read App Auto-Patch's state for one of those titles, however long ago, and null when it has not. An empty rolloutState, observedInstallation or installedBuild means nothing is known yet. No assignment or group is named, and nothing is asked of the Mac.

- Agent credential: `fleet.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must exactly match the paired CSRF cookie
    - `enrolmentId` (path, required)
- Responses: 200 App Auto-Patch on the Mac; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 404 No such current Mac enrolment; 409 Conflict; 429 Too Many Requests; 503 Service unavailable.

## `GET /api/v1/mdm/enrolments/{enrolmentId}/applications`

Read an enrolment's enterprise package deliveries

Requires a live browser session holding fleet.read and the paired CSRF cookie and X-CSRF-Token, GET included. No body, query, Content-Type or Idempotency-Key. Newest first, at most 50, truncated when older ones exist. Each delivery reports three separate facts: queued (the server's queue entry), acknowledgement (what the Mac answered to InstallEnterpriseApplication) and verification (a fresh inventory answer after acknowledgement). An acknowledgement is never installation. The package download URL is not returned. observedVersion is what the latest verification answer reported for the bundle; observedAt with a null version means that answer reported none. A package with no inventoried app bundle cannot be verified and ends not-verified. Deliveries made through the agent declaration route are not listed here.

- Agent credential: `fleet.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
    - `enrolmentId` (path, required)
- Responses: 200 Deliveries; 400 Invalid request; 401 Invalid browser session or CSRF; 403 fleet.read required; 404 Unknown enrolment; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `GET /api/v1/mdm/enrolments/{enrolmentId}/commands`

Read MDM command history for an exact device enrolment

FleetRead is reauthorized in a read-only transaction. Newest queue time first. A single cursor continues the list; alternatively commandUuid finds the exact row identified by an action receipt. Sent means the server offered the command, not that the device ran it. Acknowledged is the device response, not proof of the effect. A Settings command is failed when the device acknowledged it but refused a setting inside it, and the reason names that setting. Failure carries the device's error domain and numeric code when it reported them. Failure reasons are safe server wording, never raw device text or command bodies.

- Agent credential: `fleet.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
    - `commandUuid` (query)
    - `cursor` (query)
    - `enrolmentId` (path, required)
- Responses: 200 Authorized enrolment read; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 404 Enrolment not found; 409 Conflict; 429 Too Many Requests; 503 Unavailable or response budget exceeded.

## `POST /api/v1/mdm/enrolments/{enrolmentId}/commands/cancel-pending`

Cancel all pending MDM commands for an enrolment

Requires device.commands.cancel and same-origin JSON with CSRF or an admitted agent credential. Only queued commands, including deferred commands not re-offered after NotNow, are cancelled. A command already in flight cannot be recalled.

- Agent credential: `device.commands.cancel`.
- Parameters: `enrolmentId` (path, required).
- Request body: `application/json`.
- Responses: 200 Cancellation count; 400 Invalid request; 401 Invalid session or CSRF; 403 Cancellation capability required; 409 No matching pending command or enrolment; 429 Too Many Requests; 503 Unavailable.

## `POST /api/v1/mdm/enrolments/{enrolmentId}/commands/{commandUuid}/cancel`

Cancel one pending MDM command

Requires device.commands.cancel and same-origin JSON with CSRF or an admitted agent credential. Only queued commands, including deferred commands not re-offered after NotNow, are cancelled. A command already in flight cannot be recalled.

- Agent credential: `device.commands.cancel`.
- Parameters: `commandUuid` (path, required), `enrolmentId` (path, required).
- Request body: `application/json`.
- Responses: 200 Cancellation count; 400 Invalid request; 401 Invalid session or CSRF; 403 Cancellation capability required; 409 No matching pending command or enrolment; 429 Too Many Requests; 503 Unavailable.

## `GET /api/v1/mdm/enrolments/{enrolmentId}/configuration`

Read every configuration source for an enrolment: layer entries, direct profile intents, and direct or cohort declarations

Requires fleet.read reauthorized in the read snapshot. Accepted provenance is historical; latest evaluation and delivery workflow never prove current device application. Entries are the accepted layer generation. Intents are direct profile intents and operator-authored declarations assigned directly or by a cohort. When the materialised cohort assignment was targeted through All devices (macOS), its sourceKind is all-devices. An accepted standing profile selector appears as standing-all-devices when it wins, including for iPhone and iPad. An excluded enrolment does not get that claim, and a winning device exception retains its device provenance. A declaration state is the builder library word (OK, WARN, FAIL) taken only from a status report of the device's current authentication generation, and is null for a profile intent because profile workflow evidence is not generation-bound. Each intent also names its display name (null when none was set), its content revision by stored id (revisionId: a declaration's current revision, or a profile's desired body, or its applied body while a removal is in flight; null when no body is recorded) and its Apple type (type for a declaration; payloadTypes for a profile). No body digest or server token is returned. Device and user-channel enrolments are readable; a user-channel enrolment has no layer state. settingOverlaps warns about each setting that two or more payloads assigned to the enrolment both set (a declaration and a profile carrying the same Apple setting, two profiles of one payload type, or two settings declarations of one type): it names each payload (kind, the assignment id its intent is listed under, identifier, display name) and the Apple key it writes. Only keys Apple's schema defines are compared or named. An overlap never refuses an assignment; Apple's merge or precedence for the setting decides the device's value. It lists at most the read's item budget, and settingOverlapsTruncated is true when more exist. singleCopyClashes lists, on an iPhone or iPad, each payload type Apple allows only once that two or more assigned profiles carry, naming the profiles: only one of them can install, so put the payload in one profile. Such a type is left out of settingOverlaps between those profiles. It refuses no assignment. No payloads, server tokens or raw values are returned. Query, body, Content-Type, Content-Encoding and Idempotency-Key are refused. Every other list fails closed on overflow without truncation.

- Agent credential: `fleet.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
    - `enrolmentId` (path, required)
- Responses: 200 Layer entries (accepted source history, observations explicitly unavailable), direct and cohort intents, and the separate latest evaluation; 400 Invalid request; 401 Unauthenticated; 403 Forbidden; 404 Missing enrolment; 409 Conflict; 429 Too Many Requests; 503 Unavailable or over budget; no partial view substituted.

## `GET /api/v1/mdm/enrolments/{enrolmentId}/configuration/settings`

Read effective settings and their sources

Requires fleet.read on this enrolment. Returns named settings and precedence without values.

- Agent credential: `fleet.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
    - `enrolmentId` (path, required)
- Responses: 200 Required settings, other claims and selection rules; 400 Invalid request; 401 Unauthenticated; 403 Forbidden; 404 Missing enrolment; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `GET /api/v1/mdm/enrolments/{enrolmentId}/configuration/settings/values`

Read effective settings and their sources

Requires a fresh Owner or Admin session. The value view is audited and secrets remain masked.

- Agent credential: any Owner or Admin credential.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
    - `enrolmentId` (path, required)
- Responses: 200 Required settings, other claims and selection rules; 400 Invalid request; 401 Unauthenticated; 403 Forbidden; 404 Missing enrolment; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `POST /api/v1/mdm/enrolments/{enrolmentId}/declarative-management`

Request declarative-management enablement

Requires OperationsCreate authority on the signed-in session (no passkey step-up) and the literal acknowledgement. Declarative device management cannot be turned off on this channel; it can only be emptied. A 202 confirms queue acceptance only, not device reconciliation. Same-key replay returns the original command UUID, token and timestamp; a new key requests another current-token sync. Browser authentication, including every replay, requires a credential-backed OperationsCreate session (Owner, Admin or Operator under the current capability matrix), the paired session/CSRF cookies and X-CSRF-Token. Requests have no query string or Content-Encoding header. A key belongs to the actor across all four routes and survives session refresh; reuse with a different operation, target or request is a 409. Success receipts do not expire, replay returns the original status/body without new effects or audit, and failed transactions leave the key retryable.

- Agent credential: `operations.create`.
- Parameters:
    - `Idempotency-Key` (header, required). Exactly one visible ASCII key with no commas or spaces; replays the exact durable response for this actor and request.
    - `Origin` (header). Must equal the configured canonical HTTPS console origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
    - `enrolmentId` (path, required). Canonical non-zero UUID text.
- Request body: `application/json` with `acknowledgeIrreversible` (required).
- Responses: 202 Accepted; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Dependency unavailable.

## `POST /api/v1/mdm/enrolments/{enrolmentId}/declarative-management/sync`

Request declarative-management synchronization

Requires mdm.remote-operations on the normal signed-in browser session, without step-up. Authority is checked again inside the effect transaction before and after the idempotency receipt lock, after the manifest and delivery-target locks, and before commit. This operation only requests synchronization for an already-enabled channel; it never enables DDM or creates a manifest. A 202 confirms queue acceptance only, not device reconciliation. The response and durable replay preserve the manifest token captured by the committed request. Equal-key replay returns the original committed response without a new command, queue row, wake, audit event or receipt. Missing or inactive DDM state is rejected.

- Agent credential: `mdm.remote-operations`.
- Parameters:
    - `Idempotency-Key` (header, required). Exactly one visible ASCII key with no commas or spaces; replays the exact durable response for this actor and request.
    - `Origin` (header). Must equal the configured canonical HTTPS console origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
    - `enrolmentId` (path, required). Canonical non-zero UUID text.
- Request body: `application/json`.
- Responses: 202 Accepted; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Dependency unavailable.

## `POST /api/v1/mdm/enrolments/{enrolmentId}/destructive-commands`

Queue Lock, Erase or ClearPasscode for one enrolled Mac, iPhone or iPad

Requires device.destructive (Owner or Admin among presets), double-submit CSRF and canonical same-origin JSON. The serving router requires a live identity-provider session on an active identity and connection. Lock needs no step-up; Erase and ClearPasscode need current step-up. In the alternate passkey composition, a credential-backed session needs fresh proof (an Owner's credential must be native). Authority is rechecked inside the transaction after receipt and target locks. confirmation must equal exactly 'LOCK &lt;enrolmentId&gt;', 'ERASE &lt;enrolmentId&gt;' or 'CLEAR PASSCODE &lt;enrolmentId&gt;'. Browser sessions must also send confirmationSerial, the exact current serial of that enrolment, which must not be shared with another active device channel. Only an admitted agent credential may omit confirmationSerial. Mac (macOS 27 or later, Apple silicon, device channel, not User Enrollment): DeviceLock requires a six-digit pin and accepts message and phoneNumber; EraseDevice always sends ObliterationBehavior DoNotObliterate and takes no option. iPhone and iPad: DeviceLock accepts message and phoneNumber (not on Shared iPad); EraseDevice accepts preserveDataPlan and disallowProximitySetup; ClearPasscode needs an UnlockToken escrowed by the current enrolment and is refused for User Enrollment and Shared iPad. The issued access right is checked. The pin and the UnlockToken are never stored in clear, audited, logged or returned; pin enters the idempotency fingerprint only as a digest keyed by the instance data key. 202 means queued, never executed. Audit records the command and closed option flags only. Idempotency-Key is actor-scoped; equal replay returns the original receipt, and any differing request, including a different pin, conflicts. An EraseDevice request carrying a returnToService intent requires the separate confirmation 'RETURN TO SERVICE &lt;enrolmentId&gt;'. The active, supervised iPhone or iPad needs a current supported OS observation, issued erase rights and an available stored Wi-Fi-only profile with no template variables. Mode ade requires a qualified unattended ADE assignment. Mode profile also requires Owner or Admin profile issuance authority and creates a single fresh enrolment profile for this device, without bootstrap escrow, app preservation or enrolment retry. User Enrollment and Shared iPad are refused. No profile or escrow content is accepted. This intent never queues or falls back to ordinary erase.

- Agent credential: `device.destructive`.
- Parameters: `Idempotency-Key` (header, required), `enrolmentId` (path, required).
- Request body: `application/json` with `command` (required), `confirmation` (required), `confirmationSerial`, `disallowProximitySetup`, `message`, `phoneNumber`, `pin`, `preserveDataPlan`, `returnToService`.
- Responses: 202 Command receipt (enrolmentId, commandUuid, command, state, requestedAt): queued, never executed. For iPhone or iPad Lock or Erase without a fresh OS-version observation, the server attempts a refresh and may wait up to 60 seconds for an answer. If no fresh observation is available, an otherwise eligible command can still queue. A fresh observation can show the command is ineligible. The receipt does not report observation freshness; 400 Invalid request, confirmation mismatch (parameter confirmation) or ineligible target; 401 Invalid browser session or CSRF; 403 device.destructive authority and the session proof required for the command; 409 Inactive or retired target, or idempotency conflict; 429 Too Many Requests; 503 Unavailable.

## `POST /api/v1/mdm/enrolments/{enrolmentId}/filevault/reveal-approval`

Review or confirm one agent FileVault reveal

Browser only. The credential's issuer, an Owner or Admin with recent confirmation, reviews one device and key generation, then confirms the draft in the same session. No custody is opened. The approval expires and may be used only once by the reviewed credential.

- Parameters:
    - `Origin` (header, required). Must match the configured origin.
    - `Sec-Fetch-Mode` (header, required). Fixed value: `cors`
    - `Sec-Fetch-Site` (header, required). Fixed value: `same-origin`
    - `X-CSRF-Token` (header, required). Must match the paired CSRF cookie.
    - `enrolmentId` (path, required)
- Request body: `application/json`.
- Responses: 200 Uncached review, without key material; 201 Uncached one-use reference; 400 Invalid request; 401 Invalid browser session or CSRF; 403 Refused; step-up-required when only the Owner or Admin confirmation has aged; 503 Unavailable or unknown commit outcome; not retryable.

## `GET /api/v1/mdm/enrolments/{enrolmentId}/local-admin`

Read the managed local administrator and its password custody for an enrolment's device

Requires a live browser session holding fleet.read and double-submit CSRF. Never returns a password or hash. Every version described is this enrolment's own. account is the managed administrator and primary account role this enrolment's AccountConfiguration created in the device's current MDM Authenticate generation (a wiped Mac that runs Setup Assistant again gets a new one), else its latest one. currentCredentialId names only a confirmed password in the current generation. credentials lists every version the device holds or may hold (every state but failed), then at most the 20 newest failed versions, newest first; no history hides the current version. Each custody version is pending until its AccountConfiguration or SetAutoAdminPassword is answered, then current (acknowledged), failed (refused or never sent; the previous version stays current) or uncertain (sent but unanswered; the device may hold it). An acknowledged rotation supersedes every other version; superseded passwords stay revealable because Apple changes only the login password of an administrator that holds a secure token. The server queues rotation at the earlier of the confirmed password's age limit and the first-reveal deadline of any version that may still be the current login password (rotationDueAt). rotationBlockedReason: no-managed-account (MDM never created this administrator; Apple's SetAutoAdminPassword cannot change it), change-open, account-guid-unknown (the device's own DeviceInformation AutoSetupAdminAccounts answer from its current MDM Authenticate generation does not name exactly one account with the managed short name), generation-unknown, rotation-not-confirmed (the Mac refused or did not answer an automatic rotation; manual retry is still available).

- Agent credential: `fleet.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
    - `enrolmentId` (path, required)
- Responses: 200 Status; 400 Invalid request or ineligible target; 401 Invalid browser session or CSRF; 403 fleet.read required; 409 Unknown target or conflicting custody state; 429 Too Many Requests; 503 Unavailable.

## `POST /api/v1/mdm/enrolments/{enrolmentId}/local-admin/reveal`

Reveal one managed local administrator custody version's password

Requires device-secrets.reveal (Owner and Admin presets only) and a recent confirmation on the same browser session, double-submit CSRF and canonical same-origin JSON. Only a version of this enrolment is found through it. Every version except a failed one is revealable, including a superseded one (it may still be the secure-token password) and one from an earlier MDM Authenticate generation (generationCurrent false). One mdm.local-admin.password-revealed audit event (version id, state, reason code, never the password) is appended in the reveal transaction; if it cannot be written the reveal fails and returns nothing. Response is Cache-Control: no-store.

- Agent credential: `device-secrets.reveal`.
- Parameters: `enrolmentId` (path, required).
- Request body: `application/json` with `credentialId` (required), `reasonCode` (required).
- Responses: 200 The password; 400 Invalid request or ineligible target; 401 Invalid browser session or CSRF; 403 Device-secrets authority required. Returns step-up-required when only the browser confirmation is missing or too old; 409 Unknown target or conflicting custody state; 429 Too Many Requests; 503 Unavailable.

## `POST /api/v1/mdm/enrolments/{enrolmentId}/local-admin/rotations`

Queue a managed local administrator password rotation

Requires device-secrets.reveal (Owner and Admin presets only) and a recent confirmation on the same browser session, double-submit CSRF and canonical same-origin JSON (an empty object). Queues SetAutoAdminPassword for the administrator this enrolment's AccountConfiguration created, named by the GUID the device itself reported. The server generates and seals the new password; the queued command holds only a sealed placeholder and the salted SHA-512 PBKDF2 hash exists only at delivery. A refused or unanswered rotation leaves the previous version current and revealable. One change may be open per device. 202 means queued, never executed. Idempotency-Key is actor-scoped; equal replay returns the original receipt.

- Agent credential: `device-secrets.reveal`.
- Parameters: `Idempotency-Key` (header, required), `enrolmentId` (path, required).
- Request body: `application/json`.
- Responses: 202 Queued receipt; 400 Invalid request or ineligible target; 401 Invalid browser session or CSRF; 403 Device-secrets authority required. Returns step-up-required when only the browser confirmation is missing or too old; 409 Unknown target or conflicting custody state; 429 Too Many Requests; 503 Unavailable.

## `GET /api/v1/mdm/enrolments/{enrolmentId}/location`

Read the retained Lost Mode location fix

Requires a fresh credential-backed session holding mdm.location.read (Owner with a native credential, or Admin) and double-submit CSRF. Only the last fix is retained, for the mdm.lostMode.locationRetentionSeconds runtime setting (default 7 days, 1 hour to 7 days); an expired fix is deleted and never returned. Every read, with or without a fix, appends one audit event that records only whether a fix was present.

- Agent credential: `mdm.location.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
    - `enrolmentId` (path, required)
- Responses: 200 Retained fix or null; 400 Invalid request or ineligible target; 401 Invalid browser session or CSRF; 403 Fresh mdm.location.read authority required; 409 Unknown enrolment, or an inactive or retired holder (enrolment disabled or checked out, or its device channel retired); refused before any read or audit; 429 Too Many Requests; 503 Unavailable.

## `GET /api/v1/mdm/enrolments/{enrolmentId}/lock-readiness`

Read whether recovery may rely on the held Recovery Lock and Activation Lock credentials

Requires a live browser session holding fleet.read and double-submit CSRF. Value-free. A credential from an earlier MDM Authenticate generation (re-enrolment or managed migration) is stale and never ready; only a verified Recovery Lock version and a bypass code escrowed from the device's current generation and active enrolment are ready. For a direct read, use a live Owner- or Admin-issued agent credential admitted for this operation as a bearer instead of a browser session. Do not send cookies, CSRF, Origin or Fetch Metadata headers. The server rechecks the agent grant in the read transaction.

- Agent credential: `fleet.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
    - `enrolmentId` (path, required)
- Responses: 200 Readiness; 400 Invalid request or ineligible target; 401 Invalid browser session, CSRF or agent credential; 403 fleet.read required for browser sessions; a live grant for this operation required for agent credentials; 409 Unknown enrolment or conflicting custody state; 429 Too Many Requests; 503 Unavailable.

## `POST /api/v1/mdm/enrolments/{enrolmentId}/lost-mode`

Queue a Lost Mode command for a supervised iPhone or iPad

Requires a fresh credential-backed session holding mdm.lost-mode.manage (Owner with a native credential, or Admin), double-submit CSRF and canonical same-origin JSON. Rechecked inside the transaction after receipt and target locks. Only EnableLostMode, PlayLostModeSound, DeviceLocation and DisableLostMode are supported, on a supervised iOS or iPadOS device channel; User Enrollment is refused. EnableLostMode needs message or phoneNumber; footnote is optional; other commands take no text. 202 means queued, never executed. Audit records the command kind only: never the message, phone number or footnote. While in Lost Mode a device answers other commands with 12078 and the queue parks them with a lost-mode alarm. Idempotency-Key is actor-scoped; equal replay returns the original receipt, differing requests conflict.

- Agent credential: `mdm.lost-mode.manage`.
- Parameters: `Idempotency-Key` (header, required), `enrolmentId` (path, required).
- Request body: `application/json` with `command` (required), `footnote`, `message`, `phoneNumber`.
- Responses: 202 Queued command receipt (enrolmentId, commandUuid, command, state, requestedAt); 400 Invalid request or ineligible target; 401 Invalid browser session or CSRF; 403 Fresh mdm.lost-mode.manage authority required; 409 Inactive target or idempotency conflict; 429 Too Many Requests; 503 Unavailable.

## `GET /api/v1/mdm/enrolments/{enrolmentId}/operator-metadata`

Read an organisation-owned enrolment's current holder, its history and operator details

- Agent credential: `fleet.metadata.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
    - `enrolmentId` (path, required)
- Responses: 200 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `POST /api/v1/mdm/enrolments/{enrolmentId}/operator-metadata/details`

Edit the explicitly named operator fields, clearing any sent as null

- Agent credential: `fleet.metadata.manage`.
- Parameters:
    - `Idempotency-Key` (header, required)
    - `Origin` (header). Must match the configured origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
    - `enrolmentId` (path, required)
- Request body: `application/json`.
- Responses: 200 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `POST /api/v1/mdm/enrolments/{enrolmentId}/operator-metadata/directory`

Assign, share or clear the exact enrolment's current directory holder

- Agent credential: `fleet.metadata.manage`.
- Parameters:
    - `Idempotency-Key` (header, required)
    - `Origin` (header). Must match the configured origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
    - `enrolmentId` (path, required)
- Request body: `application/json` with `action` (required), `userName`.
- Responses: 200 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 Conflict; 422 Unprocessable Entity; 429 Too Many Requests; 503 Unavailable.

## `GET /api/v1/mdm/enrolments/{enrolmentId}/recovery-lock`

Read Recovery Lock support, custody versions and readiness for an enrolment's device

Requires a live browser session holding fleet.read and double-submit CSRF. Never returns a password. support and reason are the lock read model's Recovery Lock verdict; enabled is the device's own SecurityInfo IsRecoveryLockEnabled report. Each custody version is pending until SetRecoveryLock is answered, verifying until VerifyRecoveryLock confirms the new password, then current, cleared, failed (refused; the previous version stays current) or uncertain (the device may hold either password). A password an acknowledged clear removed is retiring, and stays revealable until a SecurityInfo answer from the device's current MDM Authenticate generation, received after the clear, reports the lock off; it is superseded from then on. An adopt version is a stale password re-bound to the current generation: verifying until VerifyRecoveryLock answers, then current, or failed for any answer other than PasswordVerified=true. generationCurrent is false for a version from an earlier MDM Authenticate generation or enrolment. readiness is ready only for a verified current-generation version the device's later report does not contradict. credentials lists every version the device may still hold, then the newest 20 of the rest. The device's active enrolment sees the whole device channel; any other enrolment sees only its own versions. revealable is false for a version this enrolment may not reveal.

- Agent credential: `fleet.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
    - `enrolmentId` (path, required)
- Responses: 200 Status; 400 Invalid request or ineligible target; 401 Invalid browser session or CSRF; 403 fleet.read required; 409 Unknown enrolment or conflicting custody state; 429 Too Many Requests; 503 Unavailable.

## `POST /api/v1/mdm/enrolments/{enrolmentId}/recovery-lock/changes`

Queue a Recovery Lock set, rotation, clear, re-verification or adoption

Requires a live Owner or Admin browser session with recent confirmation from the identity provider, double-submit CSRF and canonical same-origin JSON, for an active Apple silicon macOS device-channel enrolment whose issued rights include DeviceLockAndRemovePasscode. The server generates every new password and seals it; the request never carries one and the queued command holds only a sealed placeholder built at delivery. set needs no held current version and a device that does not report a lock; rotate and clear present the current version's password; verify (with credentialId) re-checks an uncertain version; adopt (with credentialId) presents a version stored under an earlier MDM Authenticate generation or enrolment in VerifyRecoveryLock, for a Mac that re-enrolled without erase and kept its lock, and makes a current-generation copy of it current only on PasswordVerified=true. adopt is refused unless no current-generation version is held and the device reported its lock set in a SecurityInfo answer received during its current generation. Only adopt ever presents a stale password. One change may be open per device. 202 means queued, never executed. Idempotency-Key is actor-scoped; equal replay returns the original receipt, a different request conflicts.

- Agent credential: any Owner or Admin credential.
- Parameters: `Idempotency-Key` (header, required), `enrolmentId` (path, required).
- Request body: `application/json` with `operation` (required), `credentialId`.
- Responses: 202 Queued receipt (enrolmentId, credentialId, commandUuid, operation, state, requestedAt); 400 Invalid request or ineligible target; 401 Invalid browser session or CSRF; 403 Owner or Admin role and recent identity-provider confirmation required. If only the confirmation is missing or too old, returns step-up-required; confirm in place before retrying; 409 Unknown enrolment or conflicting custody state; 429 Too Many Requests; 503 Unavailable.

## `POST /api/v1/mdm/enrolments/{enrolmentId}/recovery-lock/reveal`

Reveal one Recovery Lock custody version's password

Requires a live Owner or Admin browser session with recent confirmation from the identity provider, double-submit CSRF and canonical same-origin JSON. A pending, verifying, current, uncertain or retiring version is revealable, including one from an earlier MDM Authenticate generation (generationCurrent false); a failed, superseded or cleared one is not. Only the enrolment that owns the version, including after it is disabled, checked out or retired, or the device's active enrolment reading a version stored under an earlier enrolment, may reveal it; any other enrolment id gets the unknown-enrolment 409. One mdm.recovery-lock.password-revealed audit event (version id, state, reason code, never the password) is appended in the reveal transaction; if it cannot be written the reveal fails and returns nothing. Response is Cache-Control: no-store.

- Agent credential: any Owner or Admin credential.
- Parameters: `enrolmentId` (path, required).
- Request body: `application/json` with `credentialId` (required), `reasonCode` (required).
- Responses: 200 The password; 400 Invalid request or ineligible target; 401 Invalid browser session or CSRF; 403 Owner or Admin role and recent identity-provider confirmation required. If only the confirmation is missing or too old, returns step-up-required; confirm in place before retrying; 409 Unknown enrolment or conflicting custody state; 429 Too Many Requests; 503 Unavailable.

## `POST /api/v1/mdm/enrolments/{enrolmentId}/remote-operations`

Queue a token-free Apple MDM remote operation

Composed whenever Apple MDM is. Browser requests require double-submit CSRF and canonical same-origin JSON. RestartDevice requires mdm.remote-operations (Owner, Admin or Operator). ShutDownDevice, EnableRemoteDesktop, DisableRemoteDesktop, UnlockUserAccount and DeleteUser additionally require device.destructive (Owner or Admin for this route) and session step-up. DeviceConfigured remains available to Owners and Admins only. RemoveManagement requires browser Owner or Admin with device.destructive and in-session step-up, or a live full-access Owner or Admin agent credential with no browser session. Scoped tokens and Operators cannot remove management. Authority is rechecked inside the transaction after receipt and target locks. A supported observed OS version, device channel and issued profile rights are required. RestartDevice and ShutDownDevice also support supervised iPhone and iPad device enrolments with a current signed enrolment identity. Mobile ShutDownDevice requires browser step-up for human callers. A live full-access Owner or Admin agent credential may queue it without a browser session if the issuer holds mdm.remote-operations and device.destructive. The command and its audit event link to that credential use. RemoveManagement queues RemoveProfile only for the server-issued management profile on the exact active Mac, iPhone or iPad device enrolment, not User Enrollment. Non-removable and unknown ADE profile settings are refused. Only device CheckOut confirms removal; read removeManagement on the enrolment detail. Apart from DeviceConfigured, the remaining commands are macOS-only and retain their command-specific supervision requirements. DeleteUser deletes the one local account named by userName on a supervised Mac device enrolment; Apple supports neither forced nor all-users deletion on macOS, so neither is accepted. A full-access Owner or Admin agent credential may queue DeleteUser only if the issuer holds mdm.remote-operations and device.destructive. DeviceConfigured releases an Automated Device Enrollment Mac, or supervised iPhone or iPad, waiting in Setup Assistant: it requires an ADE enrolment and conflicts while a DeviceConfigured for the enrolment is queued, in flight or acknowledged; an expired or failed one may be replaced. 202 means queued, never executed. Audit contains no account name. Idempotency-Key is actor-scoped; equal replay returns the original receipt, differing requests conflict. Enhanced logging, Lock and Erase are excluded.

- Agent credential: any Owner or Admin credential.
- Parameters: `Idempotency-Key` (header, required), `enrolmentId` (path, required).
- Request body: `application/json` with `command` (required), `userName`.
- Responses: 202 Queued command receipt (enrolmentId, commandUuid, command, state, requestedAt); 400 Invalid request or unsupported observed target; 401 Invalid browser session or CSRF; 403 Command authority required; step-up-required when session confirmation alone is missing or too old; 409 Inactive target, idempotency conflict, an outstanding DeviceConfigured, or an outstanding or ineligible management removal; 429 Too Many Requests; 503 Unavailable.

## `POST /api/v1/mdm/enrolments/{enrolmentId}/settings-commands`

Queue a one-time Settings item or device command

Composed whenever Apple MDM is. On a signed-in OIDC session, Apple Settings items for iPhone and iPad require mdm.remote-operations. Mac, Apple TV and Apple Vision DeviceName and the stand-alone commands retain routine Owner or Admin authority. Authority is checked before target locks and rechecked after waits, on replay and before commit. Requires a persisted device-channel target outside User Enrollment and the generated Apple support of every key sent. Only DeviceName is available on Mac, Apple TV and Apple Vision. A Mac receives HostName too when the name forms a supported DNS label. Settings items need the issued AllowSettings right; DataRoaming and PersonalHotspot also need AllowQueryNetworkInformation. On iPhone and iPad, DeviceName, TimeZone (iOS 14 or later), Wallpaper and Bluetooth need supervision. AppAnalytics shares app analytics with developers, and DiagnosticSubmission sends diagnostics to Apple; both items are available only on a supervised Shared iPad's device channel. DataRoaming affects the primary SIM; enabling it also enables voice roaming; users may change these settings later. RefreshCellularPlans sends the carrier eSIM server URL as given and needs no access right. ClearRestrictionsPassword needs a supervised device that is not a Shared iPad and the typed confirmation; in iOS 12.2 and later it disables Screen Time when its settings are shared through iCloud and otherwise clears only the passcode. On a Shared iPad (an iPad whose current DeviceInformation answer reported IsMultiUser), the SharedDeviceConfiguration Settings item sets the storage quota, expected users, session timeouts, temporary sessions, sign-in domains, online authentication grace period, language setup and passcode policy; each key is optional, sends only when set and needs the iPadOS version Apple names for it. LogOutUser signs out the current user; MDM commands then pause for up to 2 minutes. DeleteUser removes one user named as the device lists it, or every user; without forceDeletion the device keeps a user with data still to sync and reports an error. LogOutUser and DeleteUser are stand-alone commands with routine Owner or Admin authority. 202 means durable queued intent, not execution, hardware support or sustained enforcement. Receipt and audit name the command and, for Settings, the item, and never a value, image or URL. Same actor/key replay requires current eligible target and authority; a changed request conflicts. No automatic retry, readback, cancellation or push-delivery claim.

- Agent credential: any Owner or Admin credential.
- Parameters:
    - `Content-Type` (header, required). Fixed value: `application/json`
    - `Idempotency-Key` (header, required)
    - `Origin` (header). Must exactly equal the configured canonical origin
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must exactly match the paired CSRF cookie
    - `enrolmentId` (path, required)
- Request body: `application/json`.
- Responses: 202 Queued receipt: enrolmentId, commandUuid, command, item (null unless command is Settings), state, requestedAt; 400 Malformed request, confirmation mismatch (parameter confirmation), unsupported target or missing issued right; 401 Invalid browser session or CSRF; 403 Settings action authority required; 409 Absent/inactive target, missing issued-rights provenance or replay conflict; 429 Too Many Requests; 503 Unavailable.

## `GET /api/v1/mdm/enrolments/{enrolmentId}/setup-progress`

Read the setup tasks of a Mac's device enrolment

Requires fleet.read reauthorized in the read snapshot. Always lists four tasks in order: enrolment, agent, policy and software. Nothing is stored for this read: each state comes from evidence of the device channel's current authentication generation, so a wiped Mac starts again and evidence from before the wipe completes nothing. There is no overall verdict, and enrolment alone completes no other task. The agent task is not-required unless the Mac is matched with an agent or an agent package was requested for it. The policy task on an MDM-only Mac uses the first profile install the Mac acknowledged or declaration it reported valid. A match, endpoint liveness and package delivery do not establish authenticated agent contact for this enrolment and generation. Unproven contact is unknown without a time or source. Agent policy acknowledgement requires its own generation-bound evidence; otherwise it is unknown. The software task reports the least advanced required item: a catalogue item assigned to the Mac, or, where none is assigned, a one-off signed package delivered to it (source delivery). Self-service packages are never required. A queued, sent or acknowledged install is waiting; only an observed version is done, and that is the expected version or, for a catalogue item, a newer one. failed means the Mac or the server refused it, expired means its time ran out, and no-contact means the task has waited 3600 seconds on a device that has not been in contact in that time. evidencedAt is when the reported evidence was made, null when there is none. required and observed count the evaluated items, at most 25, and truncated says more are required. Query, body, Content-Type, Content-Encoding and Idempotency-Key are refused.

- Agent credential: `fleet.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
    - `enrolmentId` (path, required)
- Responses: 200 The four setup tasks; 400 Invalid request; 401 Unauthenticated; 403 Forbidden; 404 No such Mac enrolment or no unique agent-to-Mac match; 409 Conflict; 429 Too Many Requests; 503 Unavailable or over budget.
