---
kind: reference
reader: integrator
---

# API: settings

Generated from the served OpenAPI document. See the [API reference](index.md) for authentication.

## `GET /api/v1/settings/device-views`

Read device view preferences

Requires fleet.read. Only admins with governance.mutate receive views published by other admins.

- Agent credential: `fleet.read`.
- Parameters: `X-CSRF-Token` (header).
- Responses: 200 Device view preferences; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `PUT /api/v1/settings/device-views`

Save device view preferences

Replaces only the caller's preferences, and only if the revision matches (0 for first save). Null columns use the defaults. A view is private unless explicitly shared; publishing requires governance.mutate as well as fleet.read.

- Agent credential: `fleet.read`.
- Parameters: `X-CSRF-Token` (header).
- Request body: `application/json` with `columns` (required), `expectedRevision` (required), `views` (required).
- Responses: 200 Device view preferences; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 409 The saved preferences changed; reload before writing; 429 Too Many Requests; 503 Unavailable.

## `GET /api/v1/settings/git-credential`

Read whether a repository token is saved

Requires governance.read.

- Agent credential: `governance.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
- Responses: 200 Whether a token is saved. The token is never returned; 400 Invalid request; 401 Invalid browser session or CSRF; 403 Missing authority or confirmation; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `PUT /api/v1/settings/git-credential`

Replace or remove the repository token

Requires governance.mutate. A browser needs recent session confirmation. The token reads the configuration repository saved in Settings, and is sent only to the GitHub API. Saving null removes it.

- Agent credential: `governance.mutate`.
- Parameters:
    - `Origin` (header)
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
- Request body: `application/json` with `expectedRevision` (required), `token` (required).
- Responses: 200 Whether a token is saved. The token is never returned; 400 Invalid request; 401 Invalid browser session or CSRF; 403 Missing authority or confirmation; 409 Changed since it was read; 429 Too Many Requests; 503 Unavailable.

## `GET /api/v1/settings/git-proposal-token`

Read whether a proposal token is saved

Requires governance.read.

- Agent credential: `governance.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
- Responses: 200 Whether a token is saved. The token is never returned; 400 Invalid request; 401 Invalid browser session or CSRF; 403 Missing authority or confirmation; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `PUT /api/v1/settings/git-proposal-token`

Replace or remove the proposal token

Requires governance.mutate. A browser needs recent session confirmation. This optional token can write contents and open pull requests in the saved GitHub repository. Reads never use it. Saving null removes it.

- Agent credential: `governance.mutate`.
- Parameters:
    - `Origin` (header)
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
- Request body: `application/json` with `expectedRevision` (required), `token` (required).
- Responses: 200 Whether a token is saved. The token is never returned; 400 Invalid request; 401 Invalid browser session or CSRF; 403 Missing authority or confirmation; 409 Changed since it was read; 429 Too Many Requests; 503 Unavailable.

## `GET /api/v1/settings/git-webhook`

Read whether a GitHub webhook secret is saved

Requires governance.read.

- Agent credential: `governance.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
- Responses: 200 Whether a webhook secret is saved; 400 Invalid request; 401 Invalid browser session or CSRF; 403 Missing authority or confirmation; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `PUT /api/v1/settings/git-webhook`

Create, replace or remove the GitHub webhook secret

Requires governance.mutate. A browser needs recent session confirmation. enabled true creates a new secret and returns it once. An earlier secret stops working. enabled false removes it.

- Agent credential: `governance.mutate`.
- Parameters:
    - `Origin` (header)
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
- Request body: `application/json` with `enabled` (required), `expectedRevision` (required).
- Responses: 200 Whether a webhook secret is saved; 400 Invalid request; 401 Invalid browser session or CSRF; 403 Missing authority or confirmation; 409 Changed since it was read; 429 Too Many Requests; 503 Unavailable.

## `GET /api/v1/settings/intune`

Read the read-only Intune connection

Requires governance.read. An unavailable status is not a confirmed disconnect.

- Agent credential: `governance.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must exactly match the paired CSRF cookie
- Responses: 200 Saved connection and latest status, without credential material; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Connection status unavailable.

## `PUT /api/v1/settings/intune`

Connect, replace credentials or disconnect Intune

An Owner or Admin with in-session step-up, or an issuer's agent credential. If no connection is saved, omit expectedConnectionId or send null. To replace credentials or disconnect, supply the current connectionId as expectedConnectionId. Restart after a save; disconnect stops new reads immediately.

- Agent credential: `governance.mutate`.
- Parameters:
    - `Origin` (header)
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must exactly match the paired CSRF cookie
- Request body: `application/json`.
- Responses: 200 Saved connection and latest status, without credential material; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 409 The saved connection changed; reload before trying again; 429 Too Many Requests; 503 Connection status unavailable.

## `GET /api/v1/settings/outbound-mail`

Read outbound mail settings

Requires governance.read. No credential or test recipient is returned.

- Agent credential: `governance.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
- Responses: 200 Masked saved connection state; 400 Bad Request; 401 Invalid browser session or CSRF; 403 Missing authority or confirmation; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `PUT /api/v1/settings/outbound-mail`

Replace or disconnect outbound mail

Requires governance.mutate. A browser needs recent session confirmation. An issuer's admitted agent credential records its exact use without browser state. Saving a null connection disconnects it. Changes apply to delivery workers after restart.

- Agent credential: `governance.mutate`.
- Parameters:
    - `Origin` (header)
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
- Request body: `application/json` with `connection` (required), `expectedRevision` (required).
- Responses: 200 Masked saved connection state; 400 Invalid connection or request; 401 Invalid browser session or CSRF; 403 Missing authority or confirmation; 409 Connection unavailable or replaced since read; 429 Too Many Requests; 503 Unavailable.

## `POST /api/v1/settings/outbound-mail/test`

Test the saved outbound mail connection

Requires governance.mutate. Uses the saved revision even if a restart is pending. The test state and attributable outcome are recorded together. Usable means the transport accepted the intended recipient, not that the message reached an inbox. A conflict or unavailable response after submission does not retract it. Repeating the request submits a new test.

- Agent credential: `governance.mutate`.
- Parameters:
    - `Origin` (header)
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
- Request body: `application/json` with `expectedRevision` (required), `recipient` (required).
- Responses: 200 Masked saved connection state; 400 Invalid connection or request; 401 Invalid browser session or CSRF; 403 Missing authority or confirmation; 409 Connection unavailable or replaced since read; 429 Too Many Requests; 503 Unavailable.

## `GET /api/v1/settings/package-storage`

Read where packages are stored

Requires governance.read. The secret key is never returned.

- Agent credential: `governance.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
- Responses: 200 Saved package storage; 400 Bad Request; 401 Invalid browser session or CSRF; 403 Missing authority or confirmation; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `PUT /api/v1/settings/package-storage`

Choose where packages are stored

Requires governance.mutate. A browser needs recent session confirmation. A bucket is saved only after a test object has been written, read back and deleted in it. A null connection returns to the start-up directories. Each node applies the change when it next starts, and no package is copied.

- Agent credential: `governance.mutate`.
- Parameters:
    - `Origin` (header)
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
- Request body: `application/json` with `connection` (required), `expectedRevision` (required).
- Responses: 200 Saved package storage; 400 Invalid connection or request; 401 Invalid browser session or CSRF; 403 Missing authority or confirmation; 409 Setting changed since it was read; 422 The bucket did not pass its test, so nothing was saved; 429 Too Many Requests; 503 Unavailable.

## `GET /api/v1/settings/runtime`

Read every runtime setting and the server's feature status

Every setting the server does not need to start, with its shipped default, effective value and last change, and each capability this process composed (on, off, needs setup, unavailable or unknown). Requires governance.read.

- Agent credential: `governance.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must exactly match the paired CSRF cookie
- Responses: 200 Runtime settings and feature status; 400 Invalid browser request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Service unavailable.

## `PUT /api/v1/settings/runtime/{key}`

Change one runtime setting, or reset it to the product default

Stores a new value, or with reset true returns the setting to following the product default, when expectedRevision is still current; a reset moves the revision on, so an edit made before it is a 409. Requires governance.mutate. Changing or resetting mdm.push.signingEndpoint requires exact Owner or Admin authority, and a browser also needs recent in-session confirmation. The change takes effect at the setting's next read. An issuer's admitted agent credential records its exact use; its settings.runtime.changed audit event omits before and after values, which remain available in Settings history. An Idempotency-Key is refused; a replay with the old revision is a 409.

- Agent credential: `governance.mutate`.
- Parameters:
    - `Origin` (header)
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must exactly match the paired CSRF cookie
    - `key` (path, required)
- Request body: `application/json` with `expectedRevision` (required), `reset`, `value`.
- Responses: 200 The setting as stored; 400 invalid-request, or invalid-value for a value outside the setting's kind or bounds, or invalid-combination for a value that breaks the order atMostSetting or atLeastSetting states; 401 Unauthorized; 403 Forbidden, or step-up-required for the signing URL; 404 No setting has this key; 409 State conflict or code-owned resource; ownership refusals contain exactly error, resourceKey and sourceRevision; 429 Too Many Requests; 503 Service unavailable.

## `GET /api/v1/settings/runtime/{key}/history`

Read one runtime setting's change history

The audited changes of one setting, newest first, at most 100, and whether older ones are left out: who, when, and the value before and after. Runtime settings hold no secret material. Requires audit.read, which is separate from governance.read.

- Agent credential: `audit.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must exactly match the paired CSRF cookie
    - `key` (path, required)
- Responses: 200 The setting's history; 400 Invalid browser request; 401 Unauthorized; 403 Forbidden; 404 No setting has this key; 409 Conflict; 429 Too Many Requests; 503 Service unavailable.

## `GET /api/v1/settings/third-party-patcher`

Read the Third-Party-Patcher profile's catalogue and history

The reviewed releases with every upstream preference mapped to a control, a fixed value or an exclusion with its reason, the preset, and the saved revisions and publications, newest first. Requires operations.read.

- Agent credential: `operations.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must exactly match the paired CSRF cookie
- Responses: 200 Catalogue and history; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Service unavailable.

## `GET /api/v1/settings/third-party-patcher/app-auto-patch/assignments`

Resolve current App Auto-Patch assignments

Requires operations.read, fleet.read and device-groups.read. Exclusions win. The Mac list can be truncated. Assigned means matching consent. deliveryReady means the reviewed definition files are published from an approved package. activeMacs counts the target's Macs in the Mac list, so it is a lower bound when that list is truncated. rolloutState and rolloutReason are the rollout's last decision for the Mac's current enrolment, empty before its first visit. They are not device evidence. A Mac that no assignment covers has the state unassigned: it stays listed while its withdrawal runs and for 30 days after it completed. installedBuild is the patcher build in the Mac's latest usable app inventory. rolloutReason script-installation means the Mac's background task status lists the 3.x script's scheduler, so nothing is sent; a Mac that has not reported its background tasks is not held for this. patcherLeftBehind means BrewMDM sent App Auto-Patch to the Mac earlier, the latest app inventory still shows it and BrewMDM keeps no preferences there, so it can update every app it finds. Such a Mac stays listed until the app is gone or BrewMDM manages it again. BrewMDM does not remove it. rolloutReason review-required means an assignment that covers the Mac needs a new review: nothing new is sent, and what the Mac already has stays. rolloutReason package-not-approved means the assignment was recorded before its packages were approved: the Mac keeps the ignore-all preferences and any patcher, and nothing new is sent until it is recorded again. rolloutReason os-below-minimum or os-inventory-unavailable means the reviewed installer names a macOS minimum that the Mac does not meet or has not reported: the installer is sent once it does. rolloutReason definitions-install-failed, installer-install-failed or installer-not-seen means the last attempt that the Mac answered failed, and stays while the server sends it again: the Mac refused it, or accepted App Auto-Patch and no app inventory showed it. definitions-attempts-exhausted or installer-attempts-exhausted means nothing more is sent under this assignment; recording it again gives the Mac new attempts. rolloutFailure then carries the Mac's refusal, whose domain and code are null when the Mac named no error. It is null when the Mac refused nothing, as for an accepted App Auto-Patch that no app inventory showed. definitionFiles is what the Mac's own latest reading shows for the reviewed files last sent to it, empty before a package is sent. Only the reviewed locations are read, so other files are never reported. definitionFilesCurrent is false once a reading is over an hour old, and an old reading cannot admit the patcher.

- Agent credential: `operations.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must exactly match the paired CSRF cookie
- Responses: 200 Live assignments and effective scope; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Service unavailable.

## `POST /api/v1/settings/third-party-patcher/app-auto-patch/assignments`

Record, replace or withdraw an App Auto-Patch assignment

Requires governance.mutate plus operations.read, fleet.read and device-groups.read. Provide expectedId to replace or withdraw the current assignment. Include requires the preview content digest and review inputs without a group. Defaults to fixed. Following does not authorise installer or title changes. Exclude and withdraw take no review or policy. The request itself sends nothing. While rollout is on, the server then sends each eligible Mac the ignore-all preferences once they apply the reviewed definition files, and once the Mac's own recent reading confirms those files the patcher. The reviewed title starts last, once the Mac's app inventory shows the reviewed patcher and the title has an active approved version. When consent ends, or another route delivers the title, the server first returns the Mac to the ignore-all preferences. After consent ends it then removes the preferences and records that the Mac's profile list no longer shows them. If the patcher was sent, the preferences stay until the Mac's app inventory no longer reports it; the server does not uninstall it.

- Agent credential: `governance.mutate`.
- Parameters:
    - `Origin` (header)
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must exactly match the paired CSRF cookie
- Request body: `application/json` with `effect` (required), `targetId` (required), `targetKind` (required), `contentSha256`, `expectedId`, `publicationPolicy`, `review`.
- Responses: 200 New or withdrawn assignment identifier; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 404 No such target; 409 Assignment or reviewed content changed; 422 invalid-settings, with the issues that refused it; 429 Too Many Requests; 503 Service unavailable.

## `POST /api/v1/settings/third-party-patcher/app-auto-patch/preview`

Preview App Auto-Patch preferences and target Macs

Returns separate digests for the pinned installer, the in-memory preferences profile and the complete preview content. The preferences profile ignores all titles and reaches a Mac first; titlePreferencesSha256 identifies the one that later lets the reviewed title be updated where its app is installed. The contentSha256 digest covers the release, installer, both profiles, replacementNotice and checked title bindings including install modes. Installing removes an older script-based version (3.x), which the app inventory does not show. The rollout holds a Mac whose background task status lists it; replacementNotice says so, and an assignment reviewed against different content needs a new review, and nothing new is sent under it until then. Both profiles also approve App Auto-Patch on the Mac, as approvals lists. It excludes display names, selection order and target scope. An optional device group previews active Mac enrolments in its current revision. The preview grants no delivery authority and does not establish eligibility. Nothing is saved, published or applied. Selected titles must still match their catalogue labels. Update-only bindings are returned in request order. Requires operations.read, plus fleet.read for titles or groups and device-groups.read for groups. Browser requests use the session and same-origin headers. Admitted agent credentials omit them.

- Agent credential: `operations.read`.
- Parameters:
    - `Origin` (header)
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must exactly match the paired CSRF cookie
- Request body: `application/json` with `ignoreExternalDrives` (required), `release` (required), `groupId`, `settings`, `titles`.
- Responses: 200 The preferences and target preview; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 404 No such target group; 409 Conflict; 422 invalid-settings, with the issues that refused it; 429 Too Many Requests; 503 Service unavailable.

## `POST /api/v1/settings/third-party-patcher/preview`

Preview settings without saving them

Returns what the settings would deliver, the omissions and every issue. Stores nothing. Requires operations.read.

- Agent credential: `operations.read`.
- Parameters:
    - `Origin` (header)
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must exactly match the paired CSRF cookie
- Request body: `application/json` with `release` (required), `settings` (required).
- Responses: 200 The preview; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Service unavailable.

## `POST /api/v1/settings/third-party-patcher/publications`

Publish a saved revision

Renders the revision and appends the exact profile bytes as the current publication, when expectedPublication is the latest (0 before the first) and the three digests are those of the preview the caller read. An earlier revision is rendered again, so its bytes can differ from an earlier publication's. A blocking issue refuses it and the last publication stands. Publishing delivers nothing. Requires governance.mutate. A browser uses its live session on an active credential (native for an Owner) or an active identity under OIDC session authority, with same-origin and CSRF headers. Where an issuer's agent credential is admitted, omit browser cookies and headers; the publication records its exact credential use instead of a browser session. An Idempotency-Key is refused, and publishing the current revision again returns 409.

- Agent credential: `governance.mutate`.
- Parameters:
    - `Origin` (header)
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must exactly match the paired CSRF cookie
- Request body: `application/json` with `accessSha256` (required), `expectedPublication` (required), `notificationsSha256` (required), `preferencesSha256` (required), `revision` (required).
- Responses: 201 The publication; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 404 No such revision; 409 invalid-state: the profile changed since it was read; preview-changed: this server renders the revision differently from the preview that was read; 422 invalid-settings, with the issues that refused it; 429 Too Many Requests; 503 Service unavailable.

## `POST /api/v1/settings/third-party-patcher/revisions`

Save a revision

Appends a revision when expectedRevision is the latest (0 before the first). Delivers nothing. Requires operations.create. A browser uses its active credential or identity with the normal CSRF and same-origin checks. An issuer's admitted agent credential carries no browser state, and the draft records its exact use instead. An Idempotency-Key is refused; a replay with the old revision is a 409.

- Agent credential: `operations.create`.
- Parameters:
    - `Origin` (header)
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must exactly match the paired CSRF cookie
- Request body: `application/json` with `expectedRevision` (required), `release` (required), `settings` (required).
- Responses: 201 The revision as stored; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 409 invalid-state: the profile changed since it was read; 422 invalid-settings, with the issues that refused it; 429 Too Many Requests; 503 Service unavailable.

## `GET /api/v1/settings/third-party-patcher/revisions/{revision}`

Read one saved revision with its rendered preview

Requires operations.read.

- Agent credential: `operations.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must exactly match the paired CSRF cookie
    - `revision` (path, required)
- Responses: 200 The revision; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 404 No such revision; 409 Conflict; 429 Too Many Requests; 503 Service unavailable.
