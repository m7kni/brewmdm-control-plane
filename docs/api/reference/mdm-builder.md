---
kind: reference
reader: integrator
---

# API: mdm-builder

Generated from the served OpenAPI document. See the [API reference](index.md) for authentication.

## `GET /api/v1/mdm/builder/declarations/{declarationId}/dependencies`

Read activations, configurations and assets linked to one operator declaration

Requires the existing fleet.read capability (owner, admin, operator and auditor), re-resolved in the read's own read-only transaction. Returns identifiers, revision ids, key paths and counts only; never a configured value, server token, profile body, body digest or asset content.

- Agent credential: `fleet.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
    - `declarationId` (path, required)
- Responses: 200 Dependencies from current revisions; 400 Invalid request; 401 Unauthenticated; 403 Forbidden; 404 No such operator declaration or revision; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `GET /api/v1/mdm/builder/declarations/{declarationId}/revisions`

List the immutable revisions of one operator declaration, newest first

Requires the existing fleet.read capability (owner, admin, operator and auditor), re-resolved in the read's own read-only transaction. Returns identifiers, revision ids, key paths and counts only; never a configured value, server token, profile body, body digest or asset content.

- Agent credential: `fleet.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
    - `beforeRevisionId` (query). Exclusive cursor. Pass the last revision ID from a partial page to read older versions.
    - `declarationId` (path, required)
- Responses: 200 Revisions, newest first; 400 Invalid request; 401 Unauthenticated; 403 Forbidden; 404 No such operator declaration or revision; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `GET /api/v1/mdm/builder/declarations/{declarationId}/revisions/{fromRevisionId}/diff/{toRevisionId}`

Compare two revisions of one operator declaration by revision id

Requires the existing fleet.read capability (owner, admin, operator and auditor), re-resolved in the read's own read-only transaction. Returns identifiers, revision ids, key paths and counts only; never a configured value, server token, profile body, body digest or asset content.

- Agent credential: `fleet.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
    - `declarationId` (path, required)
    - `fromRevisionId` (path, required). A revision id of this declaration; another declaration's revision is 404
    - `toRevisionId` (path, required). A revision id of this declaration; another declaration's revision is 404
- Responses: 200 Key paths that differ, never values; 400 Invalid request; 401 Unauthenticated; 403 Forbidden; 404 No such operator declaration or revision; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `GET /api/v1/mdm/builder/declarations/{declarationId}/revisions/{fromRevisionId}/diff/{toRevisionId}/values`

Compare two revisions of one operator declaration, with the old and new values

Requires a fresh native Owner or Admin session re-resolved and locked in the same transaction as the read; fleet.read, another role or a stale session is 403. Values are masked even for the Owner, by key name (with the value's JSON kind) and by payload-type path (certificate and key data such as PKCS #12 PayloadContent, matched on the enclosing payload's PayloadType). The base64 items of a com.apple.declarations Declarations member are decoded and classified with the same rules; an item that does not decode to a JSON object, or exceeds the decoding bounds, is sensitive. If either shown container holds a sensitive member or item, both values are withheld as null, including when list items change payload type or list length. A successful read appends one value-free audit event naming the declaration and the two revision ids. The value-free fleet.read diff stays at the sibling path without the trailing /values.

- Agent credential: any Owner or Admin credential.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
    - `declarationId` (path, required)
    - `fromRevisionId` (path, required). A revision id of this declaration; another declaration's revision is 404
    - `toRevisionId` (path, required). A revision id of this declaration; another declaration's revision is 404
- Responses: 200 Key paths that differ with their old and new values; 400 Invalid request; 401 Unauthenticated; 403 Forbidden; 404 No such operator declaration or revision; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `GET /api/v1/mdm/builder/library`

List operator declarations and authored profiles together, worst target state first

Requires the existing fleet.read capability (owner, admin, operator and auditor), re-resolved in the read's own read-only transaction. Profiles include current standing group names and IDs only with persisted browser device-groups.read, checked in the same transaction. Target counts deduplicate enrolments across assignment sources. Delivery reflects current server workflow or declaration status reports, not an assertion of current installed inventory. Never returns a configured value, server token, profile body, body digest or asset content.

- Agent credential: `fleet.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
    - `configurationId` (query). Read the current entry with this ID before the browse limit applies.
- Responses: 200 The configuration library; 400 Invalid request; 401 Unauthenticated; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `POST /api/v1/mdm/builder/library/search`

Find current configurations by name or identifier

Requires the existing fleet.read capability (owner, admin, operator and auditor), re-resolved in the read's own read-only transaction. Matches before limiting results. Send the literal query in the body, not in the URL. Never returns a configured value, server token, profile body, body digest or asset content.

- Agent credential: `fleet.read`.
- Parameters:
    - `Origin` (header). Must match the configured origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
- Request body: `application/json` with `search` (required).
- Responses: 200 Matching configuration names and identities; 400 Invalid request; 401 Unauthenticated; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `DELETE /api/v1/mdm/builder/library/{kind}/{configurationId}`

Archive an unused configuration. Withdraw its targets first; revisions and delivery history are retained.

- Agent credential: `operations.create`.
- Parameters:
    - `Origin` (header)
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
    - `configurationId` (path, required)
    - `kind` (path, required)
- Responses: 204 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `GET /api/v1/mdm/builder/profile-drafts/{profileId}`

Read copyable settings from a typed profile editor

Requires FleetRead and OperationsCreate. Never returns enrolment, profile or document identities, private keys, certificates or assignments.

- Agent credential: `operations.create`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
    - `profileId` (path, required)
- Responses: 200 Copyable settings; 400 Invalid request; 401 Unauthenticated; 403 Forbidden; 404 No such operator declaration or revision; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `GET /api/v1/mdm/builder/profiles/{profileId}/revisions`

Read recorded files for an exact stored profile revision

Requires the existing fleet.read capability (owner, admin, operator and auditor), re-resolved in the read's own read-only transaction. Lists every numbered library revision under the same PayloadIdentifier (including a rollback that re-uploads earlier bytes) and the earliest retained unnumbered raw-upload row for any other distinct file, most recently recorded first. Excludes typed editor and compiled records. Times are record storage times, not delivery times. Author is the recorded saving user's current display name, or null when unavailable. No author is inferred. Never returns a configured value, server token, profile body, body digest or asset content.

- Agent credential: `fleet.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
    - `beforeRevisionId` (query). Exclusive cursor. Pass the last revision ID from a partial page to read older versions.
    - `profileId` (path, required)
- Responses: 200 The exact stored profile and its recorded files; 400 Invalid request; 401 Unauthenticated; 403 Forbidden; 404 No such recorded raw profile file; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `GET /api/v1/mdm/builder/profiles/{profileId}/revisions/{fromRevisionId}/diff/{toRevisionId}`

Compare two stored profile revisions

Requires fleet.read. Both records must be visible in the requested profile history. All values are withheld.

- Agent credential: `fleet.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
    - `fromRevisionId` (path, required)
    - `profileId` (path, required)
    - `toRevisionId` (path, required)
- Responses: 200 Profile setting changes; 400 Invalid request; 401 Unauthenticated; 403 Forbidden; 404 Profile or revision not found; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `GET /api/v1/mdm/builder/profiles/{profileId}/revisions/{fromRevisionId}/diff/{toRevisionId}/values`

Compare two stored profile revisions

Requires a fresh Owner or Admin session. Values are masked for sensitive or unrecognised settings. Each successful view is audited.

- Agent credential: any Owner or Admin credential.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
    - `fromRevisionId` (path, required)
    - `profileId` (path, required)
    - `toRevisionId` (path, required)
- Responses: 200 Profile setting changes; 400 Invalid request; 401 Unauthenticated; 403 Forbidden; 404 Profile or revision not found; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `GET /api/v1/mdm/builder/types`

List every declaration and profile payload type the configuration builder can author

Requires the existing fleet.read capability (owner, admin, operator and auditor). Generated from the pinned Apple schema revision; the save routes and server-side validation remain the only authority on what may be stored or sent. Frozen contract brewmdm.mdm-builder/v1.

- Agent credential: `fleet.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
- Responses: 200 Every generated type, without its keys; 400 Invalid request; 401 Unauthenticated; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Unavailable; no partial catalogue is substituted.

## `GET /api/v1/mdm/builder/types/{family}/{schema}`

Read one generated type with every key and its per-platform support

Requires the existing fleet.read capability (owner, admin, operator and auditor). Generated from the pinned Apple schema revision; the save routes and server-side validation remain the only authority on what may be stored or sent. Frozen contract brewmdm.mdm-builder/v1.

- Agent credential: `fleet.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
    - `family` (path, required)
    - `schema` (path, required). Apple schema file stem, unescaped, for example com.apple.MCX(EnergySaver)
- Responses: 200 One generated type; 400 Invalid request; 401 Unauthenticated; 403 Forbidden; 404 No such type in the pinned schema; 409 Conflict; 429 Too Many Requests; 503 Unavailable; no partial catalogue is substituted.
