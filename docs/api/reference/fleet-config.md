---
kind: reference
reader: integrator
---

# API: fleet-config

Generated from the served OpenAPI document. See the [API reference](index.md) for authentication.

## `POST /api/v1/fleet-config/apply`

Exact fleet-config:apply bearer only; browser credentials are refused. Applies exactly the recomputed plan named by planDigest in one serializable transaction, or nothing; created or updated Brewfiles publish complete signed policy revisions in that same transaction. Absence never deletes; only an explicit absent resource with no retained reference does. Content-Type must be exactly application/json; non-empty Content-Encoding is refused; request transport at most 12582912 bytes.

- Parameters:
    - `Authorization` (header, required). Exact case-sensitive Bearer syntax, a single header, no whitespace in the presentation
    - `Idempotency-Key` (header, required). Printable ASCII without spaces; a retry with identical request digests returns the original receipt
- Request body: `application/json` with `bundleDigest` (required), `expiresAt` (required), `files` (required), `planDigest` (required), `root` (required), `sourceRevision` (required).
- Responses: 200 Immutable apply receipt; an identical retry returns the same bytes; 400 Safe correlated fleet configuration refusal; nothing was applied; 401 Safe correlated fleet configuration refusal; nothing was applied; 403 Safe correlated fleet configuration refusal; nothing was applied; 404 Safe correlated fleet configuration refusal; nothing was applied; 409 Stale or expired plan, changed request under a used Idempotency-Key, retained reference, domain conflict or concurrent write; nothing was applied; 422 Safe correlated fleet configuration refusal; nothing was applied; 429 Safe correlated fleet configuration refusal; nothing was applied; 503 Safe correlated fleet configuration refusal; nothing was applied.

## `POST /api/v1/fleet-config/export`

Owner or Admin general browser session or exact scoped bearer, never both. Content-Type must be exactly application/json; non-empty Content-Encoding and any Idempotency-Key are refused. Decoded root plus files at most 8388608 bytes; request transport at most 12582912 bytes. No apply or ownership is granted.

- Agent credential: `fleet-config:export`.
- Parameters:
    - `Authorization` (header). Exact case-sensitive Bearer syntax, a single header, no whitespace in the presentation
    - `Origin` (header). Required for browser sessions (omit for an agent credential).
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`. Required for browser sessions (omit for an agent credential).
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`. Required for browser sessions (omit for an agent credential).
    - `X-CSRF-Token` (header). Must match the CSRF cookie for browser authentication. Omit for bearer authentication.
- Request body: `application/json` with `scope` (required), `sourceRevision` (required), `reportOmissions`.
- Responses: 200 Read-only content-addressed result; 400 Safe correlated fleet configuration refusal; 401 Safe correlated fleet configuration refusal; 403 Safe correlated fleet configuration refusal; 404 Safe correlated fleet configuration refusal; 409 Safe correlated fleet configuration refusal; 422 Safe correlated fleet configuration refusal; 429 Safe correlated fleet configuration refusal; 503 Safe correlated fleet configuration refusal.

## `GET /api/v1/fleet-config/git-app-store-assignments/{assignmentId}/proposal`

Read the App Store assignment from Git

The effective definition on the saved branch. When shared is true, choose base or the current environment. Otherwise only the current environment is allowed.

- Agent credential: `fleet-config:apply`.
- Parameters: `X-CSRF-Token` (header), `assignmentId` (path, required).
- Responses: 200 Read the App Store assignment from Git; 400 Invalid request; 401 Invalid session or CSRF; 403 Requires fleet-config:apply; 409 Conflict; 422 Definition, connection or GitHub refusal with a safe cause; 429 Request limit reached; 503 Unavailable.

## `POST /api/v1/fleet-config/git-app-store-assignments/{assignmentId}/proposal`

Open a pull request for the App Store assignment

Use the revision returned by GET. Creates a new branch without merging or applying. auditIncomplete means only the proposal intent was confirmed in the audit log.

- Agent credential: `fleet-config:apply`.
- Parameters: `Origin` (header), `X-CSRF-Token` (header), `assignmentId` (path, required).
- Request body: `application/json` with `revision` (required), `spec` (required), `target` (required).
- Responses: 201 Open a pull request for the App Store assignment; 400 Invalid request; 401 Invalid session or CSRF; 403 Requires fleet-config:apply; 409 The reviewed revision has changed; 422 Definition, connection or GitHub refusal with a safe cause; 429 Request limit reached; 503 Unavailable.

## `POST /api/v1/fleet-config/git-apply`

Applies the reviewed plan named by planDigest for an Owner or Admin, in one serializable transaction, or nothing. A browser needs recent session confirmation. Only the plan of the latest comparison with the saved repository is accepted: after a newer one, or a change of repository, branch or environment, it is stale-plan. A bundle that holds a Brewfile is refused: publish it with an apply token.

- Agent credential: `fleet-config:apply`.
- Parameters: `Idempotency-Key` (header, required), `Origin` (header), `X-CSRF-Token` (header).
- Request body: `application/json` with `bundleDigest` (required), `expiresAt` (required), `files` (required), `planDigest` (required), `root` (required), `sourceRevision` (required).
- Responses: 200 Immutable apply receipt; an identical retry returns the same bytes; 400 Safe correlated fleet configuration refusal; nothing was applied; 401 Safe correlated fleet configuration refusal; nothing was applied; 403 Missing fleet-config:apply, or step-up-required when the session needs a recent sign-in; nothing was applied; 404 Safe correlated fleet configuration refusal; nothing was applied; 409 Stale or expired plan, changed request under a used Idempotency-Key, retained reference, domain conflict or concurrent write; nothing was applied; 422 Safe correlated fleet configuration refusal; nothing was applied; 429 Safe correlated fleet configuration refusal; nothing was applied; 503 Safe correlated fleet configuration refusal; nothing was applied.

## `GET /api/v1/fleet-config/git-groups/{groupId}/proposal`

Read the dynamic group from Git

The effective definition on the saved branch. When shared is true, choose base or the current environment. Otherwise only the current environment is allowed.

- Agent credential: `fleet-config:apply`.
- Parameters: `X-CSRF-Token` (header), `groupId` (path, required).
- Responses: 200 Read the dynamic group from Git; 400 Invalid request; 401 Invalid session or CSRF; 403 Requires fleet-config:apply; 409 Conflict; 422 Definition, connection or GitHub refusal with a safe cause; 429 Request limit reached; 503 Unavailable.

## `POST /api/v1/fleet-config/git-groups/{groupId}/proposal`

Open a pull request for the dynamic group

Use the revision returned by GET. Creates a new branch without merging or applying. auditIncomplete means only the proposal intent was confirmed in the audit log.

- Agent credential: `fleet-config:apply`.
- Parameters: `Origin` (header), `X-CSRF-Token` (header), `groupId` (path, required).
- Request body: `application/json` with `revision` (required), `spec` (required), `target` (required).
- Responses: 201 Open a pull request for the dynamic group; 400 Invalid request; 401 Invalid session or CSRF; 403 Requires fleet-config:apply; 409 The reviewed revision has changed; 422 Definition, connection or GitHub refusal with a safe cause; 429 Request limit reached; 503 Unavailable.

## `GET /api/v1/fleet-config/git-package-assignments/{assignmentId}/proposal`

Read the package assignment from Git

The effective definition on the saved branch. When shared is true, choose base or the current environment. Otherwise only the current environment is allowed.

- Agent credential: `fleet-config:apply`.
- Parameters: `X-CSRF-Token` (header), `assignmentId` (path, required).
- Responses: 200 Read the package assignment from Git; 400 Invalid request; 401 Invalid session or CSRF; 403 Requires fleet-config:apply; 409 Conflict; 422 Definition, connection or GitHub refusal with a safe cause; 429 Request limit reached; 503 Unavailable.

## `POST /api/v1/fleet-config/git-package-assignments/{assignmentId}/proposal`

Open a pull request for the package assignment

Use the revision returned by GET. Creates a new branch without merging or applying. auditIncomplete means only the proposal intent was confirmed in the audit log.

- Agent credential: `fleet-config:apply`.
- Parameters: `Origin` (header), `X-CSRF-Token` (header), `assignmentId` (path, required).
- Request body: `application/json` with `revision` (required), `spec` (required), `target` (required).
- Responses: 201 Open a pull request for the package assignment; 400 Invalid request; 401 Invalid session or CSRF; 403 Requires fleet-config:apply; 409 The reviewed revision has changed; 422 Definition, connection or GitHub refusal with a safe cause; 429 Request limit reached; 503 Unavailable.

## `GET /api/v1/fleet-config/git-refresh`

Read the last scheduled comparison with Git

Requires fleet-config:plan. The server compares the saved repository every hour, and after a verified push, a change to the connection or an applied plan. It applies nothing.

- Agent credential: `fleet-config:plan`.
- Parameters: `X-CSRF-Token` (header).
- Responses: 200 Last comparison of the saved connection; 400 Invalid request; 401 Invalid browser session or CSRF; 403 Missing authority; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `POST /api/v1/fleet-config/git-webhook`

Receive a GitHub webhook delivery

Authenticated only by the signature of the saved webhook secret. A push to the saved repository and ref asks for a comparison with Git. Nothing in the delivery is used as configuration, and nothing is applied.

- Parameters:
    - `X-GitHub-Event` (header, required). push asks for a comparison. ping is answered. Anything else is ignored.
    - `X-Hub-Signature-256` (header, required). sha256= and the HMAC of the body, in hex
- Request body: `application/json`.
- Responses: 202 Verified; 400 Not a JSON delivery; 401 The signature does not match, or no secret is saved; 413 The delivery is too large; 429 Too many deliveries; the hourly comparison still finds the change; 503 Unavailable.

## `POST /api/v1/fleet-config/ownership/{resourceClass}/{resourceId}/suspend`

Browser session and double-submit CSRF required. Bearer and Idempotency-Key headers are refused. Suspension commits its audit and state atomically before any edit is possible. Only a fresh successful apply restores ownership.

- Agent credential: any Owner or Admin credential.
- Parameters: `X-CSRF-Token` (header), `resourceClass` (path, required), `resourceId` (path, required).
- Request body: `application/json` with `reason` (required).
- Responses: 200 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `POST /api/v1/fleet-config/plan`

Owner or Admin general browser session or exact scoped bearer, never both. Content-Type must be exactly application/json; non-empty Content-Encoding and any Idempotency-Key are refused. Decoded root plus files at most 8388608 bytes; request transport at most 12582912 bytes. No apply or ownership is granted.

- Agent credential: `fleet-config:plan`.
- Parameters:
    - `Authorization` (header). Exact case-sensitive Bearer syntax, a single header, no whitespace in the presentation
    - `Origin` (header). Required for browser sessions (omit for an agent credential).
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`. Required for browser sessions (omit for an agent credential).
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`. Required for browser sessions (omit for an agent credential).
    - `X-CSRF-Token` (header). Must match the CSRF cookie for browser authentication. Omit for bearer authentication.
- Request body: `application/json`.
- Responses: 200 Read-only content-addressed result; 400 Safe correlated fleet configuration refusal; 401 Safe correlated fleet configuration refusal; 403 Safe correlated fleet configuration refusal; 404 Safe correlated fleet configuration refusal; 409 Safe correlated fleet configuration refusal; 422 Safe correlated fleet configuration refusal; 429 Safe correlated fleet configuration refusal; 503 Safe correlated fleet configuration refusal.
