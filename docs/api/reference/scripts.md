---
kind: reference
reader: integrator
---

# API: scripts

Generated from the served OpenAPI document. See the [API reference](index.md) for authentication.

## `GET /api/v1/scripts`

List the script library with each script's latest revision, assignment count and whether that revision is approved (latestRevisionApproved)

- Agent credential: `scripts.run`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
- Responses: 200 OK; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `POST /api/v1/scripts`

Create a script and its first immutable revision, up to the request bound in the managed script limits

- Agent credential: `scripts.manage`.
- Parameters:
    - `Origin` (header). Must match the configured origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
- Request body: `application/json` with `body` (required), `executionContext` (required), `interpreter` (required), `name` (required), `outputBytesPerStream` (required), `timeoutMilliseconds` (required), `description`, `parameters`.
- Responses: 201 Created; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `GET /api/v1/scripts/{scriptId}`

Read a script with its revisions, live assignments and any most recent publish-ended assignments (previousAssignments)

- Agent credential: `scripts.run`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
    - `scriptId` (path, required)
- Responses: 200 OK; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `POST /api/v1/scripts/{scriptId}/archive`

Archive a script so that it is no longer delivered

- Agent credential: `scripts.manage`.
- Parameters:
    - `Origin` (header). Must match the configured origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
    - `scriptId` (path, required)
- Request body: `application/json`.
- Responses: 204 No Content; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `PUT /api/v1/scripts/{scriptId}/assignments`

Replace group assignments. Set approvedRevision to the current revision on each one. Any other revision is refused.

- Agent credential: `scripts.manage`.
- Parameters:
    - `Origin` (header). Must match the configured origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
    - `scriptId` (path, required)
- Request body: `application/json` with `assignments` (required).
- Responses: 200 OK; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `POST /api/v1/scripts/{scriptId}/revisions`

Add an immutable revision and clear the script's assignments, because approval never carries over; previousAssignments holds the ended batch for review

- Agent credential: `scripts.manage`.
- Parameters:
    - `Origin` (header). Must match the configured origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
    - `scriptId` (path, required)
- Request body: `application/json` with `body` (required), `executionContext` (required), `interpreter` (required), `outputBytesPerStream` (required), `timeoutMilliseconds` (required), `parameters`.
- Responses: 201 Created; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `GET /api/v1/scripts/{scriptId}/runs`

Read a script's recorded runs. The first unfiltered page includes Macs waiting for sign-in (waitingForUser) and recent Run now withdrawals (closedRequests). Set failed=true to keep only failures

- Agent credential: `scripts.run`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
    - `beforeDeviceId` (query). Device ID of the last row; requires before and beforeRunId, and must match the path device when listing by device
    - `beforeRunId` (query). Run ID of the last row; requires before and beforeDeviceId
    - `before` (query). Exclusive receivedAt cutoff alone; with both boundary IDs, continue after that row in receivedAt descending, runId ascending, deviceId ascending order
    - `failed` (query). Keep only failed runs when true
    - `limit` (query). Maximum rows in this page
    - `scriptId` (path, required)
- Responses: 200 OK; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `POST /api/v1/scripts/{scriptId}/runs`

Run now or schedule a future one-off run on one device or a selection of devices. Set approvedRevision to the current revision. For each target device, you need one role assignment that covers it and grants both fleet.read and scripts.run. A live script assignment approving this revision counts even if it targets a different group. Without a live approval, you need one fleet-wide role assignment granting fleet.read, scripts.run and scripts.manage to approve the revision for this request alone. When startsAt is set to a future timestamp, the Mac cannot receive the run before startsAt, expiry is counted from startsAt, and the request never joins another run. The request returns 403 if you lack the required rights. A request with agentUpdateNeeded reaches a Mac only once its agent is updated.

- Agent credential: `scripts.run`.
- Parameters:
    - `Origin` (header). Must match the configured origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
    - `scriptId` (path, required)
- Request body: `application/json` with `approvedRevision` (required), `deviceIds` (required), `startsAt`.
- Responses: 201 Created; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `GET /api/v1/scripts/{scriptId}/scheduled-runs`

List pending scheduled one-off runs for a script, ordered by startsAt ascending, id ascending, excluding runs already handed out, completed or expired

- Agent credential: `scripts.run`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
    - `afterId` (query). Request ID of the last row; requires after
    - `after` (query). Start time of the last row; requires afterId
    - `limit` (query). Maximum rows in this page
    - `scriptId` (path, required)
- Responses: 200 OK; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `POST /api/v1/scripts/{scriptId}/scheduled-runs/{requestId}/cancel`

Cancel one pending scheduled one-off run before handoff. Returns 409 if already handed out, completed or expired.

- Agent credential: `scripts.run`.
- Parameters:
    - `Origin` (header). Must match the configured origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie.
    - `requestId` (path, required)
    - `scriptId` (path, required)
- Request body: `application/json`.
- Responses: 204 No Content; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.
