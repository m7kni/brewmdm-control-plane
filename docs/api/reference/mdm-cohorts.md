---
kind: reference
reader: integrator
---

# API: mdm-cohorts

Generated from the served OpenAPI document. See the [API reference](index.md) for authentication.

## `POST /api/v1/mdm/cohorts/previews`

previewMDMCohort

Select at least one include group or enrolment profile role. All devices (macOS) is the built-in group id all-macos-devices; use it as the sole include group. It is not an exclude group and does not bypass enrolment, role or delivery eligibility. Excluded groups and per-device exceptions retain their existing precedence. Preview does not publish the assignment. A browser Owner or Admin can supply draft setting keys for one workload to estimate impact without saving a source or issuing a publication receipt.

- Agent credential: `operations.create`.
- Parameters:
    - `Idempotency-Key` (header, required)
    - `Origin` (header)
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
- Request body: `application/json` with `workloads` (required), `draft`.
- Responses: 200 Cohort response; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `GET /api/v1/mdm/cohorts/previews/{previewId}`

readMDMCohortPreview

- Agent credential: `operations.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
    - `cursor` (query)
    - `previewId` (path, required)
- Responses: 200 Cohort response; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `POST /api/v1/mdm/cohorts/previews/{previewId}/publish`

publishMDMCohort

Publish a current preview as the same actor who prepared it. An issued Owner or Admin agent credential records its exact use on the publication instead of a browser session. Owner overrides retain prior desired state for unresolved targets; deadline extensions still need exact acknowledgements. A spent withdrawal preview cannot be published.

- Agent credential: `operations.create`.
- Parameters:
    - `Idempotency-Key` (header, required)
    - `Origin` (header)
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
    - `previewId` (path, required)
- Request body: `application/json` with `overrideReason` (required), `deadlineAcknowledgements`.
- Responses: 200 Cohort response; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `PUT /api/v1/mdm/cohorts/profile-roles/{issuanceId}`

annotateMDMCohortProfileRole

- Agent credential: `operations.create`.
- Parameters:
    - `Idempotency-Key` (header, required)
    - `Origin` (header)
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
    - `issuanceId` (path, required)
- Request body: `application/json` with `role` (required).
- Responses: 200 Cohort response; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `GET /api/v1/mdm/cohorts/publications/{publicationId}`

readMDMCohortPublication

- Agent credential: `operations.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
    - `publicationId` (path, required)
- Responses: 200 Cohort response; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `POST /api/v1/mdm/cohorts/publications/{publicationId}/reconcile`

reconcileMDMCohortPublication

- Agent credential: `operations.create`.
- Parameters:
    - `Idempotency-Key` (header, required)
    - `Origin` (header)
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
    - `publicationId` (path, required)
- Request body: `application/json`.
- Responses: 200 Cohort response; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `GET /api/v1/mdm/cohorts/publications/{publicationId}/targets`

readMDMCohortPublicationTargets

- Agent credential: `operations.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
    - `cursor` (query)
    - `publicationId` (path, required)
- Responses: 200 Cohort response; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `GET /api/v1/mdm/cohorts/sources`

readMDMCohortSources

- Agent credential: `operations.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
- Responses: 200 Cohort response; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `GET /api/v1/mdm/cohorts/update-preview`

readMDMCohortUpdatePreview

- Agent credential: `operations.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
- Responses: 200 Cohort response; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.
