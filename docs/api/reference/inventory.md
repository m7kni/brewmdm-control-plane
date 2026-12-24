---
kind: reference
reader: integrator
---

# API: inventory

Generated from the served OpenAPI document. See the [API reference](index.md) for authentication.

## `GET /api/v1/inventory/homebrew/licence-rollups`

List current formula licence exposure

- Agent credential: `fleet.read`.
- Parameters: `Sec-Fetch-Mode` (header), `Sec-Fetch-Site` (header), `X-CSRF-Token` (header).
- Responses: 200 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `GET /api/v1/inventory/homebrew/lifecycle-deadlines`

Read current Homebrew lifecycle deadline exposure and unknown evidence

- Agent credential: `fleet.read`.
- Parameters: `Sec-Fetch-Mode` (header), `Sec-Fetch-Site` (header), `X-CSRF-Token` (header).
- Responses: 200 Lifecycle deadline report; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `GET /api/v1/inventory/homebrew/package-rollups`

List the package-first current inventory projection Send exactly Accept: text/csv to export matching rows without a cursor. The export uses the same filters and credential as JSON. Where a scoped read token is accepted, the same scoped filters and projection apply. Export count and cap headers are present only on CSV responses.

- Agent credential: `fleet.read`.
- Parameters: `BrewMDM-Export-Columns` (header), `Sec-Fetch-Mode` (header), `Sec-Fetch-Site` (header), `X-CSRF-Token` (header), `hideDependencies` (query), `includeVersionSummaries` (query), `kind` (query, required), `outdated` (query), `search` (query).
- Responses: 200 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `GET /api/v1/inventory/homebrew/package-rollups/detail`

Read current per-device versions for one package

- Agent credential: `fleet.read`.
- Parameters: `Sec-Fetch-Mode` (header), `Sec-Fetch-Site` (header), `X-CSRF-Token` (header), `identity` (query, required), `kind` (query, required), `outdated` (query).
- Responses: 200 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `GET /api/v1/inventory/homebrew/packages`

List devices currently carrying one package

- Agent credential: `fleet.read`.
- Parameters: `Sec-Fetch-Mode` (header), `Sec-Fetch-Site` (header), `X-CSRF-Token` (header), `cursor` (query), `direction` (query), `identity` (query, required), `kind` (query, required), `search` (query), `sort` (query).
- Responses: 200 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `GET /api/v1/inventory/homebrew/packages/history`

List retained fleet changes for one package

- Agent credential: `fleet.read`.
- Parameters: `Sec-Fetch-Mode` (header), `Sec-Fetch-Site` (header), `X-CSRF-Token` (header), `changeKind` (query), `cursor` (query), `direction` (query), `identity` (query, required), `kind` (query, required), `search` (query), `sort` (query).
- Responses: 200 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Unavailable.
