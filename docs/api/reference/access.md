---
kind: reference
reader: integrator
---

# API: access

Generated from the served OpenAPI document. See the [API reference](index.md) for authentication.

## `GET /api/v1/access/api-token-audit-events`

List recent API token audit events

- Agent credential: `access.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
- Responses: 200 Recent API token audit events; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `GET /api/v1/access/api-tokens`

List API tokens without bearer material

- Agent credential: `access.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
- Responses: 200 API tokens; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `POST /api/v1/access/api-tokens`

Issue an API token or agent credential

Requires fleet-wide access.mutate and the capability for each requested scope or action. Use either scopes or actions with scope. Only a freshly confirmed Owner or Admin or a full agent acting for that issuer may select actions. Opt-ins are unavailable for selected tokens. Issuing an agent credential requires a fleet-wide Owner or Admin and the agent:operations scope. A browser session confirms in place. A confirmed Owner or Admin session with device-secrets.reveal can add agent:device-secrets. Only a confirmed Owner or Admin session with the required capability can add agent:enrolment-profiles or agent:enrolment-preauthorizations. The latter also requires preauthorizationGrant. An agent credential of a fleet-wide Owner or Admin can issue a new token for the same person, but cannot pass on any opt-ins or give the new token a later expiry than its own. Revoking the issuing credential does not revoke tokens it issued. The token audit events name it as the issuer.

- Agent credential: `access.mutate`.
- Parameters:
    - `Origin` (header)
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
- Request body: `application/json` with `expiresAt` (required), `name` (required), `actions`, `preauthorizationGrant`, `scope`, `scopes`.
- Responses: 201 Minted token; secret is returned once; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `DELETE /api/v1/access/api-tokens/{tokenId}`

Revoke an API token or agent credential

Requires fleet-wide access.mutate and, to revoke an agent credential, the Owner or Admin role. An agent credential of a fleet-wide Owner or Admin may revoke any token its issuer can, including itself. No step-up is required. The console asks for confirmation before submitting.

- Agent credential: `access.mutate`.
- Parameters:
    - `Origin` (header). Must match the configured origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
    - `tokenId` (path, required)
- Responses: 204 Revoked; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `POST /api/v1/access/api-tokens/{tokenId}/rotate`

Rotate an API token as its issuer

Requires the issuer's current mint authority for the stored scopes or selected actions. A browser session confirms in place. An agent credential of a fleet-wide Owner or Admin may call this route for a token issued by the same person. The replacement then cannot expire after the calling credential. A token with an opt-in agent permission can be rotated by its issuer in the browser or by the token itself. Takes no request body. The replacement keeps the name and scopes or the exact selected actions and device scope. The old token retains its earlier expiry or at most one day of overlap, and can be revoked sooner.

- Agent credential: `access.mutate`.
- Parameters:
    - `Origin` (header)
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
    - `tokenId` (path, required)
- Responses: 201 Replacement token; secret is returned once; 400 Bad Request; 401 Unauthorized; 403 Forbidden; confirm in place if step-up is required; 404 Not Found; 409 Token is no longer eligible for rotation; 429 Too Many Requests; 503 Service Unavailable.

## `GET /api/v1/access/custom-roles`

List live custom roles, usage, grantable capabilities and their prerequisites for an OIDC Owner or Admin

- Agent credential: any Owner or Admin credential.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
- Responses: 200 Custom-role result; 400 Invalid transport, name or capability set; 401 Invalid session or CSRF proof; 403 OIDC Owner or Admin session required; writes require recent identity-provider confirmation; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `POST /api/v1/access/custom-roles`

Create a custom role after identity-provider confirmation

- Agent credential: any Owner or Admin credential.
- Parameters:
    - `Origin` (header)
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
- Request body: `application/json` with `capabilities` (required), `name` (required).
- Responses: 201 Custom-role result; 400 Invalid transport, name or capability set; 401 Invalid session or CSRF proof; 403 OIDC Owner or Admin session required; writes require recent identity-provider confirmation; 409 Role in use, stale revision, retired role, name in use or role limit; 429 Too Many Requests; 503 Unavailable.

## `POST /api/v1/access/custom-roles/{roleId}/retire`

Retire an unused role at the expected revision

- Agent credential: any Owner or Admin credential.
- Parameters:
    - `Origin` (header)
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
    - `roleId` (path, required)
- Request body: `application/json` with `expectedRevision` (required).
- Responses: 200 Custom-role result; 400 Invalid transport, name or capability set; 401 Invalid session or CSRF proof; 403 OIDC Owner or Admin session required; writes require recent identity-provider confirmation; 404 No custom role with that ID; 409 Role in use, stale revision, retired role, name in use or role limit; 429 Too Many Requests; 503 Unavailable.

## `POST /api/v1/access/custom-roles/{roleId}/revise`

Revise a role at the expected revision; permissions cannot change while the role is in use

- Agent credential: any Owner or Admin credential.
- Parameters:
    - `Origin` (header)
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
    - `roleId` (path, required)
- Request body: `application/json` with `capabilities` (required), `expectedRevision` (required), `name` (required).
- Responses: 200 Custom-role result; 400 Invalid transport, name or capability set; 401 Invalid session or CSRF proof; 403 OIDC Owner or Admin session required; writes require recent identity-provider confirmation; 404 No custom role with that ID; 409 Role in use, stale revision, retired role, name in use or role limit; 429 Too Many Requests; 503 Unavailable.

## `GET /api/v1/access/release-gains`

Owners and Admins can read recorded access gains. Reading never applies changes.

- Agent credential: any Owner or Admin credential.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
- Responses: 200 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `GET /api/v1/access/roles`

List live custom roles

- Agent credential: `access.read`.
- Parameters:
    - `Origin` (header)
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
- Responses: 200 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 405 Method not allowed; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `GET /api/v1/access/users`

List user lifecycle metadata

- Agent credential: `access.read`.
- Parameters:
    - `Origin` (header)
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
    - `cursor` (query)
    - `direction` (query)
    - `directory` (query). Fixed value: `active`. Active SCIM accounts; not available to a named read scope. Search matches name or directory username.
    - `role` (query)
    - `search` (query)
    - `sort` (query)
    - `state` (query)
- Responses: 200 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 405 Method not allowed; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `POST /api/v1/access/users`

Preassign one role and scope by exact subject or verified email on the active provider. Requires fresh confirmation or an eligible agent credential. Owners and Admins may preassign Admin, Operator, Auditor or custom roles. An identical live assignment returns the existing user.

- Agent credential: `access.mutate`.
- Parameters:
    - `Origin` (header)
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
- Request body: `application/json`.
- Responses: 200 Identical live assignment already existed; 201 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `PUT /api/v1/access/users/{userId}/assignments`

Replace all local assignments using the current person version. Each preset or custom role may occur once with its own scope. Owner and Admin require fleet access. Only Owners may grant Owner or change another Owner. Requires fresh confirmation or an eligible agent credential.

- Agent credential: `access.mutate`.
- Parameters:
    - `Origin` (header)
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
    - `userId` (path, required)
- Request body: `application/json` with `assignments` (required), `expectedVersion` (required).
- Responses: 200 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `POST /api/v1/access/users/{userId}/lifecycle`

Disable, reinstate or remove a person with fresh confirmation or an eligible agent credential.

- Agent credential: `access.mutate`.
- Parameters:
    - `Origin` (header)
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
    - `userId` (path, required)
- Request body: `application/json` with `action` (required).
- Responses: 204 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Unavailable.
