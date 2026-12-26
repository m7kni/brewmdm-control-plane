---
kind: reference
reader: integrator
---

# API: access

Generated from the served OpenAPI document. See the [API reference](index.md) for authentication.

## `GET /api/v1/access/api-token-audit-events`

List recent API token audit events

- Agent credential: `access.read`.
- Parameters: `Sec-Fetch-Mode` (header), `Sec-Fetch-Site` (header), `X-CSRF-Token` (header).
- Responses: 200 Recent API token audit events; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `GET /api/v1/access/api-tokens`

List API tokens without bearer material

- Agent credential: `access.read`.
- Parameters: `Sec-Fetch-Mode` (header), `Sec-Fetch-Site` (header), `X-CSRF-Token` (header).
- Responses: 200 API tokens; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `POST /api/v1/access/api-tokens`

Issue an API token or agent credential

Requires fleet-wide access.mutate and the capability for each requested scope. Issuing an agent credential requires a fleet-wide Owner or Admin and the agent:operations scope. A browser session confirms in place. A confirmed Owner or Admin session with device-secrets.reveal can add agent:device-secrets. Only a confirmed Owner session with the required capability can add agent:enrolment-profiles or agent:enrolment-preauthorizations. The latter also requires preauthorizationGrant. An agent credential of a fleet-wide Owner or Admin can issue a new token for the same person, but cannot pass on any opt-ins or give the new token a later expiry than its own. Revoking the issuing credential does not revoke tokens it issued. The token audit events name it as the issuer.

- Agent credential: `access.mutate`.
- Parameters: `Origin` (header), `Sec-Fetch-Mode` (header), `Sec-Fetch-Site` (header), `X-CSRF-Token` (header).
- Request body: `application/json` with `expiresAt` (required), `name` (required), `scopes` (required), `preauthorizationGrant`.
- Responses: 201 Minted token; secret is returned once; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `DELETE /api/v1/access/api-tokens/{tokenId}`

Revoke an API token or agent credential

Requires fleet-wide access.mutate and, to revoke an agent credential, the Owner or Admin role. An agent credential of a fleet-wide Owner or Admin may revoke any token its issuer can, including itself. No step-up is required. The console asks for confirmation before submitting.

- Agent credential: `access.mutate`.
- Parameters: `Origin` (header), `Sec-Fetch-Mode` (header), `Sec-Fetch-Site` (header), `X-CSRF-Token` (header), `tokenId` (path, required).
- Responses: 204 Revoked; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `POST /api/v1/access/api-tokens/{tokenId}/rotate`

Rotate an API token as its issuer

Requires the issuer's current mint authority for the stored scopes. A browser session confirms in place. An agent credential of a fleet-wide Owner or Admin may call this route for a token issued by the same person. The replacement then cannot expire after the calling credential. A token with an opt-in agent permission can be rotated by its issuer in the browser or by the token itself. Takes no request body. The replacement keeps the name and scopes. The old token retains its earlier expiry or at most one day of overlap, and can be revoked sooner.

- Agent credential: `access.mutate`.
- Parameters: `Origin` (header), `Sec-Fetch-Mode` (header), `Sec-Fetch-Site` (header), `X-CSRF-Token` (header), `tokenId` (path, required).
- Responses: 201 Replacement token; secret is returned once; 400 Bad Request; 401 Unauthorized; 403 Forbidden; confirm in place if step-up is required; 404 Not Found; 409 Token is no longer eligible for rotation; 429 Too Many Requests; 503 Service Unavailable.

## `GET /api/v1/access/custom-roles`

List live custom roles and grantable capabilities for an OIDC Owner

- Agent credential: any Owner credential.
- Parameters: `Sec-Fetch-Mode` (header), `Sec-Fetch-Site` (header), `X-CSRF-Token` (header).
- Responses: 200 Custom-role result; 400 Invalid transport, name or capability set; 401 Invalid session or CSRF proof; 403 OIDC Owner session required; writes require recent identity-provider confirmation; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `POST /api/v1/access/custom-roles`

Create a custom role after identity-provider confirmation

- Agent credential: any Owner credential.
- Parameters: `Origin` (header), `Sec-Fetch-Mode` (header), `Sec-Fetch-Site` (header), `X-CSRF-Token` (header).
- Request body: `application/json` with `capabilities` (required), `name` (required).
- Responses: 201 Custom-role result; 400 Invalid transport, name or capability set; 401 Invalid session or CSRF proof; 403 OIDC Owner session required; writes require recent identity-provider confirmation; 409 Role in use, stale revision, retired role, name in use or role limit; 429 Too Many Requests; 503 Unavailable.

## `POST /api/v1/access/custom-roles/{roleId}/retire`

Retire an unused role at the expected revision

- Agent credential: any Owner credential.
- Parameters: `Origin` (header), `Sec-Fetch-Mode` (header), `Sec-Fetch-Site` (header), `X-CSRF-Token` (header), `roleId` (path, required).
- Request body: `application/json` with `expectedRevision` (required).
- Responses: 200 Custom-role result; 400 Invalid transport, name or capability set; 401 Invalid session or CSRF proof; 403 OIDC Owner session required; writes require recent identity-provider confirmation; 404 No custom role with that ID; 409 Role in use, stale revision, retired role, name in use or role limit; 429 Too Many Requests; 503 Unavailable.

## `POST /api/v1/access/custom-roles/{roleId}/revise`

Revise a role at the expected revision; permissions cannot change while the role is in use

- Agent credential: any Owner credential.
- Parameters: `Origin` (header), `Sec-Fetch-Mode` (header), `Sec-Fetch-Site` (header), `X-CSRF-Token` (header), `roleId` (path, required).
- Request body: `application/json` with `capabilities` (required), `expectedRevision` (required), `name` (required).
- Responses: 200 Custom-role result; 400 Invalid transport, name or capability set; 401 Invalid session or CSRF proof; 403 OIDC Owner session required; writes require recent identity-provider confirmation; 404 No custom role with that ID; 409 Role in use, stale revision, retired role, name in use or role limit; 429 Too Many Requests; 503 Unavailable.

## `GET /api/v1/access/roles`

List live custom roles

- Agent credential: `access.read`.
- Parameters: `Origin` (header), `Sec-Fetch-Mode` (header), `Sec-Fetch-Site` (header), `X-CSRF-Token` (header).
- Responses: 200 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 405 Method not allowed; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `GET /api/v1/access/upgrade-plan`

Read the release A access upgrade plan, limited people, dormant limits, directory mappings, split conflicts and Limited administrator capability losses. Strictly read-only; Owner or Owner full agent credential only.

- Agent credential: any Owner credential.
- Parameters: `Sec-Fetch-Mode` (header), `Sec-Fetch-Site` (header), `X-CSRF-Token` (header).
- Responses: 200 Access upgrade plan projection; 400 Invalid request; 401 Unauthorized; 403 Owner session or Owner full agent credential required; writes require recent identity-provider confirmation; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `PUT /api/v1/access/upgrade-plan`

Confirm and save the singleton release A access upgrade plan under lock, recording access.plan.confirmed without changing live roles, scopes or pending decisions. Rejects stale versions, blockers and unequal scope unions.

- Agent credential: any Owner credential.
- Parameters: `Origin` (header), `Sec-Fetch-Mode` (header), `Sec-Fetch-Site` (header), `X-CSRF-Token` (header).
- Request body: `application/json` with `confirmed` (required), `expectedVersion` (required), `mappings` (required).
- Responses: 200 Access upgrade plan projection; 400 Invalid request; 401 Unauthorized; 403 Owner session or Owner full agent credential required; writes require recent identity-provider confirmation; 409 Stale version, unresolved blocker, unequal scope union, role conflict or directory-controlled subject; 429 Too Many Requests; 503 Unavailable.

## `POST /api/v1/access/upgrade-plan/replacements`

Create or reuse the exact 37-capability Limited administrator custom role and replace one local limited Admin while retaining their assigned device-group scope (including an empty group set). Refuses directory-controlled subjects, name conflicts, a full role catalogue and stale versions.

- Agent credential: any Owner credential.
- Parameters: `Origin` (header), `Sec-Fetch-Mode` (header), `Sec-Fetch-Site` (header), `X-CSRF-Token` (header).
- Request body: `application/json` with `expectedVersion` (required), `userId` (required).
- Responses: 200 Access upgrade plan projection; 400 Invalid request; 401 Unauthorized; 403 Owner session or Owner full agent credential required; writes require recent identity-provider confirmation; 409 Stale version, unresolved blocker, unequal scope union, role conflict or directory-controlled subject; 429 Too Many Requests; 503 Unavailable.

## `GET /api/v1/access/users`

List user lifecycle metadata

- Agent credential: `access.read`.
- Parameters: `Origin` (header), `Sec-Fetch-Mode` (header), `Sec-Fetch-Site` (header), `X-CSRF-Token` (header), `cursor` (query), `direction` (query), `directory` (query), `role` (query), `search` (query), `sort` (query), `state` (query).
- Responses: 200 Success; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 405 Method not allowed; 409 Conflict; 429 Too Many Requests; 503 Unavailable.

## `POST /api/v1/access/users`

Elevated structural Owner preassigns Admin, Operator, Auditor or a custom role; an elevated Admin preassigns Operator, Auditor or a custom role whose capabilities they all hold, by exact provider subject or email. An agent credential an Owner issued may do either with that Owner's authority, without browser step-up; the user and audit event are linked to the credential use. An email remains pending until the active provider verifies it at sign-in, then only issuer and subject identify the account. Mints no session or secret. An identical live local assignment returns the existing user.

- Agent credential: `access.mutate`.
- Parameters: `Origin` (header), `Sec-Fetch-Mode` (header), `Sec-Fetch-Site` (header), `X-CSRF-Token` (header).
- Request body: `application/json`.
- Responses: 200 Identical live local assignment already existed; 201 User preassigned; 400 Invalid request; 401 Unauthorized; 403 Forbidden or step-up required; 409 Conflicting, disabled, SCIM-managed, reserved or removed assignment; 429 Too Many Requests; 503 Unavailable.

## `PATCH /api/v1/access/users/{userId}`

Change a human account lifecycle state. A change to a custom role needs an elevated Owner or Admin (for a non-Owner, non-Admin target) and a live role whose capabilities they all hold; an Owner's agent credential carries the issuing Owner's authority without browser step-up; a directory-managed person is refused.

- Agent credential: `access.mutate`.
- Parameters: `Origin` (header), `Sec-Fetch-Mode` (header), `Sec-Fetch-Site` (header), `X-CSRF-Token` (header), `userId` (path, required).
- Request body: `application/json`.
- Responses: 204 Lifecycle updated; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 409 Lifecycle conflict; 429 Too Many Requests; 503 Unavailable.

## `PUT /api/v1/access/users/{userId}/device-group-scope`

Scope a person's role assignment to device groups, or make it fleet-wide with null. A scoped person sees and acts only on devices that are current members of those groups and reaches no fleet-wide object; an Owner is always fleet-wide. The same authority as a role change, with in-place step-up for browser sessions or an Owner's agent credential without step-up. A new scope revokes the person's API tokens. Unknown groups are a conflict.

- Agent credential: `access.mutate`.
- Parameters: `Origin` (header), `Sec-Fetch-Mode` (header), `Sec-Fetch-Site` (header), `X-CSRF-Token` (header), `userId` (path, required).
- Request body: `application/json` with `deviceGroupIds` (required).
- Responses: 204 Lifecycle updated; 400 Invalid request; 401 Unauthorized; 403 Forbidden; 409 Lifecycle conflict; 429 Too Many Requests; 503 Unavailable.
