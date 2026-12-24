# Custom roles and sensitive-value access auditing

The [public edition](roles-and-scoped-access/earlier-design.md) summarises this earlier design record.
[Roles and scoped access](roles-and-scoped-access/design.md) takes precedence wherever the
two designs differ. Its changes are approved and have yet to be built. For current behaviour,
see [Console identity and access](../guide/identity/console-access.md).

## Delegated administration

Use this section for assignment and custody decisions. It supersedes the original design below on
Owner-only assignment, invitations, fleet-wide access and credential delegation. Defining a role,
assigning it to a person and deciding which devices that person can manage are separate operations.
None grants authority over the identity provider.

### Who can grant what

These limits apply to unscoped callers. The server checks the current principal, not the choices
shown in the console. Browser writes here need fresh proof in the existing session.

- **Define a custom role.** Only a structural Owner can create, revise or retire one. Use only the
  grantable set in `internal/authz/capability_tiers.go`. A referenced role can be renamed, not
  retired or given different permissions. Assigning a role does not let an Admin edit it.
- **Preassign console access.** In `internal/access/preassign.go`, an Owner can preassign Admin,
  Operator or Auditor. An Admin can preassign Operator or Auditor. Neither can preassign Owner.
  Both can choose one live custom role instead, only if they hold every grant at save time.
  This is an OIDC preassignment, not an invitation or a new sign-in method.
- **Change an existing local assignment.** The same custom subset check applies. An Owner can
  assign any preset, including Owner. An Admin cannot manage an Owner or Admin, or grant either
  preset. The same subject ceiling applies to disable, reinstate and remove. No self-management
  through these operations, no loss of the last usable Owner and no local custom override for a
  directory-managed person. See `authorized` in `internal/access/service.go` and
  `internal/access/custom_role_change.go`.
- **Set or clear device scope.** Apply the same subject ceiling to active non-Owners. An Owner
  stays fleet-wide. A scoped person needs both the operation grant and an in-scope target. Filter
  lists and searches, refuse outside targets and fleet-wide administration, and never widen an
  empty remaining group set to fleet-wide. An explicit scope change revokes minted tokens and is
  audited. See `internal/access/device_scope.go` and `internal/devicescope`.
- **Edit a fact used for device access.** Only people with fleet-wide access can change a group
  that limits access, its rules and members, or a fact that its rules read. This includes nested
  groups, exclusions and inputs the server uses to derive a protected fact. For example, a rule
  that reads a device name or hostname protects the naming template. If the template uses the
  asset tag or assigned person, it also protects that field on the enrolment and the linked device.
  The same checks apply to credentials, imports and changes from Git. Other fields remain editable.
  Someone with permission to redact notes can still redact one if every affected access test keeps
  its result. Otherwise, someone with that permission and fleet-wide access must redact it.
- **Activate a rule or a naming dependency.** Protection starts when the rule, scope assignment
  or template is saved. Existing values stay in place. Assigning or narrowing a person's scope
  rechecks their unsent manual renames against their current permissions, device groups and
  protected facts. A new naming dependency also rechecks pending requests from other people.
  The same transaction cancels requests that access rules now refuse. For example, a hostname
  rule alone still allows an in-scope iPad rename. The audit timeline names the change that
  cancelled each request. Fleet-wide requests and automatic renames stay in the queue.
  A template render needs no author check at delivery because its protected inputs either predate
  protection or come from an authorised writer. A command already sent is outside the server's
  control.
- **Changes with indirect effects.** Installing an app, updating the operating system or assigning
  a policy still requires the usual permissions. These actions can affect a later report without
  choosing the reported value. Device reports, directory sync and scheduled work continue.
- **Mint credentials.** Operator, Auditor and custom holders cannot delegate access or mint
  credentials. `access.mutate` is preset-only. Owner and Admin still need the requested token
  scopes' authority. Only an Owner can issue an agent grant. Changing to a custom role through
  Access revokes the subject's tokens. Independently, a surviving token is limited by its scopes
  and the active minter's current grants on use. See `internal/apitoken/service.go`.
- **Manage directory mappings and rotate the directory bearer.** Keep `identity.manage` with
  Owner. Admin assignment authority is not mapping authority. The bearer supplies directory
  records and membership, never a grant. `internal/scim/service.go` applies the highest mapped
  preset (Admin, then Operator, then Auditor). No match gives a directory-managed person no
  mapped role. Neither Owner nor custom is a mapping choice.

A full-access Owner agent carries its issuing Owner's current authority, including minting under
that ceiling. Recheck the live grant, attribute and audit the use, and omit only browser step-up.
A read grant does not confer write access. Provider binding and emergency Owner custody stay with
people. The emergency Owner needs the configured provider and separate entitlement, never SCIM.
This is the delegation policy, not a claim of route parity: `docs/agent-credential-routes.csv`
records agent access to user and role writes but marks token minting, SCIM mapping writes and
bearer rotation unavailable. Qualify those operations separately, not by widening Admin grants.

### Assignment source and first use

The local assignment is authoritative until replaced or superseded by directory management.
Preassignment writes the local role and either binds the provider subject or stores a pending
email selector. `internal/oidc/email_preassignment.go` consumes a verified match for the current
issuer. This proves the identity match, not who granted the current role or whether that grant
has been used. A subject binding, retained session or audit timestamp cannot answer those questions.

`user.role-assigned` distinguishes explicit preassignment, local role edit and directory mapping.
It records the recipient, connection, identity (or pending user), preset or custom role ID, and
for local writes the assigner and any agent use. It stores no provider claims. The writer holds
the user row while it appends the event and sets `users.current_role_event_id` in the same
transaction. Identical retries preserve the pointer. Replacement rotates it and loss of the role
clears it. A temporary preset edit on a directory-managed person remains directory-managed. It
clears the old pointer and keeps the existing role-change audit, not a false mapping event.

After the provider exchange, the general OIDC callback takes the same outer Owner invariant lock
as assignment edits. An edit locks the assigner before the recipient, but the callback discovers
the assigner from the recipient. The outer lock prevents either operation from holding a user row
while waiting for the other. After any wait the callback locks the current connection, identity
and user. For a verified pending email it locks the user and creates the identity in that
transaction. It checks the startup binding,
then matches the pending event to the recipient, selector, connection, management source and exact
role. A custom preassignment also needs the active assigner's current delegation ceiling and the
live role under shared locks. A mismatch refuses the sign-in. After minting the session, it writes
`user.authenticated` and `oidc.role-first-used` and clears the pending pointer before commit. The
latter event links only the assignment and identity IDs. Failure rolls back the session, evidence
and any email binding together. Concurrent callbacks serialise on the user. Later sign-ins do not
depend on the assigner or recreate first use.

Evidence never supplies a role. Audit retention can forget an unused assignment and clear its
pointer without changing the role. A missing pointer is not proof of use or of any particular
source. No sign-in, retry or unchanged mapping reconstructs missing history.

Do not infer local origin from missing directory evidence. If cleaning up, remove only a proven local legacy custom
binding lacking reliable first-use evidence. Leave unknown and directory sources, people, role
definitions and history intact.

Keep custom directory mapping deferred. If reconsidered, repeated matches for the same custom
role count once. Distinct custom roles or a custom and preset match must refuse resolution, not
combine grants, choose by order, retain ambiguous access or fall back to a lower preset. Preview
and application must agree. This does not change preset-only precedence.

### Transaction order and qualification

`ChangeToCustomRole` takes the Owner invariant lock, subject's minted tokens, actor authority,
subject row for update, then live role for share. Its comment agrees. Preassignment instead takes
the invariant, active connection, actor and requested custom role before checking an existing
binding. `Revise` in `internal/customrole/service.go` takes the same outer invariant, authorises,
locks the role for no key update and reauthorises. `requireUnreferenced` reads references in a
later statement without locking holders. Preserve that order.

Synthetic coverage is distinct from deployment evidence. `TestAccessAndCustomRoleAgentBearerHTTPEndToEnd`
exercises the mounted user writes, Admin ceiling and expired bearer refusal.
`TestTokenOfACustomRoleMinterFollowsTheRolesCurrentGrants` checks use, not minting.
`TestDirectoryRoleLifecycle` covers preset resolution. The `TestRoleFirstUse` cases and email
preassignment test in `internal/oidc` exercise the mounted callback with a synthetic provider,
not a live sign-in. Qualify agent route parity separately: prove attributed Owner-agent minting
and, separately, preset mapping and bearer rotation. Refuse expired, read-only and no-longer-Owner
grants. Keep person-only custody out of all three operations.

## Original design context

This is the original design for BMC-0106 (custom RBAC roles and sensitive-value access auditing).
Much of it has since been built or replaced: read the section above and section 11.7 first. Every
`file:line` citation and count describes the code when the design was written.

## 1. Summary

BrewMDM has four fixed human roles and a closed capability enum. Every server-side authority check
resolves `users.role` from PostgreSQL inside the request transaction and maps it through a static
Go matrix. Custom roles are therefore mostly a **resolver change**: replace "role, then static
matrix" with "role, then capability set", where the set for a built-in role is still the static
matrix and the set for a custom role is a closed, server-validated row set.

The design keeps three layers distinct:

1. **Grantable capabilities.** A closed subset of the capability enum. Only these can appear in a
   custom role. The set is enforced by a database `CHECK`, so an Owner-reserved capability in a
   custom role is unrepresentable, not merely refused.
2. **Owner-reserved capabilities.** Capabilities only the Owner preset holds today. They stay
   Owner-only in v1.
3. **Structural Owner authority.** Not capabilities at all: the predicates that require
   `users.role = 'owner'` and, usually, a fresh native Owner credential. Custom roles never touch
   them. Holding many capabilities never amounts to Owner or Admin administration.

Built-in roles stay in Go code, so they are immutable by construction. A custom role is a named,
revisioned row with a capability set. Users, invitations and SCIM group mappings gain a nullable
`custom_role_id`. Existing rows are untouched, so existing data survives without a backfill.

Sensitive-value auditing gives the already-declared but never-emitted `sensitive.value.read` event
a closed data shape. Every read of protected material, or of its metadata, appends one value-free
audit row in the same transaction as the read, and fails closed when it cannot.

The inventory also found that an Admin could create an Owner invitation (section 2.6). That was fixed
as BMC-0343 (Admin minting Owner invitations), and local invitations have since been removed.

Section 10 lists the decisions this design follows.

## 2. Current state

### 2.1 Roles, capabilities and the matrix

- Roles are a closed Go enum, `owner`, `admin`, `operator`, `auditor`
  (`internal/authz/authz.go:11-18`), mirrored by
  `CHECK (role IN ('owner', 'admin', 'operator', 'auditor'))` on `users`
  (`db/schema/000000000020_auth.sql:3`), on invitations
  (`db/schema/000000000072_invitations.sql:4,33,44`), on invitation email deliveries
  (`db/schema/000000000077_invitation_email.sql:10`) and, without `owner`, on SCIM group mappings
  (`db/schema/000000000115_scim_provisioning.sql:28-35`). The invitation audit events also accept
  only the four roles (`validInvitationRole`, `internal/audit/audit.go:1051-1056`, and the audit
  constraints carried forward through fragment `000000001032`).
- 57 capability constants exist (`internal/authz/authz.go:22-80`). Fifty are "role capabilities"
  held in the static matrix `capabilitiesByRole` (`internal/authz/authz.go:82-132`). Seven are
  legacy names decided by a role switch instead of the matrix (`view_inventory`, `view_audit`,
  `manage_users`, `manage_authenticators`, `approve_device_enrollment`, `activate_policy`,
  `manage_policy`; `internal/authz/authz.go:184-218`). The legacy names are not projected to the
  browser. `policy.terms.manage` is in the matrix but nothing checks it; it is inert.
- Capabilities are also built from strings: `authz.Capability("custom-attributes.manage")` and
  `authz.Capability("custom-attributes.read")` (`internal/customattribute/service.go:63,166`).
  Any static check must catch these casts, not only `authz.<Name>` identifiers.
- Matrix sizes at the time of this audit: Owner 50, Admin 32, Operator 14, Auditor 16. Operator and Auditor are subsets of
  Admin. Eighteen capabilities are **Owner-only in the matrix** (the three
  `fleet-config` ones moved to Admin on 2026-12-22): `fleet-config:export`,
  `fleet-config:plan`, `fleet-config:apply`, `device.approve`, `device.revoke`, `policy.activate`,
  `endpoint-secrets.manage`, `policy.terms.manage`, `diagnostics.manage`,
  `vetted-commands.manage`, `notifications.manage`, `brewfiles.manage`, `audit.export`,
  `sbom.export`, `sbom.verifier-metadata.export`, `identity.manage`, `remediation.manage`,
  `mdm.ade.manage`.
- The browser session projects `authz.Capabilities(role)`
  (`internal/httpapi/browser_session_routes.go:445`); the comment at
  `internal/authz/authz.go:134-137` states that the projection is presentation, not authority. The
  OpenAPI enum for that projection is hand-written (`internal/httpapi/router.go:1952-1970`), so it
  can drift from `authz`.

### 2.2 How authority is resolved

There is no middleware authority. A route authenticates (session cookie plus CSRF, for example
`ownerEnrollmentRoutes.authorizeRequest`, `internal/httpapi/owner_enrollment_routes.go:209-221`)
and the domain service authorises inside its own transaction. Seven resolver helpers exist:

| Helper | Predicate | Cite |
|---|---|---|
| `RequireSessionCapabilityRead` | live general session, active user, `authz.Allows(role, c)`; no locks | `internal/auth/capability_authority.go:48-72` |
| `RequireSessionCapability` | same, `FOR UPDATE OF session, user_record` | `internal/auth/capability_authority.go:77-102` |
| `RequireFreshSessionCapability` | adds `fresh_at` within `FreshnessWindow`; an Owner needs a native credential; an OIDC session qualifies for fresh Owner enrolment approval and, with no freshness, for `device.destructive` held by its role (`authz.AllowsOIDCSessionAuthority`) | `internal/auth/capability_authority.go:108-140,249-320`, `internal/authz/authz.go:251-262` |
| `RequireFreshEnrollmentSessionCapability` | the fresh predicate under `FOR SHARE` for enrolment lock order | `internal/auth/capability_authority.go:151-247` |
| `RequireActiveUserCapability` | delegated background authority for frozen intents (schedules) | `internal/auth/capability_authority.go:28-43` |
| `RequireFreshNativeOwnerSession` | `role = 'owner'` plus fresh native Owner credential | `internal/auth/fresh_authority.go:17-43` |
| `RequireOwnerSession` | `role = 'owner'`, no freshness | `internal/auth/owner_session.go:16-37` |

`FreshnessWindow` is the protocol's `BrowserAuthFreshAuthenticationLifetimeSeconds`
(`internal/authz/authz.go:156`), 300 seconds in the pinned protocol. `IsFresh` treats equality as
stale (`internal/authz/authz.go:257-262`).

Outside these helpers, about 25 domain sites read `users.role` themselves and call `authz.Allows`
directly (for example `internal/ownerread/service.go:1944-1961`,
`internal/advisory/read.go:446-451`, `internal/devicefacts/service.go:176-179`,
`internal/policyassignmentstate/service.go:71-77`, `internal/packagerollup/service.go:261-262`,
`internal/lifecycledeadline/service.go:445-448`, `internal/versionlock/visibility.go:181-186`,
`internal/compliance/service.go:373`, `internal/update/release_read.go:369-377`,
`internal/accessread/service.go:255`, `internal/httpapi/report_sessions.go:68-78`,
`internal/httpapi/enrollment_claim_queue_service.go:89-94,176-181`,
`internal/retention/runtime_policy.go:547-586`, `internal/mdm/deviceread/enrolments.go:300-376`).
The `ownerread` helper also passes the **role** into the read closure so fields can be filtered
per role (`internal/ownerread/service.go:357,409,608`; `internal/ownerread/dashboard.go:76-147`).

One more site authorises a **grantable** capability by role name instead of `authz.Allows`:
report schedules accept `role == "owner" || role == "admin" || (!manage && role == "auditor")`
(`internal/report/schedules.go:347-357`). It matches the matrix today, but a custom role holding
`reports.manage` would be refused there.

Every one of these sites must move to a capability-set resolver before a custom role can be
honoured. That is the main cost of BMC-0106. This list came from a text sweep and an independent
review found sites the sweep missed (this one, and two rows added to section 2.3), so S1a starts
with a static check rather than trusting the list (section 7, item 1).

### 2.3 Structural Owner and role-name checks

These sites decide on the role **name**, not a capability. A custom role must never satisfy them,
and an Owner must keep satisfying them.

| Boundary | Predicate | Cite |
|---|---|---|
| Native Owner step-up (remote operations, profile upload and removal, FileVault editor and anomaly resolution, layer authoring, apps-and-books custody, code-ownership suspension) | `RequireFreshNativeOwnerSession` | `internal/mdm/remoteops/service.go:100`, `internal/mdm/profiles/postgres.go:123,466`, `internal/mdm/profiles/editor_filevault.go:206,258`, `internal/mdm/filevault/resolution.go:34`, `internal/mdm/layercompose/authoring.go:427`, `internal/mdm/appsbooks/custody.go:127`, `internal/codeownership/suspend.go:58,76` |
| Command analytics user-origin control | `RequireOwnerSession` | `internal/commandanalyticscontrol/service.go:26,42` |
| Homebrew policy activation | `authority.Role != Owner` | `internal/policy/activation.go:78` |
| Fleet-config apply (browser and token minter) | `role != Owner` plus `fleet-config:apply` | `internal/policy/fleet_apply.go:97`, `internal/apitoken/service.go:582-592` |
| Device revocation | SQL `user_record.role = 'owner'` | `internal/device/revocation.go:85,178-200`, `db/queries/auth/authority.sql:45-56` |
| Onboarding read and dismiss | `role != Owner` | `internal/onboarding/service.go:65,81` |
| Enrolment profile issue, retirement, channel release | fresh `identity.manage` plus SQL `u.role='owner' AND c.native_owner` | `internal/mdm/enrolmentlife/service.go:55-75` |
| MDM cohort profile roles and overrides | `role='owner'`; overrides Owner-only | `internal/mdm/cohort/role.go:80-85`, `internal/mdm/cohort_authority.go:64`, `internal/mdm/cohort/service.go:423` |
| Native display names | `role != Owner` | `internal/access/service.go:63-71` |
| Access lifecycle: Admin may manage only Operator and Auditor | `actorRole != Admin \|\| subjectRole == Owner \|\| subjectRole == Admin` | `internal/access/service.go:226-237` |
| Owner invariants (last active Owner, last native Owner) | global counts | `internal/auth/owner_invariant.go:12-27`, `internal/access/lifecycle_policy.go:48-55` |
| Recovery, bootstrap, development authority | SQL `role = 'owner'` | `db/queries/recovery/recovery.sql:15,48,88`, `db/queries/auth/bootstrap.sql:9`, `db/queries/auth/development.sql:99`, `internal/auth/recovery_reproof.go:50,109` |
| SCIM cannot grant Owner | `owner` absent from the mapping vocabulary | `db/schema/000000000115_scim_provisioning.sql:28-35` |
| SCIM cannot mutate an Owner account (upsert, deactivate, group role) | `role == "owner"` refusal with an `owner-protected` audit row | `internal/scim/service.go:178,286,504` |
| Configurable retention policy write | fresh `governance.mutate` **and** `role == "owner"` | `internal/retentionpolicy/service.go:202-208` |
| Credential and recovery-code administration in the auth store | `authz.Role(role) != authz.Owner`; non-Owner may act only on own code | `internal/auth/store.go:404,463` |
| Browser credential revocation of a native Owner credential | `role == authz.Owner && targetNativeOwner` invariant branch | `internal/auth/browser_sessions.go:309` |
| Owner invitation acceptance creates the Owner recovery address | `registered.User.Role == authz.Owner` | `internal/invitation/service.go:528` |
| OIDC just-in-time provisioning creates users as `auditor` | literal role in SQL | `internal/oidc/service.go:442` |
| Auth SQL Owner predicates (fresh native Owner, usable Owner credential count, recovery-code revocation, Owner passkey for device approval) | SQL `user_record.role = 'owner'` | `db/queries/auth/authority.sql:27,94,143,156` |

**Capability overloading.** Two Owner-only capabilities authorise surfaces their names do not say:

- `approve_device_enrollment` (legacy) gates APNs push-certificate onboarding:
  `internal/httpapi/mdm_onboarding_service.go:53` calls `requireActiveOwner`
  (`internal/httpapi/owner_enrollment_service.go:162-175`).
- `device.approve` gates the credential-alarm read
  (`internal/mdm/credentialalarm/read.go:21-25,67`).

Two capabilities exist but are bypassed by a structural check: `device.revoke` (retirement uses it,
`internal/device/retirement.go:89`, but revocation checks `role = 'owner'`) and `policy.activate`
(mirror assignment and materialisation use it, `internal/mirrorassignment/postgres.go:58`,
`internal/mirrormaterialization/postgres.go:47`, but Homebrew policy activation checks the role
name).

### 2.4 Route inventory

About 360 route registrations across 108 files. The table groups them by mount file. Columns O, A,
Op and Au show whether Owner, Admin, Operator and Auditor pass today. "S" means a structural Owner
predicate, not a capability. "Fresh" means `RequireFreshSessionCapability` (or the native Owner
variant). Device, agent and MDM protocol routes are listed separately at the end; custom roles never
apply to them.

| Routes (first registration) | Paths | Authority | O | A | Op | Au |
|---|---|---|---|---|---|---|
| `owner_wave2_routes.go:57-60` | `GET /api/v1/devices`, `/devices/{id}`, `.../inventory/homebrew`, `.../compliance/homebrew` | `fleet.read` (`internal/ownerread/service.go:329,402,583`); the list's ring, release mismatch and vulnerability filters also need `fleet.ring.read`, `endpoint.update.read` and `vulnerabilities.read`; compliance `view_inventory` (`internal/compliance/service.go:373`) | y | y | y | y |
| `owner_wave2_routes.go:61` | `GET /api/v1/policy` | `policy.read` (`internal/ownerread/service.go:1842`) | y | y | y | y |
| `owner_wave2_routes.go:62`, `policy_term_routes.go:62` | `POST /api/v1/policy/activate`, `/policy/terms/activate` | S: Owner, fresh (`internal/policy/activation.go:78`) | y | n | n | n |
| `wave5_read_routes.go:56-57` | `GET /api/v1/policy/revisions[/{rev}]` | `policy.read` | y | y | y | y |
| `wave5_read_routes.go:58-60` | `GET /api/v1/access/users`, `/access/invitations`, `/authentication/recovery/address` | `access.read` (`internal/accessread/service.go:255`) | y | y | n | y |
| `access_lifecycle_routes.go:41` | `PATCH /api/v1/access/users/{id}` | `access.mutate` plus structural Admin rule; **no freshness** (`internal/access/service.go:104-136,226-237`) | y | y (Op/Au subjects) | n | n |
| `access_lifecycle_routes.go:45` | `PUT /api/v1/access/users/{id}/display-name` | S: Owner (`internal/access/service.go:69`) | y | n | n | n |
| `router.go:1069` | `POST invitation create` | fresh `access.mutate`; **invited role unchecked** (`internal/invitation/service.go:73-77,204,231`) | y | y | n | n |
| `api_token_routes.go:37-40` | `/api/v1/access/api-tokens`, `/access/api-token-audit-events` | `access.mutate`, mint fresh `access.mutate` plus each scope capability, which is Owner-reserved (`internal/apitoken/service.go:676-709`) | y | list, revoke | n | n |
| `internal/oidc/http.go` | `GET /api/v1/oidc/connection` | `access.read` | y | y | n | y |
| `scim_routes.go:48-49` | SCIM credential rotate, group mappings | `identity.manage` | y | n | n | n |
| `browser_session_routes.go:58-60` | `/api/v1/session`, refresh, logout | general session | y | y | y | y |
| `browser_session_routes.go:61-64` | `/api/v1/authentication/credentials`, registration, revoke | list `access.read` (`internal/auth/browser_sessions.go:224`); revoke fresh `access.mutate` (`internal/auth/browser_sessions.go:281,299`). `manage_authenticators` (`internal/auth/store.go:144,455`) gates store paths no mounted browser route reaches | y | y | n | list |
| `internal/retention/http.go:52-54` | `/api/v1/retention/policy`, `/preview` | `governance.read`; update fresh `governance.mutate`, an Owner additionally native (`internal/retention/runtime_policy.go:224,395,586`) | y | y | n | read |
| `configurable_retention_routes.go:32-33` | `/api/v1/governance/retention-policy` | `governance.read` (`internal/retentionpolicy/service.go:96`); write fresh `governance.mutate` **and** S: `role == "owner"` (`internal/retentionpolicy/service.go:202-208`) | y | read | n | read |
| `router.go:1074,1090` | admission quotas, maintenance health | `governance.read` (`internal/quota/http_adapters.go:52`, `internal/maintenance/health.go:82`) | y | y | n | y |
| `onboarding_routes.go:32-33` | `/api/v1/onboarding[/dismiss]` | S: Owner (`internal/onboarding/service.go:65,81`) | y | n | n | n |
| `owner_dashboard_routes.go:32` | `GET /api/v1/dashboard` | `fleet.read`, sections filtered by role (`internal/ownerread/dashboard.go:75-147`) | y | y | y | y |
| `fleet_depth_routes.go:42-47` | inventory history, package history, compliance history, timeline | `fleet.read` (`internal/ownerread`) | y | y | y | y |
| `package_rollup_routes.go:34-35`, `license_rollup_routes.go:31`, `lifecycle_deadline_routes.go:31`, `version_lock_routes.go:34-36` | rollups, licences, deadlines, version locks | `view_inventory` (`internal/packagerollup/service.go:262`, `internal/lifecycledeadline/service.go:448`, `internal/versionlock/visibility.go:186`) | y | y | y | y |
| `package_taxonomy_routes.go:33-34` | taxonomy | `fleet.read` (`internal/packagetaxonomy/service.go:352`) | y | y | y | y |
| `advisory_routes.go:40-43` | `/api/v1/vulnerabilities*` | `vulnerabilities.read` (`internal/advisory/read.go:451`) | y | y | y | y |
| `device_facts_routes.go:35`, `policy_assignment_state_routes.go:31`, `effective_policy_explainer_routes.go:32` | facts, assignment state, effective policy | `fleet.read` / `policy.read` (`internal/devicefacts/service.go:179`, `internal/policyassignmentstate/service.go:77`, `internal/policy/effective_explainer.go:98`) | y | y | y | y |
| `device_metadata_routes.go:44-50` | custodians, notes, redaction | `fleet.metadata.read/manage/redact` (`internal/devicemeta/service.go:404,421`) | y | y | r/m | r |
| `external_device_metadata_routes.go:41-44` | external metadata | `fleet.metadata.read` (`internal/store/externaldevicemetadatadb/read_service.go:86`) | y | y | y | y |
| `custom attributes: owner_custom_attribute_routes.go:32-33` | `/api/v1/custom-attributes` | `custom-attributes.read`; fresh `.manage` (`internal/customattribute/service.go:63,166`) | y | y | read | read |
| `device_group_routes.go:46-50`, `device_group_rule_routes.go:25-29` | device groups and rules | `device-groups.read`; `.manage` (`internal/groups/service.go:392,402`) | y | y | read | read |
| `owner_endpoint_update_routes.go:55-62`, `endpoint_update_package_routes.go:44` | rings, releases, rollback, packages | `fleet.ring.manage`, `endpoint.update.read/manage`, fresh (`internal/update/service.go:160`, `internal/update/package_service.go:50`) | y | y | n | read |
| `owner_operation_routes.go:184-187`, `operation_schedule_routes.go:44-47`, `owner_campaign_routes.go:119-122`, `maintenance_window_routes.go:41-45` | operations, schedules, campaigns, maintenance windows | `operations.read`; fresh `operations.create/cancel` (`internal/command/store.go:104,169`, `internal/command/cancellation.go:42`, `internal/schedule/service.go:786`, `internal/campaign/store.go:124-409`, `internal/maintenancewindow/service.go:635-645`); an install that adds a tap also needs `software.manage` | y | y | y | read |
| `owner_tap_routes.go:45-46` | taps | list `fleet.read`; create fresh `operations.create`, and `software.manage` for a tap that is not set up (`internal/tap/store.go`, `internal/command/tap_authority.go`) | y | y | y | read |
| `policy_term_routes.go:63-64` | conformance, remediate | `conformance.read` (`internal/conformance/service.go:74`); remediate `operations.create` | y | y | y | read |
| `owner_command_routes.go:39-40` | `/api/v1/commands` | `commands.read`; fresh `commands.run` (`internal/command/command_lifecycle.go:60,155`) | y | y | y | read |
| `register_command_analytics_reads.go:37-38`, `register_command_analytics_export.go:36` | command analytics reads, export | `commands.read` | y | y | y | y |
| `register_command_analytics_control.go:36-37` | user-origin control | S: Owner session | y | n | n | n |
| `vetted_command_routes.go:42-45` | vetted checks, runs, schedules | list `commands.read`; save, **run** and schedule fresh `vetted-commands.manage` (`internal/vettedcommand/service.go:91,197,235,373`) | y | read | read | read |
| `owner_brew_configuration_routes.go:33-35` | brew configuration | `brew-configuration.read`; fresh `.manage` (`internal/brewconfiguration/service.go:314,325`) | y | y | read | read |
| `brewfile_routes.go:41-45`, `brewfile_legacy_publication_routes.go:25-26` | Brewfiles | `brewfiles.manage` (`internal/brewfile/service.go:377,389`) | y | n | n | n |
| `catalogue_browser_routes.go:54-65` | catalogue, requests, availability | `catalogue.requests.read/manage` (`internal/catalogue/postgres_browser_service.go:307,358`) | y | y | n | read |
| `owner_mirror_assignment_routes.go:34`, `mirror_materialization_routes.go:47-51` | mirror assignment and materialiser credentials | fresh `policy.activate` | y | n | n | n |
| `remediation_routes.go:36-42` | remediation | `remediation.manage` (`internal/remediation/store.go:285-287`) | y | n | n | n |
| `owner_diagnostics_routes.go:40-49`, `owner_endpoint_log_stream_routes.go:33-35` | diagnostics levels, endpoint log stream | `diagnostics.manage` (`internal/diagnostics/service.go:395,406`, `internal/endpointlogstream/postgres.go:446`) | y | n | n | n |
| `notification_routes.go:40-48` | notification sinks and subscriptions | `notifications.manage` (`internal/notification/service.go:106-108`) | y | n | n | n |
| `endpoint_secret_routes.go:46-49` | endpoint secrets | `endpoint-secrets.manage`, **not fresh** (`internal/endpointsecret/service.go:36-46`) | y | n | n | n |
| `audit_export_routes.go:45-49` | audit export, list, download, event types, **timeline** | `audit.export` (`internal/httpapi/audit_export_routes.go:144,175`) | y | n | n | n |
| `internal/export/http.go:40-42` | fleet exports | `fleet.read` / `operations.read` / `policy.read` / `vulnerabilities.read` by kind | y | y | y | y |
| `internal/report/http.go:47-48` | reports | `reports.read` (`internal/httpapi/report_sessions.go:68-78`) | y | y | n | y |
| `internal/report/http.go:50-53` | report schedules | role names standing in for `reports.read/manage` (`internal/report/schedules.go:347-357`) | y | y | n | read |
| `sbom_routes.go:38-40` | SBOM artefacts, verifier metadata | `sbom.export`, `sbom.verifier-metadata.export` | y | n | n | n |
| `fleet_config_routes.go:35-38` | fleet-config export, plan (browser or token) | `fleet-config:export/plan` (`internal/fleetconfig/service.go:223`) | y | y | n | n |
| `fleet_config_apply_routes.go:26` | fleet-config apply (token) | token scope plus the minter's live `fleet-config:apply` (`internal/apitoken/service.go:582-592`); a Brewfile publication still needs an Owner | y | y | n | n |
| `code_ownership_routes.go:30` | ownership suspension | S: fresh native Owner | y | n | n | n |
| `owner_enrollment_routes.go:79-89`, `preauthorized_enrollment_routes.go:45-48` | claim lookup, approve, reject; pre-authorisations | fresh `approve_device_enrollment` (OIDC allowed for Owner); revoke `device.revoke` (`internal/httpapi/owner_enrollment_service.go:167`, `internal/endpoint/preauthorized_enrollment.go:201-622`) | y | n | n | n |
| `enrollment_claim_queue_routes.go:29` | claim queue | `device.approve` | y | n | n | n |
| `owner_revocation_routes.go:32` | device revoke | S: SQL `role = 'owner'` | y | n | n | n |
| `owner_retirement_routes.go:42` | device retirement | fresh `device.revoke` (`internal/device/retirement.go:89`) | y | n | n | n |
| `mdm_onboarding_routes.go:36-39` | APNs push onboarding | fresh `approve_device_enrollment` (overloaded) | y | n | n | n |
| `credential_alarm_routes.go:38` | credential alarms | `device.approve` (overloaded) | y | n | n | n |
| `mdm_ade_onboarding_routes.go:43-48` | ADE server-token onboarding | fresh `mdm.ade.manage` (`internal/mdm/ade/onboard_service.go:124-219`) | y | n | n | n |
| `mdm_enrolment_lifecycle_routes.go:34-36` | enrolment profiles, retirements, channel releases | S: fresh `identity.manage` plus native Owner | y | n | n | n |
| `mdm_device_routes.go:47-50`, `mdm_security_baseline_routes.go:28`, `mdm_configuration_routes.go:32`, `ade_read_routes.go:35-38`, `apps_catalogue_routes.go:37`, `mdm_declarations_read_routes.go:71` | MDM reads | `fleet.read` (`internal/mdm/deviceread/service.go:432`, `internal/mdm/aderead/service.go:61`, `internal/mdm/appsbooks/catalogue_read.go:147`, `internal/httpapi/mdm_declarations_read_routes.go:120`) | y | y | y | y |
| `mdm_inventory_routes.go:27`, `mdm_application_routes.go:33` | inventory query, app install | inventory query and approved catalogue install `operations.create`; one-off delivery from an address `software.manage` (`internal/mdm/inventory/service.go:170`, `internal/mdm/appinstall/service.go:253`) | y | y | y | n |
| `mdm_cohort_routes.go:32-39` | cohort previews, publications | `operations.read`; fresh `operations.create`; profile roles S: Owner | y | y | y | read |
| `mdm_layer_routes.go:45-51` | layer assignments, priority, resolutions, composer | `operations.read`; authoring S or fresh capability; custom profile content `software.manage`; resolution fresh `device-groups.manage` (`internal/mdm/layercompose/authoring.go:427,591`, `internal/mdm/deviceread/resolution.go:47`) | y | partial | partial | read |
| `mdm_profile_routes.go:64-84` | profile upload, removal, FileVault and PPPC editors | list and schema `operations.read`; upload, removal, editors, FileVault resolution S: fresh native Owner | y | read | read | read |
| `mdm_declaration_routes.go` | declarations | `operations.create` for mutations, and `software.manage` to save a type that installs software or runs code; routine `mdm.remote-operations` for explicit sync only | y | y | y | n |
| `mdm_lost_mode_routes.go:31,74` | Lost Mode, device location | fresh `mdm.lost-mode.manage`, `mdm.location.read` (`internal/mdm/lostmode/service.go:419`) | y | y | n | n |
| `mdm_remote_operations_routes.go`, `mdm_settings_commands_routes.go` | remote operations; Settings commands | Per-action authority; iPhone and iPad Settings items use routine `mdm.remote-operations` on OIDC; Mac naming and stand-alone Settings commands keep structural Owner | y | partial | partial | n |
| `mdm_destructive_routes.go` | Lock, Erase and ClearPasscode | S: `device.destructive`; fresh active credential (native for Owner), or active OIDC identity/connection with no freshness requirement | y | y | y | n |

Two families were missing from revision 1. `advisory_health_routes.go:30`
(`GET /api/v1/advisory/health`) needs only an authenticated general session and checks no
capability (`internal/httpapi/advisory_health_routes.go:44`), so every role, custom ones included,
reads it. `recovery_credential_routes.go:37-38` (recovery registration options and verify) run in
the recovery scope, which reaches only `manage_authenticators`
(`internal/authz/authz.go:236-245`); roles do not apply.

Unauthenticated or ceremony routes, out of scope for roles: `/healthz`, `/readyz`, `/readyz/database`,
`/api/v1/system/info`, `/api/v1/openapi.json` (`router.go:347-369`,
`dependency_health_routes.go:18`), bootstrap and authentication ceremonies
(`auth_routes.go:96-99`), sign-in options (`sign_in_options_routes.go:27`), magic link
(`router.go:1065-1066`), invitation acceptance (`router.go:1070-1071`), recovery
(`recovery_routes.go:66-68`, recovery scope only reaches `manage_authenticators`,
`internal/authz/authz.go:236-245`), OIDC start and callback (`internal/oidc/http.go:123-124`),
development session (`development_auth_routes.go:30`).

Device and agent principals, out of scope: every `/agent/v1/*` and `/api/v1/agent/*` route
(`internal/transport/transport.go:98-104`, `agent_*_routes.go`, `device_facts_routes.go:34`,
`endpoint_secret_routes.go:50-51`, `policy_term_routes.go:61`, `upgrade_safety_routes.go:37`,
`version_lock_receipt_routes.go:32`, `runtime_surface_status_routes.go:28`,
`register_command_analytics.go:38-42`, `mirror_materialization_routes.go:52`,
`agent_catalogue_routes.go:38-40`, `endpoint_update_package_routes.go:45`), and MDM protocol routes
(`mdm_routes.go:28-36`, `mdm_application_routes.go:34-35`). `internal/access/service.go:40-42`
already records that a future MDM principal attaches as a distinct principal kind, never a
synthetic user.

### 2.5 Sensitive values today

| Material | Stored | Human read path | Audited today |
|---|---|---|---|
| Endpoint secrets | encrypted revisions | values write-only; `GET /api/v1/endpoint-secrets` lists metadata (`internal/endpointsecret/service.go:184`) | set, rotate, delete, device delivery in `endpoint_secret_audit_events` (`db/schema/000000000106_endpoint_secrets.sql:78-95`); **metadata list not audited** |
| FileVault personal recovery key | escrowed under instance custody | no reveal route yet; production reveal needs a purpose-bound per-reveal passkey assertion (BMC-0206.04.01 (FileVault production reveal gate)) | vocabulary only: `mdm.filevault.prk-revealed` with closed `reasonCode`, `mdm.filevault.reveal-burst` (`db/schema/000000000916_mdm_filevault_escrow.sql:329-341,375-378`); never emitted |
| Bootstrap token | escrowed per device channel | device-only retrieval; no human reveal (BMC-0267 (bind bootstrap retrieval to the current signer)) | alarms only (`mdm.bootstrap-token.missing`, `internal/audit/audit.go:94`) |
| Activation Lock bypass code | being built by BMC-0135.07 (Activation Lock bypass-code escrow) | AC2: Owner reveal with step-up and audit | not yet |
| ADE local administrator credential | future, BMC-0206.06 (ADE local admin credential custody) | AC2: restricted reveal, value-free audit | not yet |
| API tokens, SCIM bearer, mirror materialiser credentials | digests only | shown once at mint | `api_token_audit_events` mint/use/revoke (`db/schema/000000000161_api_tokens.sql:28-44`); SCIM `credential.rotate` (`db/schema/000000000115_scim_provisioning.sql:59`) |
| OIDC client secret | by reference and version locator only | none (`internal/oidc/http.go:199,367`) | n/a |
| Device location | per request | `mdm.location.read` capability | yes, `mdm.location.read` (`internal/mdm/lostmode/service.go:369`) |
| Fleet and audit exports | artefacts | download | yes, `export.downloaded` (`internal/export/export.go:217`, `internal/auditexport/service.go:492`) plus `audit_export_bulk_reads` |
| Endpoint log records | rows | `diagnostics.manage` | yes, `records-queried` (`db/schema/000000000143_endpoint_log_stream.sql:71`) |

`sensitive.value.read` is declared (`internal/audit/audit.go:87`), has a constructor
(`internal/audit/audit.go:568-570`) and a database shape (`actor_user_id IS NOT NULL AND
subject_id IS NOT NULL`, empty data; `db/schema/000000000150_audit_event_vocabulary.sql:348`), but
has **no caller**.

### 2.6 Gaps found

These were true when the design was written. The Owner invitation, role-change step-up,
endpoint-secret step-up and retention gaps (1, 2, 10 and 11) are now closed.

1. **Admin can create an Owner invitation (escalation, independent of BMC-0106).** Invitation
   create checks only fresh `access.mutate` (`internal/invitation/service.go:73-77,231`) and
   `authz.ValidRole(request.Role)` (`internal/invitation/service.go:204`,
   `internal/invitation/http.go:125`). Acceptance re-reads only the invitation's role
   (`internal/auth/invitation_registration.go:57-65`) and mints a native Owner credential when it is
   `owner` (`internal/auth/invitation_registration.go:189,196`). An Admin could therefore invite an
   address they control as Owner. The integration matrix confirms an Admin may create an Admin
   invitation (`internal/invitation/service_integration_test.go:150-176`), although the access
   lifecycle forbids an Admin from changing a role to Admin (`internal/access/service.go:233-236`).
   Decision: an Admin may keep inviting Admins; only the Owner invitation is closed. Fix in S0,
   BMC-0343 (Admin minting Owner invitations).
2. **Role change has no step-up.** `access.Service.Mutate` resolves a live session but never checks
   `fresh_at` (`internal/access/service.go:104-136`), while invitation create requires it.
3. **Role-change audit carries no from/to.** `user.role.changed` has empty data
   (`internal/access/service.go:177`, shape at
   `db/schema/000000000150_audit_event_vocabulary.sql:348`).
4. **API token re-gating covers only `fleet-config:apply`** (`internal/apitoken/service.go:579-581`).
   Tracked as BMC-0344 (API tokens surviving minter removal); S9 below only extends its tests to custom-role minters.
5. **No audit read for non-Owners.** The audit timeline needs `audit.export`
   (`internal/httpapi/audit_export_routes.go:175`); `view_audit` exists but gates nothing. The
   Auditor role cannot read audit, and the BMC-0106 "security-read" example cannot be built.
6. **Running a vetted check needs `vetted-commands.manage`** (`internal/vettedcommand/service.go:217-235`,
   and the background schedule path at `internal/vettedcommand/service.go:306`),
   so the BMC-0106 "help-desk can run vetted commands but not change policy" example cannot be
   built without a split.
7. **Overloaded and bypassed capabilities** (section 2.3).
8. **Session capability enum is hand-maintained** (`internal/httpapi/router.go:1960-1969`).
9. **Frontend role-name checks.** The navigation is capability-driven
   (`web/src/app/Navigation.tsx:96,128`), but 23 `role === '<name>'` checks remain in 15 files, for
   example `web/src/features/requests/requests-presentation.ts:19`,
   `web/src/features/reports/report-presentation.ts:177`,
   `web/src/features/policy/policy-presentation.ts:16-17`,
   `web/src/features/access/AccessPage.tsx:1816,1917,1960`,
   `web/src/features/fleet/FleetPage.tsx:963,1220`,
   `web/src/features/fleet/device-actions-menu.tsx:102,113`,
   `web/src/features/governance/GovernancePage.tsx:804`,
   `web/src/features/mdm-profiles/MDMProfilesPage.tsx:45`,
   `web/src/features/mdm-cohorts/MDMCohortsPage.tsx:29`,
   `web/src/features/command-analytics/CommandAnalyticsPage.tsx:231,326`. Two of these gate
   capabilities that would be grantable (requests and reports gate on `owner || admin`), so a custom
   role holding `catalogue.requests.manage` or `reports.manage` would be hidden from those actions.
10. **Endpoint-secret writes need no step-up** (`internal/endpointsecret/service.go:46` uses the
    non-fresh helper).
11. **The two retention writes disagree.** An Admin can update the runtime retention policy with
    fresh `governance.mutate` (`internal/retention/runtime_policy.go:395`), but the configurable
    retention policy adds an Owner role-name check on top of the same capability
    (`internal/retentionpolicy/service.go:202-208`). Decision (Q10): both writes go through
    `governance.mutate` and the role-name check is removed (S11).
12. **Credential revocation sits on `access.mutate`.** Revoking a browser credential needs fresh
    `access.mutate` (`internal/auth/browser_sessions.go:281,299`), so an Operator or Auditor cannot
    revoke even their own lost passkey from the console.
13. **The access lifecycle cannot express custom-to-custom changes.** `apply` refuses
    `currentRole == requestedRole` and updates `WHERE ... AND role=$3`
    (`internal/access/service.go:166-172`), so two different custom roles compare equal as `custom`.
    The console's `changeRoleOptions` is an array of built-in role strings
    (`web/src/features/access/access-api.ts:436-446`), which cannot name a custom role.

## 3. Proposed model

### 3.1 Principles

- The capability enum stays closed and code-defined. A custom role cannot invent a capability.
- Server enforcement does not change shape: every check still runs in the request transaction
  against current database rows. Only the role-to-set step changes.
- Built-in roles (Owner, Admin, Operator, Auditor) remain code presets, immutable by construction.
  Their sets are `capabilitiesByRole` after the legacy fold (S2a) and the additions below.
- Owner is never a custom role, never composable, never assignable by anyone but an Owner, and
  never granted by SCIM. SCIM maps only to built-in roles in v1 (Q12).
- Structural Owner predicates (section 2.3) stay keyed on `users.role = 'owner'` and the native
  credential, with one exception: the MDM Lock, Erase and ClearPasscode commands leave the
  native Owner gate (`internal/mdm/remoteops/service.go:100`) for the new capability
  `device.destructive` (section 3.2). No other capability satisfies a structural predicate.
- Admin keeps its structural position (it manages only non-Owner, non-Admin subjects), except that
  it may invite an Admin.

### 3.2 Capability tiers

| Tier | Members | In a custom role |
|---|---|---|
| Grantable | the Admin preset minus the preset-only capabilities: `fleet.read`, `vulnerabilities.read`, `fleet.metadata.read/manage/redact`, `device-groups.read/manage`, `fleet.ring.read/manage`, `endpoint.update.read/manage`, `operations.read/create/cancel`, `policy.read`, `access.read`, `governance.read`, `catalogue.requests.read/manage`, `reports.read/manage`, `brew-configuration.read/manage`, `commands.read/run`, `custom-attributes.read/manage`, `conformance.read`, `mdm.lost-mode.manage`, `mdm.location.read`, and the new `audit.read`, `vetted-commands.run`, `device.destructive` | yes |
| Preset-only | `access.mutate`, `governance.mutate`, the new `device-secrets.reveal`, `diagnostics.manage` (moved from Owner-reserved by #359: Admin edits diagnostics levels), `software.manage` (adding, approving and promoting software, adding a tap and uploading a custom profile), `fleet-config:export/plan/apply`, and `scripts.manage` and `scripts.run` (the Operator preset holds `scripts.run` too) | no; presets only |
| Owner-reserved | the 18 Owner-only capabilities in section 2.1 less `diagnostics.manage` and `fleet-config:*` (`vetted-commands.manage` keeps check authoring and schedule association; running moves to `vetted-commands.run`) | no; Owner preset only |
| Structural | section 2.3, less Lock, Erase and ClearPasscode | not a capability |

New capabilities and their presets:

| Capability | Owner | Admin | Operator | Auditor | Grantable |
|---|---|---|---|---|---|
| `audit.read` (Q4) | y | y | n | y | yes |
| `vetted-commands.run` (Q5) | y | y | n | n | yes |
| `device.destructive` (Lock, Erase, ClearPasscode) | y | y | y | n | yes |
| `device-secrets.reveal` (Activation Lock bypass code, ADE local admin credential; Q18) | y | y | n | n | no |
| `scripts.manage` (write, approve, assign and archive scripts) | y | y | n | n | no |
| `scripts.run` (read scripts and runs, run an approved revision) | y | y | y | n | no |

**The assignment invariant is a run-time subset check, and it stays load-bearing.** An actor may
assign, invite to or accept an invitation for a custom role only if the role's resolved capability
set is a subset of the actor's own resolved set, checked in the transaction with the role row locked
`FOR SHARE`. With these presets, every grantable capability is in the Admin preset, so today the
check always passes for an Owner or an Admin and the derived `ownerAssigned` set (grantable minus
the Admin preset) is empty. The check stays enforced anyway: it is what keeps an Admin from handing
out authority it lacks the moment any future grantable capability is left out of the Admin preset,
and test plan item 1 asserts `ownerAssigned` so such a change is visible. `ownerAssigned` is
presentation only.

**Lifecycle actions on a custom-role subject** (Q19, "Disable only"). Today an Admin may disable,
remove, reinstate or re-role any subject that is neither Owner nor Admin
(`internal/access/service.go:229-237`), and `custom` would pass that test. In the mutation
transaction, with the subject's role row locked `FOR SHARE`, a subject whose resolved custom role is
not a subset of the actor's set may only be **disabled** by that actor; **Reinstate**,
**ChangeRole** and **Remove** are refused. The comparison uses the resolved set (stored rows
intersected with `Grantable()`, the empty set for a retired role), so reinstating a holder of a
retired role is always allowed. Disable raises an Owner notification through the audit bridge. With
today's presets an Admin is never narrower than a custom role, so the rule bites only after a future
vocabulary change.

**SCIM limits containment and removal.** A SCIM upsert reactivates any disabled non-Owner user
(`internal/scim/service.go:222`), so a Disable or a native Remove of a SCIM-managed user lasts only
until the identity provider's next push. Durable containment of those users belongs in the identity
provider; the Owner notification says so when the subject is SCIM-managed.

**Credential disable outside the access lifecycle.** `Store.DisableCredential`
(`internal/auth/store.go:127-175`) checks the actor's `manage_authenticators` but applies no
subject-role rule beyond the Owner credential invariant. No mounted route reaches it today
(section 2.4); any future route that does must apply the subset rule to the credential's owner.

Excluding the preset-only capabilities means a custom role can never administer people or retention
and never reveal a device secret.

**Implication rule.** A role that holds `X.manage` (or `.create`, `.cancel`, `.run`, `.redact`)
must also hold the matching read (`fleet.metadata.read`, `device-groups.read`, `fleet.ring.read`,
`endpoint.update.read`, `operations.read`, `catalogue.requests.read`, `reports.read`,
`brew-configuration.read`, `commands.read`, `custom-attributes.read`). `vetted-commands.run`
requires `commands.read`; `device.destructive` requires `fleet.read`. The save is refused, not
silently widened. Every built-in preset already satisfies it.

**Splits and new gates:**

- `audit.read` (audit timeline and event-type list) split from `audit.export` (artefacts and
  downloads). Replaces the inert legacy `view_audit`.
- `vetted-commands.run` split from `vetted-commands.manage`, added to the Admin preset. The split
  covers both the interactive start (`internal/vettedcommand/service.go:235`) and the background
  schedule materialisation, which today requires `vetted-commands.manage` plus `commands.run`
  (`internal/vettedcommand/service.go:306-311`) and will require `vetted-commands.run` plus
  `commands.run`. Associating a check with a schedule stays `vetted-commands.manage`
  (`internal/vettedcommand/service.go:91`).
- `scripts.manage` and `scripts.run` split from `vetted-commands.manage`, which keeps only the
  saved Homebrew checks and stays with Owners. Operators do not get `vetted-commands.run`, because
  it starts those checks and no script. A holder of `scripts.run` alone can run only the latest
  revision, and only while a live assignment approves it. Both are preset-only, so the custom-role
  vocabulary and its database CHECK do not change.
- `device.destructive` gates the MDM Lock, Erase and ClearPasscode commands. For the serving
  authority and confirmation rules, see [the destructive command contract](destructive-mdm-commands.md).
  The device-action decision (#2907) lets the Operator preset restart a Mac with the preset-only
  `mdm.remote-operations` capability, without inheriting destructive authority. The enrolment
  record offers Restart from the same target and issued-rights checks as the command, even when
  the Mac has no linked agent. The confirmation still precedes queuing. Shutdown and changes to
  remote or local account access also need `device.destructive` and the current step-up window.
  In the serving composition, `mdm.remote-operations` also admits signed-in Owner, Admin and
  Operator sessions to request sync on an already-enabled DDM enrolment or queue an Apple Settings
  item on iPhone and iPad. Each command keeps its own admission and issued-rights checks.
  Setup Assistant release, Mac rename and the stand-alone commands on the Settings route keep
  their structural Owner gate.
- In the serving console, `device-secrets.reveal` gives the Owner and Admin presets access to
  Activation Lock and FileVault reveals, and to managed local administrator password reveal and
  rotation. These actions use the existing in-session step-up window (section 11.7). Managed
  administrator policy saves keep the structural Owner gate.

**Legacy fold (S2a).** `view_inventory` becomes `fleet.read` (the two sets are equal across all four
roles today); `view_audit` becomes `audit.read`; `manage_users` becomes `access.mutate`;
`manage_authenticators` stays the recovery-scope-only atom it is
(`internal/authz/authz.go:236-245`) and admin of other users' credentials moves to
`access.mutate`; `activate_policy` and `manage_policy` are unused and are deleted;
`policy.terms.manage` is inert and is either wired to the terms activation route or deleted (S2a
decides from the route); `approve_device_enrollment` is split into the structural Owner
enrolment-approval predicate (it keeps its narrow OIDC exception,
`internal/authz/authz.go:251-253`) and a separate structural predicate for APNs push custody.
`device.approve` stops gating credential alarms: alarm presence and state move to `fleet.read`
(Q8, S2d). Device revocation and Homebrew policy activation stay structural Owner; the
capability names `device.revoke` and `policy.activate` are kept only for the surfaces that do check
them, so no name suggests a gate it does not hold (Q9, S2a).

### 3.3 Principal and resolver

One resolver replaces the role read in every site of section 2.2:

```go
type Principal struct {
    UserID       uuid.UUID
    Role         authz.Role       // owner|admin|operator|auditor|custom
    CustomRoleID uuid.NullUUID
    RoleRevision int64            // custom role revision observed under lock; 0 for presets
    Capabilities authz.CapabilitySet
}

// ResolveSessionPrincipal reads session, user and (for custom) the custom role under the given
// lock mode, in the caller's transaction, in the order session, user, custom role.
func ResolveSessionPrincipal(ctx context.Context, tx pgx.Tx, userID, sessionID uuid.UUID,
    now time.Time, mode LockMode) (Principal, error)
```

- For a preset, `Capabilities` is `authz.Preset(role)`.
- For a custom role, `Capabilities` is the stored row set **intersected with
  `authz.Grantable()`** at resolve time, so a row that somehow names a non-grantable capability is
  ignored as well as unrepresentable. A retired role (section 3.4) resolves to the empty set.
- `authz.Allows(role, c)` becomes `principal.Capabilities.Has(c)`. The seven existing helpers keep
  their names and predicates and call the resolver.
- The `ownerread` closures receive `CapabilitySet` instead of `authz.Role`
  (`internal/ownerread/service.go:357,409,608`, `internal/ownerread/dashboard.go:76-147`).

**Locking.** Read-only helpers take no row locks (unchanged) and read the role row and its
capability rows from the same snapshot. Mutating helpers keep `FOR UPDATE OF session, user`, then
take `FOR SHARE` on the `custom_roles` row, and only then read `custom_role_capabilities` **in a
later statement**, so under Read Committed the capability read sees the set committed by any edit
that finished before the lock was granted. A role edit or retirement takes `FOR NO KEY UPDATE` on
the `custom_roles` row (it never changes the key), bumps `revision`, then rewrites
`custom_role_capabilities`. `FOR NO KEY UPDATE` conflicts with `FOR SHARE`, so an edit and a
mutating check serialise in both orders; it does not conflict with the `FOR KEY SHARE` that the
foreign keys from `users` and invitations take, so assigning a role does not block on
an unrelated edit of the same role except through the explicit `FOR SHARE` the assignment takes.
Global lock order: the owner-invariant advisory lock first wherever a path takes it
(`auth.AcquireOwnerInvariantLock`, `internal/access/service.go:117`; this includes acceptance
rechecks when they touch Owner facts), then actor session, actor user, subject
user rows, then custom role rows. Within each class, several rows are locked in ascending id order.
For interactive paths that gives: advisory lock, actor session, actor user, subject user
(assignments and lifecycle actions only), custom role. Invitation acceptance has no actor session:
advisory lock, the invitation, the inviter's user row `FOR SHARE`, then the role row `FOR SHARE`,
re-running the subset check against the inviter's current set. SCIM recompute
(`internal/scim/service.go:497-498`) maps only to built-in roles in v1, so it locks no custom role
row; it locks its subject user rows in ascending id order.
Enrolment helpers keep `FOR SHARE` throughout. A caller running at Repeatable Read or Serializable
(for example `internal/access/service.go:61`) can meet a serialisation failure on a concurrent edit;
it fails closed with the existing unavailable error, and S4b records which callers do so.

### 3.4 Role administration

- **Define and edit** a custom role: fresh native Owner (`RequireFreshNativeOwnerSession`). Edits
  carry the expected revision and are refused on mismatch.
- **Assign** a custom role: the access lifecycle generalised, with the subset check of section 3.2.
  An Owner may assign any role. An Admin may assign Operator, Auditor, or a custom role whose set is
  inside its own, to a subject that is not Owner, not Admin and not self.
- **Custom-to-custom changes** compare the pair `(role, custom_role_id)`, not `role` alone, in both
  the no-op refusal and the optimistic `UPDATE ... WHERE` (gap 13). `changeRoleOptions` becomes an
  array of `{kind: "preset", role}` or `{kind: "custom", id}` objects; the console parser in
  `web/src/features/access/access-api.ts:436-446` changes with it (S7a).
- **Assignment requires a fresh session** (closes gap 2). Owner keeps the native-credential rule.
- **Exactly one role per user** (Q14).
- **Invitations** may name a custom role under the same actor and subset rule, re-checked at
  acceptance. An Admin may invite Admin, Operator, Auditor or a custom role; only an Owner may invite
  an Owner (S0).
- **SCIM** maps only to built-in roles in v1 (Q12). A mapping that names `custom` is refused: the
  mapping `CHECK` keeps its built-in vocabulary (`db/schema/000000000115_scim_provisioning.sql:33`)
  and gains no `custom_role_id`. A SCIM upsert or recompute never moves a user onto or off a custom
  role; a SCIM-managed user given a custom role natively is returned to the mapped built-in role at
  the next recompute, so custom roles are meant for natively managed users. The existing precedence
  (`internal/scim/service.go:497-510`) and the `auditor` default are unchanged.
- **Retire, not delete.** References cannot be removed: users are never hard-deleted (Remove only
  disables, `internal/access/service.go:200-213`), `ChangeRole` refuses non-active subjects
  (`internal/access/service.go:167`), the application role has no `DELETE` on invitations
  (`db/schema/000000000072_invitations.sql:73-74`), and creation and acceptance receipts and email
  deliveries keep the role too. A foreign key with `RESTRICT` would therefore make a role
  undeletable after its first use. Instead a custom role has `retired_at`:
  - Retirement is refused while any **active** user holds the role or any unconsumed unexpired
    invitation names it. Disabled users, consumed or expired
    invitations, receipts and deliveries may keep referencing a retired role.
  - A retired role resolves to the empty capability set, cannot be assigned or invited to,
    is hidden from pickers and cannot be un-retired. Its name is released for reuse (the
    name uniqueness index is partial on `retired_at IS NULL`).
  - Reinstating a disabled user whose role is retired succeeds with no capabilities (the empty set
    is a subset of every actor's set, so the rule above allows it); the console
    shows the user as needing a role, and an assignment fixes it. This keeps reinstatement free of a
    hidden role choice.
  - Retirement counts as deletion for BMC-0106 AC1 (Q15).
- **Empty roles** are refused (at least one capability).
- **Names**: Unicode NFKC-normalised, restricted to a closed character class (letters and digits of
  one script, space, hyphen-minus, full stop), case-folded unique among live roles, bounded length,
  and never equal to `owner`, `admin`, `operator`, `auditor` or `custom`, or to their confusable
  skeleton (so Cyrillic look-alikes of `admin` are refused). The console always shows a "custom"
  marker beside a custom role name. The length bound and the maximum number of live custom roles
  come from a protocol `*-limits.v1.json` file (slice SP).
- Demoting or narrowing takes effect on the subject's next request, because every check reads the
  database. Sessions are not revoked on a role change; a disable or removal still revokes them
  (`internal/access/service.go:177-213`).

### 3.5 Session projection and console (AC3)

- `/api/v1/session` keeps `capabilities`, now from the resolver. `role` gains the value `custom`;
  a new `customRole` object carries `id` and `name` for display only.
- A new server-issued `ownerAuthority` boolean (true iff `role = 'owner'`) joins the existing
  `freshNative`. The console uses these two for structural actions and `capabilities` for
  everything else. No console code compares a role name.
- The OpenAPI capability enum is generated from `authz` (fixes gap 8).
- The console's strict parsers reject anything outside the four built-in roles and any extra
  session member: `parseSessionView` uses a fixed `exactRecord` key list and `isHumanRole`
  (`web/src/auth-client.ts:649-710`, role checks at `:635,701,823`), and the Access users and
  invitations parsers do the same (`web/src/features/access/access-api.ts:304,420,483,538`). They
  must accept `custom`, `customRole` and `ownerAuthority` **before** the server can emit them;
  otherwise a single custom-role user or pending invitation stops the session or the Access page
  from loading. S7a's parser change therefore lands no later than S6, and S6 cannot be enabled
  until it has.
- The Access page gains a role editor (Owner only, by `ownerAuthority`), a role picker listing
  presets and custom roles, and the retire-blocked view. Copy is owned by the console glossary
  (`docs/console-copy.md`) and is not invented here.

### 3.6 Interaction with standing decisions

| Decision | Effect |
|---|---|
| Protected boundaries stay structural | Section 2.3 predicates stay, except Lock, Erase and ClearPasscode, which move to `device.destructive`; custom roles live entirely in the grantable tier |
| Capabilities never amount to Owner or Admin administration; never count Owners from a page | Administrative capabilities are not grantable; Owner invariants keep reading global facts (`internal/auth/owner_invariant.go:22-27`) |
| SCIM structurally cannot grant Owner (`db/schema/000000000115_scim_provisioning.sql:28-30`) | Kept; SCIM also cannot grant a custom role in v1 (Q12) |
| OIDC step-up is valid only for Owner enrolment approval (`internal/authz/authz.go:247-253`) | Kept; reveal never accepts OIDC freshness |
| Production FileVault reveal requires a purpose-bound per-reveal passkey assertion (BMC-0206.04.01) | Extended to every reveal class (Q6) |
| MDM delivery of Owner pre-authorisations | Unaffected; pre-authorisation stays Owner-only |
| BMC-0105 (scoped API tokens), BMC-0344 (API tokens surviving minter removal) | Token scopes stay `fleet-config:*`, Owner-reserved; S9 checks BMC-0344's re-gating also covers custom-role minters |
| No backwards compatibility before v1; databases holding real records must not be wiped | S4 rewrites no existing row; later capability lifecycle steps (section 5.1) may rewrite `custom_role_capabilities` rows, never users |
| `*-limits.v1.json` files are the only source of numeric protocol bounds | Name length, live role count and burst thresholds land in brewmdm-protocol first (slice SP) |

## 4. Sensitive-value access auditing

### 4.1 Vocabulary

**The sensitive-access set** is a closed list of audit event types that the review surfaces treat
as one stream:

- `sensitive.value.read` (activated by this design),
- `mdm.filevault.prk-revealed`, `mdm.filevault.reveal-burst` (FileVault, BMC-0206.04),
- `mdm.location.read`,
- `export.downloaded`,
- the endpoint-log `records-queried` ledger row and the audit-export bulk-read ledger row, joined
  in by the review query rather than duplicated.

A domain that already has a reveal event keeps it. `sensitive.value.read` is for material without
one. One access produces exactly one event.

**`sensitive.value.read` shape** (closed JSON, `schemaVersion` 1):

| Field | Values |
|---|---|
| `valueClass` | `endpoint-secret`, `activation-lock-bypass-code`, `ade-local-admin-credential` |
| `access` | `list` (metadata of many), `detail` (metadata of one), `reveal` (the protected value) |
| `reasonCode` | required for `reveal`, absent otherwise: `user_locked_out`, `device_recovery`, `security_investigation`, `other` (the FileVault list, `db/schema/000000000916_mdm_filevault_escrow.sql:335-336`) |
| `stepUp` | `session`, `per-reveal-assertion` |
| `itemCount` | `list` only; non-negative integer |

`actor_user_id` is always set. `subject_id` is the protected object (secret id, enrolment or device
channel) for `detail` and `reveal`, and NULL for `list`. The current constraint requires a subject
(`db/schema/000000000150_audit_event_vocabulary.sql:348`), so the shape change is a schema step.
New `valueClass` members are added by migration, never by configuration.

The constraint also closes the `(valueClass, access)` pairs, so a nonsense row is unrepresentable:

| `valueClass` | Allowed `access` | `subject_id` | `stepUp` |
|---|---|---|---|
| `endpoint-secret` | `list`, `detail` | NULL for `list`, secret id for `detail` | `session` |
| `activation-lock-bypass-code` | `reveal` | device channel | `per-reveal-assertion` |
| `ade-local-admin-credential` | `reveal` | device channel | `per-reveal-assertion` |

A list call emits one `list` event with the actor, a NULL subject and `itemCount` (Q16). BMC-0106
AC4 therefore reads "actor and, where there is one, subject".

**Role administration events** (new): `access.role.created`, `access.role.updated`,
`access.role.retired`, with `roleId` as subject and data `{schemaVersion, revision, added[],
removed[]}` where the arrays are closed capability names. `access.role.capability-migrated` records
a ledger-driven change with no human actor (section 5.1): `actor_user_id` NULL, data
`{schemaVersion, migrationId, revision, added[], removed[]}`. `user.role.changed` gains
`{fromRole, toRole, fromCustomRoleId, toCustomRoleId}` (gap 3). The invitation audit events
(`internal/audit/audit.go:1051-1056` and their database shape) gain `custom` plus a role id in the
same step. Names and descriptions are never logged.

### 4.2 What is never logged

Values, ciphertext, wrapped keys, digests or MACs of values, value lengths, endpoint-secret names or
environment names (the existing ledger excludes them on purpose,
`db/schema/000000000106_endpoint_secrets.sql:78-80`), free-text reasons, request bodies, custom
role names or descriptions, and anything copied from the device. A free-text "reason" field is
refused because it is a channel for pasting the secret itself.

### 4.3 Step-up

| Access | Requirement |
|---|---|
| `list`, `detail` of endpoint-secret metadata | general session plus `endpoint-secrets.manage` |
| Activation Lock and FileVault reveals; managed local administrator password reveal and rotation | In the serving console, `device-secrets.reveal` (Owner and Admin presets only, never grantable) and fresh confirmation on the same session (section 11.7). |
| Lock, Erase, ClearPasscode (not a reveal; listed for contrast) | `device.destructive`, typed confirmation, audit, no passkey step-up |
| Writes of endpoint secrets | fresh `endpoint-secrets.manage` (closes gap 10) |

### 4.4 Atomicity and failure

- The audit append uses the frozen `Appender` signature with the same transaction as the read
  (`internal/audit/audit.go:33-37`). The value or metadata is returned only after commit.
- A sensitive read therefore runs in a read-write transaction. The `ownerread` pattern of a
  read-only Repeatable Read snapshot (`internal/ownerread/service.go:1944`) is not usable for these
  reads.
- If the append fails, the read fails with 503 and returns nothing.
- A reveal response sets `Cache-Control: no-store` and is never written to the request log.

### 4.5 Review surfaces

1. **Audit timeline "Sensitive access" filter** over the sensitive-access set, gated by
   `audit.read`.
2. **Notifications**: subscription kinds for the sensitive-access set through the existing audit
   bridge (`internal/notification/audit_bridge.go`), so a reveal can page the owner.
3. **Burst alarm** generalised from FileVault's `reveal-burst`: N reveals by one actor within a
   window raises one alarm event per window. N and the window are protocol limits.
4. **Per-device reveal history** on the device page, for holders of `device-secrets.reveal`.
5. Audit exports already include these events; nothing new.

### 4.6 Activation Lock bypass codes (BMC-0135.07)

Under Q18, the reveal (AC2) is open to Owners and
Admins: it should require `device-secrets.reveal` and a per-reveal passkey assertion; append
`sensitive.value.read` with `valueClass = activation-lock-bypass-code`, `access = reveal` and a
closed `reasonCode` in the same transaction; and never put the code in audit, logs, OpenAPI
examples or exports. Section 11.7 describes the served proof. Managed administrator passwords use a separate
[credential custody and audit contract](ade-local-admin-account.md#credential-custody).

Deliberate deviation, as built: the reveal appends the domain event
`mdm.activation-lock.bypass-code-revealed` (escrowId, the escrow's Authenticate
`escrowGeneration` and whether it is still `escrowCurrent`, closed `reasonCode`, and
`stepUp`: `per-reveal-assertion` or `step-up-window`) instead of `sensitive.value.read`, whose current constraint requires
`data='{}'`. S8d will reconcile it.

## 5. Data model and migration

Plain DDL only (no `DO` blocks), per `AGENTS.md`.

```sql
CREATE TABLE custom_roles (
    id uuid PRIMARY KEY,
    name text NOT NULL,  /* NFKC, closed charset, bounded by a protocol limits file */
    name_fold text NOT NULL GENERATED ALWAYS AS (casefold(name COLLATE pg_c_utf8)) STORED,  /* simple case fold; reserved names refused */
    revision bigint NOT NULL CHECK (revision > 0),
    retired_at timestamptz,
    retired_by_user_id uuid REFERENCES users (id),
    CHECK ((retired_at IS NULL) = (retired_by_user_id IS NULL)),
    created_by_user_id uuid NOT NULL REFERENCES users (id),
    created_at timestamptz NOT NULL,
    updated_by_user_id uuid NOT NULL REFERENCES users (id),
    updated_at timestamptz NOT NULL,
    CHECK (name_fold NOT IN ('owner', 'admin', 'operator', 'auditor', 'custom'))
);
CREATE UNIQUE INDEX custom_roles_live_name_idx ON custom_roles (name_fold) WHERE retired_at IS NULL;
/* Triggers (#1505): retirement is final, every role update advances the revision, a retired role gains
   no capability, and a transaction that changes a role's capabilities commits a higher revision. */

CREATE TABLE custom_role_capabilities (
    role_id uuid NOT NULL REFERENCES custom_roles (id),
    capability text NOT NULL CHECK (capability IN (/* the grantable list, closed */)),
    PRIMARY KEY (role_id, capability)
);

ALTER TABLE users
    DROP CONSTRAINT users_role_check,
    ADD CONSTRAINT users_role_check CHECK (role IN ('owner','admin','operator','auditor','custom')),
    ADD COLUMN custom_role_id uuid REFERENCES custom_roles (id) ON DELETE RESTRICT,
    ADD CONSTRAINT users_custom_role_check CHECK ((role = 'custom') = (custom_role_id IS NOT NULL));
/* invitations.invited_role (000000000072:4), invitation_creation_receipts.invited_role (:33),
   invitation_acceptance_receipts.accepted_role (:44), invitation_email_deliveries.invited_role
   (000000000077:10) get the same 'custom' value and a nullable custom_role_id with the same
   biconditional CHECK. scim_group_role_mappings is unchanged: SCIM maps only to built-in roles in
   v1 and still excludes 'owner'. */
```

Grants follow the existing pattern: `REVOKE ALL ... FROM PUBLIC`, then `SELECT, INSERT, UPDATE` on
`custom_roles` and `SELECT, INSERT, DELETE` on `custom_role_capabilities` for `brewmdm_app`. No
`DELETE` on `custom_roles`: roles retire, they are never removed.

**Why `role = 'custom'` plus a nullable id, not a `roles` table for every role.** Every structural
Owner predicate is a literal `role = 'owner'` in Go or SQL (section 2.3). Keeping the literal keeps
those predicates byte-identical, keeps built-ins out of mutable data, and needs no backfill. The
alternative (a `roles` table with seeded built-in rows and an immutability trigger, and
`users.role_id`) would rewrite every user row and every Owner predicate and make built-in
immutability a trigger instead of a fact. It is rejected for v1.

**Migration path.** S4 is one forward ledger step that adds the two tables, the nullable columns
and the widened checks. **In S4** no existing user, invitation, receipt or delivery row changes, so
existing data survives and
the step is cheap. The snapshot and digest rules apply as for any fragment. The legacy fold (S2a)
is a code change only. The `sensitive.value.read` shape change and the new role and invitation
audit shapes are further ledger steps, in the slices that first emit them.

**SCIM.** No SCIM schema change in v1 (Q12): no priority column, no backfill, no
`custom_role_id` on `scim_group_role_mappings`.

### 5.1 Capability lifecycle after S4

The grantable `CHECK` is a closed list, so the capability vocabulary has a lifecycle of its own.
Every change is one fragment plus one ledger step:

- **Add a grantable capability.** Widen the `CHECK`. No row changes. Presets change in code in the
  same slice.
- **Remove a capability.** Delete its rows from `custom_role_capabilities`, bump `revision` on each
  affected role, append one `access.role.capability-migrated` event per role, then narrow the
  `CHECK`. Removing can only narrow authority. A migration never retires a role (retirement needs a
  human actor, and `retired_by_user_id` must be set): a role left empty stays live, resolves to no
  capabilities, and the console flags it for the Owner, who may then retire it subject to the
  section 3.4 conditions (no active holder, no live invitation). Removing a
  **read** capability also removes, in the same step, every capability that the implication rule
  (section 3.2) ties to it, and the implication table changes in code in the same slice; rows are
  narrowed, never widened.
- **Rename a capability.** Three statements in one step: widen the `CHECK` to hold both names,
  update rows to the new name (bump revisions, append events), then narrow the `CHECK` to drop the
  old name. Authority is unchanged.
- **Split a capability** into parts. The default is to grant the part that matches the old
  capability's meaning and **not** the newly separated part, so a split never widens a custom role
  silently. The default-granted part must itself be grantable; if it is not, no part is granted and
  each affected role is flagged as above. Granting both halves needs an explicit
  decision by the maintainer. (The two splits in section 3.2 happen before S4, while no custom
  role exists, so neither needs a row migration.)
- **Audit with no human actor.** These events carry `actor_user_id` NULL and the migration id. The
  audit shape for `access.role.capability-migrated` requires `actor_user_id IS NULL` and a
  `migrationId` from a closed per-step value. The step sets `custom_roles.updated_by_user_id`
  (which is `NOT NULL`) unchanged, keeping the last human editor, and moves `updated_at`; the
  migration is identified by the audit event, not by that column. The audit package exposes no
  constructor for it to
  request paths. This stops a request path from emitting one by mistake; it does not stop a
  compromised application role, which has `INSERT` on `audit_events`
  (`db/schema/000000000030_audit_outbox.sql:348`), from writing one (residual risk, section 6).
- The vocabulary test (section 7, item 1) fails if Go's grantable list and the `CHECK` disagree,
  which forces every change through this path.

## 6. Threat model and abuse cases

| Case | Attack | Control | Test |
|---|---|---|---|
| T1 | Admin invites an address as Owner, accepts, becomes Owner | S0 (BMC-0343): only an Owner may invite an Owner; an Admin may invite Admin, Operator, Auditor or a custom role inside its set; acceptance re-checks the inviter | integration: Admin invite `owner` refused, `admin` allowed; Owner allowed |
| T2 | Custom role carries an Owner-reserved or preset-only capability (including `device-secrets.reveal`) | grantable `CHECK` makes it unrepresentable; resolver intersects with `Grantable()` | schema test inserting each non-grantable value fails; resolver test with a forged row |
| T3 | Admin assigns a custom role to self or another Admin, or to an Owner | access rule: never self, never Owner or Admin subject; Admin assigns only presets Operator, Auditor or custom | integration matrix over actor and subject kinds |
| T4 | A role holder edits the role it holds | role definition is structural Owner; Owner is never a custom role | refusal test for every non-Owner |
| T5 | Narrowing or retiring a role races an in-flight mutation or assignment | mutating resolvers and assignments take `FOR SHARE` on the role row, then read capabilities in a later statement; edits and retirement take `FOR NO KEY UPDATE`, which conflicts with `FOR SHARE` but not with the foreign keys' `FOR KEY SHARE`; no role is ever deleted, so no foreign-key delete path joins the lock order; lock order actor session, actor user, subject user, role (section 3.3) | two-transaction real-PostgreSQL race tests: edit versus mutation, retire versus assignment, both orders |
| T6 | Custom role reaches a structural route because a helper was missed | route manifest test: every mounted route maps to a declared authority; a custom role with every grantable capability is refused on every S route | `chi.Walk` coverage plus per-route matrix |
| T7 | Token outlives its minter's authority | BMC-0344 (API tokens surviving minter removal) re-gates scopes; S9 extends its test to a custom-role minter | integration: narrow minter, token refused |
| T7a | Admin reaches a capability it lacks by assigning a custom role, or by reinstating, re-roling or removing a subject who holds one | load-bearing subset check at assignment, invitation, acceptance and on Reinstate, ChangeRole and Remove of a wider subject; Disable only (Q19). With the ruled presets no grantable capability lies outside the Admin preset, so this is a guard against future vocabulary | unit test of the subset predicate; integration test under a test-only vocabulary that adds a grantable capability outside the Admin preset: Admin assigns a role holding it, refused; Admin reinstates a disabled holder, refused; Admin disables that holder, allowed; Owner allowed throughout; a production-vocabulary test that `ownerAssigned` is empty |
| T7b | SCIM grants or strips a custom role | SCIM maps only to built-in roles (Q12); the mapping `CHECK` refuses `custom` | schema test: a `custom` mapping insert fails; integration: recompute never writes `custom` |
| T7d | `device.destructive` holder erases devices by mistake or in bulk | typed confirmation of the target per command; audit per command | integration: missing or mismatched confirmation refused; one audit row per command |
| T7c | Look-alike custom role name impersonates a preset | NFKC, closed charset, confusable skeleton, console marker | API tests with Cyrillic and full-width look-alikes |
| T8 | Console hides or shows actions by role name | no role-name comparisons; lint rule | unit and browser tests with a custom role |
| T9 | Owner lock-out through roles | Owner is never custom; role edits are Owner-only; Owner invariants unchanged; recovery scope unchanged | existing invariant tests plus "retire every custom role" test |
| T10 | Display spoofing: a custom role named like a preset | reserved folded names; console marks custom roles | schema and API tests |
| T11 | Audit tampering by an insider | app role has `SELECT, INSERT, DELETE` but no `UPDATE` on `audit_events` (`db/schema/000000000030_audit_outbox.sql:348`, `db/schema/000000000078_operation_retention.sql:20`); audit-event deletion runs only in retention maintenance, whose window for the audit class is the protocol constant `email.EmailV1AuditRetentionSeconds` (`internal/retention/service.go:559-561`), not an operator setting; `governance.mutate` is not grantable | retention window test; residual noted below |
| T12 | Reveal without trace | same-transaction append, fail closed | fault-injection test: appender error returns 503 and no value |
| T13 | Secret leaks through audit | closed shape, no free text | canary test: a known secret value never appears in any audit row, log line or export |
| T14 | Bulk reveal by a compromised Owner session | per-reveal assertion in production; burst alarm; notifications | burst test |
| T15 | Retire a role still in use, leaving active users without authority | retirement refused while an active user, live invitation or SCIM mapping names it; retired roles resolve to the empty set | integration test, including reinstating a disabled holder of a retired role |
| T16 | Overloaded capability granted for one purpose unlocks another | S2d splits push custody and credential alarms off enrolment capabilities | matrix test per surface |

**Residual risk.** A process with the application database role can still delete audit rows,
because retention needs `DELETE`. Moving retention deletion behind a definer function and revoking
direct `DELETE`, or chaining audit rows, is out of scope here and should be its own task if wanted.

## 7. Test plan

0. **No role-name authority outside an allowlist.** A `go/ast` test in the style of
   `internal/authz/authority_matrix_roles_internal_test.go` fails on any comparison of a role value
   with a role literal (`"owner"`, `authz.Owner`, and so on), and a SQL scan fails on
   `role = '<literal>'` in `db/queries/**` and in Go string literals, except in an explicit
   allowlist of the structural predicates in section 2.3. Prove it red on today's tree: it must
   flag `internal/report/schedules.go:354` before S1c moves it. It must also catch capabilities built
   from strings (`authz.Capability("...")`, `internal/customattribute/service.go:63,166`) and
   check them against the closed list. The allowlist starts as every row of section 2.3. This is
   the completeness guarantee the hand inventory in section 2.2 cannot give.
1. **Vocabulary.** Assert `ownerAssigned` equals the grantable set minus the Admin preset. Extend `TestAuthorityMatrixRolesAreClosed`
   (`internal/authz/authority_matrix_roles_internal_test.go:13`) to assert the tier partition (every
   capability is in exactly one tier), that the grantable list in Go equals the SQL `CHECK` list, and
   that the session OpenAPI enum equals `authz`'s list.
2. **Presets unchanged.** A golden test that each preset's resolved set equals today's
   `capabilitiesByRole` after the fold; prove it red by perturbing one entry.
3. **Route manifest (AC2).** A registry mapping each mounted route to its authority (capability,
   structural, device principal or public). A test walks `NewRouter` with `chi.Walk` and fails on
   any unmapped route. A table-driven integration test then runs, for each grantable capability, a
   custom role holding only that capability (plus its implied read) against every route family:
   allowed exactly where the manifest says, 403 elsewhere. A custom role holding every grantable
   capability is refused on every structural route.
4. **Escalation suite** for T1 to T4, T7, T7a to T7c, T10 and T15, plus custom-to-custom role
   changes (gap 13), the vetted background path running under `vetted-commands.run`, and the
   lifecycle matrix under a test-only vocabulary (T7a): Admin against a subject whose custom role is
   wider than Admin, for each of Disable, Remove, Reinstate and ChangeRole, with a concurrent Owner
   edit of that role; T7b and T7d; Admin may invite Admin but not Owner (T1); `device-secrets.reveal`
   refused for every custom role and accepted for Admin only with a per-reveal assertion.
4a. **Capability lifecycle.** For each ledger operation in section 5.1, a migration test on a
   seeded custom role: rows, revision and one `access.role.capability-migrated` event with a NULL
   actor; a split never grants the separated half by default.
5. **Concurrency** for T5 on real PostgreSQL, both orders, with the lock-order assertion used by
   the existing enrolment tests.
6. **Audit.** For each sensitive read: exactly one event in the same transaction; fault injection
   gives 503 and no value; canary scan of `audit_events`, request logs and exports (T13).
7. **Migration.** Ledger step from a populated earlier snapshot: row counts and every user's role
   unchanged; digests match.
8. **Console (AC3).** A lint check refusing `role ===` or `role !==` comparisons against a role
   literal outside the session parser; parser tests proving that a session, a user row and an
   invitation row with role `custom` parse (red on today's parsers); Vitest coverage of
   capability-derived visibility; a
   Playwright run signed in as a custom-role user proving that navigation and actions follow the
   capability list (reachability, not only render).
9. **Existing guards** keep passing, including
   `TestDevelopmentAuthenticationRuntimeIsAbsentByDefault` and
   `TestDevelopmentAuthenticationRuntimeRefusesProductionIndicatorsBeforePublishing`.

## 8. Slices

The Tier column marks slices that touch authentication, authorisation, API tokens or the schema as
guarded, which need closer review. The remaining dependencies are other slices, the protocol release
(SP) and other tasks.

| Slice | Content | Tier | Depends on |
|---|---|---|---|
| S0 | BMC-0343 (Admin minting Owner invitations): only an Owner may invite an Owner; Admin may invite Admin, Operator and Auditor; acceptance re-validates the inviter. | guarded | none |
| SP | brewmdm-protocol release adding the numeric bounds (custom role name length, live custom role count, sensitive-reveal burst count and window) to a `*-limits.v1.json`, then a control-plane repin: `go.mod`, both `go.sum` lines and every full-SHA pin in `.github/workflows/ci.yml`, counted with the `AGENTS.md` commands. The repin proves the tree compiles against the revision, not that it reads the new fields. | guarded (cross-repo) | none |
| S1a | Static role-name and string-capability check (section 7, item 0) with the section 2.3 allowlist, plus the route manifest and `chi.Walk` coverage test. Proven red on today's tree. | guarded | none |
| S1b | Resolver seam for presets: `Principal`, `ResolveSessionPrincipal`, the seven helpers rewired, preset branch only. No behaviour change. | guarded | S1a |
| S1c | Site migration: the direct role-read sites of section 2.2 (including the report-schedule gate) and the `ownerread` closures move to the resolver; the allowlist shrinks to section 2.3. May split by package if large. | guarded | S1b |
| S2a | Legacy fold, `policy.terms.manage`, capability naming for revocation and policy activation (Q9), generated session OpenAPI enum. | guarded | S1c |
| S2b | `audit.read` split, presets Owner, Admin, Auditor; audit timeline gate. | guarded | S2a |
| S2c | `vetted-commands.run` split, presets Owner and Admin, interactive and background paths. | guarded | S2a |
| S2d | Structural push-custody predicate; credential-alarm presence and state on `fleet.read`. | guarded | S2a |
| S2e | `device.destructive` (Owner, Admin, Operator presets) gating Lock, Erase and ClearPasscode with typed confirmation and audit, replacing the native Owner gate for those three; `device-secrets.reveal` (Owner, Admin presets) declared for S8d. Coordinate with BMC-0135.06 (iOS erase) and BMC-0135.07 (Activation Lock bypass-code escrow), which touch the same commands. `device.destructive` and its implication on `fleet.read` landed with BMC-0118.01 (`docs/design/destructive-mdm-commands.md`); `device-secrets.reveal` lands with BMC-0135.07. | guarded | S2a |
| S3 | Tier partition in `authz` (grantable with derived `ownerAssigned`, preset-only, Owner-reserved) with the closed tests. | guarded | S2a to S2e |
| S4 | Schema: `custom_roles` (with `retired_at`), `custom_role_capabilities`, nullable `custom_role_id` on users, all three invitation tables and email deliveries. No SCIM change; no row rewrite. | guarded | S3, SP |
| S4b | Resolver custom-role branch: role row `FOR SHARE`, capability read in a later statement, intersection with `Grantable()`, retired roles resolve to the empty set (section 3.3). | guarded | S4, S1b |
| S5 | Role definition service and routes (fresh native Owner, revisioned, retire), role audit events, retire-blocked projection. | guarded | S4b |
| S7a | Console parsers accept `custom`, `customRole`, `ownerAuthority` and the object-shaped `changeRoleOptions`, with parser tests. Lands before or with S6. | routine | S5 |
| S6 | Assignment and lifecycle: subset check on assign, invite, accept, Reinstate, ChangeRole and Remove (Disable only for wider subjects); custom-to-custom changes; fresh step-up; `user.role.changed` from/to; invitation audit shapes; invitations accept custom roles; SCIM refuses them. | guarded | S0, S5, S7a |
| S7 | Session projection, removal of the 23 console role-name checks, role picker and editor, lint rule. | routine | S6 |
| S8a | Sensitive-access shape step for the `endpoint-secret` class, one `list` event per list call, endpoint-secret detail auditing, fresh endpoint-secret writes, notification kind. | guarded | none |
| S8d | Reveal classes (`activation-lock-bypass-code`, `ade-local-admin-credential`) added to the shape, gated by `device-secrets.reveal` and the per-reveal assertion. Lands with the first producer (BMC-0135.07 or BMC-0206.06). | guarded | S8a, S2e |
| S8b | Burst alarm over the sensitive-access set. | guarded | S8a, SP |
| S8c | Audit timeline "Sensitive access" filter. | routine | S8a, S2b |
| S9 | Extend the BMC-0344 token re-gating tests to custom-role minters. | guarded | BMC-0344, S6 |
| S10 | Operator documentation for custom roles and the sensitive-access stream. | routine | S7, S8c |
| S11 | Both retention writes through `governance.mutate`; remove the Owner role-name check at `internal/retentionpolicy/service.go:206` and its allowlist entry. | guarded | S1a |
| S12 | Self-service browser credential revocation with a fresh session; `access.mutate` still needed to revoke another user's. | guarded | S1c |

S0, SP, S1a, S8a and S11 have no slice dependency and can land first. Ledger steps are immutable once
pushed, so the schema slices (S4, S8a, S8d) follow this document's decisions exactly.

## 9. Non-goals

- Device-group or fleet-subset scoping of a role (Q3). Every role stays fleet-wide.
- Custom roles through SCIM (Q12), and more than one role per user (Q14).
- Conditional, time-bound or just-in-time grants, and per-route deny rules.
- Custom roles for device, MDM or API-token principals.
- Delegating any other structural Owner authority to a capability. The two exceptions are
  `device.destructive` and `device-secrets.reveal`; FileVault reveal stays structural Owner.
- Making Owner-reserved or preset-only capabilities grantable in v1.
- Renaming or editing built-in roles.
- Multi-organisation tenancy.
- A human reveal path for bootstrap tokens.
- Tamper-evident audit chaining (residual risk, section 6).
- Console copy and visual design; owned by the console design track.

## 10. Decisions

Decisions marked (changed) differ from this document's earlier recommendation.

| Q | Decision | Where it lands |
|---|---|---|
| Q1 grantable ceiling | Admin preset minus `access.mutate` and `governance.mutate` (and the new preset-only `device-secrets.reveal`) | 3.2, S3 |
| Q2 who defines roles | Owner only, fresh native | 3.4, S5 |
| Q3 scoping | None in v1 | 9 |
| Q4 `audit.read` | Split; Owner, Admin, Auditor presets; grantable | 3.2, S2b |
| Q5 `vetted-commands.run` (changed) | Split and add to the Admin preset, so Admins can assign it; not `ownerAssigned` | 3.2, T7a, S2c |
| Q6 reveal step-up | Per-reveal passkey assertion for every reveal class | 4.3 |
| Q7 S0 | Filed as BMC-0343 | S0 |
| Q8 credential alarms | Presence and state on `fleet.read` | 3.2, S2d |
| Q9 revocation and policy activation | Stay structural Owner; fix the capability naming | 3.2, S2a |
| Q10 retention writes (changed) | Both through `governance.mutate`; remove the Owner role-name check | gap 11, S11 |
| Q11 credential revocation | Self-revoke with a fresh session | S12 |
| Q12 SCIM (changed) | No custom roles through SCIM in v1; SCIM maps only to built-in roles | 3.4, 5, T7b |
| Q13 location and Lost Mode | Grantable | 3.2 |
| Q14 roles per user | Exactly one | 3.4 |
| Q15 delete versus retire | Retire counts as delete | 3.4 |
| Q16 AC4 for lists | One event per list call | 4.1, S8a |
| Q18 reveals beyond Owner (changed) | Owner and Admin may reveal the Activation Lock bypass code and the ADE admin credential, each with a per-reveal passkey; custom roles may not; `device-secrets.reveal` in the Owner and Admin presets, not grantable | 3.2, 4.3, 4.6, S8d |
| Q19 wider subjects | Disable only | 3.2, S6 |

Two further decisions: an Admin may invite an Admin (BMC-0343 as built; T1, S0); and Lock, Erase and
ClearPasscode move to the new `device.destructive` capability in the Owner, Admin and Operator
presets, grantable, with typed confirmation and audit and no passkey step-up (3.1, 3.2, S2e).

## 11. Session freshness: step-up and routine (#1550)

**Serving contract:** [11.7](#117-oidc-session-authority-1668-and-1669) describes
OIDC-only authority. Sections 11.1 to 11.6 preserve the earlier design, not the
served route inventory. Their native credential, passkey and per-reveal
ceremony rules do not apply to the OIDC-only server. This also supersedes the
older passkey and reveal decisions elsewhere in this document.

Decision of 2026-11-28 (#1550): routine Owner work runs on the normal
signed-in session; a passkey assertion inside `authz.FreshnessWindow` (the browser authentication
fresh-authentication lifetime in the protocol limits manifest) is required only for the step-up set
below. This replaces every earlier statement in this document that a route needs a "fresh" session,
where the route is classified routine here.

### 11.1 Mechanism

- **Step-up checks** keep their names: `RequireFreshSessionCapability`,
  `RequireFreshNativeOwnerSession`, `RequireFreshEnrollmentSessionCapability`,
  `RequireFreshAgentCredentialSession` and the store's `requireFreshGeneralSession`.
- **Routine checks** apply exactly the same provenance (an active credential-backed general session
  whose Owner credential is native, or a live OIDC identity on an active connection under the same
  closed OIDC rules), idle and absolute lifetimes, locks and capability, without the passkey-age
  window: `RequireRoutineSessionCapability`, `RequireNativeOwnerSession`,
  `RequireRoutineEnrollmentSessionCapability` and `RequireRoutineRawProfileSession`
  (`internal/auth/capability_authority.go`, `internal/auth/fresh_authority.go`), and for retention
  `retention.RequireGovernanceMutation`, which keeps its own credential-only provenance. Routine does not
  widen who may act: an SSO session gains nothing it did not have.
- **Distinct refusal.** A step-up check that refuses only because the passkey proof is outside the
  window marks the request (`auth.RecordStepUpRequired`). The HTTP boundary
  (`internal/httpapi/step_up_boundary.go`) replaces, at the response writer, whatever 401, 403 or
  503 the route writes (a service that folds the refusal into "unavailable" included, and whichever
  encoder the route uses) with `403 {"error":"step-up-required"}`. Every other refusal, every other
  status and every unmarked request is unchanged. Only a session that can step up in place is
  marked: a passkey session, or an SSO (OIDC) session through its identity provider (see 11.4).
- **In-place step-up.** For a passkey session, `POST /api/v1/session/step-up/options` and `/verify` verify a
  user-verification-required passkey assertion over a challenge bound to the current session and move
  that same session's `fresh_at` and `fresh_credential_id` to the asserting credential. Cookies, CSRF
  token, idle and absolute lifetimes are unchanged; no session is minted and nobody is signed out.
  A step-up never moves a session from a native Owner credential to one that is not. Begin and
  finish lock the user, then the session, then the challenge, so two tabs cannot deadlock.
  The console's fetch boundary (`web/src/lib/step-up.ts`) prompts for the passkey and replays the
  refused request with the same method, headers (idempotency key included) and body, so a form is
  never lost. A declined prompt leaves the refusal, worded with the recovery step, beside the control.
- **Guards.** `TestNativeOwnerCallSiteAllowlist` lists the fresh native Owner set (`want`) and the
  routine native Owner set (`wantRoutine`) separately.

### 11.2 Step-up set

The step-up set is secrets, wipe and erase, recovery keys and role changes. Enrolment
credentials and Clear Restrictions Password are routine. Secret writes and recovery-key changes
are step-up, not only reveals. Credential custody stays step-up as secret material, except
for API token and agent credential revocation on the live identity-provider session.

Decision P4 (2026-11-29): everything that still asked for step-up outside those
four classes is routine. That is the trust anchors (push certificate, ADE, Apps and Books, service
certificate, mirror credentials), retention writes, invitations, Lost Mode, device retirement and the
declarative management enable. An invitation that grants Owner or Admin is a role change, so it keeps
step-up; one that grants Operator or Auditor is routine. A trust-anchor operation that uploads or
reveals secret material keeps step-up as a secret: the Apps and Books token upload, a service certificate configuration save (it
seals the SCEP challenge or ACME client identifier, or binds the sealed one to the new settings), a
mirror materialiser credential mint (it reveals a bearer token) and ADE token onboarding (the server
token carries the provider's OAuth secrets). Erase and ClearPasscode keep
step-up in the wipe and erase class; ClearPasscode also uses the escrowed unlock token. Lock keeps
its typed confirmation and capability but runs on the live identity-provider session.

| Class | Call sites |
| --- | --- |
| Secrets and credential material | FileVault recovery key reveals on the shared step-up window (see 11.5), Activation Lock bypass-code reveals on the same window (see 11.5), the user Activation Lock policy (`activationlock.requireOwnerStepUp`), builder diffs with values (`builderread.ReadRevisionDiffValues`), the isolated productivity document reader (`declarative.ReadProductivityDocument`), endpoint secret writes, which choose a secret's target groups (`endpointsecret`), changes to a group a compliance check policy targets (`groups/secret_targets.go`), baseline tenant binding secrets (`baseline`), audit stream destination configuration, which seals a shared secret or sends the sealed one to the configured endpoint (`auditstream.requireFreshOwner`), notification sink writes that set or replace a sealed webhook or Slack URL or a webhook signing key (`notification.authorizeWrite` with `RequireFreshGeneralSession`) |
| Recovery keys | Recovery Lock change, rotation, adoption and reveal (`recoverylock.requireOwner`), local administrator rotation and reveal (`localadmin.requirePasswordAuthority`), local administrator policy save (`localadmin.requireOwner`), FileVault editor save and its raw-store path (`profiles/postgres.go` `storeAndEnqueue` for the editor source), first escrow epoch, anomaly resolution and on-demand rotation (`profiles/editor_filevault.go`, `profiles/editor_filevault_rotation.go`, `filevault/escrowkey.go`, `filevault/resolution.go`, `filevault/rotation`, `layercompose.requireFileVaultOwnerTx`) |
| Wipe and erase | Erase and ClearPasscode (`destructive`, `device.destructive`) |
| Curated package advancement | Item policy change (`pkgcatalogue.requirePolicyOwner`, Owner) and curated import under follow-latest (`pkgcatalogue.requireAdvancement`, `software.manage`) |
| Role changes and credential custody | creating or resending an invitation that grants Owner or Admin (`invitation.grantNeedsStepUp`, access.mutate; an Owner invitation also needs a fresh native Owner session: `inviterCeilingRefusal`), user role change, disable, reinstate and removal (`access.Mutate` with `RequireFreshGeneralSession`), role changes and credential disable in the auth store (`requireFreshGeneralSession`), passkey revoke (`browser_sessions.go`), first SSO passkey (`first_sso_passkey.go`), recovery address and codes (`recovery`, `RecoveryReproof`), API token minting and scope checks and agent credential issuance (`apitoken`), SCIM bearer rotation and group-to-role mapping (`scim`), OIDC connection configuration (`oidc/http.go`) |
| Secret-bearing trust-anchor uploads | the Apps and Books token upload (`appsbooks` `StageImport` and `OwnerSetup.Register`, through `Custody.authorizeStepUp`), service certificate configuration save (`servicecert`, `stepUpNativeAuthority`), mirror materialiser credential mint (`mirrormaterialization` `AuthorizeOwnerStepUp`), ADE token onboarding (`ade.onboard_service`) |

### 11.3 Routine set

| Area | Call sites |
| --- | --- |
| Profiles, preferences and layers | raw upload, and removal of an assigned profile (`profiles/postgres.go`, `layercompose/q4_adapter.go`), PPPC and custom preference editors, layer authoring, priorities and composer pause (`layercompose/authoring.go`) |
| Declarations | save, revise, assign and unassign; explicit sync for sessions holding `mdm.remote-operations` (`declarative/operator.go`) |
| Cohorts, groups and assignments | cohort publish, choices and withdraw-all (`cohort`), groups (a secret-targeted one included, #1547) that no live compliance check policy targets, Apps and Books group assignments, mirror assignment (`mirrorassignment`), device correlation resolution (`deviceread/resolution.go`), Apple Business device-assignment activities (`applebusiness`) |
| Package and app delivery | package catalogue except curated advancement (`pkgcatalogue`), app install (`appinstall`), inventory query (`inventory`) |
| Commands, operations and schedules | commands and cancellations (`command`), campaigns, schedules, maintenance windows, vetted commands, settings commands, ClearRestrictionsPassword included (`settings`), non-destructive remote operations and Setup Assistant release (`remoteops`), latest-update and update enforcement, update rings (`update`) |
| Fleet configuration | taps, Brewfiles, Brew configuration, custom attributes, diagnostics, endpoint log streams, code-ownership suspension, posture exceptions (`posture`) |
| Notifications and users | notification sink edits that set no sealed URL or signing key (an email recipient, a service-configured destination), sink delete and test, subscriptions (`notification`), native display-name changes (`access.SetNativeDisplayName`) |
| Trust anchors and instance settings (P4) | push certificate custody and onboarding status (`httpapi.requirePushCustodyOwner`, native Owner; the private key never leaves custody and the upload is Apple's signed certificate), Apps and Books custody without the token (activation of a staged token, quarantine, webhooks: `Custody.authorize`), service certificate deliveries and revocations (`servicecert`, `routineNativeAuthority`), mirror materialisation jobs and materialiser credential revocation (`mirrormaterialization` `AuthorizeOwner`), retention writes (`retention.RequireGovernanceMutation`, `retentionpolicy`) |
| Invitations and device lifecycle (P4) | creating or resending an invitation that grants Operator or Auditor (`invitation.grantNeedsStepUp`, access.mutate), Lost Mode and its location read (`lostmode.requireAuthority`), device retirement (`device/retirement.go`, `device.revoke`), removing a profile identifier that has no assignment, which can name the enrolment profile and so unenrol the device (`profiles/postgres.go` `RemoveAndEnqueue`, native Owner), enrolment retirement, inactive retirement and channel release (`enrolmentlife.fresh`), the one-way DDM enable and its receipt replay, and declaration rename (`declarative/operator.go`, `display_name.go`) |
| Policy and enrolment | Homebrew policy activation (`policy/activation.go`; the session itself must be bound to an active native Owner credential, so an SSO session is refused), enrolment approval (`endpoint/approval.go`, `owner_enrollment_service.go`), enrolment credentials: pre-authorised enrolment mint, list and revocation (`endpoint/preauthorized_enrollment.go` `requireOwner`) and enrolment profile issue (`enrolmentlife.fresh` without the window), retention reads |

Read projections follow the same split, and a step-up action is offered whatever the passkey age so
that it can be confirmed in place when chosen: device actions, FileVault rotation,
Setup Assistant release and settings commands (ClearRestrictionsPassword included) are all shown on
any credential-backed session. The Governance page's retention write availability
(`retention.GovernanceWriteAvailable`) likewise applies the write's provenance without the window and
never marks the read step-up-required; since P4 the save is routine too.

### 11.4 Identity-provider step-up (AC6)

An SSO session steps up in place through its identity provider, independently of passkey code (it
survives the removal of passkeys in issue 1656), in the way established products re-authenticate:

- `POST /api/v1/session/step-up/identity-provider/start` (signed-in session, double-submit CSRF)
  answers an authorization URL with `prompt=login` and `max_age=0` (OpenID Connect Core 3.1.2.1).
  It sets a step-up cookie (Secure, HttpOnly, SameSite=Lax) carrying the session id, a browser
  correlation secret and the attempt's own console nonce. The session cookies are SameSite=Strict
  and do not arrive on the provider's redirect; this cookie does. Each attempt has its own cookie,
  named from a digest of its state, so two tabs never overwrite each other's. An abandoned attempt's
  cookie stays until it expires, so a new attempt clears the oldest beyond four step-up cookies
  (`maxStepUpAttemptCookies`); an attempt whose cookie was cleared fails visibly at its callback.
- The attempt is an ordinary `oidc_authorization_attempts` row whose state digest and browser
  correlation digest use their own domains, the correlation one bound to the session id
  (`internal/oidc/step_up.go`). A sign-in callback can never consume a step-up attempt, a step-up
  never consumes a sign-in attempt, and an attempt completes only for the session that began it.
  State and nonce are single-use as for sign-in.
- The shared callback `/api/v1/auth/oidc/callback` is a step-up only when the browser holds the
  step-up cookie of the attempt its `state` names. An abandoned step-up's cookie never intercepts a
  later sign-in, and an `error` callback clears only the cookie of its own attempt. A provider may
  answer an error without the state it was sent: that callback is the step-up of a browser holding
  exactly one step-up cookie and no sign-in correlation cookie, and it ends that attempt as
  `cancelled`, so the waiting tab is not left until its timeout. It can never confirm one. The step-up
  verifies the ID token as for sign-in. It then requires an `auth_time` no earlier than the attempt's
  own start, and not after now, each with the clock-skew leeway `oidcStepUpAuthTimeLeewaySeconds`
  from `api/admin-api-limits.v1.json`. It also requires the token's issuer and subject to be exactly
  the session's active OIDC identity, and it never provisions. It moves only that session's
  `fresh_at` (`auth.RecordIdentityProviderStepUpTx`) with a `user.authenticated` audit in one
  transaction. It takes the final-login lock order (connection, identity, user, session), mints
  nothing and sets no session cookie. It answers `303` to
  `/step-up/complete?result=confirmed|auth-time-missing|cancelled|failed`, with the attempt's nonce
  when it carried one. A provider that sends no `auth_time` is refused with its own outcome,
  because a recent sign-in cannot be confirmed; the console names the claim the administrator must
  enable.
- The console opens the provider in a popup from the prompt's click. `/step-up/complete` reports the
  outcome on a same-origin `BroadcastChannel` with the nonce the server echoed, and closes. Every
  console tab hears that channel, so a waiting tab accepts only the message carrying its own
  attempt's nonce, and the refused request is sent again.
  If the popup is blocked, no provider attempt starts and the console does not navigate or store the
  refused request. The prompt stays open so the user can allow pop-ups and try again without losing
  the form. The one retry follows only the server's definite step-up refusal, which is always before
  any effect; an unknown outcome is never retried.
- Every aged-proof refusal is marked step-up-required (the store checks and both capability paths).
  The console asks the session how it steps up and prompts for the passkey or the identity provider.

### 11.5 Elevated mode and shared reveals (AC7)

- After any step-up the session holds a fresh proof for `authz.FreshnessWindow` (the
  fresh-authentication lifetime in the protocol limits manifest). During it every step-up action runs
  without asking again ("elevated access"). `GET /api/v1/session/step-up` answers the session's
  step-up method and, while the window is open, when it closes; the console shows the time left in
  the sidebar. `POST /api/v1/session/step-up/end` ends it now by moving the proof back to the edge of
  the window; the session stays signed in. It also advances the session's proof generation
  (`sessions.proof_generation`). An identity-provider step-up records the generation it began under and
  completes, under the session's lock, only while that is still current, so a callback begun before End
  now never reopens the window (#1668). The reported close never outlives the session's own lifetimes.
  Ending a window that was open appends `session.elevation.ended` (actor the user, subject the session,
  data only `schemaVersion`) in the same transaction; a window that has already closed is left alone
  and records nothing (#1664).
- The FileVault recovery key reveal accepts a reveal with only a reason code, decided on that window
  (`filevault.RevealService.RevealInWindow`). It requires device-secrets.reveal with a fresh step-up
  proof (an Owner's from the native Owner credential), and the session's proof credential must not be
  clone-flagged, as the ceremony's verifier also refuses. It is re-proved under lock, opened inside
  the transaction, marked and audited (`mdm.filevault.prk-revealed`) exactly as before. An aged proof
  is refused step-up-required with no effect.
- The Activation Lock bypass-code reveal accepts the same reason-only form
  (`activationlock.Service.RevealInWindow`, #1664) under the same checks, the clone flag included. The
  window is proved before custody opens the code, again under lock in the authoritative transaction,
  and once more immediately before its commit, so a proof that ages out or an End now in between
  refuses the reveal and audits nothing. Its audit row
  (`mdm.activation-lock.bypass-code-revealed`) names the step-up that authorised it:
  `step-up-window`; rows from the removed passkey ceremony say `per-reveal-assertion`.
- Local credentials, and the composition that kept a separate rule for them, have been removed
  (#1670), with the clone-flag check and the per-reveal passkey ceremony. Every session is a provider
  session, and section 11.7 describes its rules.

### 11.6 Not done in #1550

- An identity-provider step-up is audited as `user.authenticated` rather than an event type of its
  own. `audit_events` admits a closed event-type list, so that needs an audit_events CHECK change.
  The Activation Lock reveal and the End now audit, which this section used to list, are issue 1664.

### 11.7 OIDC session authority (#1668 and #1669)

The serving daemon selects OIDC session authority in the
[router](../../cmd/brewmdmd/oidc_serving.go) and in the
[supervised worker context](../../cmd/brewmdmd/main.go). Human sign-in is through
the startup-bound provider only. Routine requests check local session and role
state; sensitive requests need fresh proof from the same provider in the same
session. The [served step-up](../../internal/oidc/step_up.go) sends `prompt=login`
and a positive `max_age` from the protocol freshness lifetime, not `max_age=0`.
It requires a fresh `auth_time` from the same provider account and does not mint
another session. Missing or unusable proof does not grant elevation, even if
ordinary sign-in works. Expiry or **End now** clears elevation without signing
the user out. An attempt started before **End now** cannot reopen the window.

- **Provenance.** `auth.ResolveSessionPrincipal` resolves a principal only for a live general session
  bound to an active identity of the active connection that carries a startup trust digest. Passkey,
  development, email and recovery sessions resolve none. The user and session rows stay locked; the
  identity and connection are read after those locks, because every writer that ends an identity
  disables its user and every writer that retires a connection revokes its sessions in the same
  transaction. Taking them locked here would invert the sign-in order (connection, identity, user,
  session).
- **Authority checks.** The role and capability still decide who may act. A structural Owner check
  needs the Owner role instead of a native credential; a step-up check needs the session's
  identity-provider proof inside the window. The session policy for `device.destructive` depends
  on the command, as described in [destructive MDM commands](destructive-mdm-commands.md#2-authority).
  A role without the capability is refused without a prompt.
- **Device revocation** (`device/revocation.go`) is routine (decision P4): a live OIDC Owner at any
  proof age, in the existing transaction.
- **Device secrets.** FileVault and Activation Lock reveals and managed local administrator
  password reveal and rotation use the shared elevation window, subject to `device-secrets.reveal`
  and each operation's custody checks. There is no separate passkey ceremony. The serving
  composition does not mount local registration, bootstrap, invitation, email sign-in or recovery.
- **Machine credentials.** A bearer call needs no browser session and no provider request. Mint
  needs step-up. Revoking an API token or agent credential needs a live session, not step-up. Both name
  their human in audit. Use, and the recheck in the business transaction, need
  the token's scope, expiry and revocation state and its issuing user's current role and active OIDC
  identity. A token issued by a local-only user is refused. A code apply that publishes a Brewfile makes
  the same check in the policy publish entry, with no local credential.
- **Cohorts.** A publication records the OIDC identity that accepted it in place of a passkey credential
  (`mdm_cohort_publications.oidc_identity_id`, exactly one of the two). Materialisation, which has no
  session, needs that identity still active, and holds its connection ahead of the user row so a
  retirement waits for the accepted effect.

The reserved emergency Owner needs the same provider and must prove its dedicated
entitlement on sign-in and step-up. It cannot be provisioned by SCIM or used to
bypass an outage. An outage prevents new sign-ins and confirmations, not local
checks for still-valid sessions and admitted bearer calls. An unchanged stored
binding can restart without provider contact. Binding changes require preflight
and offline apply. Recovery uses a matched saved OIDC deployment and database,
never a local credential or an authentication-row edit.

Use the [first Owner witness](../runbooks/first-owner-bootstrap.md#cutover-witness)
for release readback, isolated refusal and recovery, and authorised
provider sign-in, elevation and alerts. These are distinct observations.
Retiring local identity storage is separate from removing its serving authority.
