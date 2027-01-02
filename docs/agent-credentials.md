---
kind: guide
reader: operator
---

# Agent credentials

An agent credential lets automation act with the issuing Owner or Admin's current
authority and device-group scope. Anyone holding it can perform permitted
actions, including destructive actions on eligible devices. For a client that
only needs certain reads, approved package installs or approved script runs,
use an [API token with selected actions](guide/identity/console-access.md#issue-an-api-token-with-selected-actions).

## Issue a credential

1. As a fleet-wide Owner or Admin, open **Settings > People and roles > API tokens > New agent credential**.
2. Keep the preselected **Full access** for an agent credential. Enter a name
   and choose the shortest expiry in UTC that covers the job. The form starts
   at the maximum of 90 days.
3. Review the extra permissions. Leave **Device secrets**, [Issue MDM enrolment
   profiles](#enrolment-profiles-from-an-agent-credential) and [Issue single-use
   enrolment tokens](#single-use-enrolment-tokens-from-an-agent-credential)
   off unless the job needs them. A new credential starts with all three off.
4. Choose **Issue agent credential** and confirm with your identity provider if
   prompted. Save the one-time secret in the automation client's secret store,
   then choose **I copied it**.

## Check a route

Look up the method and path in the [route inventory](agent-credential-routes.csv).
On your server, check `x-agent-credential-operations` in `/api/v1/openapi.json`
to see which operations are enabled.

The base grant is `agent:operations`. Capability names are checks the server
makes on the issuer's authority. You cannot select them as individual token
scopes. An `owner` entry denotes a structural check; the route can require an
Owner or permit an Admin. Device erasure permits either. A suffix beginning with
`+agent:` requires the named extra permission. For `unavailable`, the
`agent_gap` column gives the reason.

| `agent_gap` | Meaning |
| --- | --- |
| `session` | The browser session itself: sign-in state, step-up, refresh and sign-out. |
| `identity-binding` | Decides who the identity provider lets in, including the emergency Owner, or gives out the secret that the provider uses to provision people. |
| `person-approval` | A person's approval of a recovery key reveal that a credential asked for. |
| `rollout-approval` | A person's approval of a staged configuration publication and its exact scope. |
| `emergency-access` | A person's review of emergency browser access and the Owner's acknowledgement. |

When an agent sets the role of a provisioned group, the provisioning audit records its credential ID. The group mapping names the issuer.

Send the credential as a bearer token over HTTPS. Leave out browser cookies,
`Origin`, CSRF and Fetch Metadata headers. Device eligibility and policy
still apply.

## Use a generated client

Save `/api/v1/openapi.json` from your server as `openapi.json`. For TypeScript,
run `openapi-typescript openapi.json -o api.d.ts` and use the generated types
with `openapi-fetch`. Keep the bearer value out of generated files.

On routes that accept both a session and an agent credential, the session
and CSRF requirements apply to browser calls. A header marked
`x-required-with-browser-session: true` in the OpenAPI document is required
with a browser session. Omit it when using a bearer token, even if your
generated client exposes it as an optional parameter.

Some implementations of `fetch` add `Sec-Fetch-Mode` even outside a
browser. If the first read returns 400, check the headers your transport
adds. Use a transport such as a Node HTTPS adapter that lets you omit
browser headers.

Omit `Content-Type` on reads. For JSON writes, send
`Content-Type: application/json`. When a credential reaches its request
limit, the server returns 429 with `error` set to `rate-limited`. Wait the
number of seconds in `Retry-After` before trying again. An operation can
also have its own limit. For example, if every package import slot is busy,
the server returns 429 with `error` set to `import-busy`. Try again once an
import finishes.

### Read a refusal

When the server refuses a credential, the JSON body gives an `error` code,
a `cause`, a `retryable` flag and a `requestId`. Keep the request ID when
asking an operator to check the logs. The operation itself can return the
same status with a different body, sometimes just `error`.

- For 400, check the request format and remove any browser headers.
- For 401, check that the credential is current and sent as a bearer token.
- For 403, check the credential's permissions and the issuer's current role.
- For 409, check the cause before retrying. A concurrent request can block
  credential use. A stale revision calls for a fresh read.
- For 503, wait for the service to recover. Before repeating a write, check
  its result and reuse the original idempotency key where the route takes one.

### Try a group, a package, a script and a report

Use a test installation and an approved package and script. These calls can
install software and run code as root. Check the target and the current script
revision before sending the request.

1. Read `GET /api/v1/devices` as JSON. Choose a test Mac from `items` and use
   its `id`. To continue the list, pass `nextCursor` as `cursor`.
2. Send `POST /api/v1/device-groups` with a fresh `Idempotency-Key` header and
   a body such as `{"name":"Test Macs","endpointIds":["<device ID>"]}`.
   Read `result.group.id`. Use the same key only when retrying the same write.
3. For a catalogue package, send
   `POST /api/v1/mdm/package-catalogue/items/{itemId}/assignments` with
   `{"targetKind":"group","targetId":"<group ID>","versionPolicy":"follow-approved"}`.
   Omit the group request's key. This records an assignment. Delivery needs an
   eligible enrolled Mac. Check [assignment status](api/reference/mdm-package-catalogue.md).
4. Read `GET /api/v1/scripts`. Use the script's `id` in
   `POST /api/v1/scripts/{scriptId}/runs`. Send
   `{"approvedRevision":1,"deviceIds":["<device ID>"]}`, replacing `1` with
   the reviewed `latestRevision`. Omit `Idempotency-Key`. A 201 returns
   `requests`. Check `agentUpdateNeeded` on each request. Read
   `GET /api/v1/scripts/{scriptId}/runs` for recorded outcomes. Check the Mac,
   revision and time. A request ID and a run ID identify different records.
5. Read `GET /api/v1/reports` for the report types and maximum window.
   For a CSV, request `GET /api/v1/reports/compliance-posture` with query
   parameters `start`, `end` and `format=csv`. Use RFC 3339 timestamps with
   the start before the end. Read the response as text. Only JSON accepts a cursor.

The [fleet command](configuration-from-git.md#plan-and-apply-from-the-command-line)
works with configuration. Use the HTTP API for these individual operations.

## Fresh authentication and the grant

The issuer confirms their identity when issuing the credential. Automation
does not need browser step-up on each write. The server checks the grant,
expiry, current role and device-group scope again when it commits a change.
The Admin access expansion applies to existing full agent credentials without
reissuing them. A credential still acts as its actual issuer. It does not make
an Admin an Owner or substitute for a person on restricted routes. See
[console identity and access](guide/identity/console-access.md#give-people-a-role-at-the-right-source)
for the role limits. Owner and Admin assignments are always fleet-wide. Adding
a group-limited role does not narrow either assignment.

## Issuing, rotating and revoking tokens from an agent credential

Use **Revoke** beside the credential's name to end access. Disabling the
issuer or removing both their Owner and Admin authority also ends access. A
change between Owner and Admin preserves eligible credentials, but revokes
credentials with Owner-only enrolment opt-ins when their issuer becomes an Admin.
Restoring the role does not revive a revoked credential.

A fleet-wide agent credential can issue, list, rotate and revoke API tokens and agent credentials.
Each token it issues follows these rules.

- It belongs to the same issuer and depends on that person retaining authority.
- It cannot outlive the issuing credential's original expiry.
- It cannot carry the three extra permissions. Only a confirmed browser session can grant them; enrolment opt-ins require an Owner.

A credential can rotate tokens issued by the same person. The replacement keeps the
name and scopes, or the selected actions and device scope for a selected API token.
It expires no later than the credential that requested it. To rotate a credential
with an extra permission, use its own secret or a freshly confirmed issuer session.

Revocation stops the agent credential and any mirror materialiser credentials it
issued immediately. See [Privacy for operators](operator-privacy.md)
for what stays in access logs.

Separate API tokens and agent credentials it issued or rotated stay in place. That
includes a replacement it made for itself, which keeps the extra permissions. In
**Settings > People and roles > API tokens**, find the events naming that credential and revoke each
token separately.

Self-service offers made by this credential stay live after revocation, so
[find and withdraw any you want to end](device-administration.md#endpoint-secrets-and-device-groups).

Select **Device secrets** at issuance only if the client needs to use the inventory's secret routes. A confirmed Owner or Admin with `device-secrets.reveal` can grant it. The setting is off by default and cannot be added to an existing credential. It covers escrowed device secrets and their management routes; a reveal takes its normal reason code and records the existing sensitive-read audit event with the credential use. Do not give this permission to a client that only needs to send commands.

## Check access and audit a change

To read the dashboard with curl 8.3 or newer, set `BREWMDM_URL` to the console's HTTPS origin. A secret manager can supply `BREWMDM_AGENT_TOKEN`, or you can enter the credential at a hidden Bash prompt.

```bash
read -rs -p 'Agent credential: ' BREWMDM_AGENT_TOKEN
printf '\n'
export BREWMDM_AGENT_TOKEN
curl --disable --silent --show-error --fail --proto '=https' \
  --variable '%BREWMDM_AGENT_TOKEN' \
  --expand-header 'Authorization: Bearer {{BREWMDM_AGENT_TOKEN}}' \
  "${BREWMDM_URL%/}/api/v1/dashboard"
unset BREWMDM_AGENT_TOKEN
```

To queue a restart on an eligible enrolled Mac, supply the secret as above and set `ENROLMENT_ID` to the MDM enrolment UUID. Set `REQUEST_KEY` to a fresh idempotency key for a new request. Repeat the same key and body to retrieve the same receipt without queuing a second restart. This example sends a command, so use it only on a device you intend to restart.

```bash
curl --disable --silent --show-error --fail --proto '=https' \
  --variable '%BREWMDM_AGENT_TOKEN' \
  --expand-header 'Authorization: Bearer {{BREWMDM_AGENT_TOKEN}}' \
  --header 'Content-Type: application/json' \
  --header "Idempotency-Key: ${REQUEST_KEY}" \
  --data '{"command":"RestartDevice"}' \
  "${BREWMDM_URL%/}/api/v1/mdm/enrolments/${ENROLMENT_ID}/remote-operations"
unset BREWMDM_AGENT_TOKEN
```

**Audit.** The credential can read the recent token events, its own included, at `GET /api/v1/access/api-token-audit-events`. Each admitted use records the issuer in `actorUserId`, the credential in `actorTokenId` and the route in `requestOperation`. A use records admission even if request validation or a later transaction fails. A committed mutation with a domain audit event includes its ID in `domainEventIds`. A committed operation can also identify its subject in `resourceId`, including a maintenance window or an export artifact. The browser audit endpoint also shows issuance and revocation. A revoked credential receives HTTP 401 on a subsequent dashboard request.

For a reversible check, use an operator-authored fixture declaration with a known display name. Send `PUT /api/v1/mdm/declarations/{declarationId}/display-name` with a JSON body such as `{"displayName":"Agent verification"}`, then send the original name in a second PUT. An empty string restores an originally unnamed declaration. This changes console metadata and sends nothing to the device. Read the credential audit endpoint and find both PUTs with the same issuer and credential IDs and distinct domain event IDs. Revoke the credential in the console and repeat the dashboard GET to verify HTTP 401. Record the HTTP statuses and audit IDs. Keep the bearer value in the local environment throughout.

To [queue a script](api/reference/scripts.md), read its current revision
and send `approvedRevision` and `deviceIds` to
`POST /api/v1/scripts/{scriptId}/runs`. A credential follows its issuer's
[approval and target rules](device-administration.md#managed-scripts). A
group-limited issuer needs a live assignment approving the
revision and can target only Macs within their reach. Read the same path with
`GET` for reported runs. `GET /api/v1/devices/{deviceId}/script-runs` returns
404 when the device is outside the issuer's reach. A receipt records a request.
The Mac can still be waiting for an agent update or for someone to sign in.
To schedule a one-off run, include a future `startsAt` timestamp. Use the
[script API reference](api/reference/scripts.md) to list pending scheduled requests and cancel one
before handoff.

## Enrolment profiles from an agent credential

An agent credential can issue the profile that enrols a Mac, iPhone or iPad only if its Owner gave it that capability when issuing it. It is off by default. Select **Issue MDM enrolment profiles** in **New agent credential** (scopes `agent:operations` and `agent:enrolment-profiles`). Giving it requires a recently confirmed Owner session with the configured identity provider. Anyone who holds the credential can enrol a device, so give it to one host and a short expiry.

The credential calls `POST /api/v1/mdm/enrolment-profiles` with a JSON body naming the platform (`macOS` or `iOS`) and an `Idempotency-Key`. The profile is returned once. It is single use and expires 15 minutes after issue, as for a browser issue, and nothing else about who may enrol changes. Repeating the key returns the receipt without a profile. Keys belong to the credential that sent them. Issuing is limited per credential; past the limit the route answers 429 with `Retry-After`. The limits are in `internal/mdm/enrolmentlife/agent-issue-limits.v1.json` and the OpenAPI description. Retiring an enrolment or releasing its channel uses the full Owner grant and does not need the profile issuance permission.

Every issue is checked again in its own transaction against the credential, the capability, and the Owner's role and identity at the configured provider. It is recorded as issued by that Owner, in an audit event linked to the exact use of the credential. **MDM-only enrolments → Issued profiles** lists the newest profiles with the Owner, the credential and whether a device has used each one. To withdraw the capability, revoke the credential. Any profile it issued that no device has used stops working at the same moment, as it does when the credential expires or its Owner is disabled or no longer an Owner. A device that already used its profile stays enrolled.

To save a profile with curl 8.3 or newer and jq, set `BREWMDM_URL` and `BREWMDM_AGENT_TOKEN` as above:

```bash
umask 077
curl --disable --silent --show-error --fail --proto '=https' \
  --variable '%BREWMDM_AGENT_TOKEN' \
  --expand-header 'Authorization: Bearer {{BREWMDM_AGENT_TOKEN}}' \
  --header 'Content-Type: application/json' \
  --header "Idempotency-Key: $(uuidgen)" \
  --data '{"platform":"macOS"}' \
  "${BREWMDM_URL%/}/api/v1/mdm/enrolment-profiles" |
  jq -er .profile | base64 -d > enrolment.mobileconfig
```

## Single-use enrolment tokens from an agent credential

An agent credential can mint single-use pre-authorised enrolment tokens only if its Owner gave it `agent:enrolment-preauthorizations` when issuing it. It is off by default; existing credentials do not gain it. Select **Issue single-use enrolment tokens** in **New agent credential** and fix the target device group, endpoint update variant (`production` or `test`), optional placement, and maximum lifetime per token (60 to 86,400 seconds). Giving it requires a recently confirmed Owner session holding `approve_device_enrollment`.

The credential calls `POST /api/v1/device-enrollment/preauthorizations` with `count` 1, single use (`maximumUses` omitted or 1), the exact group, variant and placement on its grant, and an expiry within both the grant's maximum lifetime and the credential's expiry. The tokens are for Macs, so a request with another `platform` is refused. Any wider request is refused and audited with no authorisation row created. Session routes, reusable enrolment and passing the permission to another credential remain closed to the capability.

The Mac redeems the token like any other enrolment token, as a token with a limit of one: give it to the agent through the managed profile or the protected provisioning file (`enrollmentTokenSource` `profile` or `file`), without the instance or authorisation ID. A second Mac presenting a spent token is refused.

Each minted token is returned once in the `no-store` response body and stored only as a keyed lookup digest. The `device.enrollment.preauthorization.minted` event names the issuing Owner and links the credential's `use` row. Revoking or expiring the credential, or the issuing Owner losing Owner or `approve_device_enrollment` authority, stops further mints and prevents any unconsumed token the credential minted from being used, without affecting already-consumed enrolments.

## Agent delivery

**Delivery.** Agent credentials can create and replace profiles through `POST /api/v1/mdm/profiles` and remove assignments through `POST /api/v1/mdm/profiles/removals`, subject to the issuer's authority. See [Raw profile upload](mdm-profile-upload.md) for the API calls, the limits on removal and the browser session requirements.

To follow a delivery, read `GET /api/v1/mdm/enrolments/{enrolmentId}/applications`: it reports each request as queued, acknowledged by the device and verified by fresh inventory as separate facts. An acknowledgement alone does not mean the package is installed. The hosted package catalogue (`GET /api/v1/mdm/package-catalogue`, its items and their stored packages) is readable. Adding, approving and promoting packages use `software.manage`. Assigning an approved package uses `operations.create`. Check the [route inventory](agent-credential-routes.csv) before granting routine automation access.

To deliver an enterprise package, use `POST /api/v1/mdm/applications`. The credential uses its issuer's current authority to send permitted packages, approve self-service requests and install or reconcile catalogue items. Each delivery is audited against the credential and its use. Send an Idempotency-Key and reuse it on retry so a retried request queues once; [enterprise application delivery](mdm-enterprise-applications.md) has the request, the console form and the three delivery states. The dedicated agent-package endpoint follows the same rule. Use the [route inventory](agent-credential-routes.csv) to distinguish device commands available to the credential from operations that also need **Device secrets**.

## Scripted bearer automation run

[`run.py`](examples/admin-automation/run.py) performs one administrative run
with nothing but a bearer credential. In order, it:

1. registers a webhook sink and subscriptions, and sends a test delivery;
2. waits while you enrol the BrewMDM agent on a test Mac, until the signed
   `endpoint.enrolled` webhook for that Mac arrives (matched by the serial number
   of its MDM enrolment);
3. lists devices, creates a group, adds the Mac and removes it again;
4. assigns a small custom-settings profile to the Mac's MDM enrolment, waits for
   the signed `mdm.command.completed` webhook of the command that delivers it and
   for the profile to read as installed, then unassigns it and waits for the
   profile to read as removed;
5. assigns a catalogue package to the enrolment in `update-only` mode and
   withdraws the assignment;
6. adds a device note.

It then deletes the sink, the subscriptions and the group, redacts the note, and
reports anything it could not remove. It does the same if a step fails or you
interrupt it. History stays, as it does for any administrator: audit records,
command results, the withdrawn assignment, the redacted note's entry and the
profile's library entry.

Use a non-production deployment and a test Mac. You need:

- an expiring Owner agent credential (`agent:operations`, no add-on scopes) in a
  file only you can read;
- a Mac with an active MDM enrolment, without the BrewMDM agent enrolled yet, and
  the enrolment's UUID (`GET /api/v1/mdm/enrolments`);
- an approved package catalogue item that is delivered by MDM command, is not
  installed on that Mac and is not already assigned to it
  (`GET /api/v1/mdm/package-catalogue`). `update-only` is refused for an app
  that updates itself;
- Python 3.9 or newer, `openssl`, and a Cloudflare account with Wrangler for the
  [webhook receiver](examples/admin-automation/receiver.js) (any public HTTPS
  host that runs it will do).

The receiver accepts a delivery only when its
[signature and timestamp](api/notification-webhook-payload-v2.md#request-authentication)
verify, so a webhook the script reports as received was signed by your server.
Put [`run.py`](examples/admin-automation/run.py),
[`receiver.js`](examples/admin-automation/receiver.js) and
[`wrangler.jsonc`](examples/admin-automation/wrangler.jsonc) in one directory,
then deploy the receiver with a fresh signing key. `wrangler deploy` prints the
receiver's URL.

```sh
umask 077
openssl rand -hex 32 | tr -d '\n' > webhook-signing.key
npx wrangler@4 deploy
npx wrangler@4 secret put WEBHOOK_SIGNING_KEY < webhook-signing.key
```

Run the script. The secrets are read from files and never appear in the command
line or the output.

```sh
python3 run.py \
  --url https://console.example.com \
  --token-file /path/to/agent-credential \
  --receiver-url https://brewmdm-automation-receiver.example.workers.dev \
  --signing-key-file webhook-signing.key \
  --enrolment-id <mdm-enrolment-uuid> \
  --package-item-id <catalogue-item-uuid>
```

If an access proxy in front of the console needs its own headers, put them in a
second protected file, one `Name: value` per line, and add `--header-file`.

The run ends with `PASSED`, or with `FAILED` or `NOT REMOVED` lines and a
non-zero exit. Keep the printed statuses and IDs as your record. Then delete the
receiver and the key, and revoke the credential in the console.

```sh
npx wrangler@4 delete
rm webhook-signing.key
```

The run sends no restart or lock. `endpoint.enrolled` records agent enrolment,
not MDM-only enrolment.

## Checked reference-only group assignments

Use this workflow to assign an existing library profile revision to one
static, locally managed group. Use only a dedicated empty fixture group for a
check that must not reach devices. The group must already have a layer
priority, which step 1 reads and sets. Use the stored profile revision UUID, not its display name, payload
identifier or the UUID of a materialised delivery copy. This route accepts a
reference; it does not import profile bytes or take over externally owned
objects.

1. Read `GET /api/v1/mdm/device-groups/{groupId}/layer-priority`. A group
   with no priority returns `"priority": null` and `"priorityRevision": 0`.
   To set or change it, send `PUT` to the same path with a new
   `Idempotency-Key` and `{"priority":<integer>,"expectedPriorityRevision":<priorityRevision>}`.
   If someone else changed the priority after your read, the write returns
   `409` with cause `stale-priority-revision` and changes nothing. Without
   `expectedPriorityRevision` the write is unconditional.
2. Send `POST /api/v1/mdm/layer-assignments` with a new `Idempotency-Key`.
   Use `authoringKind: "profile"`, a selector with `kind: "group"` and `groupId`,
   a `displayName`, and `claim: {"libraryProfileId":"<profile-revision-uuid>"}`
   as the only claim field. Save the returned `assignmentId`.
3. Read `GET /api/v1/mdm/layer-assignments/{assignmentId}`. Confirm the
   exact group UUID and the `profileId` of the entry at `currentRevision`.
   A read by ID has no write effect and does not adopt the object.
4. To move this assignment to another library revision, send
   `POST /api/v1/mdm/layer-assignments/{assignmentId}/revisions` with
   `{"claim":{"libraryProfileId":"<profile-revision-uuid>"},"expectedRevision":<currentRevision>}`
   and a new key. The assignment keeps its UUID and gains one revision. The
   pin is exact: the group receives that revision, whether it is newer or
   older than the one before. The group must still be static. A retracted
   assignment takes no new pin.
5. To retract only this assignment, send a revision to the same route
   with `{"state":"retracted","expectedRevision":<currentRevision>}` and a
   new key.
6. To delete an unused group, use its latest `currentRevision` as a quoted
   `If-Match` header (for example `If-Match: "2"`) on a bodyless
   `DELETE /api/v1/device-groups/{groupId}`. A stale revision or an in-use
   group returns `409`. A layer priority or a retained assignment still
   blocks deletion, even after the assignment has been retracted. Do not
   remove the reference or recreate the group just to get a successful
   response. See [Delete a group](device-administration.md#delete-a-group)
   for other blockers, including enabled rollouts and retained agent enrolment
   records.

For steps 4 and 5, an exact retry with the same key returns the original
receipt. A different request based on a stale revision returns `409` with
cause `stale-assignment-revision`. Read the assignment again to see its new
head. Other library revisions and other assignments are unchanged. This
readback proves configuration, not device delivery.

To find one active, visible standing group profile assignment without paging
the list, use `GET /api/v1/mdm/layer-assignments?assignmentId=<assignment-uuid>`.
Do not combine `assignmentId` with `cursor` or another query parameter. The
result contains at most one item; an empty list means no active assignment is
visible to the caller. The checked retraction in step 5 also works for other
active ordinary group profile claims, including imported profiles. A
group-published assignment must instead be changed through its publication.

In `GET /api/v1/mdm/builder/library`, profile `layerAssignments.groupIds`
correspond to `groupNames` in the same order. Names and IDs are visible only
to a browser session with persisted `device-groups.read`, not to an agent
credential. See the [API reference](api/reference/mdm-builder.md) for the read
authority.

## How the API checks authority

A change can still be refused after the server admits the request. For example,
if the Owner revokes a credential before the final authority check, the write
cannot go ahead. Check the audit entry for the resulting change as well as
the credential use. Replaying an accepted device command keeps the original
attribution.
