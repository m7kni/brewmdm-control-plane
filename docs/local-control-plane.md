---
kind: guide
reader: operator
---

# Run a local control plane

This page takes a disposable local control plane from start to Owner access, enrolment, Homebrew
policy, a remote operation and what you can observe afterwards.

## 1. Start a disposable local control plane

For a first run, [use the published image](guide/self-hosting/compose.md) and return
here after signing in. Only the source build below needs a protocol checkout.

### Prepare the source build

Start at the root of a fresh Git clone of the control plane. You need Git, Bash,
`awk`, `tar`, `just` and Docker with Buildx. If `docker buildx version` fails, install the
Buildx plugin before building. The legacy builder rejects `--build-context`.

The build needs a second checkout for the protocol. The commands below read
the repository and commit from the Go module pin. Start with an unused sibling
path and stop if any command fails.

```sh
docker buildx version
protocol=$(awk '$1 ~ /\/brewmdm-protocol\/go$/ {print $1}' go.mod)
pin=$(awk -v module="$protocol" '$1 == module {print $2}' go.mod)
git clone "https://${protocol%/go}.git" ../brewmdm-protocol
git -C ../brewmdm-protocol switch --detach "${pin##*-}"
```

### Use a local image in a separate lab

Build the image on the Docker host where you will run the lab.

```sh
just image brewmdm-control-plane:local </dev/null
```

Follow [the Compose lab](guide/self-hosting/compose.md#prepare-the-lab-directory).
Set `BREWMDM_CONTROL_PLANE_IMAGE_ID=brewmdm-control-plane:local`. A local
build can have an empty list of repository digests.

### Run Compose in the checkout

For this alternative, leave `BREWMDM_CONTROL_PLANE_IMAGE_ID` unset.
Compose builds the files on disk at `../brewmdm-protocol`, while `just image`
archives the pinned commit. Use Compose with `COMPOSE_ENV_FILES` support.
Store the settings under `.data` to keep them out of the Docker build context.
Run the following from the control plane root. Repeat the export in each new shell
you use for this stack.

```sh
umask 077
mkdir -p .data
cp .env.example .data/.env
export COMPOSE_ENV_FILES=.data/.env
```

Fill in `.data/.env` using the [lab settings](guide/self-hosting/compose.md#fill-in-the-private-environment-file)
from step 2 onwards. Wherever the lab refers to `.env`, use `.data/.env` for
this stack, including when you remove the first Owner address.

Compose uses this file for substitutions. `BREWMDM_CONTROL_PLANE_IMAGE_ID` selects the local image.
`BREWMDM_MIGRATION_DATABASE_PASSWORD`, `BREWMDM_APP_DATABASE_PASSWORD` and
`BREWMDM_RECEIPT_MAINTENANCE_DATABASE_PASSWORD` provision separate PostgreSQL
logins and are used to build the corresponding daemon URLs.
`BREWMDM_MDM_ASSET_DATABASE_PASSWORD` and
`BREWMDM_MAGIC_LINK_DELIVERY_DATABASE_PASSWORD` provision the asset and historical
mail-delivery logins for the migration chain. Neither goes into the daemon's
environment. PostgreSQL receives `POSTGRES_DB`, `POSTGRES_USER` and
`POSTGRES_PASSWORD` for initial database creation. Its local init script uses
`BREWMDM_APP_PASSWORD`, `BREWMDM_RECEIPT_MAINTENANCE_PASSWORD`,
`BREWMDM_MDM_ASSET_PASSWORD` and `BREWMDM_DELIVERY_PASSWORD` for the other logins.
Those names are local deployment custody, not product settings.

Set `BREWMDM_PUBLIC_ORIGIN` to the exact canonical HTTPS origin used by the
browser. Use the [first Owner sign-in runbook](runbooks/first-owner-bootstrap.md)
to register the provider before starting Compose. Set the required issuer,
client ID and redirect URI from the [startup binding](operator-guide.md#oidc-startup-binding)
and the five [OIDC custody](operator-guide.md#oidc-custody) inputs. Use the client secret issued
by the provider, [encoded with the required reference formats](guide/self-hosting/identity-provider.md#values-you-give-the-server),
and a separately generated attempt key.

For a fresh install, set `BREWMDM_OIDC_FIRST_OWNER_EMAIL` to the exact bare
email address the provider will assert in the first everyday Owner's ID token.
The reference Compose file passes through this input and the
separate emergency inputs when set. If starting without emergency access, leave
all `BREWMDM_OIDC_BREAK_GLASS_*` inputs unset, not blank.

The reference stack exposes the application only on loopback and provides no
TLS termination. Put a TLS proxy in front of it before opening the console at
its configured HTTPS origin. Do not alter the origin or host header to work
around origin validation.

Add the [Compose storage settings](guide/self-hosting/compose.md#keep-data-between-starts)
to keep package files between builds. Validate the settings and build the image.

```sh
docker compose config --quiet
docker compose build control-plane
```

Continue with the [offline check, startup and first Owner sign-in](guide/self-hosting/compose.md#start-and-sign-in).

### Directory users and console roles

An unknown identity cannot sign in by default. An Owner can assign a person
explicitly, or allow just-in-time admission as Auditor after confirming the
provider already restricts application assignment. A person the directory
(SCIM) provisions without a mapped group has no role and cannot open a console
session. When their groups stop mapping to any role, the role is removed, their
sessions and API tokens end, and a `scim.user.role-changed` audit event records
the removal. They remain active so a later mapping restores access.

A directory mapping is the source of the role assignment for a directory-managed person. The
server keeps existing Owners outside directory control. For the winning-role and device-group rules,
see [console identity and access](guide/identity/console-access.md#scim-provisions-people-and-groups).
An upgrade to assignment storage compares existing access rather than silently removing an unmatched
role. [Resolve missing winners before conversion](guide/self-hosting/upgrade-backup-restore.md#convert-to-role-assignments).

A directory change reinstates a disabled person only when the request itself says `active: true`. A name, user name or
group update never does, on PATCH, PUT or POST, so it cannot undo **Disable** in **Settings > People and roles**.
An explicit active update can, for a person the directory manages: for a lasting suspension, also disable their assignment at the identity
provider. A removed person is never reinstated. A removal made before this release keeps its tombstone from its
`user.removed` audit event; when retention has already pruned that event, the person is an ordinary disabled user.

SCIM rows belong to one identity provider connection. On upgrade, a SCIM bearer and group mappings created while no
connection was configured belong to none: the bearer is retired and the mappings are deleted. Configure the connection,
then rotate the SCIM credential and map the groups again.

### Who can add software

Managing software sources and delivering a package from a web address need fleet-wide `software.manage`. Owners and Admins hold it, and it can be granted to a custom role. An agent credential works on these routes with the current authority and scope of its issuer. Profile imports, protected replacements, reusable data files and declarations that carry code also require the Owner or Admin role.

| Needs `software.manage` | Stays with `operations.create` (Owner, Admin, Operator) |
| --- | --- |
| Add a catalogue item, upload, inspect or import a package, and set its release source | Rename, describe or retire an item, choose its delivery route and check for a new release |
| Approve or promote a revision, and approve an App Auto-Patch definitions package | Assign or install an approved revision, and offer it in self-service |
| Send one package to a Mac from a web address, including the Homebrew and agent steps | Retry, reconcile or withdraw a delivery |
| Save a declaration that installs software or runs code | Save any other declaration type, and assign a saved declaration |
| Add a Homebrew tap, or point a known tap at another address, when tap operations are available | Add a tap that is already set up to more Macs, and install, upgrade or remove packages from it |
| Upload, import, replace or restore a custom configuration profile | Assign or remove an existing profile, and save profiles from the console's settings forms |

Attaching a script to a catalogue item needs fleet-wide `software.manage` and `scripts.manage`, because it decides what runs on the Mac.
Uninstalling an item from a Mac needs `software.manage`.
Reading what the script printed needs `fleet.read` and `scripts.run`.

The declarations that need `software.manage` are background tasks (`services.background-tasks`), data assets
(`asset.data`, which hold the files of a background task), packages (`configuration.package`) and a managed app that
names a `ManifestURL`. A managed app from the App Store does not need it. The server decides from the declaration in the
request, so the same rule covers the console and the API.

Tap operations are switched off, so `POST /api/v1/tap-operations` is refused. The first rule below counts only operations recorded earlier.

A tap is its name and its address together. It is already set up when one of these is true:

- the newest tap operation for that name used the same address;
- the policy of every chosen Mac trusts it with the same address, which includes the taps in a published Brewfile;
- it is `homebrew/core` or `homebrew/cask` with its own address.

Installing a formula by its full name, `owner/tap/formula`, adds the tap to a Mac only when that Mac's policy trusts
the tap. The agent clones the remote that the policy names. The formula needs a bottle, and a Mac that uses a package
mirror gets no new tap. An install, a campaign or a schedule that names a package in full needs `software.manage`
unless the tap is set up or already on the Mac. The capability must be fleet-wide, in addition to `operations.create`. A schedule checks again when it runs. Installing one package does not set the tap up for other Macs.

A custom profile is any profile that the settings forms could not have made. The forms make a profile with one payload
of a type that Apple documents. A file with several payloads, managed preferences
(`com.apple.ManagedClient.preferences`) or login and logout scripts (`com.apple.mcxloginscripts`) is custom.
Library imports, protected replacements and optional profile offers also require Owner or Admin authority.
The typed custom preferences editor uses `operations.create` within the caller's scope. Restoration also uses that
authority when the restored profile and any latest stored revision under its identifier match the settings forms.
A benchmark that BrewMDM ships is not custom, so an Operator can assign it. An Operator cannot replace a custom profile from a settings form.

A custom role with `operations.create` can perform operations permitted by that capability within its scope.
Approved publishers are a setting, so changing them needs `governance.mutate`.

## 2. Establish Owner access

### First Owner sign-in

Follow the [first Owner sign-in runbook](runbooks/first-owner-bootstrap.md). All
human sign-in and in-session confirmation use the configured OpenID Connect
(OIDC) provider. On a fresh install use `BREWMDM_OIDC_FIRST_OWNER_EMAIL`
to name the first everyday Owner. Emergency access is separate and is not a
fallback for a provider outage. BrewMDM accepts no local bootstrap command,
emailed sign-in or recovery link, invitation, passkey or development credential.
For an outage, refused sign-in or failed confirmation, see
[diagnosis and recovery](runbooks/first-owner-bootstrap.md#diagnose-and-recover-access).
Set up [emergency access alerts](runbooks/first-owner-bootstrap.md#emergency-access-alerts)
before relying on the reserved Owner. Use the
[cutover witness](runbooks/first-owner-bootstrap.md#cutover-witness) to verify
sign-in, confirmation and alert receipt separately from release readback.

### Signed-in sessions and provider confirmation

A browser session ends after a period without activity (the idle timeout) and, whatever the
activity, after its absolute lifetime. An Owner, or anyone holding `governance.mutate`, sets both in
Settings > Features under Console sessions. In Settings > All settings, search for "session idle timeout"
or "absolute session lifetime" to go straight to the corresponding control. They ship at the
protocol's browser authentication lifetimes, 30 minutes idle and 12 hours absolute, and the bounds come
from `api/admin-api-limits.v1.json`: 5 minutes to 8 hours idle, 1 hour to 24 hours absolute. Using the
console keeps the session alive up to the absolute lifetime.

The server reads both settings whenever it checks a browser session, so a change reaches sessions already
signed in at their next request, with no restart. That includes the checks made inside an operation's own
transaction, a FileVault recovery key reveal and the return from an SSO step-up: each refuses a session past
the lifetimes in force. If the settings cannot be read, the request is refused. A stored value that a later
release no longer accepts reads as the shipped default. A shorter idle timeout or absolute lifetime ends
every session already past it at its next request, and the session stays ended if the value is later
raised. A reveal or a step-up return refuses such a session without recording its end; the console's next
request to any other route records it. A longer idle timeout applies
from each session's next request; a longer absolute lifetime applies from each user's next sign-in, because
a request never extends a session past the end it was signed in with. Each change is audited as
`settings.runtime.changed` with the value before and after.

Single sign-on session cookies last no later than the session's absolute end. Requests, including
Refresh session, can renew the idle window but cannot move the session's issued ceiling. The cookies
are not proof that a session is still active: the server ends inactive sessions even if the browser
still has both cookies.

When a session ends on its own, the console returns to the sign-in page and says why: the session was
inactive for too long, it reached its maximum length, or, when the browser's cookies have lapsed and the
server cannot say which, it timed out. A user who signed out, or whose session was revoked, sees no such
message.

Routine work runs on that signed-in session: profiles, preferences, declarations, layers, cohorts,
groups and assignments, package and app delivery, commands, schedules, settings commands (Clear
Restrictions Password included), Brewfiles, custom attributes, policy activation, enrolment
approval, enrolment credentials (issuing
an enrolment profile, creating, listing or revoking a pre-authorised enrolment), and
notification changes that set no new
webhook or Slack URL or signing key (email recipients, subscriptions, deleting or testing a
destination).

These actions need a recent sign-in at the same identity provider:
revealing or writing a secret (Activation Lock bypass codes, endpoint
secrets and the groups they target, baseline tenant binding values, a notification webhook
or Slack URL or webhook signing key), recovery keys (FileVault,
Recovery Lock and local administrator passwords, including changes and rotation), erase,
clearing a passcode, [removing management](mdm-enrolment-profile.md#when-a-fresh-profile-is-refused),
role changes (a change of role, disabling, reinstating or removing a user), issuing API tokens or agent credentials,
SCIM credential changes, and the credentials that give the service access to an outside system: the Apps and
Books token, the ADE token, saving a service certificate configuration and minting a mirror
credential. The push certificate, device retirement and release,
enabling declarative management, Lost Mode, retention and mirror jobs run on the signed-in session. Lock and revoking an API token or agent credential also run on
that session, after you confirm in the dialog. You still need the permission for the action.

A confirmation counts for the fresh-authentication lifetime in the same
manifest (`freshAuthenticationLifetimeSeconds`, 5 minutes at the pinned revision). When it has run
out, the console asks you to confirm in place and then carries on with the action. Sign in again at
your identity provider in a small window. You stay signed in and the form stays open. If the browser
blocks the window, allow pop-ups for the console and select **Continue to identity provider** again
in the same prompt. If you cancel, the action is not run and the message beside it says how to retry.

To confirm without starting a sensitive action, choose **Elevate** in the account menu.
After a confirmation the sidebar shows **Elevated access** with the time left. Until it runs out,
sensitive actions, FileVault recovery key and Activation Lock bypass code reveals included, do not ask
again. **End now** ends it early; you stay signed in, and the audit log records
`session.elevation.ended` with the user and the session. Step-up needs an identity provider that reports when you
last signed in (the `auth_time` claim); if yours does not, the console says so and the action is not
run.

### Console update limits

While the tab is visible, Requests, Operations and the device summary check
for changes every 30 seconds. Allow one interval plus the time for the server
to answer. The last read time tells you when the console heard from the
server. A device may have reported much earlier.

Each live source starts at most two scheduled reads per minute. All devices
adds at most one agent page and one policy assignment read per interval to
the six existing health reads for an Owner. That gives a limit of 320
scheduled GETs per minute for 20 such consoles, including health. Loading
more devices or selecting rows pauses the list. Use Refresh to read again.

A hidden tab skips scheduled reads. Returning to the tab starts one catch-up
per active source. Initial loads, returns and manual refreshes are separate
from the timer limit. Automatic reads, including catch-up, do not extend
the idle session.

## 3. Enrol and approve a device

Use this flow for a Mac already running the BrewMDM agent for your instance.
It does not enrol the Mac in Apple MDM or provide a public installer. Sign in
with permission to approve device enrolments.

1. Open **Devices > Add a device > Mac > Agent**. The claim appears under
   **Waiting for approval** after the agent proves its identity.
2. Enter the full enrolment code shown on the Mac in **Search claims** to find
   its claim. If it does not appear, clear any other filters, refresh and check
   that the Mac has not issued a new code. Verify that the matching claim is for
   the intended Mac, select it and choose **Approve claims**. If this Mac is
   already enrolled in MDM, an Owner can open **Match an enrolled Mac** on the
   claim instead, check the serial number and choose **Confirm match and
   approve**. A matching name is only a suggestion. The match becomes active
   when the agent finishes enrolment, and is refused if that Mac's enrolment or
   applied profile has changed since. To replace a match, choose **Withdraw
   match** under **Confirmed Mac matches** and approve a new claim.
3. Wait for the agent to finish enrolment, then confirm the Mac appears in
   **Devices > All devices** with agent management. Approval alone does not
   mean the Mac has enrolled or sent inventory. See
   [Devices and enrolment](guide/troubleshooting/devices-and-enrolment.md) if
   the device does not appear.

To enrol agents on managed Macs without approving each one, use
[automatic agent rollout](guide/apple-mdm-onboarding/index.md#automatic-agent-rollout).
An agent given a token claims with `POST /agent/v1/enrollment/claims` and
finishes with the claim's `/complete` route, whether a person or the server
issued the token.

For API clients, use the running instance's OpenAPI document to find the
supported claim queue and decision requests. Do not recreate the agent's
signed enrolment requests by hand.

If a device must no longer be trusted, use
`POST /api/v1/devices/{deviceId}/revoke` through the Owner surface. Revocation
invalidates its authority and is not reversible. Returning that Mac requires
a new enrolment rather than direct edits to device, key, session, or policy
rows.

## 4. Author and activate Homebrew policy

The mounted Owner policy interface is:

- `GET /api/v1/policy`
- `POST /api/v1/policy/activate`

An activation submits a complete next revision for both formulae and casks:
each has admission mode plus allowed, required, and prohibited package
identities. It uses an expected current revision and an idempotency key. Read
the current policy immediately before authoring, and use the live OpenAPI
schema rather than copying an old request example.

Activation re-establishes the required Owner authority inside the service; a
stale or insufficient session is refused. A development-auth session exists
only for an isolated development run and does not relax policy authority or
make the configuration production-safe.

After an enrolled endpoint receives policy, it evaluates the verified policy
using its retained last-known-good state. The relevant safety and compliance
boundary is documented in [Homebrew policy enforcement](homebrew-policy-enforcement.md).
In particular, `not-evaluated` is not proof of compliance, and containment
breach or unknown containment does not self-clear.

### Choose where a trusted tap comes from

Under **Software**, **Policy terms**, each allowed tap shows its remote. A third-party tap without one
uses the default remote, `https://github.com/<user>/homebrew-<repository>`, unless a published Brewfile
names another. **Edit terms** sets, changes or removes a remote. A remote is a public HTTPS Git address
with no credentials. A Mac that already has the tap from another address is not repointed: it stops
trusting that tap until its address matches.

### Hold a package below a version

Under **Software**, **Policy terms**, the **Version ceilings** list sets maximum versions for selected
packages. A ceiling is not a pin and never removes or downgrades a package. Edit the whole fleet set,
one ceiling per line (`formula homebrew/core/example 1.2.3`), and sign it. Deleting a line removes that
ceiling from future requests.

- Versions are compared in the protocol's package version order: dotted numbers, with an optional
  formula revision such as `_1`. A ceiling in any other form is refused before it is signed.
- The server refuses an install or upgrade when it is created, offered and started unless the newest
  version the device last reported is proven to be within the ceiling. A version it cannot compare,
  or that was never reported, is refused.
- Every target is decided on its own inventory. When one selected device refuses at creation, nothing
  is created for any of them: leave that device out, or change the ceiling. After creation a refusal
  ends only that device's target, shown as **Policy changed, or a version ceiling holds the package
  back**, and the other targets continue. A schedule is decided when its window opens and fails as a
  whole if one device refuses.
- A formula's catalogue version leaves out the Homebrew revision (`1.7` may be `1.7_2`), and the list
  says so. It proves a formula only when it is below the ceiling's own version without its revision.
- A cask upgrade that includes self-updating casks needs a reported newest version. The inventory's
  outdated check skips a self-updating cask, so a capped one that is not listed as outdated is refused.
- Formula and cask operations can also move formula dependencies. Past inventory does not tell the
  server what the next operation will pull in. An install or upgrade therefore needs version evidence
  for every capped formula not already known to be up to date. An unproven formula can hold an operation
  even when the device has never reported it as a dependency. If two inventory entries for the
  same package disagree on version evidence, the list marks it as unproven rather than choosing one.
- The held-back list shows group scopes only to readers allowed to read device groups. Endpoints on a
  hidden group policy are not counted under the fleet policy.
- An agent enforcing ceilings needs to check its actual plan and run Homebrew with
  `HOMEBREW_NO_INSTALLED_DEPENDENTS_CHECK` set, so an upgrade leaves installed dependents alone.
  The server still needs evidence about which dependencies the operation may change.
- A policy that could not be delivered with its ceilings is refused when it is signed.
- An endpoint that advertises version-ceiling enforcement receives the ceilings in its signed policy.
  Any other endpoint receives the same policy without them, so a ceiling does not constrain Homebrew
  run directly on that Mac. The list counts devices with a live session that advertises support,
  not devices proven to have enforced the ceiling.
- Other policy edits keep the fleet set. A device or group with its own Brewfile policy takes the
  fleet set when that Brewfile is activated.
- Automatic remediation records `version-ceiling` for a held package and continues its wave.

## 5. Run and observe a remote Homebrew operation

This is the current pre-v1 Owner API contract mounted in the control-plane
source. Unattended containment has been shown on macOS 26 and macOS 27, but not
repeated for every release. This is not a released endpoint-execution claim;
do not treat a successful local API response as proof that an endpoint ran
Homebrew.

### Preconditions and boundary

Use an organisation sign-in with permission to create operations, an enrolled
endpoint, and an active policy whose effective bundle covers the exact target.
Creation snapshots the endpoint binding and policy identity; it does not turn a
later policy or authority change into permission to retarget the work. Check the
current policy and the device lifecycle before creating an operation.

Open **Activity > Operations** and choose **New operation**. In **Recorded
operations**, open an operation to check its targets and results. To stop an
eligible operation, choose **Cancel** and confirm with **Cancel operation**.

The console uses a browser session with CSRF protection. The API also accepts a separately
admitted bearer credential for the operations its grant covers. The exact
request and response schema is published at `/api/v1/openapi.json`. The framing
below applies to browser-session requests. A client using that session must
preserve its cookies without putting either cookie, the CSRF
value, or an idempotency key in a command line, URL, log, shell history, or
evidence. A mutation requires the same-origin `Origin`, `Sec-Fetch-Site`,
`Sec-Fetch-Mode`, and `X-CSRF-Token` request framing, an `Idempotency-Key`, and
JSON. A read uses the same session/CSRF authority but is not an
idempotency-key request. Do not call the `/agent/v1/operations/` routes as an
operator: they are device-authenticated journal transport, not an alternate
Owner executor.

Create an operation with `POST /api/v1/operations`. Its request is the closed
`OwnerOperationCreateV1` shape:

```json
{
  "schemaVersion": 1,
  "operation": {
    "kind": "homebrew-install",
    "target": {"kind": "formula", "identity": "homebrew/core/tree"}
  },
  "targetEndpointIds": ["<canonical endpoint UUID>"]
}
```

Replace the example target and endpoint with the already approved values. The
supported remote-operation matrix is deliberately narrow:

| Target | Accepted operation kinds |
| --- | --- |
| Formula | `homebrew-install`, `homebrew-upgrade`, `homebrew-uninstall` |
| Cask | `homebrew-uninstall`; `homebrew-upgrade` only for an installed, outdated cask when policy admits the operation |

Cask installation is refused. Cask upgrades need the declared cask upgrade
policy and run through the containment coordinator only after admission. If the
upgrade is refused, do not try to force it through Homebrew or containment.

Use a new idempotency key for a new intent. If a create response is lost,
replay the *identical* create request with the same key; the service returns
the original immutable operation. Reusing that key with a different command,
target, or endpoint set is a conflict, not a way to amend the operation. An
operation is immutable after creation; create a new operation for a new
target or a retry after a terminal outcome.

The creation response is an `OwnerOperationDetailV1` envelope. Retain its
`operationId`, `targetSnapshotDigest`, requested operation/target, and
creation time in the incident or change record. These are correlators, not
secrets.

### Read the Owner operation state

Poll `GET /api/v1/operations/{operationId}` with the established Owner
session. `GET /api/v1/operations` is the paginated fleet view; follow only
the returned `nextCursor` through the documented `cursor` query parameter.
The detail response has `operation`, aggregate `state`, `targetCounts`, and
one `targets` entry per immutable endpoint snapshot. Do not infer completion
from an offer or acknowledgement: require the exact endpoint target to be
terminal, then read the separate inventory and compliance projections.

The target `state` vocabulary is:

- `queued`, `offered`, `acknowledged`, and `running` are active. A running
  target cannot be cancelled.
- `succeeded`, `failed`, `cancelled`, `expired`, and
  `target-authority-revoked` are terminal. The operation is `terminal` only
  once every target is terminal; it is `cancelled` only when every target was
  cancelled.
- `terminalDisposition` distinguishes a normal result from, for example,
  `policy-changed`, `policy-unavailable`, `attempts-exhausted`, `expired`,
  `cancelled`, or authority revocation. Treat `target-authority-revoked` as
  an authority outcome, not as evidence that Homebrew ran.

`POST /api/v1/operations/{operationId}/cancel` accepts an empty JSON object
and its own idempotency key. It can cancel only queued, offered, or
acknowledged targets. A lost cancellation response may be replayed only with
that same empty body and idempotency key. A conflict means the target already
started or was terminal; read it rather than issuing a different cancellation
request.

The endpoint worker durably journals acknowledgement and start, retains the
report and (when capture started) at most one output-summary chunk, and never
delivers a result before the required output receipt. That makes the following
states materially different:

- A **prelaunch outcome** happens before start acceptance, so Homebrew was
  not launched. A no-report `OperationFailure` (for example,
  `policy-changed` or `policy-unavailable`) makes the Owner target `failed`
  with no output manifest. A report-derived prelaunch denial is instead an
  `OperationResult` and is required to carry a `not-captured` manifest.
  Correct the policy or authority condition and create a new operation if the
  original intent is still required.
- **`report-pending`** is protected endpoint journal state after a report is
  durable locally but before its report-backed result can be constructed and
  delivered. The Owner target can still read as `running`; do not cancel it,
  create a duplicate, or invoke Homebrew manually. Restore authenticated
  endpoint-to-service connectivity and let the daemon recover the same
  journal record.
- **`result-pending`** means the report and any required output chunk have
  been accepted, but the exact durable result has not yet been receipted. The
  Owner target can likewise remain `running`; the daemon must replay that
  result before polling for later work. It is not permission to launch again.

Those two `*-pending` dispositions are local recovery states, not Owner API
target values. The Owner API alone cannot distinguish them from other
in-flight `running` work. If endpoint investigation is necessary, use the
root-owned durable journal at
`/private/var/db/brewmdm/homebrew-remote-operation.v1` only to establish the
phase and disposition through the approved incident procedure. Do not copy,
edit, delete, or attach that journal: it contains recovery evidence and is
not an operator-facing log.

### Interpret captured output safely

For a terminal result, a target may contain `outputManifest` with only these
fields: `disposition`, `chunkCount`, `redactedBytes`, `truncated`, and
`digest`. It is a correlator and capture-accounting summary, not raw
Homebrew output.

- `not-captured` has no chunks and means no process-output capture was
  started. It is not a substitute for an output log.
- `captured` has exactly one canonical diagnostic-summary chunk.
- `truncated` has exactly one canonical diagnostic-summary chunk, but the
  endpoint reached its protocol-owned raw-input capture capacity and kept
  draining/discarding rather than treating output volume as a reason to kill
  Homebrew.

The one possible chunk is a closed `OperationOutputSummaryV1`, not a line
log. It has separately deduplicated, canonically sorted `stdoutCategories`
and `stderrCategories`, plus one termination category. The category
vocabulary is `progress-download`, `progress-install`, `progress-upgrade`,
`progress-uninstall`, `progress-pour`, `progress-link`, `progress-cleanup`,
`failure-package-unavailable`, `failure-not-installed`,
`failure-already-installed`, `failure-dependency`, `failure-download`,
`failure-checksum`, `failure-permission`, `failure-network`,
`failure-generic`, `failure-missing-bottle`, `warning`, and `unrecognised`.
`failure-missing-bottle` means that the formula has no bottle for the Mac; an
agent sends it only after the server has named it on an operation poll or
stream upgrade response. Termination is one of
`succeeded`, `exited-nonzero`, `terminated`, `timed-out`, `cancelled`, or
`io-failed`.

There are deliberately no raw lines, package-manager paths, URLs, versions,
exit codes, signal numbers, counts, timestamps, or child-selected ordering in
that summary. The Owner read API exposes the decoded closed summary as
`outputSummary` alongside the manifest, but never exposes the encoded chunk or
raw output. Do not query tables, scrape journals, or add logging to recover
output text. The closed category sets, termination, manifest digest, terminal
state, and independent inventory/compliance read-back are the operator
evidence.

Read a terminal target in this order:

1. Start with target `state` and `terminalDisposition`. They establish the
   recorded completion outcome; `policy-changed`, `policy-unavailable`,
   cancellation, expiry, or authority revocation is not evidence that
   Homebrew ran.
2. Then read `outputManifest`. No manifest establishes no capture artifact in
   the Owner response. `not-captured` has no summary; `captured` and
   `truncated` each have the one closed summary described above. Capture, and
   especially truncation, is not a successful-operation signal.
3. Use `outputSummary.termination` and its categories only to classify the
   recorded diagnostic outcome. A `failure-*`, `warning`, or `unrecognised`
   category is not raw output and does not authorize a manual retry or a
   different command.
4. For a reported success, still require the independent Homebrew inventory
   and compliance read-back. For a non-success, correct the policy, authority,
   or endpoint condition indicated by the terminal outcome, then create a new
   immutable operation only if the approved intent remains necessary.

Use this closed-outcome crosswalk when recording or diagnosing a target. It
does not expose or reconstruct raw Homebrew output.

| Owner evidence | Meaning | Required action |
| --- | --- | --- |
| `failed` with `policy-changed` or `policy-unavailable`, and no `outputManifest` | Prelaunch failure: Homebrew was not launched. | Re-read policy and authority, repair the indicated condition, then create a new immutable operation only if the approved intent remains required. |
| `cancelled` with `terminalDisposition: cancelled` | Cancellation was accepted before start; it is not an execution result. | Do not infer a Homebrew change. Re-read inventory and compliance before deciding whether to create a new operation. |
| `failed` with `terminalDisposition: failed` and a `captured` or `truncated` manifest | A report-backed execution result with process capture was recorded. A `failure-*` category or non-success termination does not itself name a containment condition. | Preserve the closed fields, then use the independent inventory and compliance projections to determine post-state and whether a sticky breach or unknown-containment condition applies. Do not retry manually. |
| `not-captured`, `captured`, or `truncated` | Capture accounting only. `not-captured` means capture did not start; `captured` and `truncated` provide the closed summary, not a line log. | Interpret it only with target state, disposition, summary termination, inventory, and compliance. Truncation is not success or failure by itself. |

An execution that ended with containment concern is therefore a compliance
conclusion, not an Owner-operation or output-category label. The compliance
projection's closed status and latest outcome are the authoritative safe
read-back; `non-compliant` and unknown containment remain sticky and do not
self-clear.

### Containment latch, retries, and evidence

An undelivered containment report is a latch: it blocks new scheduled,
manual, and remote mutations until the exact retained report is delivered or
the endpoint fails closed. This includes a remote operation that has already
started. Do not clear the pending-report record or restart a command by hand
to make the queue move; repair the authenticated reporting path and allow the
daemon's recovery loop to replay the durable bytes.

Offer delivery can be retried only before start. A lost offer lease can be
requeued under the protocol retry policy; after the configured delivery
attempt limit, the target is terminal `failed` with
`attempts-exhausted`. Once start has been accepted, the attempt is fenced by
the original operation ID, delivery attempt, offer digest, endpoint binding,
and policy identity. A policy change, device revocation, or key rotation
therefore fails that immutable target rather than retargeting or executing it
twice.

For each remote change, retain in a protected change or incident record:

- operation ID, endpoint ID, requested operation and target, creation time,
  target-snapshot digest, terminal state/disposition, manifest digest, and the
  closed output-summary categories and termination when present;
- the relevant policy revision and the independent post-operation inventory
  and compliance read-back; and
- if recovery was involved, the fact that it was `report-pending` or
  `result-pending`, the time connectivity was restored, and the final Owner
  receipt state.

Never retain cookies, CSRF or idempotency values, enrolment/device-session
credentials, private keys, raw endpoint requests, journal contents, raw
Homebrew output, or copied database rows. Read and export audit events under
**Activity > Audit log**. There is no Owner HTTP endpoint for outbox state, raw
output chunks, or journal records.

## 6. Observe devices and compliance

The Owner read surfaces are:

- `GET /api/v1/devices` and `GET /api/v1/devices/{deviceId}` for lifecycle
  state;
- `GET /api/v1/devices/{deviceId}/inventory/homebrew` for the separately
  authorized inventory projection;
- `GET /api/v1/devices/{deviceId}/compliance/homebrew` for the
  privacy-minimal compliance projection;

For remote-operation state, use the runbook in the preceding section. An
offered or acknowledged operation is never proof that Homebrew changed on a
device; require the terminal target result and the separate inventory and
compliance read-back.

The server keeps everything an MDM device reports in its app, profile,
certificate and user lists; none has an item limit. The one guard is the size of
a device's reply to a command. A reply over 7 MiB is recorded as a failed
command with the reason, none of it is stored, and the device's queue carries on.
A request over 14 MiB is refused without being read.

Read audit events under **Activity > Audit log**. There is no Owner HTTP
endpoint for outbox state. For local development investigation only, use the
Compose PostgreSQL console:

```sh
docker compose exec postgres psql -U brewmdm_migration -d brewmdm
```

Keep queries read-only and do not copy credentials, device-session material,
raw endpoint payloads, or user-controlled data into logs or evidence.

### Setup tasks on the device record

The Overview tab of an enrolled Mac's record lists four setup tasks: **Enrolment**, **BrewMDM agent**, **First policy** and **Required software**. Each shows its state, the evidence behind it, when that evidence was made and the next step. Anyone with `fleet.read` can see them. Nothing is stored for the list: it is read from evidence each time, so reopening the record shows the Mac's current progress. A wiped Mac that enrols again starts a new authentication generation, and evidence from before the wipe completes nothing.

- **Enrolment** is done once the Mac has finished enrolling. It completes no other task.
- **BrewMDM agent** is expected only on a Mac that is matched with an agent device or that an agent package was requested for. A Mac managed through MDM only reads **Not required** and waits for no agent. A match, endpoint activity or an installed package does not prove authenticated agent contact for this enrolment and generation. Unproven contact is **Unknown**, with no evidence time or source. Current package progress, failure or expiry can still show as package evidence.
- **First policy** is **Unknown** unless the agent's acknowledgement is independently tied to this enrolment and generation. On an MDM-only Mac, it is the first configuration profile the Mac acknowledged or declaration it reported valid.
- **Required software** is a signed package assigned to the Mac from the library. With none assigned it is the one-off signed package an operator delivered. When several are required the list shows the one furthest from done and counts the rest. A queued, sent or acknowledged install stays **Waiting** until inventory reports the expected version, or a newer one of an assigned package. Packages a person requests in self-service, and Apps and Books apps, are not counted.

**Failed** means the Mac or the server refused the work or it cannot continue. **Expired** means its time ran out: the command's, or the two hours in which inventory confirms an install. **No contact** means the task has waited `noContactSeconds` (one hour, from `internal/mdm/setupprogress/setup-progress-limits.v1.json`) on a Mac that has not contacted MDM in that time. A failure or an expiry stays shown when the Mac is also out of contact.

The same read is `GET /api/v1/mdm/enrolments/{enrolmentId}/setup-progress`, or `GET /api/v1/devices/{deviceId}/setup-progress` for the Mac an agent device is matched with. Both answer 404 when there is no such Mac enrolment. The device read also answers 404 if the match is ambiguous. An agent credential with `fleet.read` can call both reads.

## 7. Recovery and pre-v1 boundaries

- Recover a person's account through your identity provider. If its service is
  unavailable, there is no local sign-in fallback. Existing device and scoped
  automation authorities do not exchange credentials with the provider.
- A revoked device must be enrolled again. There is no un-revoke operation.
- A database that still holds old local sign-in data cannot upgrade to this
  release. That covers passkeys, invitations, emailed links, recovery codes and
  the development sign-in. Startup and `apply` stop with
  `schema.apply-unavailable` and change nothing. The PostgreSQL server log names
  the tables that hold rows. Export and review them first. Recreate only an
  authorised disposable database, never a staging or evidence-bearing one.
- A schema change reaches an existing database through the forward migration
  chain ([section 1](server-operations.md#migration-interruption-budgets)). There are no dual-read paths or compatibility promises
  before the first release. A developer database may still be wiped; a staging
  or evidence-bearing database is not reset for a schema change.
- A single control plane node is the default. You can
  [run more than one](guide/self-hosting/high-availability.md) on one database. The
  control plane does not ship TLS termination, a load balancer, database failover,
  a public distribution channel or production endpoint-update roots.
- The scheduled macOS containment service remains local policy-delta
  reconciliation. It must not be treated as remote-operation polling or a
  generic command executor.
- Remote Homebrew operations are limited to the typed operation matrix above.
  They are not a generic shell, launchd, or root-helper command facility.
  [Managed scripts](device-administration.md#managed-scripts) are separate: an
  approved script runs on a Mac as root by default, or as the signed-in user.

Before relying on a route or behaviour, compare this guide with the running
service's OpenAPI document, the exact protocol limits source, and the current
release evidence. A local `just check` validates repository artifacts and
local test gates; it is not a substitute for deployment-specific or
device-specific evidence.

### Stored declarations Apple's schema refuses

Saving, revising, assigning and enabling check a declaration payload against the pinned Apple schema: required keys,
value types, choices, bounds and Apple's stated presence rules, at every depth of a nested value. A declaration stored
before a check existed stays delivered and is never rewritten. To find and repair one:

1. Run `brewmdmd declaration-payload-report`. It only reads, and prints one line per assigned declaration with the
   key path and a fixed reason, never a value. Assigning or enabling names the same declaration and key.
2. Save a corrected revision (the console's Edit where the type has it, or `POST /api/v1/mdm/declarations` with the
   declaration's id, class, type and identifier), or unassign the declaration, which is always allowed.

These refusals are the server's own. What a device reports about a delivered declaration is on the device and
declaration status views.

### Building behind a TLS proxy

On a build host with a private HTTPS trust root, set `BREWMDM_BUILD_CA_BUNDLE` to the path of its trusted CA bundle when running `just image` or `just check`. BuildKit mounts the PEM bundle during dependency downloads. The runtime image uses its distribution CA bundle.
