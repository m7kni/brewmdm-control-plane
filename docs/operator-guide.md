---
kind: reference
reader: operator
---

# BrewMDM operator guide

This guide describes the current **pre-v1** control plane. It is an operator
reference for the checked-out source and its local Compose stack, not a
production deployment guide or a claim of a released endpoint product.

The running service publishes its route contract at
`/api/v1/openapi.json`. Treat that document and the exact
`brewmdm-protocol/schema/*-limits.v1.json` files as authoritative for request
shapes, limits, timeouts, pagination, and retry behaviour. This guide
intentionally does not repeat those numeric protocol bounds.

For bounded scheduler receipt, lease, due, failure, retry, and alert handling,
use the [maintenance health runbook](runbooks/maintenance-health.md).
For OTLP signals, per-dependency probes, starter thresholds, and the example
dashboard/alert pack, use the [control-plane monitoring guide](monitoring.md).

This page holds the configuration reference and ADE host token custody. The rest of the guide is on
these pages:

- [Run a local control plane](local-control-plane.md)
- [Agent credentials](agent-credentials.md)
- [Privacy for operators](operator-privacy.md)
- [Device administration in the console](device-administration.md)
- [Approve and run scripts](device-administration.md#managed-scripts)
- [Server operations](server-operations.md)
- [Back up and restore a self-hosted instance](backup-and-restore.md)

## Audit a manual script run

In **Configuration > Scripts and checks**, a group-limited Operator can run a revision approved
for another group. Approval covers the exact revision. The Operator's role
covers the target Macs. Recurring group assignments and their retries stay in the assigned group.

Find `managed-script.run-requested` for the script and revision. Match its
actor and timestamp to the `access.delivery.decision` for each target. Follow
that decision's request ID to the delivery decision. Check the approving
assignment, the requester's role assignment, the target and any credential use.
A one-off approval has no approving assignment. Neither a one-off approval nor
a package step approves other requests. The audit omits script bodies, parameter
values and output.

The server checks each requester again even when the Mac fetches cached work.
A different approval for the same revision can keep a request valid. A Mac can
still report work already issued without restoring anyone's access.

## ADE host token custody

This host-only interface imports an already decrypted ADE server-token JSON file.
It does not generate or import the token-decryption private key, accept CMS files,
provide console onboarding, or perform device/profile operations. MDM remains
absent by default; the existing complete MDM configuration must be enabled for
these commands. Run with the instance's application database role and wrapping-key
configuration, never with the schema-owner role.

```sh
brewmdmd mdm-import-ade /absolute/canonical/private/ade-token
brewmdmd mdm-ade-account
```

The token file must be a nonempty regular file of at most 65,536 bytes, owned by
the process's effective UID with no group/world permissions. Every path component
is opened through a kernel no-follow descriptor walk. Relative or unclean paths,
parent/leaf symlinks, directories, FIFOs and foreign-owned files are refused.
Success is silent. Do not paste token fields into arguments, shell traces, logs,
audit values or evidence; obtain/remove any real import file only through a
separately authorized credential-handling ceremony.

The product client verifies the exact candidate token via read-only fixed-origin
`GET /session` and `GET /account`. Authenticated `server_uuid`, `server_name`,
downloading-account hint and exact token expiry are sealed together under a
dedicated ADE purpose. PostgreSQL's expiry column is only a microsecond-truncated
projection; token usability and renewal alarms use the authenticated exact expiry.
The account command returns only server UUID/name and exact expiry, never OAuth
parts, Apple session data, account hint or the upstream account document.

Renew against the existing Apple MDM server. A changed server name with the same
UUID is allowed. A different UUID is not renewal and is refused unless a separately
authorized host source-change ceremony names the exact new UUID:

```sh
brewmdmd mdm-import-ade /absolute/canonical/private/ade-token --confirm-server-change=exact-new-server-identifier
```

There is no generic `--yes` or `--force` override. The prior sealed token must
still authenticate even if expired; SQL metadata cannot authorize continuity. A
changed authenticated downloading-account hint additionally requires the explicit
`--acknowledge-account-hint-change` flag. Password changes or departure from the
Apple organization can invalidate the token before its recorded expiry.

An import rotates immutable token records atomically, retains all predecessor
ciphertext and clears both active ADE cursor fields. Cancellation, expiry, stale
base, account failure or transaction/commit failure leaves the old binding and
cursor intact. No device reassignment, profile assignment, enrolment, observation
deletion or Apple portal change occurs. Coordinate persisted sync/source-change
and worker-version fencing separately; a successful import is not a successful
fleet fetch. The five-minute operation and five-second database lock bounds do not
permit automatic retries after an ambiguous commit.

Migration 039 preserves every prior-valid ADE row and cursor unchanged in
quarantine, including unsupported locators and reserved PostgreSQL references with
UUID-looking versions. It invents no identity, expiry, account hint or ciphertext.
Host import refuses quarantine before opening the candidate file, envelope activity
or provider calls. It cannot replace a quarantined row with a fresh token; do not
edit/delete the row, backfill metadata, read a historical token key, or reset the
database to bypass it. Legacy conversion/recovery needs a separately authorized,
independently witnessed source/identity contract. New quarantine, partial shapes,
legacy-to-legacy updates and sealed-to-quarantine downgrades are rejected.

The authenticated expiry accessor supplies the existing 60/30/14/7-day alarm
seam, including expired-token renewal attention. It does not deliver notifications;
generic notifications/logs must not expose account hints or credential bytes.
Retain immutable custody until a separately reviewed retention/erasure policy.
To import a token in the console instead, use
[Manage ADE token](guide/apple-mdm-onboarding/index.md). Then check that the next
device sync succeeds.

## Configuration reference

This reference names the environment keys read directly by the server and its
sidecars. It gives input shapes and code defaults, not deployment settings.
Environment keys carry only what the server needs to start: databases, listen
addresses, origins, keys and secret references. Every finished feature ships
on with no key, and every other setting is a runtime setting an Owner edits in
the console under Settings > All settings > Features (see "Runtime settings" below).
"From the protocol limits" means the default or bound comes from the
`*-limits.v1.json` files. The Slack destination file key is listed separately
from the environment. `TestOperatorGuideNamesEveryEnvironmentKey` in
`internal/config` checks for complete key names in this section against non-test
Go source under `internal/` and `cmd/`.

Terms used in the tables:

- **Canonical base64url, 32 bytes**: unpadded URL-safe base64 that decodes to
  exactly 32 bytes and re-encodes to the same text.
- **Canonical positive integer**: decimal digits with no sign, no leading zero,
  no whitespace, and a value of at least 1.
- **Canonical absolute path**: absolute, already cleaned (no `..`, no doubled
  or trailing separator), and not the filesystem root.
- **Database URL**: a `postgres` or `postgresql` URL with a user and a host.
  Server identity must be verified (`sslmode=verify-full`). The one exception is
  `sslmode=disable` against `postgres`, `localhost` or `127.0.0.1` when
  `BREWMDM_DEPLOYMENT_ENVIRONMENT` is `development`.

### Process, database and runtime

Before the first Owner can sign in, provision PostgreSQL authorities for the
application, migration runner and receipt maintenance, the public HTTPS origin,
and the custody material and image-local paths marked required below. Use
verified PostgreSQL TLS in production, supplying the CA file and secret values
through deployment custody. Register the exact redirect at the identity provider
before starting the daemon. For a fresh install, configure the
[first everyday Owner](local-control-plane.md#first-owner-sign-in) at startup. The emergency Owner is
separate and is not required to serve a fresh install with that input. Keep the
[startup binding](#oidc-startup-binding) and its [custody](#oidc-custody) available
on every restart, including after a database restore. An Owner cannot repair
those inputs from Settings because sign-in depends on them.

| Key | Required | Default | Validation | What it enables |
| --- | --- | --- | --- | --- |
| `BREWMDM_HTTP_ADDR` | required | none | Explicit host and port | The address the control plane listens on |
| `BREWMDM_TRUSTED_PROXY_CIDRS` | optional | unset, so no proxy is trusted | Comma-separated canonical CIDR prefixes, none covering every address; set together with `BREWMDM_CLIENT_ADDRESS_HEADER` | The networks your reverse proxy or tunnel connector connects from (see "Client addresses behind a proxy") |
| `BREWMDM_CLIENT_ADDRESS_HEADER` | optional | unset | A header name; set together with `BREWMDM_TRUSTED_PROXY_CIDRS` | The header in which that proxy names the client, for example `X-Forwarded-For` |
| `BREWMDM_PUBLIC_ORIGIN` | required | none | Exact canonical HTTPS origin | The browser origin and base for the registered OIDC callback |
| `BREWMDM_RELEASE_VERSION` | required | none | No leading or trailing whitespace, no tab or line break | The release label carried in telemetry and by the sidecar binaries |
| `BREWMDM_DEPLOYMENT_ENVIRONMENT` | required | none | One of `development`, `test`, `production` | Selects the security posture, including database identity and advisory override checks |
| `BREWMDM_TELEMETRY_ENVIRONMENT` | optional | Unset inherits `BREWMDM_DEPLOYMENT_ENVIRONMENT` | Exactly one of `development`, `test`, `preprod`, `production`; empty and unknown values are refused | Sets the control plane's `deployment.environment.name` resource label and the Faro environment at startup without changing any security settings |
| `BREWMDM_ADE_FIXTURE_VERIFY_AT` | test only | none | RFC 3339 time | Read only by binaries built with the `brewmdm_ade_fixture` tag, and only inside a test binary: the verification clock of the synthetic ADE MachineInfo fixture. Production builds do not contain the code that reads it; never set it in a deployment |
| `BREWMDM_LOG_LEVEL` | optional | `info` | One of `debug`, `info`, `warn`, `error` | Minimum level of the structured log |
| `BREWMDM_FARO_COLLECTOR_URL` | optional | Unset or empty disables Faro | `https://faro-collector-<region>.grafana.net/collect/<public-app-key>` with letters, digits, underscores or hyphens in the key. No credentials, port, query or fragment. | The console publishes this URL to browsers and permits connections to this collector origin. Use only the public ingestion key. The enrolment portal stays separate. |
| `BREWMDM_FARO_REPLAY_ENABLED` | optional | `false` | Exactly `true` or `false`. Setting `true` requires a collector URL. | Permits the console to send session replay to the configured collector. Restart the daemon after changing either Faro setting. |
| `BREWMDM_TRACE_SAMPLE_RATIO` | optional | `1` | A plain decimal from `0` to `1` inclusive (`0`, `0.25`, `1`); anything else refuses to start | The share of request traces the server keeps and exports, including requests that continue an inbound trace (their inbound sampled flag is ignored); probe paths are never traced (see `docs/monitoring.md`, "Trace defaults") |
| `BREWMDM_DATABASE_URL` | required | none | Database URL | The application database authority; the asset sidecar reads the same key but applies stricter rules (see "Sidecar listen addresses") |
| `BREWMDM_MIGRATION_DATABASE_URL` | required | none | Database URL | The migration authority used by the forward migration chain |
| `BREWMDM_RECEIPT_MAINTENANCE_DATABASE_URL` | required | none | Database URL whose user is the dedicated receipt-maintenance login; no multi-host fallback and no session or role override query parameters | The receipt-pruning job (see "[Receipt-maintenance database authority](server-operations.md#receipt-maintenance-database-authority)") |
| `BREWMDM_ENDPOINT_UPDATE_PACKAGE_ROOT` | required | none | Canonical absolute path | The local root for staged endpoint-update packages; not a credential, URL or executable |

#### Client addresses behind a proxy

Behind a reverse proxy every request arrives from the proxy, so the server cannot
tell clients apart and its limits on anonymous routes, sign-in starts included,
are shared by everyone. Set both keys above to give each client its own limit: 60 sign-in starts
a minute from one address. Enrolment requests from clients the server cannot tell apart share ten
times the allowance of one address.

List only networks that your proxy alone connects from: any host there can name
any client. The header is read from a listed peer only, from its right-hand end,
past listed addresses. Use a header your proxy sets or appends to on every
request. Behind a Cloudflare tunnel that is `Cf-Connecting-Ip`, with the network
the connector reaches the server on.

### OpenTelemetry

These are the OpenTelemetry keys read by BrewMDM itself. The SDK handles other
exporter settings. See [Control-plane monitoring](monitoring.md#closed-resource-environment-configuration)
for the accepted resource attributes and how resource validation failures are handled.

| Key | Required | Default | Validation | What it enables |
| --- | --- | --- | --- | --- |
| `OTEL_RESOURCE_ATTRIBUTES` | optional | unset, so this key supplies no attributes | Comma-separated pairs from the closed list in the monitoring guide; no duplicates or conflicts with process identity | Supplies a service name or asserts process identity fields for all telemetry signals |
| `OTEL_SERVICE_NAME` | optional | The resource service name if supplied, otherwise the binary's built-in name | The built-in service name, optionally suffixed with the deployment posture; both supplied names are validated even when one is overridden | Overrides the service name from resource attributes |
| `OTEL_EXPORTER_OTLP_ENDPOINT` | optional | The SDK default collector endpoint | Base endpoint URL, interpreted by the OTLP HTTP exporters | Sets a shared exporter destination; its presence triggers a startup trace export check |
| `OTEL_EXPORTER_OTLP_TRACES_ENDPOINT` | optional | Inherits the shared exporter destination, with the SDK's trace path | Trace endpoint URL. The OTLP HTTP trace exporter uses its path as given, or `/` if omitted | Overrides the trace destination only; its presence also triggers the startup trace export check |

A failed startup trace export check emits a warning rather than refusing startup.

### Migration budgets

Each key takes canonical positive whole seconds. See "[Migration interruption
budgets](server-operations.md#migration-interruption-budgets)" for when to widen them.

| Key | Required | Default | Validation | What it enables |
| --- | --- | --- | --- | --- |
| `BREWMDM_MIGRATION_LOCK_TIMEOUT_SECONDS` | optional | 5 | 1 to 2147483 | How long a starter waits for the migration advisory lock |
| `BREWMDM_MIGRATION_STATEMENT_TIMEOUT_SECONDS` | optional | 60 | 1 to 2147483 | The per-statement budget inside a migration transaction |
| `BREWMDM_MIGRATION_APPLY_TIMEOUT_SECONDS` | optional | 120 | 1 to 9223372036 | The budget for the whole pending apply |

### Keys and custody

All secret inputs are canonical base64url key material. A reference or version
names where a key lives; the key itself is only ever an environment value for
the process, never a file in the repository.

| Key | Required | Default | Validation | What it enables |
| --- | --- | --- | --- | --- |
| `BREWMDM_POLICY_WRAPPING_KEY` | required | none | Canonical base64url, 32 bytes; distinct from every pre-authorised enrolment key | Wraps policy custody |
| `BREWMDM_DEK_WRAPPING_KEY_VERSION` | required | none | Canonical positive integer up to 2147483647 | Names the current data-encryption wrapping key |
| `BREWMDM_DEK_WRAPPING_KEY` | required | none | Canonical base64url, 32 bytes | Wraps data-encryption keys |
| `BREWMDM_DEK_PREVIOUS_WRAPPING_KEY_VERSION` | optional | unset | Set together with the previous key; lower than the current version | Lets rows sealed under the previous key still open during a rotation |
| `BREWMDM_DEK_PREVIOUS_WRAPPING_KEY` | optional | unset | Set together with the previous version; canonical base64url, 32 bytes | The previous data-encryption wrapping key |
| `BREWMDM_SBOM_ATTESTATION_SOURCE_ID` | required | none | Canonical lower-case UUID, not all zero | Identifies the SBOM attestation source |
| `BREWMDM_SBOM_ATTESTATION_WRAPPING_KEY_REFERENCE` | required | none | Begins with `brewmdm.sbom-attestation/1/`, at least one more character, at most 255 characters in all, no tab or line break | Names the independent SBOM attestation key namespace |
| `BREWMDM_SBOM_ATTESTATION_WRAPPING_KEY` | required | none | Canonical base64url, 32 bytes; different from the policy and data-encryption keys | Wraps SBOM attestation key material |

### SBOM validator tools

Signed SBOM export uses the three paths below. All three are
required at startup. Each takes a canonical absolute path to an installed
executable or archive, with no tab or line break.

| Key | Required | Default | Validation | What it enables |
| --- | --- | --- | --- | --- |
| `BREWMDM_JAVA_EXECUTABLE_PATH` | required | none | Canonical absolute path | The Java runtime the validators run under |
| `BREWMDM_JENA_SHACL_PATH` | required | none | Canonical absolute path | The SHACL validation tool used for SPDX |
| `BREWMDM_SPDX_TOOLS_JAR_PATH` | required | none | Canonical absolute path | The SPDX tools archive |

### OIDC custody

All five custody inputs are required for startup, alongside the issuer,
client and redirect inputs below. Use the [required reference formats](guide/self-hosting/identity-provider.md#values-you-give-the-server)
and supply the encoded secret and key separately.

| Key | Required | Default | Validation | What it enables |
| --- | --- | --- | --- | --- |
| `BREWMDM_OIDC_CLIENT_SECRET_REFERENCE` | required | none | `secret://oidc/<name>` | Names the OIDC client secret in custody |
| `BREWMDM_OIDC_CLIENT_SECRET_VERSION_LOCATOR` | required | none | `version/<number>` | Names the version of that secret |
| `BREWMDM_OIDC_CLIENT_SECRET_MATERIAL` | required | none | Canonical base64url of any non-zero length | The client secret itself |
| `BREWMDM_OIDC_ATTEMPT_KEY_REFERENCE` | required | none | `attempt-key://oidc/<name>/version/<number>` | Names the sign-in attempt key in custody |
| `BREWMDM_OIDC_ATTEMPT_KEY` | required | none | Canonical base64url, 32 bytes | Protects in-flight sign-in attempts |

### OIDC startup binding

The server and `brewmdmd oidc-config` deployment commands require the provider
and custody keys together. Configure the emergency subject and claim together
if you use emergency access. The server binds these trust inputs before it
publishes any route. An unchanged stored binding can restart without the provider;
initial binding needs provider discovery. Changes to the binding require `preflight`
and offline `apply`. Give each environment its own provider registration and
versioned custody, not the local Compose example.

The first everyday Owner email is an install input, not a binding input.
It is read at startup and can change before the first everyday Owner is
established. The grant is single use in the database's history. An archive
from before any everyday Owner may still qualify after restore. Earlier
releases did not keep a durable first-Owner history marker; upgrading one
is not first setup. See the [first Owner runbook](runbooks/first-owner-bootstrap.md)
for the provider trust this requires.

If startup reports `brewmdm.refusal` with `error.subsystem=oidc-binding` and
`error.type=oidc.binding-mismatch`, the server has not begun serving and the
stored binding is unchanged. The event does not report configured values.
The startup CLI log can report the same cause as `error.cause=oidc.binding-mismatch`.
Restore the exact inputs and secret versions that match the stored binding, or
follow the procedure below if the change was intentional. If the stored inputs
are right and only the provider's registration, assignment or claim is wrong,
repair that at the provider without changing the binding.

A binding established without emergency access can rotate custody without adding
an emergency selector if the issuer and client stay the same. Offline apply
cannot remove a configured emergency selector or switch to a different issuer
or client without one.

To set or change the binding:

1. Before changing a retained binding, save the protected database archive with
   its matching deployment configuration, custody versions and image digest.
   Verify the archive before relying on it. For a historical upgrade from a
   schema before migration 164, first use an intermediate release that applies
   migration 164 and still serves the existing sign-in. Check `/readyz` on that
   release before preparing the binding. This upgrade step is not a way to
   recover access to a database already serving OIDC-only sign-in.
2. While the server runs, run `brewmdmd oidc-config preflight` with this
   release's binary and the candidate trust inputs. It checks custody and
   provider discovery, then stages one candidate row. It never changes the
   schema, the active binding or a session. If preflight fails, leave the
   serving process running. A passing preflight does not prove that the provider
   accepts the configured callback or supplies the required ID token claims.
3. Stop the server and run `brewmdmd oidc-config apply` with the same binary
   and keys, before the candidate expires. The candidate lasts as long as an
   OIDC sign-in attempt (`authorizationAttemptLifetimeSeconds` in the pinned
   protocol limits); after that, run `preflight` again. `apply` first applies
   any migration still pending for its release, then switches the binding
   without contacting the provider. A binding refusal leaves the active binding
   as it was, but schema steps may already have committed. Repeating an apply
   that committed does not change the binding again.
4. Start the server with the new inputs and verify readiness, then verify Owner
   sign-in. If emergency access is configured, include the reserved Owner in the
   [cutover witness](runbooks/first-owner-bootstrap.md#cutover-witness). Protect
   and verify a new matching archive for the resulting deployment.

If `apply` was interrupted or its result was lost, do not assume that the previous
binding or schema is still active. Keep the server stopped. Use the full
`brewmdmd recovery-check` with the corresponding release and inputs to verify the
stored schema and binding without starting the application. If you cannot confirm
which release and inputs match, preserve the database and escalate to the recovery
owner. Do not start either image as a probe.

After a committed binding change, prefer repairing forward. For a self-hosted
restore, follow the [matched restore procedure](backup-and-restore.md#back-up-and-restore-a-self-hosted-instance)
with the saved configuration, image and database together.
A rehearsal is not authority to replace a serving database. Do not start the
previous image against a changed binding or bring back local sign-in.

The upgrade that removes the stored passkeys, invitations and recovery codes has
no way back in place. Afterwards the previous image refuses the database. To go
back, stop the server and restore the backup you took before the upgrade, with the
image and configuration that belong to it. Anything written after that backup is
lost, including revocations, so make them again before you serve.

On a schema from before migration 164, `preflight` and `apply` both exit
non-zero with `schema.upgrade-required` without changing the database or
contacting the provider. Use the intermediate release in step 1 first.

A database that carries a non-production OIDC seed or a development sign-in
credential is not eligible for cutover. The schema upgrade in startup and
`apply` refuses it, even when the candidate uses the same provider. It does not
convert the seeded Owner into an ordinary Owner or clear the evidence of
development use. Use a database with verified provenance for the cutover. Do not
delete a marker or reset an evidence-bearing database to get past this check.

| Key | Required | Default | Validation | What it enables |
| --- | --- | --- | --- | --- |
| `BREWMDM_OIDC_ISSUER` | with the startup binding | none | Exact HTTPS issuer: no user info, query, fragment or explicit `:443` | The one identity provider issuer |
| `BREWMDM_OIDC_CLIENT_ID` | with the startup binding | none | Exact value: no surrounding whitespace or control character | The OIDC client for this deployment |
| `BREWMDM_OIDC_REDIRECT_URI` | with the startup binding | none | Exact `BREWMDM_PUBLIC_ORIGIN` followed by `/api/v1/auth/oidc/callback` | The callback registered for that client |
| `BREWMDM_OIDC_FIRST_OWNER_EMAIL` | optional | unset | Exact, bare email address | Names the first everyday Owner for fresh-install sign-in |
| `BREWMDM_OIDC_BREAK_GLASS_SUBJECT` | with emergency access | none | Exact value: no surrounding whitespace or control character | The client-specific subject reserved for the emergency Owner |
| `BREWMDM_OIDC_BREAK_GLASS_CLAIM` | with emergency access | none | Printable ASCII without space, quote or backslash; not a standard OIDC, profile, group or role claim | The dedicated top-level ID token claim for the emergency Owner |
| `BREWMDM_OIDC_BREAK_GLASS_CLAIM_VALUE` | optional | unset | Exact UTF-8 text without NUL | Also accepts that claim as the exact string or a list containing only that string |

JSON Boolean `true` remains an accepted entitlement for the verified,
reserved subject. Omit the optional key to accept only that form. Use raw
`True` if the provider sends the string `"True"` or the list `["True"]`; do not
set the key to a JSON string or list. The process does not trim, fold case or
interpret quotes. An explicitly empty value matches an empty claim string
(or a list with just that empty string), not an absent claim or an empty list.

Adding, changing or removing the value on an existing binding requires the
same `preflight` and `apply` procedure. A value-only change keeps the protected
Owner but ends its existing sessions and the machine grants it minted. The
active selector holds the value as plain text. Treat database backups as
private and do not enable PostgreSQL parameter or verbose error logging for
these writes.

### Mail quota custody

Report mail derives each recipient's send quota from this key. On upgrade, carry
`BREWMDM_MAGIC_LINK_DELIVERY_KEY` and `BREWMDM_MAGIC_LINK_DELIVERY_KEY_VERSION`
over unchanged as the new key and version. Preflight compares them when both sets
are present. Remove the old variables before binding apply or startup. A different
key would start every recipient's quota again.

| Key | Required | Default | Validation | What it enables |
| --- | --- | --- | --- | --- |
| `BREWMDM_MAIL_QUOTA_KEY` | required | none | Canonical base64url, 32 bytes | Derives the email recipient quota key |
| `BREWMDM_MAIL_QUOTA_KEY_VERSION` | required | none | Canonical positive integer up to 2147483647 | Names the mail quota key |

### Retired sign-in inputs

Remove these inputs from the serving process and from `oidc-config apply`.
Both refuse them even when their value is empty, unlike the warning-only keys
listed under "Retired keys". The startup refusal reports only the key name in
`config.key`, not its value. The two delivery quota inputs are accepted by
`oidc-config preflight` only for the comparison described under "Mail quota
custody". Removing the inputs does not remove the historical PostgreSQL role
that the migration chain still needs.

| Former use | Refused keys |
| --- | --- |
| Development sign-in | `BREWMDM_DEV_AUTH_ENABLED`, `BREWMDM_DEV_AUTH_CREDENTIAL_PATH`, `BREWMDM_DEV_AUTH_OWNER_USER_ID` |
| Non-production OIDC seed | `BREWMDM_NONPRODUCTION_OIDC_SEED_ENABLED`, `BREWMDM_NONPRODUCTION_OIDC_SEED_ISSUER`, `BREWMDM_NONPRODUCTION_OIDC_SEED_CLIENT_ID`, `BREWMDM_NONPRODUCTION_OIDC_SEED_REDIRECT_URI`, `BREWMDM_NONPRODUCTION_OIDC_SEED_OWNER_SUBJECT` |
| Emailed sign-in | `BREWMDM_MAGIC_LINK_DELIVERY_DATABASE_URL`, `BREWMDM_MAGIC_LINK_DELIVERY_KEY`, `BREWMDM_MAGIC_LINK_DELIVERY_KEY_VERSION`, `BREWMDM_MAGIC_LINK_ROOT_KEY`, `BREWMDM_MAGIC_LINK_KEY_VERSION` |

### Pre-authorised enrolment custody

Optional as a configuration. When any key here is set, the current key and
version must both be set, and a previous key and version are set together or
not at all. The previous version is always lower than the current version. All
key material is canonical base64url, 32 bytes, and no key may equal another key
in this section or the policy wrapping key.

Before you upgrade, check whether the deployment sets a lookup key without the
response wrapping key that earlier releases also needed. Earlier releases
refused to start that way. Now the lookup key alone serves the enrolment claim
route and issues the agent token at employee sign-in, with three effects:

- An unexpired token already in the database can be redeemed again. Revoke any
  that you do not want used.
- Startup checks the lookup key version of every stored token, spent ones
  included. It refuses to start if one of those versions is not configured.
- To keep the server from issuing or redeeming these tokens, leave the lookup
  key unset.

| Key | Required | Default | Validation | What it enables |
| --- | --- | --- | --- | --- |
| `BREWMDM_PREAUTHORIZED_ENROLLMENT_LOOKUP_KEY_VERSION` | with the lookup key | unset | Canonical positive integer up to 32767 | Names the current lookup key |
| `BREWMDM_PREAUTHORIZED_ENROLLMENT_LOOKUP_KEY` | with its version | unset | Canonical base64url, 32 bytes | Keys the blind lookup of a pre-authorisation |
| `BREWMDM_PREAUTHORIZED_ENROLLMENT_PREVIOUS_LOOKUP_KEY_VERSION` | with the previous key | unset | Canonical positive integer below the current version | Names the previous lookup key during rotation |
| `BREWMDM_PREAUTHORIZED_ENROLLMENT_PREVIOUS_LOOKUP_KEY` | with its version | unset | Canonical base64url, 32 bytes | Keeps older lookups resolving during rotation |

### Email

Outbound email starts unconfigured.
First Owner sign-in does not require an email provider. Go to Settings > All settings > Features > Outbound email to configure the sender and choose the Cloudflare
API or the fixed Cloudflare SMTP relay with implicit TLS. A save replaces the
credential; Settings never shows it again. Send a test before restarting the
server to apply the saved connection to notifications and scheduled reports.
A disconnect takes effect at the same restart boundary, without removing
schedules or subscriptions.

For an upgrade from host configuration, keep the old mail credential in its
existing custody until the Settings test passes. After upgrading the OIDC-only
server, re-enter the connection in Settings, test it, restart the server and
confirm that Settings no longer shows a restart pending. Then remove the
obsolete mail environment inputs and revoke the old credential if it was
replaced. Invitation and recovery delivery are not part of this connection.

### Package storage

Packages are kept in the server's directories until you choose a bucket in Settings > All settings > Features > Package
storage. A save tests the bucket first, replaces the credential and takes effect when a node next
starts. Copy the stored packages before you restart: see
[shared package storage](guide/self-hosting/package-storage.md#shared-package-storage).

### Notification destinations

Before upgrading from a release with file-backed destinations, open Settings > All settings > Notifications. Edit each email or Slack destination that says Service configuration.
Choose Enter destination now and re-enter the existing recipient or webhook.
Save the same destination rather than creating another one, then send a test. This
keeps the subscriptions and delivery history attached to it.

After the upgrade, an untouched legacy destination remains visible as needing
re-entry but cannot send. Use Edit to complete the same conversion. Do not
remove the old private files or mounts until all destinations have been
re-entered and tested. The new server does not read them.

### Maintenance tuning

In Settings > All settings > Features, open Database maintenance to set the cadence and
batch size for each cleanup job. A waiting job picks up a new cadence within
about half a minute. A new batch size applies at the next pass. A retry of a
transient-state cleanup keeps the batch size recorded when it started.

The six former environment variables are ignored (see "Retired keys").
The invitation job no longer runs. Its past runs stay recorded.

### Advisory provider

The vulnerability advisory providers ship on. Whether the server contacts them
is the `advisory.providersEnabled` runtime setting (Settings > All settings > Features), which
an Owner can turn off: the daily refresh sends package names and versions from
the fleet to these public services. The four base URL keys are accepted only
when the environment is `test`; in every other environment the provider uses
its built-in public endpoints.

| Key | Required | Default | Validation | What it enables |
| --- | --- | --- | --- | --- |
| `BREWMDM_ADVISORY_OSV_BASE_URL` | optional, test only | the public endpoint | Base URL with a scheme and host, no user info, query or fragment | Points the OSV client at a test double |
| `BREWMDM_ADVISORY_NVD_BASE_URL` | optional, test only | the public endpoint | Same | Points the NVD client at a test double |
| `BREWMDM_ADVISORY_EPSS_BASE_URL` | optional, test only | the public endpoint | Same | Points the EPSS client at a test double |
| `BREWMDM_ADVISORY_KEV_BASE_URL` | optional, test only | the public endpoint | Same | Points the known-exploited-vulnerabilities client at a test double |

### External device metadata

Intune starts disconnected. The default sync interval is one hour.
In **Settings > All settings > Features > Intune connection**, an Owner can supply the tenant
ID, application ID, client secret and sync interval. Grant the application
Microsoft Graph application permissions `DeviceManagementManagedDevices.Read.All`
and `Device.Read.All` and give admin consent in that tenant. The connection
reads metadata only; it does not change devices or publish compliance to Intune.

A **Directory group** rule reads the membership of the matching directory
record. An MDM device matches when its serial number, model, operating system
and version identify one record and one device. The device must have reported
that version since its latest enrolment sign-in. A confirmed agent can use this
match or keep its own directory match during an update or after MDM checkout.
An agent can also use its own directory match if no MDM enrolment holds its
serial number. Otherwise its directory membership is unknown.

Restart the server after saving or rotating credentials to start the new
schedule. Before restarting, a replaced worker stops starting new reads and
its old observations stop appearing as current. Disconnect does not require
a restart to stop new reads. Reconnecting the same tenant keeps its saved
bindings, but the new connection starts without a current result. A different
tenant does not inherit those bindings. Check the last successful sync and any
failure advice in Settings before retiring the previous secret in Microsoft
Entra. Earlier environment-only connections must be entered once in Settings;
their retained observations are not shown as current.

### Apple MDM

BrewMDM supports macOS 27.0 and later for MDM, including imperative
inventory and profile delivery. This is the product support floor, not the
first macOS version on which Apple provides those commands.

As an Owner, open **Settings > Push certificate**.
Select **Create signing request**, then **Download signed request**. Submit the
request in the Apple Push Certificates Portal and download the certificate.
Back in BrewMDM, fill in **Apple Account hint**, choose the file under
**Returned certificate** and select **Save push certificate**. Renew the existing certificate with the same
Apple account. Uploading a certificate with a different topic is refused because
already enrolled devices keep their original push identity. The validated
certificate sets the topic, and the server selects the active version from
instance custody without a restart.

The deployment owns the device and asset origins, the online SCEP issuing
authority and the signing-service credential. None is editable in this wizard.
The SCEP root key stays offline. The console lists these prerequisites separately
from the active push credential and does not claim live Apple connectivity.
With host infrastructure in place, every finished MDM capability runs with no
feature switch: declarative status
subscriptions and custom predicates, the declarative profile route, profile
layering, Apps and Books location setup, remote operations, iOS Settings and
device commands, Activation Lock escrow, and the scheduled ADE device sync (which
does nothing until an ADE token is stored). Settings > All settings > Features shows each
capability's state and what still needs setup.

FileVault escrow runs wherever Apple device management is configured. A Mac
must send the recovery key itself, as Apple documents; other shapes are
rejected and shown as unusable escrow. A person with fleet-wide `device-secrets.reveal` can reveal
it from the Mac's enrolment configuration after confirming their sign-in in
place. To let an agent reveal it once, the credential's issuing Owner must
review and approve the current generation on that same Mac's enrolment. The
credential needs the explicit Device secrets grant. The approval expires, cannot
be used on another Mac or key, and does not change the browser reveal.

A rotation that is queued or sent but not yet answered does not stop a reveal:
the escrowed key keeps working until the Mac reports its new key. Once the Mac
reports it, a reveal waits until the Mac confirms the new key.

An Owner can turn on Rotate a FileVault recovery key after reveal in
Settings > All settings > Features. The server then rotates a Mac's key a set time after it is
first revealed: one hour unless an Owner changes it. Revealing the same key
again does not restart the timer. The setting ships off.

Connect or rotate Apple Business in [Settings > Setup](#apple-business-connection).
Device details show recorded observations for the effective device management service only.
A recorded match is not proof that the connection is working now.

Settings > All settings > Features reports server setup, not what a particular declaration channel supports.
An enabled declarative channel is served one `com.apple.management.server-capabilities` declaration
(`com.brewmdm.server-capabilities`) if its target supports the type and the client advertises both the type and protocol
version 1.0.0. The server derives the declaration from the running build. An optional feature that needs negotiation is
advertised only if the client also reports it; the current build advertises no optional features. A change to what the
channel is offered revises the declaration. This is separate from Management > Properties: an assigned Properties
declaration is eligible for delivery only if the client advertises that type and the target supports the declaration
and its payload. The server-capabilities declaration is not authored or stored, and a save of that type is refused.
A device picks it up at its next declarative synchronisation. Until then it is listed as pending on the device, and that
is not drift: a deploy that adds or revises it changes no Mac's drift or compliance verdict, and it does not make an
untargeted Mac targeted. A device that fetched it and reports it invalid is drifting. A row of that type stored by an
earlier build is never served and stays pending, and cannot be assigned or targeted by a cohort; unassign it.

Management declarations need no activation: Apple's data model always reports them inactive, so BrewMDM judges them by
validity alone. Author administrator-defined properties as Management > Properties, and name one in an activation's
predicate as `@property(name)`, beside status items as `@status(item)`. The device evaluates the predicate; its status
reasons say why an activation is inactive.

As an Owner, open the Apps and Books row in **Settings > Setup**.
Choose **Register a location**, select the content token and choose **Check
token with Apple**. Check the location and expiry, confirm that no other
management service uses it and choose **Register location**. The token is
sealed and never shown again.

For an incomplete registration, choose **Finish registration**. Replace
an expired or revoked token. For a
registered location, choose **Renew token** and supply a fresh token from
the same location. This keeps its assignments and licence history. See
[Apps and Books](guide/self-hosting/apple.md#apps-and-books-optional).

| Key | Required | Default | Validation | What it enables |
| --- | --- | --- | --- | --- |
| `BREWMDM_MDM_SCEP_CA_SECRET_REFERENCE` | required for device operations | none | Exact non-empty reference | Names the SCEP issuing CA material in the instance's own secret store |
| `BREWMDM_MDM_SCEP_CA_SECRET_VERSION` | required for device operations | none | Exact non-empty version | Names the version of that material |
| `BREWMDM_MDM_ASSET_KEY_REFERENCE` | required for hosted credential asset writes, conversion of existing credential assets, and the asset sidecar | none | `/run/brewmdm/mdm-asset-key` | Read-only file for the dedicated versioned asset key. The daemon can load it without an asset origin or listener. It does not enable authoring or delivery on its own. Provision before upgrading either process. Never put the key itself in the environment. |
| `BREWMDM_MDM_ASSET_ORIGIN` | required for device operations | none | Exact canonical HTTPS origin whose hostname differs from the public origin | The origin that serves declarative assets; the asset sidecar reads the same key |
| `BREWMDM_MDM_DEVICE_ORIGIN` | optional | unset, so device URLs stay on the public origin | Exact canonical HTTPS DNS origin whose hostname neither contains nor is contained in the public or asset hostnames | A separate origin for device-facing MDM and agent requests, restricted to the device allowlist |
| `BREWMDM_MDM_SIGNING_BEARER_REFERENCE` | optional | unset, so signing stays unavailable | Canonical absolute file path | Names the private file holding the signing bearer; the value is the path, never the credential |
| `BREWMDM_MDM_ADE_PROFILE_UUID` | retired | none | Never validated | Ignored. A deployment that still sets it starts with a one-time warning |
| `BREWMDM_APPLE_BUSINESS_CUSTODY_DIR` | optional | unset | Canonical non-root absolute directory | Deployment mount for private Apple Business key files. Select the service and version in Settings, not here |

### Apple Business connection

Set up Apple device management first. Mount a directory the control plane can read but console users cannot write to,
and set `BREWMDM_APPLE_BUSINESS_CUSTODY_DIR`. In that directory, place the Apple Business API key in a private regular file
(no group or other permission bits) named `<version>.json`. The JSON fields are `version`, `clientId`, `keyId`,
`privateKeyPem` and `expiresAt` (RFC 3339). Use letters, digits, `.`, `_` or `-` for the version; the file name without
`.json` and the document's `version` must match. A mismatch blocks API reads. Never paste the key into the console.

The connection is unset by default. In **Settings > Setup > Apple Business**, enter the Apple Business
device management service ID and the file version. Save and restart the control plane. Status is ready
after the first successful organisation device sync. To rotate, stage a new versioned file alongside the old
one, save the new version and restart; keep the old file only as long as needed for rollback. To disconnect,
confirm **Disconnect** and restart. This stops sync and the key expiry check. It does not revoke the key in
Apple Business, remove enrolments or change the separate Automated Device Enrolment token. Stop the previous
process before starting its replacement when switching service IDs.

### Separate agent and console origins

The first serving start binds the agent API origin to `BREWMDM_MDM_DEVICE_ORIGIN`
when set, or to `BREWMDM_PUBLIC_ORIGIN` otherwise. Enrolment entitlements and signed
trust bootstrap use that binding, not the HTTP request hostname. Browser approval
and Owner access stay on `BREWMDM_PUBLIC_ORIGIN`. An old entitlement for another
origin is not rewritten. Moving an enrolled agent needs a fresh enrolment, not
an edited URL.

Set the device origin before the first serving start that supports this binding.
Adding a device origin after agents are bound to the public origin serves Apple
MDM only on the device origin. Changing or removing an already bound separate
agent origin prevents the daemon starting rather than leaving the former device
hostname unrestricted. Restore the bound configuration if this happens.

The device origin admits only the reviewed methods and paths in the
device-host gate. It uses the existing
device authentication. New claims on it require pre-authorised enrolment; an
interactive claim must not write anonymously to the Owner approval queue from this
origin. For Linux, [enrol with a single-use token](guide/getting-started/index.md#enrol-a-linux-machine)
at the origin bound to the agent API for this instance.

If the Mac agent is bound to the separate device origin, open
**Devices > Add devices > Agent enrolment requests** to check the restriction. Configure
[pre-authorised enrolment custody](#pre-authorised-enrolment-custody) first.
As an Owner, go to **Devices > Add devices > Pre-authorisations**, select **New authorisations**
and issue a token. Supply it through the Mac's protected provisioning file before
running the agent. A token for one Mac and a token for many are supplied the same
way, without the instance or authorisation ID. Use a release built for the split and provision its agent API
origin and browser approval origin independently. If the agent is still bound to the
console origin, use the normal interactive approval flow. A separate origin for Apple
MDM alone does not change that flow.

The application does not configure public ingress. Keep other hosts and paths out
of the device ingress, preserve the device `Host` to the backend, and apply the
separately reviewed access and rate limits before admitting agent traffic.

### Runtime settings

Use Settings to see the effective value, shipped default and when a change
takes effect. Most changes apply at the next read. Restart the server after
changing the Apple Business binding.

To list settings, use `GET /api/v1/settings/runtime` with `governance.read`.
To save a value, use `PUT /api/v1/settings/runtime/{key}` with
`governance.mutate`. Some changes also require an Owner. Change settings
managed by [Git](configuration-from-git.md) in the repository. Look for
`settings.runtime.changed` in the audit log.

Open **Settings > All settings** to find the settings your account can read.
They are grouped by task. Each links to the page where you can edit it. The search palette finds the same settings.

Settings > All settings > Features also lists what the server runs. A feature that needs setup
names the missing start-up key, host command or connector. A connector's status
there matches the status on Settings > Setup and Home. A status that could
not be read is shown as unknown, which is not the same as off.

| Setting | Default | Bounds | What reads it |
| --- | --- | --- | --- |
| `advisory.providersEnabled` | on | on or off | The advisory providers, before every query. Off, the server contacts no public advisory service |
| `auditStream.allowPrivateDestinations` | off | on or off | The audit log stream sender, before every delivery attempt. Changing it needs governance authority (an Owner or Admin with governance authority). On, the stream may deliver to a collector on a private or shared-space address; loopback, link-local and cloud metadata addresses are always refused |
| `customAttributes.scriptIntervalSeconds` | 86400 | 900 to 31536000 | The next agent policy sets how often Macs run custom attribute scripts |
| `homebrew.allowLocalWrites` | on | on or off | Local Homebrew changes through a supporting Mac agent, once it applies the signed policy. Scheduled and remote work continue |
| `mdm.appAutoPatch.rolloutOptIn` | off | on or off | The next assignment check. On releases every eligible assignment. Off withdraws preferences and leaves App Auto-Patch installed |
| `mdm.localAdmin.revealDelaySeconds` | 3600 | 60 to 604800 | The next ADE Mac administrator password rotation check, measured from the first reveal. Another reveal does not restart the timer |
| `mdm.localAdmin.maximumAgeDays` | 90 | 1 to 365 | The same check, even without a reveal. A shorter profile interval wins. Queued rotations keep their timing |
| `fleet.git.repository` | empty | GitHub `owner/repository` (save a read token for a private repository) | The Git planner, each time a plan is prepared. Empty, no plan can be prepared. See [Configuration from Git](configuration-from-git.md) |
| `fleet.git.ref` | `main` | A branch, tag or commit | The Git planner. The plan is fixed to the commit this resolves to |
| `fleet.git.environment` | empty | `preprod` or `prod` | The Git planner, to choose the environment folder that describes this installation |
| `enrolmentPage.enabled` | on | on or off | Access to the employee enrolment page at `/enrol` |
| `enrolmentPage.scimGroups` | empty | Up to 64 SCIM group IDs of up to 256 characters each | Access to that page. When set, the person must belong to at least one listed group |
| `mdm.accountDriven.mac` | `BYOD` | `BYOD`, `ADDE` or `off` | Account-driven discovery and profile issuance for a Mac. Choose User Enrolment, Device Enrolment or neither |
| `mdm.accountDriven.iphone` | `BYOD` | `BYOD`, `ADDE` or `off` | The same choice for an iPhone |
| `mdm.accountDriven.ipad` | `BYOD` | `BYOD`, `ADDE` or `off` | The same choice for an iPad |
| `mdm.enrolment.identityProtocol` | `scep` | `scep` or `acme` | New ADE and administrator-issued device profiles. ACME requires hardware attestation. Existing identities keep their protocol |
| `mdm.declarative.automaticEnablement` | on | on or off | First activation of declarative management at an eligible device's next command poll |
| `mdm.ade.syncIntervalSeconds` | 3600 | 900 to 3600 | How often the scheduler asks Apple for changed assignments |
| `mdm.ade.fullSyncIntervalDays` | 7 | 1 to 7 | The next scheduled sync after this interval fetches all ADE devices |
| `mdm.ade.migrationHoldMinutes` | 15 | 1 to 120 | The next check of a migration in Setup Assistant. At the limit the device leaves setup and BrewMDM records the migration as incomplete |
| `mdm.ade.deviceNameTemplate` | empty | Up to 255 UTF-8 bytes | When eligible ADE devices report their names, a rule such as `Lab-{{SERIAL}}` can overwrite a manual rename. Empty preserves the device name |
| `mdm.ade.platformSso.tenant` | empty | Microsoft Entra tenant UUID | Platform SSO for the selected Mac ADE profiles |
| `mdm.ade.platformSso.profileUrl` | empty | HTTPS URL up to 2048 characters | The Platform SSO profile for those Macs |
| `mdm.ade.platformSso.manifestUrl` | empty | HTTPS URL up to 2048 characters | The Platform SSO app manifest for those Macs |
| `mdm.ade.platformSso.profiles` | empty | Up to 64 profile IDs of up to 255 characters each | Selects the Mac ADE profiles that use Platform SSO |
| `mdm.appleBusiness.binding` | empty | Service ID and key version joined by `@` | Apple Business after a server restart. Set this in Settings > Setup |
| `mdm.push.signingEndpoint` | `https://signing.brewmdm.app/sign` | HTTPS URL ending in `/sign`, without credentials, query or fragment | The next push certificate signing attempt, including recovery, sends the signing credential here. Only an Owner can change it |
| `mdm.ade.automaticRelease` | on | on or off | The check-in service and the held-release sweep. Off holds an ADE Mac at Setup Assistant for release from its record |
| `mdm.ade.activationLock` | off | on or off | The enrolment lock worker, every few seconds, and the release from Setup Assistant. On, each iPhone and iPad that enrols automatically, migrations included, is locked to your organisation before it leaves Setup Assistant. Macs are not changed. See [Lock iPhones and iPads at enrolment](#lock-iphones-and-ipads-at-enrolment) |
| `mdm.ade.defaultTimeZone` | empty | An IANA time zone name of up to 64 characters, for example `Europe/London` | The command queue, at the first device information reply after each automated enrolment of a supervised iPhone or iPad. Empty, nothing is sent. See [Set a default time zone for iPhones and iPads](#set-a-default-time-zone-for-iphones-and-ipads) |
| `mdm.ade.macosMinimumVersion` | the product floor (27.0) | A canonical macOS version no lower than the product floor, within the MachineInfo version byte budget | The ADE enrolment check and its refusal read. iOS and iPadOS have no ADE floor |
| `mdm.enrolment.identityRenewalDays` | 90 | 30 to 180 days | The maintenance sweep that queues a replacement enrolment profile with a new MDM identity, and the renewal state on each enrolment record. A replacement already queued is still delivered after a change |
| `mdm.fileVault.rotateAfterReveal` | off | on or off | The rotation check for a Mac's revealed FileVault recovery key |
| `mdm.fileVault.rotateAfterRevealDelaySeconds` | 3600 | 60 to 604800 | Delay from the first reveal when rotation is on. Another reveal does not restart the timer |
| `mdm.managementApp.bundleId` | empty | An app bundle identifier | Mac System View readiness checks and managed app configuration on iPhones and iPads. Deploy the app separately |
| `mdm.homebrewInstaller.pin` | empty | Official version, SHA-256 and byte size separated by spaces | The next Homebrew delivery. Empty prevents delivery of the installer |
| `mdm.freshMac.releaseChannel` | `latest` | `latest`, `latest -1` or `latest -2` | The next sweep selects matching preparation and agent packages for new automatic deliveries. Releases without files are skipped. Existing requests keep their release |
| `mdm.freshMac.preparationPackage` | empty | Bundle ID ending in `.homebrew-preparation`, version, lowercase SHA-256, byte size and public HTTPS URL, separated by single spaces | The next manual preparation request using this pin. Both manual pins require URLs without credentials, query or fragment |
| `mdm.freshMac.agentPackage` | empty | Same fields with the agent bundle ID | The next manual agent request using this pin |
| `mdm.managementApp.appStoreId` | empty | A positive whole number of up to 10 digits | The account-driven enrolment profile for an iPhone or iPad, when it is issued: the number is sent as `RequiredAppIDForMDM`. An ADE profile, a Mac profile and an enrolled device are not changed |
| `mdm.lostMode.locationRetentionSeconds` | 604800 (seven days) | 3600 to 604800 | Storing, reading and sweeping the last Lost Mode location fix |
| `notifications.purchasingExpiryAlarmDays` | 30 | 1 to 365 | How far ahead to warn about warranty and lease expiry |
| `notifications.endpointStoppedReportingSeconds` | 604800 (seven days) | 900 to 7776000 | The liveness check that raises a stopped-reporting notification. The patch compliance report uses the same threshold to mark a Mac's open findings as insufficient evidence |
| `packages.approvedPublisherTeams` | empty | Up to 64 distinct Apple Developer ID team identifiers (ten capital letters or digits) | Signed package catalogue admission, each time it creates an item, admits a revision or lists its trusted publishers. The publishers of the built-in catalogue titles are approved without it |
| `packages.releaseCheckIntervalSeconds` | 21600 (six hours) | 900 to 604800 | The release check worker, before every round (it wakes about once a minute): how often each built-in catalogue title with a reviewed release source has its vendor metadata read for the latest version. The Mac app patch report shows that version as `upstreamVersion`. [Follow latest verified release](guide/software-delivery/index.md#check-for-a-release) also allows scheduled staging, never approval or promotion |
| `vulnerabilities.remediationDays.critical` | 15 | 1 to 365 days | The remediation deadline for a critical finding, counted from its first retained detection. Detections are kept without limit unless the stored finding transition retention is finite; a finite one also removes the detection of a finding that is still open, and its clock then restarts at the next advisory refresh. Read by the `patch-compliance` report (console, CSV and JSON export, scheduled digest) and the `vulnerability.remediation-overdue` notification |
| `vulnerabilities.remediationDays.high` | 30 | 1 to 365 days | The same, for a high finding |
| `vulnerabilities.remediationDays.medium` | 90 | 1 to 365 days | The same, for a medium (or moderate) finding |
| `vulnerabilities.remediationDays.low` | 180 | 1 to 365 days | The same, for a low finding. A finding with no recognised severity has no deadline and is reported as unrated |
| `mdm.inventory.certificateExpiryThresholdDays` | 30 | 1 to 365 | How far ahead to flag certificates that expire soon |
| `mdm.inventory.deviceInformationCadenceSeconds` | 86400 | 3600 to 2592000 | The maintenance sweep that queues DeviceInformation |
| `mdm.inventory.profileListCadenceSeconds` | 86400 | 3600 to 2592000 | The maintenance sweep that queues ProfileList |
| `mdm.inventory.hideInactiveAfterDays` | 0 | 0 to 365 | The next Devices refresh hides records without a recent MDM check-in. Zero shows all. Hidden devices stay enrolled |
| `mdm.inventory.certificateListCadenceSeconds` | 86400 (one day) | 3600 to 2592000 | The maintenance sweep that queues CertificateList on each device |
| `mdm.inventory.installedApplicationsCadenceSeconds` | 86400 (one day) | 3600 to 2592000 | The maintenance sweep that queues InstalledApplicationList on each supervised or device-enrolled Mac, iPhone, iPad, Apple TV, Apple Watch and Apple Vision. A Mac that [automatic agent rollout](guide/apple-mdm-onboarding/index.md#automatic-agent-rollout) is waiting on is asked more often |
| `mdm.inventory.securityInfoCadenceSeconds` | 86400 (one day) | 3600 to 2592000 | The maintenance sweep that queues SecurityInfo (passcode evidence) on each supervised or device-enrolled iPhone, iPad, Apple TV, Apple Watch and Apple Vision; independent of the installed-app interval |
| `sessions.absoluteLifetimeSeconds` | 43200 (12 hours) | 3600 to 86400, from `api/admin-api-limits.v1.json` | Every check of a browser session, sign-in and refresh, on every request. Shorter ends older sessions at their next request; longer applies from the next sign-in |
| `apiTokens.ignoredProxyCookies` | `CF_Authorization` | Up to 16 distinct cookie names of up to 128 characters each. A name containing `brewmdm`, in any case, is refused | Every route that admits an API token or agent credential, when the request carries a `Cookie` header. A request whose cookies are all listed is admitted with them removed. Any other cookie, or an `Origin`, `X-CSRF-Token`, `Sec-Fetch-Site` or `Sec-Fetch-Mode` header, still refuses it |
| `sessions.idleTimeoutSeconds` | 1800 (30 minutes) | 300 to 28800, from `api/admin-api-limits.v1.json` | Every check of a browser session, sign-in and refresh, on every request. Shorter ends sessions idle longer than it at their next request |
| `compliance.criticalVulnerabilityGraceDays` | 15 | 0 to 365 | The device posture rule `critical-vulnerabilities`: a Mac fails it once an open critical finding was first detected more than this many days ago |
| `compliance.minimumHomebrewVersion` | empty | One exact Homebrew release of three numbers, such as 4.6.0, or empty | The device posture rule `homebrew-current`: a Mac fails it when the Homebrew version in its current inventory is older. The rule ships switched off. A version that names no exact release is unknown, and an inventory older than `notifications.endpointStoppedReportingSeconds` is stale |
| `compliance.evidenceMaximumAgeSeconds` | 86400 (24 hours) | 3600 to 2592000, from `api/posture-limits.v1.json`, and never more than `compliance.offlineDeadlineSeconds` | Every device posture evaluation: a rule whose newest report is older than this is stale, which is unknown evidence and not a failure |
| `compliance.offlineDeadlineSeconds` | 604800 (seven days) | 86400 to 10368000, from `api/posture-limits.v1.json`, and never less than `compliance.evidenceMaximumAgeSeconds` | Every device posture evaluation: a device not seen for longer than this is non-compliant, whatever its last reports said |
| `maintenance.quota.cadenceSeconds` | 300 (five minutes), the protocol default | 60 to 86400, the protocol limits | The maintenance scheduler: how often the job that removes spent request-quota counters runs. A job that is waiting moves to the new cadence within about half a minute |
| `maintenance.quota.batchSize` | 1000, the protocol default | 1 to 10000, the protocol limits | The same job, at the start of each pass: how many counters it examines |
| `maintenance.transient.cadenceSeconds` | 300 (five minutes), the protocol default | 60 to 86400, the protocol limits | The maintenance scheduler: how often the job that removes expired sign-in and device state runs. When a pass is full, the next one follows at once until the backlog is gone. How long that state is kept is fixed |
| `maintenance.transient.batchSize` | 1000 | 1 to 10000 | The next cleanup pass for expired sign-in and device state. A retry keeps the original batch size |
| `system.shutdownDrainSeconds` | 5 | 0 to 60, from `api/admin-api-limits.v1.json` | Each control plane node, when it is told to stop while another node is serving: it reports not ready at once and keeps answering requests for this long before it shuts down. A deployment with one node never waits |
| `organisation.displayName` | empty | Printable text on one line; lengths from `api/organisation-limits.v1.json` | Scheduled report email, as it is sent, the management app, and the `PayloadOrganization` of each newly issued enrolment profile. Set it in Settings > Setup > Organisation |
| `organisation.helpDeskName` | empty | Printable text on one line | The same email |
| `organisation.supportEmail` | empty | One plain email address | The same email, and the support email of a new ADE profile whose definition leaves it out. BrewMDM never sends from it |
| `organisation.supportPhone` | empty | Digits, spaces and `+ ( ) . -`, with an optional ext. number | The same email, and the support phone of a new ADE profile whose definition leaves it out |
| `organisation.supportLink` | empty | An https address with no user name or password in it | The same email |
| `organisation.helpText` | empty | Printable text on one line | The management app on iPhones and iPads, with the other `organisation` values |
| `organisation.privacyPolicyLink` | empty | An https address with no user name or password in it | The management app on iPhones and iPads |

A setting follows its shipped default until a value is saved, so a later
release's new default reaches it. A saved value is an explicit choice and stays
as it is, even when it equals the default of the day; the console marks the two
apart and can list only the settings that were changed. Reset to default
(`PUT /api/v1/settings/runtime/{key}` with `{"reset": true, "expectedRevision": n}`
in place of a value) returns a setting to following the default. A reset needs
the same permission as a save, is refused when it would put an ordered pair out
of order, and moves the revision on, so an edit made before it is refused.

A saved value that this release does not accept, or an ordered pair that is out
of order, is not in force. The default is, and the console says the saved value
is ignored (`savedValueIgnored`) until a valid value is saved or the setting is
reset.

History on a setting lists who changed it, when and from what to what
(`GET /api/v1/settings/runtime/{key}/history`). It comes from the audit events
and needs `audit.read`; `governance.read` does not give it. It lists the latest
100 changes and says when older ones are left out. A reset keeps the setting's
row with the stored value `[[]]`, and its `settings.runtime.changed` event
records `"after": [[]]`: a list holding an empty list, which no setting accepts
as a value. Read it as "follows the default from here" in an audit export.

The management app on an iPhone or iPad shows the organisation and support
contact, the device's compliance and the messages sent to the device. A message
reaches an iPhone or iPad once its app has signed in; send one from the device's
record or to a group it belongs to. A personal device under User Enrollment gets
the app from a licence assigned to the person; see
[On a personal iPhone or iPad](mdm-enrolment-profile.md#on-a-personal-iphone-or-ipad).

Each `organisation` setting is optional and an empty one is left out wherever
the others are shown. Email and enrolment go on without them when they cannot
be read. `mdm-ade define-profile` takes `support_email_address` and
`support_phone_number` from them only when the profile document does not
mention the key, and names what it took in `contact_defaults` in its output. A
document that states a value, or `null` for none, keeps it. When it needs the
defaults and they cannot be read, it publishes nothing. A published profile and
an enrolment profile already installed are never changed.

#### Lock iPhones and iPads at enrolment

Turn on `mdm.ade.activationLock` to lock every iPhone and iPad that enrols
automatically to your organisation. The setting ships off. It needs:

- the [Apple Business connection](#apple-business-connection), with the device
  listed under your BrewMDM service;
- a supervised device;
- an enrolment profile that makes Setup Assistant wait for the first settings.

BrewMDM asks Apple for the lock while the device waits in Setup Assistant and
releases the device once Apple has answered. It creates the bypass code first and
keeps it, so a person with `device-secrets.reveal` covering the device can reveal it from the device record. It asks for
up to four devices at once, longest wait first, so one slow answer does not stop
the others. When BrewMDM itself fails to make a request, it tries that device
again after 10 seconds, then waits longer each time, up to a minute.

A lock that cannot be made does not hold the device for ever. The device is
released at the hold limit: 30 minutes for an ordinary enrolment, or
`mdm.ade.migrationHoldMinutes` for a migration. If `mdm.ade.automaticRelease` is
off, an ordinary enrolment has no hold limit, and BrewMDM asks for the lock only
during the first day.

The setting applies to devices that are waiting when it is on. A device that
BrewMDM has already released is not locked when you turn the setting on, and
neither is one that was waiting when the server was upgraded to this version.
Lock those from the device record.

To lock one iPhone or iPad, open **Activation Lock** on its device record and
select **Enable organisation-linked Activation Lock**. An Owner or an Admin can
do this. It needs `governance.mutate`, the same permission as the setting, and no
new sign-in. The audit log records who asked. Whether users may turn on
Activation Lock with their own Apple Account stays an Owner's choice, and
revealing the bypass code still needs a recent sign-in.

**Activation Lock at enrolment** on the device record shows what happened:

| Shown | Meaning | What to do |
| --- | --- | --- |
| Not answered yet | The request has not been made, or Apple has not answered it | Wait. If the device was released meanwhile, look again after a few minutes |
| Locked to the organisation | Apple accepted the lock | Nothing |
| Apple refused the lock | Apple answered that it will not lock this device | Check the device in Apple Business |
| Apple gave no confirmed answer | The request was interrupted or its answer was lost, so the device may be locked | Confirm the lock again from the device record |
| Not requested before release | No request was made: Apple Business was not connected, the device was not listed or supervised in time, the setting was turned off or the device was released before Apple was asked, or BrewMDM already keeps a code from an earlier enrolment of this device | Check the Apple Business connection, then enable or retry the lock from the device record. A device with an earlier code cannot take a new one |

The row records the enrolment only. It is not the device's current lock state.
The audit log names the setting and its revision for these requests, not a
person. The history of the setting shows who turned it on.

#### Set a default time zone for iPhones and iPads

An iPhone or iPad works out its time zone from its location or its cellular
network. A device that skips the Location Services step in Setup Assistant can
do neither until Location Services is on, unless it has a cellular connection.
It keeps its factory time zone, so its clock can be hours wrong.

Set `mdm.ade.defaultTimeZone` to an IANA name, such as `Europe/London`, to
send that zone once to each supervised iPhone and iPad after it enrols
automatically. It is sent again if the device is erased and enrols again. It
is empty by default, and then nothing is sent. Devices that are already
enrolled do not change: use **Set time zone** on the device record for those.

The command turns off automatic time zone on the device. The person using it
can turn it on again. A device refuses the zone while a restriction profile
forces automatic date and time. The setting warns you when such a profile is
assigned. A refusal does not hold the device in Setup Assistant.

**Time zone at enrolment** on the device record shows what the device answered:

| Shown | Meaning | What to do |
| --- | --- | --- |
| Not answered yet | The command is waiting for the device | Wait for the device to check in |
| Accepted by the device | The device set the zone | Nothing |
| A reason for the refusal | The device refused the zone | Remove the restriction if you want a set zone, then use **Set time zone** |
| No confirmed answer | The command expired, or the device did not answer for the time zone | Use **Set time zone** |

The row records the enrolment only. The zone the device last reported is
**Time zone** in its inventory.

### Retired keys

Earlier releases read these keys. A deployment that still sets one starts
normally: the value is never read, and startup logs one warning naming the
keys. Remove them from the deployment.

| Key | Now |
| --- | --- |
| `BREWMDM_ADVISORY_PROVIDER_ENABLED` | The `advisory.providersEnabled` runtime setting, on by default |
| `BREWMDM_CF_ACCOUNT_ID`, `BREWMDM_CF_EMAIL_API_TOKEN`, `BREWMDM_EMAIL_ENABLED`, `BREWMDM_EMAIL_FROM_ADDRESS`, `BREWMDM_EMAIL_FROM_NAME`, `BREWMDM_EMAIL_TRANSPORT`, `BREWMDM_SMTP_HOST`, `BREWMDM_SMTP_PASSWORD`, `BREWMDM_SMTP_PORT`, `BREWMDM_SMTP_USERNAME` | Outbound email in Settings > All settings > Features |
| `BREWMDM_CYCLONEDX_CLI_PATH` | No replacement; the server validates CycloneDX itself |
| `BREWMDM_NOTIFICATION_EMAIL_RECIPIENT_PATH`, `BREWMDM_NOTIFICATION_SLACK_DESTINATION_PATH` | Sealed destinations in Settings > All settings > Notifications |
| `BREWMDM_ENDPOINT_STOPPED_REPORTING_THRESHOLD_SECONDS` | The `notifications.endpointStoppedReportingSeconds` runtime setting |
| `BREWMDM_EXTERNAL_DEVICE_METADATA_CLIENT_ID`, `BREWMDM_EXTERNAL_DEVICE_METADATA_CONFIGURATION_ID`, `BREWMDM_EXTERNAL_DEVICE_METADATA_ENABLED`, `BREWMDM_EXTERNAL_DEVICE_METADATA_SECRET_MATERIAL`, `BREWMDM_EXTERNAL_DEVICE_METADATA_SECRET_REFERENCE`, `BREWMDM_EXTERNAL_DEVICE_METADATA_SECRET_VERSION`, `BREWMDM_EXTERNAL_DEVICE_METADATA_SYNC_CADENCE_SECONDS`, `BREWMDM_EXTERNAL_DEVICE_METADATA_TENANT_ID` | Connect Intune in Settings > All settings > Features; see [External device metadata](#external-device-metadata) |
| `BREWMDM_INVITATION_BATCH_SIZE` | No replacement; the invitation job no longer runs |
| `BREWMDM_INVITATION_CADENCE_SECONDS` | No replacement; the invitation job no longer runs |
| `BREWMDM_MDM_ACTIVATION_LOCK_ESCROW_ENABLED` | Activation Lock escrow always runs with MDM |
| `BREWMDM_MDM_ADE_AUTOMATIC_RELEASE` | The `mdm.ade.automaticRelease` runtime setting |
| `BREWMDM_MDM_ADE_MACOS_MINIMUM_OS_VERSION` | The `mdm.ade.macosMinimumVersion` runtime setting |
| `BREWMDM_MDM_ADE_SYNC_ENABLED` | The scheduled ADE sync always runs with MDM and does nothing until an ADE token is stored |
| `BREWMDM_MDM_APPLE_BUSINESS_CREDENTIAL_REFERENCE` | Mount the private custody directory instead |
| `BREWMDM_MDM_APPLE_BUSINESS_CREDENTIAL_VERSION` | Set the key version in Settings |
| `BREWMDM_MDM_APPLE_BUSINESS_ENABLED` | The integration runs once its private key directory is mounted and its Settings binding is applied on restart |
| `BREWMDM_MDM_APPLE_BUSINESS_MDM_SERVER_ID` | Set the device management service ID in Settings |
| `BREWMDM_MDM_APPS_BOOKS_SETUP_ENABLED` | Apps and Books location setup always runs with MDM |
| `BREWMDM_MDM_DDM_CUSTOM_PREDICATES_ENABLED` | Custom declarative predicates are always accepted |
| `BREWMDM_MDM_DDM_STATUS_SUBSCRIPTIONS_ENABLED` | Declarative status subscriptions always run with MDM |
| `BREWMDM_MDM_ENABLED` | No switch; Settings > Setup is available before device infrastructure is ready |
| `BREWMDM_MDM_FILEVAULT_ESCROW_ENABLED` | FileVault escrow ships with Apple device management; this key does not control it |
| `BREWMDM_MDM_LOCATION_RETENTION_SECONDS` | The `mdm.lostMode.locationRetentionSeconds` runtime setting |
| `BREWMDM_MDM_PROFILE_DECLARATIVE_ROUTE_ENABLED` | The declarative profile route always runs with MDM, through the asset origin |
| `BREWMDM_MDM_PROFILE_LAYERING_ENABLED` | Profile layering always runs with MDM |
| `BREWMDM_MDM_PUSH_SECRET_REFERENCE` | Upload the push certificate in Settings > Setup; the server stores it in instance custody |
| `BREWMDM_MDM_PUSH_SECRET_VERSION` | The server selects the active custody version of the push certificate uploaded in Settings > Push certificate |
| `BREWMDM_MDM_TOPIC` | The validated upload in Settings > Push certificate sets the topic |
| `BREWMDM_MDM_REMOTE_OPERATIONS_ENABLED` | Remote operations always run with MDM |
| `BREWMDM_MDM_SETTINGS_COMMANDS_ENABLED` | iOS Settings and device commands always run with MDM |
| `BREWMDM_MDM_SIGNATURE_SKEW_SECONDS` | Device signature verification uses the shipped tolerance |
| `BREWMDM_PREAUTHORIZED_ENROLLMENT_RESPONSE_PREVIOUS_WRAPPING_KEY`, `BREWMDM_PREAUTHORIZED_ENROLLMENT_RESPONSE_PREVIOUS_WRAPPING_KEY_VERSION`, `BREWMDM_PREAUTHORIZED_ENROLLMENT_RESPONSE_WRAPPING_KEY`, `BREWMDM_PREAUTHORIZED_ENROLLMENT_RESPONSE_WRAPPING_KEY_VERSION` | No replacement; every enrolment token uses the claim route, which signs no response. An earlier release still needs them, so keep them until you no longer plan to roll back |
| `BREWMDM_QUOTA_BATCH_SIZE` | The `maintenance.quota.batchSize` runtime setting |
| `BREWMDM_QUOTA_CADENCE_SECONDS` | The `maintenance.quota.cadenceSeconds` runtime setting |
| `BREWMDM_TRANSIENT_BATCH_SIZE` | The `maintenance.transient.batchSize` runtime setting |
| `BREWMDM_TRANSIENT_CADENCE_SECONDS` | The `maintenance.transient.cadenceSeconds` runtime setting |

Open **Settings > Governance > Maintenance health > Database maintenance settings** to
change the cadence or batch size. These controls affect when expired records are
cleaned up and how much work a pass does, not when records expire.

### Environment classification

`environmentInventory` (`internal/config/environment_inventory_test.go`) has a row
for each environment key this repository's Go code reads, with a file that reads
it and the reason it may come from the environment.
`TestEnvironmentInputsAreAccounted` checks it against the source. It parses the
Go files under `api`, `cmd`, `db` and `internal`, tests aside, in every combination
of the build tags the reading packages use, and fails when:

- a file outside a fixed list uses the `os` or `syscall` environment functions,
  or a listed file uses them in a way that is not on the list;
- one of those files imports a package of this repository from anywhere else;
- a key is not a constant the check can trace, whatever its prefix or case, or
  comes from an exported variable, which another package could change;
- one build of a reading package declares a name twice;
- a key has no row, or a row has no reader;
- the keys of any class differ from the pinned set, so a new key needs a reviewed
  edit to that set as well as a row;
- the value of a retired key is used, or its presence is read anywhere but in the
  function that reports it (`BREWMDM_MDM_ADE_PROFILE_UUID`: in the MDM loader);
- a historical sign-in key is not in the serving refusal, or the refusal names
  an input that is not classified as historical sign-in.

The local Compose check uses the same inventory for the daemon's explicit
`environment` mapping. It keeps database provisioning and image selection
separate from process inputs. It does not inspect another deployment or change
what its process reads at startup.

The check does not see what imported modules, the Go runtime or child processes
read (see "Inputs read by libraries"), and it is not a defence against code
written to evade it, for example through reflection or assembly. A value an Owner
may change belongs in Settings > All settings > Features (see "Runtime settings"), and its old
key moves to "Retired keys".

| Class | Meaning |
| --- | --- |
| `startup` | A deployment fact read once at start-up: database, listen address, origin, release identity, migration budget, image-local path. Some are optional; see each key's table |
| `custody` | A root key or secret reference held by deployment custody; never shown in Settings |
| `first-owner` | First Owner single sign-on, needed before any Settings page exists |
| `telemetry` | Logging, trace sampling, Faro and OpenTelemetry inputs |
| `test-only` | Refused in production, or compiled only into a test binary |
| `historical-auth` | Refused even when empty in the serving command; see "Retired sign-in inputs" for the upgrade tooling exception |
| `capture-build` | Not a deployment input for the shipped server |
| `file-field` | A field inside a private file, not a process input |
| `retired` | A name whose value is never used: its presence makes startup warn; see "Retired keys" |
| `exception` | A product value temporarily read from the environment; each exception is pinned to the issue that removes it |

No product values currently use the exception class. A template that targets an
older release follows that release's contract.

### MDM capture build

`BREWMDM_MDM_CAPTURE_DIR`, `BREWMDM_MDM_CAPTURE_ENROLMENT_ID` and
`BREWMDM_MDM_CAPTURE_UNTIL` are for the isolated capture build only.
Never set them in a serving deployment. The shipped server refuses them even
when empty.

### Inputs read by libraries

Imported modules and the Go runtime read these names for themselves, so a value in
the process environment takes effect without any row above. BrewMDM does not
classify, validate or refuse them. The list is kept by hand from the modules in use;
set only what a deployment means to set.

| Reader | Names | Effect |
| --- | --- | --- |
| Go HTTP clients | `HTTP_PROXY`, `HTTPS_PROXY`, `NO_PROXY`, in either case | Outbound proxy for clients that use the default proxy rule, the OpenTelemetry exporters included |
| PostgreSQL driver | `PGHOST`, `PGPORT`, `PGDATABASE`, `PGUSER`, `PGPASSWORD`, `PGPASSFILE`, `PGAPPNAME`, `PGCONNECT_TIMEOUT`, `PGSSLMODE`, `PGSSLKEY`, `PGSSLCERT`, `PGSSLCERTMODE`, `PGSSLSNI`, `PGSSLROOTCERT`, `PGSSLPASSWORD`, `PGSSLNEGOTIATION`, `PGTARGETSESSIONATTRS`, `PGSERVICE`, `PGSERVICEFILE`, `PGTZ`, `PGOPTIONS`, `PGMINPROTOCOLVERSION`, `PGMAXPROTOCOLVERSION`, `PGCHANNELBINDING`, `PGREQUIREAUTH` | Connection settings a database URL leaves out |
| OpenTelemetry exporters | `OTEL_EXPORTER_OTLP_*`: headers, certificates, client key, timeout, compression and per-signal forms | Exporter authentication and transport |
| OpenTelemetry SDK | `OTEL_BSP_*`, `OTEL_BLRP_*`, `OTEL_METRIC_EXPORT_*`, `OTEL_METRICS_EXEMPLAR_FILTER`, `OTEL_ATTRIBUTE_*`, `OTEL_SPAN_*`, `OTEL_EVENT_*`, `OTEL_LINK_*`, `OTEL_LOGRECORD_*`, `OTEL_GO_X_*` | Batch sizes, export intervals, record limits and experiments |
| OpenTelemetry SDK | `OTEL_TRACES_SAMPLER`, `OTEL_TRACES_SAMPLER_ARG` | Read, then replaced by the server's own sampler |
| Mail API client | `CLOUDFLARE_BASE_URL`, `CLOUDFLARE_API_TOKEN`, `CLOUDFLARE_API_KEY`, `CLOUDFLARE_EMAIL`, `CLOUDFLARE_API_USER_SERVICE_KEY`, `CLOUDFLARE_CUSTOM_HEADERS` | Base URL, extra headers and other credentials for the mail API; the server sets only the token itself |
| gRPC, Protocol Buffers and HTTP/2 modules | `GRPC_*`, `GOLANG_PROTOBUF_REGISTRATION_CONFLICT`, `GOPROTODEBUG`, `DEBUG_HTTP2_GOROUTINES` | Debugging and module behaviour |
| Go runtime and standard library | `GODEBUG`, `GOGC`, `GOMEMLIMIT`, `GOMAXPROCS`, `GOTRACEBACK`, `SSL_CERT_FILE`, `SSL_CERT_DIR`, `TZ`, `ZONEINFO`, `TMPDIR`, `HOME`, `PATH` | Runtime tuning, trusted roots, time zone and paths |

### Sidecar listen addresses

The two MDM sidecars are separate processes. Give each its own inputs, not a
copy of the daemon environment. The deny sidecar does not need a database or
Owner sign-in. The asset sidecar needs its own database authority and shares
the asset origin with the daemon; it does not need the daemon's OIDC or
wrapping keys. The inbound email Worker is deployed separately; its bindings
and secret references are in the deployment guide beside the Worker source, in `workers/email-inbound`.

The two sidecar binaries read their own listen address. The asset service also
reads `BREWMDM_MDM_ASSET_ORIGIN`, `BREWMDM_DEPLOYMENT_ENVIRONMENT` and
`BREWMDM_RELEASE_VERSION` with the validation above. It reads the asset-only
key from `BREWMDM_MDM_ASSET_KEY_REFERENCE` and the installation identity from
its database. It never needs instance wrapping custody.

Provision the key before the upgrade. Take the old daemon and asset listener
out of service before the credential conversion. Bring up the new daemon first
so it can convert the stored bytes, then start the new listener where one
already exists. Do not run the old listener against the converted database.
A deployment that starts both processes together must not be used for this step.
Turning the asset profile off is not a substitute for stopping the old
listener: that path can leave it running until after daemon verification.

Keep the previous asset key available until every envelope using it has been
rewrapped. Older backups and historical derived digests are not converted.

The asset service reads `BREWMDM_DATABASE_URL` too, but it does not accept the
application authority. Its database URL must use the `postgres` or `postgresql`
scheme with a host, the dedicated `brewmdm_mdm_assets` login as its user, and
`sslmode=verify-full` as its only query parameter. That holds in every
environment, development included, so the development TLS exception does not
apply, and any other query parameter is refused. A URL that breaks one of these
rules stops the service at startup and leaves declarative assets unavailable.

| Key | Required | Default | Validation | What it enables |
| --- | --- | --- | --- | --- |
| `BREWMDM_MDM_ASSET_ADDR` | required by `brewmdm-mdm-assets` | none | An explicit IP address and port from 1 to 65535 | Where the asset delivery service listens |
| `BREWMDM_MDM_DENY_ADDR` | required by `brewmdm-mdm-deny` | none | An explicit IP address and port; port 1 to 65535 | Where the denial-only asset service listens; it answers every request with a refusal |
