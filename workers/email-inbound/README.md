# BrewMDM inbound Email Worker

This Worker is an independent test and operations surface. It receives mail routed to
one test address (`testreceive@example.com` stands for it here), stores a parsed message in recipient-keyed Durable Object SQLite, and
returns a correlation match only to callers with its dedicated bearer secret. It is not a
control-plane runtime dependency.

The deployed worker is `brewmdm-email-inbound`. Its routing rule targets the Worker directly;
it does not forward to the pending-verification destination. Catch-all routing remains disabled.

## Local verification

```sh
pnpm install --frozen-lockfile
pnpm run check
pnpm run test
pnpm exec wrangler deploy --dry-run
```

The Vitest suite uses local workerd and its SQLite Durable Object implementation. It proves the
single raw-stream buffer, postal-mime parsing, recipient-keyed persistence, correlation lookup,
and bearer enforcement.

## Telemetry

Traces are exported in code (`src/telemetry.ts`) as OTLP/HTTP JSON, with resource
`service.name=brewmdm-email-inbound`, `service.namespace=brewmdm` and `deployment.environment.name`
from the `DEPLOYMENT_ENVIRONMENT_NAME` var (`production`; `test` is the only other value ever emitted).
The Authorization header value comes from the Secrets Store binding `OTLP_EXPORT_AUTHORIZATION_STORE`,
never from configuration. The native Workers Observability trace export is switched off so no duplicate,
environment-less service appears. Export is skipped when the endpoint or the Store binding is absent,
and it never affects mail handling.

## Deployment and read access

`wrangler.jsonc` carries placeholders for the Secrets Store id and the OTLP endpoint. Put your own values
there before a manual deploy. The deploy workflow fills them in from the repository secrets
`EMAIL_WORKER_SECRETS_STORE_ID` and `EMAIL_WORKER_OTLP_ENDPOINT`. The read credential is a distinct
Worker secret, read from a private file:

```
"$BREWMDM_EMAIL_READ_ENV"
```

Set it without placing its value in an argument, source file, log, URL, or evidence record:

```sh
. "$BREWMDM_EMAIL_READ_ENV"
printf %s "$BREWMDM_EMAIL_INBOUND_READ_TOKEN" | pnpm exec wrangler secret put INBOUND_READ_TOKEN
```

The HTTP read endpoint is `/messages?recipient=<address>&correlation=<token>` and requires an
`Authorization: Bearer` header carrying that same dedicated secret. Reads are disabled if the
secret is missing or shorter than 32 characters.

Only the `X-BrewMDM-Correlation` header sets the correlation. Mail without that header is stored
but cannot be looked up by subject. For the same recipient and correlation, the Worker keeps the
message with the newest receive timestamp. If timestamps tie, the last delivery to reach storage
wins.

After one hour, mail is no longer returned, even if the inbox alarm has not run. The alarm removes
expired rows from active storage. Legacy inboxes may have no alarm until their next delivery.
Reads do not start cleanup.

## Scheduled sweep of inactive inboxes

A cron tick every five minutes removes expired rows from inboxes that no alarm will clean: legacy
inboxes from before alarms existed, and any inbox whose alarm gave up after its retries. It uses
the alarm's own rule: a row is expired when its `received_at` is at or before one hour before the
tick. `INBOUND_SWEEP_ENABLED` is `true` in Worker configuration; any other value stops the
sweep. It has no HTTP route and does not list objects through the Cloudflare API.

- **Inventory.** The `InboxSweep` Durable Object holds a directory of inbox object IDs. Each
  delivery registers its inbox before storing the message, and a delivery that cannot register is
  rejected, so every stored row is reachable. The directory holds the opaque ID and registration
  time, never an address.
- **Legacy names.** An inbox that predates the directory is reached only by name. The optional
  Worker secret `INBOUND_SWEEP_LEGACY_RECIPIENTS` holds those recipient addresses, separated by
  commas; each pass admits their inboxes. Absent or empty means the directory only, which covers
  every delivery since registration shipped. More than 64 names or 4608 characters admits none.
  Set it with `wrangler secret put`, from a file read by path; never put the value in source, an
  argument, a log or evidence. A legacy inbox not named there, such as a plus address, cannot be
  reached without a discovery permission and is not swept.
- **Inactive.** An inbox with a pending alarm is active: its alarm owns expiry, and the sweep
  reads no row and changes no alarm there. Every other inbox in the directory is inactive.
- **Bounds.** One tick makes at most four inbox calls (`maxInboxCallsPerTick`), each deleting at
  most one page of 128 rows in a single transaction. A cursor in the coordinator records the next
  inbox and the rowid window inside it, so the next tick resumes there. A pass that reaches the end
  stops, and the next tick starts the next pass.
- **Retries.** A failed page deletes nothing and keeps the cursor, so the next tick replays it.
  After three failed attempts the pass moves past that inbox and returns to it on the next pass.
  A replayed page can only delete rows that are expired at that tick. An inbox found empty leaves
  the directory once its last registration is older than the cutoff.

Logs carry a fixed event, a status and four counts (inbox calls, rows deleted, active inboxes
skipped, inboxes moved past after failures), never an ID, address, cursor or exception. Deletion
here means removal of expired rows from active SQLite storage, not physical erasure from backups or
recovery history.
