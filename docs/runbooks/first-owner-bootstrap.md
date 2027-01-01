---
kind: guide
reader: operator
---

# First Owner sign-in

BrewMDM does not create a local Owner credential. For a fresh install, set
`BREWMDM_OIDC_FIRST_OWNER_EMAIL` to the exact address the configured identity
provider will include in the first everyday Owner's ID token. No emergency
account or provider subject is needed for this setup.

1. Register the console's exact HTTPS origin followed by
   `/api/v1/auth/oidc/callback` at the provider. Restrict assignment there.
2. Configure the binding and custody inputs in the
   [operator guide](../operator-guide.md#oidc-startup-binding). Keep secret
   material in deployment custody, not in source, shell history or evidence.
3. Start the server. The fresh binding starts with just-in-time admission
   disabled. Use the current startup configuration to correct the address
   before first sign-in. Do not enable just-in-time admission to set up the
   first everyday Owner.
4. Open the console root and choose **Sign in with organisation account**.
   The named account gets an Owner session without an elevated window. Look for
   **OIDC first owner granted** in **Activity > Audit log** (event type
   `oidc.first-owner.granted`). Check your Owner role in **Settings > People and roles**.
5. Sign out from the account menu. Check that returning to an administrative
   page asks for sign-in again. Remove `BREWMDM_OIDC_FIRST_OWNER_EMAIL` from
   the server settings and restart with the updated configuration. For a
   [Compose lab](../guide/self-hosting/compose.md#start-and-sign-in), follow the
   commands there. Wait for readiness and sign in again with the same account.
   Later sign-ins use the bound provider subject and
   the current console role, not the email. Changing the address after setup
   does not change anyone's role or restore their access.

The sign-in checks the token's signature, issuer and client. For this one grant,
BrewMDM accepts the provider's matching email assertion even if `email_verified`
is false or missing. That is not proof of mailbox control. Restrict assignment
at the provider and make sure only the intended account can assert that address
for this client. The address must be a bare address, not a display name, and is
matched exactly. Contact and display verification rules do not change.

Emergency access is separate. To configure it, supply the client-specific
reserved subject and its dedicated claim. The claim accepts JSON boolean `true`
or a configured exact string (alone or as the only item in a list). If no
emergency selector was configured at install, use the binding preflight and
apply procedure to add one later.

## Diagnose and recover access

If the console gives no specific reason, look for `brewmdm.authentication.failed`
with `error.subsystem=oidc` in the server log at the time of the attempt. Use
`error.type` to identify the refusal and check the provider's own diagnostics.
Do not copy callback URLs, tokens or raw claims into an incident record.

- **Provider outage:** New sign-ins and fresh confirmations need the provider,
  including for the emergency Owner. Existing valid sessions can still do
  routine work and use any unexpired elevation. Already-issued bearer grants
  that still pass local checks do not need the provider either. An unchanged
  stored binding can restart without it, but initial binding and change
  preflight need it. Readiness can be green while the provider is down. Do not
  stop a healthy server or change its binding to recover from an outage.
  Check whether the browser can reach the provider's sign-in page and whether
  the control plane can reach its token and signing-key endpoints. Restore
  provider access, then retry sign-in or confirmation as appropriate.
- **Redirect refused:** Compare the provider client's registered callback to
  the configured redirect and the console's exact public origin plus the
  callback path above. Check scheme, host, port, path and trailing slash.
  Check the registration for this environment's client, not another client's.
  Correct the provider registration if the deployed binding is right and start
  a new sign-in. If the binding itself must change, use preflight and offline
  apply in the operator guide rather than changing startup inputs on restart.
  Passing discovery does not prove the provider accepts the redirect.
- **Sign-in refused after the redirect:** For an ID token verification failure,
  check that the provider is issuing the ID token from the bound issuer for
  this client and that its signing keys are reachable. Correct the issuer or
  audience at the provider if the binding is right. If the token verifies but
  access is refused, check the exact first-Owner email assertion for first
  setup. Otherwise check the client-specific subject's assignment and current
  role in **Settings > People and roles**. Changing an ordinary user's email
  does not fix a subject or role mismatch. See
  [console admission](../guide/identity/console-access.md#single-sign-on-proves-identity-not-authority).
- **Emergency Owner refused:** Check the assigned account, the client-specific
  subject and the dedicated top-level ID token claim at the provider. Check the
  claim's type and exact value against the binding, not a group label, email or
  access-token claim. Missing or Boolean `false` on a verified emergency
  callback revokes existing emergency sessions and grants; ambiguous values
  are refused too. Restore the correct entitlement at the provider, start a
  fresh sign-in and verify the Owner role. Recover a lost account at the provider;
  a replacement subject is a binding change. Do not retain the token or its
  claims as evidence.
- **Confirmation fails:** Sign-in can work even when step-up cannot. The provider
  must honour the re-authentication request and return a fresh, whole-second
  `auth_time` in the ID token for the same account. A missing, quoted or
  fractional `auth_time` reports that the provider did not say when you last
  signed in. For stale or future times, check provider re-authentication and
  clock alignment. Without a usable claim, routine access can still work, but
  sensitive actions that require this proof remain refused. Retry from the
  existing session once the provider is fixed. Do not bypass step-up or sign
  out to force it.

Do not edit authentication rows, reset the database or enable any local sign-in
or recovery to regain access. Do not restore a database to fix a provider outage.
For a startup mismatch, an unconfirmed binding apply or access that still fails
following a binding change, use the
[binding and recovery instructions](../operator-guide.md#oidc-startup-binding).
A restored deployment still needs its provider to accept the saved client
and callback for human sign-in. An archive carries only the Owner history it
held when taken. Restoring a backup from before the first everyday Owner may
allow setup again. Review the startup input before serving a restored database.

## Emergency access alerts

Before relying on the emergency Owner, subscribe a monitored email destination
in **Settings > All settings > Notifications** to `security.emergency-access.used`. Both a
successful emergency sign-in and a successful emergency confirmation trigger
that subscription. To receive denials too, subscribe to
`security.emergency-access.denied` separately.

If a message is missing, first check for the corresponding event in **Audit**.
A provider error or unverified callback is not a verified emergency denial.
If the event is present, check the subscription, destination and pause status
in **Settings > All settings > Notifications**. **Send test delivery** checks the destination,
not the emergency event subscription. Confirm actual delivery with the
[provider checks](#provider-checks).

## Cutover witness

To qualify OIDC before promotion, start with a pre-production deployment that is
already bound. Do not change a working binding for this witness. Pre-production
evidence does not qualify production. If you are
authorised to verify production after promotion, record its readbacks separately
and keep fault injection and restores off the serving deployment.

Record the environment, release revision, image digest, UTC time, outcome and
evidence class for each step:

- **Deployed readback:** Use [release verification](../server-operations.md#release-verification)
  to confirm the running pin and readiness. For the OIDC-only configuration, record
  whether the deployment of that revision and image used the expected configuration
  by key name. If the deployment record is unavailable, mark
  that check as not witnessed rather than redeploying or inspecting secret values.
  Record archive checks separately. These checks do not prove human sign-in or a
  working restore.
- **Isolated fixture:** Record which binary, database, provider or delivery
  component was synthetic. Name what the test exercised. Database-only restores
  and router reconstruction are not matched-deployment recovery.
- **Live provider:** Record the approved environment and real sign-in,
  confirmation and alert observations. Receipts from an earlier or different
  environment are not current evidence.

Mark steps you could not run as not run. Keep credentials, tokens, claims, account
identifiers, mailbox contents and private browser state out of the record.

### Backup and recovery rehearsal

Keep a verified archive with its matching image digest, deployment configuration
and custody versions. For an actual cutover, preserve a set from before and a
fresh set from after the change. Verify restricted modes, checksums and restore
inventories, and read each archive in full. If a set is missing or a readback
disagrees, stop. Do not recreate a historical archive or waive a check. A
database-only restore drill does not start BrewMDM or check the saved OIDC
inputs.

Follow the [restore procedure](../backup-and-restore.md#back-up-and-restore-a-self-hosted-instance)
in a separately authorised, isolated environment. Keep the saved origin and
binding without routing live traffic to the restore. Fence device traffic and
notification delivery before starting it. Do not run your normal
deployment commands against the copy: they act on the deployed environment.
Use the matching image and inputs for `brewmdmd recovery-check --config-only`
before starting PostgreSQL if that release supports the option. After restoring
the database, run the full `brewmdmd recovery-check`. If the full check is not
available or refuses, stop and mark application recovery as unconfirmed. Do not
substitute another image or start serving to see what happens. Record the two
checks separately. Neither command tests whether the provider accepts sign-in.

After the checks pass, start that same image against the restored database.
Verify `/readyz` and read a known managed record through the restored application
using approved access. Record readiness and authenticated readback separately.
If the read uses a bearer, record that it proves local authority, not human
sign-in. If you cannot safely perform the read, mark it not run. Never restore
over a serving database for this witness or change the origin or binding to
make the restore start.

### Refusal and repair in isolation

Use an isolated deployment with a schema that supports the candidate release
and an identity provider fixture. With the fixture provider unavailable, check
that `oidc-config preflight` for otherwise valid changed binding inputs fails at
discovery without changing the active binding. Leave the isolated server running
after that refusal.
With the server stopped for the separate offline exercise, use well-formed but
changed inputs and no staged candidate. Check that `oidc-config apply` reports
`no OIDC binding candidate is staged` and leaves the active binding unchanged.
Startup with those changed inputs must refuse before serving and report
`oidc.binding-mismatch` without logging the values. With the original matching
inputs, check that the service restarts without provider contact while the
fixture provider is still unavailable. A redirect to the provider is not a
completed sign-in; no new session or elevation should result.

Bring the fixture provider back. With a wrong registered callback, verify the
fixture provider refuses the redirect and no session is issued. Correct the
fixture's registration without changing the binding. Return an ID token for
another client and verify that no session is issued. Restore the correct
audience in the fixture, then verify that the reserved subject is refused with
an absent or invalid entitlement. Restore the correct entitlement and verify a
fresh sign-in grants the expected Owner role without changing the binding. From
that session, before it has any elevation, try a sensitive action with the
provider omitting `auth_time`. There must be no elevation or sensitive effect,
and routine access must still work. Retry with a fresh `auth_time` and verify the
same session can elevate. A fixture does not replace the provider checks below.

### Provider checks

- [ ] At the approved deployment, sign in as the reserved subject and verify
      Owner access and `oidc.emergency.signed-in` in Audit. For a first bootstrap
      on an empty database, also expect `oidc.emergency.bootstrapped`. Check
      sign-out as in the first Owner procedure.
- [ ] With approved ordinary test accounts and separate browser sessions, verify
      assigned access at the intended role and refusal for an account not admitted
      to the console. Confirm that the refused attempt reaches BrewMDM's OIDC
      callback but gets no BrewMDM session. An access gateway denial is not a
      console admission result. Use the real provider for both checks.
- [ ] Choose **Elevate** in the signed-in account menu. This checks confirmation
      without running a sensitive operation. Verify fresh re-authentication with
      the same provider account, completion in the original session and the
      **Elevated access** expiry countdown. Verify `oidc.emergency.elevated` for
      emergency Owner confirmation. In one window, let the countdown expire.
      In a separate window, select **End now** and verify
      `session.elevation.ended` in Audit. After each, check that the server's
      elevation status (`GET /api/v1/session/step-up`) reports `elevatedUntil`
      as `null` and that an ordinary console read still works in that session.
- [ ] Set up [emergency access alerts](#emergency-access-alerts) and verify the
      email destination works before the sign-in and elevation being witnessed.
      If it was not ready at bootstrap, witness a later authorised sign-in.
      Check delivery and mailbox arrival against the audit times. A delivery status or sender receipt is not
      a mailbox readback. Where authorised and possible, read the message privately:
      check the event label, time and link to Audit, and that it has no provider
      subject, claim or token. Record delivery, arrival and message readback
      separately.
- [ ] Check `oidc.emergency.denied` and the corresponding
      `security.emergency-access.denied` subscription only in a separately
      authorised disposable exercise with a verified reserved subject and
      invalid entitlement. Do not remove a retained deployment's emergency
      entitlement to make an alert. Mark denial or message readback not run
      when held; a fixture or delivery receipt does not prove live readback.

### Machine access and report continuity

Use a disposable fixture, not an account, credential or report used by the
fleet. Save a report schedule for an independent verified recipient. Verify an
authorised read using only the original bearer credential, before and after
restarting the service or rebuilding its serving router against the same
fixture database. Then disable the credential's issuing account through the
normal access controls. Verify that the same bearer is refused, the token still
names its original issuer and is recorded as revoked, and the saved report
occurrence still runs once for the independent recipient. Capture delivery in
the fixture rather than sending mail to a real recipient. This is continuity
evidence, not proof of recovery from a backup or live mailbox delivery.
