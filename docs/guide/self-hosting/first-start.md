---
kind: guide
reader: operator
---

# First start

The order that avoids the failures that are hard to read. The first start decides things that cannot be
changed for that database, so read the next section before you run it.

## What the first start decides

- **The public origin.** The server binds an empty database to `BREWMDM_PUBLIC_ORIGIN` and refuses any
  other origin for that database afterwards. Changing the origin means a new database. Enrolled devices
  also keep the URLs they were issued.
- **The device origin**, if you use one. The agent API origin binds at the first serving start, to the
  device origin when set and to the public origin otherwise. Set it before that start. Adding it later
  moves Apple MDM to the device origin only, and changing or removing a bound one stops the server
  starting.
- **The sign-in trust binding.** The provider, client, redirect and secret custody bind at first start.
  See [identity provider](identity-provider.md).
- **The first Owner.** On an empty database, only the named first Owner address, or the emergency Owner,
  can sign in. Prove the emergency account's ID token carries its claim in the form you configured before
  you rely on it.

## Order of operations

For a disposable installation, follow the [Compose steps](compose.md).
For a retained installation, work through the steps below.

1. Meet the [requirements](requirements.md) and choose every origin.
2. Generate the keys and store them with the other [credentials](credentials-and-tokens.md).
   For Linux, include the [enrolment lookup key and version](../../operator-guide.md#pre-authorised-enrolment-custody)
   even if agents use the console origin.
3. Register the [identity provider](identity-provider.md) client, with the redirect for your origin.
4. Provision PostgreSQL: the server identity CA, the logins and an empty `brewmdm` database.
5. For [Apple MDM](apple.md), prepare the SCEP issuer, asset origin and signing
   service access. Add an Apple Business key file only if you use its API.
   Import the ADE token and upload the push certificate after startup.
6. Set up the [TLS edge](network-and-tls.md) and your certificates, and run the ATS check against each
   device-facing origin.
7. **Check the configuration offline.** With the same environment the server will use, run

    ```sh
    brewmdmd recovery-check --config-only
    ```

    It applies the same checks as serving to the environment inputs, including OIDC trust and key
    custody, without contacting PostgreSQL or the provider. It cannot check discovery,
    mounted files, the client secret against the provider or keys against stored data.

8. Start the server. It applies the embedded schema to the empty database, binds the origin and starts
   serving. Check the [health probes](../../monitoring.md#health-probes): a listening process is not a
   ready service.
9. Sign in through the real HTTPS edge as the first Owner. Follow the
   [first Owner runbook](../../runbooks/first-owner-bootstrap.md) and confirm the first-Owner grant in the
   audit log. Then remove `BREWMDM_OIDC_FIRST_OWNER_EMAIL`.
10. For Apple MDM, sign in as an Owner and upload the push certificate. For automated enrolment, use
    **Manage ADE token** to connect your service and run a sync. The Apple Business
    API connection is optional. See [Apple setup](apple.md).
11. For an agent-only installation, [enrol a Linux machine](../getting-started/index.md#enrol-a-linux-machine)
    or [approve a Mac and check its inventory](../../local-control-plane.md#3-enrol-and-approve-a-device).
    For Apple MDM, enrol one test device and watch it check in. If employees will use the
    [Mac enrolment page](../apple-mdm-onboarding/index.md#let-people-enrol-their-own-mac), test that path
    with an eligible account before sharing the link. Only a real device proves the device origin, the
    signing chain and the push path end to end.
12. Take a first backup and rehearse a restore on a copy. See
    [upgrade, back up and restore](upgrade-backup-restore.md).

## When it does not start

Check the exit status and [exported startup logs](../../monitoring.md#refused-configuration-and-startup-observations).
Look for `brewmdm.refusal`, `error.type` and any `config.key` or `error.action`. The server
has no fallback to container logs. Operator commands report `error.cause` on standard error.
For an [interrupted upgrade](upgrade-backup-restore.md#if-startup-stops), read the database
checkpoint even if no event arrived. Keep diagnostic output private.

- For `config.exact-reference`, `config.exact-version` or `oidc startup binding input is invalid`,
  check the [three OIDC reference formats](identity-provider.md#values-you-give-the-server).
- For `config.canonical-secret`, check key length, alphabet and padding against
  [credentials and tokens](credentials-and-tokens.md). Encode the provider's secret once.
- Check the database server identity and the separate receipt-maintenance login.
- Check that the package directory exists, is not a symlink and allows only the
  owner to write. Mount the [same storage](package-storage.md#shared-package-storage) on every node.
- For an origin or sign-in binding mismatch, restore the matching inputs.
  Leave the stored rows intact.

The [troubleshooting guide](../troubleshooting/server-start-and-health.md) goes further.
