---
description: Run the published control plane with PostgreSQL and sign in as the first Owner.
kind: guide
reader: operator
---

# Try the published image

This disposable lab runs the console and agent API on one computer. It uses a
private Docker network and the development exception for PostgreSQL without TLS.
Use test data only. Apple MDM and an agent installer are separate.

You need Docker with Compose v2 supporting `additional_contexts` and `--wait`,
a shell, OpenSSL, curl, a UUID generator, an HTTPS reverse proxy
and an [OpenID Connect provider](identity-provider.md). Check that
`docker compose version` works and that port 8080 is free on loopback.

## Choose an image

If you have a source checkout, you can [build the image locally](../../local-control-plane.md#prepare-the-source-build)
and go straight to [the lab directory](#prepare-the-lab-directory) on that Docker host.

Otherwise, pull the current [evaluation image](../../release-images.md). Save both lines of
output from the inspection commands. The digest identifies the image to run. The revision
identifies the matching example files. The `main` tag can move between runs.

```sh
image=ghcr.io/m7kni/brewmdm-control-plane:main
docker pull "$image"
docker image inspect "$image" --format '{{index .RepoDigests 0}}'
docker image inspect "$image" --format '{{index .Config.Labels "org.opencontainers.image.revision"}}'
```

## Prepare the lab directory

Create an empty directory outside the checkout. Use a unique directory name and leave
`COMPOSE_PROJECT_NAME` unset so the lab gets its own network and volumes.

Save [compose.yaml](../../examples/compose/compose.yaml), [env.example](../../examples/compose/env.example)
and [00-application-role.sh](../../examples/compose/00-application-role.sh) there under those names.
The last file sets up the database logins inside PostgreSQL on first start. Use the copies
from the image revision. A newer example can omit a setting the older server requires.

If you have a Git clone, the following block copies the three files for you.
Run it in the empty lab directory. Set `repo` to the path to your clone and
`revision` to the recorded commit. For a local build, use the commit you built.

```sh
(
  set -e
  repo=../brewmdm-control-plane
  revision='<recorded-commit>'
  for file in compose.yaml env.example 00-application-role.sh; do
    git -C "$repo" show "$revision:docs/examples/compose/$file" > "$file"
  done
)
```

If Git cannot find the revision, update the clone. If that release has no Compose
example, choose a published image that includes one. Check all three files are
present and non-empty before preparing the login script and private settings.

```sh
umask 077
mkdir -p deploy/postgres/init
mv 00-application-role.sh deploy/postgres/init/
chmod 755 deploy/postgres/init deploy/postgres/init/00-application-role.sh
cp env.example .env
```

## Fill in the private environment file

1. In `.env`, uncomment `BREWMDM_CONTROL_PLANE_IMAGE_ID` and use the whole
   `ghcr.io/…@sha256:…` value from the first inspection command. For a local
   build, use the tag you gave `just image` instead.
2. Generate a different [32-byte base64url value](credentials-and-tokens.md#generate-your-own-keys)
   for each of the five passwords and each empty current key. Leave both previous
   wrapping key fields empty. Keep the version numbers and validator paths.
   For `BREWMDM_SBOM_ATTESTATION_SOURCE_ID`, use a fresh lower-case UUID
   (`uuidgen | tr '[:upper:]' '[:lower:]'` on a system with `uuidgen`).
3. Set `BREWMDM_PUBLIC_ORIGIN` to your browser's HTTPS origin without a trailing
   slash. Point your [TLS proxy](network-and-tls.md) at `http://127.0.0.1:8080`
   on the Docker host. Preserve the incoming Host header, including any port.
4. [Register a client](identity-provider.md#register-one-application-per-environment).
   Enter the issuer, client ID, full console redirect URI and
   [encoded client secret](identity-provider.md#encode-the-client-secret).
   Keep the example reference formats. The browser must trust the proxy and
   the container must reach and trust the issuer. Inside a container,
   `localhost` points back to that container.
5. Uncomment `BREWMDM_OIDC_FIRST_OWNER_EMAIL`. Enter the exact bare email
   the provider puts in the intended Owner's ID token. Restrict access to the
   test client at the provider.

Keep this file private. Compose uses it to construct the server settings.
Exported shell variables can override it. A plain `docker compose config`
prints the resolved secrets, so use the quiet check below.

### Enable Linux enrolment

If you plan to enrol a Linux machine, add two lines to the private `.env`.
Set `BREWMDM_PREAUTHORIZED_ENROLLMENT_LOOKUP_KEY` to a new
[32-byte base64url value](credentials-and-tokens.md#generate-your-own-keys)
and set `BREWMDM_PREAUTHORIZED_ENROLLMENT_LOOKUP_KEY_VERSION=1`.
Keep both with the other keys for recovery. Reuse the existing pair if you
already configured it.

Also pass both settings to the server. Add this block under `control-plane:`
in the override below, at the same level as its `volumes:` entry.

```yaml
    environment:
      BREWMDM_PREAUTHORIZED_ENROLLMENT_LOOKUP_KEY:
      BREWMDM_PREAUTHORIZED_ENROLLMENT_LOOKUP_KEY_VERSION:
```

Without these settings the console can accept sign-ins but the server cannot
issue a Linux token. If the lab is running, repeat the
[configuration check and start](#start-and-sign-in) to apply the change.
Leave the first Owner setting out once you have signed in.

## Keep data between starts

Save this as `compose.override.yaml` beside `compose.yaml`. Compose loads it
automatically. It sets the [PostgreSQL lock budget](requirements.md#postgresql)
and keeps package files when you replace the container. PostgreSQL already
stores its data under `.data/postgres`.

```yaml
services:
  postgres:
    command: ["postgres", "-c", "max_locks_per_transaction=512"]
  control-plane:
    volumes:
      - updates:/var/lib/brewmdm/endpoint-update-packages
      - catalogue:/var/lib/brewmdm/package-catalogue
volumes:
  updates: {}
  catalogue: {}
```

If your test issuer uses a private certificate authority, save its public
CA certificate as `issuer-ca.crt` in the lab directory. Make it readable by
the container user with `chmod 644 issuer-ca.crt`. Add this entry to the `volumes` list for `control-plane`
alongside the two package volumes. Keep the CA private key off the server.

```yaml
      - ./issuer-ca.crt:/etc/ssl/certs/issuer-ca.crt:ro
```

The browser must also trust the issuer and proxy. If you restore the lab,
copy the public CA file alongside the Compose files before starting the copy.

## Start and sign in

Set `origin` below to your public origin. The image already contains the server
and console. Keep `--no-build` so Compose uses that image in the lab directory.

Stop if a Compose command fails. The offline check should say `database not checked`.
It validates inputs before PostgreSQL starts. If it reports `config.required`, check
the setting named by `config.key` in both `.env` and the service's `environment` in
`compose.yaml`. If it is missing from the example, compare the revision with the image.

Compose can report the container running while migrations are still in progress.
The proxy can return 502 during this wait. The HTTPS check retries every two seconds.

```sh
origin=https://console.example.org
docker compose config --quiet
docker compose run --rm --no-deps --pull never -T control-plane recovery-check --config-only
docker compose up --no-build -d --wait
echo 'Waiting for HTTPS readiness while the server starts'
curl -fsS --retry 60 --retry-connrefused --retry-delay 2 --max-time 10 "$origin/readyz"
```

Wait for HTTP 200 and `{"status":"ready"}`. For a persistent 502, check the proxy target,
`docker compose ps -a` and the [startup failure checks](first-start.md#when-it-does-not-start).
The server sends diagnostics to an OpenTelemetry collector. Without one,
`docker compose logs control-plane` can be empty even after a failed start.

Open the HTTPS origin and choose **Sign in with organisation account**.
Use the [first Owner account](../../runbooks/first-owner-bootstrap.md) you set up above.
Before enrolling anything, check **Settings > People and roles** for your Owner role,
**Activity > Audit log** for **OIDC first owner granted** and **Devices > All devices**
for an empty list. Sign out using the account menu. Remove `BREWMDM_OIDC_FIRST_OWNER_EMAIL` from
`.env` and apply the change.

```sh
docker compose up --no-build -d --wait control-plane
echo 'Waiting for HTTPS readiness after the configuration change'
curl -fsS --retry 60 --retry-connrefused --retry-delay 2 --max-time 10 "$origin/readyz"
```

Sign in again with the same account. To stop and start the lab later, run
`docker compose down`, then repeat the [full start](#start-and-sign-in)
including the HTTPS check.
Keep the directory name, volumes, database and `.env` together. Leave the
first Owner setting out.

To test a Linux agent, [enrol a Linux machine](../getting-started/index.md#enrol-a-linux-machine)
that can reach this instance over trusted HTTPS. If you have a Mac with the agent configured
for this instance, [approve its claim and verify inventory](../../local-control-plane.md#3-enrol-and-approve-a-device).
Then [back up, restore, upgrade or remove the lab](compose-recovery.md).
