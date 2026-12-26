---
description: Back up a disposable Compose lab, restore its inventory on a separate project, change images and remove the lab.
kind: guide
reader: operator
---

# Restore and upgrade a Compose lab

Use this exercise with the [single-node lab](compose.md), test identities and
local package volumes. For a retained installation, use the [full recovery
procedure](upgrade-backup-restore.md) including external services and keys.

## Back up the lab

Start in the running lab directory. Record the image digest and keep a protected
copy of `.env` separately. Keep the matching Compose files, login script and
any public issuer CA certificate. Check your Owner role under **Settings >
People and roles** and the first grant under **Activity > Audit log**.
If you enrolled a machine, record its name, platform, group and last seen time
in **Devices > All devices**. Keep the enrolment lookup key and its version
in the protected copy of `.env` even after the token has been used.

Run the whole block, including the parentheses. It stops on the first error.
Use a new directory on protected storage for every backup. If `mkdir` reports
that the directory exists, choose a different name so the old archives stay intact.

```sh
(
  set -e
  umask 077
  backup=../backup
  mkdir "$backup"
  docker compose stop control-plane
  echo 'Backing up PostgreSQL'
  docker compose exec -T postgres pg_dump -U brewmdm_migration -Fc -d brewmdm > "$backup/brewmdm.dump"
  echo 'Archiving package volumes'
  docker run --rm --volumes-from "$(docker compose ps -aq control-plane):ro" \
    --entrypoint tar postgres:19.0-alpine -C /var/lib/brewmdm -cf - \
    --exclude=.brewmdm-store-id endpoint-update-packages package-catalogue > "$backup/packages.tar"
  docker compose down
)
```

The archive omits the [store identity](package-storage.md) so the new volumes
get their own identity. Keep both archives together and protect them like the
original data. The database dump preserves grants but omits cluster logins.

## Restore to a separate project

Keep the original stopped. Use a fresh sibling directory with a different
Compose project name so the copy has its own database, network and volumes.
Leave `COMPOSE_PROJECT_NAME` unset and choose a directory name no other
project uses. Keep real clients and outbound services away from the copy.

```sh
(
  set -e
  umask 077
  mkdir ../restored-lab
  cp compose.yaml compose.override.yaml ../restored-lab/
  if [ -f issuer-ca.crt ]; then cp issuer-ca.crt ../restored-lab/; fi
  cp -R deploy ../restored-lab/
  cd ../restored-lab
  chmod 755 deploy/postgres/init deploy/postgres/init/00-application-role.sh
)
```

Only after the copy succeeds, change to the new directory with `cd ../restored-lab`.
The block copies the configuration files but leaves out `.env`. Restore
that file from the protected copy into the new directory. Keep its original
origin, keys, passwords and image digest. Run `chmod 600 .env` and check
that the first Owner setting is absent. Have that image available locally. The first
PostgreSQL start runs the login script against the empty data directory.
Use the original lab's proxy and test provider. In a new shell, set `origin`
to the original HTTPS origin again before checking readiness. If you mounted `issuer-ca.crt`,
make the copy readable by the container user. A restrictive `umask` can leave
the copy readable only by its owner. Set `backup` to the directory you used above.

```sh
(
  set -e
  backup=../backup
  if [ -f issuer-ca.crt ]; then chmod 644 issuer-ca.crt; fi
  docker compose run --rm --no-deps --pull never -T control-plane recovery-check --config-only
  docker compose up --no-build -d --wait postgres
  echo 'Restoring the database into the empty project'
  docker compose exec -T postgres pg_restore --exit-on-error -U brewmdm_migration \
    -d brewmdm < "$backup/brewmdm.dump"
  docker compose create --no-build control-plane
  docker run --rm -i --volumes-from "$(docker compose ps -aq control-plane)" \
    --entrypoint tar postgres:19.0-alpine -C /var/lib/brewmdm -xpf - < "$backup/packages.tar"
  docker compose run --rm --no-deps --pull never -T control-plane recovery-check
)
```

The last command must verify the schema marker, public origin and recorded
keys. A different release can refuse the schema marker. Check the saved image
digest before going further. The check does not migrate or inspect package files.

```sh
docker compose up --no-build -d --wait
```

Check [HTTPS readiness](compose.md#start-and-sign-in) and sign in with the
original account. Leave the first Owner setting out. Check the Owner role and
the original audit event. If you enrolled a device, compare its record and any reported inventory too.
Verify any package files you stored separately.

## Upgrade the copy

If the target image applies migration 323 or enables multiple roles on a release B
installation, rehearse the respective stopped procedure:
[convert to role assignments](upgrade-backup-restore.md#convert-to-role-assignments)
or [enable multiple role assignments](upgrade-backup-restore.md#enable-multiple-role-assignments).

1. In the restored lab, record the [committed checkpoint](upgrade-backup-restore.md#read-the-committed-checkpoint)
   and a few device records. Repeat [the backup](#back-up-the-lab) with a new
   directory such as `backup=../before-upgrade`. Keep the original backup.
2. [Pull the target image](compose.md#choose-an-image). Compare the example
   files at its revision with your copies and apply any required changes.
   Update the image digest in the restored `.env`. Keep the origin, passwords
   and keys unchanged.
3. Run the configuration check and start the new image.

   ```sh
   docker compose run --rm --no-deps --pull never -T control-plane recovery-check --config-only
   docker compose up --no-build -d --wait
   ```

4. [Wait for HTTPS readiness](compose.md#start-and-sign-in). Startup applies migrations.
   Repeat the checkpoint queries and run the full `recovery-check` command above.
   Sign in and check the same records again.

If the container exits, run `docker compose ps -a` and follow
[the interrupted upgrade checks](upgrade-backup-restore.md#if-startup-stops).
When the upgrade permits going back, [restore to a separate project](#restore-to-a-separate-project)
from the pre-upgrade backup with its matching image and private settings. Choose another
unused directory and project name. Leave the failed installation stopped.

Compose sets the release label to `unstable` for both images. Check the running
container's revision against the full commit you recorded when you pulled the image.

```sh
docker inspect "$(docker compose ps -q control-plane)" \
  --format '{{index .Config.Labels "org.opencontainers.image.revision"}}'
```

## Remove the lab

If you enrolled a disposable Linux machine, [retire it and remove the agent](../getting-started/index.md#remove-the-linux-agent)
before discarding the server. Removing the server leaves the agent installed.

Run `docker compose down` to keep data for another start. To discard the package
volumes as well, run the following in **each disposable project directory**
while its Compose files and `.env` are still present.

```sh
docker compose down --volumes --remove-orphans
docker compose ps -a
```

The list should be empty. This leaves `.data/postgres`, `.env` and backups on
disk. After checking the paths and deciding which backups to retain, remove the
disposable directories, including hidden files. PostgreSQL files can require
administrator rights. Remove the lab proxy, test registration and test secrets.
Keep any credentials still needed by a retained backup.
