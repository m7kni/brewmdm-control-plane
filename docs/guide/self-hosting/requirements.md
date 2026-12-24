---
kind: reference
reader: operator
---

# Requirements

What to have in place before the first start. Each item links to the page that explains how to
obtain or configure it.

## Compute and image

- A host that runs OCI containers on `linux/amd64` or `linux/arm64`. Use the published image, with the
  console embedded, pinned by digest. See [release images](../../release-images.md).
- Room for one control plane process, plus the two asset sidecars if you serve declarative assets. To run
  several, see [run more than one node](high-availability.md).
- A directory the process owns for staged endpoint update packages. The server does not create it. It
  refuses to start if it is missing, a symlink, or writable by group or other. The server keeps a small
  marker file, `.brewmdm-store-id`, in it. Leave that file in place, but do not copy it to
  new storage. Packages can live in an S3-compatible bucket instead, and the directory then holds this node's
  copies. See [shared package storage](package-storage.md#shared-package-storage).
- The SBOM validator tools the server needs at startup are in the image. Use the image's own paths, as
  the reference Compose file does, rather than installing the tools yourself.
- Accurate clocks (NTP). Device signatures are checked within a 300 second tolerance, and step-up
  sign-in needs a fresh, whole-second `auth_time` from the provider.

## PostgreSQL

- A server whose identity the control plane verifies (`sslmode=verify-full` with a CA file). Plain
  connections are accepted only for a development environment against a local host.
- Separate logins for separate authorities. The schema owner runs migrations. The application login
  serves requests and does not inherit schema authority. A dedicated receipt-maintenance login runs
  the pruning job; it must be non-inheriting, non-superuser, with no role memberships, and it must
  exist before the migration that grants it rights. If you serve declarative assets, the asset
  sidecar has its own login.
- The scripts in `deploy/postgres/init` and the reference `compose.yaml` show the shape of those logins.
  Initialisation scripts run only on an empty data directory: adding a login later is an explicit
  `CREATE ROLE` on your own database, and recreating a container never provisions one.
- Room for the locks that a large change takes. Set `max_locks_per_transaction` to 512 or more. A change
  holds at least three locks for each device until it commits, and one configuration publication can
  reach 10,000 devices. PostgreSQL's default is too small for that, and the change fails with
  `out of shared memory`. On PostgreSQL 19 with 100 connections, 512 takes about 25 MiB of memory at start.
  One apply from a Git repository that takes apps off more than about 20,000 devices needs a higher value:
  2048 covers the largest and takes about 100 MiB. A new value needs a database restart.
- Durable storage for the data directory and a backup path off the database host. See
  [upgrade, back up and restore](upgrade-backup-restore.md).

## Names and certificates

- A **public origin** for the console and Owner API, for example `https://mdm.example.org`. It is bound
  to the database at first start. See [first start](first-start.md).
- A **device origin**, optional. It lets you expose only the device protocol to the internet and keep
  the console on a private path.
- For Apple MDM, an **asset origin** distinct from the others. The server needs it to start its MDM
  services. Declarative assets are served from it only if you run the asset listener.
- Publicly trusted TLS certificates for every origin that devices use, meeting Apple's App Transport
  Security baseline for Apple devices. Details in [network and TLS](network-and-tls.md).

## Outbound network access

The control plane makes outbound HTTPS requests, apart from the exception below. Allow them from the
host, and never route them through a proxy that rewrites TLS.

- For Apple MDM, the device enrolment service, the Apple Business API and its token endpoint, the Apps and
  Books service (`vpp.itunes.apple.com`) and its content metadata lookup
  (`uclient-api.itunes.apple.com`) if you use Apps and Books, the software update catalogue, and
  Apple's push service for waking devices. Without the content metadata lookup no app's bundle
  identifier is verified, so no assigned app is installed.
- For Apple MDM, the vendor signing service used to sign the push certificate request (see [Apple setup](apple.md)).
- Your identity provider's discovery, authorisation, token and key endpoints.
- Optional: the SCEP URL of your own certificate authority, if it issues device identities. This one can use
  plain HTTP and a private address. See [external enrolment CA](external-enrolment-ca.md#prepare-your-ca).
- Optional: an OTLP telemetry endpoint, an email provider and the public vulnerability sources the
  advisory feature reads.

For [Linux enrolment](../getting-started/index.md#enrol-a-linux-machine), the machine running the install commands also needs HTTPS access to GitHub to download and verify the release.

## Services and accounts

- An [identity provider](identity-provider.md) that speaks OpenID Connect.
- For automated enrolment, an Apple Business Manager or Apple School Manager organisation and an administrator to
  create the device management service.
- For [Apple MDM](apple.md), an Apple account for the Push Certificates Portal and access
  to a service that signs your push certificate request.
- A secret store that can deliver values to the process as environment values or as private files, keep
  versions, and be backed up separately from the database.
- A trusted workstation for generating keys. The console can decrypt the ADE token.
  If you keep its private key elsewhere, [decrypt the token before a host import](apple.md#automated-device-enrolment-the-service-and-its-token).
