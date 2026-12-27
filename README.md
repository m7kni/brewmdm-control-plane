# BrewMDM - open-source, self-hosted MDM for Mac, iPhone and iPad

[![CI](https://github.com/m7kni/brewmdm-control-plane/actions/workflows/ci.yml/badge.svg)](https://github.com/m7kni/brewmdm-control-plane/actions/workflows/ci.yml)
[![Status: pre-v1](https://img.shields.io/badge/status-pre--v1-b45309)](docs/operator-guide.md)
[![Go](https://img.shields.io/badge/Go-1.27-003f40)](go.mod)
[![Licence: AGPL-3.0](https://img.shields.io/badge/licence-AGPL--3.0-003f40)](LICENSE)

BrewMDM is an open-source, self-hosted mobile device management (MDM) server for Mac, iPhone and iPad. This repository holds the control plane, which includes a Go server, PostgreSQL database and React console. The control plane also receives Homebrew formula inventory from Linux machines.

- **Enrol** Macs, iPhones and iPads through Automated Device Enrolment with Apple Business Manager, a work account or a profile.
- **Configure** them with configuration profiles and Declarative Device Management (DDM), and see what each device reports back.
- **Update** macOS, iOS and iPadOS by a deadline.
- **Deliver** App Store apps and signed Mac packages.
- **Secure** devices with FileVault key escrow, compliance checks, Lost Mode and remote erase.
- **Manage Homebrew** on Macs with inventory, signed policy, Brewfiles and version locks.

See [brewmdm.app](https://brewmdm.app/) for the overview and [what is built and what is planned](https://brewmdm.app/features/). Use the [macOS agent](https://github.com/m7kni/brewmdm-macos-agent) for Homebrew management on Macs and the [Linux agent](https://github.com/m7kni/brewmdm-linux-agent) to collect and report Homebrew formula inventory on Linux. The [BrewMDM organisation page](https://github.com/brewmdm) lists the other repositories.

**Pre-v1 status:** BrewMDM is under active development. Use the control plane for evaluation. Read the [operator guide](docs/operator-guide.md) for the checks to run before enrolling a device and for current deployment limits.

## Local reference stack

[Try the published image with Docker Compose](docs/guide/self-hosting/compose.md).
Bring an HTTPS reverse proxy and an OpenID Connect provider with a test account.
Compose starts PostgreSQL and the control plane. It does not create a test provider or a local login.
You can sign in as the first Owner and explore the empty console without Apple MDM credentials or a device. To enrol a Linux machine in the lab, [enable Linux enrolment](docs/guide/self-hosting/compose.md#enable-linux-enrolment) before starting the server.

The lab uses PostgreSQL 19 in a private development network and listens on
`127.0.0.1:8080` behind your proxy. [Rehearse a restore](docs/guide/self-hosting/compose-recovery.md)
before upgrading. Removing the containers leaves `.data/postgres` and your private `.env` on disk.

You can also [build an image locally](docs/local-control-plane.md#prepare-the-source-build)
and use it with the same Compose files.

## Architecture

`cmd/brewmdmd` composes the HTTP APIs, domain services, background workers and embedded React console in one Go process backed by PostgreSQL 19. Administrative callers, the macOS endpoint agent and Apple devices each authenticate under separate route prefixes and authorities.

![BrewMDM control plane system overview. Everything on the server runs in one Go process, brewmdmd. A browser calls the HTTP router on /api/v1, the macOS endpoint agent on /agent/v1 and Apple devices on /mdm/v1. The router serves the embedded console and calls the domain services, which store their data in PostgreSQL. Background workers also call the domain services, send notifications to recipients and ask the Apple push service to wake a device. The push only wakes the device; it carries no command. The process also exports OpenTelemetry data.](docs/assets/diagrams/system-overview.svg)

See [System overview](docs/guide/architecture/system-overview.md) and [Data flow](docs/guide/architecture/data-flow.md) for authority boundaries, transaction ownership and outbox delivery.

## Capabilities and documentation

| Area | Scope in current source | Reference |
| --- | --- | --- |
| Apple MDM and DDM | Enrolment profiles, APNs wake-ups, configuration profiles, Declarative Device Management, OS updates, inventory and software delivery | [Apple MDM onboarding](docs/guide/apple-mdm-onboarding/index.md), [Profiles and declarations](docs/guide/apple-configuration/index.md), [DDM support](docs/mdm-declarative-support.md) |
| Homebrew fleet management | Admission policies, Brewfiles, version locking, predicted prechecks, post-operation containment and privacy-minimal compliance read-back | [Homebrew management](docs/guide/homebrew-management/index.md), [Policy enforcement](docs/homebrew-policy-enforcement.md) |
| Fleet-as-code and mirrors | Export, plan and apply with server-enforced code ownership, plus air-gap mirror bundle contracts | [Fleet-as-code v2](docs/fleet-as-code-v2.md), [Offline mirror bundle](docs/offline-mirror-bundle.md) |
| Identity and audit | Startup-bound OIDC sign-in, in-session step-up, built-in roles, scoped automation credentials and transactional audit records | [Console identity and access](docs/guide/identity/console-access.md), [First Owner sign-in](docs/runbooks/first-owner-bootstrap.md) |
| Observability and assurance | OpenTelemetry export, fleet compliance verdicts, advisory coverage, signed SBOM exports and signed webhook payloads | [Monitoring](docs/monitoring.md), [Fleet compliance](docs/guide/fleet-assurance/index.md), [SBOM attestation](docs/sbom-attestation.md), [Webhook payload v2](docs/api/notification-webhook-payload-v2.md) |
| Self-hosting and operations | Lab self-hosting requirements, Apple-issued material, TLS, certificates, backups and container image verification | [Self-hosting guide](docs/guide/self-hosting/index.md), [What Apple provides](docs/guide/self-hosting/what-apple-provides.md), [Operator guide](docs/operator-guide.md), [Release images](docs/release-images.md) |

## Plan a self-hosted evaluation

- [BrewMDM capabilities compared](docs/guide/capabilities/index.md) describes the scope of BrewMDM by capability.
- [What you run and what Apple provides](docs/guide/self-hosting/what-apple-provides.md) sorts the pieces of a self-hosted install into what you run alone, what Apple issues to you and what needs Apple's MDM vendor certificate, and says how BrewMDM provides the signature.
- [Self-host a BrewMDM server](docs/guide/self-hosting/index.md) is the path from requirements to first start, renewals and recovery.
- [From install to a managed fleet](docs/guide/getting-started/index.md) puts the whole administrator path in order, from planning to enrolled, configured and monitored devices, with the check that shows each stage worked. It includes a Linux-only route that needs no Apple account or push certificate.

## Development posture

- A single node (one server process) is the default. You can [run more than one node](docs/guide/self-hosting/high-availability.md) on one database; database failover and host redundancy are the operator's.
- `db/schema/*.sql` is the authoritative shape for an empty database. An existing database walks forward through the immutable `db/migrations` chain; an unknown digest, a gap or a changed historical step stops the process. There are no compatibility shims before v1.
- Numeric protocol bounds come only from `*-limits.v1.json` files (the protocol repository's `schema/` and this repository's `api/`); they are not copied into prose.
- Secrets are environment or secret-manager inputs. They must never be passed in argv or written to logs, OTel, audit or error responses.
- Published images use `main` and `main-<sha7>`. Pin the digest. The local build defaults to `unstable`. Self-hosting is for evaluation only.

## Development checks

Start with [the contributor setup and first test](CONTRIBUTING.md#first-checks).
Run `just check-fast` for local changes. The wider gate also builds the image,
so [prepare the protocol checkout](docs/local-control-plane.md#prepare-the-source-build)
before running it.

```sh
just check </dev/null
```

The gate verifies generated schema/sqlc/SPA artifacts, Go vet and lint, frontend lint/build, race-enabled tests against real PostgreSQL 19, SPA unit tests, the email-inbound worker typecheck and tests, workflow policy, and the non-root container build. `just --list` shows every task.

See [CONTRIBUTING.md](CONTRIBUTING.md) for the frozen seams and per-domain layout.

## Licence

Copyright (C) 2026 The BrewMDM authors. See [LICENSE](LICENSE) for the control-plane source licence (GNU AGPLv3). Bundled third-party material may carry separate notices and terms. See the [ProfileManifests attribution](tools/profilemanifests/NOTICE.md) for the app settings catalogue.
