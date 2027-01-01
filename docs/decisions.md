---
kind: explanation
reader: operator
---

# Product decisions

This page records the current product decisions that reach across BrewMDM: what each one is, why it was
made and what was turned down. A decision that belongs to one feature stays with that feature's page or
code. When a decision changes, its entry is replaced, so the page only describes what applies now.

## Configuration values

Owners and Admins with a recent sign-in can view setting values when comparing versions or checking
a device’s effective configuration. These roles can edit configuration and need the previous and current
values to understand a change. Other readers can see the setting names and what changed within their
device scope. Secrets stay hidden for everyone.

Each successful view of values records the actor and the profile, declaration or enrolment in the audit
log. Version comparisons also record the two revision IDs. The log excludes setting names and values.

## How features are designed

### Follow established device management practice

BrewMDM takes scope, behaviour, defaults and security posture from the way established device management
products work, as their public documentation describes it. It adds no protection beyond theirs unless Apple
requires it or another decision on this page does.

Why: administrators already know that behaviour, and extra protection costs them work.

Turned down: inventing a separate model for each feature.

Decided 2026-11-28.

Design: `docs/design/account-driven-enrolment.md`.

### Every finished feature is on

A product feature has an on or off switch only when turning it on has a significant effect elsewhere
that an administrator may reasonably want to avoid. That switch is a setting in the console. Environment
variables carry deployment configuration such as the database, listen addresses, origins and secret
references. Other product settings belong in Settings, with sensible defaults.

Each deployment chooses its own telemetry destination. Browser diagnostics stay off until you configure
a destination. Masked session replay requires separate authorisation in the deployment configuration,
so the person responsible for that installation decides whether recordings can leave it. See
[Browser diagnostics](monitoring.md#browser-diagnostics).

Why: a feature that has to be switched on at deployment is a feature most administrators never get.

Turned down: an environment variable for each feature.

Decided 2027-01-01.

Code: `internal/runtimesettings`.

### No compatibility promise before version 1

Releases before version 1 do not keep compatibility with earlier ones. A development database can be wiped.
A database that holds real or evidence data is carried forward by migrations.

Why: keeping old shapes working would slow the design down while it is still changing.

Turned down: compatibility shims.

Decided 2026-08-14.

Code: `db/migrations`.

## Who may do what

### Sign-in goes through your identity provider

People sign in, and confirm their identity again, through one OpenID Connect provider that is bound when the
server starts. The reserved emergency Owner needs that provider and its own entitlement too, and SCIM cannot
provision it. If the provider is unavailable, you restore access to it, or recover with the matching saved
sign-in configuration, image and database.

Why: a second way in is a second thing to protect, and it would bypass the provider's own controls.

Turned down: local passwords, and local bootstrap or recovery routes.

Decided 2026-12-03.

Code: `internal/oidc`. See [First Owner sign-in](runbooks/first-owner-bootstrap.md).

### Identity confirmation happens in place

When an action needs you to confirm your identity again, that happens inside your session, as part of what
you are doing. It never signs you out or sends you through sign-in again.

Why: losing the session loses the work in progress.

Decided 2026-11-28.

Code: `web/src/lib/step-up.ts`. See [Console identity and access](guide/identity/console-access.md).

### Agent credentials are broad by default

Active Owners and Admins may issue a full-access agent credential. It carries only its issuer's current rights
and limits on every console route open to automation, including issuing and rotating tokens for that issuer
without passing on optional capabilities. Its use is attributed and audited. Moving between Owner and Admin
keeps an eligible credential and changes its rights in either direction. A credential with an Owner-only
enrolment opt-in is revoked if the issuer becomes an Admin. Losing both roles, disablement, expiry or
revocation ends a credential permanently, and reinstatement never revives it. Binding the emergency Owner or the
identity provider, changing sign-in admission, rotating the directory provisioning secret, browser session
ceremonies, adding optional agent capabilities and approving a recovery-key request stay with a person.

Why: automation has to be able to do the administrator's work. A machine cannot complete an interactive
confirmation, so the issuer's live role and scope, separate opt-ins, revocation, expiry and the audit trail
are what bound it.

Turned down: a narrow default that has to be widened route by route, or keeping full automation with Owners
alone.

Decided 2026-12-25.

Code: `internal/auth/agent_grant.go`.

### Changes by an agent count the same as a person's

Group membership, group rules and links between a device and a user that an agent credential makes count the
same as those a person makes, including where a package is assigned.

Why: permission is the control and every change is audited.

Turned down: asking a person to confirm what an agent changed.

Decided 2026-12-03.

Code: `internal/groups` and `internal/deviceassignment`.

## Devices and data

### Inventory collects everything Apple exposes

BrewMDM collects everything Apple exposes on macOS, iOS and iPadOS: every declarative status item, managed
and unmanaged apps and device metadata. Only Apple's own limits, such as those of User Enrollment, and the
masking of secrets restrict what is stored or shown. The one limit on the number of apps or facts is a guard
against abuse on the size of a device's reply.

Why: data minimisation is not a goal of the product. An administrator cannot ask about what was never kept.

Turned down: caps on the number of apps or facts.

Decided 2026-12-22.

Code: `internal/mdm/inventory`.

### Shared iPad with several users is wanted

BrewMDM intends to manage Shared iPad with several users. It does not do so yet.

Why: it is one of the ways organisations deploy iPad.

Decided 2026-12-10.

See [BrewMDM capabilities compared](guide/capabilities/index.md).

### Ubuntu security updates use a reviewed package list and a host switch

This decision governs planned Ubuntu 24.04 LTS security update delivery. BrewMDM does not install
these updates yet.

The planned delivery installs updates only from a server-signed, reviewed
list of packages from the signed `noble-security` pocket, including linked dependency upgrades
shown to the caller before confirmation. Anyone who holds `operations.create` within the host's
scope will be able to request an update, including agent credentials within their issuer's live rights, and
authority will be checked again before delivery. A separate root job on the host will verify the signed
request itself and run only the system package manager, taking no commands, sources or flags
from the server. The host's own local switch will start off and must be enabled by a host
administrator before any update can run; a root stop file will stop new runs immediately. BrewMDM
will not reboot the host or roll back a package change, will report reboot-required state before and
after, and will never retry an uncertain outcome automatically. The device signer, the Homebrew
service account and the Mac agents gain no new rights.

Why: many security updates require linked library upgrades, so refusing linked packages would
block routine fixes, while requiring a reviewed list and an explicit local switch bounds root
execution to verified Ubuntu security packages without widening Homebrew or signer privileges.

Turned down: keeping Ubuntu security updates report-only, refusing linked dependency upgrades
outright, reserving update requests for Owners and Admins alone, or granting root rights to the
Homebrew service or device signer.

Decided 2026-12-28.

See [Check Ubuntu security updates](guide/fleet-assurance/index.md#check-ubuntu-security-updates).

## What BrewMDM does not build

### No Secure Enclave custody of BrewMDM's own keys

BrewMDM does not create or hold its own keys in the Secure Enclave, and has no fallback path or branch by
operating system version for it. An Apple ACME payload may still set `HardwareBound` or `Attest`: macOS
creates that key and BrewMDM never touches it.

Why: a background service has no unlocked keychain in which to create such a key.

Turned down: a second custody path that falls back to software.

Decided 2026-11-28.

See [MDM enrolment profile](mdm-enrolment-profile.md).

### The companion app executes nothing

The companion can submit a self-service request to the BrewMDM daemon, which decides it under its own
policy. Installing a cask from the companion is refused. A cask is upgraded only as a remote operation that
policy admits, on a cask that is installed and outdated, through the same containment path as other Homebrew
work.

Why: an app in the user's session must not become a way to run software changes.

Turned down: a companion that runs Homebrew itself.

Decided 2026-11-23.

See [Choose a software delivery path](guide/software-delivery/index.md).
