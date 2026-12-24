# BrewMDM control plane

Use BrewMDM to enrol Apple devices, deliver settings and software, and
manage Homebrew on Macs. Check a device's last report to see what it
applied. A queued action can still be waiting for a device to check in.

These guides describe the pre-v1 source. Check which features your deployment
has enabled before following a procedure.

## Start here

- [From install to a managed fleet](guide/getting-started/index.md) - the order of an
  administrator's work, with the check that shows each stage worked.
- [Run a local control plane](local-control-plane.md) — run the disposable local stack, establish
  Owner access, enrol a device, author policy, inspect operations, and understand
  the pre-v1 limits.
- [Operator guide](operator-guide.md) - the configuration reference, with links to agent
  credentials, device administration, server operations and backup.
- [BrewMDM capabilities compared](guide/capabilities/index.md) - what BrewMDM does
  by capability, with the question to ask of any device management product.
- [What you run and what Apple provides](guide/self-hosting/what-apple-provides.md) -
  what you can self-host alone and what needs Apple's MDM vendor certificate.
- [Self-host a BrewMDM server](guide/self-hosting/index.md) - requirements, every
  credential and token, Apple and identity provider setup, TLS, first start,
  renewals, upgrade, backup and restore.
- [Console identity and access](guide/identity/console-access.md) - sign-in,
  role assignment and credentials for automation.
- [Apple MDM onboarding](guide/apple-mdm-onboarding/index.md) - set up push and
  choose between automated enrolment, a web link and account-driven enrolment.
- [Move devices to BrewMDM from another MDM](guide/apple-mdm-onboarding/moving-from-another-mdm.md) -
  what moves without an erase, what a device keeps, and the order of the work.
- [Apple profiles, declarations and OS updates](guide/apple-configuration/index.md) -
  tell configured intent from what a device can receive or has reported.
- [Manage Homebrew on enrolled Macs](guide/homebrew-management/index.md) - use
  admission policy, Brewfiles, locks and mirrors for different decisions.
- [Choose a software delivery path](guide/software-delivery/index.md) - compare
  self-service requests, signed packages and App Store assignments.
- [Device administration](device-administration.md) - queue scripts on Macs
  and follow an App Auto-Patch rollout.
- [Configuration from Git](configuration-from-git.md) - review a plan with
  environment overrides before applying it.
- [Fleet compliance and alerts](guide/fleet-assurance/index.md) - read device
  verdicts and advisory coverage, export reports and route notifications.
- [Troubleshooting by symptom](guide/troubleshooting/index.md) - choose the next
  check based on what you can observe.
- [Homebrew policy enforcement](homebrew-policy-enforcement.md) — the current
  operation-boundary enforcement and compliance read-back contract.
- [Notification webhook payload v2](api/notification-webhook-payload-v2.md) —
  the pinned outbound notification payload, event record route and
  request-authentication contract.
- [First Owner sign-in](runbooks/first-owner-bootstrap.md) - configure the
  identity provider and verify emergency Owner access.
- [Maintenance health](runbooks/maintenance-health.md) — bounded scheduler,
  receipt, lease, retry, and readiness handling.
- [ADE token renewal](runbooks/ade-token-renewal.md) — renew the ADE server token
  before the connection expires.

## Operator traps

These pages answer the questions that most often surprise an operator.
BrewMDM is pre-release.

- [Claim precedence and retraction](explainers/claim-precedence-and-retraction.md)
  — suppressing a lower claim is different from inheriting it.
- [Conflicts and accepted generations](explainers/conflicts-and-accepted-generations.md)
  — a blocked candidate does not replace the accepted generation.
- [Withdrawal and device observation](explainers/withdrawal-and-device-observation.md)
  — an ACK is not evidence of removal.
- [Homebrew containment and uninstall](explainers/homebrew-containment-and-uninstall.md)
  — containment neither uninstalls automatically nor clears a prior breach.
- [Managed ownership and operator edits](explainers/managed-ownership-and-operator-edits.md)
  — code ownership is a server-enforced mutation boundary.
- [Offline behaviour](explainers/offline-behaviour.md)
  — a device out of reach keeps what it has, and reports nothing new.
- [What removal does not undo](explainers/what-removal-does-not-undo.md)
  — withdrawing something is not reversing what it did.

## Architecture

For the diagrams, use the
[architecture pages](guide/architecture/index.md). For how an existing database
moves to a new release, see
[How a database is upgraded](guide/data-model/index.md).

The Go server runs the console, API and background jobs. All nodes share
one PostgreSQL database. For more than one node, read
[high availability](guide/self-hosting/high-availability.md).

## Core concepts and contracts

- [Homebrew policy enforcement](homebrew-policy-enforcement.md) describes
  predicted prechecks, actual post-operation comparison, sticky breach and
  unknown-containment states, and the privacy-minimal compliance view.
- [Fleet-as-code v2](fleet-as-code-v2.md) is the current fleet configuration
  contract: export, plan, apply and code ownership. The superseded
  [v1 design](fleet-as-code-v1.md) is kept for the safety properties it froze.
- [External device metadata](operator-guide.md#external-device-metadata)
  explains the Intune connection and directory group rules. The
  [original design](external-device-metadata-seam.md) explains how the
  server keeps that inventory separate from agent reports.
- [Catalogue availability reconciliation](catalogue-availability-reconciliation.md)
  separates control-plane baseline warnings from endpoint confirmation and
  installation evidence.
- [Embedded availability index](embedded-availability-index.md) defines the
  bounded derived availability registry and its separation from installable
  artifacts and customer-operated materialisation.
- [Offline mirror bundle](offline-mirror-bundle.md) defines the frozen air-gap
  transfer contract: the digest-only closure, the generation gate that holds
  endpoints until a whole generation is verified, and the import verification
  order. [Run an offline Homebrew mirror](offline-mirror-operation.md) covers the
  export and import commands. Managed release and offline admission stay off until built.
- [Tap execution contract](tap-execution-contract.md) defines the durable,
  at-most-once tap operation boundary and restart behavior.
- [Private-tap credential delivery](private-tap-credential-delivery.md) records
  the value-free credential handoff design and clearly remains disabled until
  its separate execution seam is authorised.

## Security and data handling

- [MDM vendor licence constraints](security/mdm-vendor-licence-constraints.md)
  records the customer-eligibility, verification, certificate-custody, private-key,
  support, privacy, and revocation boundaries imposed by Attachment 10.
- [SBOM attestation and export contract](sbom-attestation.md) defines the signed
  export meaning, fixed snapshot selection, independent key custody, bounded
  formats, and verifier metadata.
- [Release images](release-images.md) defines what a published image must carry
  before it is released, how to check one and which images the registry keeps.
- [Homebrew policy enforcement](homebrew-policy-enforcement.md) defines the
  operation-boundary threat model and keeps compliance separate from inventory.
- [Private-tap credential delivery](private-tap-credential-delivery.md) records
  that credential values are not part of URLs, arguments, receipts, audit rows,
  or ordinary operation state; its status also says the feature is not enabled.
- [Notification webhook payload v2](api/notification-webhook-payload-v2.md)
  defines the closed, signed notification envelope without destination or
  payload-secret fields.

## API reference

The [API reference](api/reference/index.md) lists every route, generated from the
served OpenAPI document. Your running server's own document is the authority. See
[how to find and check the API document](guide/troubleshooting/access-and-api-calls.md#the-api-reference-is-missing-or-returns-html).

For scripts and integrations, choose a [read-only token](api/read-only-mcp.md)
or check the permissions of an [agent credential](agent-credentials.md)
before issuing it.
