---
kind: guide
reader: operator
---

# Self-host a BrewMDM server

This guide is for an operator who wants to stand up and run BrewMDM from these pages alone. It covers
the infrastructure, every token, certificate and credential, how a person obtains each one, its format,
where the server reads it, how long it lasts and how it is renewed. It assumes nothing about any
particular secret store, cloud, network or hosting provider. To see first what you can run alone and what
Apple issues or signs, read [what you run and what Apple provides](what-apple-provides.md).

BrewMDM is pre-release. These pages describe what the source supports for one private control plane
that you keep recoverable across restarts, upgrades and host loss. They do not describe a tested
disaster-recovery procedure. A single node, meaning one control plane process, is the default. You can
[run more than one node](high-availability.md) on one database.

For a first run on one computer, [try the published image with Docker Compose](compose.md).
You can sign in and check agent inventory before you have any Apple credentials.
Then [rehearse a restore and an upgrade](compose-recovery.md) with disposable data.

## What you will run

- The control plane, one process by default. It serves plain HTTP on an address you choose and ends no TLS itself.
- PostgreSQL, with separate logins for separate authorities.
- A TLS edge you operate, in front of the control plane. It is a reverse proxy, a tunnel service or a
  load balancer, whichever you prefer, subject to the rules in [network and TLS](network-and-tls.md).
- For declarative asset delivery to Apple devices only, two small sidecar processes and a TLS
  terminator that checks device client certificates.
- A secret store of your choice, which holds every value in the [credentials reference](credentials-and-tokens.md).
- An OpenID Connect identity provider. It is the only way into the console.
- For Apple device management, an Apple Business Manager or Apple School Manager organisation and an
  Apple account that can use the Apple Push Certificates Portal.

Each environment you run (a lab, a staging copy, production) has its own database, keys, Apple
registrations and identity provider registration. Nothing is shared between environments, and a
credential from one never works in another.

## Order of work

For the whole path beyond the server, including enrolling devices and watching the fleet, see
[from install to a managed fleet](../getting-started/index.md).

1. [Requirements](requirements.md): what to have in place before you start.
2. [Credentials and tokens](credentials-and-tokens.md): every secret, with format, source, reader,
   lifetime and renewal. Generate the keys you own here.
3. [Identity provider](identity-provider.md): register the console's sign-in client.
4. [Network and TLS](network-and-tls.md): hostnames, certificates and what may sit in front of the server.
5. For Apple MDM, see [Apple setup](apple.md) for the service and its token, the Apple Business API key,
   the push certificate and the SCEP issuer. For the push certificate, [the signing service
   contract](signing-service.md) applies if you run your own signing service. To have a certificate
   authority you already run issue device identities, see [external enrolment CA](external-enrolment-ca.md).
6. [First start](first-start.md): the order of operations and what is decided permanently by the first
   start.
7. [Renewal calendar](renewal-calendar.md): what expires, when you are warned and how to renew it.
8. [Upgrade, back up and restore](upgrade-backup-restore.md): keep the instance recoverable, and know
   what is lost if a key is regenerated.
9. Optional: [run more than one node](high-availability.md), so that the service continues when a node is
   replaced or lost.

The [configuration reference](../../operator-guide.md#configuration-reference) holds the exact
environment keys, their validation and their code defaults. These pages explain how to obtain and
operate the values; they do not repeat the key list.

## macOS agent publishing and self-hosting

You can run your own control plane and use BrewMDM's agent package without an Apple Developer
account of your own. This does not change the [Apple setup](apple.md) you need if you also use
Apple device management. Three separate responsibilities apply to the agent:

| Boundary | Who is responsible |
| --- | --- |
| Installing the macOS package | BrewMDM signs and notarises its package for Apple's install checks. You decide how to distribute the unmodified package to your Macs. |
| Enrolling and managing the agent | You authorise enrolment. The device proves possession of its own identity key and learns your instance's policy trust root. Neither depends on your having an Apple Developer account. |
| Publishing built-in agent updates | BrewMDM authorises releases and separately authorises rollbacks. You can store and roll out authorised packages, but the control plane cannot mint update authority. |

The updater deliberately trusts one publisher, not whoever runs the server. If someone takes
control of your server, that alone does not let them publish a new package through the built-in
updater, which installs as root. The single publisher does not mean there is one key for all roles
or that test releases are eligible for production. Nor does it mean that every Mac has installed
an offered update. Self-hosting the server or mirroring a package does not make you its publisher.

### Assessment: independent publishing is not supported

**Recommendation: keep the BrewMDM publishing path as the default and defer independent publishing.**
If it is approved later, make it an explicit, per-deployment choice for operators who need to
ship their own builds. The alternative would make you the publisher of software that runs as
root on your Macs. You would own the build, distribution, security fixes, rollout and recovery,
with no expectation that BrewMDM would update or recover that fleet. Managing delivery of
BrewMDM's unmodified package already lets you choose when to deploy without taking on those duties.

- **Opt-in and qualification.** The operator would bring their own release and rollback
  authority, separate from their own Apple Developer ID. BrewMDM would not issue those credentials
  or lend its signing identity. Before switching, the deployment Owner would have to confirm the
  intended deployment and publisher, show a package from their own Developer ID team that passes
  Apple's install checks with the required entitlements, and demonstrate an update and recovery
  on a non-production Mac. An ad hoc signature is not a Developer ID distribution package.
  Choosing a publisher is separate from authorising individual devices.
- **Update ordering.** A publisher would own the version order, compatibility windows and
  monotonic `rollback_floor` for its deployment. A larger version or floor from another publisher
  would have no standing. The endpoint would still refuse an ordinary update below its stored
  floor, and an authorised rollback would not lower it. Root rotation would keep that floor.
  `eligibility` is a trust class, not an ordering: test-only roots stay test-only, and production
  eligibility would not confer trust across publishers. Changing publishers would be a separate
  migration with an explicit starting floor that preserves rollback protection, not an ordinary
  update or a re-enrolment that resets the floor.
- **Registration.** Today, agent enrolment checks approval and proof of device identity. It
  records the update variant, not verified evidence of who built or signed the running agent.
  A compatible independently built client is not refused *on publisher grounds* alone. That
  is not a supported installation or proof that it can update. Under the proposal, the control
  plane would still not sign the agent. It would admit an independent build only for the publisher
  the Owner approved for that deployment. It would need verifiable publisher evidence at
  enrolment and would refuse absent or mismatched evidence. A declared variant, version or
  publisher name is not that evidence.
- **Competing roots.** The endpoint verifies against the eligible root named by a manifest.
  `carriesProjectReleaseRoot` distinguishes an unknown or ineligible root from a signature that
  fails against a known eligible root. It does not select a publisher. Keep a single publisher
  per endpoint in the proposed model: reject the other publisher's offers, even at a higher
  version. Overlap for root rotation within one publisher is not a second publisher, and a
  rollback root is not a release root.
- **Fleet claims.** Keep the claim that built-in updates for stock agents are authorised by
  BrewMDM, not that BrewMDM knows what is running on every Mac. Offline Macs, older installs and
  device-reported versions limit that claim even today. An independent fleet would lose
  BrewMDM's release-authorisation guarantee. Its operator would be responsible for substantiating
  which builds they released and what their fleet is running. Do not make that trade for all
  fleets by default.

There is no independent-publisher registration or supported switch today. Before releasing one,
BrewMDM would need a separate product decision, a qualified package and provisioning path for the
operator's Apple team, a way to verify publisher evidence at enrolment, and a supported migration
and recovery path that does not reset rollback protection. A release would need to prove install,
enrolment and policy delivery, update and recovery, and refusal of the other publisher's offers
in both directions. This assessment does not authorise or prove any of those steps.

## Principles that hold across the guide

- **The environment carries only what the server needs to start**: database access, listen addresses,
  origins, keys and references to secrets. Everything else is a setting an Owner edits in the console
  under Settings, with a sensible default. No feature needs an environment switch.
- **Secrets never go in source control, command arguments, logs, URLs or evidence.** Reference them by
  file path or secret reference, and deliver them to the process through your secret store.
- **Some choices are permanent for a database.** The public origin is bound at first start. Wrapping keys
  must match the data they sealed. The guide marks each such choice where you make it.
- **Back up the keys with the data, separately.** A dump of the database holds sealed data, not the keys
  that open it.
