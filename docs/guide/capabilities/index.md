---
description: What BrewMDM does, set out by capability with the question to ask of any device management product, and what it does not do.
kind: explanation
reader: operator
---

# BrewMDM capabilities compared

Use the last column to compare how systems handle the same task. These
capabilities describe the pre-v1 source. Check the versions you deploy and
confirm the result on a test device. Read [what you run and what Apple provides](../self-hosting/what-apple-provides.md) for what you can run alone and what needs Apple-issued material.

## Platforms and enrolment

| Capability | What BrewMDM does | Ask of any product |
| --- | --- | --- |
| Apple platforms | Manages Macs, iPhones and iPads with Apple MDM and declarative management. Apple TV, Apple Watch and Apple Vision have their own [enrolment and inventory limits](../../mdm-enrolment-profile.md). | Which platforms and operating system versions does it cover, and what does it leave out? |
| Automated enrolment | Joins organisation-owned Macs, iPhones and iPads during Setup Assistant once they are assigned to your device management service in Apple Business. | Does it support Apple's automated enrolment, and who holds the server token? |
| Manual and account-driven enrolment | Offers a profile download. Account-driven enrolment is chosen separately for Mac, iPhone and iPad: User Enrolment for personal devices (the default) or Device Enrolment for organisation devices outside automated enrolment. You can also turn it off for a platform. Shared iPad is excluded. | Which enrolment types does it support, and what can it see on a personal device? |
| Web enrolment | Offers a staff enrolment page for Macs, sign-in links and a separate sign-in step in Setup Assistant. | Who may enrol a device and how is it linked to a person? |
| Device identity | Uses SCEP by default. New automated enrolments and administrator-issued profiles can require ACME hardware attestation. | Which enrolment paths accept a device without attestation? |
| Agent channel | Manages Homebrew on a Mac through a separate agent channel. Installing the agent does not enrol the Mac in Apple MDM, and an MDM profile does not enrol the agent. A Linux agent with a live session that supports [formula changes](../homebrew-management/index.md#change-one-formula-on-linux) can also install, upgrade and remove a formula. | Is anything installed on the device besides Apple's management client, and what may it do? |

See [Apple MDM onboarding](../apple-mdm-onboarding/index.md).

## Configuration and policy

| Capability | What BrewMDM does | Ask of any product |
| --- | --- | --- |
| Configuration profiles | Takes a built or uploaded unsigned profile and validates every payload key against Apple's schema for the enrolment target before it is sent. | Is a profile checked before it reaches the device, or only when the device refuses it? |
| Declarative management | Authors native declarations, checks each against what the device advertises and the pinned Apple support rules, and keeps configured intent apart from what the device has reported. | Does it tell you when a declaration is configured but not active? |
| Overlapping assignments | Resolves overlapping profile assignments by a documented rule that selects one winning claim. | What happens when two assignments conflict, and can you see why one won? |
| OS updates | Sets update deferrals, enforces a named OS version by a deadline and lets an Owner manage [beta participation](../apple-configuration/index.md#beta-programme-scope). | Can you enforce a version and a deadline, and see the result per device? |
| Configuration as code | Combines shared files with an environment overlay. Review and apply a plan for one Git commit in Settings or with `brewmdm-fleet`. The server enforces ownership. | Can configuration live in a repository, with a reviewable plan before anything changes? |

See [profiles, declarations and OS updates](../apple-configuration/index.md) and [configuration from Git](../../configuration-from-git.md).

## Software delivery

| Capability | What BrewMDM does | Ask of any product |
| --- | --- | --- |
| Homebrew | Manages formulae and casks with admission policy, Brewfiles, version locks and customer-operated mirrors. Policy is checked where an operation happens, and compliance is read back from the device. | Does it manage Homebrew, or only packaged applications? |
| Signed packages | Admits a signed `.pkg` against a trusted publisher as an immutable revision. An approval applies to that exact revision, and assignments to Macs or groups follow a fixed or promoted revision. | Is each installer verified and versioned, and who approves it? |
| Apps and Books | Assigns App Store apps to a device or group. Required apps install automatically. See [Optional apps](../software-delivery/index.md#optional-apps-and-the-management-app) for the requirements. | Does it use Apple's volume content, and per device or per group? |
| Self-service requests | Homebrew approval proposes or activates policy. A signed package approval can start an install. An optional App Store assignment already authorises a request. | Can a person ask for software without being able to install it? |
| App Auto-Patch | Updates selected apps already on assigned Macs once you enable rollout. The Mac app patch report shows progress and failures. | What happens to an assigned Mac when you stop rollout? |
| [Managed scripts](../../device-administration.md#managed-scripts) | Queues a revision for a Mac. Check the request receipt and the later run result separately. | Can you tell which revision ran and whether it finished? |

See [choose a software delivery path](../software-delivery/index.md) and [manage Homebrew on Macs and Linux devices](../homebrew-management/index.md).

## Inventory, compliance and audit

| Capability | What BrewMDM does | Ask of any product |
| --- | --- | --- |
| Inventory | Collects device information, security information, profiles, certificates, installed applications and users, each with its observation time. | Does inventory show when each value was read, and what it cannot read on a personal device? |
| Compliance | Gives per-rule device verdicts. Unknown and stale are shown apart from a pass, and an exception sets a rule aside until it expires. | Does a missing reading count as a pass? |
| Vulnerabilities | Matches installed Homebrew packages to advisories and shows how much of the inventory was assessed. A zero is not read as a clean fleet. | Does it say what it could not assess? |
| Reports and audit | Keeps reports, an audit log with filtered and retained-history export, and an export receipt that records truncation. | Can you export the audit trail, and do you know when an export is incomplete? |
| Notifications and telemetry | Sends signed webhook payloads, exports OpenTelemetry, and exports signed software bills of materials. | Can events leave the product in a signed, documented form? |

See [fleet compliance and alerts](../fleet-assurance/index.md) and [monitoring](../../monitoring.md).

## Identity and automation

| Capability | What BrewMDM does | Ask of any product |
| --- | --- | --- |
| Sign-in | Signs people in only through your OpenID Connect provider. There are no local accounts. Admission of new people is off until you turn it on. | Can you require your own identity provider for every administrator? |
| Roles | Provides Owner, Admin, Operator and Auditor presets and custom roles, and takes people and groups from your directory over SCIM. | Can you give someone read-only access? |
| Automation credentials | Offers read-only API tokens and [agent credentials](../../agent-credentials.md). An agent credential can act as its issuing Owner or Admin on permitted routes, including device erase. | Is automation access attributed and audited? |

See [console identity and access](../identity/console-access.md).

## Running it yourself

| Capability | What BrewMDM does | Ask of any product |
| --- | --- | --- |
| Hosting | You run the control plane, PostgreSQL and a TLS edge. Secrets are sealed in the database under keys you hold. | Where does device data live, and who holds the keys? |
| Availability | A single node is the default. You can [run more than one node](../self-hosting/high-availability.md) on one database. You operate database failover yourself. | What does a failed host cost you, and what is the recovery plan? |
| Licence | GNU AGPLv3. | Can you read and change the code that manages your devices? |
| Apple dependencies | Apple MDM needs Apple-issued material for push and a vendor signature on the push request. Linux enrolment needs neither. | Which Apple credentials does it ask you to obtain, and which does the vendor hold? |

See [self-host a BrewMDM server](../self-hosting/index.md).

## What BrewMDM does not do

- Windows and Android are outside its scope. Linux has no Apple MDM channel. Homebrew changes on Linux are limited to one formula on one device.
- It has no local sign-in or recovery path. Recover access at your identity provider.
- It does not enable remote cask installation because a cask is allowed by policy.
- Releasing a device from Setup Assistant leaves its assignment in Apple Business in place.
- It does not claim that a command reaching a device means the device did the work. Evidence of what a device did comes from its own later report.
