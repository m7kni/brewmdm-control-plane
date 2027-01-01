---
description: The terms BrewMDM uses, what each one means, which words not to use for it and where it lives in the code.
kind: reference
reader: user
---

# Glossary

This page is the one glossary for BrewMDM. It gives each term one meaning, names the words not to use for it
and says where it lives in the code. API field names, routes, permission strings, event identifiers and
exported values keep their own spelling, even where this page rejects the word.

## Parts of the system

| Term | Meaning | Do not use | In the code |
| --- | --- | --- | --- |
| Control plane | The server, database and console. It owns desired state, authorisation and the record of work. The console showing an operation is not proof that it ran on a device. | "server" when you mean only one of the three | `internal/`, `cmd/brewmdmd`, `web/` |
| Agent | The BrewMDM program on a Mac that reports observations and carries out admitted Homebrew work over its own channel, apart from Apple MDM. Say "BrewMDM agent" where an agent credential could be meant. | "client"; "agent" for an agent credential or for automation software | `brewmdm-macos-agent`; server side `internal/endpoint` |
| Agent credential | A credential that automation software uses to call the API with the current authority of its issuing Owner or Admin. It is not a device identity. Always say both words. | "agent", "agent token" | `internal/auth/agent_grant.go`, `internal/apitoken` |
| Companion | The Mac app in the user's session that submits self-service requests to the agent's daemon. It runs no software changes itself. | "agent", "installer" | `brewmdm-macos-agent` |
| Protocol | The versioned wire contracts and numeric limits shared by the control plane and the agent. | "API" for the wire contracts | `brewmdm-protocol` |
| Agent core | Shared Swift code that consumes the protocol. It is released separately from the protocol. | "protocol" | `brewmdm-agent-core` |
| Environment | The infrastructure and operational state that hosts the service. It is not policy for managed devices. | "environment" for a group of devices | Not in this repository |

## Devices and grouping

| Term | Meaning | Do not use | In the code |
| --- | --- | --- | --- |
| Device | A managed Mac, iPhone, iPad or other Apple device. | "endpoint" in visible text; it stays in API names, URLs and CSV headers | `internal/device`, `internal/endpoint` |
| Enrolment | What establishes a device's management relationship. Agent enrolment and Apple MDM enrolment are separate channels, and neither implies the other. Say which one you mean. | "enrollment" in prose; it stays only in published identifiers and Apple's own names | `internal/endpoint`, `internal/mdm/enrol`, `mdm_enrolments` |
| Group | A named set of devices, listed by hand or selected by a rule. It is what you assign to and scope by. | "cohort", "segment" | `internal/groups` |
| Cohort | An internal word for the set of devices that one group assignment or publication resolves to, at one revision. In new visible text say "group", "targets" or "assignment". | "cohort" as another name for a group | `internal/mdm/cohort`, `internal/posture` |
| Assignment | The recorded link from a policy, package or configuration to the devices that should receive it. It does not show that anything was delivered or applied. | "deployment", "installed" | `internal/mdm/cohort`, `internal/policy` |

## Policy and evidence

| Term | Meaning | Do not use | In the code |
| --- | --- | --- | --- |
| Policy | The rules that decide which Homebrew operations and packages a device may run or hold. | "posture" or "check policy" without the qualifier | `internal/policy` |
| Admission | The decision that allows or denies a requested operation or package. Permission to run is not proof that it ran. | "compliance", "approval" | `internal/policy`; **Software > Rules** |
| Active policy revision | The policy revision activated on the control plane and available to assign. It is not proof that any device has applied it. | "applied policy" | `internal/policy` |
| Effective policy | The policy the control plane resolves for one device from all the inputs that apply to it. See the [wire contract](https://docs.brewmdm.app/brewmdm-protocol/policy-v2/) and the [Homebrew enforcement boundary](homebrew-policy-enforcement.md). | "active policy" | `internal/policy/effective.go` |
| Policy assignment state | Whether a device has no policy assigned, a policy assigned but not applied, or a policy applied. It says nothing about compliance or conformance. | "compliant" for "policy applied" | `internal/policyassignmentstate` |
| Compliance | The page in Security that brings device results together. In the containment API and code it is narrower: whether a reported execution stayed within what was admitted. Name the particular result. "Not evaluated" is unknown, not compliant. | "compliance" for a posture verdict or a conformance finding | `internal/compliance`; **Security > Compliance** |
| Conformance | Whether observed packages meet the active package, licence and tap terms. A missing observation is an evidence gap, not a violation. | "compliance" | `internal/conformance`; **Security > Standards** |
| Posture | A device's security state judged rule by rule from reported facts. Unknown or stale evidence is not a pass. | "compliance" or "conformance" for this result | `internal/posture`; **Security > Compliance > Device posture** |
| Policy deviation | A device whose observed Homebrew state differs from its policy. | "drift", which is used for declarations and baselines | `web/src/features/compliance` |
| Inventory | What a device reported that it has, at the time it reported it. It is not a record of what policy requested. | "desired state" | `internal/inventory`, `internal/mdm/inventory` |

## Work

| Term | Meaning | Do not use | In the code |
| --- | --- | --- | --- |
| Operation | A request for work on devices. The control plane authorises and records it. | "command" for a package operation | `internal/command`, `internal/campaign` |
| Receipt | A record that something was accepted or reported. Its meaning depends on the contract that defines it. An accepted report is not proof of successful execution. See the [operation contract](https://docs.brewmdm.app/brewmdm-protocol/operation-v1/). | "result", "proof" | `internal/command` |
| Homebrew command | A read-only Homebrew command and its record, under **Activity > Homebrew commands**. | "command" alone where an MDM command could be meant | `internal/commandanalytics`, `web/src/features/commands` |
| MDM command | An instruction queued to one enrolment through Apple MDM. An acknowledgement is not proof of the final state. | "operation", "Homebrew command" | `internal/mdm/command` |
| Vetted command | A saved, approved read-only command or check. Saving one does not mean that it evaluates policy. | "script", "policy check" | `internal/vettedcommand`; **Configuration > Commands** |
| Scheduled operation | A package operation with an earliest and a latest start time. Its scheduled window is the interval in which it may start. | "maintenance window" | `internal/schedule` |
| Quiet hours | A named interval in which matching scheduled operations and automatic remediation wait. It blocks work; it is not an operation's start window. An emergency override bypasses it without changing the scheduled window. | "maintenance window" or "blackout" in visible text | `internal/maintenancewindow`; **Security > Auto-fix > Quiet hours** |
