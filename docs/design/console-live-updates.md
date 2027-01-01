---
kind: design
reader: contributor
design_status: built
---

# Live console reads

This design records when the console reads again. See [console update limits](../local-control-plane.md#console-update-limits)
for the interval and the effect on a signed-in session.

## View inventory

Live means the visible view reads again on a timer and on return to the tab.
Return means the page rechecks authority on return only. Manual means the
operator opens, changes or refreshes the view. A live panel does not refresh
the editor or other panels around it.

| View | Mode | Reason |
| --- | --- | --- |
| Home, platform health banner and alerts | Live | Device observations, service failures and recovery arrive independently. |
| Devices, All devices | Live for the first agent page and its policy assignments | A check-in changes liveness. Selection, further pages and cross-page ordering pause updates to keep the working set stable. |
| Triage, MDM and automated columns of All devices, suggested links | Manual | These combine several lists or reconciliation decisions. A complete refresh keeps the sources together. |
| Device record | Live for the agent summary, command history, managed package and App Store requests, and configuration report | A reply can change liveness, delivery or installation state while the operator waits. The summary is independent of the editable name. |
| MDM enrolment record | Live for commands, profile delivery refusals and app requests where present | Each panel follows one enrolment. Identity, inventory, history and destructive action choices stay with the record the operator inspected. |
| Other device tabs, effective policy and configuration, inventories, script runs and history | Manual | These are evidence snapshots or comparisons with a selected revision. |
| Enrolment claims and MDM-only enrolments | Live | New claims and enrolment state changes need a decision. Loading additional claim pages pauses updates. |
| Automated enrolment, token, profiles, device detail, pre-authorisations, migration waves and local admin | Manual | These show imported snapshots, setup steps or planned changes. |
| Groups, membership, assignments, history, users, attributes, certificates and device details import | Manual | These identify the targets or inputs for an edit. |
| Software requests, including managed apps and App Store apps | Live | Approval and inventory confirmation happen separately. Loading more pauses the affected list. The eligible catalogue stays manual. |
| Packages, package detail, vulnerabilities, licences, taps, locks, lifecycle deadlines, upgrade safety, admission, policy revisions, terms and Homebrew settings | Manual | Operators inspect a catalogue, report or policy version. |
| Operations, campaigns, their detail pages and agent releases including release detail | Live | Devices report in batches. Finished operation and campaign details stop. Lists recheck their first page. |
| Schedules, commands ledger, command analytics, reports, exports and audit history | Manual | These are saved plans or results for a chosen range. Device command history is live separately. |
| Audit stream destination | Live | Delivery can fall behind or recover while the settings form is open. |
| **Software > Catalogue**, selected managed app report | Live | One enrolment can confirm an installation. The target list is manual. |
| Library, configuration detail, declarations, profile import, packages, app catalogue, commands, scripts and Brewfiles | Manual | Editing and targeting use a reviewed version. |
| Configuration builder and open account menu | Return for protected draft and elevation checks | Recheck the current session before using sensitive controls. The elevation deadline also triggers a check while visible. |
| Compliance overview, device posture, benchmarks, policies, OS updates, baseline, conformance, remediation and maintenance windows | Manual | These reports and controls depend on an evaluation or a selected population. |
| Settings, System | Live for version, readiness, health, nodes and maintenance | Operators can watch recovery. The availability baseline stays manual. |
| Settings setup, directory, access, identity, governance, credentials, connectors, organisation, feature, notification and diagnostic settings | Manual | The operator controls edits and connection checks. |
| Sign-in, identity confirmation, search, help and missing pages | Manual | These respond to navigation or user input. |

The enrolment portal has its own completion check. It runs outside the console
session and ends when enrolment completes. Display clocks, draft debounces
and expiry checks do not schedule recurring console reads.

## Why use the existing reads

A simultaneous first page read by twenty sessions against ten thousand
devices completed in under a second, well inside the interval. A visible
console needs no standing connection, server affinity or message fan-out
during a rolling release. The list and detail routes have no cheap validator
for the exact authorised answer. Computing one after the database read
would still do the expensive work. A fleet-wide revision would disclose
changes to devices outside the reader's groups.

The scheduler sends the ordinary query with the background marker. The
router still checks the session, capability and current device scope.
An operator action can supersede a poll. A late result cannot replace a
newer query or draft. Keep the last successful read time on a transient
failure and show the failure. Retire a refused device instead of probing
the fleet to find out why it disappeared.
