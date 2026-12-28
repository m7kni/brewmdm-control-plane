---
kind: guide
reader: operator
---

# Maintenance health runbook

Use the Owner console Governance page, or the authenticated
`GET /api/v1/maintenance/health` route, to inspect the maintenance domains.
It reports four base domains. It adds ADE device sync when it is enabled and
a stored ADE token is associated with an ADE server.
The route requires the ordinary paired Owner session, CSRF, and same-origin
browser authority. Do not copy session material into shell history or incident
evidence.

The response is deliberately bounded. It contains no record identifiers,
owners, counts, cursor values, lease timestamps, policy values, row content,
or error text. Treat each domain independently. For the base domains:

- `receiptState=recorded` means the latest completed scheduler parent has its
  complete domain receipt set. `absent` means no completed parent is available.
- `cursorState` distinguishes an uninitialised domain, a scheduled cursor, and
  a cursor still attached to an exact retryable run.
- `leaseState=active` identifies current ownership. `expired` means the attached
  run is eligible for another scheduler instance to reclaim; it does not by
  itself prove that a retry has started.
- `dueState=due` is within the selected cadence after the due time.
  `overdue` begins after that whole cadence has elapsed.
  For quota maintenance, a new overdue deadline uses the saved cadence when a
  valid value is available and the protocol default otherwise; retention
  maintenance uses the revisioned retention policy.
  `not-configured` is only used for external device metadata: no source is set
  up, so the job has no schedule and there is nothing to act on.
- `lastErrorClass` is the last durable bounded failure, including when the same
  run later succeeded on retry. It is history, not necessarily a current fault.
- `storage-unavailable` includes a domain task that could not reach its owned
  durable store, as well as scheduler completion storage failures. It remains a
  closed class: raw database or domain error text is never persisted or returned.
- `backlogState=possible` means rows may be waiting: the transient pass, or the
  last pass a retention class is allowed, filled its batch; or the quota pass
  removed counters and has not reached the end of its scan. `not-indicated`
  means neither; no value claims that the live backlog is clear. `unknown` means there is no valid completed receipt.

`ade_device_sync` uses a separate schedule with no renewable lease. Its
`receiptState=recorded` means the admitted run finished, not that it succeeded.
Read `lastCompletedAt` and `lastErrorClass` together: `task-failed` marks a
recorded failure, while `run-interrupted` marks an admitted run without a
completion whose next due time has arrived. Read back a later completed run
without a failure before treating sync as recovered.

Retention maintenance records this receipt and health projection for every
successful sweep, including a no-op. See the [retention policy](../retention-policy.md)
for how long maintenance records are kept. A no-op does not emit
`retention.maintenance.completed`: that audit event is reserved for a batch
that physically removes or redacts at least one row. This keeps the audit log
focused on security-relevant retention work without losing sweep liveness.

## Triage

1. Record the deployed commit, service restart count, readiness result, and the
   complete bounded health response. Do not query or publish retained row data
   merely to enrich the alert.
2. For an active lease, confirm that only one scheduler owns the domain and
   allow the current bounded run to finish. Multiple process attempts do not
   imply multiple owners because the cursor is locked in PostgreSQL.
3. For an expired lease or `run-interrupted` in a base domain, verify that a
   healthy process reclaims the attached run and produces a receipt before the
   domain becomes overdue. A process restart is acceptable evidence only when
   paired with the durable retry/read-back transition.
4. For `task-failed`, inspect the domain's closed application event and service
   logs. Preserve the bounded class in shared evidence; do not paste raw error
   strings, credentials, tokens, email identities, paths, or retained content.
5. For `lease-renewal-failed` or `storage-unavailable`, check PostgreSQL
   reachability and transaction health. A later clean receipt proves recovery;
   a retry alone does not explain the original mechanism.
6. For `schedule-invalid`, compare the selected revisioned policy with the
   generated `retention-maintenance-limits.v1.json` contract. Do not introduce
   a local numeric fallback.

The transient domain removes expired sign-in attempts, unreferenced browser and
device sessions, device challenges, enrolment claims and key-rotation records
after the transient retention window. It also removes expired export jobs. Some
device records that other records still refer to are marked expired instead, and
their secret digests are replaced. Sign-in and account recovery belong to the
identity provider, so there are no local recovery tokens to remove.

Escalate when a domain is overdue, when an expired lease is not reclaimed, or
when repeated failures prevent a new receipt. Alert evidence should carry the
domain, bounded states, deployed commit, timestamps already present in the
projection, and the observed retry/restart transition. It must not carry raw
database rows or secret material.

## Readiness claim

Claim maintenance readiness only after observing all of the following on the
deployed commit:

- exact-SHA CI is green;
- the authenticated route returns all base domains for the serving composition,
  plus `ade_device_sync` when ADE device sync is enabled and a stored ADE token
  is associated with an ADE server; closed telemetry names the fixed route
  without dynamic identifiers;
- a normal scheduled run produces durable receipt read-back;
- an interrupted or failed run in a base domain is retried using its attached
  run and the health projection retains the bounded last failure alongside the
  successful receipt;
- a service restart preserves cursors, receipts, and due state.

Code-level PostgreSQL tests are necessary but do not replace this deployed
evidence.
