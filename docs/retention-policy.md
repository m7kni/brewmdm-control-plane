---
kind: explanation
reader: operator
---

# Retention policy

BrewMDM keeps one revisioned, effective retention window for each data class. The governance page is the stated policy and reads those PostgreSQL rows directly. The maintenance scheduler prunes from the same rows: each retention run binds the current policy revision when it is claimed and prunes every bounded class to that snapshot. `NULL` is an explicit unbounded window: it produces no age cutoff and the class is skipped.

Defaults preserve the pre-existing behaviour. Raw inventory evidence is 30 days; command output and delivery attempts are 30 days; operations and both audit classes are 365 days; diagnostic endpoint logs are 7 days; transient authentication/device state is 1 day; normalized inventory history and command analytics are unbounded.

The raw inventory evidence window also covers the status reports a device sends through declarative management. Once nothing reads a report older than the window, its contents are removed. A short fingerprint stays, so that the same report sent again is not treated as new. The latest full report a device has sent since it last enrolled or authenticated anew stays whole, and so does any report that a value still on show came from. A full report from before that is kept only while something still shows what it said.

The raw inventory evidence window also covers Homebrew availability lists, measured from activation. BrewMDM keeps the active list, the most recently activated complete list and any list named in a disagreement, even a resolved one. It leaves incomplete lists alone. Large lists can take more than one retention run to clear.

Policy evidence also has per-device limits that apply when a report arrives, independently of the retention windows. BrewMDM keeps up to 16 install-candidate licence reports, ordered by server receipt time, and up to 64 policy application receipts and 64 application refusal records. When application receipts reach the limit, BrewMDM reserves space for the incoming receipt, the latest outcome for the latest delivery and the first successful receipt used by current setup progress. Older evidence can be removed as new evidence arrives.

Transient authentication/device state maintenance removes superseded tap trust reports, keeping the latest report for each device and policy revision. Only the latest report for a revision can be replayed; an older report is refused even if maintenance has not removed it yet.

BrewMDM keeps completed maintenance runs and quota and retention receipts for 90 days after completion. Each completed retention run clears up to 10000 eligible records from each of the three tables. It keeps unfinished runs, runs still referenced by a scheduler cursor or receipt, and the latest completion and latest failure for each job. It also keeps external device metadata runs linked to a sync record and retention runs while a receipt could belong to them. This lets interrupted work resume and keeps maintenance health available even after a long pause. A run’s policy snapshot expires with the run. The audit log window does not change.

Migration waves are outside these windows. A closed wave keeps its serial numbers and notes until someone removes the rows from the wave; closing it deletes nothing.

Each class has an immutable minimum and maximum. Audit events and audit endpoint logs have a 365-day floor enforced both by PostgreSQL and by the service catalogue. A change from unbounded to bounded, or from a longer window to a shorter one, is rejected unless the Owner or Admin making it explicitly confirms shortening and supplies a reason. Every accepted change atomically writes:

- the new class windows and policy revision;
- an append-only detailed change event with the previous and effective policies, the person who made it, the reason, and whether shortening was confirmed;
- the existing `retention.policy.changed` global audit event.

Changing policy deletes nothing at the moment of the change, and nothing is pruned during configuration, migration, deployment or preview. The next retention run binds the new revision, so shortening a window, or bounding an unbounded one, makes older rows eligible for deletion at that run. That is why a shortening needs explicit confirmation from an Owner or Admin, and a reason.

Run cadence and batch size still come from the older runtime policy; only the windows come from the stated policy.
