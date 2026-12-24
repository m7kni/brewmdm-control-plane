---
kind: design
reader: contributor
design_status: built
---

# Audit event types in their own table

Design for [#4552 (give audit event types their own table)](https://github.com/m7kni/brewmdm-control-plane/issues/4552).
It is built in migrations 298, 299 and 301. Figures describe the schema at migration 291.

## The problem

`audit_events.event_type` is closed by a CHECK that lists every admitted name. Three more CHECKs on
the same table also refuse a name they do not list:

| Constraint | What it is for | What it does with a name it does not list |
| --- | --- | --- |
| `audit_events_event_type_check` | the closed list of names | refuses it |
| `audit_events_check` | the shape of `data` | refuses it unless `data` is empty |
| `audit_events_actor_subject_check` | who acted and on what | refuses it |
| `audit_events_check2` | only some events may name a device as actor | refuses a device actor |

So replacing the first CHECK alone does not meet the issue. A new event would still have to restate
the second and third in full, and the fourth when a device acts. All four have to go.

Of the 294 admitted names, the data and actor checks say only `THEN true` for 190, because their rules
live elsewhere. The other 104 still have at least one rule inside those two checks.

The other 100 CHECKs that name events are per-feature. Each is silent about a name it does not own,
so none of them needs changing when an event is added.

## The design

One table holds the names, and `audit_events` points to it:

```sql
CREATE TABLE public.audit_event_types (
    event_type text PRIMARY KEY
        CHECK (event_type ~ '^[a-z][a-z0-9-]*([.][a-z0-9-]+)*$' AND octet_length(event_type) <= 128)
);
REVOKE ALL ON public.audit_event_types FROM PUBLIC;
GRANT SELECT ON public.audit_event_types TO brewmdm_app;

ALTER TABLE public.audit_events
    ADD CONSTRAINT audit_events_event_type_fkey
    FOREIGN KEY (event_type) REFERENCES public.audit_event_types (event_type) NOT VALID;
ALTER TABLE public.audit_events VALIDATE CONSTRAINT audit_events_event_type_fkey;
```

`notification_event_catalogue` already works this way for notifications. The two stay separate: that
one lists what a person can subscribe to, and it holds names that are not audit events.

Three rules keep the audit log as strict as it is now:

1. **The table is the only closed list.** The application role can read it and cannot write it, so
   only a migration can admit a name.
2. **A CHECK on `audit_events` speaks only about the names it owns.** It returns true for every other
   name. This is what makes one new row enough.
3. **Every name has a rule.** At least one CHECK or trigger refuses that event with the wrong actor or
   data. A test holds this, as described under [Proof](#proof).

Rows in the table are never renamed or deleted. When an event is retired its row stays, because kept
audit rows point to it. The foreign key has no cascade, so deleting a name in use is refused.

### Where the 104 rules go

Each rule moves, with its predicate unchanged, into a CHECK for its own family, in the form the
per-feature checks use:

```sql
CHECK (CASE WHEN event_type NOT IN ('family.first', 'family.second') THEN true
            ELSE (the existing data, actor and subject rule) IS TRUE END) NOT VALID
```

Use these families, so that a later change to one rule restates only that family:

- sign-in, users, recovery and invitations
- agent enrolment, device keys and device lifecycle
- pre-authorised enrolment
- Homebrew inventory, containment and mirror assignment
- operations and schedules
- retention, exports, diagnostics, onboarding and `foundation.started`
- MDM push and enrolment alarms
- declarations, archived library items and group deletion
- MDM profiles and layers
- FileVault
- automated enrolment onboarding
- device messages and directory assignment

Some cases need care:

- `policy.activated` has one rule for empty data in the shared checks and one for other data in
  `audit_events_fleet_config_apply_check`. Put both in one check.
- `homebrew.mirror-assignment.withdrawn` already has its whole rule in its own check, so nothing moves.
- Outside the 104 names, `audit_events_check2` is the only CHECK that refuses a device actor for
  `user.role-assigned`, `oidc.role-first-used` and `package.taxonomy.override.changed`. Add
  `actor_device_id IS NULL` to a check that owns each name. The two role events also have a trigger that
  refuses a device actor. Keep the trigger.
- `package.taxonomy.override.changed` has no other database rule. Its own check also limits the actor,
  the subject and the data to what `audit.NewPackageTaxonomyOverrideChanged` writes, which is the only
  shape that code has ever stored.
- `IS TRUE` refuses a row for which a rule evaluates to NULL. The shared checks accept seven events this
  way: `device.authentication.anomaly` with a null `anomalyClass`, `ceremony`, `expected`, `observed` or
  `disposition`; the five `mdm.ade.onboarding` events with a null `reason`; and `onboarding.dismissed`
  with no subject. The code never writes these, so the family checks refuse them.

## Upgrade order

The change uses three migrations: 298, 299 and 301.

| Step | Migration does | Old rule |
| --- | --- | --- |
| 1. Add | creates and fills the table, adds the foreign key and validates it | still enforced |
| 2. Move | adds the family checks, `NOT VALID` | still enforced |
| 3. Remove | drops the four shared checks | gone |

Steps 1 and 2 only add enforcement, so for a while both rules apply. Step 3 follows once steps 1 and 2
are deployed and the readbacks below pass.

**An installation can be several steps behind.** The runner applies the pending chain in one
transaction, so all three steps must also work together. They did in the prototype. The existing
fingerprint test walks every step both singly and to the end.

**Events added while this is in progress.** Between steps 1 and 3 a new event needs its row and its
clause in the shared checks. After step 2 it also needs its own check. Hold other event-adding
migrations from step 2 until step 3 lands, or rebase them on step 3.

**A second node on the old image.** It can keep writing while the new node starts, because the table is
filled with every name the old image can write. Its writes wait while the migration holds its locks.

**Locks and time.** Adding the foreign key blocks writes to `audit_events` until the transaction
commits, and validation reads the whole table in that time. Adding or dropping a CHECK takes a stronger
lock but reads no rows. The default budgets apply: 5 seconds for a lock, 60 seconds for a statement and
120 seconds for the whole apply. A large audit table can exceed them. The transaction then rolls back,
and the operator widens the budgets as the
[operator guide](../server-operations.md#migration-interruption-budgets) describes. On a
workstation, the whole of step 1 took 1.1 seconds for 2 million audit rows (635 MB, 292 event names).

## Existing rows

No audit row is rewritten or deleted.

**Names.** Validating the foreign key reads every stored row, so a success proves that every stored
name is in the table. Every name that any earlier version of the name check in the repository admitted
is still admitted today, so rows written through those checks will pass. If a database holds another
name, step 1 stops with SQLSTATE `23503`, the transaction rolls back and the old rule stays in place. The
error lists every such name, and the server's startup log shows them as `error.audit_event_types`. So the
step is safe without a check beforehand. Do not add a name automatically. Find out where its rows came
from, then add the name in a migration if it is genuine. `TestAuditEventTypesMigrationNamesTheEventsItDoesNotList`
holds this.

**Rules.** The four shared checks are `NOT VALID` today: they apply to new and updated rows and make no
claim about older ones. The family checks stay `NOT VALID` for the same reason. Validating them could
fail on a row that was correct when it was written. What must hold is that the move changes no verdict:
each stored row gets the same answer from the old checks and from the new ones, apart from the NULL cases
and the package category rule described above.

## Adding an event type afterwards

1. Add one row, in the new schema fragment and in its migration:
   `INSERT INTO public.audit_event_types (event_type) VALUES ('example.thing.changed');`
2. In the same migration, add a CHECK that owns the new name and holds its actor, subject and data
   rule. If the event joins an existing family, restate that family's check only.
3. Add the Go constant and constructor in `internal/audit`, and the name in
   `KnownFoundationEventNames`.

Step 1 is the whole change to the list. The row needs no lock on `audit_events`. A new CHECK takes a
brief one.

If the row is forgotten, the first write fails with `23503`. If the rule or the Go name is forgotten, a
test fails.

### The list in Go

`KnownFoundationEventNames` is a second copy of the list. It feeds the audit timeline, its event filter
and window exports. `TestAuditEventVocabularyMatchesTheDatabase` compares it with the table from step 1,
so a new event cannot be left out by accident.

The list stays in Go instead of being read from the table, because request validation and cursors use
it without a database call.

## Rollback

The migration runner only goes forward, and an older image refuses to start on a newer schema. That
gives two routes:

- **Undo the change and keep the data.** Ship a forward migration. After step 1 or 2 it drops the
  foreign key, the table and any family checks. The shared checks were enforced throughout, so nothing
  is lost. After step 3 it first restores the four shared checks, `NOT VALID`, from the schema snapshot
  taken before step 3, with a clause for each event added since.
- **Go back to the previous image.** Restore the dump taken before the upgrade together with its
  matching image, as for any schema change. Audit rows written since that dump are lost, so prefer the
  forward route.

A step that fails part way needs neither. Its transaction rolls back and the old rule still applies.

## Proof

The build must show each of these in hosted CI. The last column says what would make the check fail.

| Claim | Check | Fails when |
| --- | --- | --- |
| Existing rows still validate (AC3) | On the predecessor schema, the application role writes one valid row for each of the admitted names. After the upgrade the rows are byte-identical and the foreign key is validated. | a used name is missing from the seed |
| The move changes no verdict | Give the old and new checks the same rows: the valid row for each name, that row with each actor, subject and device combination, and that row with a missing, extra and wrong data key. | any rule is lost, loosened or tightened beyond the named cases |
| One row is enough (AC2) | After step 3, adding one row for a synthetic name turns a refused write into an accepted one, with no change to the constraints on `audit_events`. | any check still holds a closed list |
| Checks speak only about their own names | Every CHECK on `audit_events` accepts a synthetic unlisted name with every actor combination. | someone brings a closed list back |
| Every name has a rule | For each row in the table, some CHECK or trigger refuses the event with wrong data or a wrong actor. | an event is added without a rule |
| Only a migration can add a name | The application role gets `42501` when it inserts, updates or deletes in the table. | a grant is too wide |
| Fresh and upgraded databases agree | Compare the rows of `audit_event_types`, as well as the catalogue fingerprint. | the fragment and the migration differ; the fingerprint holds no table data, so it cannot see this alone |

The row for each name must have valid data. Empty or junk data is refused by both old and new checks for
most events, so it would agree even if a rule were lost.

Some tests expect the names of the shared checks in errors. Tests that stop at an earlier migration stay
as they are. Tests that run on the current schema change to the new constraint name, and to `23503` for
an unlisted name, and keep the same refusals.

After each deployed step, read back:

```sql
SELECT conname, convalidated FROM pg_constraint
WHERE conrelid = 'public.audit_events'::regclass
  AND conname IN ('audit_events_event_type_fkey', 'audit_events_event_type_check', 'audit_events_check',
                  'audit_events_actor_subject_check', 'audit_events_check2')
ORDER BY 1;
SELECT count(*) FROM public.audit_event_types;
```

After step 3, only the foreign key is listed, and it is validated.

### What a prototype showed

The full schema was loaded into a disposable PostgreSQL 19.0 build and all three steps ran in one
transaction. It used three combined checks (data, actor and
device) in place of the family checks.

- Forty existing rows, each of a different type, were unchanged and the foreign key validated.
- With one used name left out of the seed, validation failed with `23503` and rolled back.
- Old and new checks agreed on 7,056 probe rows. A first attempt that left out the device rule for the
  three names without another CHECK differed on 36 of them, so the comparison does find a lost rule.
- After the shared checks were dropped, one new row admitted a new event. Before it, the write was
  refused. No remaining check refused an unlisted name.

The probes used empty and junk data only, so they do not replace the row for each name above. The
prototype did not test a populated production-sized table, two nodes or the migration runner.

## A limit of a foreign key

A superuser session with `session_replication_role = replica` skips foreign keys and ordinary triggers,
but not CHECKs. The application role cannot set it. Some test fixtures do, so a fixture with a misspelt
event name would no longer be refused. A normal dump and restore is safe, because the restore adds the
foreign key after both tables have their rows.

## Alternatives not chosen

- **Replace only the name check.** The other three still need restating, so AC2 fails.
- **A PostgreSQL enum.** It closes the list, but it changes the column type of a large table and every
  CHECK that compares text, and a value cannot be removed.
- **Keep the rules as columns in the table.** A plain event would then need no CHECK. A CHECK cannot read
  another table, so a trigger would have to enforce it. That is a second way to state rules beside the
  per-feature checks, for little gain.
- **Combined checks for all 104 names.** This is less work, and it is what the prototype used. But a
  change to any one of those rules would repeat all of them.
