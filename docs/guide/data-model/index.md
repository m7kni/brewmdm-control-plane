---
kind: explanation
reader: operator
---

# How a database is upgraded

`db/schema/` is the complete fresh-install path. The runner executes the
canonical schema on an empty `public` schema and records the current digest and
ledger without replaying old migrations. An existing database instead advances
from its recorded digest using only the pending steps in `db/migrations/`.
The runner checks the ledger prefix against the expected ids, digest pairs and
step content hashes before advancing. The predecessor snapshots are proof
inputs for contributors and CI, not dumps that the runner restores on upgrade.

The runner uses an advisory lock and finite interruption budgets. It commits
schema changes and ledger updates together. Pending steps normally share a
transaction; an explicitly budgeted step commits in its own segment. An
interruption can therefore leave an earlier segment committed without leaving
half a step applied. For recovery,
see [Migration interruption budgets](../../server-operations.md#migration-interruption-budgets).
An unknown digest or ledger mismatch is a refusal, not a reason to edit the
ledger, rewrite an old step or reset the database.
