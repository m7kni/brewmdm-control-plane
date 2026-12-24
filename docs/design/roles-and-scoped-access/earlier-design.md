---
kind: design
reader: contributor
design_status: superseded
---

# Custom roles and auditing

This design record summarises the earlier design for custom roles and sensitive-value
access auditing. See [Console identity and access](../../guide/identity/console-access.md)
for current behaviour.

[Roles and scoped access](design.md) takes precedence wherever
the designs differ. Its changes are approved and have yet to be built. In particular,
use that record for the permissions a custom role may hold, who may assign roles,
how assignments combine and how automation follows its issuer.

## Separate role definition from assignment

The earlier design separated creating a role from assigning it to a person. A custom
role selected permissions from an explicit list. Adding a permission to a built-in
role did not automatically make it available to custom roles. An action reserved
for an Owner required the Owner role even when a custom role combined several
administrative permissions.

The newer design keeps the explicit list and distinguishes the scope of each
assignment. For example, a fleet-wide read role and a group-limited operations
role let a person inspect the fleet and operate only devices in that group.

## Audit sensitive reads

The earlier audit rules continue to apply. Record each sensitive read once.
Use the event specific to the kind of access, such as a FileVault recovery key
reveal, where one exists. Otherwise use `sensitive.value.read`. The review
query can bring these events together without copying the original entries.

Write the event in the same transaction as the read. Release the response only
after commit. If the audit write fails, return HTTP 503 without the value or its
metadata. Mark reveal responses with `Cache-Control: no-store`.

Use a fixed reason code. Keep the value, its length, ciphertext, wrapped keys,
digests, secret names, free text and request bodies out of the audit record.
The [confirmation rules](../../guide/identity/console-access.md#step-up-keeps-the-existing-session)
still apply independently of the person's permission to request a reveal.
