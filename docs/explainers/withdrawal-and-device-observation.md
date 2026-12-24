---
kind: explanation
reader: operator
---

# A withdrawal ACK is not proof of removal

A request to stop managing profile material changes desired state. It does not
by itself show that the device has removed that material. Even an acknowledged
removal command is a different fact from an observation of absence.

## What the current observer accepts

For imperative profile delivery, the current command-result observer records
an acknowledged removal and schedules a causal `ProfileList` observation.
Only the matching absence observation advances that withdrawal to absent and
clears the assignment's effective profile and route. The observer binds results
to owned commands and the assignment generation; a late acknowledgement cannot
advance a newer generation as though it were current evidence.

Declarative profile delivery has its own withdrawal workflow and ownership
probes. An omitted or inactive declaration status is not sufficient proof that
a profile was removed. Nor does an ACK supply device effect. Declaration
identity, token, generation, and profile ownership evidence must not be replaced
by a convenient but unrelated status report.

## Operator consequence

Keep three questions separate: what is desired, what delivery transition is
pending, and what has the device actually reported? A tombstone can be accepted
while withdrawal remains pending. If the device has not supplied admissible
absence evidence, report removal as unproven rather than treating a successful
request or transport acknowledgement as completion.

The layer configuration reader keeps accepted entries separate from the latest
evaluation and has an overall pending indicator for withdrawal workflows.
A tombstone has no new compiled material, so do not assume it must carry a
per-key delivery witness. Absence of such a witness is not proof of removal.

## Scope and contracts

BrewMDM is pre-release. This page does not promise
removal while a device is unreachable or evidence is unavailable. Profile
absence also does not establish every payload-specific side effect was undone.

The [layering selection rule](../mdm-profile-layering.md#selection-and-conflict-rule)
keeps a tombstone distinct from effective withdrawal. The
[effective explanation contract](../mdm-profile-layering.md#effective-explanation)
separates desired, effective, and pending state. The document's broader
[cross-authoring convergence contract](../mdm-profile-layering.md#cross-authoring-convergence)
is not an enabled native/profile handoff in the current profile-only composer.
