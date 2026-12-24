---
kind: design
reader: contributor
design_status: superseded
---

# Fleet-as-code v1 design

This page records a design. For how it works today, see
[Configuration from Git](configuration-from-git.md).

Status: superseded by [fleet-as-code v2](fleet-as-code-v2.md) and never implemented.
The first slice described below did not land; the schema file and the migration
it planned do not exist. The safety properties under Contract, Plan and diff,
and Drift remain binding and are restated by v2.

## Contract

The public document is JSON. Its top-level shape is:

```json
{
  "apiVersion": "config.brewmdm.io/v1alpha1",
  "kind": "FleetConfiguration",
  "metadata": {
    "sourceRevision": "40 lowercase hexadecimal characters"
  },
  "resources": []
}
```

This slice planned a machine-readable schema; none was committed. A document is
rejected unless it is strict: unknown keys, duplicate resource keys, invalid
resource payloads, and non-canonical source revisions are errors.

Each resource has a stable operator-chosen `key`, a closed `kind`, an explicit
`desiredState` of `present` or `absent`, and a kind-specific `spec` when present.
The closed kinds in this revision are:

- `Policy`: formula and cask policy sections, licence/package prohibitions,
  allowed taps, and optional administrator contact.
- `Brewfile`: name, source, authority flag, and at most one immutable group or
  endpoint target.
- `StaticGroup`: name, optional description, and exact endpoint identifiers.
- `DynamicGroup`: name, optional description, and the existing closed bounded
  rule tree.
- `BrewConfiguration`: settings plus an optional immutable group target.
- `TapAllowlist`: the exact allowed tap names used by effective policy.
- `SavedCheck`: name, description, one existing read-only subcommand, optional
  package target, exact endpoint targets, and references to existing schedules.
- `NotificationSubscription`: event type plus a reference to an existing sink.

Secrets are never representable. In particular, notification sink credentials,
signing material, and endpoint secrets are referenced by stable key or path and
never embedded by value.

An absent resource must contain only `kind`, `key`, and
`desiredState: "absent"`. Absence from the document means unmanaged and can
never imply deletion. This distinction is structural so a future apply engine
cannot accidentally turn a partial-adoption document into a fleet-wide delete.

## Identity and durable metadata

The planned declarative namespace maps `(resource_kind, resource_key)` to the
internal resource identifier and records the last observed document digest and
source revision. It also stores immutable plan metadata: the canonical document
digest, observed-state digest, plan digest, source revision, creation time, and
serialized plan. Storing a plan is not an apply; this design leaves managed
resource tables unchanged.

Keys are scoped to one control-plane instance and never silently rebound to a
different internal identifier. A kind change uses a new key. Future apply work
must use the recorded identity and current revision as its conflict boundary.

## Plan and diff

Planning has two inputs: one validated declarative document and one read-only
snapshot of actual state. It returns a deterministic plan sorted by resource
kind then key. Each entry is one of:

- `create`: desired present, no mapped actual resource;
- `update`: desired present, mapped resource differs;
- `delete`: desired absent, mapped resource exists;
- `noop`: desired present and canonical desired/actual forms match;
- `unmanaged`: actual resource is absent from the document and is reported but
  never changed.

Every mutating entry carries the canonical before and after values and the
observed resource revision. The plan digest covers the document digest,
observed-state digest, and ordered entries. Plan performs only read-only
database work and may persist its own immutable metadata; it must not call a
resource mutation service, create an audit mutation event, or advance a
resource revision.

Human output is a stable summary followed by resource-scoped field changes.
Machine output is the same plan as strict JSON. Secrets remain references in
both forms.

## Drift

Drift is a read-only classification over the same canonical desired/actual
forms:

- `missing`: desired present, mapped actual resource absent;
- `different`: desired present, actual differs;
- `pending-deletion`: desired absent, actual exists;
- `in-sync`: desired and actual match;
- `unmanaged`: actual has no declaration.

Reporting drift does not repair it. Re-running plan against changed actual
state produces a different observed-state and plan digest; a later apply engine
must reject the earlier plan rather than overwrite a console mutation.

## Deliberate first-slice boundary

The first slice was to implement schema validation, canonicalization, read-only
plan/diff, and drift reporting only. Apply,
idempotent mutation receipts, explicit-deletion execution, machine identity,
conflict enforcement, and applied-change audit attribution were outside the planned slice. Those capabilities depend on an agreed
shared machine identity and must not be inferred from this design.
