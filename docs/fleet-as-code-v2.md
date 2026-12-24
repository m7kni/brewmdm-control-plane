---
kind: design
reader: contributor
design_status: approved
---

# Fleet-as-code v2 design

This page records a design. For how it works today, see
[Configuration from Git](configuration-from-git.md).

Status: implemented in part. Export, plan and apply (`/api/v1/fleet-config/export`,
`/api/v1/fleet-config/plan` and `/api/v1/fleet-config/apply`), code ownership and
the `brewmdm-fleet` CLI exist in source. The running service's OpenAPI document
at `/api/v1/openapi.json` is the authority for what is mounted.

This document supersedes the product scope in [fleet-as-code v1](fleet-as-code-v1.md).
The design below is not a list of shipped features.

## Relationship to v1

The v1 document correctly froze the core safety properties and they remain
binding:

- unknown fields and invalid resource shapes fail closed;
- absence means unmanaged, never delete;
- deletion is an explicit desired state;
- plan is read-only and apply names one immutable plan;
- drift reports but does not repair; and
- a concurrent state change invalidates the plan instead of losing the write.

Its first code slice was not released. Reviews of it found that raw
Brewfile source could carry credential-bearing arguments, dynamic-group schema
semantics differed from the authoritative targeting engine, document resources
were not sufficiently bounded, human diffs admitted display-control spoofing,
and canonicalization was syntactic rather than semantic. The v2 implementation
must not repeat those faults.

This design supersedes the v1 work. What v1 did not implement is split into
the dependency-ordered steps of this design.

## Repository tree and root contract

The public source is a directory of strict JSON documents. A small root keeps a
review readable while one resource per file prevents unrelated changes from
colliding:

```text
brewmdm/
  fleet.json
  resources/
    policies/<key>.json
    brewfiles/<key>.json
    static-groups/<key>.json
    dynamic-groups/<key>.json
    brew-configurations/<key>.json
    tap-allowlists/<key>.json
    saved-checks/<key>.json
    notification-subscriptions/<key>.json
```

`fleet.json` contains the closed `apiVersion`, `kind`, instance identity,
operator-supplied source revision, and an ordered list of resource paths plus
their SHA-256 digests. Paths are relative, normalized, unique, confined below
`resources/`, and may not be symlinks. The bundle has limits for file count,
individual and total bytes, JSON depth, string length, and rule-tree depth.
Duplicate JSON members, trailing values, unknown fields, invalid Unicode, and
bidirectional or invisible display controls are rejected before display or
planning.

Every resource contains a stable key, closed kind, explicit `present` or
`absent` desired state, and a kind-specific specification when present. Keys
are identity, not filenames. Renaming a file is inert; changing a key creates a
different declarative identity. References between resources use kind and key,
never display name or a mutable database identifier.

Canonicalization is semantic. Each kind is decoded through the same domain
validator used by the mutation service, normalized to its authoritative form,
and then encoded with deterministic ordering. A document that is syntactically
valid but cannot be represented by the live domain model is refused. The
bundle digest covers the root contract and the canonical ordered resources.

## Secret-incapable resources

Secrets are not redactable fields because redaction still permits accidental
input and unstable round trips. The schema cannot represent secret values.
Where a resource needs one, it contains only a typed stable reference to an
existing write-only credential or secret path.

In particular, v2 does not expose Brewfile source as an arbitrary string.
`Brewfile` uses a structured list of the currently supported `brew`, `cask`, and
`tap` entries plus authority and target fields. Options, remote arguments, Ruby
expressions, environment interpolation, and unknown directives are
unrepresentable. Apply renders a canonical internal source only after this
structure passes the same parser and policy compiler. Reverse generation parses
the stored source and succeeds only when its complete semantics fit the closed
structure; it never copies ignored trailing arguments into an export.

Dynamic groups use the authoritative targeting rule type, limits, and
normalization. The public schema is generated from or contract-tested against
that implementation so a rule cannot plan successfully and then mean something
different at apply.

## Reverse generation

Export is the adoption path, not an audit dump. The server reads one consistent
database snapshot and emits a complete canonical bundle for the requested
resource scope. By default the scope is every representable resource kind. A
partial export must name its kinds or stable identifiers explicitly and records
that scope in `fleet.json`; omission outside that scope still means unmanaged.

Existing resources without a declarative key receive a deterministic imported
key derived from kind and immutable internal identifier. Human names appear in
the spec and filename slug but do not determine identity. References are
rewritten to the imported keys within the same snapshot. Re-exporting unchanged
state produces byte-identical resource files; only an explicitly requested
source revision changes root metadata.

Before returning a bundle, export round-trips every canonical resource through
the public validator and planner against the same snapshot and requires all
entries to be `noop`. If any selected resource contains unsupported semantics,
a dangling reference, a secret-bearing value, or a value that cannot round-trip
losslessly at the domain level, the export fails with resource-scoped reasons
and emits no bundle that can be mistaken for complete. Secret values, digests
derived from secret values, session material, signing keys, and write-only
credential metadata never appear.

The reverse endpoint is read-only. It does not claim ownership, alter a
resource, create a source binding, or start GitOps mode. An operator first
commits and reviews the export, then explicitly adopts it through plan/apply.

### Secret-free MDM backup and ADE restore

The fleet export includes uploaded and library profiles with their current
assignments, locally defined ADE profiles with their observed assignments,
current PPPC and FileVault editor policies with their targets, group layer
priorities and the saved Apple Business binding reference. The `brewmdm-fleet export` and `plan`
commands use the same fleet bundle and scoped API as other resources. When
exporting a partial scope, include the groups referenced by the selected editor
profiles or priorities; export does not silently widen the scope.

The ADE definition omits the enrolment URL, which the ADE service generates for
the destination instance. It includes the device references last observed as
assigned or pushed for that profile, not queued requests or historical receipts.
Those references identify source devices and are not portable identifiers.

The Apple Business record contains the service ID and credential version only.
Keep the credential in its existing custody. After provisioning the matching
reference for the destination, enter it in **Settings > Setup > Apple Business**
through the normal settings writer. The backup does not connect to Apple or
supply key material.

The exporter reads neither custody nor compiled profile bytes. An uploaded
profile is an `MDMProfile` resource under `resources/mdm-profiles/`. It holds
the profile as base64 with the enrolments and groups whose current assignment
claims those bytes. A profile assigned to all devices lists each such
assignment under `allDevices`, with its platform and the groups it excludes.
A profile identifier with no current assignment exports
only its newest upload; older uploads are history. The resource size limit
leaves room for the largest profile the console accepts once it is base64
encoded, so one large profile never fails the whole export.

An uploaded profile can hold a password or a certificate, so it is the one MDM
record that masks values instead of being unable to represent them. Export
uses the same masking list as the Owner value diff and the audit export: a
member is masked by its key name and the kind of its value, certificate and key
data are masked by payload type and key, and inline declarations are masked
whole. It never looks inside a value to decide. A masked member's value becomes
`brewmdm-masked-value` and its JSON Pointer path is listed in `maskedPaths`. A
profile with nothing to mask is exported byte for byte. Values under names the
list does not know are copied as written, so do not keep secrets in custom
keys.

PPPC sender and AppleEvents receiver code requirements are copied byte for
byte because normalising an expression can change which app it matches.
Both use the PPPC requirement byte bound in backups. A larger saved
receiver expression still refuses export rather than being clipped.

A complete export leaves out `ProfileAssignment`, `ADEDefinition`, `Setting` and
`PlatformDefault` resources.
The `MDMProfile` and `ADEProfile` records already cover them. Name the kind, or
the resource's key, in a partial scope to export one.

These records are not accepted by fleet apply, even on an unchanged plan.
Backup and restore do not grant code ownership. To apply only the kinds that
support fleet writes, export that scope explicitly.

To restore an uploaded profile, export a scope containing `MDMProfile`, then
POST the individual resource JSON file to
`/api/v1/mdm/profiles/restore/{enrolmentId}` on the destination, with the same
browser headers as an upload. The profile passes the ordinary upload
validation. The path enrolment is the destination; the source enrolments and
groups are for review and are never applied. Restore is create-only: an
existing assignment identity on that enrolment, current or retracted, is a 409.
A profile with `maskedPaths` is refused with the cause
`profile-backup-masked`; enter the real values and upload it normally. The
receipt reports `evaluation_pending`; read the enrolment's profile list for
the result.

To restore an enrolment-targeted PPPC policy, export a scope containing
`MDMEditorProfile`, then POST the individual resource JSON file to
`/api/v1/mdm/profile-editors/pppc/restore/{enrolmentId}` on the destination.
Use the normal browser session, CSRF, origin and idempotency headers listed in
OpenAPI. Choose the destination enrolment explicitly after it has enrolled;
the source enrolment ID is not used as a target. The destination applies its
normal PPPC validator and authoring permissions. This is create-only: a new
request for an existing assignment identity conflicts rather than replacing
it. The returned assignment starts at `evaluation_pending`. Use the destination
enrolment's profile readback to see later evaluation and delivery states.

For ADE, open **Restore from backup** on the enrolment profiles page and
review one `ADEProfile` resource. **Import definitions only** queues a new
definition through the destination's existing profile writer. It preserves
the backed-up release and Setup Assistant settings, but leaves assignments
and platform defaults unchanged. The source account and profile identifiers
are references, not destination authority. The destination supplies its own
enrolment URL. Retired definitions are history and cannot be imported; export
again if an older backup does not record retirement state.

An assignment-bearing resource is reviewed without resolving source references
against destination serials. Automatic assignment import remains blocked; the
explicit definitions-only option does not change any devices. After the new
profile is ready, use its normal assignment action to select devices from the
destination's own list. Neither fleet apply nor definitions-only restore changes
the Apple Business binding.

To restore a layer priority, send the exported `MDMLayerPriority` resource file
as JSON to `POST /api/v1/mdm/device-groups/{groupId}/layer-priority/restore`.
Choose an existing destination group explicitly. The source name and group
reference are for review, not matching. An unset source priority exports no
priority resource, and a missing or null value does not set a default. Restore
only fills an unset destination priority; use ordinary group authoring if you
intend to replace one. The receipt names the new priority revision and reports
`evaluation_pending`. Read the affected enrolment's Configuration view for the
resulting selection or conflict.
Restoring a priority does not restore a group's membership or profile claims.

This is not a complete MDM restore. Group PPPC and FileVault, and group claims
of uploaded profiles, still need separate authoring. Treat public editor fields
such as comments as intentional export content, not as a place to store
secrets.

## Plan and apply

Plan validates the complete bundle, resolves keys against the declarative
namespace, and reads one observed-state snapshot. It returns deterministic
`create`, `update`, `delete`, `noop`, and `unmanaged` entries with canonical
before/after values, observed resource revisions, source revision, bundle and
observed-state digests, expiry, and one plan digest. It performs no managed
resource mutation and grants no ownership.

Apply requires the exact plan digest, bundle digest, source revision, expiry,
and an idempotency key. In a serializable database transaction it:

1. authenticates a token with the apply scope and revalidates its live status.
   The console route (`/api/v1/fleet-config/git-apply`) instead checks the
   person's recent session, or their agent credential, for `fleet-config:apply`.
   It accepts only the plan of the latest comparison with the saved
   repository, takes the commit from that record, and refuses a bundle that
   holds a Brewfile;
2. locks the declarative namespace and every affected domain resource in stable
   order;
3. recomputes authoritative actual state and rejects any observed revision or
   state-digest change;
4. reruns every domain validator and authorization check;
5. executes exactly the ordered plan, including only explicit deletions;
6. advances and signs affected policy/effective revisions inside the same
   commit boundary;
7. records immutable mutation receipts, resource ownership, one actor (a token,
   or a person and their session), source revision, plan and bundle digests, and
   audit entries; and
8. commits all entries or none.

Domain services must expose transaction-aware mutations rather than being
called as independent commits. A validation failure, signing failure, conflict,
expired token, or stale plan rolls the transaction back. Retry with the same
idempotency key returns the original receipt only when every request digest is
identical. Devices can observe only signed revisions committed by the complete
apply; an intermediate partially applied revision is never published.

Apply does not fetch a repository, follow a branch, or trust a mutable ref. The
CI caller supplies already-read bytes and a source revision; the bundle digest
is the authority. A rollback is a new reviewed bundle and apply, not database or
history reversal.

## Ownership and console behaviour

Ownership is per resource key so partial adoption remains possible. After a
successful apply, each created or updated resource records `code-owned` plus
the source revision, bundle digest, apply receipt, and its actor. An
explicit absent resource removes the object and its mapping. A resource omitted
from the bundle remains unmanaged or retains its prior ownership; omission
never releases ownership.

The server refuses browser-session create, update, and delete requests against
a code-owned resource with a stable conflict response carrying the resource
key and latest source revision. This is enforced in domain mutation services,
not only in the console. Lists and detail APIs expose ownership metadata. The
console shows a code-owned badge, source revision, last apply and drift, makes
that resource's controls read-only, and links to export/plan guidance. Unmanaged
resources in the same section remain editable. A singleton or collection-wide
resource makes its corresponding section read-only only to the extent actually
owned by code.

Emergency console changes require a separate, explicit owner-only `suspend
code ownership` action with fresh-session capability, reason, and audit event.
Suspension is not an edit bypass: it changes ownership state first, makes drift
visible, and a later plan must observe that new state. Resuming ownership
requires a fresh successful apply. There is no silent last-writer-wins path.

## Authentication and automation API

The API token model is a hard prerequisite for machine use. Fleet-as-code does not invent
a second machine identity. It adds named scopes to it:

- `fleet-config:export` for reverse generation and current-state reads;
- `fleet-config:plan` for validation and immutable plan creation; and
- `fleet-config:apply` for apply, which does not imply either token management
  or unrestricted owner capabilities.

An Owner or an Admin can hold these scopes. A token stops working when the person
who created it loses that role. A bundle that publishes a Brewfile still needs a
token created by an Owner.

Every request is rate-limited as API token requests are, token expiry and revocation are
revalidated for apply, and use updates the token's last-used evidence. The
public OpenAPI contract covers strict request/response shapes, idempotency,
conflict and validation errors, and retry-after behavior. Audit stores token
identity and scope, never bearer material. Browser sessions may export and
plan with existing capabilities, but code apply requires the scoped token path
so CI attribution is stable and non-human.

The first CLI is deliberately thin: read the local tree without symlink or path
escape, validate locally with the published schema, upload exact bytes for
plan, render the server's canonical diff, and apply only a named returned plan
digest. With `--git`, plan reads the repository saved on the server instead of a
local tree. Repository hosting, webhooks, polling, secret management, and automatic
continuous reconciliation are outside the shipped v2 CLI contract.

## Configuration from Git

An installation can plan its dynamic groups, ADE profiles and profile assignments
from one saved Git repository. [Configuration from Git](configuration-from-git.md)
covers the repository layout, plans, apply and ownership. It uses the plan, apply
and receipt contract on this page.

## Drift and acceptance boundary

Drift compares canonical desired resources from the last successful apply with
authoritative live state and reports `missing`, `different`,
`pending-deletion`, `in-sync`, or `unmanaged`. It never repairs. A new source
revision with no successful apply is pending input, not live desired state.
Suspended ownership and stale or unrepresentable actual state are explicit,
never counted as in-sync.

Implementation is split so the public contract and reverse exporter can be
security-reviewed before any mutation exists; transactional apply follows;
ownership enforcement and console presentation land only on the proven apply
receipts; and the CLI comes last. The end-to-end acceptance proof is an export
of a seeded live instance, byte-stable re-export, reviewed plan, scoped-token
apply, idempotent replay, explicit deletion, concurrent-console conflict,
code-owned server refusal, signed-revision readback, drift after a deliberate
ownership suspension, and audit attribution to the token and source revision.
