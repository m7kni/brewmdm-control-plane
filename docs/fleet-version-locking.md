---
kind: design
reader: contributor
design_status: built
---

# Fleet version locking design

This page records a design. For how it works today, see
[Read version intent and drift separately](guide/homebrew-management/index.md#read-version-intent-and-drift-separately).

Status: design record. The product boundary below was found during design and has
since been implemented in `internal/versionlock`; the running service's OpenAPI
document is the authority for the routes.

## Finding

A committed Brewfile lockfile is not an independent, cheaper alternative to a
dated package-definition snapshot. Homebrew is a rolling distribution and its
current documentation says that Brewfiles do not use lockfiles to pin versions
because arbitrary older versions cannot be installed. `brew bundle
--no-upgrade` only stops that invocation from upgrading dependencies; it does
not make the named version available and does not stop other install or upgrade
paths.

The useful product concept is therefore a **lock manifest**: immutable,
reviewable desired-state metadata generated from one Brewfile at one eligible
resolution snapshot. It says what exact formula closure a fleet is meant to
run. The dated snapshot and retained bottle closure remain the materialisation
authority that can actually resolve and install those versions.

This agrees with a measured experiment. Exact pinned Git resolution worked
only with an immutable controlled snapshot remote, JSON API and automatic
updates disabled, and a retained checksum-bound bottle closure. A detached
checkout was not authority: `brew update` moved it to a newer cached ref even
with public egress denied. Customer-operated mirroring remains the owner of
artifact materialisation and fail-closed admission; this design neither stores
bottle bytes in the control plane nor weakens that custody boundary.

Sources:

- [Homebrew Bundle and Brewfile: Versions](https://docs.brew.sh/Brew-Bundle-and-Brewfile#versions)
- [Homebrew versions documentation](https://docs.brew.sh/Versions)
- [Homebrew `bundle` command](https://docs.brew.sh/Manpage#bundle-subcommand)

## Lock manifest

Generation takes a losslessly preserved Brewfile source plus one promoted,
immutable resolution snapshot. It refuses casks, source builds, unresolved
renames, missing dependencies, missing bottles, unsupported platforms, or any
formula whose artifact closure is not verified for every selected platform.
It does not ask a live rolling index to resolve some entries later.

The canonical manifest contains:

- a schema revision, manifest identity, creation time, and generator version;
- the Brewfile source digest and the compiled formula identities;
- the snapshot identity and exact tap commit, metadata digests, supported
  Homebrew client range, and OS/architecture matrix;
- for each formula and transitive dependency, its exact identity, version,
  revision, dependency edges, bottle tag, upstream digest, and verified
  artifact-closure reference; and
- one canonical manifest digest covering the ordered complete document.

Generation is deterministic for the same Brewfile, snapshot, platform matrix,
and retained closure. A new desired version produces a new manifest; manifests
are never edited in place. Promotion shows formula add/remove/rename/disable,
version/revision, dependency, bottle/digest, vulnerability, and unsupported
transition differences before the normal audited staged or ring rollout.

The Brewfile remains the human-authored package-list input. The manifest is a
derived companion, not a second competing source of package membership. A
source digest mismatch, an identity present on only one side, or an unverified
closure blocks publication. Authoritative Brewfile admission semantics remain
unchanged.

## Distribution and protocol seam

The control plane stores manifest metadata and assignment state, but no bottle
bytes. On Brewfile activation it compiles package presence as it does today and
adds an exact manifest assignment to the same per-endpoint effective policy.
That assignment is covered by the existing policy signature and revisions and
contains at minimum the manifest schema and digest, snapshot identity, formula
closure, platform selection, and artifact-closure references.

The pinned effective-policy v2 payload currently represents formula and cask
presence through allowed, required, and prohibited identities. It has no
version, snapshot, bottle, or artifact-closure fields. Inventory carries
installed versions, pinned state, and the rolling catalogue's current version,
but none of those is a signed desired version. Implementing this design
therefore needs a coordinated additive protocol revision consumed by the
control plane and agent. No such revision is cut by this design task.

The revision must keep package presence and version intent distinct so an
older agent cannot interpret a version-locked assignment as an ordinary
unversioned requirement. Unsupported agents refuse the assignment rather than
silently applying only the presence half. The signed application receipt must
identify the effective policy revision and manifest digest and report applied,
refused, or failed; inventory alone is not proof of application.

## Endpoint enforcement

For each operation the agent verifies the signed policy, selects exactly one
manifest and snapshot for the operation lifetime, validates its own supported
client/OS/architecture coordinate, and obtains only the exact formula and
dependency artifacts admitted by the verified customer-operated closure. It
sets the snapshot's controlled resolution and update boundary; ordinary
rolling metadata or an already-cached newer ref cannot become a fallback.

An install or upgrade is admitted only when all direct and transitive
coordinates match the manifest and every required artifact has a current
verified materialisation receipt. Missing metadata, missing artifacts,
unsupported transitions, unexpected source builds, public fallback, or an
attempt to change snapshot mid-operation fail closed before mutation. A
manifest rollback changes future resolution only and never claims to downgrade
already-installed software.

`brew bundle --no-upgrade` may reduce incidental upgrades inside a bounded
execution, but it is defence in depth rather than the enforcement contract.
Other package-manager commands remain contained by the existing operation and
command authority. Devices offline across several promotions join the current
eligible manifest when they reconnect; old manifests and artifacts remain
retained while assigned or referenced by in-flight work.

## Drift reporting

Drift compares inventory evidence with the exact assigned manifest, keyed by
formula identity and manifest digest:

- `exact`: every installed version and revision expected by the manifest is
  present and no conflicting installed version is reported;
- `missing`: a required identity is absent;
- `different`: the identity is present but its installed version or revision
  differs, including multiple conflicting installed versions;
- `unexpected`: an installed identity is outside the authoritative manifest;
- `unproven`: evidence is stale, incomplete, from an unsupported agent, or not
  attributable to the assigned manifest revision.

`ahead` and `behind` are optional refinements, never guessed from version-string
comparison. They are emitted only when both observations have verified order in
the same immutable snapshot history or an explicit successor lineage. All
other mismatches remain `different`. Homebrew's rolling `currentVersion` and
`outdated` inventory fields describe the live catalogue and cannot substitute
for lock drift.

The console shows application state separately from observed drift: a signed
`applied` receipt does not prove the later inventory is exact, and exact
inventory does not prove the endpoint applied that policy revision.

## Group locks

An Owner, or an agent credential with `policy.activate`, locks a device group
to one manifest. The lock follows the group's current committed membership, as
an ordinary group assignment does. Each change is an append-only row with a
revision the next change must name, and is audited against the group. Asking
for the lock a group already has changes nothing. A manifest whose Brewfile has
changed since generation cannot be newly assigned; a lock already in place stays,
is shown as stale and is still sent to its Macs. Deleting a group removes its lock.

A group lock is advisory. A Mac receives it in signed effective policy when two
things are true: its agent asks for the group lock reader, and the server knows
which enrolled Mac it is, because an Owner confirmed the match or automatic agent
rollout enrolled the agent. Each signed revision then says one of three
things. The Mac is assigned one manifest and snapshot, no lock applies, or its
groups disagree. A change of selection always takes a new revision, so an
assignment never changes after it is signed. Policy names the manifest digest
and the snapshot only. It carries no formula list, bottle checksum or bottle.

Two readers carry a group lock. The group lock reader cannot carry version
ceilings, tap trust or scripts. If any of those apply to the Mac, the server
refuses that policy instead of leaving a term out. The combined reader carries
the lock with ceilings, trusted taps and scripts in one signed policy. It leaves
scripts out until the Mac is ready to run them. A Mac without that pairing
is told that the combined reader needs one, so its agent can ask with
a reader that does not.

If the Owner withdraws the pairing, the server refuses both the policy and any
receipt for it, including a repeated receipt.

Other agents do not receive group locks. Drift still compares each active member
against its lock and names the group as the source. A signed assignment at the
endpoint's policy head takes precedence. A device in groups locked to different
manifests is a conflict and is compared against neither; identical manifests
coalesce.

## Recommendation and boundaries

Retain the dated-snapshot direction and reframe this feature as its
reviewable lock-manifest and drift surface. Do not pursue a standalone
Brewfile lockfile or claim reproducibility from `--no-upgrade`. The manifest is
valuable because it makes resolution intent inspectable, signed, diffable, and
auditable; the immutable snapshot and checksum-bound artifact closure are still
what make that intent enforceable.

Implementation remains blocked on the customer-operated
materialisation and fail-closed admission contract, then needs a protocol
design/revision and coordinated endpoint implementation. Before a fleet claim,
the complete path needs no-egress proof on every supported macOS architecture
and Homebrew client range. The Linux experiment proves resolver and
fail-closed mechanics only. Casks, source builds, universal installed-state
downgrade, and control-plane custody of bottle bytes remain excluded.
