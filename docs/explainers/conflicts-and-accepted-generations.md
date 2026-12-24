---
kind: explanation
reader: operator
---

# A conflict does not replace the accepted generation

Two groups can each look correct in isolation yet prevent a device's new
configuration from being accepted. If they claim the same canonical key at the
same greatest priority, selection conflicts even if both request the same value.
Two live device assignments for one key also conflict.

## What stays accepted

The current profile-layer composer blocks the whole conflicting candidate,
not just the disputed key. It does not publish the candidate's otherwise
unambiguous changes as a partial generation. The accepted generation remains
unchanged; if there has never been an accepted generation, there is none to
fall back to.

The configuration reader separates the latest evaluation and its conflict
claimants from entries belonging to the accepted generation. It can also report
withheld changes. Those are explanations of changes that did not proceed,
not evidence that the candidate settings reached the device.

## Operator consequence

Read the latest evaluation alongside the accepted generation. A conflict
reported now can coexist with accepted entries from an earlier evaluation.
Resolve the duplicate device claim, group overlap, or explicit priority tie;
repeating the same request or switching delivery technology is not a tie-break.
A fix must be evaluated again before it becomes accepted.

Retention is not a rollback operation and does not freshly prove the device's
state. Existing device observations remain distinct from selection. An accepted
generation may still have pending or failed delivery; it is not a synonym for
all settings being device-effective. See
[withdrawal and device observation](withdrawal-and-device-observation.md).

## Scope and contracts

BrewMDM is pre-release, and this page describes the profile-only composer and
reader. It does not enable the broader contract's native cross-authoring handoff.

The [selection and conflict rule](../mdm-profile-layering.md#selection-and-conflict-rule)
defines whole-candidate rejection and retention. The
[effective explanation contract](../mdm-profile-layering.md#effective-explanation)
requires desired and effective state to stay separate; its representative JSON
and historical pending status are not an exact description of today's reader
response. [Precedence and retraction](claim-precedence-and-retraction.md) explains
why removing a claim can expose another rather than force absence.
