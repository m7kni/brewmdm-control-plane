---
kind: explanation
reader: operator
---

# Homebrew containment, clearance and uninstall

A denied package appearing after an operation is not evidence that policy has
an automatic cleanup step. A later operation reported as contained does not
erase the earlier breach either.

## What containment means

The [Homebrew enforcement contract](../homebrew-policy-enforcement.md#product-guarantee)
uses operation boundaries: predict the typed dependency closure before a fixed
supported operation, collect actual state afterward, and evaluate actual
changes. Predictions can be unavailable, ambiguous, or overtaken by state
changes; actual execution can diverge. The contract does not guarantee that a
denied package can never install.

Automatic package uninstall is not part of this contract. Breach and unknown
containment are sticky. The current control-plane compliance service preserves
`non-compliant` after either condition, even when a later accepted report has
an `executed-contained` outcome.

## Operator consequence

Read operation outcome and compliance condition together. The latest execution
can be contained while the device remains non-compliant from earlier evidence.
That is not a contradiction or an instruction to retry until the warning clears.
`not-evaluated` is not a compliant verdict.

Use the operation detail for state, disposition, and closed output summary,
then the compliance read-back for the resulting containment condition. The
[operator guide's operation crosswalk](../local-control-plane.md#5-run-and-observe-a-remote-homebrew-operation)
explains those separate views. The compliance projection is not package
inventory and cannot establish that a particular package was uninstalled.

An Owner or Admin can [review and clear the recorded breach](../homebrew-policy-enforcement.md#review-and-clear-a-breach).
The review shows the exact run, the package changes, the latest applicable
inventory and changes to smart group membership. Clearance requires a reason
and keeps the original run and the decision in history. A later breach or
unknown result makes the device non-compliant again.

Clearing a breach updates fleet compliance and can change targeting. Package
cleanup is a separate operation. Check inventory for any package still installed.

## Scope and non-guarantees

BrewMDM is pre-release. This page adds no command-execution or
privilege path. The [compliance presentation contract](../homebrew-policy-enforcement.md#compliance-presentation)
defines the narrow read-back boundary; it is not a privacy inventory for all
fleet features.
