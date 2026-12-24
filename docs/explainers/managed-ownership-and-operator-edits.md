---
kind: explanation
reader: operator
---

# A console edit is not a second authority for code-owned resources

A resource can be visible in the console without being editable there. Once
fleet-as-code adopts a resource, an ordinary operator write must not silently
overwrite the applied source of truth.

## What the current source enforces

Ownership applies to the resources an apply names, such as groups, Brewfiles,
ADE profiles, assignments and some settings. It does not cover every kind
described in the fleet-as-code designs. See
[Who owns an applied resource](../configuration-from-git.md#who-owns-an-applied-resource). A successful
apply records ownership for explicit present resources, including a `noop`
adoption. Export and plan alone do not claim ownership.

For a code-owned resource, the server's browser-mutation guard refuses the write
with a `code-owned` conflict identifying the resource key and applied source
revision. This is a domain boundary, not just a disabled console control.
Omitting an already owned resource from a later bundle does not release its
ownership or delete it. Explicit desired absence and omission are different.

## Operator consequence

Treat a code-owned refusal as an authority conflict, not a reason to retry the
same console edit. Change the reviewed source and use a fresh plan/apply, or
use the separate explicit ownership-suspension boundary when authorised.
Suspension requires a fresh native Owner session, a reason, and durable audit
attribution. It changes ownership first; it is not an edit bypass.

After suspension, drift remains visible. A fresh successful apply is required
to re-adopt, even if the desired content has not changed. Ownership state and
version are part of observed-state evidence, so suspension or re-adoption can
invalidate an older plan even without a resource-content change. Drift reports
differences; it does not repair them or continuously reconcile a repository.

## Scope and contracts

BrewMDM is pre-release, and ownership does not cover every resource. The
[v1 contract](../fleet-as-code-v1.md#contract),
[plan and diff](../fleet-as-code-v1.md#plan-and-diff), and
[drift rules](../fleet-as-code-v1.md#drift) explain the safety distinctions, but
the v1 document is a historical slice, not the current implementation inventory.
The [v2 relationship to v1](../fleet-as-code-v2.md#relationship-to-v1) records
that history. Its [ownership contract](../fleet-as-code-v2.md#ownership-and-console-behaviour)
is broader than the current implementation; this page does not
turn the rest of that design into shipping features.
