---
kind: explanation
reader: operator
---

# Removing an override is not the same as requesting absence

A device-specific setting can hide a group setting. Removing that device
assignment does not necessarily remove the setting from the device: it can
expose the group's claim again.

## What wins

The current profile-layer selection engine works per canonical setting key:

- One matching device claim wins over group claims.
- Otherwise, the matching group with the greatest explicit priority wins.
- Multiple device claims, or groups tied at the greatest priority, conflict
  even when their values agree. Neither arrival time nor delivery route breaks
  the tie.

An explicit `absent` claim is a **tombstone**. When it wins, it suppresses lower
claims, contributes no new configuration material, and retains its source in
the accepted explanation. Retraction instead stops that assignment from
claiming anything: it means **inherit**, not force absent.

For example, a group claims a setting present and a device tombstone suppresses
it. Retracting the tombstone allows the group claim to win again. Retracting
the device's present override likewise allows a lower group claim to win;
it does not create a tombstone.

## Operator consequence

Decide whether the intent is to inherit or to suppress. Inspect the selected
source and suppressed sources, not just the desired value. A source change can
matter even when the value is unchanged. Resolve a
[conflict](conflicts-and-accepted-generations.md) before treating a new candidate
as accepted. Desired absence is also not proof of
[device-observed removal](withdrawal-and-device-observation.md).

## Scope and contracts

BrewMDM is pre-release. The
current composer is profile-only; native-declaration competition and
cross-authoring handoffs in the broader contract are not enabled by this page.
Selection does not guarantee delivery or device effect.

The [profile layering rule](../mdm-profile-layering.md#canonical-entry-model)
defines retraction; its [selection rule](../mdm-profile-layering.md#selection-and-conflict-rule)
defines precedence and tombstones. That contract contains historical status
text and future cross-authoring examples; they are not a shipping-feature list.
