---
kind: reference
reader: operator
---

# Profile layering rule

**Status:** contract. The selection engine is implemented and verifies the published vectors in `TestPublishedVectors`. Layer authoring routes, the composer and declarative delivery ship on with Apple MDM.

**Enforcement scope.** The engine enforces the rules and vectors in this document. The composer enforces them for profile claims only: native declarations are not claimants yet, the adapter registry is sealed so no canonical key is reachable from both authoring kinds, and a candidate that would need a cross-authoring handoff is refused without delivery. A per-unit rejection inside a `selected` generation is permitted partial delivery. Group-targeted native declarations and the handoff are not built.

While the composer is paused, a route flip on a layer row parks that unit's delayed work until composition resumes and revalidates it.

## Canonical entry model

Layering runs per device and per **canonical entry key**. Before selection, each profile or native DDM authoring object must be adapted to claims shaped as:

```text
{key, desired: present(canonicalValue) | absent, source}
source = {assignmentId, revision, authoringKind, selectorKind, selectorId, selectorRevision, groupPriority}
```

`authoringKind` is `profile` or `native-declaration`. It records provenance and never grants precedence. For a group source, `selectorRevision` is the exact immutable group-membership revision against which the device matched; device sources use `null`. A versioned adapter registry maps semantically equivalent profile and native-declaration settings to the same key. Keys use semantic identity, never array position; for example `restrictions/allowCamera` or `pppc/<service>/<identifier-type>/<identifier>/<code-requirement-digest>`. A payload that cannot be safely decomposed emits one opaque whole-payload key. An unknown, ambiguous, or internally duplicate mapping refuses the candidate generation.

A revision replaces the preceding revision of the same assignment. Retracting an assignment means **inherit**. It is distinct from an explicit `absent` claim.

## Selection and conflict rule

For each canonical key among claims whose selectors match the device:

1. If one device claim remains, it wins over every group claim. Two live device assignments claiming the same key conflict, even if their values match.
2. Otherwise the group claim with the greatest explicit priority wins. Two live groups tied at the greatest priority conflict, even if their values match. This preserves one unambiguous source instead of inventing a time, UUID, authoring-kind, or route tie-break.
3. A winning `absent` claim is a tombstone. It suppresses all lower claims, produces no new configuration material, and remains in the desired explanation with its source. If previously effective material exists, withdrawal follows that material's **effective** route until device evidence accepts absence.
4. Any conflict blocks the whole candidate generation for that device. No partial manifest, profile, or command is emitted; the last accepted generation and its device-observed state remain in force. The conflict projection names every top-tier claimant.
5. A change to winning value, source, presence, target membership, adapter output, or desired delivery route creates a new generation. Byte-equivalent replay with the same winners and route is a no-op.

Selection is evaluated from one locked snapshot of assignment revisions, exact group-membership selector revisions, priorities, target facts, capabilities, and the prior effective generation. That selector revision is copied into every group-sourced effective entry and conflict claimant.

## Standing fleet selector

A profile assignment may carry the selector `all-devices` instead of a device or a group. It can be narrowed to one platform (`macos` or `ios`) and can name groups to exclude. A device that enrols later is selected on its first eligible evaluation with no further action.

The fleet selector is the lowest tier. A device claim beats an eligible group claim, and a group claim beats a fleet claim. Where a fleet claim shares a key with a higher tier, the evaluation records the competing claims, and the group-setting overlap view shows the fleet source.

A saved native declaration can also be assigned to all devices. That assignment is separate from profile layering: it follows the current revision of the declaration, and a device or group assignment of the same declaration wins.

## Delivery follows selection

Route never participates in precedence. After entry winners are fixed, winning profile entries are compiled atomically into the device's effective profile material and passed to the existing profile selector:

- `imperative` emits the owned `InstallProfile` or withdrawal command path;
- `declarative` emits the route-owned `com.apple.configuration.legacy` configuration and paired activation;
- a winning native-declaration entry stays an operator-owned native declaration.

Consequently, one group-sourced profile entry can be `declarative` on an eligible Mac and `imperative` below the floor while retaining the same source. “Legacy” in `com.apple.configuration.legacy` names the profile wrapper; its delivery is declarative and gives it no higher precedence.

If a Mac still holds a layer installed by MDM command, BrewMDM updates it in place with `InstallProfile`. macOS can refuse a declaration that tries to take over a different version of the profile. Removing the old profile first would interrupt permissions. If an update is already stuck, BrewMDM withdraws the declaration and sends the replacement by command. You do not need to withdraw the contributing profiles.

If the device refuses the current profile declaration, profile history shows `failed` and the reason. An acknowledgement of the synchronisation command alone does not mean the device installed the profile.

The landed reservation remains an authoring boundary. Generic declaration mutation must reject the legacy type, `com.brewmdm.profile.*` identifiers, and references to those identifiers. Generated configuration and activation declarations are route projections of the winning profile entries, so they never appear as additional sources. An operator-owned native declaration participates only under its own identity and canonical keys; it cannot impersonate or revise the profile-route wrapper.

### Cross-authoring convergence

When the winning authoring kind differs from the device's effective authoring kind, one generation owns a **loser-first handoff**. The successor is not published while the losing material can still affect the same key.

1. Persist the new desired winner and retain the predecessor as effective with `predecessor-withdrawal-pending`.
2. Withdraw every activation reference to the losing configuration first. Accept only device-produced status bound to this device, generation, declaration identifier, and server token that proves the activation no longer references it.
3. Withdraw the losing configuration. For a declarative profile wrapper or native declaration, require exact declaration-status absence; for an imperatively installed profile, require the causal post-command `ProfileList` absence witness. A declaratively delivered profile additionally keeps its profile-list ownership witness. Stale or mismatched evidence cannot advance the handoff.
4. After that absence boundary, publish the winner: configuration before activation for a native declaration or declarative profile route, or the owned `InstallProfile` command for an imperative profile route.
5. Mark the new generation effective only after exact device evidence for the winning material: active and valid declaration status with the expected token and activation, or the causal `ProfileList` presence witness for imperative delivery. Device-observed effect remains separate where a payload-specific effect witness exists.

A failure before loser-absence evidence leaves the predecessor effective, retries withdrawal, and emits no successor. Once loser absence is witnessed, the predecessor is no longer reported effective. A successor apply or evidence failure then reports `successor-apply-failed` with effective state absent, retries the desired successor, and never silently rolls back or resurrects the predecessor. A newer desired generation fences every pending action and observation from the superseded handoff.

## Effective explanation

The per-device read model returns every selected `present` and `absent` entry. It also returns conflicts separately. A representative selected entry is:

```json
{
  "key": "restrictions/allowCamera",
  "desired": "present",
  "value": false,
  "source": {
    "assignmentId": "dev-a-restrictions",
    "revision": 7,
    "authoringKind": "profile",
    "selectorKind": "device",
    "selectorId": "device-a",
    "selectorRevision": null,
    "groupPriority": null
  },
  "suppressedSources": ["group-engineering-restrictions"],
  "delivery": {
    "kind": "profile",
    "desiredRoute": "declarative",
    "effectiveRoute": "imperative",
    "routeReason": "declarative_eligible",
    "generation": 12,
    "transitionState": "declarative_apply_pending"
  }
}
```

`desiredRoute`, `effectiveRoute`, and `transitionState` remain distinct. Pending, failed, or withdrawal-pending delivery must not be labelled device-effective. During a cross-authoring handoff, the explanation reports desired source, predecessor effective source, current handoff phase, and the last accepted device-evidence identity. Native winners use `delivery.kind: "native-declaration"` and do not acquire a profile route. An `absent` winner has no `value`; its explanation still carries the tombstone source and the prior effective route while withdrawal is pending.

## Worked examples

- **Group versus device:** Engineering priority 20 sets camera allowed. Device A sets camera denied. Device A gets denied from its device assignment; another Engineering device gets allowed from the group assignment.
- **Desired absent:** Engineering grants a PPPC service. Device A selects `absent` for the same canonical key. The device tombstone suppresses the grant and remains explainable. Retracting that tombstone makes the group grant win in a new generation.
- **Profile versus native DDM:** A priority-20 group profile allows a restriction while a device native declaration denies the same canonical key. The device source wins and remains an operator-owned native declaration. Authoring technology does not affect the result.
- **Profile to native handoff:** A declaratively delivered profile is effective when a device-native claim wins. The route activation stops referencing the legacy configuration and the device confirms that change; the configuration is then withdrawn and its absence witnessed. Only then are the native configuration and activation published. If native activation fails, the entry is reported absent and failed rather than falsely retaining the withdrawn profile as effective.
- **Native to profile handoff:** A native declaration is effective when a device-profile claim wins. Its activation reference is withdrawn and witnessed before its configuration is removed. After absence evidence, the selected profile route is applied and must produce its own device witness. A failure before native absence retains native effect; a failure afterward reports an absent successor failure.
- **Legacy wrapper versus imperative delivery:** The same group profile wins on two devices. The eligible device receives the route-owned legacy configuration plus activation; the below-floor device receives `InstallProfile`. Both entries cite the group assignment, and the generated declaration identifiers are not sources.
- **Equal groups:** Device A belongs to two priority-20 groups that claim the same key. The candidate generation conflicts, even when values happen to match, and Device A retains its last accepted generation until priority or overlap changes.

## Machine-readable test-vector table

JSON-valued CSV cells use RFC 4180 quoting. `null` means no selected result.

```csv
id,key,candidates,target,expectedStatus,expectedDesired,expectedValue,expectedSource,expectedDesiredRoute,expectedRetainedGeneration,expectedTransition,expectedFailure
device-over-group,restrictions/allowCamera,"[{""id"":""group-eng"",""revision"":4,""selector"":""group"",""selectorId"":""engineering"",""selectorRevision"":31,""authoring"":""profile"",""desired"":""present"",""priority"":20,""value"":true},{""id"":""device-a"",""revision"":7,""selector"":""device"",""selectorId"":""device-a"",""selectorRevision"":null,""authoring"":""profile"",""desired"":""present"",""value"":false}]","{""device"":""a"",""profileRoute"":""declarative""}",selected,"""present""",false,"[{""assignmentId"":""device-a"",""revision"":7,""authoringKind"":""profile"",""selectorKind"":""device"",""selectorId"":""device-a"",""selectorRevision"":null,""groupPriority"":null}]","""declarative""",null,[],null
high-group-over-low,restrictions/allowCamera,"[{""id"":""group-low"",""revision"":2,""selector"":""group"",""selectorId"":""general"",""selectorRevision"":18,""authoring"":""profile"",""desired"":""present"",""priority"":10,""value"":true},{""id"":""group-high"",""revision"":5,""selector"":""group"",""selectorId"":""restricted"",""selectorRevision"":22,""authoring"":""profile"",""desired"":""present"",""priority"":20,""value"":false}]","{""device"":""a"",""profileRoute"":""imperative""}",selected,"""present""",false,"[{""assignmentId"":""group-high"",""revision"":5,""authoringKind"":""profile"",""selectorKind"":""group"",""selectorId"":""restricted"",""selectorRevision"":22,""groupPriority"":20}]","""imperative""",null,[],null
equal-group-conflict,restrictions/allowCamera,"[{""id"":""group-a"",""revision"":3,""selector"":""group"",""selectorId"":""alpha"",""selectorRevision"":40,""authoring"":""profile"",""desired"":""present"",""priority"":20,""value"":true},{""id"":""group-b"",""revision"":8,""selector"":""group"",""selectorId"":""beta"",""selectorRevision"":52,""authoring"":""profile"",""desired"":""present"",""priority"":20,""value"":true}]","{""device"":""a"",""retainedGeneration"":11}",conflict,null,null,"[{""assignmentId"":""group-a"",""revision"":3,""authoringKind"":""profile"",""selectorKind"":""group"",""selectorId"":""alpha"",""selectorRevision"":40,""groupPriority"":20},{""assignmentId"":""group-b"",""revision"":8,""authoringKind"":""profile"",""selectorKind"":""group"",""selectorId"":""beta"",""selectorRevision"":52,""groupPriority"":20}]",null,11,[],null
device-tombstone,pppc/address-book,"[{""id"":""group-eng-pppc"",""revision"":6,""selector"":""group"",""selectorId"":""engineering"",""selectorRevision"":31,""authoring"":""profile"",""desired"":""present"",""priority"":20,""value"":""allow""},{""id"":""device-a-pppc"",""revision"":9,""selector"":""device"",""selectorId"":""device-a"",""selectorRevision"":null,""authoring"":""profile"",""desired"":""absent""}]","{""device"":""a"",""profileRoute"":""declarative"",""effectiveRoute"":""imperative""}",selected,"""absent""",null,"[{""assignmentId"":""device-a-pppc"",""revision"":9,""authoringKind"":""profile"",""selectorKind"":""device"",""selectorId"":""device-a"",""selectorRevision"":null,""groupPriority"":null}]","""declarative""",null,[],null
tombstone-retracted,pppc/address-book,"[{""id"":""group-eng-pppc"",""revision"":6,""selector"":""group"",""selectorId"":""engineering"",""selectorRevision"":31,""authoring"":""profile"",""desired"":""present"",""priority"":20,""value"":""allow""}]","{""device"":""a"",""profileRoute"":""declarative""}",selected,"""present""","""allow""","[{""assignmentId"":""group-eng-pppc"",""revision"":6,""authoringKind"":""profile"",""selectorKind"":""group"",""selectorId"":""engineering"",""selectorRevision"":31,""groupPriority"":20}]","""declarative""",null,[],null
native-device-over-profile-group,restrictions/allowCamera,"[{""id"":""group-profile"",""revision"":10,""selector"":""group"",""selectorId"":""engineering"",""selectorRevision"":31,""authoring"":""profile"",""desired"":""present"",""priority"":20,""value"":true},{""id"":""device-native"",""revision"":12,""selector"":""device"",""selectorId"":""device-a"",""selectorRevision"":null,""authoring"":""native-declaration"",""desired"":""present"",""value"":false}]","{""device"":""a""}",selected,"""present""",false,"[{""assignmentId"":""device-native"",""revision"":12,""authoringKind"":""native-declaration"",""selectorKind"":""device"",""selectorId"":""device-a"",""selectorRevision"":null,""groupPriority"":null}]",null,null,[],null
same-source-declarative,restrictions/allowCamera,"[{""id"":""group-profile-route"",""revision"":11,""selector"":""group"",""selectorId"":""engineering"",""selectorRevision"":31,""authoring"":""profile"",""desired"":""present"",""priority"":20,""value"":false}]","{""device"":""eligible"",""profileRoute"":""declarative""}",selected,"""present""",false,"[{""assignmentId"":""group-profile-route"",""revision"":11,""authoringKind"":""profile"",""selectorKind"":""group"",""selectorId"":""engineering"",""selectorRevision"":31,""groupPriority"":20}]","""declarative""",null,[],null
same-source-imperative,restrictions/allowCamera,"[{""id"":""group-profile-route"",""revision"":11,""selector"":""group"",""selectorId"":""engineering"",""selectorRevision"":31,""authoring"":""profile"",""desired"":""present"",""priority"":20,""value"":false}]","{""device"":""below-floor"",""profileRoute"":""imperative""}",selected,"""present""",false,"[{""assignmentId"":""group-profile-route"",""revision"":11,""authoringKind"":""profile"",""selectorKind"":""group"",""selectorId"":""engineering"",""selectorRevision"":31,""groupPriority"":20}]","""imperative""",null,[],null
reserved-wrapper,route-wrapper,"[{""id"":""operator-native"",""revision"":1,""selector"":""device"",""selectorId"":""device-a"",""selectorRevision"":null,""authoring"":""native-declaration"",""desired"":""present"",""value"":{},""identifier"":""com.brewmdm.profile.fake""}]","{""device"":""a""}",rejected-reserved-identity,null,null,"[{""assignmentId"":""operator-native"",""revision"":1,""authoringKind"":""native-declaration"",""selectorKind"":""device"",""selectorId"":""device-a"",""selectorRevision"":null,""groupPriority"":null}]",null,null,[],null
two-device-claims,restrictions/allowCamera,"[{""id"":""device-profile"",""revision"":14,""selector"":""device"",""selectorId"":""device-a"",""selectorRevision"":null,""authoring"":""profile"",""desired"":""present"",""value"":true},{""id"":""device-native-2"",""revision"":15,""selector"":""device"",""selectorId"":""device-a"",""selectorRevision"":null,""authoring"":""native-declaration"",""desired"":""present"",""value"":false}]","{""device"":""a"",""retainedGeneration"":9}",conflict,null,null,"[{""assignmentId"":""device-native-2"",""revision"":15,""authoringKind"":""native-declaration"",""selectorKind"":""device"",""selectorId"":""device-a"",""selectorRevision"":null,""groupPriority"":null},{""assignmentId"":""device-profile"",""revision"":14,""authoringKind"":""profile"",""selectorKind"":""device"",""selectorId"":""device-a"",""selectorRevision"":null,""groupPriority"":null}]",null,9,[],null
profile-to-native-handoff,restrictions/allowCamera,"[{""id"":""group-old-profile"",""revision"":20,""selector"":""group"",""selectorId"":""engineering"",""selectorRevision"":31,""authoring"":""profile"",""desired"":""present"",""priority"":20,""value"":true},{""id"":""device-new-native"",""revision"":21,""selector"":""device"",""selectorId"":""device-a"",""selectorRevision"":null,""authoring"":""native-declaration"",""desired"":""present"",""value"":false}]","{""device"":""a"",""priorEffective"":{""kind"":""profile"",""route"":""declarative"",""generation"":12,""configuration"":""route-config"",""activation"":""route-activation""}}",selected,"""present""",false,"[{""assignmentId"":""device-new-native"",""revision"":21,""authoringKind"":""native-declaration"",""selectorKind"":""device"",""selectorId"":""device-a"",""selectorRevision"":null,""groupPriority"":null}]",null,null,"[""withdraw:profile-route-activation"",""evidence:activation-unreferenced"",""withdraw:profile-route-configuration"",""evidence:profile-route-absent"",""publish:native-configuration"",""publish:native-activation"",""evidence:native-active-valid""]","{""beforeLoserAbsence"":{""effective"":""predecessor"",""successorPublished"":false,""retry"":""withdrawal""},""afterLoserAbsence"":{""effective"":""absent"",""state"":""successor-apply-failed"",""rollback"":false,""retry"":""successor""}}"
native-to-profile-handoff,restrictions/allowCamera,"[{""id"":""group-old-native"",""revision"":30,""selector"":""group"",""selectorId"":""engineering"",""selectorRevision"":31,""authoring"":""native-declaration"",""desired"":""present"",""priority"":20,""value"":true},{""id"":""device-new-profile"",""revision"":31,""selector"":""device"",""selectorId"":""device-a"",""selectorRevision"":null,""authoring"":""profile"",""desired"":""present"",""value"":false}]","{""device"":""a"",""profileRoute"":""imperative"",""priorEffective"":{""kind"":""native-declaration"",""generation"":15,""configuration"":""native-config"",""activation"":""native-activation""}}",selected,"""present""",false,"[{""assignmentId"":""device-new-profile"",""revision"":31,""authoringKind"":""profile"",""selectorKind"":""device"",""selectorId"":""device-a"",""selectorRevision"":null,""groupPriority"":null}]","""imperative""",null,"[""withdraw:native-activation"",""evidence:activation-unreferenced"",""withdraw:native-configuration"",""evidence:native-absent"",""apply:imperative-profile"",""evidence:profile-present""]","{""beforeLoserAbsence"":{""effective"":""predecessor"",""successorPublished"":false,""retry"":""withdrawal""},""afterLoserAbsence"":{""effective"":""absent"",""state"":""successor-apply-failed"",""rollback"":false,""retry"":""successor""}}"
```

## Current-source constraints

- Device selection before group selection, descending explicit group priority, and fail-closed equal top priorities already exist for effective policy (`internal/policy/effective.go:187-243`). The policy explainer copies source onto each flattened entry (`internal/policy/effective_explainer.go:23-45,135-156,243-273`). These are behavioral precedents, not proof that profile layering is implemented.
- Group memberships are append-only facts keyed by `(group_id, revision, endpoint_id)` (`db/schema/000000000082_device_groups.sql:14-38`), and current policy joins membership on the selected `group_revision` (`internal/policy/effective.go:197-237`). The explanation therefore records that exact selector revision rather than resolving the group's mutable current projection later.
- Profile routing is selected from locked target, DDM, capability, product-floor, and host-readiness inputs (`internal/mdm/profiles/routing.go:13-84`). Exact replay is currently a no-op only when both profile and route match; a changed route advances generation (`internal/mdm/profiles/intent_postgres.go:43-79`).
- The assignment schema already separates desired/effective profile, desired/effective route, generation, transition, and desired presence (`db/schema/000000000909_mdm_profile_routing_and_pppc_editor.sql:24-54`). The explanation must preserve those distinctions.
- Generic declaration mutation cannot own the legacy profile type, route identifier namespace, or references to route configurations; only the profile service creates the legacy configuration and paired activation (`internal/mdm/declarative/save.go:112-176,202-203,559-568`).
