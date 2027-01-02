---
kind: explanation
reader: operator
---

# Homebrew policy enforcement

## Product guarantee

BrewMDM policy is enforced at operation boundaries with detection of divergence. The daemon performs a predicted precheck of the typed dependency closure before a fixed supported Homebrew operation, then re-collects actual state, computes the actual post-operation diff, and evaluates every actual change.

This is not a claim that a denied package cannot install. A prediction can be unavailable or ambiguous, state can change before execution, and an attempted operation can diverge from its prediction. Those cases fail closed for the operation or become recorded containment evidence as appropriate.

To stop an installed binary from running, rather than a package operation, use Apple's
[binary allow and deny rules](mdm-app-settings-binaries.md).

The daemon does not execute caller-supplied or per-node dependency arguments. It does not automatically uninstall packages, and a later contained operation does not clear a prior breach or unknown-containment state. Breach and unknown containment stay active until an Owner or Admin records a clearance.

## Compliance presentation

The Owner UI presents the Homebrew compliance read-back for an enrolled device. Its contract is deliberately privacy-minimal: closed compliance status, first and latest violation times, latest execution identity, and latest closed operation outcome. It does not expose package references, policy contents, or inventory through this read-back.

Open **Activity > Operations** to start a **New operation** or cancel an
eligible operation. Under **Recorded operations**, open the operation to check
its state, disposition and output summary. The console does not show raw
output. Check the device's compliance status separately to see whether the
operation stayed within its policy. The
[operator guide](local-control-plane.md#5-run-and-observe-a-remote-homebrew-operation)
has the safe crosswalk between those views.

`non-compliant` stays active after a containment breach or unknown containment. A later clean run is evidence for a clearance. The breach stays active until an administrator reviews it.

### Review and clear a breach

1. Open the device and choose **Compliance**, then **Review breach**.
2. Check the execution, the unexpected changes and the latest inventory
   collected after the breach. The review marks package presence as unknown
   until that inventory arrives. It also previews which smart groups the
   device would join or leave when membership is evaluated against the new
   status. If a directory snapshot is unavailable, the review names the groups
   whose membership it cannot predict. You can still clear the breach.
3. Enter a reason and choose **Clear reviewed breach**. If another breach or
   unknown result arrived during review, the console opens the latest run for
   review again and asks for a new reason.

The device becomes **Compliant** when a later successful, fully contained
run was recorded. Otherwise it becomes **Not evaluated** until a qualifying
clean run arrives. A later breach or unknown result makes it **Non-compliant**
again. The cleared run stays in Homebrew run history with the administrator,
time and reason. The audit log links to the execution recorded by that
clearance.

Clearing a breach changes the Homebrew compliance status used by fleet views,
reports and targeting. It sends no command to the device.

## Threat model boundary

The server rechecks fleet read authority for the target device. Review and clearance require an active Owner or Admin browser session. The browser uses paired session and CSRF proof. Telemetry excludes run evidence and clearance reasons.

Compliance evidence is not a package inventory channel. Operators who need Homebrew facts use the separate Owner inventory read-back, which has its own authorization and privacy contract.
