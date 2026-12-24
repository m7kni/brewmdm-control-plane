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

The daemon does not execute caller-supplied or per-node dependency arguments. It does not automatically uninstall packages, and a later contained operation does not clear a prior breach or unknown-containment state. Breach and unknown containment are sticky. Owner remediation or acknowledgement is a separate future contract.

## Compliance presentation

The Owner UI presents the Homebrew compliance read-back for an enrolled device. Its contract is deliberately privacy-minimal: closed compliance status, first and latest violation times, latest execution identity, and latest closed operation outcome. It does not expose package references, policy contents, or inventory through this read-back.

Open **Activity > Operations** to start a **New operation** or cancel an
eligible operation. Under **Recorded operations**, open the operation to check
its state, disposition and output summary. The console does not show raw
output. Check the device's compliance status separately to see whether the
operation stayed within its policy. The
[operator guide](local-control-plane.md#5-run-and-observe-a-remote-homebrew-operation)
has the safe crosswalk between those views.

`non-compliant` is sticky after a containment breach or unknown containment. `not-evaluated` does not assert that a device is compliant. A contained result does not self-clear either condition.

## Threat model boundary

The server treats the device session as a locator and re-establishes Owner authority before returning compliance data. The UI uses the existing paired session and CSRF proof; it makes no authorization decision and records no compliance values in telemetry.

Compliance evidence is not a package inventory channel. Operators who need Homebrew facts use the separate Owner inventory read-back, which has its own authorization and privacy contract.
