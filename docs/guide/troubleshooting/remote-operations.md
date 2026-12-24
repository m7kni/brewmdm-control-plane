---
kind: guide
reader: operator
---

# Remote operations

## A script has a receipt but no result

Check the Mac's **Activity** tab for **Script readiness** and **Waiting for someone
to sign in**. Compare the revision and expiry on the receipt with the current script.
A request withdrawn before the Mac starts can leave no run in the list. See
[queue a script and check the result](../../device-administration.md#queue-a-script-and-check-the-result)
before repeating it.

## A target stays `running`, or the device stops taking new work

Read the [individual target state](../../local-control-plane.md#read-the-owner-operation-state), not just the operation's aggregate state. The operation response alone cannot distinguish active work from an endpoint waiting to deliver a retained report or waiting for a result receipt. Do not start a duplicate or run Homebrew by hand. If the authenticated reporting path is broken, restore it so the agent can finish reporting without launching the operation again.

A pending containment report can block further changes on the device. See [containment and retry guidance](../../local-control-plane.md#containment-latch-retries-and-evidence). Do not clear or share the journal to make the queue move.

## An offer failed, or cancellation conflicts

For `attempts-exhausted`, investigate delivery before starting a replacement. For `policy-changed` or `policy-unavailable` with no output manifest, check policy or authority first: that outcome is a prelaunch failure, not a failed Homebrew command. For a cancellation conflict, read the target again rather than sending a different cancellation request. The [operation-state reference](../../local-control-plane.md#read-the-owner-operation-state) explains when cancellation or replay is valid.

## Output looks incomplete

The [output manifest and summary](../../local-control-plane.md#interpret-captured-output-safely) describe capture and diagnostic categories, not a transcript or proof of success. Check the terminal disposition and the separate inventory and compliance observations before deciding whether more work is needed.
