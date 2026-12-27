---
kind: explanation
reader: operator
---

# Offline does not mean unmanaged, or up to date

When a device cannot reach your server, it keeps what it already has. The server
keeps what it last heard. Neither learns anything new until they talk again.

## On the Mac with the BrewMDM agent

The agent stores the last policy it verified and evaluates against that stored
copy while the server is out of reach. A new or changed policy does not arrive
until the Mac can fetch and verify it.

A Mac that has no stored policy stays refused for Homebrew operations while the
server is unreachable. A missing or damaged store, or a policy that fails
verification, is also refused. Only a current answer from the server that no
policy is assigned opens such a Mac. Cask installation stays refused in every
case.

## On devices managed with Apple MDM

A profile or declaration already on the device stays there. A queued command
waits for the device until it expires, so an expired command was never a
result. A push notification only asks the device to contact the server. It is
not proof that the device did.

## When a Mac checks in again

For a Homebrew operation, each Mac asks for its own work. An offline Mac can
still receive a queued operation when it returns if the target has not expired
and the policy and device still permit it. Other Macs can finish first.

Open **Activity > Operations**, select the original operation and use
**Search device IDs** to find the Mac. Check **Target outcomes**. A queued
target is waiting for an offer. An expired target will not run on the next
check-in. Check the [target state](../local-control-plane.md#read-the-owner-operation-state)
before sending another operation.

A **Run now** request for a script has a 24-hour window. The Mac still needs
a compatible agent and the server checks the requester's permission when the
Mac fetches its work. A signed-in user script can wait for someone to sign in.
An assignment keeps waiting after a one-off request would have expired.
For a scheduled one-off run, the window starts at the chosen start time. See
[schedule a one-off script run](../device-administration.md#schedule-a-one-off-script-run).

Check the [script receipt and run history](../device-administration.md#queue-a-script-and-check-the-result)
before you request another run. The Mac may have started the first one
without reporting its result yet.

## In the console

**Last seen** is recorded contact, not a live connection, and agent contact and
Apple MDM contact are separate. Treat inventory as last known until the device
reports it again.

Compliance shows age rather than guessing:

- a rule whose newest report is older than
  `compliance.evidenceMaximumAgeSeconds` (24 hours by default) is stale, which
  is unknown and not a failure;
- a device not seen for longer than `compliance.offlineDeadlineSeconds` (seven
  days by default) is non-compliant, whatever its last reports said.

Both are settings you can change. See
[a device appears offline](../guide/troubleshooting/devices-and-enrolment.md#a-device-appears-offline)
when you need to work out why.
