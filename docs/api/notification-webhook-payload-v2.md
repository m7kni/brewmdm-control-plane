---
kind: reference
reader: integrator
---

# Notification webhook payload v2

This is the pinned public payload contract for generic notification webhooks.
Version 2 replaces version 1, which carried only the event type and the record
identity; no sink sends version 1.

## Body

The JSON object has these fields:

```json
{
  "schemaVersion": 2,
  "eventType": "mdm.command.completed",
  "eventRecordId": "UUID",
  "occurredAt": "2026-11-29T01:02:03.456Z",
  "subject": {"kind": "operation", "id": "UUID"},
  "related": {"kind": "enrolment", "id": "UUID"},
  "consoleUrl": "https://console.example/settings/notifications?recordId=UUID"
}
```

- `schemaVersion` is the integer `2`.
- `eventType` is a closed notification catalogue identifier, or
  `notification.test` for a test delivery. The list a console user can
  subscribe to is `GET /api/v1/notifications/events`.
- `eventRecordId` is the UUID of the event record for an event. A retried
  delivery of the same change carries the same identity, so a receiver can
  use it to drop duplicates.
- `occurredAt` is when the change happened, or when a test message was
  generated, in RFC 3339 UTC.
- `subject` is what the event is about and `related` is the other identity
  it involves. Each is `null` or an object with a `kind` of `device`,
  `enrolment`, `operation` or `group` and a UUID `id`.
- `consoleUrl` opens the event record in the console for an event.

A test delivery uses `notification.test`, a synthetic UUID in `eventRecordId`,
and a `consoleUrl` with `testId` instead of `recordId`. Its `subject` and
`related` are `null`. The test is not saved as an event record, so its UUID
cannot be read through the event record route.

Software catalogue events and migration wave events add `facts`, an object of
short text labels and values, such as a wave's name and its device counts. Treat
it as text for people: the labels can change.

Payloads never contain a destination URL, signing material, ciphertext, secret
value or captured command output.

## Events for automation

| `eventType` | When | `subject` | `related` |
| --- | --- | --- | --- |
| `operation.completed` | A Homebrew operation reached a succeeded terminal state on a device | `operation`: the operation | `device`: the device it ran on |
| `operation.failed` | A Homebrew operation failed on a device | `operation`: the operation | `device`: the device it ran on |
| `mdm.command.completed` | A device acknowledged an MDM command | `operation`: the command's `CommandUUID` | `enrolment`: the MDM enrolment it ran on |
| `mdm.command.failed` | A device answered an MDM command with `Error` or `CommandFormatError` | `operation`: the command's `CommandUUID` | `enrolment`: the MDM enrolment it ran on |
| `group.member-joined` | A device became a member of a device group | `device`: the device | `group`: the group |
| `group.member-left` | A device stopped being a member of a device group | `device`: the device | `group`: the group |
| `inventory.changed` | A new inventory observation changed what the control plane records for a device | `device`: the device | `null` |
| `endpoint.unenrolled` | An MDM enrolment was retired | `enrolment`: the retired enrolment | `null` |
| `mdm.migration-wave.devices-failed` | One or more devices in an open migration wave turned to failed | `null` | `null` |
| `mdm.migration-wave.finished` | An open migration wave has no waiting device left | `null` | `null` |

A `NotNow` answer is not an MDM command outcome; the command is retried and
publishes when it reaches `Acknowledged` or an error. An MDM command whose
`CommandUUID` is not a UUID names its enrolment as the `subject` and has no
`related`. Other catalogue events carry the same fields; their `subject` is
`null` where the source record names no device, enrolment, operation or group.

## Reading the event record

`GET /api/v1/notifications/event-records/{recordId}` returns what one event is
about: `id`, `eventType`, `occurredAt`, `subject`, `related` and
`consoleUrl`, the same values the webhook carried. It needs the
`notifications.manage` capability, the capability every notification read
uses. An agent credential (an API token with the agent operations scope issued
by an Owner or Admin) presents it as `Authorization: Bearer <token>`; a console session
uses the usual Owner headers. A credential without the capability gets `403`,
an unknown record `400`, and a missing or invalid credential `401`. The route
takes no query string and no body.

## Request authentication

Every request has `Content-Type: application/json`, `X-BrewMDM-Timestamp` in
RFC 3339 UTC, and `X-BrewMDM-Signature`, lowercase hex HMAC-SHA-256 with the
sink's signing key over `timestamp + "\n" + body`. The signature covers every
field of the version 2 body. Receivers must reject invalid signatures and any
timestamp more than five minutes before or after their UTC clock. Redirects are
refused by the sender.

## Retries and pausing

A failed delivery is retried with a delay that doubles after each attempt up to
a cap, for a bounded number of attempts. A sink whose deliveries keep failing
for a sustained span is paused: it receives nothing, and each event it misses
leaves a drop receipt. Settings, Notifications shows the paused state and the
number of events skipped, and a user holding `notifications.manage` resumes the sink there
(`POST /api/v1/notifications/sinks/{sinkId}/resume`). Skipped events are not
replayed.

Deliveries are also bounded per minute across every sink. Routine events
(operation and MDM command outcomes, inventory, group and enrolment changes)
share one allowance. Alarms have a reserve above it, and emergency access and
sensitive reveal burst events a further reserve above that, so routine volume
never uses up the allowance of an alarm or a security event. An event over its
allowance leaves a drop receipt and is not replayed.

Every bound (attempts, delays, failed deliveries and span before a pause,
deliveries per minute) lives in `internal/outbox/notification-limits.v1.json`, not in an
environment variable.
