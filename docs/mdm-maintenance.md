---
kind: explanation
reader: operator
---

# MDM maintenance

With MDM enabled, the server runs a maintenance pass at startup and normally
once a minute. If a pass fails, the server logs the failure and retries.
Repeated failures can stretch the interval to five minutes. Check the
[maintenance and worker signals](guide/troubleshooting/background-work.md)
if the console responds but work stops advancing.

## What expires

- A command normally expires after seven days. Maintenance parks overdue
  queued and in-flight commands and records an alarm. The command and its
  history remain available. Check the device before repeating the action.
  Expiry alone cannot tell you whether the device acted.
- When Apple reports that a push token is dead, BrewMDM checks for
  inactivity after seven days without authenticated MDM contact. A dead
  token alone does not unenrol the device.
- The server raises a push certificate alarm at 60, 30, 14 and 7 days
  before expiry and once expired. A repeated pass within the same window
  does not repeat the alarm for that expiry. Subscribe to
  `mdm.credential.expiring` in **Settings > Notifications**. See the
  [renewal calendar](guide/self-hosting/renewal-calendar.md) for the
  other credentials to monitor.

## APNs dispatch

A new command or a token update schedules a wake through Apple Push
Notification service (APNs). The server can combine wakes for the same
enrolment. Check command history for the device's reply.

Eight workers poll every second. Each can process up to 100 wakes per
pass. A worker claims a wake for one minute and allows up to 20 seconds
for the call to Apple. The server keeps retry times in PostgreSQL, so a
restart preserves the schedule. A restart can repeat a wake Apple accepted.

If wakes stall, check the [push certificate](mdm-push-onboarding.md) and
the enrolment's push topic. A topic mismatch stops the send and records a routing incident.
