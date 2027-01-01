---
kind: explanation
reader: operator
---

# MDM maintenance

With MDM enabled, the server runs a maintenance pass at startup and normally
once a minute. A shared failure, such as losing the database connection,
can stretch the interval to five minutes. Check the
[maintenance and worker signals](guide/troubleshooting/background-work.md)
if the console responds but work stops advancing.

## One device is waiting

Open the device record and choose **Configuration > Declarations**. Under
**Declarative device management**, a warning names the work the server will retry for that
enrolment. This can be a status subscription, app configuration, app
installation check or push reminder. Other devices keep their usual schedule.

After a failure the server tries again on the next pass. Repeated failures
space attempts two, four and then five passes apart. A large fleet can take
longer to revisit because the server processes some jobs a page at a time.
Refresh the record after the retry and check the device report or command
history to confirm delivery.

Only the node running scheduled work shows these retry warnings. Find it
in **Settings > System**. A restart or change of node clears the local
retry schedule and can bring the next attempt forward. A saved manifest
failure remains visible until the server can evaluate the manifest again.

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
  `mdm.credential.expiring` in **Settings > All settings > Notifications**. See the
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
