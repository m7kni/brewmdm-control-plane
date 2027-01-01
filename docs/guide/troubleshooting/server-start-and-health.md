---
kind: guide
reader: operator
---

# Server start and health

## The process exits just after start

Start with the process's exit status and startup log. A process that rejects its configuration stops before opening the database or starting HTTP and workers. Configuration refusal telemetry uses a separate bootstrap identity and delivery is best effort. An empty dashboard does not rule out a refusal. See [startup observations](../../monitoring.md#refused-configuration-and-startup-observations) for the signals and the [configuration reference](../../operator-guide.md#configuration-reference) for the accepted inputs.

## The process starts, but a feature is missing

Read the mounted-surface summary before assuming the feature is down. It separates MDM, Automated Device Enrolment (ADE), declarative device management and asset-origin configuration. The ADE enrolment surface is separate from token setup. With MDM configured, an Owner or Admin can open **Devices > Add devices > Automated > Manage ADE token**. Confirm your identity when prompted. Download the public certificate for the Apple Business service, upload its `.p7m` token and check the service ID and Apple Account before activation. Renew on the same service.

## Startup stops during schema application

A schema checkpoint describes committed work, not every step the process attempted. For an unknown stored digest, broken chain or interrupted upgrade, start with the [migration interruption guidance](../../server-operations.md#migration-interruption-budgets). Do not reset a database that holds deployment or incident evidence.

If startup reports `access upgrade requires a newer server`, the schema digest may be unchanged.
Check the completion record for the [multiple-role upgrade](../self-hosting/upgrade-backup-restore.md#enable-multiple-role-assignments)
or the [Admin access expansion](../self-hosting/upgrade-backup-restore.md#expand-admin-access),
whichever you were applying.

## A probe fails or 5xx responses rise

If the process probe fails, check whether HTTP traffic reaches the process. If the process probe passes but the database probe reports `not-ready`, start with the database dependency. Aggregate readiness alone does not identify which dependency is failing. See [health probes](../../monitoring.md#health-probes) for the paths and starter thresholds.

Group 5xx responses by canonical route first to distinguish a single failing surface from a broad incident. Keep probe traffic separate from application traffic. See the [request signal](../../monitoring.md#request-signal) for the counter and starter alerts.
