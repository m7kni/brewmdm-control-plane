# Troubleshooting by symptom

Start with what you can observe. Use the symptom to choose the next check, not to declare a cause.

| You see | Where to look |
| --- | --- |
| The server exits, a feature is missing, or a health probe fails | [Server start and health](server-start-and-health.md) |
| A log contains a client address or device ID, or you need to limit access after a revocation | [Privacy for operators](../../operator-privacy.md) |
| The API reference is missing, a call returns a bare 400 or 401, or the console ends a session | [Access and API calls](access-and-api-calls.md) |
| A Linux machine has not enrolled or its inventory is missing | [Check Linux enrolment and reporting](devices-and-enrolment.md#a-linux-machine-has-not-reported) |
| A Mac was approved but is not enrolled, or inventory is missing | [Devices and enrolment](devices-and-enrolment.md) |
| Apple accepted the push but an MDM command is still waiting | [Read push and command evidence separately](devices-and-enrolment.md#an-apple-mdm-command-is-still-waiting) |
| An operation stays running, or one device stops taking new work | [Remote operations](remote-operations.md) |
| Maintenance is overdue, or a worker keeps failing | [Background work and maintenance](background-work.md) |
| The server refuses a declaration, or the device reports a problem with it | [Declarations](declarations.md) |

Record the deployed revision, symptom, bounded states and timestamps. Keep credentials, enrolment
data, raw requests, journal contents and raw endpoint output out of shared incident notes. Use the
supported read surfaces rather than editing database rows to clear a symptom.
