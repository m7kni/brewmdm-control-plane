---
kind: explanation
reader: operator
---

# Data flow

Each flow has its own authority. A policy download is not proof of application,
a push is not proof of MDM contact, and an operation receipt is not an
inventory snapshot.

## Owner action to audit record

Browser policy activation is one example of an audited mutation. The HTTP
handler checks browser authority and the domain service owns the write
transaction. The audit appender uses that same transaction to record the
change and queue a wake-up. If the transaction rolls back, neither the change
nor its audit evidence survives.

![Owner action to audit record. The console sends the activation to the policy HTTP handler, which checks the browser session and CSRF token and passes a validated request to the policy service. The policy service writes the activation in a transaction and asks the audit appender to use the same transaction. The appender writes the audit record and the outbox intent to PostgreSQL. The policy service then commits and returns an activation receipt to the handler, which responds to the console.](../../assets/diagrams/policy-activation.svg)

## Policy to endpoint

`internal/policy` selects and signs effective policy for the authenticated
endpoint. The endpoint fetches it over the agent API. Delivery records what
was presented, not what the endpoint ran. Containment reports and inventory
snapshots arrive separately under endpoint authority and inform different
read-back surfaces.

![Policy to endpoint. An accepted policy baseline becomes a device-bound policy, which the endpoint fetches after authenticating. The endpoint then sends a containment report and an inventory snapshot separately. The report gives a containment verdict and the snapshot gives an inventory read-back. The console shows both.](../../assets/diagrams/policy-to-endpoint.svg)

See [Homebrew policy enforcement](../../homebrew-policy-enforcement.md) for
prediction and read-back.

## Operation lifecycle

`internal/command` owns the durable state of each immutable operation target.
`internal/transport` hands off offers but does not decide which transitions
are valid. The diagram shows the successful path and examples of what makes
the start boundary matter; `internal/command/state.go` owns the full table.

![Operation lifecycle. A target starts as queued and becomes offered, then acknowledged. An offered target returns to queued if its lease is returned before the start. An acknowledged target becomes running when the start is admitted, or cancelled if it is cancelled before the start. A running target ends as succeeded when the result is accepted, or failed when a failure is recorded.](../../assets/diagrams/operation-lifecycle.svg)

After a process may have started, the server cannot mark the target cancelled
or expired. An acknowledgement is a receipt for an offer, not evidence of
execution.

## Apple MDM exchange

Apple push wakes the device; it does not carry the command. The device
connects to the MDM handler, which checks its identity and processes any result
before returning the next command, if there is one. Result-specific
projections, such as device information, follow the authenticated result,
not the push response.

![Apple MDM exchange. After a command is queued and a wake is requested, the push dispatcher asks the Apple push service to wake the device, and the push reaches the device. Then, while the device exchanges commands, it sends a signed idle status or command result to the MDM connect handler. The handler asks the MDM queue to verify the enrolment, record the result and select the next command. The queue returns the next command or no work, and the handler answers the device with the command or an empty response.](../../assets/diagrams/mdm-exchange.svg)

`internal/mdm/checkin` handles the separate check-in exchange;
`internal/mdm/command` and `internal/mdm/push` own the command and push paths.
Inactivity is based on missing authenticated MDM contact, not on a push refusal
as proof of unenrolment.

## Outbox and notifications

`internal/outbox` leases due work from committed delivery intents. The lease
lets a later attempt reclaim work and prevents the old attempt from marking
that claim complete. `internal/delivery` dispatches by topic; an audit wake-up
is not the same thing as either an audit record or a delivered notification.
Notification fan-out can enqueue more intents, one per selected delivery.

![Outbox and notifications. A domain transaction writes its delivery intent to the outbox in the same commit. The drainer claims work with a lease and hands it to the dispatcher, which selects by topic. A fan-out intent selects the notification deliveries and enqueues one delivery intent for each back in the outbox. A delivery intent attempts the notification send.](../../assets/diagrams/outbox-notifications.svg)

The diagram shows the notification branch; the dispatcher owns the full topic
set. See [Notification webhook payload v2](../../api/notification-webhook-payload-v2.md)
for the payload and request-authentication contract.
