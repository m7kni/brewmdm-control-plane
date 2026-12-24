---
description: Find client addresses and device IDs in access logs, set their retention and understand what ends when you revoke an agent credential.
kind: reference
reader: operator
---

# Privacy for operators

## What the access log records

At the default log level, the control plane sends a `brewmdm.http.request.completed` event
for each completed HTTP request. It includes a request ID, method, response status and duration.
It can also include the route pattern and the reason a request failed.

Two fields can identify a person or a device when combined with other records.

| Field | What it can tell you |
| --- | --- |
| `network.peer.address` | The IP address seen by the server. A trusted proxy can supply the original client address. Otherwise you may see the proxy's own address. If the peer is a host name, look for `network.peer.name`. |
| `brewmdm.authenticated.device.id` | The device ID when the handler has verified the device and recorded its identity. You can use it to connect requests from the same device even after its address changes. |

Other diagnostic records can identify a device too. For example, a push attempt can include
an MDM enrolment ID. Restrict who can search or export logs. Remove addresses and identifiers
before sharing an extract outside your organisation.

## How long the records stay

BrewMDM sends these events through OpenTelemetry. **Your log store sets the retention period.**
BrewMDM keeps no access log archive of its own and sets no number of days for exported logs.

Follow the logs from the [control plane](monitoring.md) through your collector to each
destination. Check and change the retention period on the dataset that receives the logs.
Check any archives and reverse proxy logs separately. The console's
[retention policy](retention-policy.md) covers database records, including diagnostic
logs uploaded by devices. Changing it has no effect on these HTTP access logs.

To stop sending these routine access events, set `BREWMDM_LOG_LEVEL` to `warn` or `error` and
restart the server. This also suppresses other informational logs. It leaves existing copies
in the log store.

## What happens when you revoke an agent credential

In **Settings > All settings > API tokens and agent credentials**, revoke the [agent credential](agent-credentials.md).
It stops working immediately. A mirror materialiser credential it issued also stops working
immediately, even if its expiry time is still hours away. A materialiser credential normally
lasts up to 24 hours and cannot outlive the issuing credential. It also stops working
if the Owner who issued the agent credential is disabled or loses the Owner role.

A mirror credential issued from a browser session or by another agent credential stays
independent. Check the issuance and rotation events for any separate API tokens or agent
credentials. Revoke those individually if you want them to stop too.

Revocation leaves previous log entries and audit records in place.
