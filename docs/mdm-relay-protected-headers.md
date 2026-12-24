---
kind: explanation
reader: operator
---

# Relay authentication headers

Apple's `com.apple.configuration.network.relay` declaration can carry an
authentication header inline on the device wire, under
`Relays[].AdditionalHTTPHeaderFields` (Apple's example sets `Authorization`).
The control plane keeps that value out of every ordinary read.

## Ordinary relay settings and authentication

| Route | Use it for | What is stored |
| --- | --- | --- |
| Identity-asset reference | A client certificate identity the relay presents (the supported Apple alternative). Name a `com.apple.asset.credential.*` declaration. | The asset, served through the authenticated asset read. |
| Protected authentication header | A header the relay needs on every request, such as `Authorization` or `Proxy-Authorization`. Supply it as `protectedValues` beside the payload. | A sealed row; the revision payload holds only a server-made reference, which no read shows. |
| Ordinary header | A header with no secret, such as a trace tag. Put it in the payload. | The payload, readable as written. |

A credential-named header in the payload itself (for example `Authorization`)
is still refused, and so is a credential in any other described or free-form
member. That refusal is the guard for ordinary fields; the protected route is
the one admitted alternative.

Ordinary relay settings are configuration data, not credential storage. A
standard revision diff can flag that the relay list changed without showing
which setting, protected header or identity-asset reference changed. The
configuration's dependency list can identify a referenced identity asset
without showing its contents. Protected header values are stored separately,
not authored as asset references.

## Authoring

`POST /api/v1/mdm/declarations` takes an optional `protectedValues` array for
`com.apple.configuration.network.relay` only. The payload holds neither the
header nor any reference to it. Each entry is exactly one of:

| Entry | Meaning |
| --- | --- |
| `{"relayIndex": 0, "header": "Authorization", "value": "..."}` | Add the header, or replace its stored value. |
| `{"relayIndex": 0, "header": "Authorization", "keep": true}` | Keep the stored value in the new revision. |
| `{"relayIndex": 0, "header": "Authorization", "remove": true}` | Remove the stored header. |

`relayIndex` is the position in `Relays`. Header names ignore case and may not
repeat within a relay, kept ones included. Hop-by-hop and message framing names
(`Connection`, `Host`, `Content-Length`, `Transfer-Encoding`, `Upgrade` and the
like) are refused. A value is printable ASCII with no space at either end. The
number of entries and both lengths are bounded by the
`declarationProtectedValueItems`, `declarationProtectedHeaderUtf8Bytes` and
`declarationProtectedValueUtf8Bytes` limits in `api/admin-api-limits.v1.json`.
The existing total save body limit includes `protectedValues`. The field
maxima do not guarantee that all entries fit in one request.

- **Assign and fetch.** The value is sealed under instance DEK custody, under its
  own AAD purpose, and bound to its row, its declaration, its relay index and its
  header name. The server checks the current issued signer, authentication
  generation and exact eligible revision together before opening the value.
  It releases the complete declaration only after that transaction commits.
  Reference text is never sent to a device.
- **Revise.** Every protected header of the stored revision needs an entry. A save
  that passes over one is refused with cause `protected-header-decision-required`
  and the header's key path in `parameter`, so an ordinary edit never drops a
  credential without saying so.
- **Rotate.** Supply the value again, on the same payload if nothing else changed.
  Each supplied value gets a new reference, so the server token changes and
  devices refetch.
- **Move.** A kept value stays with its relay. When that relay's `HTTP2RelayURL` or
  `HTTP3RelayURL` is not the stored one, which includes a relay inserted before it,
  the save is refused with cause `protected-header-value-required`: supply the value
  at its new place and remove the old entry.
- **Remove.** Removing a header can return to a payload the declaration held
  before. That revision is selected again instead of answering 409 as any other
  duplicate revision does.
- **Withdraw.** Unassigning works as for any declaration. Sealed rows follow the
  declaration's revisions and are not deleted: the revision history is
  append-only.

A client never sends a reference. Reference text anywhere in a supplied payload,
however JSON spells it, is refused.

Only an Owner, or an Owner's agent credential, can assign a protected relay.
Saving or keeping a protected value also assigns that revision to the retained
and new targets, so it needs the same Owner authority. Ordinary declaration
operations keep their existing grants.

## When a value cannot be opened

The log names the declaration and says whether the failure is permanent.

| Failure | The device is answered |
| --- | --- |
| The sealed row is missing, or does not authenticate where its reference stands | 404, as for any withheld declaration, so its other declarations are not held up. Supply the value again to repair it. |
| Custody is not configured, or the envelope does not open | 503: the device retries and keeps what it has. Repair the server. |
| A database fault | 503, retried. |

## What never carries the value

Reads, diffs, the stored revision, exports, the audit trail (which records only
the revision's digest and token) and logs. The sealed row is the only place
it rests. The idempotency receipt stores only an opaque fingerprint. An exact
value-bearing replay needs instance custody, just like the initial save.
The caller's idempotency key identifies the receipt; it cannot open or
verify a protected value on its own.
