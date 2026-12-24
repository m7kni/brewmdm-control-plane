# Pre-authorised enrolment trust boundary

## What is served

The control plane serves one-use agent pre-authorisations when configured, and the macOS
agent consumes them. The grouped issuer can mint a batch of separate one-use authorisations. The
employee sign-in portal uses the same one-use service for its agent setup download where that offer
is available.

Both kinds of one-use authorisation are redeemed with the ordinary claim initiation, as a reusable
token with a limit of one. No response is signed. A portal authorisation places the Mac in no
group, and is refused at proof and at completion if the person who signed in is no longer active.

An earlier release also served signed prepare, reconciliation and Owner repair routes for one-use
authorisations. They are retired. See [Authorisations from the signed flow](#authorisations-from-the-signed-flow).

The grouped issuer can also mint reusable enrolment tokens
([#259](https://github.com/m7kni/brewmdm-control-plane/issues/259)). A token with more than one
use is meant for a deployment tool or a managed profile, so one value can set up many Macs without
anyone approving each one:

- It enrols up to its number of devices, one use per device key, and lasts up to a year. Both
  bounds come from the pinned device-authentication limits.
- A device redeems it with the ordinary claim initiation.
- The same key replays its live reservation. A use is spent only when the device proves possession
  of its key, so an abandoned attempt costs nothing. Concurrent proofs serialise on the token, so
  no more than its number of devices enrol.
- Each enrolled device lands in the token's group without displacing existing members and receives
  that group's normal configuration, including endpoint secrets targeted at the group, recorded
  against the token's minter. A one-use authorisation does the same, except one that automatic agent
  rollout sent to a Mac: its completion is refused if a secret targets the group.
- A revoked, expired or spent token is refused with the same opaque answer as any other failure,
  and the server records which of the three it was. Revoking a token stops new enrolments and leaves
  enrolled devices alone.
- The paired agent drops the token after any failure and falls back to the interactive claim.
  An exact retry of a committed proof or completion replays the stored
  result for the same key; nothing else recovers a lost response.

An exact completion retry returns the existing receipt without reissuing the session credential.
Policy trust bootstrap still requires the original enrolment session. A fresh ordinary session for
the same device key cannot use that entitlement.

## End of recovery

For a completed enrolment, the exact completion retry ends at the first authenticated session or
report after the response, or at retirement. A retired device re-enrols with a new token. An
ordinary revocation before either event leaves the lost-response retry open until maintenance
closes it.

Once the exact claim has passed transient retention, maintenance releases the live endpoint
references of every revoked endpoint, whether it was retired, acknowledged or named by an Owner
repair. Releasing one use does not affect the token or refund the use. Maintenance retains
historical IDs, receipts and audit history, and redacts the old claim under transient retention.

## Authorisations from the signed flow

A database can still hold authorisations that the retired routes left part-way:

- An authorisation bound to a device key by signed prepare is refused, with the usual opaque answer,
  at claim, proof, challenge and completion. An Owner can still revoke it. Mint a new token for the
  Mac.
- A repair's successor that no Mac has used stays valid on the claim route, for the device key the
  repair named and no other.
- The successor authorisation records the original authorisation ID and the key fingerprint.
  The spent use keeps the historical device ID after maintenance releases its live reference.

[Confirmed data erasure](device-data-erasure-on-retirement.md) refuses without mutation while the
use still names a live endpoint. Older databases can also have a separate repair reference that
prevents erasure. Check for [retired enrolment records](../guide/self-hosting/upgrade-backup-restore.md#retired-enrolment-records)
before upgrading.
