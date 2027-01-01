---
kind: guide
reader: operator
---

# Service certificates

A service certificate lets an enrolled Mac, iPhone or iPad authenticate to a
service such as Wi-Fi or VPN. BrewMDM delivers the profile, and the device
requests the certificate from the built-in service certificate authority (CA)
or an external CA. An external CA URL cannot point at this instance or its
enrolment SCEP route. Service
certificates are separate from the [MDM enrolment identity](mdm-scep-bootstrap.md),
which the built-in enrolment CA or
[your own CA](guide/self-hosting/external-enrolment-ca.md) signs, and from the
[Apple push certificate](mdm-push-onboarding.md).

## Configuration

With Apple MDM configured, open **Settings > Setup** and choose
**Set up service certificates**. Select **Configure certificate**.
Choose the issuer for this configuration and set the subject,
optional subject alternative names, and key usage. Enter the validity your CA
issues and when BrewMDM should start renewal. An encryption-only key cannot
authenticate EAP-TLS Wi-Fi or certificate-based IKEv2 VPN. The
configuration limits define the
bounds.

- **Built-in SCEP** uses the [active service CA](#built-in-certificate-authority)
  on the device channel. BrewMDM supplies the URL and a fresh challenge for each
  delivery.
- **Built-in ACME** uses the same CA and device channel. BrewMDM supplies the
  directory URL and a per-delivery client identifier. Choose a P-256 or P-384
  key. The device creates the hardware-bound key and gets an attestation from
  Apple. BrewMDM verifies that the attestation is fresh, covers the requested key
  and identifies the enrolled device before issuing a certificate for TLS
  client authentication. Use an Apple silicon Mac, or an iPhone or iPad with
  supported hardware and software.
  [Apple lists the requirements for Managed Device Attestation](https://support.apple.com/guide/deployment/dep28afbde6a/web).
- **External SCEP** is the default. Name the operator, choose the channel and
  enter the external CA URL and its challenge.
- **External ACME** uses the external CA's HTTPS directory URL and a client
  identifier. Name the operator and choose the channel, key type, size and any
  extended key usages. The identifier can use the same per-target template
  values as the subject, such as `{{serial_number}}`. The delivery is refused if
  a value it needs is missing. Hardware binding needs a supported elliptic-curve
  key. Attestation needs hardware binding. The ACME payload starts at macOS 13.1
  and iOS/iPadOS 16. Hardware binding or attestation on Mac needs macOS 14 or
  later. The external CA verifies requests and issues certificates.

For either built-in protocol, set the requested validity shorter than the
remaining lifetimes of the issuing CA and its root. The certificate must stay
within both CA validity periods. The issued leaf uses the names from the
delivered configuration and is separate from the device's MDM enrolment
identity.

The external challenge or client identifier is write-only and sealed at rest. Leave it
blank when editing to keep the stored value for the same protocol. Switching
protocols needs a new value. The queue stores a placeholder, not the rendered
profile or the challenge. BrewMDM renders the profile when the target fetches
its install command.

### Who can act

Reading service certificate configuration requires `endpoint-secrets.manage`.
Saving a revision requires a signed-in Owner with that capability and recent
confirmation. If prompted, confirm in place with the configured identity provider.
See [signed-in sessions and provider confirmation](local-control-plane.md#signed-in-sessions-and-provider-confirmation).
Delivering a revision and recording revocation require an Owner with
`operations.create` on the signed-in session without fresh confirmation. An
[agent credential](agent-credentials.md#agent-credentials) can read, save, deliver,
record revocation and set up the built-in CA with its issuing Owner's authority. It supplies no
browser confirmation.

## Delivery

Deliver to an enabled Mac, iPhone or iPad device enrolment with issued rights
that allow profile installation. Device channel is the default. User Enrolment
is not a delivery target, even when the device can report managed certificates.
BrewMDM checks the target's OS, channel, supervision and payload support when
an Owner requests delivery and checks again when the command is fetched. If the
target no longer qualifies, the command is not sent.

In the configuration editor, select **Publish this revision to groups** and
choose the device groups. Publication also needs `operations.create`.
Devices that join any selected group receive the published revision, and devices
that leave all those groups lose their group-installed profile at check-in.
A profile marked as the only management route is kept. Saving without publishing
does not change the assignment. Publishing with no groups clears it. Use
**Refresh status** to see the named target rows and the time of each command outcome.

### Trust for Wi-Fi and VPN

Any trusted roots, the service identity and the Wi-Fi or VPN that uses it go
into one profile. Apple's identity and anchor references cannot cross profile
boundaries. Supply only self-signed CA roots, not intermediate certificates,
leaf certificates or keys. Installing a root affects device trust beyond the
service. You can pin the Wi-Fi authentication server to the roots in the
profile and set accepted server names. The VPN has no separate server-trust
setting; it relies on the installed roots.

The Wi-Fi authentication server or VPN gateway must send its own leaf certificate
and every intermediate needed to reach a root the device trusts for that service.
The root is a trust anchor and need not be sent. The profile does not supply
server intermediates. Do not rely on devices fetching missing intermediates.

Separately, to verify certificates from devices, install the service certificate
issuer's root as a trust anchor on the RADIUS server or VPN gateway. Make any
issuing intermediates available for chain building, not as trust anchors. For
either built-in protocol, use the [CA downloads](#chain-distribution). For
external SCEP or ACME, get these certificates from the external CA. This trust configuration
does not set the chain the server sends to the device.

## User channel

Choose **Mac user channel (user keychain)** for a user-scoped identity on a Mac
with a current device enrolment and an enabled, current MDM user channel. This
is not Apple User Enrolment and is not available on iPhone or iPad. The parent
device enrolment must allow profile installation. The delivery, renewal and
revocation are tracked against the user-channel enrolment, not the parent.

Enter the Mac's device enrolment ID if it has exactly one current user
channel. If there are several, enter the intended user-channel enrolment ID.
If there is none, the request is refused. Group delivery waits for exactly
one enabled user channel on the Mac. A user template can use
`{{user_short_name}}` when the Mac reports it. `{{user_email}}` uses the verified
contact address of the device's active assigned directory user. The device
must be linked by a verified correlation, and the directory account name must
exactly match the short name on the selected Mac user channel. An unmatched
account or missing verified contact refuses delivery. This is a text value,
not a sign-in credential. Device-channel configurations cannot use user
variables. User-channel Wi-Fi cannot be declared the sole management route.

Configuration readback keeps the template. If the certificate's common name
uses `{{user_email}}`, BrewMDM does not keep the expanded name for renewal
matching and uses the configured validity period instead.

## Certificate inventory and expiry

- **One enrolment:** open its **Inventory > Certificates** section. It shows
  [CertificateList and declarative certificate inventory](mdm-inventory.md#certificate-inventory)
  for the current authentication generation.
  An unreadable certificate has no known expiry. An empty report, a missing
  report and a truncated inventory are different; none proves every keychain
  has been checked. Scheduled CertificateList uses the device channel and
  requires the issued inspection right. On a User Enrolment device channel
  Apple only returns managed certificates.
- **Whole fleet:** open **Devices > Certificates** (`/devices/certificates`)
  with a signed-in browser session and `fleet.read`. An
  [agent credential](agent-credentials.md#agent-credentials) with `fleet.read` can
  read the same report with `GET /api/v1/mdm/fleet-certificates`. It lists parsed certificates with current observation
  records on eligible device channels, soonest expiry first, not just service
  certificates configured here. Filter by state or select an issuer or
  certificate-profile reference. These are opaque references, not reported
  names; a profile reference is only present when recorded. The row links to
  the enrolment and shows when the certificate was last reported. The report
  excludes unreadable or superseded observations and macOS user channels. An
  absent row is not evidence that a certificate is absent or revoked.

In **Settings > All settings > Features > Device inventory** (`/settings/features`), use
**Ask devices for their certificates every**
(`mdm.inventory.certificateListCadenceSeconds`) to set how often the maintenance
sweep asks an eligible device for its list. Use **Certificate expiry warning (days)**
(`mdm.inventory.certificateExpiryThresholdDays`) to set the warning window for
the fleet report and expiry checks. The fleet warning defaults to 30 days and
applies on the next report read or expiry check. It does not change the
individual enrolment's warning or a service certificate's renewal window.
The settings view requires `governance.read`; changes require a signed-in
browser session with `governance.mutate`.

To receive alerts, use **Settings > All settings > Notifications** (`/settings/notifications`,
`notifications.manage`) to subscribe a destination to **Device certificate
expiring or expired** (`mdm.device-certificate.expiry`). Subscribe before you
need the warning: a new subscription does not replay earlier alerts.
Maintenance records at most one alert per enrolment and fingerprint when the
certificate is within the warning window or expired. It needs a current,
parsed observation with evidence of an earlier observation before expiry. The
same subscription covers the enrolment CA: one alert for each certificate in the
built-in CA's hierarchy, root included, and in an active external CA's chain. A
certificate first seen already expired can appear as **Expired** in the report
without triggering an alert. A notice reports the state at the check; it does
not renew or revoke the certificate.

## Renewal

Renewal queues an in-place install of the revision already installed, under
its existing profile identifier. For built-in issuance, BrewMDM uses the signed
certificate dates for the acknowledged installation. You do not need to wait
for device inventory, even if the CA issued a shorter lifetime than requested.

For an external CA, if current inventory reports an identity with
the requested common name and an issue time close to the install acknowledgement,
its observed expiry drives renewal. The renewal sweep records the issuer name
of the first match, choosing the earliest expiry if several identities match.
Later observations for that install must match the recorded issuer as well.
A replacement install starts without a recorded issuer. This is a renewal
match, not a CA trust check. With no matching certificate, BrewMDM estimates
expiry from the acknowledged install and the configured validity.
The device-channel list does not see the Mac user's keychain; a user-channel
delivery uses configured validity unless its own declarative certificate
status supplies a match.

Renewal does not remove the old profile first or deliver a newer revision.
BrewMDM tracks the previous installed generation until the replacement is
acknowledged. A failed renewal is retried while the target qualifies. A failed
first group install is retried while the target remains eligible and in scope.
An individually queued first install still needs a new delivery.
**Issuer unavailable** describes certain SCEP failures reported by the device,
not a server-side CA health check. Check the CA and the device's access to it.

## Built-in certificate authority

Both built-in protocols share an online issuing CA signed by a root you keep
offline. The MDM enrolment CA has its own keys and certificates. Devices reach
`/mdm/v1/service-ca/scep` for SCEP and
`/mdm/v1/service-ca/acme/directory` for ACME on the MDM device origin. Both
protocols use credentials supplied during profile delivery, bound to the
target's enrolment. Renewal uses a new profile delivery. If an installation
fails after issuance, queue a fresh delivery.

Set up the CA as a signed-in Owner with `endpoint-secrets.manage`. If prompted
when creating the request or activating the CA, confirm in place with your
identity provider.

1. Open **Settings > Setup**, select **Set up service certificates** and then
   **Set up built-in CA**.
   BrewMDM generates an RSA issuing key and stores it sealed in the database
   under the instance key, the same custody as the Apple push key. The private
   key never leaves the instance and no page or API returns it.
2. Select **Download request**. Sign the certificate signing request with your
   offline root as an intermediate CA: CA true, path length 0, and key usage
   certificate signing, CRL signing, digital signature and key encipherment.
   SCEP needs the key encipherment usage. **Start a new request** replaces the
   pending key, so a certificate signed from the earlier request will not work.
3. Put the signed issuing certificate in **Signed issuing CA certificate (PEM)**
   and the public root certificate in **Root certificate (PEM)**. Use one
   certificate per field, with no key, bundle or other text. Choose **Activate CA**.
   BrewMDM checks that the issuing certificate matches the pending key and
   chains to the root.

Your root's private key never reaches BrewMDM. Keep it offline. You need it
again only to sign a replacement issuing CA.

### Chain distribution

Once the CA is active, use the downloads in the same panel to provision RADIUS
servers, VPN gateways or other services that verify certificates from this CA.
Each download contains public certificates only:

- **Download chain** gives both certificates as PEM, issuing CA first, then root.
- **Download root certificate** gives the root alone for the service's trust store.
- **Download issuing certificate** gives the intermediate alone for services
  that need it separately from the trust anchor.

Each issuing CA publishes a certificate revocation list (CRL) and its own
certificate on the MDM device origin, under
`/mdm/v1/service-ca/issuers/<id>/crl` and `.../certificate`, without
credentials. To fetch the CRL, a relying party must be able to reach the device
origin.

### Replacing the issuing CA

Choose **Replace issuing CA** and complete the same steps. The current issuing
CA stays active until its replacement is ready. Its certificate and CRL remain
available at the same URLs after replacement.

## Revocation

For an external CA, revoke the certificate there first. BrewMDM cannot
revoke it for you. Use **Record revocation** on the configuration to choose
the affected device. This also revokes every outstanding built-in certificate
for that device and configuration, even from an earlier revision. You can
revoke a built-in certificate as soon as BrewMDM issues it, even if the device
never confirms installation or reports a failure. An external certificate
still needs a confirmed installation. Revocation stops automatic renewal
without sending a removal command.

For a checked-out, disabled, retired or deleted device, the maintenance sweep
revokes unexpired built-in certificates automatically. The next CRL fetch
publishes the serials. Configure relying parties to check the CRL and refresh
their caches. Revocation does not terminate an existing network session. To resume renewal, queue an
individual delivery and wait for it to install successfully.

## Replacing a trusted root

Save and deliver a revision with the new root beside the old one. Once the
network uses the new root, save and deliver a revision without the old root.
Renewal alone never changes trust, because it uses the installed revision.

## Recovery boundary: sole management route

Mark the Wi-Fi as the **device's only management route** if it is the only way
the device reaches MDM. Explicitly acknowledge the recovery boundary when
saving it. Removing or changing that Wi-Fi, clearing the declaration or
narrowing server trust also needs acknowledgement when saving the change and
when delivering it over an installed revision that declared the boundary.
Adding a root or a server name alongside the existing ones is not narrowing.
If a replacement drops the only management route, recovery may need someone at
the device. Do not assume an unsuccessful install leaves the old network usable.

## Evidence boundary

This describes the served console and control-plane behaviour, not successful
issuance from any particular CA, working network authentication, verified
hardware attestation or on-device recovery after a failed profile replacement.
