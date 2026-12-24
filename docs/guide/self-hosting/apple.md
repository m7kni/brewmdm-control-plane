---
kind: guide
reader: operator
---

# Apple setup

Apple device management uses several independent credentials. Setting one up does not set up the others,
and each can lapse on its own schedule.

| Piece | What it does | Where you get it |
| --- | --- | --- |
| Device management service and its token (ADE) | Lets BrewMDM talk to Apple Business about the devices assigned to your service | Apple Business Manager or Apple School Manager |
| Apple Business API account and key | Reads your organisation's devices and, on request, assigns them to your service | The same portal, under API |
| Push certificate | Lets BrewMDM wake enrolled devices | The Apple Push Certificates Portal, through the console flow |
| SCEP issuer | Signs enrolment profiles and issues SCEP identities by default | You generate it. Your own CA can [issue SCEP identities](external-enrolment-ca.md) |
| Signing service bearer | Authorises the signing of the push certificate request | The operator of the signing service you use: BrewMDM's, or your own |

Server-side MDM is off until you supply its inputs: the SCEP issuer reference and version, the asset
origin and, for push signing, the signing bearer. Supply them together. A server without them still serves
the console and the Homebrew management features.

## Automated Device Enrolment: the service and its token

The ADE token syncs devices assigned to one service in Apple Business or
Apple School Manager. The Apps and Books token is separate.

### Connect the service in the console

1. Sign in as an Owner and open **Devices > Enrolment > Automated > Manage ADE token**.
   Confirm your identity if asked.
2. Select **Create certificate**, then **Download certificate**. BrewMDM
   keeps the private key sealed in its database.
3. In Apple Business or Apple School Manager, add an external device
   management service and upload the public certificate. Leave permission
   to release devices off. Download the encrypted server token.
4. In BrewMDM choose the `.p7m` file under **Server token (.p7m)** and select
   **Check token**. The file can be up to 256 KiB. Check **Service ID**,
   **Apple Account** and **Expires**. Select **Activate token** within
   15 minutes or check the token again.
5. Assign a test device to the service in Apple Business. Choose **Sync ADE
   devices** in BrewMDM and check that the device appears. By default the
   server checks for changes hourly and fetches all devices every seven days.
   Then [create and assign an enrolment profile](../apple-mdm-onboarding/index.md).

### Import a token decrypted elsewhere

If you keep the decryption key outside BrewMDM, upload that key's public
certificate to the service and decrypt the downloaded token on your trusted
system. The host command accepts one JSON object, up to 64 KiB, with no MIME
headers. It cannot read a `.p7m` file. Keep the private key for renewal.

Follow [ADE host token custody](../../operator-guide.md#ade-host-token-custody)
for file permissions and the import command. Run `brewmdmd mdm-ade-account`
to check the service and expiry, then `brewmdmd mdm-ade sync-devices` to
start a sync. The server picks up an imported token without a restart.

### Apple Business API limits

Creating a service with the [Apple Business API][apple-business-create-service] does not return an ADE
server token. Apple documents a service record in the response, not the token file. Apple's
[ADE authentication guide][apple-ade-auth] says to download the encrypted token from the portal. It does
not say whether the portal can issue a usable ADE token for a service created through the API. Use the
portal setup above for ADE. Neither the API service ID nor the API access token replaces the ADE token.

[apple-business-create-service]: https://developer.apple.com/documentation/applebusinessapi/create-an-mdmserver
[apple-ade-auth]: https://developer.apple.com/documentation/devicemanagement/authenticating-for-automated-device-enrollment

[Renew the token](../../runbooks/ade-token-renewal.md) before its yearly
expiry. For a token first imported on the host, **Create instance certificate**
lets you switch to console renewal on the same service.

## Apple Business API account

This is separate from the ADE token. It is optional: without it, ADE still works. When connected, the
control plane reads your organisation's devices from Apple Business, hourly:

- the organisation device list, for serial number and product family, from `/v1/orgDevices`;
- which devices Apple links to your device management service, from `/v1/mdmServers/{id}/devices`;
- per device, the MDM migration status and the Activation Lock status.

That feeds the organisation device state shown in device details, the Activation Lock state for Macs and
the key's own expiry alarm.

With permission to manage Automated Device Enrolment, open **Devices > Enrolment > Automated**.
Choose **Find Apple Business device**, enter the exact **Apple Business serial number** and
select **Find device**. You can assign the device to your service, unassign it, schedule a
migration to your service, or change or cancel a pending migration to it.
Check the service name in the confirmation. BrewMDM checks Apple's 90-day deadline limit
before sending a request, records the action in the audit log and submits it once to
`/v1/orgDeviceActivities`. After Apple accepts the request, check the result in Apple Business. BrewMDM offers no release. An Owner can also delegate these actions to an
agent credential with `agent:operations`. Both audit events identify the credential use.

### Create the account and key

1. As an Organization Administrator, open Apple Business, Settings, API and add an API account. Pick a
   role. Apple does not name a required one: choose a role whose permissions let the account list
   devices, view device management service assignments and read Activation Lock status, and, if you
   want assignment or migration from the console, change those assignments. A role missing one of
   them makes Apple refuse that read after the first sync.
2. Generate and download the private key. It is a PEM file for an **EC P-256** key, and Apple shows it
   **once**. If you lose it, revoke it and create another.
3. Open the account's details to read its **client ID** (it looks like `BUSINESSAPI.<uuid>`) and its
   **key ID**.

### Give the server the key

Create a private regular file named `<version>.json` where `<version>` is a label you choose, using
letters, digits, `.`, `_` or `-`. Mode must have no group or other permission bits.

```json
{
  "version": "key-1",
  "clientId": "BUSINESSAPI.<uuid>",
  "keyId": "<key id>",
  "privateKeyPem": "<the downloaded PEM text, with each line break written as \n>",
  "expiresAt": "2027-12-07T00:00:00Z"
}
```

- Every field is required, and `version` must equal the file name without `.json`. A mismatch blocks
  reads.
- `expiresAt` is a non-zero RFC 3339 time that you choose. The key itself does not expire at Apple, so
  this is your own rotation deadline. It drives the expiry alarms, and the server stops using the key
  once it passes.
- Never paste the key into the console.

Put the file in a directory the control plane can read and console users cannot write, mount it, and set
`BREWMDM_APPLE_BUSINESS_CUSTODY_DIR` to that absolute path. Then, in the console under **Settings, Setup,
Apple Business**, enter the **device management service ID** and the file version, save, and restart. The
service ID is the identifier Apple's API uses for your device management service (the `id` of its
`mdmServers` resource). The status turns ready after the first successful organisation sync.

To rotate, add a new `<version>.json` beside the old one, save the new version and restart. Keep the old
file only as long as you might roll back. To disconnect, use **Disconnect** and restart; that does not
revoke the key at Apple.

## Apple push certificate

Apple's push service wakes enrolled devices so they contact the server. Apple's portal accepts a
certificate request only if a vendor holding an Apple-issued vendor signing certificate has signed it.
There are two ways to get that signature.

| | Route one: the BrewMDM signing service | Route two: your own signing service |
| --- | --- | --- |
| What you need from BrewMDM | A customer bearer. The operator verifies your organisation's name and an individual contact before it issues one, because Apple's agreement allows it to sign only for verified customers | Nothing |
| What you need from Apple | Nothing for signing | An Account Holder of the Apple Developer Program or the Apple Developer Enterprise Program who asks Apple for an [MDM vendor CSR signing certificate][apple-vendor-cert]. Apple decides each request |
| What you run | Nothing extra | A signing service that holds that certificate and follows the [signing contract](signing-service.md) |
| Endpoint setting | The default | Your service's URL, saved by an Owner |

[apple-vendor-cert]: https://developer.apple.com/help/account/certificates/mdm-vendor-csr-signing-certificate

BrewMDM makes no promise on Apple's behalf. Whether Apple issues a vendor certificate to you is Apple's
decision, and you need an Apple Account for the push portal on either route. For route two, the
[signing service page](signing-service.md) gives the call's request and response, the duties that come
with the certificate and a test you can run against your service.

1. Obtain a **customer bearer** from the operator of the signing service. On route one that is BrewMDM's
   operator. On route two you issue it yourself, in the form the contract names. Save it in a private
   file with no trailing newline, and set `BREWMDM_MDM_SIGNING_BEARER_REFERENCE` to that absolute path. The bearer is
   never shown in the console or stored with push metadata. The signing service must admit the source
   address the control plane uses to reach it. Give its operator that address, which may be your NAT
   gateway's public address rather than the host's address.
2. The **Push certificate signing URL** in **Settings > Features** defaults to
   `https://signing.brewmdm.app/sign`. To use another service, sign in as an Owner and confirm your
   identity when saving the endpoint. The URL must be HTTPS with exactly the path `/sign`, with no
   credentials, query or fragment. BrewMDM does not follow redirects. It sends the deployment's bearer
   to the endpoint you select, so use only a service you trust with it. The next signing attempt or
   recovery uses the saved endpoint without a restart. Reset returns to the vendor service.
3. As an Owner, open **Settings > Setup** and choose **Set up push certificate**.
   Select **Create signing request**. The server generates the private key inside the control plane,
   seals it in the database and returns a signed request. Select **Download signed request**.
4. Submit the request at the Apple Push Certificates Portal, signed in with the Managed Apple Account you
   want to own renewals. Download the certificate.
5. In BrewMDM, fill in **Apple Account hint**, select the file under **Returned certificate** and
   choose **Save push certificate**. The server checks the certificate against its
   key, validity and client-authentication use, and sets the **topic** from the certificate subject.
6. The certificate lasts a year. Renew it in the portal with the **same** account and upload the new one.
   A certificate with a different topic is refused, because enrolled devices keep their original topic. If
   you cannot reach the original account, do not start again with a new request: a replacement can carry a
   different topic, which orphans every enrolled device.

If signing fails, the console distinguishes an unreachable or unavailable service, a credential problem,
and an invalid response. The pending request stays saved. After correcting the problem, choose
**Recover pending request** to retry the same request.

The key never reaches the browser or the signing request. The [push onboarding](../../mdm-push-onboarding.md)
and [push custody](../../mdm-push-custody.md) pages explain recovery of a pending request and what
must survive a restore.

## SCEP issuer

The built-in CA issues SCEP identities by default. An [external enrolment CA](external-enrolment-ca.md)
can issue SCEP identities instead. The built-in CA still signs profiles and issues
[attested ACME identities](../../mdm-enrolment-profile.md#acme-device-attestation). Create the hierarchy once, on a trusted workstation, in a directory that does not yet exist:

```sh
brewmdmd mdm-bootstrap /absolute/new/private-directory
```

It writes a ten-year RSA 4096 root (path length one) and a three-year RSA 2048 issuing CA (path length
zero), and refuses to overwrite existing material. Then:

- Deliver `runtime.json` (the issuing key and the public root) to the server as a private regular file,
  readable only by the process owner, and set `BREWMDM_MDM_SCEP_CA_SECRET_REFERENCE` to its path and
  `BREWMDM_MDM_SCEP_CA_SECRET_VERSION` to the version the output names.
- Escrow `offline-root.pem` **offline**, away from the server. It is needed to issue the next
  intermediate. Never mount it into the runtime.
- Keep a recovery copy of the issuing material. Losing the issuing key stops new issuance.
- `root.pem` is public. The asset terminator trusts it along with the issuing certificate, so keep both.

Device identities from this issuer last one year, capped thirty days before the issuing certificate
expires. See
[SCEP bootstrap](../../mdm-scep-bootstrap.md).

To place the issuing CA under a certificate authority you already run, use `brewmdmd mdm-issuing-request`
and `brewmdmd mdm-issuing-install` in place of `mdm-bootstrap`. No offline root is created: your
certificate authority signs the issuing certificate. See
[use your own certificate authority](../../mdm-scep-bootstrap.md#use-your-own-certificate-authority).

For Wi-Fi or VPN identities, see [built-in service CA setup](../../mdm-service-certificates.md#built-in-certificate-authority)
and [trust for Wi-Fi and VPN](../../mdm-service-certificates.md#trust-for-wi-fi-and-vpn).
The built-in service CA uses a separate issuing key. Keep the service root
offline and back up the instance encryption material alongside your database
recovery plan. Devices use GET for discovery and POST for issuance at
`/mdm/v1/service-ca/scep` on the device origin. For ACME, expose the directory
and its protocol endpoints under `/mdm/v1/service-ca/acme/` on that origin.
Devices also need to reach Apple's Managed Device Attestation servers for
built-in ACME. Relying parties need the service CA's issuing certificate and
CRL endpoints on the device origin. Keep request and response bodies out of
logs.

## Apps and Books (optional)

Apps and Books licences belong to a location, which Apple Business now calls an organisational unit.
A unit's content token works for one device management service at a time, and downloading a new token
revokes the previous one. Give each BrewMDM server its own unit rather than reusing one another service
already holds.

1. In Apple Business, open **Settings, Organisational Units**, add a unit for this server and assign it
   the apps it should license.
2. On the unit's page, under **Content Token**, select **Download**.
3. As an Owner, open **Settings > Setup > Set up Apps and Books**.
   Select **Register a location**, choose the **Content token file** and
   select **Check token with Apple**. BrewMDM reads the library identifier
   from the token check.
4. Check the location and expiry. Confirm that only this server uses the
   location, then choose **Register location**. The server seals the token
   and never displays it again. Remove the downloaded file from your computer.

Before the token expires, use **Renew token** on the existing location.
[Renewing the same location](../software-delivery/index.md#renew-an-apps-and-books-token)
preserves its assignments and licence history.
