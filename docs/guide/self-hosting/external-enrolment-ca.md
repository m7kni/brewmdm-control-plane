---
description: Have your own SCEP certificate authority sign device enrolment identities. Covers the CA template, activation, renewal, revocation and limits.
kind: guide
reader: operator
---

# External enrolment CA

Every enrolled device signs its management messages with an identity certificate. By default BrewMDM's
built-in certificate authority (CA) issues it. This page explains how to have a CA you already run issue
it instead, and what stays your job when you do.

To keep BrewMDM as the issuer but have its certificates chain to your root, sign the built-in issuing CA
[with your own certificate authority](../../mdm-scep-bootstrap.md#use-your-own-certificate-authority)
instead. That option adds no service to the enrolment path.

## How it works

Your CA must offer the Simple Certificate Enrolment Protocol (SCEP). Devices never contact it. Each device
sends its request to BrewMDM, which passes it to your CA unchanged, checks the certificate that comes back,
records it and hands it to the device. The device generates its private key and keeps it.

BrewMDM limits each profile to one enrolment with its own one-time token, which is the subject common name
of the request. Your CA does not check that token. It sees only the static challenge.

## Prepare your CA

Create a SCEP template (some CAs call it a profile) that only BrewMDM uses. A dedicated template keeps the
challenge, the lifetime and the list of issued certificates separate from your other uses.

| Setting | Value | Why |
| --- | --- | --- |
| Key | RSA 2048 | Devices request this key type and size. |
| Subject | Taken from the request | It is a single common name, a random token. The request has no subject alternative name, so the template must not require one. |
| Repeat requests | Allowed for the same subject | A device that did not get its certificate asks again with the same name. |
| Key usage | Digital signature | BrewMDM refuses a certificate whose key usage leaves it out. |
| Extended key usage | None, or a set that includes client authentication | Devices present the identity as a TLS client certificate when they fetch declarative assets. |
| Certificate type | End entity, not a CA | BrewMDM refuses a CA certificate. |
| Issuance | Automatic | BrewMDM does not wait for manual approval. A held request counts as a failure. |
| Lifetime | One year or more | A shorter lifetime means more frequent renewals. BrewMDM refuses a certificate with only a few weeks left to run. |
| Challenge | One long, random, static value | One-time and time-limited challenges do not work. |
| Allowed clients | The control plane host only | See the warning below. |

**Restrict who can send requests.** The static challenge is part of every enrolment profile, so anyone who
can read a profile can read the challenge. If your CA accepts requests from anywhere, that person can get a
certificate from the template without BrewMDM. Allow the template's URL from the control plane host only,
with a firewall rule or the CA's own access control. Do not let other systems trust certificates from this
template as proof of identity.

Your CA's SCEP service must also advertise:

- requests by HTTP POST
- SHA-256 or SHA-512
- AES or triple DES.

BrewMDM does not fall back to weaker algorithms.

The control plane host must reach the SCEP URL directly. BrewMDM uses no outbound proxy and follows no
redirect. The URL can be `http` or `https` and can be on a private network, but not on a loopback or
link-local address or on this server's own hostnames. With `https`, the server's trust store must accept
the web certificate; the published image trusts public authorities. SCEP signs and encrypts the request
itself, so `http` does not expose the challenge on that connection.

## Connect and activate

You need the `endpoint-secrets.manage` capability. Saving, activating and switching back need an Owner,
who confirms in place.

1. Add your CA's chain to the client trust bundle of your
   [asset terminator](network-and-tls.md#asset-origin-mutual-tls-you-terminate-yourself), if you run one.
   Keep the built-in chain there too. Without your chain, devices with the new identities cannot fetch
   declarative assets.
2. Open **Settings > Setup > Enrolment identity issuer** and select **Configure external CA**.
3. Enter a name, the SCEP URL without a query, the challenge and the CA chain in PEM. The chain is exactly
   one self-signed root and any intermediates. Enter a CA identifier only if your CA hosts several SCEP
   profiles at one URL. Saving stores a draft and changes nothing for devices.
4. Select **Test connection**. It checks that BrewMDM can reach the CA, that the CA offers what BrewMDM
   needs and that its certificates chain to your root. It requests no certificate, so it cannot find a
   wrong challenge or a wrong template.
5. Select **Activate**. The same test runs first, and a failed test changes nothing.
6. Enrol one test device. Check that its enrolment record shows your CA under **MDM identity issuer**, and
   that the issuer page shows the last certificate issued and the lifetime you expect.

Devices that are already enrolled keep working and move to your CA at their next
[identity renewal](../../mdm-enrolment-profile.md), with no re-enrolment.

## Change the challenge or the chain

Select **Configure external CA** again, enter the new values, then test and activate. A blank challenge
keeps the stored one. The URL and challenge are sealed when you save them and never shown again.

If you change the challenge at the CA, enter it in BrewMDM at the same time. Until you do, the CA refuses
every request. Activating a new configuration also ends the profiles that were issued under the earlier one
and not yet installed: issue those again.

## Watch it

Your CA is now part of the enrolment path. While it is down or refusing requests, no new device can enrol
through SCEP and no identity can renew through it. Enrolled devices with a valid identity are not affected.

The issuer page shows the last failure and its reason. In **Settings > All settings > Notifications**, subscribe a
destination to these notices. A new subscription does not replay earlier ones.

| Notice | Sent when |
| --- | --- |
| **Enrolment CA not issuing** (`mdm.enrolment-issuer.unavailable`) | Several requests in a row fail. It is sent once, and again only after your CA has issued a certificate. |
| **Enrolment certificate to revoke at your CA** (`mdm.enrolment-issuer.revocation-due`) | Your CA issued a certificate that BrewMDM did not accept. |
| **Device certificate expiring or expired** (`mdm.device-certificate.expiry`) | A certificate in the active chain nears expiry. See the [renewal calendar](renewal-calendar.md). |

If your CA will be away for long, select **Switch back to built-in CA**. New identities then come from the
built-in CA, and devices with an identity from your CA keep working until they renew. Profiles issued but not
installed before the switch must be issued again, including one whose certificate your CA was still signing.

## Revoke and reconcile

BrewMDM cannot revoke a certificate at your CA, and it does not read your CA's revocation list (CRL) or
OCSP responder when a device checks in. The two sides are separate:

- **To cut a device off from BrewMDM**, act on its enrolment in BrewMDM. Revoking its certificate at your
  CA does not do it.
- **To stop other systems trusting a certificate**, revoke it at your CA.

**Certificates to revoke at your CA** on the issuer page lists the unexpired certificates that BrewMDM no
longer accepts, with the serial number and reason. They come from devices that renewed, enrolments that
were retired or revoked, and certificates that BrewMDM refused or could not record. Revoke each one at your
CA. BrewMDM cannot see that you did, so a certificate stays on the list until it expires.

The list cannot show a certificate that BrewMDM never received, such as one your CA signed after the
connection timed out, or one requested without BrewMDM. Compare the two regularly:

1. List the unexpired, unrevoked certificates your CA issued from the dedicated template.
2. Remove the serial numbers on the revocation list, once you have revoked them.
3. Compare the rest with the enrolments whose record names your CA under **MDM identity issuer**. Each has
   one current certificate, and the record shows its expiry.
4. Investigate any certificate left over, and revoke it. If you cannot explain it, change the challenge and
   check who can reach the template's URL.

## Limits

- **SCEP only.** BrewMDM supports no other enrolment protocol to an external CA.
- **One static challenge** for all devices, readable in each enrolment profile.
- **Attested identities stay on the built-in CA.** This covers enrolments that use
  [ACME device attestation](../../mdm-enrolment-profile.md#acme-device-attestation).
- **The built-in hierarchy is still required.** It signs enrolment profiles and SCEP replies. Keep its
  [issuing CA](apple.md#scep-issuer) current: the server refuses to start with one that is about to expire.
- **One active issuer** for the whole instance. You cannot choose a CA for each group or device type.

This page is about the identity a device uses for management. Certificates for Wi-Fi, VPN and other services
have their own issuers: see [service certificates](../../mdm-service-certificates.md).
