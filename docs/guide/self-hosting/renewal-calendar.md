---
kind: reference
reader: operator
---

# Renewal calendar

What expires, how you find out and how to renew it. Put each date in a calendar your team watches. The
alarms below are notifications from the control plane, so route them somewhere a person reads; see
[fleet compliance and alerts](../fleet-assurance/index.md) for notification destinations.

Alarm windows are 60, 30, 14 and 7 days before expiry, and again once expired. The enrolment CA rows
use the certificate expiry notice instead: subscribe to **Device certificate expiring or expired**
(`mdm.device-certificate.expiry`) in **Settings > All settings > Notifications**. It is sent once for each
certificate when it comes within **Certificate expiry warning (days)**, 30 by default.

| Item | Lifetime | Warned by | Renew by | If it lapses |
| --- | --- | --- | --- | --- |
| ADE server token | One year | Alarm, console health strip | Open **Manage ADE token** and [renew on the same service](../../runbooks/ade-token-renewal.md). A host import requires decrypted JSON. | ADE sync stops and new ADE enrolments are refused. Enrolled devices keep their management channel. |
| Apple Business API key | Your own `expiresAt`, no limit at Apple | Alarm | Stage a new key version file, save the version in Settings, restart. | The organisation device sync stops. |
| Apple push certificate | One year | Console expiry and `mdm.credential.expiring` alarm. | Renew in the Push Certificates Portal with the same account. Upload in **Settings > Push certificate**. | Devices cannot be woken until renewed. A different topic orphans them. |
| Public and asset server certificates | Per your certificate authority | [TLS chain expiry alarm](#tls-chain-expiry-alarm), when observed | Your ACME client or your authority's process | Browsers or devices refuse the affected origin. The asset origin needs TLS-ALPN-01 or another method that works through your passthrough. |
| Separate device origin server certificate | Per your certificate authority | [TLS chain expiry alarm](#tls-chain-expiry-alarm) and device path check | Your ACME client or your authority's process | Devices lose their management connection. |
| SCEP issuing CA | Three years from `mdm-bootstrap`, or as your certificate authority sets | Certificate expiry notice, for the issuing CA and every intermediate above it, and a warning in **Settings > Setup > Enrolment identity issuer**. The built-in issuer stops issuing identities 30 days before its certificate expires. The health banner warns 60 days before that cutoff. | Issue a new intermediate with the offline root (BrewMDM provides no command for it), deliver it as a new version and point `BREWMDM_MDM_SCEP_CA_SECRET_VERSION` at it. Under [your own certificate authority](../../mdm-scep-bootstrap.md#use-your-own-certificate-authority), repeat the request and install steps in a new directory | New device identities and renewals stop. |
| External enrolment CA chain | As your certificate authority sets | Certificate expiry notice, for every certificate in the active chain, and a warning in **Settings > Setup > Enrolment identity issuer** | Configure the CA again on that page with the renewed chain, test it and activate it. See [change the challenge or the chain](external-enrolment-ca.md#change-the-challenge-or-the-chain) | BrewMDM refuses identities that no longer chain to a valid root, so new enrolments and renewals fail. |
| External enrolment CA challenge | As your certificate authority sets | None before the change. **Enrolment CA not issuing** is sent once requests fail | Enter the new challenge in the console when you change it at the CA | The CA refuses new enrolments and renewals. |
| SCEP offline root | Ten years, or as your certificate authority sets | Certificate expiry notice and the same console warning. Both come late for a new hierarchy, so calendar it too. | Plan a new hierarchy and re-enrolment well before expiry | A trusted successor cannot be issued. |
| Device identities | One year, capped before the issuing CA expires, or as your [external enrolment CA](external-enrolment-ca.md) sets | Device certificate expiry notice. A failed renewal can warn earlier. | The server renews them through the active issuer while that issuer is working | The device cannot sign MDM messages and must re-enrol. |
| Identity provider client secret | Set by the provider | Calendar it. The provider usually warns too. | Create a new secret at the provider, then rotate custody through the [binding procedure](../../operator-guide.md#oidc-startup-binding) | Sign-in fails once the old secret expires. |
| Apps and Books content token | Set by Apple | Alarm | Replace in the console as Apple requires | The location shows its token as expired. |
| Signing service bearer | Set by whoever issues it | None | Ask the issuer for a new one and replace the file | Signing a push certificate request fails. It does not affect enrolled devices. |
| PostgreSQL server certificate | Per your database operator | None | Your process. The server verifies the database identity at connect time. | The server cannot connect. |
| ADE token decryption key | The console creates a three-year certificate | Check the certificate before renewal | Keep the database and wrapping keys together in your restore plan. Back up an externally held key separately. | You need the matching key to open a token encrypted to that certificate. |
| Wrapping keys, attempt key, mail quota key | None | None | Rotate only as [credentials](credentials-and-tokens.md) describes | Not applicable. |

Keep two dates for each renewal: when you plan to act and the hard date after which something stops.
Never renew by regenerating a wrapping key.

## Device path check

A proxy can present a valid certificate when its tunnel to the server is down. Each node serving
MDM asks the device origin for the public SCEP capabilities once a minute. It sends no credentials
and follows no redirect. If the request fails or returns a different response, check
**Settings > System** and the health banner. Confirm that the server can reach its device origin, then check DNS,
TLS, the proxy or tunnel, and the SCEP service. The warning clears on the next successful check.

This check sees the route from the server. Test the route from a device network too, particularly
when the server uses different DNS or goes directly to an internal load balancer.

## TLS chain expiry alarm

MDM maintenance checks the public origin, the effective device origin and the asset origin if
configured. The device origin also serves enrolment and the built-in ACME issuer. Where the URLs
share an address, the probe checks it once.
It sends no client certificate and makes no HTTP request. It stores the earliest verified
chain expiry across the configured targets only when it observes all of them.

If the asset listener refuses the handshake before it completes on the probe's side, or
any target otherwise cannot be verified, the result is unobserved. There is no new expiry,
not even for targets that answered. Maintenance warns and retries on its next scheduled
probe. `MDM TLS chain expiry alarm tick skipped` means no alarm was raised on that tick.
`MDM TLS chain observation failed; alarm raised from the stored expiry` means a previous
expiry still triggered an alarm. The warning carries a bounded `error.type`, not the
hostname or raw error. With no stored expiry, a failed observation cannot raise an expiry
alarm. No alarm is not proof that a certificate is healthy or has been renewed.

The node running the check reports an incomplete observation in **Settings > System** and
the health banner. Monitor any unobserved certificate independently. Use the
[presented-chain and ATS checks](../../security/mdm-ingress-and-tls.md#check-the-presented-chain-and-ats)
to verify the edge the device actually reaches. The expiry alarm does not prove that ATS
passes or that an enrolled device can fetch an asset.
