---
kind: reference
reader: operator
---

# MDM ingress transport and TLS baseline

This record fixes the transport choices made before any device enrols. They are
part of the enrolment contract and are not deployment preferences an operator can
change later. The declarative asset exception below was decided separately and does not alter an existing enrolment's check-in or connect URLs.

## Check-in and connect authentication

BrewMDM sets `SignMessage` to true in every enrolment profile. Every check-in and
command connection request carries a detached CMS signature in the
`Mdm-Signature` header. The control plane verifies the signature with
`nanomdm/cryptoutil.VerifyMdmSignature`, requires exactly one header, and checks
the signing certificate validity against the server clock with the shipped
300-second tolerance. No environment or Settings override changes that check.

Signature verification proves that the body was signed by the certificate in the
CMS message. The protocol handler must also associate that certificate with the
expected enrolment before accepting the request. A missing, malformed, invalid,
expired, or not-yet-valid signature is an authentication failure and returns HTTP
400. It never returns HTTP 401. HTTP 401 is reserved for the single audited
unenrol operation because a device removes its enrolment profile when an MDM
endpoint returns that status.

[Apple's TokenUpdate protocol](https://developer.apple.com/documentation/devicemanagement/token-update)
includes the macOS user channel. For an ADE Mac, BrewMDM returns an empty HTTP
200 for a user TokenUpdate only after the current issued signer, active device
enrolment and its push topic agree. This acknowledges receipt, not user
management. BrewMDM does not retain the user push token or create a command
target on this path. Only the device channel can activate the ADE bridge or
update the device's push token. Pending or terminal enrolments, unsupported ADE
channel shapes and mismatched identities or topics remain HTTP 400 refusals.
Apple's HTTP 410 opt-out is for the initial UserAuthenticate request, not
TokenUpdate.

The `mdm.ade.macosMinimumVersion` runtime setting (Settings > All settings > Features) sets the
macOS floor the ADE MachineInfo endpoint (`/mdm/v1/ade/enroll`) enforces, read
at each MachineInfo request. It defaults to 27.0, the product floor, and a lower
value or one over the MachineInfo `OS_VERSION` byte budget is refused when an
Owner saves it. A below-floor Mac assigned to this server that
reports `MDM_CAN_REQUEST_SOFTWARE_UPDATE` gets HTTP 403
`com.apple.softwareupdate.required` naming the lowest ordinary release at or
above the floor that the gdmf catalogue offers its `SOFTWARE_UPDATE_DEVICE_ID`
today, so a Mac is never pushed further than the floor requires; one that
cannot update gets a bare 403. Each
refusal is kept in its reason slot (`mdm_ade_minimum_refusal_slots`). A serial
not assigned to this server is not answered by the floor. iOS and iPadOS have
no ADE floor.

TLS client-certificate pass-through remains rejected for check-in, connect, SCEP,
discovery, and every non-asset route. Those paths must behave identically through
a direct connection, customer CDN, reverse proxy, or second proxy. They neither
request a client certificate nor trust `X-Forwarded-Tls-Client-Cert`.

The device signing key remains on the device. The Apple vendor CSR signing key is
never part of this transport and never lives in the control-plane binary.

## Declarative asset authentication exception

Declarative asset GETs use a device identity certificate on the current TLS
session, as specified by Apple's
[declarative-management integration guide](https://developer.apple.com/documentation/devicemanagement/integrating-declarative-management).
A detached signature over the empty GET body is not accepted: it authenticates
neither URL nor freshness and a captured header remains transferable until the
identity or association stops being live.

This exception requires a dedicated mutual TLS hostname, configured by
`BREWMDM_MDM_ASSET_ORIGIN`. It is distinct from the public origin and any
separate device origin. A TCP SNI passthrough may front this hostname, but a
CDN or other proxy that ends TLS may not. Only the trusted terminator can
verify the device certificate against the public SCEP chain and forward the
verified leaf in `X-Forwarded-Tls-Client-Cert` to the isolated reader.

One arrangement that meets this is a dedicated HAProxy asset listener. Its TCP front passes through TLS and sends ACME validation to the ACME
client. The separate HAProxy mutual TLS stage ends device TLS, requires and
verifies a client certificate, strips incoming certificate headers and sets
the verified leaf header. Follow the
[asset origin requirements](../guide/self-hosting/network-and-tls.md#asset-origin-mutual-tls-you-terminate-yourself)
at the terminator you run.

On the isolated internal asset service only, the application rejects
alias header names, trusts the first forwarded certificate's exact DER, hashes it
with SHA-256, and requires an exact current issued-identity and
single-live-channel association before any asset lookup. It never authenticates
from subject, issuer, serial number, SAN, an information-only header, or a
client-supplied copy of the canonical header.

The ordinary control-plane host has a higher-priority router for the complete
`/mdm/v1/assets/` subtree, but that router never targets the trusted asset
service. It targets a separately deployed and composed denial-only service
process and listener, not the regular control-plane process, with no database,
identity, declaration, asset, or object-storage dependencies and no attachment
to the trusted asset service's internal network or host-published port. The
denial service ignores all headers and always returns `400`, an empty body,
`Content-Length: 0`, and `Cache-Control: no-store`, with no redirects or
resource-derived headers. A spoofed canonical client-certificate header or alias
is irrelevant because no certificate parsing, identity lookup, or asset lookup
exists on that service.

The original Traefik design used `RequireAndVerifyClientCert` and
`passTLSClientCert`. Its HTTP 421 for conflicting Host and SNI TLS options was a
Traefik response before routing, independent of path and resource state. Do
not expect that response from HAProxy. Record edge refusals separately from the
application's empty-body and no-store contract, which applies only after
dispatch to the denial-only service or the trusted asset service.

The original design and its acceptance conditions are recorded in
`docs/design/ddm-asset-delivery-authentication.md` in the repository. A committed
listener configuration does not prove a deployed listener or asset delivery.

## Permanent paths and origins

The permanent enrolment paths remain:

```text
CheckInURL  https://<device-host>/mdm/v1/checkin
ServerURL   https://<device-host>/mdm/v1/connect
```

`/mdm/v1/` is a sibling of `/api/v1/` and `/agent/v1/`. It is outside
`/api/v1/` because that middleware assumes session or bearer authentication,
while MDM requests use device protocol identity. Check-in and connect remain
separate handlers so each can keep its guard against an accidental HTTP 401.

The version segment is a label and not a migration mechanism. An enrolment
profile writes `CheckInURL` and `ServerURL` as immutable values. Changing the
prefix later does not update enrolled devices; it orphans them and recovery
requires removing and reinstalling every enrolment profile. `/mdm/v1/` is fixed
for the life of the product. A later `/mdm/v2/` could serve only newly enrolled
devices while `/mdm/v1/` remains available to existing enrolments.

Use the configured device origin, or the public origin if you have no separate
device hostname. For [account-driven discovery](../guide/apple-mdm-onboarding/index.md#account-driven-enrolment),
serve `/.well-known/com.apple.remotemanagement`. The running server does
not mount `/MDMServiceConfig`.

When declarative asset delivery is enabled, declarations use this separate permanent shape:

```text
DataURL  https://<asset-host>/mdm/v1/assets/<declaration-uuid>
```

The asset origin is a second mandatory hostname only for deployments enabling
declarative asset delivery. It does not become an enrolment profile URL and does
not change transport identity for check-in or connect.

## Self-hosting TLS requirement

Every public origin a device uses, including an enabled asset origin, must satisfy
App Transport Security before use. At minimum:

- The device-facing TLS terminator sends the server leaf certificate and every
  intermediate needed to reach a root trusted by the managed operating system.
  The root is a trust anchor on the device and does not need to be sent.
- TLS 1.2 or newer is available.
- Negotiated cipher suites provide perfect forward secrecy.
- An RSA public key is at least 2048 bits, or an ECDSA public key is at least
  256 bits.
- The leaf certificate uses SHA-256 or a stronger signature hash.
- TLS 1.2 supports the extended master secret extension.

OS 27 blocks a management connection that does not meet the ATS baseline. The
[macOS 27.4 beta notes][macos-27-4] and [iOS and iPadOS 27.4 beta notes][ios-27-4]
also say trust evaluation no longer fetches missing intermediates from the
Authority Information Access `caIssuers` URL during TLS handshakes or Basic X.509
policy evaluation. Configure the complete chain at the edge the device connects
to, including the asset terminator, not only at an upstream server.

### Check the presented chain and ATS

Before first use and after any ingress, certificate, TLS policy, CDN or proxy
change, check each device-facing hostname with OpenSSL 3. If you configured
`BREWMDM_MDM_DEVICE_ORIGIN`, check it independently of the public origin.
Use the port the device connects to and the system's PEM bundle of trusted
roots. Do not add the server's intermediate certificates to that bundle.

```sh
host=mdm.example.com
port=443
roots=/path/to/system-trusted-roots.pem
openssl s_client -connect "$host:$port" -servername "$host" \
  -verify_hostname "$host" -verify_return_error -showcerts \
  -CAfile "$roots" -no-CApath -no-CAstore </dev/null
```

OpenSSL does not fetch missing intermediates. Check that the `Certificate chain`
section lists the leaf and every required intermediate and that the output says
`Verify return code: 0 (ok)`. A missing intermediate fails verification and the
command. Configure the terminator to serve the complete chain and repeat the check.

For device-facing origins that accept a connection without a client certificate,
also check ATS from a supported Mac:

```sh
/usr/bin/nscurl --ats-diagnostics https://<device-facing-origin>
```

The `Default ATS Secure Connection` result must be `PASS`. An exception-based
pass does not satisfy the baseline. A pass on an older OS may rely on fetching a
missing intermediate, so it does not replace the presented-chain check.

### Check the asset origin

Keep these results separate for a mutual TLS asset origin:

1. **Presented server chain.** Use the chain check above at the asset hostname.
   The server chain can verify before the listener refuses the missing client
   certificate. If the output does not show the server chain and successful
   verification, mark the chain unverified. Do not infer it from a refusal.
2. **No-client-certificate refusal.** Confirm the listener rejects a connection
   without a client certificate. Look for a TLS rejection for the missing
   certificate, not a timeout or a generic connection failure. The control-plane
   [expiry probe](../guide/self-hosting/renewal-calendar.md#tls-chain-expiry-alarm)
   cannot prove this refusal. With TLS 1.3, the probe can finish its side of the
   handshake before the server rejects it. If the handshake fails on the probe's
   side, as can happen with TLS 1.2, the probe records no observation.
3. **Enrolled-device witness.** Use a supported enrolled device on its normal
   network path. Confirm that it authenticates with its own identity, fetches a
   declaration asset and reports the expected declaration status. Neither a
   verified server chain nor a no-client-certificate refusal proves delivery.

Keep mutual TLS and the existing access controls in place for these checks.

[macos-27-4]: https://developer.apple.com/documentation/macos-release-notes/macos-27_4-release-notes
[ios-27-4]: https://developer.apple.com/documentation/ios-ipados-release-notes/ios-ipados-27_4-release-notes
