# DDM asset DataURL authentication

This is the design record for how a device proves its identity when it fetches a declarative asset. A
detached signature over an empty GET body can be copied between URLs and times, so it does not prove
possession of the device key for the current request. See [MDM ingress and TLS](../security/mdm-ingress-and-tls.md)
for how it works today.

## Selected mechanism

Select TLS client-certificate authentication for declarative asset GETs and keep
`Payload.Authentication` explicit as `{"Type":"MDM"}`. Do not accept
`Mdm-Signature` on the asset route. A copied signature header, browser session,
bearer token, URL locator, or unauthenticated `Type: None` is not an alternative.

Apple's [declarative-management integration guide](https://developer.apple.com/documentation/devicemanagement/integrating-declarative-management)
states that the device fetches asset data over TLS with its device identity
certificate. The [asset authentication definition](https://developer.apple.com/documentation/devicemanagement/assetdataauthenticationobject)
also says that `MDM` semantics include that certificate. A successfully completed
TLS handshake establishes possession of the private key for the current TLS
session, so it removes the transferable empty-body credential of a
detached signature.

This is a narrow exception to the detached-signature ingress decision. Check-in,
connect, SCEP, discovery, and every other route keep their current hostname,
listener, and authentication. In particular, `/mdm/v1/checkin` and
`/mdm/v1/connect` continue to authenticate the signed request body and never
consume a forwarded TLS certificate.

## Dedicated asset TLS boundary

TLS client authentication cannot be selected by HTTP path. Traefik chooses TLS
options during the handshake from SNI, before the request path exists; associating
different TLS options with path routers on the same hostname conflicts and falls
back to the default unless strict conflict handling rejects the routers. See
Traefik's [TLS-option server-name association](https://doc.traefik.io/traefik/reference/routing-configuration/http/tls/tls-options/#server-name-association).
The asset route therefore requires a dedicated hostname, not a path-only change
on the control-plane hostname.

The deployment contract is:

- a new required `BREWMDM_MDM_ASSET_ORIGIN`, containing only an exact HTTPS
  origin on port 443 and using a hostname different from
  `BREWMDM_PUBLIC_ORIGIN`;
- a separate hostname for each environment, never proxied by a CDN or another TLS
  terminator;
- the existing Traefik `websecure` listener on `:443`, with an asset HTTP router
  whose rule is exactly the configured asset `Host`. The asset host serves no
  other application, so every HTTP request whose SNI and Host both select the
  asset TLS option reaches the same handler and malformed paths cannot fall
  through to Traefik's 404;
- a dedicated per-environment TLS option on that router
  with
  `clientAuth.caFiles` containing the public SCEP trust chain for every still-live
  issued identity and `clientAuth.clientAuthType: RequireAndVerifyClientCert`;
- the matching public server certificate selected explicitly on each router.
  Defining router TLS replaces entrypoint TLS rather than merging with it, so the
  router must name both its TLS option and the applicable resolver or static
  certificate arrangement;
- `core.strictTLSOptions: true`, so a future conflicting TLS-option mapping fails
  closed instead of losing mTLS through default-option fallback;
- a `passTLSClientCert` middleware with only `pem: true` on the asset router.
  See the current [`passTLSClientCert` format](https://doc.traefik.io/traefik/reference/routing-configuration/http/middlewares/passtlsclientcert/).

The asset origin is a direct connection to the trusted bundled ingress. A
customer CDN, reverse proxy, or second TLS terminator in front of it is not a
supported topology. Such a hop would terminate the proof and turn a forwarded
certificate header back into caller-controlled data. Deployments unable to give
the device a direct asset origin remain unable to enable asset delivery; they do
not fall back to detached signatures.

The CA file mounted into Traefik is a separate public-only bundle. Traefik gets no access to the existing SCEP CA material and the mount is not the control
plane's `runtime.json`, both of which contain the private issuing key. CA rotation
must retain every public issuer needed to validate an identity that the
application can still consider live, then remove it only after those identities
are expired or revoked.

## Exact trusted application input

Traefik v3.7.13 terminates the verified client-authenticated TLS session. Its
[`passTLSClientCert` implementation](https://github.com/traefik/traefik/blob/v3.7.13/pkg/middlewares/passtlsclientcert/pass_tls_client_cert.go)
replaces the canonical
`X-Forwarded-Tls-Client-Cert` header with a comma-separated sequence of the
session's peer certificates. Each item is the base64 certificate payload with PEM
delimiters and newlines removed; the first peer certificate is the presented leaf.

The asset handler may trust only that canonical header received on the internal
service selected by the asset router. Before reading it, the handler must reject
any request header name containing a character outside letters, digits, and
hyphens. That scoped check rejects underscore, dot, and other aliases which some
backends can collapse onto a Traefik-managed identity header, without changing
header parsing on check-in or connect. The risk and relevant character set are
described by Traefik's current
[header-alias contract](https://doc.traefik.io/traefik/reference/install-configuration/entrypoints/#aliasheadersstrategy).

The handler must then require one canonical header field-value, split the
documented certificate sequence, reconstruct and parse the first certificate,
and use its exact DER bytes. It must reject an absent, empty, duplicate,
malformed, non-leaf, or oversized value before asset-dependent work. It must not
authenticate from `X-Forwarded-Tls-Client-Cert-Info`, subject, issuer, serial
number, SAN, or any other caller-supplied identity. Neither ingress nor the
application may record either certificate header in logs, traces, request
captures, or error evidence.

Future deployment must expose that internal asset service only to Traefik on a
dedicated per-environment Docker network, with no host-published diagnostic port
and no other container attached. The ordinary application listener must not
accept the certificate header as asset authority. These conditions, Traefik's
removal/replacement of the canonical header, and the handler's rejection of alias
header names make the forwarded DER a statement by the trusted TLS terminator
rather than by the external caller. If those conditions cannot be enforced, TLS
must instead terminate in the application and the handler must read
`request.TLS.PeerCertificates[0].Raw`; a raw forwarded header is never a fallback.

The ordinary control-plane host requires a different service boundary. A
higher-priority router matching that host and the complete `/mdm/v1/assets/`
subtree must terminate at a separately deployed and composed denial-only HTTP
service process and listener, not the regular control-plane process. That
service has no database pool, identity repository, asset repository, object
storage client, or route to the trusted asset service's internal network. It is
not the asset handler in a mode with certificate forwarding disabled. It ignores
all request headers and unconditionally emits the refusal specified below before
any identity, enrolment, declaration, or asset code can run. A supplied canonical
`X-Forwarded-Tls-Client-Cert` header, any alias spelling, and any syntactically
valid certificate value are therefore irrelevant rather than untrusted inputs
which might reach an authentication branch. The denial listener has no
host-published port. Traefik and this denial-only service may share only a
dedicated denial network; the trusted asset network has only Traefik and the
asset service attached.

Current issued device identities have digital-signature and key-encipherment key
usage and no extended-key-usage restriction. Source currently describes them as
signature-only identities. Selecting this mechanism deliberately reopens that
purpose for the asset path, but it does not prove that an enrolled Apple device
will select the current certificate or that Traefik will receive the expected
chain. Before opening the route, an interoperability check must show that the
first forwarded DER is byte-for-byte the same leaf already persisted for that
device. A mismatch means the route must stay closed. Do not add an
extended key usage by assumption.

## Binding the certificate to one issued identity

For every successfully terminated asset TLS session, hash the forwarded leaf's
exact DER with SHA-256. In one consistent database transaction, require all of the
following before reading bytes or asset-derived metadata:

1. `mdm_scep_identities` contains the same digest and exact DER, the identity is
   unexpired and unrevoked, and its persisted device-channel binding is present.
   Trust-chain acceptance at Traefik is necessary but is not enrolment authority.
2. Exactly one live `mdm_certificate_auth_associations` channel uses that digest.
   A signer associated with multiple live channels is denied. Do not choose the
   first association, infer a user channel from a device certificate, or grant
   the union of device and user assignments. User-channel asset delivery remains
   unsupported until a separate authenticated channel mechanism is reviewed.
3. Exactly one completed, enabled, not-checked-out, DDM-enabled enrolment is
   established from that authenticated channel independently of the URL.
   Provisional Authenticate/TokenUpdate rights and certificate subject fields are
   not authority.
4. The declaration UUID in the URL identifies an asset declaration currently
   assigned to that exact enrolment. Unknown, wrong-class, stale, and unassigned
   identifiers all take the same refusal path. Never probe a global asset row
   before applying the assignment predicate.
5. The same transaction verifies the complete stored media type, byte length,
   bytes, and SHA-256 triple before the response starts. Revocation or
   unassignment committed before this read denies. A completed authorised read
   may finish transmitting after concurrent unassignment, but every later GET
   re-authenticates and re-authorises.

The current `PostgresEngine.Asset` helper verifies an assignment-scoped stored
triple but does not establish this identity boundary. Future implementation must
compose the whole read without broadening that helper's authority.

## HTTP, TLS, and wrong-listener behavior

TLS failures occur before HTTP and therefore have no HTTP status or body. A
missing certificate, an untrusted chain, or failure of the TLS proof closes the
asset-host handshake. This is not a 400 response and must not be represented as
one in evidence.

A request for the asset host sent over a TLS session whose SNI selected the
ordinary control-plane TLS options is rejected by Traefik with 421 before the
application router can dispatch to either backend. This ingress-generated 421 is
outside the application HTTP response-shape contract: this decision does not
claim that its body is empty or that Traefik adds `Cache-Control: no-store`. It
must nevertheless be path- and resource-independent, perform no backend request,
and reveal no identity or asset state; ingress evidence records it separately
from an application refusal. The zero-body and no-store requirements below begin
only after Traefik dispatches a request to the denial-only service or the trusted
asset service.

A request to `/mdm/v1/assets/` on the ordinary control-plane host must be
captured by the higher-priority denial router and sent only to the separate
denial-only service described above. That service returns `400`, a zero-byte body,
`Content-Length: 0`, and `Cache-Control: no-store` for every method, path, body,
and header combination under the subtree, with none of the resource-derived
headers prohibited below. It must never invoke identity or asset lookup, reach
the trusted asset service, be served by `/mdm/v1/connect`, redirect to the asset
host, or change behavior for a spoofed canonical or alias certificate header.

After a valid asset-host TLS handshake reaches the handler, preserve these exact
responses:

| Condition | Status and body |
| --- | --- |
| Presented leaf is not one current unambiguous admitted identity; identity/enrolment disabled, expired, revoked, checked out, not DDM-enabled, or channel mismatched | `400`, zero bytes |
| Unknown/unassigned asset, wrong declaration class, stale selector, malformed asset path/query, nonempty body, or unsupported method including HEAD | The same `400`, zero bytes |
| A dependency is unavailable and authorisation cannot complete | `503`, zero bytes; never serve cached bytes |
| Asset integrity/storage failure after identity and assignment are proven | `503`, zero bytes; no stored metadata |
| Authorised assigned asset with verified stored triple | `200`, complete bytes with exact Content-Type and Content-Length |

Never substitute 401, 403, or 404 for an HTTP refusal in this table. Existing
check-in declaration-not-found behavior is unrelated and unchanged.

Every application HTTP response under the asset subtree sets
`Cache-Control: no-store`. Refusals set `Content-Length: 0` and carry no
asset-derived Content-Type, ETag,
Last-Modified, Content-Range, Location, WWW-Authenticate, explanatory body, or
resource-dependent header. No redirect, shared cache, conditional 304, partial
206, automatic HEAD, or cache shortcut may bypass authorisation. Ingress caching
is disabled. An unauthorised caller receives the same HTTP status, body, and
header shape for an existing assigned asset, an existing unassigned asset, and an
unknown asset. Authenticate before asset-dependent work and use one
assignment-scoped lookup for every absent or unauthorised declaration. During
implementation, compare denial timing across those cases and remove
resource-existence-dependent work; this is not a claim of constant-time database
execution. A 503 must never reveal global asset existence before assignment is
established.

## Resulting declaration DataURL

The route grammar is now fixed:

```text
https://<configured-asset-host>/mdm/v1/assets/<lowercase-canonical-declaration-uuid>
```

The origin is the configured `BREWMDM_MDM_ASSET_ORIGIN`. The final path component is the immutable
`mdm_declarations.id` of the `com.apple.asset.data` declaration, not its public
identifier and not an enrolment identifier. There is no userinfo, query, fragment,
credential, raw device/user identifier, or redirect. The same immutable DataURL
may appear in declarations for several assignees because authentication selects
one enrolment before assignment lookup. Changed bytes require a new URL. The
file saved with a declaration is addressed by the declaration UUID. A replacement
file, saved as a new revision of the same declaration and identifier, is stored in
`mdm_declaration_asset_revisions` and addressed by that revision's UUID, so the
bytes behind every issued Reference never change and a device holding an earlier
Reference still fetches the bytes it was told to hash. Credential replacements are
sealed under the revision UUID.

`Payload.Reference.ContentType`, `Size`, and `Hash-SHA-256` must match the stored
triple and the eventual 200 response exactly. See Apple's
[asset data reference](https://developer.apple.com/documentation/devicemanagement/assetdatareferenceobject).

A secret asset (`com.apple.asset.credential.userpassword`, issue #369) is the one
exception: its Reference carries only `DataURL` and `ContentType`. Apple marks
`Size` and `Hash-SHA-256` optional, an unsalted digest of a short JSON credential is
an offline password verifier, and the size gives the password's length. The stored
triple in `mdm_declaration_assets` still binds the 200 response.
