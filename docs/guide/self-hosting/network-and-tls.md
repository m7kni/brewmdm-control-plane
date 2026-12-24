---
kind: guide
reader: operator
---

# Network and TLS

What devices and people connect to, which certificates they need and what may sit in front of the
server. The binding contract is in [MDM ingress and TLS requirements](../../security/mdm-ingress-and-tls.md);
this page turns it into a deployment shape.

## The control plane ends no TLS

The control plane listens on plain HTTP at `BREWMDM_HTTP_ADDR`. Put a TLS edge in front of it. The edge
can be a reverse proxy, a load balancer or a tunnel service that dials out to your edge; BrewMDM does not
care which. Do not alter the `Host` header on the way through, and keep the listener off the public
internet except through the edge.

## Hostnames

| Origin | Who connects | What it serves | Exposure |
| --- | --- | --- | --- |
| Public origin (`BREWMDM_PUBLIC_ORIGIN`) | People in a browser | The console and Owner API, and the sign-in callback | Put your own access control in front if you can. BrewMDM requires OIDC sign-in either way. |
| Device origin (`BREWMDM_MDM_DEVICE_ORIGIN`, optional) | Managed devices | The device protocol only: MDM check-in and connect, SCEP, ADE enrolment, downloads of packages the server hosts and the agent routes | Reachable from the public internet, because devices roam. |
| Asset origin (`BREWMDM_MDM_ASSET_ORIGIN`) | Managed devices | Declarative assets, with mutual TLS | Reachable from the public internet, with its own rules below. |

The asset hostname must differ from the public hostname. The device hostname must neither contain nor be contained in the other two.

**Use a device origin if you can.** It lets the console stay on a private or access-controlled path while
the device protocol alone is public. The server enforces its own method and path allowlist on the device
origin, so the console and Owner routes are not served there. Add your own path filter at the edge too,
as a second fence, and keep the console off the device hostname. Without a device origin, device URLs
use the public origin and the console shares that exposure.

The device origin must pass these paths to the server with no sign-in of its own, because a Mac cannot
answer one:

- `/agent/` and `/api/v1/agent/`, the management agent;
- `/app/v1/`, the management app;
- `/mdm/v1/` and `/.well-known/com.apple.remotemanagement`, Apple device management. A package the server
  hosts is downloaded from a signed address under `/mdm/v1/package-catalogue/`: do not cache it, and keep
  it out of access logs or redact the signature.

Choose all origins before you issue any enrolment profile. Enrolment profiles carry fixed URLs and
paths. Moving a listener is not the same as moving an origin: an enrolled device keeps the URLs it was
issued. See [first start](first-start.md) for what the first start binds.

## An identity-aware proxy in front of the console

If an identity-aware proxy such as Cloudflare Access guards the public origin, give each API token or
agent credential client its own way through, such as an Access service token, and send the BrewMDM
token as `Authorization: Bearer` beside it. The proxy may add its own cookie to the request it forwards;
Access adds `CF_Authorization`. BrewMDM refuses a bearer request that carries a cookie, except the cookie
names listed in Settings > Features under API tokens ("Proxy cookies to ignore on API token requests",
`apiTokens.ignoredProxyCookies`). The list ships with `CF_Authorization`; add your proxy's cookie name if
it uses another. Listed cookies are removed before BrewMDM reads the request. BrewMDM's own cookies can
never be listed, and an `Origin`, `X-CSRF-Token` or Fetch Metadata header still refuses a bearer request.

### GitHub webhook route

If you [compare soon after a push](../../configuration-from-git.md#compare-soon-after-a-push), GitHub
must reach `POST /api/v1/fleet-config/git-webhook` on the public origin without signing in to the proxy.
Exempt that exact path and method only. BrewMDM checks the signature of each delivery itself.

### Employee enrolment portal routes

The employee enrolment portal uses the HTTPS host of `BREWMDM_PUBLIC_ORIGIN`, not the device,
asset or documentation host. The browser needs these exact paths and methods:

| Method | Exact path | Purpose |
| --- | --- | --- |
| `GET` | `/enrol` | Enrolment and invitation document |
| `GET` | `/enrol-assets/portal.js` | Portal script |
| `GET` | `/enrol-assets/portal.css` | Portal stylesheet |
| `GET` | `/enrol-assets/space-grotesk-latin.woff2` | Portal font |
| `GET` | `/enrol-assets/space-grotesk-latin-ext.woff2` | Portal font |
| `GET` | `/enrol-assets/space-grotesk-vietnamese.woff2` | Portal font |
| `GET` | `/api/v1/user-enrolment` | Offers and progress |
| `GET` | `/api/v1/user-enrolment/sign-in` | Work account sign-in |
| `GET` | `/api/v1/user-enrolment/callback` | Work account sign-in return from the bound provider |
| `POST` | `/api/v1/user-enrolment/link-profile` | Invitation profile redemption |
| `POST` | `/api/v1/user-enrolment/profile` | Employee enrolment profile |
| `POST` | `/api/v1/user-enrolment/sign-out` | End the portal session |
| `POST` | `/api/v1/user-enrolment/agent-setup` | Optional same-origin agent setup |
| `GET` | `/api/v1/user-enrolment/agent-package` | Optional same-origin agent installer |

The server also answers `HEAD` on the portal document and static assets; the browser flow does not
need it. The portal uses neither the console document nor `/assets/`. Do not make exceptions for
path prefixes, other hosts or other methods based on this table.

The portal returns through its own callback. The existing `GET /api/v1/auth/oidc/callback` still
serves only console sign-in and step-up, and is not part of the portal contract. Keep the existing
access policy in place; adding this route does not change it.

## Certificates

Every origin a device uses must meet [Apple's App Transport Security baseline](../../security/mdm-ingress-and-tls.md#self-hosting-tls-requirement).
At the edge for each device-facing origin, including the asset terminator, serve the publicly trusted
leaf certificate and every intermediate needed to reach a trusted root. You can omit the root from
the handshake. The macOS, iOS and iPadOS 27.4 beta notes say those systems no longer fetch missing
intermediates from the certificate's Authority Information Access URL during TLS handshakes.

Before first use and after changes to the edge, certificates or TLS policy, run the
[presented-chain and ATS checks](../../security/mdm-ingress-and-tls.md#check-the-presented-chain-and-ats).
Use the OpenSSL check even if the Mac's ATS diagnostic passes. Point `-CAfile` at the distribution's
trusted roots bundle (on Fedora and RHEL, `/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem`).

Obtain and renew the certificates with your ACME client or certificate authority. BrewMDM does not
manage them. See the [TLS chain expiry alarm](renewal-calendar.md#tls-chain-expiry-alarm) for what
BrewMDM observes and which certificates you need to monitor independently.

## Device protocol requests must pass through unchanged

Check-in, connect and SCEP behave the same through a direct connection, a CDN, a proxy or a second
proxy. They do not ask for a client certificate and do not trust a forwarded one. Check-in and connect
are authenticated by a detached signature in the `Mdm-Signature` header, so the edge must forward that
header and the request body untouched.

## Asset origin: mutual TLS you terminate yourself

Apple devices fetch declarative assets over TLS using their own identity certificate as the client
certificate. The asset service authenticates the device by that certificate, so the connection that
carries it has two requirements.

- **TLS ends at a terminator you run, with nothing in front that ends TLS.** A CDN or any proxy that
  ends TLS before the terminator would hide the client certificate. A TCP-level SNI passthrough in front
  is fine: it reads only the ClientHello, forwards the stream and ends nothing. It needs no PROXY protocol
  and no extra port. If the passthrough health-checks the terminator, use a plain TCP check or none: a
  check the terminator refuses marks it down, and the passthrough then drops every connection,
  including the ACME challenge.
- **The terminator verifies the device certificate**, requiring one that chains to the public SCEP chain
  (the root, the issuing certificate and any intermediates between them). After a move to
  [another hierarchy](../../mdm-scep-bootstrap.md#move-an-instance-to-another-hierarchy) it must trust
  both chains while identities from the earlier one are in use. With an
  [external enrolment CA](external-enrolment-ca.md) it must trust that CA's chain and the built-in chain,
  because attested identities and devices that have not renewed still use the built-in one. It strips
  any client-supplied
  `X-Forwarded-Tls-Client-Cert` header (and aliases of it), then sets that header itself to the standard
  base64 DER encoding of the verified leaf certificate before passing the request to the asset service.
  It should also accept only the exact asset hostname in both SNI and `Host`, allow only `GET` for the
  asset path shape and reject request bodies.

Two small processes from the same image serve this.

- `brewmdm-mdm-assets` listens at `BREWMDM_MDM_ASSET_ADDR`. Only the terminator may reach that address.
  It has its own database login, with `sslmode=verify-full` as the only query parameter, and reads the
  asset keyring. It trusts the forwarded certificate header only because nothing but the terminator can
  reach it.
- `brewmdm-mdm-deny` listens at `BREWMDM_MDM_DENY_ADDR`. Route the `/mdm/v1/assets/` subtree on the
  ordinary device and public hostnames to it. It answers every request with a bare 400 and has no
  database, so a client that sends a forged certificate header to the wrong host reaches nothing.

The asset hostname's server certificate must be publicly trusted. If you obtain it with ACME, use the
TLS-ALPN-01 challenge: the terminator's first stage can read the ClientHello and send a hello that
offers the `acme-tls/1` protocol to your ACME client and everything else to the mutual-TLS stage. That
works through an SNI passthrough and needs no DNS credential.

You do not need the listener to start the server. The asset origin must be set for the device services to
start, but declarative assets reach devices only once the sidecars and terminator exist. Until then,
assign no asset-backed declarations.

## What the host must reach

Allow the outbound destinations in [requirements](requirements.md#outbound-network-access). The host
needs a route out that is not an internal-only network, because the control plane calls Apple, the
identity provider and the signing service directly.
