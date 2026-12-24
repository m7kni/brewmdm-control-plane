---
kind: guide
reader: operator
---

# Identity provider

OpenID Connect is the only way into the console. BrewMDM keeps no local passwords, emailed sign-in links
or recovery links. Use any provider that meets the requirements below. This page says what to register,
what to hand the server and how the secrets must be encoded.

## What the provider must support

- Discovery at `<issuer>/.well-known/openid-configuration`, reachable from the control plane.
- The authorisation code flow with PKCE (`S256`), for a **confidential** client that authenticates to
  the token endpoint with its client secret in an HTTP Basic header.
- ID tokens that carry the claims below. BrewMDM asks only for the `openid` scope, and for `email`
  during first Owner setup.
- Re-authentication on request. In-session step-up sends `prompt=login` and `max_age`, and needs the ID
  token to carry a fresh, whole-second `auth_time`. Step-up happens in place and never signs the user
  out. A provider that omits `auth_time` can sign people in but cannot confirm sensitive actions.

## Register one application per environment

1. Create an application (client) registration for this environment only. Never share a registration
   or its secret between environments: a secret from one must not work against another.
2. Register `/api/v1/auth/oidc/callback` on the public origin for console sign-in.
   If you use the employee portal, also register `/api/v1/user-enrolment/callback` there.
   Add the device callbacks below for the methods you use. Register each
   complete HTTPS address, including any port, without a trailing slash.
3. Choose the authorisation code flow. Create a client secret and copy it when it is shown, because most
   providers show it once.
4. Assign access to the people who should use the console or the employee enrolment portal. Restrict
   assignment at the provider; BrewMDM still checks console roles and portal eligibility separately.
5. Note the issuer URL and the client ID.

Use the MDM device origin for these additional callbacks on the same client.

| Enrolment method | Callback path |
| --- | --- |
| [Setup Assistant web sign-in](../apple-mdm-onboarding/index.md#require-web-sign-in-in-setup-assistant) | `/mdm/v1/ade/auth/callback` |
| [Platform SSO](../../mdm-enrolment-profile.md#platform-sso-during-setup-assistant) | `/mdm/v1/ade/psso/callback` |
| [Account-driven enrolment](../apple-mdm-onboarding/index.md#account-driven-enrolment) | `/mdm/v1/account-driven/employee/callback` |

## Values you give the server

| Setting | Notes |
| --- | --- |
| `BREWMDM_OIDC_ISSUER` | The exact issuer. No query, fragment, user info or explicit `:443`. |
| `BREWMDM_OIDC_CLIENT_ID` | The client ID, exactly. |
| `BREWMDM_OIDC_REDIRECT_URI` | The public origin plus `/api/v1/auth/oidc/callback`. The portal callback is derived from the same origin. |
| `BREWMDM_OIDC_CLIENT_SECRET_MATERIAL` | The encoded secret, as below. |
| `BREWMDM_OIDC_CLIENT_SECRET_REFERENCE` | A name in the form `secret://oidc/console`. |
| `BREWMDM_OIDC_CLIENT_SECRET_VERSION_LOCATOR` | A version such as `version/1`. |
| `BREWMDM_OIDC_ATTEMPT_KEY` | A separate [random key](credentials-and-tokens.md#generate-your-own-keys). |
| `BREWMDM_OIDC_ATTEMPT_KEY_REFERENCE` | A versioned name such as `attempt-key://oidc/sign-in/version/1`. |

Keep the prefixes and slashes exactly as shown. Replace `console` and `sign-in` with names
made of ASCII letters, digits or `-._~`. Each version is a positive decimal integer without
leading zeros. The references identify the material you supply separately. The server
does not fetch secrets from these addresses. Keep the names, versions and matching values
together for restarts and recovery.

### Encode the client secret

The server reads the client secret through the same canonical-secret rule as its generated keys: the
value must be **unpadded base64url**, and it decodes that text to get the bytes it sends to the provider.
Encode the original bytes once, even when the secret already looks like base64url.
A raw secret that happens to pass the format check will decode to different bytes.
The first token exchange can then fail even after a successful startup.

```sh
# Use a protected input file containing the exact secret bytes, with no final newline.
umask 077
openssl base64 -A < client-secret | tr '+/' '-_' | tr -d '=' > client-secret.encoded
```

Store the encoded value privately and use it for the server. Treat both files as
secrets and remove the working copies once you have saved what you need.

## The first Owner

On a fresh install, set `BREWMDM_OIDC_FIRST_OWNER_EMAIL` to the exact bare email address the provider
will put in the ID token of the first Owner. The first sign-in whose token carries that address becomes
Owner, even if the provider's `email_verified` is false or missing, so restrict assignment at the
provider and make sure only that person can assert that address for this client. Remove the setting
afterwards. Just-in-time admission starts disabled, so anyone else is refused until an Owner grants
access. Follow the [first Owner runbook](../../runbooks/first-owner-bootstrap.md) for the check.

## The emergency Owner (optional)

A reserved Owner exists for the case where everyday Owners are locked out. It needs the same provider as
everyone else. It is not outage recovery, and it cannot be provisioned by SCIM.

Set the subject and claim name together. The exact claim value is optional for the application.
If you are not configuring emergency access, leave all three inputs unset, not blank.

- `BREWMDM_OIDC_BREAK_GLASS_SUBJECT`: the provider's subject (`sub`) for the reserved account, as the
  provider issues it to this client. Subjects are often client-specific, so read it from a real ID
  token for this registration.
- `BREWMDM_OIDC_BREAK_GLASS_CLAIM`: the name of a dedicated top-level ID token claim that you configure
  the provider to emit for that account only. It must be printable ASCII with no space, quote or
  backslash, and not a standard OIDC, profile, group or role claim.
- `BREWMDM_OIDC_BREAK_GLASS_CLAIM_VALUE` (optional): one exact string. The server then accepts the
  claim as that string, or as a list holding only that string. A JSON `true` is always accepted.

Many providers send a custom claim as a list of strings, for example `["True"]`, rather than a JSON
boolean. The server would refuse that without the value setting, so check the real ID token for the
reserved account before first start and set the value to the exact string the provider sends. Set the
value as raw text: no quotes, no list brackets, no trimming or case folding. The application accepts
an omitted value for a Boolean entitlement, but a deployment template can require an exact string.

## The binding is stored, and changing it is a procedure

At first start the server binds the issuer, client, redirect and custody to the database. A restart with
unchanged inputs does not contact the provider. Changing the issuer, client, secret or emergency settings
later is a deliberate two-step change, `brewmdmd oidc-config preflight` then `apply`, described in
the [operator guide](../../operator-guide.md#oidc-startup-binding). Rotating the client secret uses it
too. Keep the same inputs available on every restart, including after a restore.
