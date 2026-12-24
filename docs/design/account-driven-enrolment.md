# Account-driven enrolment

A matched active directory user qualifies automatically. No user is created and the web enrolment
page's optional group restriction stays on that page.
See [operator setup](../guide/apple-mdm-onboarding/index.md#account-driven-enrolment).

## Sources

Apple, read on 2026-12-12:

- [Onboarding users with account-driven enrollment](https://developer.apple.com/documentation/devicemanagement/onboarding-users-with-account-driven-enrollment)
- [Implementing the simple authentication account-driven enrollment flow](https://developer.apple.com/documentation/devicemanagement/implementing-the-simple-authentication-account-driven-enrollment-flow)
- [Discover Authentication Servers](https://developer.apple.com/documentation/devicemanagement/get-.well-known-com.apple.remotemanagement)
- [Assign Account-Driven Enrollment Service Discovery](https://developer.apple.com/documentation/devicemanagement/assign-account-driven-enrollment-profile)
- [Account-driven enrollment methods with Apple devices](https://support.apple.com/guide/deployment/account-driven-enrollment-methods-dep4d9e9cd26/web)

Identity, read on 2026-12-12:

- [Microsoft identity platform ID token claims reference](https://learn.microsoft.com/en-us/entra/identity-platform/id-token-claims-reference)
- [Develop a SCIM endpoint for user provisioning from Microsoft Entra ID](https://learn.microsoft.com/en-us/entra/identity/app-provisioning/use-scim-to-provision-users-and-groups) (default mapping of `userPrincipalName` to `userName`)
- [RFC 7643, SCIM core schema](https://www.rfc-editor.org/rfc/rfc7643) (`userName` is not case-exact)

Numeric bounds come from the pinned protocol module's `accountdriven` package: a
32-byte access token, a 900 second token lifetime, a 600 second ceremony, a 1 MiB request body, a
64 KiB signature, one signer, eight certificates, 3 active ceremonies per account and an
authentication start burst of 5 (refill 60 s) per account. The bounds on requests whose sender is not
yet known belong to this server and come from `internal/clientaddr/enrolment-admission-limits.v1.json`
(see step 2). The per-account bounds are keyed to the verified identity, so they
apply at the identity callback, not at start (see step 4).

## Scope

- Mac, iPhone and iPad. Apple TV and Apple Watch have no account-driven enrolment; visionOS is not
  offered yet. Shared iPad is excluded by Apple.
- Account-driven User Enrolment (`BYOD`) and account-driven Device Enrolment (`ADDE`), chosen per
  model family in Settings.
- Apple's simple authentication flow (`apple-as-web`) only. The OAuth 2 flow and Enrollment SSO are
  out of scope: Enrollment SSO needs an App Store single sign-on app with Apple's
  enrollment-sso-capable entitlement, and none exists, so BrewMDM never sends `X-Apple-MDM-ESSO`.
- Supervision follows Apple, not the method name: a Mac on account-driven Device Enrolment is
  supervised, a Mac on User Enrolment is not, and neither iPhone nor iPad mode confers supervision.
  BrewMDM records observed supervision from the device and never infers it from discovery.

## Flow

Each step names what binds it to the step before. Together they bind the device that started, the
browser that authenticated and the account that was matched.

### 1. Discovery (implemented)

The device splits the identifier the person typed at the last `@` and fetches
`https://<domain>/.well-known/com.apple.remotemanagement?user-identifier=...&model-family=...`.
BrewMDM answers on its device origin:

```json
{"Servers":[{"Version":"mdm-byod","BaseURL":"https://<device origin>/mdm/v1/account-driven/enrol"}]}
```

- Keys are Apple's: `Servers` with exactly one entry holding `Version` and `BaseURL`; `mdm-byod` is
  User Enrolment and `mdm-adde` is Device Enrolment.
- `BaseURL` comes from the configured device origin, never the request's Host header.
- `model-family` selects that family's mode. An unoffered or unknown family is a bare 404.
- A request without `model-family` is answered only when every offered family has the same mode.
  Apple says a static redirect from the organisation's web server does not carry the query on, so
  this case is real; guessing between different modes is never done.
- A duplicated `model-family` or `user-identifier`, or a malformed query, is a bare 400. Any method
  but GET is a 405. An unreadable offer is a bare 503, never an offer.
- `user-identifier` is not authentication. The handler never reads, echoes, logs or stores it.
- `Cache-Control: no-store` on every answer. The `/MDMServiceConfig` handler stays as it is.

Where the document is hosted is the organisation's choice, as Apple describes it:

- the organisation's own web server, serving it or redirecting to BrewMDM;
- Apple Business, which answers the device's fallback request (iOS 18.2, iPadOS 18.2, macOS 15.2
  and later) after the organisation's domain returns an error. This alternative requires separate registration with Apple Business;
- the BrewMDM device origin itself, when that host is the account domain.

### 2. First enrolment request and challenge

The device posts a property list signed with its built-in identity (`LANGUAGE`, `PRODUCT`,
`VERSION`) to `BaseURL`.

- The body and signature are bounded by the protocol limits before parsing. The signature is
  verified with the existing pinned `machineinfo` CMS verifier and its pinned Apple root, the same
  trust ADE MachineInfo uses, through a parser for these three keys. No system trust store, SCEP root
  or other root substitutes for it. A malformed or untrusted body is a bare 400 before anything is
  written. BrewMDM verifies an attached CMS body. Device qualification remains outstanding.
- `VERSION` is a build, not an OS version, and is never compared numerically with a floor.
- The platform and family come from `PRODUCT` through `platform.ClassifyProduct`. A family that
  Settings does not offer is a bare 403, Apple's documented way to stop the flow.
- Without an `Authorization` header the server writes one ceremony row (state `challenged`) holding
  SHA-256 digests of the exact body bytes and of the signer certificate, the family, the mode, the
  digest of a fresh 32-byte start reference and an expiry 600 seconds out, then answers:

```text
HTTP/1.1 401 Unauthorized
WWW-Authenticate: Bearer method="apple-as-web", url="https://<device origin>/mdm/v1/account-driven/authenticate/<start reference>"
```

Each client address has its own allowance of 60 starts and 300 requests a minute. An IPv6 /64 counts as
one address, and the addresses of one /56 share 300 starts and 1500 requests. Clients whose address
the server cannot know share 600 starts and 3000 requests, which no known address spends. The server
checks these before it reads the request, so a refusal costs no signature check, row or audit event.

A larger allowance covers the whole server: 3000 starts a minute and 30000 active ceremonies. The store takes a
transaction advisory lock on one global key before it counts live ceremonies and inserts, so two
requests cannot both take the last slot. The account is not known until step 4: Apple's request carries
no user identifier, and the identifier added at step 3 is only a hint.

Apple's signed body (`LANGUAGE`, `PRODUCT`, `VERSION`) has no nonce, so the same request can arrive
more than once. Every arrival counts against the address that sent it. Maintenance removes unfinished
ceremonies each minute once they have expired.

### 3. Authentication start

The device opens the URL in its authentication session, adding `user-identifier`. The start handler:

- admits the start reference once (`challenged` to `started`), exactly as Platform SSO does
  (docs/design/ade-platform-sso-enrolment.md, D3 and D4): the reference in the path stops being a
  credential at once, and a host-only `__Host-` binding cookie, whose digest replaces the
  reference's, ties completion to this browser;
- records the identifier, lower-cased, as the claimed account after checking it is printable ASCII
  `user@FQDN` within the protocol's bounds. It is a hint: no limit or decision is keyed on it before the
  callback verifies it;
- hands the attempt to an account-driven sibling of `oidc.PlatformSSOProvider`: the same
  startup-bound OIDC client, PKCE, nonce, single-use state and browser correlation, with its own
  attempt domain so no other flow's state can complete it, and the identifier as `login_hint`.

### 4. Identity callback

The provider returns to `/mdm/v1/account-driven/employee/callback` as a top-level GET. After the
existing exchange and ID token checks (signature, issuer, audience, expiry, nonce, authorised party),
one transaction:

1. locks the existing OIDC identity and user on the startup-bound connection, checks that both
   are active and the startup binding is current. It creates no user, session, CSRF token or
   role and does not call console sign-in completion;
2. matches the claimed account to the directory, not to the token. It reads the SCIM identity
   provisioned for the locked OIDC identity (`scim_identities`, by `oidc_identity_id`, on the
   startup-bound connection) and requires it to be active and its `user_name`, lower-cased, to equal
   the claimed account. No SCIM identity, an inactive one or a different `user_name` is refused and
   audited. No ID token claim (`email`, `preferred_username`, `upn`) is read for this decision (see
   "Account matching" below);
3. applies the per-account start bucket and the per-account cap of active ceremonies, keyed by the
   verified OIDC identity. The store takes a transaction advisory lock on that identity's key before it
   counts the identity's unredeemed, unexpired `authenticated` ceremonies, so the cap holds under
   concurrent callbacks;
4. moves the ceremony from `started` to `authenticated` for this browser binding only, and stores
   the SHA-256 of a fresh 32-byte access token with an expiry 900 seconds out, the OIDC identity, its
   user and the SCIM identity. The database refuses the move unless the SCIM identity is active,
   belongs to that OIDC identity and user, and its lower-cased `user_name` equals the stored account,
   and unless the ceremony's 600 second expiry has not passed at the database clock;
5. checks the ID token had not expired at the database clock after that row was locked.

The approval audit commits with that transition. Issuance and its audit also commit together.
Refusals are recorded separately so a rolled-back grant cannot discard its audit.

Then it answers `308` to
`apple-remotemanagement-user-login://authentication-results?access-token=<token>` with
`Cache-Control: no-store` and `Referrer-Policy: no-referrer`, and clears the binding cookie. That
Location is BrewMDM's only credential-bearing URL. The upstream ID token never leaves the
server and is never the MDM credential.

#### Account matching

Apple says the service "needs to maintain the mapping between the user identifier that starts the
enrollment flow and the assigned Managed Apple Account", and "for federated Managed Apple Accounts, the
two identifiers are the same". BrewMDM keeps that mapping in the directory it already trusts:

- The sign-in provider is the startup-bound Entra connection, the one Platform SSO uses. Microsoft's ID
  token reference says `email` must never be used for authorisation and `preferred_username` cannot be
  used for authorisation decisions, and v2 tokens carry no default `upn` claim. A token claim is
  therefore never the match.
- The SCIM identity is written by the organisation's provisioning job, keyed to the immutable OIDC
  identity (`scim_identities.oidc_identity_id` is unique), and its `userName` is the user principal
  name in Entra's default attribute mapping. SCIM declares `userName` case-insensitive (RFC 7643), so the
  comparison is lower-case. Only printable ASCII is accepted on either side, so lower-casing has one
  meaning in Go and in PostgreSQL.
- This matches the claimed account to the user principal
  name from an administrator-controlled source instead of a token claim.
- Requirements this places on the organisation, stated in Settings and the operator guide: users who
  enrol this way are provisioned by SCIM, and Apple Business is federated with the same Entra tenant,
  so the Managed Apple Account, the identifier the person types and the SCIM `userName` are the same
  string. A user with no SCIM identity, or a non-federated Managed Apple Account whose name differs, is
  refused. A per-user mapping for non-federated accounts is not offered.

#### Which expiry governs what

- The ceremony's 600 second expiry, from the challenge, governs start and callback: both must happen
  before it at the database clock.
- The token's 900 second expiry, from the callback, alone governs redemption at step 5. A ceremony
  whose 600 seconds have passed can still be redeemed while its token is live; that is the window the
  protocol limits give the device to repeat its request.

### 5. Second enrolment request and profile

The device repeats the same signed body with `Authorization: Bearer <token>`.

- The body and signature are bounded and the signature is verified again with the pinned root, exactly
  as at step 2, before the token is looked up. A digest match alone is never taken as proof of the
  signer.
- Exactly one Bearer header with a token of the protocol's shape is required.
- The token must name an `authenticated` ceremony whose token expiry has not passed at the database
  clock and whose body digest and signer digest equal this request's. The family's mode in Settings
  must still be the ceremony's.
- Any request that carries an `Authorization` header and fails one of these checks, including a spent
  or expired token, gets a bare 401 without `WWW-Authenticate`. It never mints a new challenge and never
  changes the ceremony (as Platform SSO D5). Apple's page says an invalid token must be rejected with a
  suitable HTTP error, which ends the attempt on the device. Only a request without an
  `Authorization` header is challenged (step 2).
- The profile issuance transaction spends the token (`authenticated` to `redeemed`) just before it
  commits, after rechecking that the identity is still admitted and its SCIM identity still matches. A
  failure before the commit leaves the token for the device's retry. A response lost after the commit
  spends it: the device's retry with the spent token gets the bare 401 above, the device ends the
  attempt, and when the person starts again the device sends a fresh request without a token, which is
  challenged afresh (the same outcome as Platform SSO D1). Two racing requests cannot both commit.
- The profile is the existing `enrol` generator's `adde` or `byod` variant with
  `EnrollmentMode` and `AssignedManagedAppleID` set to the matched account. A `BYOD` profile has no
  `AccessRights` key. It carries the same one-time SCEP challenge as every issued profile and is
  served as `application/x-apple-aspen-config`.

### 6. After the profile

The device signs in to the Managed Apple Account named in the profile; Apple says the client cancels
the enrolment if that fails. This check happens on the device, between the device and Apple. BrewMDM
never sees it and cannot verify it, so no BrewMDM guarantee rests on it; it is a second barrier Apple
adds. The device then enrols with SCEP and sends Authenticate and TokenUpdate as any device does.

BrewMDM authenticates every later request with the enrolment identity certificate, as for every
other enrolment. It ignores the `Authorization` header the device keeps sending and never answers a
check-in, SCEP or connect request with a reauthentication challenge. Apple lets a service invalidate
the token to force reauthentication but does not require it. Removing access is the existing
audited unenrolment path.

## Data model (AC2)

User Enrolment identity is already in the tree. A User Enrollment channel is keyed by EnrollmentID
alone (`enrolment_type` `user-enrollment-device` or `user-enrollment`), its device row never holds a
serial number or UDID, it never shares a channel with the device namespace, and no correlation ever
promotes it to an owned device (`db/schema/000000001055_mdm_user_enrollment_fence.sql`). Account-driven
User Enrolment reuses all of it; Device Enrolment is an ordinary `device` enrolment.

What is new keeps the two methods distinct from issuance onwards:

- `mdm_account_driven_ceremonies`: one row per challenge, holding the bindings above. Secrets are stored as digests. The claimed account is stored as text. Rows are retained after expiry until a pruning policy exists.
- `mdm_account_driven_issuances`: immutable, one row per issued profile, naming the SCEP challenge,
  the ceremony, the mode, the account and the OIDC identity.
- Issued rights gain a kind. `declared-mask` is today's 1 to 8191 mask, for OTA, ADE and `ADDE`.
  `fixed-user-enrollment` is `BYOD`, stored as kind plus a zero mask. Apple says a service "can't
  declare access rights when using the simple enrollment mode because user enrollments have a fixed
  set of access rights rules". The mask stays NOT NULL so every composite foreign key keeps enforcing
  (a nullable column would let MATCH SIMPLE skip the archive link). The issued profile row is unique on
  challenge, kind and mask, and the Authenticate archive's foreign key covers all three, so an archived
  kind cannot drift from the issued one. The issuance provenance row also ties `BYOD` to the fixed kind
  and `ADDE` to a declared mask.
- The fixed kind belongs to the User Enrollment namespace only, and the database enforces it:
  - at Authenticate, an identity certificate whose issued profile has the fixed kind cannot be
    associated with a channel unless that channel's recorded identity namespace
    (`mdm_channel_identity_namespaces`, written once at Authenticate) is `user-enrollment`. A device
    that finishes SCEP with a User Enrolment profile and then authenticates with a UDID is refused there;
  - at first TokenUpdate, a current-rights row with the fixed kind is refused unless its enrolment's
    `enrolment_type` is `user-enrollment` or `user-enrollment-device`, and an enrolment holding such a
    row cannot have its type changed out of that namespace.
- A fixed kind on any other target grants nothing. The zero mask makes every existing mask check refuse,
  and any consumer that learns the kind applies Apple's User Enrollment legality only when the target is
  in the User Enrollment namespace, as `userenrollment.CommandRefusal` does for commands; on any other
  target it refuses everything instead of falling back to "no mask, so legality decides".
- Renewal, first TokenUpdate, the Authenticate archive and retirement carry the kind unchanged. Adding
  the column changes every whole-row comparison of these tables, so the same pull request as the
  migration changes the owned TokenUpdate rights expectation, the plain TokenUpdate rights copy, the
  Authenticate archive and the ADE retirement's predicted archive rows to carry the kind.
- The ceremony table enforces its own state machine: an insert is `challenged` with every later column
  empty and the database clock as its creation time; each state moves once, in order; the identity,
  binding and digest columns never change after they are set; each column is present exactly in the
  states that own it; and the transition times are the database clock's.

The ceremony, rights and audit constraints are in the database schema.

## Settings

Settings > Features > Account-driven enrolment, one choice per model family: User Enrolment,
Device Enrolment or Off. The shipped default is User Enrolment for Mac, iPhone and iPad: organisation-owned
devices normally use Automated Device Enrollment, so sign-in with a work account is the personal
device path, and Device Enrolment stays one choice away for organisation devices outside Apple
Business. It ships on because nothing reaches it until the organisation points discovery at the
instance. Discovery answers 404 while the instance has no startup-bound OIDC provider, so no device
starts a flow it cannot finish. No environment variable is added.

## Privacy and logging

- BrewMDM's spans, counters and logs carry closed causes only: never the identifier, account, start
  reference, binding, token, body or any URL with them.
- Access logs redact the query of the discovery and authentication paths and the path segment after
  `/mdm/v1/account-driven/authenticate/`, as Platform SSO D3 requires for its start path. The
  operator guide tells operators to do the same at their ingress.
- Every authenticated, refused and issued attempt writes a user enrolment audit event.

## Accepted residual risks

- **A relayed start URL.** The server cannot see who signs in to the Managed Apple Account on the device.
  A start reference works once and only in the browser that opens it, and the token goes to that
  browser's `apple-remotemanagement-user-login` handler. Someone who persuades the user to open their
  start URL, sign in, and hand back the resulting callback URL gets a profile and a one-time SCEP
  challenge bound to their own device's body and signer. Apple then still requires that device to sign
  in to the user's Managed Apple Account. Established products accept the same residual, because Apple's
  flow puts the account sign-in on the device. Audit events record each issuance against the identity.
- **A flood from many addresses at once** can still reach the server-wide allowance (see step 2). It
  delays new account-driven enrolments only, never existing devices.

## Device qualification

The mounted fixtures use constructed signed requests. Live proof still needs a federated Managed
Apple Account, a verified discovery domain and a linked, active directory identity. Confirm the
signature transport and pinned chain on Apple hardware, check the browser keeps the binding
cookie across provider redirects and verify completed enrolment on all three families.
A missing binding or untrusted chain stops the flow.

## Required tests

- Discovery: `internal/mdm/accountdriven` tests and the router guard.
- Ceremony store and schema: digests only; an insert in any state but `challenged`, or with a later
  column set, is refused; each state moves once and in order; immutable columns refuse change; token
  columns appear only from `authenticated`; expiry is read at the database clock; the callback
  transition refuses an inactive SCIM identity, another identity's SCIM row or a different
  `user_name`; concurrent challenges and callbacks cannot exceed either cap.
- Rights kind: a fixed-kind certificate cannot be associated with a device-namespace channel; a
  fixed-kind current-rights row cannot be written for a device enrolment, and such an enrolment's type
  cannot be changed; an archive row whose kind differs from its issued profile is refused; the owned
  TokenUpdate, plain TokenUpdate, Authenticate archive and ADE retirement still pass with the column
  present, and a fixed kind survives first TokenUpdate and the archive.
- Challenge and start: a self-signed but well-formed body is refused before any row; a reference
  starts once; a leaked reference cannot complete in another browser.
- Callback: wrong issuer, audience or nonce, a stale startup binding, an inactive or unmatched user,
  a user with no SCIM identity or a different `userName`, and a matching `email` claim with no matching
  SCIM identity cannot complete; no console session, user or role appears.
- Issuance: a `BYOD` profile has no `AccessRights`; the fixed kind survives SCEP, renewal, first
  TokenUpdate, archive and retirement; User Enrollment writes no serial or UDID and is never
  correlated; a token cannot serve another body, signer or ceremony; a second request whose signature
  does not verify is refused even with a live token; a spent or expired token gets a bare 401 and no
  challenge; a revocation between the check and the commit refuses the commit; concurrent second
  requests commit once.
- Logging: sentinel identifier, reference and token values are absent from logs, spans, audit and
  error bodies.
