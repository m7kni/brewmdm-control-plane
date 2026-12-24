# ADE Platform SSO enrolment challenge

The serving daemon includes a conditional Platform SSO path for ADE in Setup Assistant. It mounts the
start and callback GET routes only when ADE enrolment and a dedicated device origin are configured.
Selecting no ADE profiles leaves ordinary enrolment unchanged. An incomplete setup refuses the
Platform SSO exchange for affected Macs rather than issuing a challenge they cannot complete. The
adapter uses the existing startup-bound, tenant-specific Microsoft Entra ID application. It does not
issue a BrewMDM sign-in session. ADE token onboarding is a separate console flow.

See [operator setup and the ingress privacy gate](../mdm-enrolment-profile.md#platform-sso-during-setup-assistant).
The [daemon composition](https://github.com/m7kni/brewmdm-control-plane/blob/main/cmd/brewmdmd/mdm_runtime.go),
[enrolment gate](https://github.com/m7kni/brewmdm-control-plane/blob/main/internal/mdm/enrol/ade_platform_sso.go)
and [provider adapter](https://github.com/m7kni/brewmdm-control-plane/blob/main/internal/oidc/platform_sso.go)
own the serving contract.

## Flow

1. A Mac in Setup Assistant posts signed MachineInfo with `MDM_CAN_REQUEST_PSSO_CONFIG` true.
   Apple's capability starts at macOS 26, but BrewMDM checks its own ADE macOS floor first. If the
   synced ADE assignment names a required profile and the adapter is ready, the server writes a
   challenge for the serial and answers with Apple's `403 com.apple.psso.required`. It returns the
   profile URL, package manifest and an AuthURL on the device origin:
   `/mdm/v1/ade/psso/authenticate/<start reference>`.
2. The Mac installs the profile and the app, then opens the AuthURL in its authentication session. The
   start handler admits the reference once, sets the browser binding cookie and hands the attempt to
   the `PlatformSSOAuthenticator`.
3. On the callback the adapter checks browser binding, verifies the provider exchange and applies
   the enrolment directory eligibility policy. It settles the challenge in the admission transaction
   and only after commit redirects to Apple's
   `apple-remotemanagement-user-login://authentication-results?access-token=...` with an opaque
   continuation, not a provider token.
4. The Mac posts MachineInfo again with `Authorization: Bearer <continuation>`. The requirement checks
   the continuation, and the issuer spends it in the transaction that commits the enrolment profile.

The row moves `issued -> started -> authenticated -> redeemed`, each step once and only before
`expires_at` (30 minutes from the challenge). A new challenge for the serial replaces the row.

## Decisions (#1559)

### D1 The continuation is spent when the issuance commits

Before #1559 the requirement redeemed the continuation before push preparation and issuance, so a
failure after it (push inputs, the bridge reservation, signing, the commit) spent it and the person had
to authenticate again.

Now the requirement only checks it (`continuationLive`, a read). The admission carries its digest to
the issuer, which runs the redeeming `UPDATE` inside its own transaction just before the constraint
flush and commit. A rollback leaves the continuation authenticated, so the device's retry with the
same continuation can finish. Two requests racing one continuation can both pass the check, but at
most one commits: whatever the bridge decides about the second reservation, the `UPDATE` matches
nothing once the first has committed. A continuation spent, expired or replaced between the check and
the commit is refused with a bare 503 (`platform-sso/platform-sso-continuation-refused`) and issues
nothing.
A response lost after the commit is the bridge's existing lost-response case: the continuation is
spent and Setup Assistant starts again with a fresh challenge.

Tests: `TestADEEnrolFixturePlatformSSOFailureAfterAdmissionKeepsTheContinuation`,
`TestADEPlatformSSOContinuationIsSpentOnlyByACommit`,
`TestADEEnrolFixturePlatformSSOContinuationLostAfterAdmission`, and the replay checks in
`TestADEEnrolFixturePlatformSSOChallengeAndContinuation`.

### D2 A Mac that does not advertise the capability enrols without registering

A Mac on a required profile whose MachineInfo lacks `MDM_CAN_REQUEST_PSSO_CONFIG` (or has it false)
is not challenged and enrols as before. It is refused only while a challenge for its serial is live,
so a Mac that drops the capability in the middle of an exchange cannot skip it. Once that challenge has
expired or been redeemed, the requirement admits the same MachineInfo, a replay included, and it
enrols without Setup Assistant registration (the bridge's own one-pending-attempt and replacement
rules still apply).

Why:

- It keeps the behaviour #365 shipped. The public documentation read for #1559 limits registration
  during Setup Assistant to macOS 26 and later, and does not say whether an older or incapable Mac
  should be refused or enrolled without registering, so it does not settle the point. BrewMDM
  keeps enrolling such a Mac.
- The ADE macOS floor runs before this requirement and can require an update. Meeting the floor does
  not prove the Mac advertised the capability. The floor does not cover a replayed document that
  names a newer release.
- Signed MachineInfo carries no freshness. The enrolment design
  already accepts that a captured signed dictionary may obtain an enrolment profile.
  This requirement is a Setup Assistant flow, not device authentication, and does not change that
  assurance.

Tests: `TestADEEnrolFixturePlatformSSOUnsupportedMacEnrolsOnceNoChallengeIsLive` (pins this decision),
and the absent, declined and downgrade cases in `TestADEEnrolFixturePlatformSSOChallengeAndContinuation`.

### D3 The start reference stays in the AuthURL path

Apple's AuthURL is an https URL the Mac opens with a GET in its authentication session; there is no
header or body channel for the reference, and a query string is logged as readily as a path. A
fragment read by a script page would change Apple's documented flow and could not be proved without a
device, so it was not adopted.

What bounds a reference that an ingress log outside BrewMDM captures:

- it is single use and lives at most 30 minutes, it is stored only as a SHA-256 digest, and a policy
  change refuses it;
- starting rotates it away (D4): once the Mac has opened the AuthURL, the logged value is no longer any
  credential;
- BrewMDM uses safe route templates for browser-route telemetry. The route guard checks that a
  synthetic start reference and callback query values do not appear in its logs or route observations.

Residual risk, accepted: someone who reads the ingress log and opens the AuthURL before the Mac does
can start the attempt in their own browser. The Mac then sees a 403 and the person starts again. To
get further they must also authenticate through the provider and hold a replayable MachineInfo of that
Mac. Application-side redaction does not protect logs made before the request reaches BrewMDM.
The operator must clear the ingress privacy gate before selecting profiles for external use.

### D4 An attempt completes only in the browser that started it

The attempt ID is not proof that the browser started the attempt. The gate enforces browser binding
independently of the provider's own correlation:

- The start handler mints a fresh 32-byte browser binding and sets it as
  `__Host-brewmdm-psso-binding` (host-only, `Path=/`, `Secure`, `HttpOnly`, `SameSite=Lax`,
  `Max-Age` 30 minutes).
- In the same `UPDATE` that starts the attempt, `start_sha256` is overwritten with the binding's
  digest. While a row is `issued` the column holds the start reference's digest; once it is
  `started` it holds the binding's. Reusing the column keeps this change free of a schema change: the
  column is already unique, 32 bytes and writable by the application role, and the start query
  matches only `issued` rows, so a binding can never act as a start reference.
- Completion requires exactly one binding cookie whose digest matches the started row. A
  missing, malformed, duplicated or foreign binding (including the start reference) is refused with
  403 and leaves the attempt `started` for its own browser. A successful completion clears the cookie.

So the authenticator's callback must return to the AuthURL host as a top-level GET (an OIDC
`response_mode=query` callback). A provider callback on another host, or a cross-site form POST,
fails closed. A future schema change to this table should rename the column (for example
`browser_secret_sha256`) and update its comment.

Fixtures do not prove that Setup Assistant's authentication session keeps both binding and OIDC
correlation cookies across the real provider's redirects. If the browser loses either cookie,
completion fails closed.

Test: `TestADEPlatformSSOCompletionIsBoundToTheStartingBrowser`.

### D5 An Authorization header decides over the capability

A request that advertises the capability and carries an Authorization header is decided by the header
alone. A valid continuation enrols once. A refused or malformed one is a 401 that leaves the
authenticated continuation alone and never issues a fresh challenge (which would retire the
continuation the person just earned).

Test: `TestADEEnrolFixturePlatformSSOAuthorizationDecidesOverTheCapability`.

### D6 Only Macs are challenged

`com.apple.psso.required` is macOS only. An iPhone, an iPad or a product no platform classifies is
never challenged and never redeems, even when its assignment names a required profile. The issuer's
own platform admission decides it: an iOS device enrols under an iOS profile, and an unclassified
product is refused (`profile-select/device-platform-unknown`).

Test: `TestADEPlatformSSOChallengesOnlyMacs`.

### D7 Only the device origin serves the browser routes

`TestADEPlatformSSORoutesOnDeviceOrigin` is the router guard. It checks the GET allowlist,
refused variants, safe telemetry (start reference, callback query and continuation all
absent) and absence from console OpenAPI. The separate
`TestADEOnboardingProductionRoutes` guard checks the six console routes for token setup.

`TestMDMRuntimeMountsADEEnrolmentWithoutConfiguredProfile` exercises daemon composition and Settings
writes with an Owner session in a fixture. `TestPlatformSSOProviderExchangesOneBrowserBoundCode`
exercises provider exchange and callback admission with a synthetic provider. The tagged
`TestADEEnrolFixturePlatformSSOChallengeAndContinuation` and retry tests cover the signed MachineInfo
boundary and continuation redemption. These are separate fixture boundaries, not a deployed
end-to-end result. Real provider exchange, deployed ingress redaction, Setup Assistant completion and
login-window sign-in on a supported Mac remain unverified here.
