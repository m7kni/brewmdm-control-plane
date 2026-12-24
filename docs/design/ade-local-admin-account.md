# ADE managed local administrator (BMC-0206.06)

## What it does

- A policy belongs to one macOS ADE profile whose definition sets `await_device_configured`.
  It always creates one managed local administrator and chooses, independently, a standard or
  administrator Setup Assistant user (`SetPrimarySetupAccountAsRegularUser`) and a hidden or visible
  managed administrator (`AutoSetupAdminAccounts[0].hidden`): all four combinations.
- Nothing is defaulted. The Owner names the account (`shortName`, optional `fullName`) and the
  rotation interval. No primary account name is prefilled (`PrimaryAccountUserName`,
  `PrimaryAccountFullName` unset), primary account creation is never skipped
  (`SkipPrimarySetupAccountCreation` false) and `ManagedLocalUserShortName` is never sent, so the
  Setup Assistant account stays the managed user.
- A policy save names the revision the Owner's read showed (`expectedRevision`, 0 for a profile
  without a policy) and advances it by one. A save made from a stale read is refused with 409 and
  changes nothing; the console keeps the Owner's edits, marks them stale and offers to discard
  them, and an untouched form follows the latest policy.
- The activating TokenUpdate (`tokenUpdateOwned`) calls
  `localadmin.Service.PrepareAccountConfiguration(ctx, deviceChannel)` before its transaction. A
  read-only pre-check decides whether a creation can happen at all (a pending or active ADE bridge
  admitted under a macOS profile holding a policy, a device not known to be another platform, a
  current Authenticate generation without a creation, no `DeviceConfigured` queued, in flight or
  acknowledged). Only then is a password sealed, so a custody outage cannot fail Setup Assistant
  for any other device. The returned hook runs inside the transaction **before**
  `DeviceConfigured` is queued (Apple accepts `AccountConfiguration` only while the Mac awaits
  configuration, and the queue delivers in order) and re-checks every condition under the device
  channel lock, also skipping when a change is still open. It queues one AccountConfiguration per
  enrolment and MDM Authenticate generation: a wiped Mac that runs Setup Assistant again keeps its
  enrolment id, gets a new generation and a new managed administrator.
- Rotation is `SetAutoAdminPassword`, named by the GUID the Mac itself reports in DeviceInformation
  `AutoSetupAdminAccounts` (inventory path `DeviceInformation/QueryResponses/AutoSetupAdminAccounts/<i>/GUID`
  beside `/shortName`), received during the Mac's current MDM Authenticate generation. Apple
  assigns no separate issued access-right bit to `SetAutoAdminPassword`. The GUID still comes
  from the existing DeviceInformation path, with that path's own issued-rights checks.

Field names and shapes are from the pinned Apple device-management schema revision in
`internal/mdm/schema/generate.go` (`mdm/commands/account.configuration.yaml`,
`set.auto.admin.password.yaml`, `device.information.yaml`).

## Credential custody

- The server generates every password (five groups of four unambiguous symbols, 100 bits) and seals
  it under the instance DEK with a domain prefix, keyed by the custody row id
  (`mdm_ade_local_admin_custody`). The durable command is always `BREWMDM-SEALED:<RequestType>`
  (fragment 1044). The salted SHA-512 PBKDF2 `passwordHash` (32-byte salt, 128-byte entropy,
  40,000 iterations, the top of the range the schema gives when none is calibrated) is derived at
  delivery under a fresh salt and exists only in the authenticated response.
- States: pending until answered; current when acknowledged (supersedes every other version);
  failed when refused or provably never sent (never revealable); uncertain when sent but never
  answered (revealable, the Mac may hold it). A refused or unanswered rotation leaves the previous
  version current and revealable, and a new rotation is allowed from there.
- Superseded passwords stay revealable (see secure token below). In the console, reveal and
  rotation require `device-secrets.reveal` and recent confirmation on the same session. Only the
  Owner and Admin presets have this capability. The separate bearer path still requires a live
  Owner-issued agent credential with the explicit Device secrets grant. Policy saves are still
  Owner-only.
- Reveal takes a closed reason code and commits a value-free `mdm.local-admin.password-revealed`
  event before returning the password. Rotation commits its receipt and actor audit with the queued
  command. The reveal event's v1 `stepUp` label is fixed by the stored schema. It does not identify
  the actor's role or prove what type of credential they used.
- Settings > Features > Automated Device Enrolment controls the post-reveal delay and password
  maximum age. A shorter interval from the policy that issued the password still applies. The
  first reveal starts the clock; another reveal does not postpone it. An unanswered command may
  have changed the login password, so revealing that version can also schedule rotation. Revealing
  an older secure-token password does not age the current login password.
- Maintenance queues and audits the change when the earlier deadline comes due, using the same
  device eligibility as a manual request. Only an acknowledgement confirms the new password.
  Refusal or silence shows a blocker without removing the previous password or manual retry.

## Custody reads

- Every custody row is bound to its enrolment and that enrolment's own device channel by a
  composite foreign key. Every read made for an enrolment named by a request (status, rotation,
  reveal) selects that enrolment's rows only, so a version is listed, revealed and audited only
  under the enrolment it belongs to. The device-wide invariants (one open change, one current
  version per device) are read device-wide.
- State is read directly, never from a window: the current version (and so `currentCredentialId`
  and `rotationDueAt`), the open change and the creation. The status lists every version the Mac
  holds or may hold (every state but failed); failed versions, which the Mac never held, are a
  bounded history of the newest 20. The console refuses a status whose current version is not
  listed.
- The policy read lists every macOS ADE profile (those holding a policy first) and every
  conflicting Mac, in one conflicts query.

## Secure token, volume ownership and unattended login

- On Apple silicon the person who first sets the Mac up becomes the volume owner with a secure
  token. Creating the managed administrator does not make it a volume owner, and BrewMDM adds no
  helper that grants it a secure token.
- If the managed administrator does hold a secure token, an MDM password change updates its login
  password and not its secure-token password (Apple Platform Deployment, "Set up local macOS
  accounts"). FileVault and secure-token prompts then need the password it had when it got the
  token, which is why superseded versions stay revealable.
- The Setup Assistant user is still created interactively and keeps its own login behaviour. A
  hidden managed administrator does not appear in the login window, so it cannot be chosen for
  automatic login. A deliberately unattended server keeps whatever automatic login its primary
  account has; this feature does not set or clear it.

## Unsupported

- A Mac set up before it enrolled, migrated, or enrolled through a profile without a policy has no
  managed administrator: `SetAutoAdminPassword` only changes an administrator MDM created during
  ADE, so rotation reports `no-managed-account`.
- A Mac assigned the profile that already reports an account with the managed short name keeps that
  account; the policy read lists it under `conflicts` (`short-name-exists`).
