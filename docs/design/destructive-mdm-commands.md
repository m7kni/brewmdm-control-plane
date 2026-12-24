# Lock, Erase and ClearPasscode under device.destructive

This is the current contract for the destructive MDM commands on enrolled Macs, iPhones and iPads
(BMC-0118.01 and BMC-0135.06). It supersedes the authority half of the earlier BMC-0118.01 macOS
design (not in this repository) and of `docs/design/ios-lock-erase-clearpasscode.md` section 3.5. The Apple
command shapes and iOS eligibility rules still hold. Section 5 below replaces the earlier
Return to Service gate for the separate, confirmed return intent.

## 1. Required capability

Lock, Erase and ClearPasscode require `device.destructive`, not the
structural Owner role. The Owner and Admin presets hold it; it can also be granted to a custom
role. Operator can restart a Mac but does not hold `device.destructive` (#2907, device-action
role split). Each destructive command needs typed confirmation and its own audit event.

This replaced the Owner-only `device.destructive.manage` capability, the three
WebAuthn purposes (`destructive.commit.v1`, `destructive.pin_reveal.v1`,
`destructive.resolve.v1`), immutable intents, the resolution ceremony and the server-generated
PIN with its reveal.

## 2. Authority

- `device.destructive` implies `fleet.read` (`authz.CheckImplications`).
- The serving router requires a live session on an active identity and connection. Lock does
  not need fresh confirmation from the provider. Erase and ClearPasscode still use the shared
  step-up window. A missing capability is a refusal, not a prompt. Recovery sessions are refused.
- In the alternate passkey composition, a credential-backed session still needs fresh proof,
  and an Owner's credential must be native.
- Every request, including a replay, re-proves authority inside its transaction after the
  target, receipt and row locks and again before committing a write.
- The enrolment detail read lists `lock`, `erase` and, for an iPhone or iPad, `clear-passcode` only
  to a role holding the capability, and explains availability from the same gate.

## 3. Route

`POST /api/v1/mdm/enrolments/{enrolmentId}/destructive-commands`, with double-submit CSRF,
canonical same-origin JSON and an `Idempotency-Key` of 16 to 256 visible characters. The closed
body:

```json
{"command":"DeviceLock|EraseDevice|ClearPasscode","confirmation":"...",
 "confirmationSerial":"...","message":"...","phoneNumber":"...","pin":"......",
 "preserveDataPlan":true,"disallowProximitySetup":true,
 "returnToService":{"mode":"ade|profile","wifiProfileId":"..."}}
```

Any other member is refused, so a client can never send `ReturnToService`,
`ObliterationBehavior`, an `UnlockToken` or a raw Apple key. The target is the MDM enrolment UUID,
as Lost Mode and the iOS design use: it is the authoritative MDM target, so no agent correlation is
involved.

The `confirmation` field binds the command to the route byte for byte: `LOCK <enrolmentId>`,
`ERASE <enrolmentId>` or `CLEAR PASSCODE <enrolmentId>`. The browser also sends the exact typed
`confirmationSerial`; only an admitted agent may omit it. The server compares the serial with the
locked enrolment's device and refuses missing, changed or ambiguous serials. It never uses a serial
to find a target. A mismatch is a 400 naming the `confirmation` parameter.

Idempotency is actor-scoped in `mdm_remote_operation_receipts` under its own domain prefix. Equal
replay returns the original receipt; a different request under the key is a 409, and that includes
a different PIN. The PIN enters the request fingerprint only as an HMAC under a key derived from the
instance DEK (`brewcrypto.MDMDestructivePINDigest`) and bound to the actor and key, so the stored
fingerprint cannot be tested against guessed six-digit PINs without the DEK. A replay's PIN is
compared, never used or stored.

## 4. Mac

Eligible: macOS 27 or later, Apple silicon (`mdm_devices.apple_silicon` true; unknown fails
closed), device channel and system scope, not User Enrollment, and the issued right
(`AllowPasscodeRemovalAndLock`, bit 4, for Lock; `AllowDeviceErase`, bit 8, for Erase).

- **Lock**: `Message` and `PhoneNumber` optional; `PIN` required, six ASCII digits chosen by the
  operator. A Mac Lock is recovered with that PIN, so the console says to record it. BrewMDM never
  generates, stores in clear or reveals a PIN, so there is no reveal path.
- **Erase**: always `ObliterationBehavior` `DoNotObliterate`; no PIN (Erase All Content and
  Settings on Apple silicon needs none); `PreserveDataPlan`, `DisallowProximitySetup` and Return to
  Service are refused.
- ClearPasscode is not offered on a Mac.

## 5. iPhone and iPad

`internal/mdm/iosdestructive` decides eligibility and builds the bodies, run through its
`ReadPreflight` under the service's locks. A PIN is refused. Ordinary Erase takes the two booleans.
ClearPasscode needs the channel's escrowed UnlockToken under its deterministic record identity.

For Return to Service, send `EraseDevice` with the optional `returnToService` object and confirm
`RETURN TO SERVICE <enrolmentId>` instead of `ERASE <enrolmentId>`. Select a stored Wi-Fi-only
profile without template variables. The device must be supervised, with current OS evidence and
issued erase rights. Shared iPad and User Enrollment are ineligible. A refused return never becomes
an ordinary erase.

Mode `ade` needs a qualified unattended ADE assignment. Mode `profile` also requires the Owner's
profile issuance authority. The queue transaction issues and seals one fresh enrolment profile.
Only the approved predecessor's signed poll can receive it, with the selected Wi-Fi profile.
The issuance must still be live when the successor authenticates and sends its first TokenUpdate.
Authenticate ends any matching active ADE bridge and starts a new generation. Only the same
signed successor can complete that handoff. Profile mode has no bootstrap escrow, app preservation
or automatic enrolment retry. Replaying the request returns a receipt, never the profile.

## 6. Secrets at rest and in flight

- A Mac Lock is queued with a PIN-free `raw_payload`. The full body is sealed under the instance
  DEK in `mdm_sealed_command_bodies`, keyed by the queue entry, in the enqueue transaction.
- A ClearPasscode is queued as a token-free placeholder.
- At delivery the connect queue's `SecretMaterialiser` (`internal/mdm/destructive.Materialiser`)
  builds the body inside the selecting transaction: it opens the sealed Mac body, or reads the
  channel's unlock escrow and calls `iosdestructive.MaterialiseClearPasscode`. The body goes only
  into the authenticated response; `Reply.Command.Raw` stays the stored, secret-free payload.
- A placeholder is never sent. Every ClearPasscode, and every DeviceLock except an iPhone or iPad
  one (`mdm_devices.platform` `ios`) without a sealed body, is delivered only through the
  materialiser, so a Mac Lock whose sealed body is missing parks rather than going out PIN-free.
  If no materialiser is configured, or the secret is missing, stale or ineligible, the entry is
  parked with the `secret-unavailable` alarm and the next command is delivered. A crypto or database failure rolls the delivery back for the device to retry.
- A sealed body is deleted when its entry is acknowledged or failed, parked, or expired. NotNow
  keeps it for the retry. The trigger doing this pins `search_path` to `pg_catalog` and names
  `public.mdm_sealed_command_bodies` (fragment `000000001041`).
- `mdm_commands_destructive_secret_free_check` refuses a stored DeviceLock, EraseDevice or
  ClearPasscode `raw_payload` that is not an XML plist or carries a `PIN` or `UnlockToken` key.
- Audit, receipts, logs and errors never carry the PIN, Lock text, UnlockToken or Return to
  Service material. `destructive.Request` formats without them.

## 7. UnlockToken epoch binding

An UnlockToken belongs to the enrolment epoch whose TokenUpdate sent it. An epoch-starting
Authenticate deletes the channel's unlock escrow in the transaction that rotates
`mdm_devices.authentication_generation`, deletes bootstrap escrow and clears the queue
(`DeleteMDMUnlockEscrowForAuthenticate`). So a ClearPasscode queued under an old epoch is gone with
the queue, and any unlock row present at delivery was escrowed by the current enrolment. A
same-signer active Authenticate retry is not a new epoch and keeps it.

## 8. Audit

One event, `mdm.destructive-command.requested`, per queued command, in the same transaction. Its
data is closed and value-free: `schemaVersion`, `commandUuid`, `command`, `platform`, the booleans
`messageIncluded`, `phoneNumberIncluded`, `pinIncluded`, `preserveDataPlan`,
`disallowProximitySetup`, and the enums `obliterationBehavior` (`DoNotObliterate` or
`not-applicable`), `returnToService` (`not-requested`, `not-applicable`, `ade` or `profile`) and `unlockTokenSource`
(`escrow` or `not-applicable`). The Go constructor and the database constraint both refuse a
combination the server cannot produce.

## 9. Console

The MDM enrolment detail page (Fleet, then MDM enrolments, then the enrolment) shows Lock, Erase
and, for an iPhone or iPad, Clear passcode in its Device actions list when the server lists them.
Each opens a confirmation with the blast radius, the irreversible consequence, the platform fields
(Mac PIN, iOS Erase options) and the device's enrolled serial. The operator types the serial, not
the enrolment ID. The action stays disabled until the serial matches exactly. The PIN input is a
password field, cleared when the dialog closes and never kept in browser storage. An unchanged
retry reuses the same idempotency key.

## 10. Not established

The physical effect of Lock, Erase and ClearPasscode, Mac PIN recovery and
the Apple silicon PIN behaviour remain unproven on hardware (BMC-0118.01, BMC-0135.06).
