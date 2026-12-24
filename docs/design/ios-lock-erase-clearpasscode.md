# iOS and iPadOS Lock, Erase, Return to Service and ClearPasscode

This extends the BMC-0118.01 Lock and Erase contract for macOS (an earlier design, not kept in this
repository) to iPhone and iPad, and adds ClearPasscode. Everything the Mac contract says about
authority, intent, idempotency, single delivery, cancellation, resolution and audit atomicity
applies unchanged unless a section below says otherwise. This document only adds what differs on
iOS. The source half is `internal/mdm/iosdestructive`.

The authority half is superseded: Lock, Erase and ClearPasscode are
gated by `device.destructive` (Owner and Admin) with typed confirmation and audit and no
passkey step-up. `docs/design/destructive-mdm-commands.md` is the current contract for authority,
the route, delivery-time secrets and audit.

## 1. Status of each part

| Part | State |
|---|---|
| Command shapes, option policy, eligibility and issued-right gates | Implemented and tested in `internal/mdm/iosdestructive` (unit, golden and real-Postgres). |
| Secret-free audit option record and redaction of secret-bearing values | Implemented and tested. |
| Return to Service gate | Unconditional builder refusal; the false constant records design status only. |
| ClearPasscode escrow preflight and in-memory body construction | Implemented and tested. |
| Route, `device.destructive` capability, typed confirmation, idempotency, audit | Implemented (`internal/mdm/destructive`, `docs/design/destructive-mdm-commands.md`). The Owner-only capability, passkey step-up, intent and resolution ceremony are superseded. |
| Delivery-time unsealing of the UnlockToken into the connect response | Implemented (section 5.3); unlock escrow is bound to the enrolment epoch. |
| Hardware effect: lock, erase, RTS re-enrolment, bootstrap escrow across an RTS cycle | Not proven on a device (BMC-0135.06). |

## 2. Apple contract, as fetched

Fetched from Apple Developer Documentation on 2026-10-25 and cross-checked against the pinned
generated schema (`internal/mdm/schema/types_generated.go`, from Apple's device-management
repository). The generated table carries the access right, User Enrollment and Shared iPad axes,
which the documentation pages do not state.

`EraseDeviceCommand.Command`
(<https://developer.apple.com/documentation/devicemanagement/erasedevicecommand/command-data.dictionary>):

> `DisallowProximitySetup` boolean. If `true`, disable Proximity Setup on the next reboot and skip
> the pane in Setup Assistant. Prior to iOS 14, don't use this option with any other option.
> Available: iOS 11.3+ | iPadOS 11.3+. Default: `false`

> `ObliterationBehavior` string ... Available: macOS 12+

> `PIN` string. The six-character PIN for Find My. Available: macOS 10.8+

> `PreserveDataPlan` boolean. If `true`, preserve the data plan on an iPhone or iPad with eSIM
> functionality, if one exists. Available: iOS 11+ | iPadOS 11+ | watchOS 10+. Default: `false`

> `ReturnToService` ... The configuration settings for return to service. Available: iOS 17+ |
> iPadOS 17+ | tvOS 18+ | visionOS 26+

`EraseDeviceCommand.Command.ReturnToService`
(<https://developer.apple.com/documentation/devicemanagement/erasedevicecommand/command-data.dictionary/returntoservice-data.dictionary>):

> `BootstrapToken` data. The bootstrap token the system uses to implement return to service with
> app preservation. Required when enabling return to service through the cloud configuration.
> Available: iOS 26+ | iPadOS 26+ | visionOS 26+

> `Enabled` boolean (Required). If `true`, the device tries to reenroll itself automatically after
> erasure. The user needs to deactivate all activation locks for this feature to work correctly.

> `MDMProfileData` data. The MDM profile that installs after erasure when using return to service.
> This key is required for all unsupervised devices, as well as supervised devices that don't
> enroll with Automated Device Enrollment.

> `ShouldRetryEnrollment` boolean. If `true`, the device retries service enrollment when the
> initial enrollment fails after erasure. Available: iOS 27+ | iPadOS 27+. Default: `false`

> `WiFiProfileData` data. The Wi-Fi profile that installs after erasure when using return to
> service. This is required when the device doesn't have an Ethernet or cellular connection.

`DeviceLockCommand.Command`
(<https://developer.apple.com/documentation/devicemanagement/devicelockcommand/command-data.dictionary>):

> `Message` string. The message to display on the Lock Screen of the device. This value doesn't
> apply to a Shared iPad device. Available: iOS 7+ | iPadOS 7+ | macOS 10.14+ | watchOS 10+

> `PhoneNumber` string. The phone number to display on the Lock Screen. This value doesn't apply to
> a Shared iPad device. ... Available: iOS 7+ | iPadOS 7+ | macOS 11.5+ | watchOS 10+

> `PIN` string. The six-character PIN for Find My. Available: macOS 10.8+

`ClearPasscodeCommand.Command`
(<https://developer.apple.com/documentation/devicemanagement/clearpasscodecommand/command-data.dictionary>):

> `UnlockToken` data (Required). The unlock token value that the device provides in its
> `TokenUpdateMessage` check-in message.

Every command dictionary also documents `RequestRequiresNetworkTether`; BrewMDM never emits it.

Generated-schema axes for iOS (Apple device-management repository, as generated):

| Command | Right (bit) | User Enrollment | Shared iPad | Supervision |
|---|---|---|---|---|
| `DeviceLock` | `AllowPasscodeRemovalAndLock` (4) | allowed | allowed, device channel; Message/PhoneNumber ignored | not required |
| `EraseDevice` | `AllowDeviceErase` (8) | forbidden | allowed, device channel; `DisallowProximitySetup` forbidden | not required |
| `ClearPasscode` | `AllowPasscodeRemovalAndLock` (4) | forbidden | forbidden | not required |

## 3. iOS deltas to the BMC-0118.01 contract

### 3.1 Target identity

An iPhone or iPad has no BrewMDM agent, so the Mac rule (agent endpoint UUID plus a verified MDM
correlation) has nothing to correlate. The iOS target is the active device-channel MDM enrolment
UUID itself, as Lost Mode already uses. Every other Mac invariant holds: exactly one enrolment, no
bulk form, server-chosen command and UUID, re-read under locks at commit.

Erase confirmation is the exact phrase `ERASE <full enrolment UUID>`.

### 3.2 Eligibility (all three commands)

- `platform = ios`, model family iPhone or iPad. A Mac, or a target without the discriminator,
  is `unsupported_platform`.
- Device channel and system scope only. A user channel, including the Shared iPad user channel, is
  `user_channel_unsupported`.
- User Enrollment: Lock is allowed; Erase and ClearPasscode are `unsupported_enrolment`.
- Shared iPad: Lock and Erase are allowed on the device channel; ClearPasscode is
  `shared_ipad_unsupported`.
- Supervision is not required by Apple for any of the three, and BrewMDM adds no supervision gate.
  Unknown supervision is therefore not a refusal here.
- The OS version must be a known numeric version; otherwise `invalid_target`.
- The right issued with the active enrolment is checked, never a later profile: bit 4 for Lock and
  ClearPasscode, bit 8 for Erase. Absent rights row or bit is `access_right_missing`.
- The enrolment must be enabled, not checked out and on an unretired channel, otherwise
  `enrolment_inactive`.

The Mac contract's macOS 27 floor and `PINRequired...` fact have no iOS equivalent. There is no iOS
product floor beyond each key's Apple floor. The Mac contract's freshness rule for device facts
still applies to the OS version used for option gating. `ReadPreflight` classifies that version
against its bound observation (`mdm_device_os_observations`, same value and authentication
generation) and the inclusive maximum age generated from the protocol's
`schema/destructive-os-fact-limits.v1.json`. A missing, unbound, stale or future observation is not
fresh. When an iPhone or iPad can answer, Lock and Erase queue one DeviceInformation refresh and
wait for at most the refresh bound from the same contract, with no lock held. If no fresh fact
arrives, the device may be lost and offline: an otherwise eligible command still queues and the
stored receipt keeps the `OS fact stale at send` note. This note records queueing, not delivery. Only
a fresh fact can refuse the command on version grounds; existing option checks still apply.
A dropped client connection ends the wait, not the command. ClearPasscode is outside this rule and
keeps its existing checks. The cohort fact-age limit and session freshness limits govern different
surfaces and must not be borrowed.

### 3.3 Lock

| Key | iOS policy |
|---|---|
| `Message` | Optional. At most 255 characters, valid UTF-8, no control characters, no edge whitespace. Refused (`option_unavailable`) on a Shared iPad rather than silently dropped. |
| `PhoneNumber` | Same as `Message`. No Apple-silicon condition on iOS. |
| `PIN` | Never accepted, never emitted: unavailable on iOS. No PIN custody, reveal or deletion flow exists for iOS Lock. |

The body holds operator-entered public text only and may be stored as an ordinary queued payload.
The text is command data, never audit data.

### 3.4 Erase

| Key | iOS policy |
|---|---|
| `PIN` | Never accepted, never emitted: unavailable on iOS. |
| `ObliterationBehavior` | Never accepted, never emitted: macOS 12+ only. The Mac `DoNotObliterate` rule does not apply. |
| `PreserveDataPlan` | Optional boolean, iOS 11+. Emitted only when true; omission is Apple's `false` default. |
| `DisallowProximitySetup` | Optional boolean, iOS 11.3+, refused on Shared iPad. Emitted only when true. Below iOS 14 it is refused when combined with `PreserveDataPlan`, per Apple. |
| `ReturnToService` | Refused on every target while the RTS gate is closed (section 4). |

The intent body is closed: `{"action":"erase","preserveDataPlan":bool,"disallowProximitySetup":bool}`.
There is no Return to Service field in the client body, now or later: RTS material is only ever
server-built from an approved plan (section 4).

The console must say that erasure is permanent, that acknowledgement is not observed erasure, and,
while the gate is closed, that Return to Service is not available.

### 3.5 ClearPasscode

A new command in the same destructive class as Lock and Erase, because it removes the device's
passcode protection for whoever holds the device.

- Authority: identical to Lock and Erase: `device.destructive` with the typed phrase
  `CLEAR PASSCODE <full enrolment UUID>` and an audit event (this replaces the earlier
  Owner-only capability, step-up purpose and intent). The former
  `destructive.clear_passcode.v1` purpose is obsolete, not an addition to the closed WebAuthn or
  audit enums; neither it nor `destructive.commit.v1` is required for this action.
- Source: the `unlock` row in `mdm_device_escrow` for the target's device channel, sealed under the
  instance DEK when the device sent it in TokenUpdate. No row is `unlock_token_unavailable`.
- No client-supplied token, ever. The intent body is `{"action":"clear_passcode"}`.
- No reveal: the token is never shown to anyone.

### 3.6 ClearPasscode outcomes

The earlier manual resolution ceremony and its per-action resolution enums were removed
for all three commands. No ClearPasscode-specific manual outcome or resolution
endpoint is missing from the current policy. ClearPasscode uses the ordinary command queue:
`Acknowledged` records protocol acknowledgement, not independently observed passcode removal;
`Error` and `CommandFormatError` record device failure; `NotNow` ends the session and retains the
command for retry. Missing or stale delivery material parks the entry with `secret-unavailable`,
never sends a placeholder, and does not prove a hardware outcome. These are queue/materialiser
outcomes, not new manual resolution enums.

### 3.7 Refusal codes

The Mac contract's codes stay. iOS adds: `invalid_request`, `invalid_target`,
`user_channel_unsupported`, `unsupported_enrolment` (User Enrollment), `shared_ipad_unsupported`,
`command_unavailable`, `option_unavailable`, `return_to_service_gated`, `unlock_token_unavailable`
and `enrolment_inactive`. A refusal's text is its code; it never quotes a request value.

## 4. Return to Service gate

The RTS check-in consumer stays disabled until an ADE
provenance writer and owner-plan authoring both exist (BMC-0133.01).
Erase respects the same gate:

1. `iosdestructive.ReturnToServiceEnabled` is a constant `false` recording design status only.
   It controls no branch; flipping it enables nothing. Its assertion is a design tripwire, not
   proof of the behavioural gate. Opening RTS requires separately reviewed builder changes.
2. `BuildEraseDevice` refuses any `ReturnToService` request with `return_to_service_gated` on every
   target, supervised ADE iOS 27 included, before reading any of its material, and emits nothing.
3. The client intent body has no RTS field, so the HTTP layer cannot carry one.

When the gate opens, the RTS half of Erase is built only from an approved, unexpired
`mdm_return_to_service_plans` row for the same enrolment (the existing consumer table):

- `Enabled` true; refused on Shared iPad (RTS is incompatible with Shared iPad), User
  Enrollment and any non-ADE-provenance enrolment.
- `WiFiProfileData` from the plan's sealed `mdm_return_to_service_wifi` row.
- `MDMProfileData` server-generated at delivery; required only where the cloud configuration
  carries `configuration-web-url`.
- `BootstrapToken` (iOS 26+) from bootstrap escrow, for app preservation. Authenticate currently
  deletes bootstrap escrow, so app preservation needs that deletion reconciled first.
- `ShouldRetryEnrollment` (iOS 27+) from the plan's flag.
- The audit records only `returnToService` as an enum and booleans for each element's presence,
  matching the existing `mdm.return-to-service.answered` event shape.

## 5. Secrets: logs, audit and storage

### 5.1 What is secret

The UnlockToken, the Wi-Fi profile (it can carry a PSK or credentials), the MDM profile data (it
can carry an enrolment challenge) and the bootstrap token. Lock text is public operator content but
is still never audit data.

### 5.2 Rules, and where they are enforced

- Audit and receipts carry only `AuditOptions`: the command, booleans for Lock text presence and the
  two Erase options, the RTS enum and the UnlockToken source enum. No value.
- `ReturnToServiceMaterial` and `Materialised` (the ClearPasscode body) redact every `fmt` verb and
  `slog` path and refuse JSON and text encoding. Tests search structured JSON and text logs, every
  `fmt` verb, JSON and refusal text for each secret as text, base64, hex and Go byte-slice form.
- A secret-bearing body is never stored in `mdm_commands.raw_payload`, a read model, a log or a
  trace. `Materialised.Destroy` zeroes the retained copy.
- Narrow exception to the Mac contract's no-raw-destructive-plist test-snapshot rule: the six
  reviewed `iosdestructive/testdata/golden` Lock and Erase wire fixtures contain only synthetic
  public Lock text, fixed test UUIDs and public command options. They pin Apple key names, plist
  types and omission semantics and must remain byte-for-byte wire goldens. This exception never
  permits a ClearPasscode body, UnlockToken, PIN, RTS material or real operator/device data in a
  snapshot; secret-bearing bodies remain in-memory assertions only.

### 5.3 Delivery-time materialisation (built)

Built as `internal/mdm/destructive.Materialiser`, the connect queue's `SecretMaterialiser`. The
escrow is bound to the current epoch because an epoch-starting Authenticate now deletes unlock
escrow with the generation rotation and queue clear (`DeleteMDMUnlockEscrowForAuthenticate`). A
missing or stale token parks the command with the `secret-unavailable` alarm; a placeholder is never
sent.
