---
kind: explanation
reader: operator
---

# Apple beta support

BrewMDM serves Apple's [27.3 release metadata][release-tree] for Declarative
Device Management (DDM), MDM commands, profiles, check-in and errors. This
page explains what that pin means for devices and how BrewMDM tracks seeds.

## How BrewMDM watches for schema changes

The Apple schema drift review runs every six hours. It records
immutable Git SHAs for Apple's release and every published seed branch. The run
summary identifies branches that advanced, appeared or retired, and records
promotions when release includes a previously observed seed or matches its schema.
If no previous observation is available, the release generator pin
provides the first release baseline. New seed branches are compared against release
unless they continue a retired seed.

When the schema, examples or documented behaviour changes, the workflow opens a
review issue in the BrewMDM repository. The issue identifies the exact revisions
and changed files. A repeat run reuses the issue, even if it is closed. Release
work is tracked separately from seed work. If discovery or fetch fails, the
workflow fails and keeps its last successful observation.

## What BrewMDM serves

BrewMDM uses one release catalogue. Eligibility follows the target's OS version,
channel, enrolment, supervision and applicable capabilities. The 27.3 release
changes use those rules without checking for a Seed 2 build. Older devices stay
on their applicable contract even when they advertise a newer capability.

Apple includes `AllowAutomaticNotes` and `AllowLiveRewind` in the [Siri
schema][release-siri] but marks the features as beta-only. BrewMDM excludes
both keys from release authoring and delivery. See the [DDM support
matrix](mdm-declarative-support.md) for the released Siri scope changes,
battery settings, Platform SSO and Exchange.

To enable Authenticated Guest Mode on a Shared iPad running iPadOS 27.3 or
later, open **Device actions** on its MDM enrolment and choose **Configure
Shared iPad**. A guest can sign in with a Managed Apple Account, and iPadOS
clears the session data at sign-out. Using the account password as the device
passcode requires native authentication. BrewMDM asks for both settings in
Device Information after a current device-channel reply identifies eligible
Shared iPad mode and OS version. The query requires supervision, Automated
Device Enrolment and the issued device information right. See Apple's
[Settings][release-settings] and [Device Information schemas][release-device-info].

Extensible SSO and its Kerberos variant also support the Shared iPad device
channel from iPadOS 27.3. The profile still has to meet its other Apple
eligibility rules. See Apple's [Extensible SSO][release-sso] and
[Kerberos][release-kerberos] schemas.

For Mac Automated Device Enrolment profiles, BrewMDM rejects
`UnlockWithWatch`. Apple removed this Setup Assistant skip key because it
never shipped. The `Keyboard` and `TapToSetup` panes can appear before a
Mac fetches its cloud configuration, so those keys cannot always skip their
panes. See Apple's [release notes][release-changes] and [skip-key
table][release-skip-keys].

## Screen Sharing restrictions on macOS

Turning off **Allow remote screen observation** or **Allow screenshots and
screen recording** turns off Screen Sharing on macOS, ends active sessions
and prevents users from turning Screen Sharing back on in System Settings.
The Restrictions editor warns at both controls. Apple gives no first
affected macOS version. See the [release restrictions][release-restrictions].

## Device evidence

27.3 hardware checks were **not run**. This includes battery charge
transitions, Siri and SSO policy application, Exchange migration and account
takeover, Authenticated Guest Mode sign-in and sign-out, Setup Assistant
behaviour and Screen Sharing interruption. The [DDM support
matrix](mdm-declarative-support.md) identifies server fixture coverage.

[release-tree]: https://github.com/apple/device-management/tree/4247d8083a5d86f9e10df303ba5f60d7e5f48f3c
[release-changes]: https://github.com/apple/device-management/blob/4247d8083a5d86f9e10df303ba5f60d7e5f48f3c/CHANGES.md
[release-device-info]: https://github.com/apple/device-management/blob/4247d8083a5d86f9e10df303ba5f60d7e5f48f3c/mdm/commands/information.device.yaml
[release-settings]: https://github.com/apple/device-management/blob/4247d8083a5d86f9e10df303ba5f60d7e5f48f3c/mdm/commands/settings.yaml
[release-sso]: https://github.com/apple/device-management/blob/4247d8083a5d86f9e10df303ba5f60d7e5f48f3c/mdm/profiles/com.apple.extensiblesso.yaml
[release-kerberos]: https://github.com/apple/device-management/blob/4247d8083a5d86f9e10df303ba5f60d7e5f48f3c/mdm/profiles/com.apple.extensiblesso%28kerberos%29.yaml
[release-skip-keys]: https://github.com/apple/device-management/blob/4247d8083a5d86f9e10df303ba5f60d7e5f48f3c/other/skipkeys.yaml
[release-restrictions]: https://github.com/apple/device-management/blob/4247d8083a5d86f9e10df303ba5f60d7e5f48f3c/mdm/profiles/com.apple.applicationaccess.yaml
[release-siri]: https://github.com/apple/device-management/blob/4247d8083a5d86f9e10df303ba5f60d7e5f48f3c/declarative/declarations/configurations/siri.settings.yaml
