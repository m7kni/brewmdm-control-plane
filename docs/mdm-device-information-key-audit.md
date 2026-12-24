---
kind: reference
reader: contributor
---

# DeviceInformation supported-key audit

This covers the query selectors and their matching response properties in the pinned Apple `information.device` schema. The generated `DeviceInformation` entries in `internal/mdm/schema/types_generated.go` are the contract for platform, OS release, channel, supervision and enrolment mode. The query selector and response property must both be legal for each added field. Issued profile rights, not the right a device claims to have, decide collection. A supported query is not a promise that Apple returns a value.

| Decision | Keys | Reason |
| --- | --- | --- |
| Collect | `Model`, `ModelName`, `OSVersion`, `BuildVersion`, `ProductName`, `IsSupervised`, `DeviceName`, `DeviceCapacity`, `AvailableDeviceCapacity` | Existing device identity and storage observations. |
| Collect | `IsAppleSilicon` | Existing Mac architecture observation. |
| Collect | `AutoSetupAdminAccounts` | Existing Setup Assistant administrator target. Keeps the `GUID` and `shortName` children, not arbitrary account fields. |
| Collect | `IsMDMLostModeEnabled`, `IsActivationLockEnabled`, `IsMultiUser`, `IsNetworkTethered`, `DataRoamingEnabled`, `PersonalHotspotEnabled` | Existing typed device state. Tethering, roaming and personal hotspot use the issued network right. |
| Collect | `ServiceSubscriptions` | Existing typed per-line state, subject to the network right and Apple enrolment restrictions. The operator read exposes carrier, slot and roaming state, not subscriber identifiers or phone numbers. |
| Collect | `WiFiMAC`, `BluetoothMAC`, `EthernetMAC` | Issued network right. Apple supplies only the primary Ethernet MAC through this command, and forbids these selectors in User Enrollment. |
| Collect | `HostName`, `LocalHostName` | Issued device information right. The system hostname and local Bonjour name are separate Mac observations. |
| Collect | `BatteryLevel` | Issued device information right. A real fraction from zero to one is usable; Apple's `-1` means unknown. |
| Collect | `IsCloudBackupEnabled`, `LastCloudBackupDate` | Issued device information right and a supported, non-User Enrollment target. The backup event time is separate from the command observation time. |
| Collect | `TimeZone` | Issued device information right. The zone the device uses now, on iPhone and iPad from iOS 14 and on Mac from macOS 26. |
| Cannot collect as command inventory | `UDID`, `SerialNumber` | Device identity comes from enrolment and supported declarative identifiers; a query response is not an identity authority. User Enrollment does not provide the hardware identity. |
| Cannot collect as command inventory | `AwaitingConfiguration`, `SupplementalBuildVersion`, `SupplementalOSVersionExtra`, `SoftwareUpdateDeviceID` | Existing declarative device status is the inventory source. A second command source would need explicit precedence. |
| Cannot collect as command inventory | `SystemIntegrityProtectionEnabled` | Existing SecurityInfo projection is the source. |
| Cannot collect as command inventory | `CarrierSettingsVersion`, `CurrentCarrierNetwork`, `CurrentMCC`, `CurrentMNC`, `ICCID`, `IMEI`, `IsRoaming`, `MEID`, `PhoneNumber`, `SubscriberCarrierNetwork` | Legacy flat cellular records have no per-line attribution. The typed `ServiceSubscriptions` collection supplies these when supported instead. |
| Cannot collect as command inventory | `SIMCarrierNetwork`, `SubscriberMCC`, `SubscriberMNC`, `VoiceRoamingEnabled` | Legacy flat cellular selectors; the projection has no safe per-line mapping for these distinct fields. |
| Cannot collect as command inventory | `SIMMCC`, `SIMMNC` | Response-only legacy properties; neither has a selector in the pinned command. |
| Cannot collect as command inventory | `PushToken` | Transport credential; not retained or exposed as inventory. |
| Cannot collect as command inventory | `DevicePropertiesAttestation` | Attestation certificate evidence needs its own verified identity flow, not generic query fact storage. |
| Cannot collect as command inventory | `DeviceID`, `EASDeviceIdentifier`, `ProvisioningUDID`, `iTunesStoreAccountHash` | App, provisioning, mail or account identifiers need their own scope and handling, not the device identity projection. |
| Cannot collect as command inventory | `MDMOptions`, `OrganizationInfo` | No typed settings read-back projection. In particular `OrganizationMagic` is not a public inventory property. |
| Cannot collect as command inventory | `ActiveManagedUsers`, `ManagedAppleIDDefaultDomains`, `EstimatedResidentUsers`, `MaximumResidentUsers`, `QuotaSize`, `ResidentUsers`, `SkipLanguageAndLocaleSetupForNewUsers`, `TemporarySessionOnly`, `TemporarySessionTimeout`, `UserSessionTimeout` | No typed shared-device session, quota and user inventory projection. Do not flatten the managed-user list into public device facts. |
| Cannot collect as command inventory | `OSUpdateSettings`, `SoftwareUpdateSettings` | No typed settings projection or read-back precedence over the existing update policy and status paths. |
| Cannot collect as command inventory | `AccessibilitySettings` | No typed projection for the nested device preferences. |
| Cannot collect as command inventory | `AppAnalyticsEnabled`, `DiagnosticSubmissionEnabled`, `IsDeviceLocatorServiceEnabled`, `IsDoNotDisturbInEffect`, `OnlineAuthenticationGracePeriod`, `iTunesStoreAccountIsActive` | Additional device settings with no inventory projection. |
| Cannot collect as command inventory | `EACSPreflight`, `IsActivationLockSupported`, `PINRequiredForDeviceLock`, `PINRequiredForEraseDevice`, `SupportsLOMDevice`, `SupportsiOSAppInstalls` | Action capability or preflight values, not implemented as typed operational inputs or inventory. |
| Cannot collect as command inventory | `CellularTechnology`, `HasBattery`, `ModelNumber`, `ModemFirmwareVersion` | Hardware observations for which this release has no typed inventory projection. `HasBattery` is distinct from the reported charge. |

The reasons apply to all nested leaves of their parent unless noted. `ServiceSubscriptions` keeps the generated per-line fields in a typed projection: `CarrierSettingsVersion`, `CurrentCarrierNetwork`, `CurrentMCC`, `CurrentMNC`, `ICCID`, `EID`, `IMEI`, `IsDataPreferred`, `IsRoaming`, `IsVoicePreferred`, `Label`, `LabelID`, `MEID`, `PhoneNumber`, `Slot` and `SubscriberCarrierNetwork`. A key marked “cannot collect as command inventory” is not necessarily unavailable from Apple; where Apple offers it, the stated projection or separate feature is still needed. The pinned command offers no IP address or list of Ethernet MAC addresses.
