# Constructed iOS fixtures, not device recordings

Classification: **constructed-from primary schema**, Apple device-management revision `09f249a06e7e3289930bf6d05f38fb562f748ebf` (the revision pinned in `internal/mdm/schema/generate.go`).

- Authenticate: https://github.com/apple/device-management/blob/09f249a06e7e3289930bf6d05f38fb562f748ebf/mdm/checkin/authenticate.yaml
- DeviceInformation: https://github.com/apple/device-management/blob/09f249a06e7e3289930bf6d05f38fb562f748ebf/mdm/commands/deviceinformation.yaml

`ios-authenticate.plist` constructs MessageType, UDID, ProductName and OSVersion, deliberately omitting Model and DeviceName. The identity is synthetic; the hardware identifier and version are supported example-shaped values, not captured facts.

`../../command/testdata/ios-device-information.plist` constructs the acknowledged response envelope and ProductName, Model, OSVersion query responses. ProductName is a hardware identifier; Model deliberately has the different marketing-part-number format. The test substitutes only its generated command UUID. Neither hardware identifier nor marketing number claims a captured device pairing.

No payload was acquired from a device or a live Apple service. These fixtures prove accepted source-shaped ingestion and regression behavior only. Recorded-worded BMC-0243 (MDM platform discriminator and single validation target) AC4 remains unchecked; no recording was acquired for these fixtures. The documented-shape substitute exercises Authenticate followed by real operator `inventory.Enqueue` of DeviceInformation. It is not evidence of a device-recorded pair.
