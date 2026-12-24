# Recorded redacted iPhone platform fixture

BMC-0243 (recorded iOS platform target fixture), AC4. These are genuine **recorded, redacted** plists, copied byte-for-byte with the original provenance; they are not the older constructed fixtures.

Provenance SHA-256: `30020eec7c88a2566b43025d7407b9d665f6a499426acf6454c5f90afc5b7dcd`. The manifest retains the capture source revision, acceptance and Authenticate times, existing-enrolment mode, per-file hashes and redaction paths. Capture acceptance is historical, not a claim of current device state.

Only ProductName, OSVersion, BuildVersion, Model and MessageType strings remain clear; all other string leaves are HMAC tags. Nonsensitive typed booleans remain as captured under the capture redactor contract. The test validates hashes and redaction paths before modifying any in-memory map. It never reads an HMAC key or unredacts a value.

The parsed and persisted facts are iPhone12,1 / iOS 27.0.1 / build 24A446; DeviceInformation's Model is the distinct marketing part number MWLT2B. Authenticate has no Model. Tests must preserve this distinction.

Synthetic test context, **not original capture bytes**:

- In-memory UDID replacement selects a fresh local test channel; certificate bytes, enrolment, topic, push magic and push token are locally constructed test context, not captured transport authority.
- The in-memory DeviceInformation CommandUUID is the local served queue command and Status is explicitly supplied as Acknowledged. The redacted status cannot itself prove acknowledgment. These replacements exercise the accepted-response service boundary; they do not reconstruct the original values or qualify signing/capture custody.
- The negative control replaces only the in-memory DeviceInformation ProductName with VirtualMac2,1. It must change the canonical target to macOS, despite the prior iOS Authenticate. It is intentionally mutated evidence, never another recording.

The regression uses real PostgreSQL, the concrete Authenticate service, command queue send/result ingestion, current-generation observation attribution and the canonical validation-target view. Enrollment mode, observed supervision and ADE provenance are asserted independently: this recorded phone reports IsSupervised=false; the synthetic Device Enrollment context does not imply ADE or supervision. No live/device/capture/deploy proof is claimed. The prior constructed iOS fixtures and existing Mac fixtures are untouched.
