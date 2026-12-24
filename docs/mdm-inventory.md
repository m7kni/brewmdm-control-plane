---
kind: reference
reader: operator
---

# MDM imperative inventory

Operators queue one of six device-channel queries: DeviceInformation, SecurityInfo, ProfileList, CertificateList, InstalledApplicationList, or UserList. The request requires a current browser session with CSRF and origin validation, or an agent credential. The service rechecks current `OperationsCreate` authority, a live enrolment target, and the immutable access-right mask issued with that enrolment profile in the queue transaction.

Only acknowledged in-flight device-channel replies can replace facts. Stored paths begin with the request type and preserve plist keys and indexes, for example `ProfileList/ProfileList/0/PayloadIdentifier`. The allowlist retains bounded status data only. It excludes recovery keys, bootstrap and unlock tokens, certificate bytes, UDIDs, serial numbers, and arbitrary response leaves. An absent projected field means no admitted value was observed in that reply.

A SecurityInfo reply that says bootstrap-token software-update support is required begins a durable missing-token watch only when no bootstrap escrow exists. Repeated observations preserve the first missing timestamp. Escrow, an explicit false response, checkout, and disablement clear the watch and alarm. The maintenance worker writes the distinct `mdm.bootstrap-token.missing` audit and notification event after the 24-hour continuous window.

## Device information

The Inventory tab shows each acknowledged reading with its observation time. The last backup time is a device event, not when the server learned it. A zero battery level or disabled backup is a reported value, not missing data. Group rules use the same freshness window as storage and leave missing or stale values unknown, including under negation.

## Certificate inventory

Every certificate a device reports is recorded in `mdm_device_certificates`. Two sources feed it:

- An acknowledged CertificateList reply. Apple sends only `CommonName`, `IsIdentity` and `Data` (the DER certificate) for each item, so the projection keeps the common name and is-identity, and the server parses the DER for the subject, issuer, serial number, not-before, not-after and SHA-256 fingerprint. A reply replaces that enrolment's CertificateList certificates.
- The declarative `security.certificate.list` status item, parsed the same way from its base64 `data`, with its declaration identifier. A full status report replaces the declarative certificates; an incremental one updates the identifiers it names and deletes those marked removed.

A certificate whose DER cannot be parsed is stored as unreadable with its common name, is-identity and the fingerprint of the bytes the device sent. It is never dropped. Device data never fails a stored constraint: a serial longer than `certificateSerialHexDigits` makes the certificate unreadable, text longer than `certificateTextBytes` is not stored, and a status element whose identifier is longer than `certificateItemKeyBytes` is skipped (all in `internal/mdm/inventory/inventory-limits.v1.json`). Each source keeps every certificate the device reported, and the read returns them all. There is no limit on the count. The one bound is the size of a reply (`replyBytes`). The read says `truncated` when the last CertificateList reply reported more than is stored, as a reply stored by an earlier release can. The device page then says the list may be incomplete.

An enrolment keeps its identifier through a reauthentication or a wipe and re-enrolment, so the read, the truncation counts and service certificate renewal use only certificates the current authentication generation reported (`inventory.CurrentCertificatePredicate`). A declarative certificate counts while its status report carries the device channel's current generation; a current-generation status report that carries a readable `security.certificate.list` item (even an empty list, or removals of the last certificate) also makes the read observed with no rows (`inventory.CurrentDeclarativeReportPredicate`); the next status report after a generation change deletes the older ones before it merges. A CertificateList certificate counts while its command is still acknowledged on the enrolment's queue, which Authenticate clears, as for DeviceInformation facts.

The maintenance worker queues CertificateList once per `certificateListCadenceSeconds` (a day by default; the `mdm.inventory.certificateListCadenceSeconds` console setting changes it) on every Mac, iPhone, iPad, Apple TV, Apple Watch and Apple Vision device-channel enrolment whose issued rights include AllowInspection, User Enrollment included (Apple returns the managed certificates only). A device that acknowledges a profile carrying a certificate or identity payload (root, PKCS#1, PEM, PKCS#12, SCEP, ACME, or a service certificate delivery) is asked again at the next sweep whatever the cadence. Lost Mode suppresses the query, as it does the other scheduled inventory.

The enrolment record (`GET /api/v1/mdm/enrolments/{enrolmentId}`, the device page's Inventory tab) lists the certificates soonest expiry first. Each has an expiry state against the server clock: expired at or after not-after, expiring within `certificateExpiryWarningSeconds` (30 days by default), valid beyond that, and unknown for an unreadable certificate.
