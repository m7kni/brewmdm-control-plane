---
kind: guide
reader: operator
---

# Push certificate onboarding

The Owner console creates a signing request from an instance custodied key. Download the signed request, upload it at the Apple Push Certificates Portal using the Managed Apple Account recorded in the renewal hint, then upload the issued certificate to the console.

The private key is generated inside the control plane and stored as authenticated ciphertext in PostgreSQL. It never enters the browser response or the vendor signing request. The customer bearer is deployment configuration and is never shown in the console or stored with push credential metadata.

A pending session has a stable idempotency identity. Custody is written before its conditional PostgreSQL session record. If the session write fails after custody succeeds, retry the same operation identity. Custody returns the immutable coordinate instead of retaining another key. Certificate storage occurs only after the completion transaction locks the current credential and rejects a different topic. A storage success followed by transaction failure leaves a recoverable custody version under the same session identity. Retry that session.

Do not delete a pending session to make room for another attempt. It identifies immutable custody material that cannot be removed safely without inspecting the matching custody row. The Owner console can recover the committed singleton. Recovery requires fresh Owner authorization, returns the existing session ID and a newly signed copy of the persisted public CSR, and creates no key or custody value.

A renewal must use the same Managed Apple Account. The service reads the certificate subject UID topic, verifies the certificate matches the instance key, requires current validity and TLS client authentication, and rejects a replacement whose topic differs from the recorded topic before writing certificate custody.

The Owner routes are mounted at `/api/v1/mdm/onboarding`. They require the existing session cookie, matching CSRF cookie and header, canonical same origin browser headers, and the native Owner capability on the signed-in session. Responses contain only the onboarding ID and signed request. Runtime APNs composition obtains the TLS credential through the instance push certificate provider and does not expose private key bytes through the wizard API.
