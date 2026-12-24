# ADE client fixture provenance

All fixtures in `client_test.go` and `token_test.go` are **constructed-from**, not device-recorded.
All identifiers, cursors, OAuth components, sessions and timestamps are synthetic.
No token import, encrypted token, private key, account lookup or live Apple request is used.

Source contracts (DES-133 concrete freeze, Apple server protocol version 10):

- https://developer.apple.com/documentation/devicemanagement/authenticating-for-automated-device-enrollment
- https://developer.apple.com/documentation/devicemanagement/examining-server-tokens
- https://developer.apple.com/documentation/devicemanagement/fetch-devices
- https://developer.apple.com/documentation/devicemanagement/fetchdeviceresponse
- https://developer.apple.com/documentation/devicemanagement/sync-devices
- https://developer.apple.com/documentation/devicemanagement/define-profile
- https://developer.apple.com/documentation/devicemanagement/fetch-profile
- https://developer.apple.com/documentation/devicemanagement/assign-profile
- https://developer.apple.com/documentation/devicemanagement/activation-lock-devices
- https://developer.apple.com/documentation/devicemanagement/activationlockrequest
- https://developer.apple.com/documentation/devicemanagement/activationlockstatusresponse
- https://developer.apple.com/documentation/devicemanagement/creating-and-using-bypass-codes

Apple's current ActivationLockStatusResponse page names `response_status` without listing
its values. The six values the client admits are the ones Apple's earlier Device Assignment
documentation defined (SUCCESS, NOT_ACCESSIBLE, ORG_NOT_SUPPORTED, DEVICE_NOT_SUPPORTED,
DEVICE_ALREADY_LOCKED, FAILED); any other value is refused as an invalid response.

Tests create private synthetic file fixtures only in the tested checkout's ignored
`codex/ade-client-fixtures/`. Fixture directories and archived race symlinks are retained.
The request allowlist intercepts the fixed Apple origin before any network operation.
The redirect test rewrites an allowlisted request to a local HTTP fixture and uses the
real HTTP client redirect machinery. No real ADE egress is permitted.

This corpus proves only source-first client/parser behavior. It is not a recorded
response corpus, product credential, ADE enrollment or managed migration demonstration.
No service, database, audit or tracing integration exists in this slice; tests therefore
exercise actual returned errors and formatted objects, not invented service sinks.

Client profile validation covers structural wire bounds and skip-key uniqueness only.
Semantic skip-key validation against the actual target platform/version belongs to the
blocked `Service.DefineAndAssign` integration, and must be proved before production
calls or wiring. The client has no target/version input and invents no platform policy.

The I2 boundary tests additionally exercise nonhex opaque cursor continuation in the
actual JSON request, the declared `empty` profile status, transient session failures
followed by a fresh session without rebinding credentials, and terminal credential
denial blocking subsequent transport. Wrong-owner negative runtime proof is unverified;
no chown, sudo or fabricated UID evidence is used.
