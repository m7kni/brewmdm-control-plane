---
kind: guide
reader: operator
---

# Raw profile upload

The control plane accepts plain XML `.mobileconfig` files only. An upload that
contains a CMS signature is refused with an explanation that MDM delivery does
not use the signature. The server stores the accepted XML bytes unchanged
for device delivery. When the server uses an `InstallProfile` command, it
places those bytes in the command payload.

To remove a CMS signature from a profile you are authorised to modify, use a
local copy and inspect the result before uploading it:

```sh
openssl smime -verify -inform DER -in signed.mobileconfig -noverify -out unsigned.mobileconfig
```

The command extracts the CMS content without validating the signer. It does
not modify the resulting XML. A generated-key control is:

```sh
openssl req -x509 -newkey rsa:2048 -nodes -subj /CN=profile-test -keyout test-key.pem -out test-cert.pem
openssl smime -sign -binary -nodetach -in unsigned.mobileconfig -signer test-cert.pem -inkey test-key.pem -outform DER -out signed.mobileconfig
openssl smime -verify -inform DER -in signed.mobileconfig -noverify -out restored.mobileconfig
cmp unsigned.mobileconfig restored.mobileconfig
```

Keep the generated key and certificate outside the repository and delete them
after the local control. The service never reads a profile signing key.

## The PayloadEnabled key

Many vendor profiles carry `PayloadEnabled`. Apple does not document this key.
An upload accepts it when it is `true`. The server refuses any other value and
names the key, because a device could still apply settings that the file
appears to switch off. Remove the settings you do not want to send.

## App Auto-Patch settings

A profile cannot carry App Auto-Patch settings, because the server writes them
itself. Open **Software > Updates > Third-Party-Patcher**. An upload that contains that
preference domain is refused, and the answer names the field that holds it.

## Create or replace an assignment

Use `POST /api/v1/mdm/profiles` with the intended enrolment. To replace a
profile, keep the existing `PayloadIdentifier` in the corrected XML and
submit it with a new idempotency key. The server keeps the previous profile
and assignment history.

Browser uploads require a fresh session with `operations.create`. A custom
profile also needs `software.manage`, which Owners and Admins hold. The
[operator guide](local-control-plane.md#who-can-add-software) says which profiles are
custom. An Owner can use a fresh SSO session for this raw upload. The profile
editor and removal routes have their own authority checks.

An Owner or Admin's agent credential can create or replace a profile its issuer
is authorised to upload, including one that sets FileVault restrictions through
`com.apple.MCX`. Each write rechecks the credential and its issuer's current
authority. A narrower token or a credential whose issuer no longer qualifies is
refused.

The same rule covers importing a profile with no target (omit `enrolmentId`) and
replacing a library profile with a new file through
`POST /api/v1/mdm/profiles/library/{profileId}/revisions`. Each file stored
by a raw upload, direct or layered, is a numbered library revision, so it can be
replaced from its profile page or by an agent.

The same content-based rule covers direct and layered assignments: a file that
matches a settings form can use `operations.create` within the caller's scope;
a custom file needs the extra authority above. For layered claims, the
[API reference](api/reference/mdm-layer-assignments.md) also describes the
checks for shipped benchmarks and an existing custom profile with the same
identifier. Editor-owned assignments
cannot be replaced through raw upload. Raw upload, from an Owner or an agent,
excludes the FileVault escrow, recovery redirect and enablement payloads
(`com.apple.security.FDERecoveryKeyEscrow`,
`com.apple.security.FDERecoveryRedirect` and `com.apple.MCX.FileVault2`), which
stay with the FileVault editor.

A standing all-devices profile assignment's `libraryProfileId` pin acts as a
floor: the selector serves later revisions of that profile to newly enrolled
devices without a re-pin, and a replacement saved with `reinstall: true` moves
devices that hold an earlier revision up to it. Re-pinning a standing assignment
to an earlier library revision does not roll devices back. To roll back, upload
the earlier XML as a new revision through
`POST /api/v1/mdm/profiles/library/{profileId}/revisions` with `reinstall: true`.

To create or replace a profile with an agent credential, set `BREWMDM_URL`,
`BREWMDM_AGENT_TOKEN`, `ENROLMENT_ID` and `PROFILE`. Send a new
`Idempotency-Key` of at least 16 characters for each change, and reuse it only to
retry the same request:

```bash
base64 < "$PROFILE" | tr -d '\n' \
  | jq -Rc --arg enrolmentId "$ENROLMENT_ID" '{enrolmentId: $enrolmentId, profile: .}' \
  | curl --disable --silent --show-error --fail --proto '=https' \
    --variable '%BREWMDM_AGENT_TOKEN' \
    --expand-header 'Authorization: Bearer {{BREWMDM_AGENT_TOKEN}}' \
    --header 'Content-Type: application/json' \
    --header "Idempotency-Key: $(uuidgen)" \
    --data-binary @- "${BREWMDM_URL%/}/api/v1/mdm/profiles"
```

To remove a profile, send its `PayloadIdentifier`:

```bash
jq -nc --arg enrolmentId "$ENROLMENT_ID" --arg payloadIdentifier "$PAYLOAD_IDENTIFIER" \
    '{enrolmentId: $enrolmentId, payloadIdentifier: $payloadIdentifier}' \
  | curl --disable --silent --show-error --fail --proto '=https' \
    --variable '%BREWMDM_AGENT_TOKEN' \
    --expand-header 'Authorization: Bearer {{BREWMDM_AGENT_TOKEN}}' \
    --header 'Content-Type: application/json' \
    --header "Idempotency-Key: $(uuidgen)" \
    --data-binary @- "${BREWMDM_URL%/}/api/v1/mdm/profiles/removals"
```

An agent credential can remove a layered or a direct assignment within its
issuer's authority. Removing a FileVault editor profile or an identifier with
no assignment requires an Owner credential.

Each agent change records the issuer and the credential through the
admitted use in `GET /api/v1/access/api-token-audit-events`. Audit records never
contain the profile bytes or a payload secret such as a Wi-Fi key.

An accepted upload records source `raw_upload` on the delivery request. Check
the current device observation to confirm the installed profile. A command
acknowledgement records the device response to the command.
