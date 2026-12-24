---
kind: design
reader: contributor
design_status: proposed
---

# Private-tap credential delivery

This page records a design. For how it works today, see
[Separate observed taps from managed tap operations](guide/homebrew-management/index.md#separate-observed-taps-from-managed-tap-operations).

## Status and boundary

This is a design. It enables
nothing: it makes no protocol, schema, control-plane, agent, endpoint, deployment, or privilege-path
change.

The design reuses the secret brew-configuration mechanism implemented as
`internal/endpointsecret` in the control plane and
`HomebrewEndpointSecretContext` in the macOS agent. Private-tap credentials do
not get a second value store, cipher, delivery API, receipt, targeting model,
audit vocabulary, or endpoint persistence path.

The public-tap execution and rollback contract is unchanged. This document describes only how a credential crosses the
existing secret boundary and is consumed during one authenticated HTTPS Git
clone after that execution path is separately approved.

## Existing mechanism to preserve

The existing mechanism has these security properties:

1. An owner with `endpoint-secrets.manage` submits a display name, an
   environment-variable key, a value, and endpoint/group targets. Read APIs
   return metadata only.
2. The control plane seals each immutable revision under the existing instance
   DEK, with the revision identifier in the authenticated-encryption domain.
   Tables and identifier-only audit events keep targeting and delivery metadata
   separate from ciphertext.
3. An authenticated endpoint asks for secrets using the exact operation,
   delivery-attempt, endpoint, and offer-digest tuple. The first successful
   delivery freezes the selected revision identifiers for that attempt;
   retries replay those bindings even if the current revision changes later.
4. The endpoint validates the closed delivery document, holds values in a
   `HomebrewEndpointSecretContext`, returns a value-free receipt, and overlays
   the bindings only onto the managed child environment. Protected containment
   variables win over a conflicting secret key.
5. Values are absent from command arguments, receipts, persisted operation
   state, audit rows, and public metadata. Child output passes through the
   existing streaming exact-value redactor before classification or
   persistence.

The relevant implementation anchors are `internal/endpointsecret/service.go`,
`internal/endpointsecret/cipher.go`, `db/schema/000000000106_endpoint_secrets.sql`, and
`internal/httpapi/endpoint_secret_routes.go` in the control plane, plus
`HomebrewRemoteOperationComposition.swift`,
`HomebrewOperationOutputCapture.swift`, and `MacOSHomebrewProcessRunner.swift`
in the macOS agent.

## Private-tap binding

A future private-tap configuration has three non-secret coordinates:

- the canonical tap name;
- the canonical HTTPS remote, with no user information in the URL; and
- the stable identifier of an existing endpoint secret.

The credential kind is HTTPS basic authentication: the tap configuration holds
the non-secret username, while the referenced endpoint-secret revision holds
only the password or token. No credential appears in the remote URL. A private
tap configuration may reference exactly one live secret, and a secret may be
used only when its endpoint/group targeting also selects the offered endpoint.
The control plane rejects a private-tap offer when either side of that
intersection is absent rather than broadening either target set.

### Authorisation and immutable operation binding

Creating a private-tap operation is one control-plane transaction. In that
transaction, before it writes an operation, target, offer, or binding, the
server authorises the author for both `operations.create` and
`endpoint-secrets.manage`; it then resolves the non-deleted secret, canonical
remote, canonical tap name, username, source environment-variable name, and
the immutable endpoint/group target snapshot. The same transaction writes the
immutable operation-to-secret association and the immutable remote/target
binding, and commits the operation only if every check succeeds. A failed
authorisation or validation rolls the whole transaction back. Knowing a stable
secret identifier is never authority to bind or deliver it.

The association has exactly one server-selected secret identifier and its
source environment-variable name. It is authoritative operation state, not
endpoint input and not a value inferred from all secrets that happen to target
the endpoint. The operation request and every signed offer digest cover the
canonical tap name, canonical remote, username, selected secret identifier,
source environment-variable name, transform identifier, and immutable target
snapshot. They do not cover a credential value, ciphertext, or value digest.
Neither an endpoint request nor a receipt can substitute any of those fields.

At delivery, the existing endpoint-secret service first validates the exact
operation, offered endpoint, delivery attempt, and offer digest. For a tap
attempt, it must additionally load the immutable operation-to-secret
association. Before it creates the first delivery binding, that same
first-binding transaction re-evaluates the selected secret's current direct
endpoint target or current group membership at the group's current revision.
It refuses delivery if neither current target selects the endpoint; the
immutable target snapshot authorises operation creation but is not a substitute
for this current-delivery revocation check. Only then does it select that one
live secret's current revision. It must not fall back to its generic "all
secrets targeted at this endpoint" selector. The first successful delivery
persists the selected secret and revision in the existing delivery binding.
Retries first find that binding, require the same operation, tap attempt,
endpoint, and offer digest, and replay it without re-evaluating current
targeting. Therefore a target removal before first delivery refuses, while a
target removal after first delivery cannot alter its frozen replay. The
operation-to-secret association is immutable before delivery and the
operation-to-secret-revision association is immutable after first delivery.

The tap attempt is valid only while its operation delivery attempt is offered,
acknowledged, or running, and only when that attempt's recorded operation,
endpoint, and offer digest equal the delivery correlation. The existing
value-free receipt remains the receipt mechanism: it is accepted only against
that delivery and its persisted single binding. It records the selected secret
identifier, revision identifier, and source environment-variable name; it
neither accepts nor reports an endpoint-chosen selector or transformed value.
There is no tap-specific credential payload.

## Reserved names and transform

Endpoint-secret owners continue to supply a globally unique source
environment-variable name. That source name remains the name in the shared
delivery binding and receipt; a private-tap operation neither changes it nor
claims it as an agent-owned name. The agent transforms the sole validated
source binding in memory, immediately before the clone, into these
agent-reserved child-only keys:

- `BREWMDM_TAP_ASKPASS_USERNAME` for the non-secret configured username;
- `BREWMDM_TAP_ASKPASS_SECRET` for the delivered password or token; and
- `GIT_ASKPASS` for the immutable bundled helper path.

The reserved set is part of the immutable operation binding and offer digest.
No owner-created endpoint secret may use a reserved name; a legacy live secret
with one makes private-tap operation creation fail closed until it is removed.
A selected source name must be distinct from every reserved name. This is a
control-plane validation rule, not a precedence rule: it prevents a
globally-unique owner name from colliding with an agent key before delivery.

The transform consumes exactly one delivered source binding whose secret and
source name equal the immutable association, copies its value only to
`BREWMDM_TAP_ASKPASS_SECRET`, and removes the source key from the clone child
environment. It never mutates the shared delivery record or receipt. A missing,
duplicate, mismatched, or reserved-name source binding fails closed before
launch. Structured diagnostics suppress each of the three reserved keys and
the delivered source key by key name; no diagnostic decides to mask by matching
inside a value. The existing exact-value streaming redactor remains the
separate boundary for raw child bytes.

## Clone-time consumption

The tap launcher combines the transformed secret and non-secret username only
at the irreversible clone boundary. A bundled, code-signed askpass program
reads the two reserved volatile variables and answers Git's username and
password prompts over its inherited pipes. The helper does not accept a path,
write a file, consult a keychain, or invoke the root helper. It clears its
working buffers before exit.

The clone keeps the public-tap isolation posture:

- HTTPS is the only admitted Git protocol;
- the canonical remote has no user information, query, fragment, redirect, or
  alternate authority;
- the unique, owner-verified empty `HOME` prevents ambient user or service
  configuration;
- system/global Git configuration, interactive terminal prompting, SSH
  askpass, ambient credential helpers, and repository reuse stay disabled; and
- the askpass path is an immutable installed program selected by the agent,
  never a delivered value.

The private path differs from the public path only by replacing the fixed
`GIT_ASKPASS=/usr/bin/false` refusal with the fixed bundled helper for the
single clone. The secret is not placed in an argument, URL, Git configuration
file, Homebrew environment file, shell profile, keychain, repository config,
or tap checkout. When the clone process tree terminates, dropping the
`HomebrewEndpointSecretContext` and helper buffers is the credential rollback.

Environment maps are not logged. Structured diagnostics and raw output retain
the key-name and streaming-redaction boundaries defined above.

## Lifecycle outcomes

| Property | Private-tap outcome through the shared mechanism | Observable proof required before implementation acceptance |
| --- | --- | --- |
| Confidentiality | Owner reads are metadata-only; the value is sealed at rest, delivered only on the authenticated agent channel, absent from URLs/arguments/receipts/audit, and held only in the clone process tree. | Reject value-bearing read/export responses; inspect database and audit projections for plaintext and value digests; prove the clone argv and remote URL are value-free; deliberately echo the environment and prove no raw credential reaches persisted output. |
| Least access | The operation author needs `operations.create` and `endpoint-secrets.manage` in the transaction that persists the immutable remote/target and one-secret association; endpoint and group targets must intersect the tap target; first delivery also re-evaluates current direct/group targeting; delivery needs the authenticated endpoint and exact operation/tap-attempt/offer-digest tuple; only the associated secret enters the clone. | Negative tests for missing either capability, rollback of a failed same-transaction authorisation, endpoint, group revision, operation, tap attempt, offer digest, terminal state, unrelated secret, endpoint-supplied selector, and remote; prove group removal before first delivery refuses, while removal after a successful first delivery leaves the frozen replay unchanged; a positive test identifies exactly one delivered secret/revision without recording its value. |
| Rotation | Rotation creates a fresh immutable revision. A new tap operation receives it without endpoint action. An already delivered attempt replays its frozen old revision, matching secret brew configuration behavior. | Run one clone attempt on revision A, rotate centrally, prove its replay remains A, then start a new attempt and prove its value-free delivery/receipt names revision B and only B authenticates. |
| Revocation | Deleting the secret removes its current revision and prevents selection for new operations. It does not recall a value already delivered to an in-flight attempt and does not delete source already cloned. Upstream credential revocation is a separate operator action. | Prove a new attempt after deletion gets no binding and cannot authenticate; prove audit records deletion without value material; state separately whether the upstream credential was revoked. |
| Endpoint persistence and readability | No credential is written to endpoint storage, repository configuration, a shell profile, a keychain, or command arguments. A normal device user cannot read the daemon/clone environment. A locally privileged adversary is outside this guarantee. | Compare the isolated home, tap destination metadata, process arguments, repository config, and relevant persistent stores before/after clone; attempt read-back as the logged-in device user; do not claim resistance to root without a separate threat-model decision. |
| Clone-time consumption | Only the fixed helper receives the credential, only for one canonical HTTPS remote and one clone process tree. Redirects and fallback helpers are refused. | A real authenticated remote clone succeeds; missing/wrong/revoked credentials, redirects, alternate protocols, helper substitution, ambient configuration, and pre-existing repository state all fail closed without exposing the value. |

The proofs above compare the private-tap lifecycle directly with an equivalent
secret brew-configuration lifecycle. Equivalence means the same targeting,
revision freeze, rotation timing, delete timing, delivery authentication,
receipt contents, audit vocabulary, volatile endpoint lifetime, and output
redaction. A private-tap result does not count if it uses a second secret store
or a credential-specific delivery channel, even if the clone succeeds.

## Failure and rollback boundaries

Before delivery, a missing `endpoint-secrets.manage` authorisation in the
operation transaction, an invalid tap/secret reference, reserved-name conflict,
target mismatch or current-target revocation before first binding, missing
current revision, endpoint-supplied selector, unauthenticated request,
mismatched tap attempt or offer digest, or non-active operation attempt fails
without a delivery. After the first delivery, the immutable single binding is
replay-stable; it is not silently replaced by rotation or later target removal.
A missing or invalid receipt, malformed or non-single binding, unavailable
helper, credential rejection, redirect, or clone failure fails the operation
closed and releases the volatile context. No fallback may consult ambient Git
configuration, a keychain, an interactive prompt, SSH, the root helper, or a
credential embedded in the URL.

The credential layer promises that rollback leaves no credential artefact. It
does not define whether a failed clone leaves or removes a partial tap checkout,
nor may it weaken the public-tap pre-state and rollback rules. Those behaviors
remain acceptance boundaries of the tap execution work and must pass their own integrated
security review before `operationtransport.Config.Taps` can be set.

## What is not proven

This is a design only. No authenticated private remote has been cloned, no
endpoint readability test has run, and no live rotation or revocation has
happened. Implementation may start only from this boundary, after the tap
execution path is separately authorised, and must keep
`operationtransport.Config.Taps` unset until the integrated security review
passes.
