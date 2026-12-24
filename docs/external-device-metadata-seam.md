---
kind: design
reader: contributor
design_status: built
---

# External device-metadata seam

This page records the original design, including its pre-implementation
recommendation. The Intune reader is now built. For current credentials,
sync behaviour and directory group rules, see
[External device metadata in the operator guide](operator-guide.md#external-device-metadata).

## Decision

Read managed device inventory from Microsoft Graph. Keep its records,
sync history and evidence separate from BrewMDM enrolment and agent
observations. A matching serial number alone cannot establish a device's
identity.

## Original scope and non-goals

The provider runs only in the control plane. It obtains an app-only token, makes read-only HTTPS requests, normalizes managed-device records, and presents them with clear source and freshness labels in the console.

It does not:

- change the endpoint-agent protocol or require agent changes;
- create, update, delete, retire, wipe, or otherwise mutate an external provider's data;
- turn external enrollment or a serial number into BrewMDM enrollment, authentication, admission, policy targeting, or a metric label;
- add a root-helper capability, a Mach service, or any macOS privilege path;
- automatically alter `device_groups`, policy targets, or any other BrewMDM group membership.

The original design separated managed device reads from directory group
reads. The current connection needs both `DeviceManagementManagedDevices.Read.All`
and `Device.Read.All` to read the inventory and group membership. The server
seals the client secret supplied in Settings.

## Persisted seam

Future schema work creates four provider-owned concepts; none is a column on `managed_endpoints`.

| Concept | Required contents | Purpose |
| --- | --- | --- |
| Provider configuration | provider kind, tenant/client identifiers, immutable secret reference/version, enabled state | Identifies a read-only source without exposing credentials. |
| Sync run | provider, started/finished timestamps, outcome, fixed safe failure class, source snapshot identity/digest | Preserves history and makes freshness truthful. |
| External device record | provider-owned immutable managed-device identifier, normalized stable fields, provider timestamps, source snapshot/run | Retains the external inventory even if it has no BrewMDM endpoint. |
| Correlation record | external record, optional BrewMDM endpoint, status, confidence, evidence identifiers/digests, evaluated timestamp | Makes linkage explicit, reviewable, and non-destructive. |

Normalized provider facts are attached to an external device record and retain their source and provider-observed timestamp. Agent facts remain the immutable observations accepted from the authenticated endpoint and are never overwritten by provider data. A read shows both sources separately; a disagreement is a disagreement, not a merge rule.

Provider metadata should have a bounded, allowlisted normalized shape. Raw JSON is not a durable fact store or a console payload. The implementation must document each admitted field, its provider source, normalization, and whether it is display-only or usable in a future predicate vocabulary.

## Correlation contract

Correlation is evaluated against one complete, successfully normalized provider snapshot and the current BrewMDM agent facts. It records one of these statuses:

| Status | Meaning | Confidence |
| --- | --- | --- |
| `verified` | An Owner has approved a persistent binding between the provider's immutable managed-device identifier and an endpoint; no current conflict invalidates it. | verified |
| `high` | The record meets the automatic rule below and both sides are unique. | high |
| `uncorrelated` | A link cannot be established safely, including missing evidence. | none |
| `conflict` | Evidence points to more than one endpoint or record, or disagrees with an existing binding. | none |

The automatic `high` rule requires all of the following:

1. Exact equality of normalized serial number.
2. Exact equality of a normalized immutable hardware pair available from both sources, initially model identifier plus a device/OS identity field selected and documented per provider.
3. Exactly one matching external record in the published provider snapshot and exactly one matching endpoint in current BrewMDM agent facts.
4. No incompatible `verified` binding or prior conflict on either side.

Serial number alone never reaches `high`, never changes endpoint ownership, and never causes an automatic link. Normalization is deterministic and documented per field; it may remove formatting differences but may not infer or truncate a value to make a match.

An Owner may approve a binding only after reviewing the evidence. That creates a `verified` association keyed by the external provider's immutable managed-device identifier. It survives a later serial-number change unless a conflict check finds that the external identifier or endpoint is bound incompatibly. No sync may auto-reassign a provider record from one endpoint to another: it preserves the old association as `conflict` or `uncorrelated` until Owner action resolves it.

Correlation evidence stores identifiers and safe digests of the normalized fields used, not secret material or raw provider payloads. The console must show the status, confidence, evidence basis, and evaluation time.

## Uncorrelated is a first-class result

The product exposes both inventories, each queryable and filterable:

- external provider records with no correlated BrewMDM endpoint; and
- BrewMDM endpoints with no correlated record for an enabled provider.

Neither list implies a failure to enroll, an absence of data, or a policy decision. Each result includes provider state and `lastSuccessfulAt` so that a stale snapshot is not presented as a current absence. A never-configured provider is distinct from a configured provider with an empty successful snapshot, a current snapshot, and a failed or stale snapshot.

## Sync and failure semantics

A bounded scheduled control-plane worker performs the sync. It resolves the opaque secret reference at execution time, obtains only an app-only token, and uses only the allowlisted read endpoints and HTTP methods. Pagination, request sizes, and retained history have explicit implementation bounds; those values belong in server configuration rather than a protocol limits file.

The worker stages and normalizes a complete retrieval before publishing it in a transaction. A partial page sequence, token error, network error, malformed response, or normalization error records a failed run and leaves the last successful snapshot intact. The retained snapshot is visibly stale and carries its original `lastSuccessfulAt`; failure never deletes records or relabels them as absent.

Tests for the integration boundary must prove that token acquisition and allowlisted inventory reads are the only network actions. They must reject mutation methods and routes. Provider responses, authorization headers, and tokens are never emitted in failure evidence.

## Dynamic-group boundary

There are already bounded internal dynamic groups, but their current fact query contains BrewMDM endpoint facts only. External metadata is therefore provider data, not an implicit input to current group membership.

A later feature may define an explicit external-fact predicate vocabulary. That work needs its own rule-vocabulary, authorization, freshness, failure, and policy-targeting review. Until it lands, neither a correlated record nor an external group membership can create or change a BrewMDM dynamic group.

## Console contract

The console presents a provider's `never configured`, `current`, `stale`, and `failed` states, with safe outcome details and last-success time. Device views separate agent-observed facts from provider-reported facts and display source, timestamp, correlation status, and confidence. The two uncorrelated inventories remain reachable even when the last successful provider snapshot is stale.

## Original recommendation and boundary checks

The design was recommended as a server-internal seam. It asked for reviews of provider configuration, secret custody and correlation, covering the exact normalized field set and Owner binding flow, before implementation. It left the dynamic-group extension to a separate design and authorization decision.

| Question | Answer | Evidence and consequence |
| --- | --- | --- |
| New privilege path | No | The control-plane worker uses its existing outbound integration and secret-resolution boundary; it adds no macOS or root-helper authority. |
| Protocol change | No | Provider metadata, snapshots, and correlations are server-internal and do not alter the endpoint wire contract. |
| New Mach service | No | No macOS component is involved. |
