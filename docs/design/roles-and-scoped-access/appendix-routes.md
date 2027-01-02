---
kind: design
reader: contributor
design_status: approved
---

# Capabilities and routes

**Design record, approved.** The role table describes the final design; the route inventory
reflects the mounted routes. For current behaviour, see
[Console identity and access](../../guide/identity/console-access.md).

This appendix belongs to [Roles and scoped access](design.md). Numbers refer to the [implementation plan](design.md#implementation-plan).

Use this inventory to find the operations to check when implementing a capability.
The [interface contracts](appendix-interfaces.md) define changes, including new and retired
routes. Paths omit `/api/v1`. An operation can appear under several capabilities.
A structural check uses the caller's status. Session operations concern the signed-in person.

**Group use** means at least one use of the capability can be delegated to a named group.
It does not grant every operation in that row. Apply the [scope rules](design.md#what-groups-will-cover)
to the validated request, the stored object and every target. A fleet-wide action still
requires a complete fleet-wide assignment. Session and structural checks are listed separately from named capabilities.

## Roles after implementation

The table describes the final design, including the expansion of Admin rights
in step 10. A full agent credential uses its actual issuer's current role, not
a substitute Owner identity. Person-only and protected Owner actions keep
their separate checks. The custom column indicates whether an Owner or Admin may include the capability in a
custom role. Prerequisites, personal confirmation and restrictions on particular operations
still apply. For example, revealing a FileVault recovery key requires fleet-wide access.

| Capability | Built-in roles | Custom | Group use |
| --- | --- | --- | --- |
| `access.mutate` | Owner, Admin | No | No |
| `access.read` | Owner, Admin, Auditor | Yes | No |
| `approve_device_enrollment` | Owner, Admin | No | No |
| `audit.export` | Owner, Admin | No | No |
| `audit.read` | Owner, Admin, Auditor | Yes | No |
| `brew-configuration.manage` | Owner, Admin | Yes | No |
| `brew-configuration.read` | Owner, Admin, Operator, Auditor | Yes | No |
| `brewfiles.manage` | Owner, Admin | No | No |
| `catalogue.requests.manage` | Owner, Admin | Yes | No |
| `catalogue.requests.read` | Owner, Admin, Auditor | Yes | No |
| `commands.read` | Owner, Admin, Operator, Auditor | Yes | Yes |
| `commands.run` | Owner, Admin, Operator | Yes | Yes |
| `conformance.read` | Owner, Admin, Operator, Auditor | Yes | Yes |
| `custom-attributes.manage` | Owner, Admin | Yes | Yes |
| `custom-attributes.read` | Owner, Admin, Operator, Auditor | Yes | Yes |
| `device-groups.manage` | Owner, Admin | Yes | No |
| `device-groups.read` | Owner, Admin, Operator, Auditor | Yes | Yes |
| `device-secrets.reveal` | Owner, Admin | Yes | Yes |
| `device.approve` | Owner, Admin | No | No |
| `device.commands.cancel` | Owner, Admin | Yes | Yes |
| `device.destructive` | Owner, Admin | Yes | Yes |
| `device.revoke` | Owner, Admin | No | No |
| `diagnostics.manage` | Owner, Admin | Yes | Yes |
| `endpoint-secrets.manage` | Owner, Admin | No | No |
| `endpoint.update.manage` | Owner, Admin | Yes | No |
| `endpoint.update.read` | Owner, Admin, Auditor | Yes | Yes |
| `fleet-config:apply` | Owner, Admin | No | No |
| `fleet-config:export` | Owner, Admin | No | No |
| `fleet-config:plan` | Owner, Admin | No | No |
| `fleet.metadata.manage` | Owner, Admin, Operator | Yes | Yes |
| `fleet.metadata.read` | Owner, Admin, Operator, Auditor | Yes | Yes |
| `fleet.metadata.redact` | Owner, Admin | Yes | Yes |
| `fleet.read` | Owner, Admin, Operator, Auditor | Yes | Yes |
| `fleet.ring.manage` | Owner, Admin | Yes | Yes |
| `fleet.ring.read` | Owner, Admin, Auditor | Yes | Yes |
| `governance.mutate` | Owner, Admin | No | No |
| `governance.read` | Owner, Admin, Auditor | Yes | No |
| `identity.manage` | Owner, Admin | No | No |
| `mdm.ade.manage` | Owner, Admin | No | No |
| `mdm.enrolment-links.manage` | Owner, Admin | No | No |
| `mdm.location.read` | Owner, Admin | Yes | Yes |
| `mdm.lost-mode.manage` | Owner, Admin | Yes | Yes |
| `mdm.remote-operations` | Owner, Admin, Operator | No | Yes |
| `notifications.manage` | Owner, Admin | No | No |
| `operations.cancel` | Owner, Admin, Operator | Yes | Yes |
| `operations.create` | Owner, Admin, Operator | Yes | Yes |
| `operations.read` | Owner, Admin, Operator, Auditor | Yes | Yes |
| `policy.activate` | Owner, Admin | No | No |
| `policy.read` | Owner, Admin, Operator, Auditor | Yes | Yes |
| `remediation.manage` | Owner, Admin | No | No |
| `reports.manage` | Owner, Admin | Yes | No |
| `reports.read` | Owner, Admin, Auditor | Yes | Yes |
| `sbom.export` | Owner, Admin | No | No |
| `sbom.verifier-metadata.export` | Owner, Admin | No | No |
| `scripts.manage` | Owner, Admin | Yes | No |
| `scripts.run` | Owner, Admin, Operator | Yes | Yes |
| `software.manage` | Owner, Admin | Yes | No |
| `vetted-commands.manage` | Owner, Admin | No | No |
| `vetted-commands.run` | Owner, Admin | Yes | Yes |
| `vulnerabilities.read` | Owner, Admin, Operator, Auditor | Yes | Yes |

## Routes by capability

The inventory covers the distinct method and path pairs for console and automation access.
Only the OpenID Connect (OIDC) router serves production. The legacy test router retains its own
Owner-only display-name operation. The OIDC router takes display names from the identity provider.

The [request contracts](appendix-interfaces.md#request-contracts) distinguish release B's
assignment and lifecycle operations from the retired routes and later steps.

| Capability | Method and path |
| --- | --- |
| `access.mutate` | `DELETE /access/api-tokens/{tokenId}`, `GET /access/api-token-audit-events`, `GET /access/api-tokens`, `POST /access/api-tokens`, `POST /access/api-tokens/{tokenId}/rotate` |
| `access.mutate` | `POST /access/users`, `POST /access/users/{userId}/lifecycle`, `PUT /access/users/{userId}/assignments`, `PUT /oidc/admission` |
| `access.read` | `GET /access/roles`, `GET /access/users`, `GET /oidc/admission`, `GET /oidc/connection` |
| `approve_device_enrollment` | `GET /device-enrollment/preauthorizations`, `POST /device-enrollment/claims/{claimId}/approve`, `POST /device-enrollment/claims/{claimId}/reject`, `POST /device-enrollment/preauthorizations`, `POST /device-enrollment/preauthorizations/{authorizationId}/revoke`, `POST /mdm/enrolments/{enrolmentId}/agent-rollout/retry` |
| `approve_device_enrollment` | `PUT /device-groups/{groupId}/agent-rollout` |
| `audit.export` | `DELETE /audit-events/stream`, `GET /audit-events/exports`, `GET /audit-events/exports/{artifactID}`, `GET /audit-events/stream`, `POST /audit-events/export`, `POST /audit-events/stream/pause` |
| `audit.export` | `POST /audit-events/stream/resume`, `PUT /audit-events/stream` |
| `audit.read` (browser only, acknowledgement requires an Owner) | `GET /audit-events/emergency`, `POST /audit-events/emergency/{eventID}/acknowledge` |
| `audit.read` | `GET /audit-events/export-event-types`, `GET /audit-events/people`, `GET /audit-events/timeline`, `GET /settings/runtime/{key}/history` |
| `brew-configuration.manage` | `POST /brew-configuration` |
| `brew-configuration.read` | `GET /brew-configuration`, `GET /brew-configuration/effective` |
| `brewfiles.manage` | `GET /brewfiles`, `GET /brewfiles/search`, `GET /brewfiles/{brewfileId}/history`, `GET /brewfiles/{brewfileId}/publication-adoption`, `POST /brewfiles`, `POST /brewfiles/{brewfileId}/activate` |
| `brewfiles.manage` | `POST /brewfiles/{brewfileId}/publication-adoption`, `POST /version-locks/brewfiles/{brewfileId}/revisions/{configurationRevision}`, `PUT /brewfiles/{brewfileId}` |
| `catalogue.requests.manage` | `POST /catalogue/presentation`, `POST /catalogue/requests`, `POST /catalogue/requests/{requestId}/approve`, `POST /catalogue/requests/{requestId}/rebase`, `POST /catalogue/requests/{requestId}/reject`, `POST /catalogue/requests/{requestId}/withdraw` |
| `catalogue.requests.read` | `GET /catalogue`, `GET /catalogue/availability/baseline`, `GET /catalogue/availability/disagreements`, `GET /catalogue/availability/package`, `GET /catalogue/requests`, `GET /catalogue/requests/proposals/{proposalId}` |
| `commands.read` | `GET /command-analytics/devices/{deviceID}`, `GET /command-analytics/fleet`, `GET /commands`, `GET /vetted-commands`, `POST /command-analytics/exports` |
| `commands.run` | `POST /commands`, `POST /vetted-commands/{checkId}/runs` |
| `conformance.read` | `GET /conformance`, `GET /policy/version-ceilings` |
| `custom-attributes.manage` | `POST /custom-attributes`, `POST /custom-attributes/values/import`, `PUT /custom-attributes/values` |
| `custom-attributes.read` | `GET /custom-attributes` |
| `device-groups.manage` | `DELETE /device-groups/{groupId}`, `GET /mdm/device-correlations/suggestions`, `POST /device-groups`, `POST /device-groups/{groupId}/app-removals`, `POST /device-groups/{groupId}/revisions`, `POST /device-groups/{groupId}/rule` |
| `device-groups.manage` | `POST /device-groups/{groupId}/rule/evaluate`, `POST /mdm/device-correlations/{deviceChannelId}/resolutions`, `POST /mdm/enrolments/{enrolmentId}/agent-rollout/retry`, `POST /mdm/migration-waves`, `POST /mdm/migration-waves/{waveId}/close`, `POST /mdm/migration-waves/{waveId}/devices` |
| `device-groups.manage` | `POST /mdm/migration-waves/{waveId}/devices/remove`, `PUT /device-groups/{groupId}/agent-rollout`, `PUT /mdm/migration-waves/{waveId}` |
| `device-groups.read` | `GET /device-groups`, `GET /device-groups/rule/options`, `GET /device-groups/{groupId}`, `GET /device-groups/{groupId}/agent-rollout`, `GET /device-groups/{groupId}/agent-rollout/deliveries`, `GET /device-groups/{groupId}/assigned-items` |
| `device-groups.read` | `GET /device-groups/{groupId}/revisions/{revision}`, `GET /device-groups/{groupId}/rule`, `GET /mdm/group-setting-overlaps`, `POST /device-groups/rule/preview`, `POST /mdm/migration-waves/{waveId}/apple-business-activities` |
| `device-secrets.reveal` | `POST /mdm/enrolments/{enrolmentId}/activation-lock/bypass-code/reveal`, `POST /mdm/enrolments/{enrolmentId}/activation-lock/server-bypass-code/reveal`, `POST /mdm/enrolments/{enrolmentId}/local-admin/reveal`, `POST /mdm/enrolments/{enrolmentId}/local-admin/rotations`, `POST /mdm/filevault/devices/{deviceChannelId}/recovery-key/reveal` |
| `device.approve` | `GET /device-enrollment/claims` |
| `device.commands.cancel` | `POST /mdm/enrolments/{enrolmentId}/commands/cancel-pending`, `POST /mdm/enrolments/{enrolmentId}/commands/{commandUuid}/cancel` |
| `device.destructive` | `POST /mdm/apps-catalogue/removals`, `POST /mdm/enrolments/{enrolmentId}/destructive-commands`, `POST /mdm/enrolments/{enrolmentId}/remote-operations` |
| `device.revoke` | `POST /device-retirements` |
| `diagnostics.manage` | `DELETE /device-groups/{groupId}/diagnostics-levels`, `DELETE /devices/{deviceId}/diagnostics-levels`, `DELETE /diagnostics-levels`, `GET /devices/{deviceId}/endpoint-log-stream`, `GET /devices/{deviceId}/endpoint-log-stream/records`, `PUT /device-groups/{groupId}/diagnostics-levels` |
| `diagnostics.manage` | `PUT /devices/{deviceId}/diagnostics-levels`, `PUT /devices/{deviceId}/endpoint-log-stream`, `PUT /diagnostics-levels` |
| `endpoint-secrets.manage` | `DELETE /endpoint-secrets/{secretId}`, `DELETE /mdm/enrolment-issuer/external/activation`, `DELETE /mdm/enrolment-issuer/external/drafts/{draftId}`, `GET /endpoint-secrets`, `GET /endpoint-secrets/{secretId}`, `GET /mdm/baseline/bindings`, `GET /mdm/enrolment-issuer` |
| `endpoint-secrets.manage` | `GET /mdm/enrolment-issuer/external/chain`, `GET /mdm/enrolment-issuer/external/revocations-due`, `GET /mdm/service-ca`, `GET /mdm/service-certificates`, `POST /endpoint-secrets`, `POST /endpoint-secrets/{secretId}/rotate` |
| `endpoint-secrets.manage` | `POST /mdm/enrolment-issuer/external/activation`, `POST /mdm/enrolment-issuer/external/test`, `POST /mdm/service-ca/issuing-requests`, `PUT /mdm/baseline/bindings`, `PUT /mdm/enrolment-issuer/external`, `PUT /mdm/service-ca/issuing-certificate` |
| `endpoint-secrets.manage` | `PUT /mdm/service-certificates/{slug}` |
| `endpoint.update.manage` | `POST /endpoint-update/releases`, `POST /endpoint-update/releases/{releaseId}/halt`, `POST /endpoint-update/releases/{releaseId}/promote`, `POST /endpoint-update/rollback-directives`, `PUT /endpoint-update/packages/{manifestId}` |
| `endpoint.update.read` | `GET /device-groups/{groupId}/diagnostics-levels`, `GET /devices/{deviceId}/diagnostics-levels`, `GET /devices/{deviceId}/endpoint-update`, `GET /diagnostics-levels`, `GET /diagnostics-levels/overrides`, `GET /endpoint-update/releases` |
| `endpoint.update.read` | `GET /endpoint-update/releases/{releaseId}` |
| `fleet-config:apply` | `GET /fleet-config/git-app-store-assignments/{assignmentId}/proposal`, `GET /fleet-config/git-groups/{groupId}/proposal`, `GET /fleet-config/git-package-assignments/{assignmentId}/proposal`, `POST /fleet-config/apply`, `POST /fleet-config/git-app-store-assignments/{assignmentId}/proposal`, `POST /fleet-config/git-apply` |
| `fleet-config:apply` | `POST /fleet-config/git-groups/{groupId}/proposal`, `POST /fleet-config/git-package-assignments/{assignmentId}/proposal` |
| `fleet-config:export` | `GET /mdm/baseline/revisions`, `GET /mdm/baseline/revisions/{from}/diff/{to}`, `GET /mdm/baseline/revisions/{revision}/templates/{template}/export`, `POST /fleet-config/export` |
| `fleet-config:plan` | `GET /fleet-config/git-refresh`, `POST /fleet-config/plan` |
| `fleet.metadata.manage` | `DELETE /devices/{deviceId}/attachments/{attachmentId}`, `DELETE /package-taxonomy/packages/{kind}/{identity}/override`, `POST /device-details/import`, `POST /device-details/import/preview`, `POST /device-tags`, `POST /devices/{deviceId}/attachments` |
| `fleet.metadata.manage` | `POST /devices/{deviceId}/custodians`, `POST /devices/{deviceId}/details`, `POST /devices/{deviceId}/directory`, `POST /devices/{deviceId}/notes`, `POST /devices/{deviceId}/notes/{noteId}/supersede`, `POST /mdm/enrolments/{enrolmentId}/operator-metadata/details` |
| `fleet.metadata.manage` | `POST /mdm/enrolments/{enrolmentId}/operator-metadata/directory`, `PUT /package-taxonomy/packages/{kind}/{identity}/override` |
| `fleet.metadata.read` | `GET /device-details/export`, `GET /devices/{deviceId}/attachments`, `GET /devices/{deviceId}/attachments/{attachmentId}/content`, `GET /devices/{deviceId}/custodians`, `GET /devices/{deviceId}/details`, `GET /devices/{deviceId}/external-device-metadata` |
| `fleet.metadata.read` | `GET /devices/{deviceId}/notes`, `GET /directory-users/{directoryUserId}`, `GET /external-device-metadata/providers`, `GET /external-device-metadata/providers/{providerConfigurationId}/devices`, `GET /external-device-metadata/providers/{providerConfigurationId}/uncorrelated/endpoints`, `GET /mdm/enrolments/{enrolmentId}/operator-metadata` |
| `fleet.metadata.read` | `POST /devices/{deviceId}/notes/search`, `POST /directory-users/search` |
| `fleet.metadata.redact` | `POST /devices/{deviceId}/notes/{noteId}/redact` |
| `fleet.read` | `GET /dashboard`, `GET /devices`, `GET /devices/{deviceId}`, `GET /devices/{deviceId}/ade`, `GET /devices/{deviceId}/compliance/homebrew`, `GET /devices/{deviceId}/compliance/homebrew/history` |
| `fleet.read` (browser only, clearing also requires an administrative session) | `GET /devices/{deviceId}/compliance/homebrew/breach`, `POST /devices/{deviceId}/compliance/homebrew/breach/clear` |
| `fleet.read` | `GET /devices/{deviceId}/facts`, `GET /devices/{deviceId}/inventory/homebrew`, `GET /devices/{deviceId}/inventory/homebrew/history`, `GET /devices/{deviceId}/inventory/homebrew/history/diff`, `GET /devices/{deviceId}/mdm`, `GET /devices/{deviceId}/mdm/security-baseline` |
| `fleet.read` | `GET /devices/{deviceId}/packages/adoption`, `GET /devices/{deviceId}/setup-progress`, `GET /devices/{deviceId}/timeline`, `GET /devices/{deviceId}/ubuntu-security-updates`, `GET /exports`, `GET /exports/{exportID}/{format}`, `GET /inventory/homebrew/licence-rollups` |
| `fleet.read` | `GET /inventory/homebrew/lifecycle-deadlines`, `GET /inventory/homebrew/package-rollups`, `GET /inventory/homebrew/package-rollups/detail`, `GET /inventory/homebrew/packages`, `GET /inventory/homebrew/packages/history`, `GET /mdm/ade-devices` |
| `fleet.read` | `GET /mdm/ade-devices/{recordId}`, `GET /mdm/ade-local-admin-policies`, `GET /mdm/ade-profile-changes/{changeId}`, `GET /mdm/ade-profile-options/{platform}`, `GET /mdm/ade-profile-options/{platform}/{release}`, `GET /mdm/ade-profiles` |
| `fleet.read` | `GET /mdm/ade/minimum-os-refusals`, `GET /mdm/ade/token-status`, `GET /mdm/apps-catalogue`, `GET /mdm/apps-catalogue/assignments`, `GET /mdm/apps-catalogue/assignments/devices`, `GET /mdm/apps-catalogue/installs` |
| `fleet.read` | `GET /mdm/apps-catalogue/locations`, `GET /mdm/apps-catalogue/removals/{removalId}`, `GET /mdm/builder/declarations/{declarationId}/dependencies`, `GET /mdm/builder/declarations/{declarationId}/revisions`, `GET /mdm/builder/declarations/{declarationId}/revisions/{fromRevisionId}/diff/{toRevisionId}`, `GET /mdm/builder/profiles/{profileId}/revisions/{fromRevisionId}/diff/{toRevisionId}`, `GET /mdm/builder/library` |
| `fleet.read` | `GET /mdm/builder/profiles/{profileId}/revisions`, `GET /mdm/builder/types`, `GET /mdm/builder/types/{family}/{schema}`, `GET /mdm/credential-alarms`, `GET /mdm/declaration-drift`, `GET /mdm/declarations` |
| `fleet.read` | `GET /mdm/declarations/{declarationId}/assignments`, `GET /mdm/enrolment-rebind-refusals`, `GET /mdm/enrolments`, `GET /mdm/enrolments/{enrolmentId}`, `GET /mdm/enrolments/{enrolmentId}/activation-lock`, `GET /mdm/enrolments/{enrolmentId}/ade` |
| `fleet.read` | `GET /mdm/enrolments/{enrolmentId}/app-auto-patch`, `GET /mdm/enrolments/{enrolmentId}/applications`, `GET /mdm/enrolments/{enrolmentId}/commands`, `GET /mdm/enrolments/{enrolmentId}/configuration`, `GET /mdm/enrolments/{enrolmentId}/configuration/settings`, `GET /mdm/enrolments/{enrolmentId}/local-admin`, `GET /mdm/enrolments/{enrolmentId}/lock-readiness` |
| `fleet.read` | `GET /mdm/enrolments/{enrolmentId}/recovery-lock`, `GET /mdm/enrolments/{enrolmentId}/setup-progress`, `GET /mdm/fleet-certificates`, `GET /mdm/group-setting-overlaps`, `GET /mdm/migration-waves`, `GET /mdm/migration-waves/apple-business-devices` |
| `fleet.read` | `GET /mdm/migration-waves/{waveId}`, `GET /mdm/migration-waves/{waveId}/devices`, `GET /mdm/package-catalogue`, `GET /mdm/package-catalogue/definitions`, `GET /mdm/package-catalogue/items/{itemId}`, `GET /mdm/package-catalogue/items/{itemId}/assignment-status` |
| `fleet.read` | `GET /mdm/package-catalogue/items/{itemId}/assignments`, `GET /mdm/package-catalogue/items/{itemId}/curated-policy`, `GET /mdm/package-catalogue/items/{itemId}/mac-requests`, `GET /mdm/package-catalogue/items/{itemId}/release-source`, `GET /mdm/package-catalogue/items/{itemId}/revisions/{revisionId}/package`, `GET /mdm/package-catalogue/items/{itemId}/script-steps/{stepId}/output` |
| `fleet.read` | `GET /mdm/package-catalogue/items/{itemId}/self-service-offers`, `GET /mdm/self-service/requests`, `GET /mdm/self-service/store-requests`, `GET /mdm/uncorrelated-enrolments`, `GET /package-taxonomy/packages`, `GET /package-taxonomy/packages/{kind}/{identity}` |
| `fleet.read` | `GET /package-taxonomy/tags`, `GET /policy-assignment-state`, `GET /posture/benchmarks`, `GET /posture/benchmarks/revisions/{revision}`, `GET /posture/benchmarks/revisions/{revision}/configuration`, `GET /posture/benchmarks/revisions/{revision}/devices/{enrolmentId}` |
| `fleet.read` | `GET /posture/benchmarks/revisions/{revision}/fleet`, `GET /posture/check-policies`, `GET /posture/check-policies/{policyId}`, `GET /posture/cohort-exceptions/preview/{groupId}`, `GET /posture/devices`, `GET /posture/devices/{enrolmentId}` |
| `fleet.read` | `GET /settings/device-views`, `GET /taps`, `GET /version-locks`, `GET /version-locks/assignments`, `GET /version-locks/drift`, `GET /version-locks/group-locks` |
| `fleet.read` | `POST /exports`, `POST /mcp`, `POST /mdm/builder/library/search`, `PUT /settings/device-views` |
| `fleet.ring.manage` | `PUT /devices/{deviceId}/update-ring` |
| `fleet.ring.read` (field only) | `GET /devices`, `GET /devices/{deviceId}` |
| `governance.mutate` | `POST /mdm/enrolments/{enrolmentId}/activation-lock/server-bypass-code`, `POST /retention/policy`, `POST /settings/outbound-mail/test`, `POST /settings/third-party-patcher/app-auto-patch/assignments`, `POST /settings/third-party-patcher/publications`, `PUT /governance/retention-policy` |
| `governance.mutate` | `PUT /settings/git-credential`, `PUT /settings/git-proposal-token`, `PUT /settings/git-webhook`, `PUT /settings/intune`, `PUT /settings/outbound-mail`, `PUT /settings/package-storage` |
| `governance.mutate` | `PUT /settings/runtime/{key}` |
| `governance.read` | `GET /admission/quotas`, `GET /governance/retention-policy`, `GET /maintenance/health`, `GET /retention/policy`, `GET /retention/preview`, `GET /settings/git-credential` |
| `governance.read` | `GET /settings/git-proposal-token`, `GET /settings/git-webhook`, `GET /settings/intune`, `GET /settings/outbound-mail`, `GET /settings/package-storage`, `GET /settings/runtime` |
| `governance.read` | `GET /system/nodes` |
| `identity.manage` | `GET /mdm/enrolment-profiles`, `GET /mdm/inactive-retirement/candidates`, `GET /mdm/inactive-retirement/settings`, `GET /scim/status`, `POST /mdm/enrolment-channel-releases`, `POST /mdm/enrolment-hold-ends` |
| `identity.manage` | `POST /mdm/enrolment-identity-renewals`, `POST /mdm/enrolment-profiles`, `POST /mdm/enrolment-rebind-requests/{requestId}/approve`, `POST /mdm/enrolment-retirements`, `POST /mdm/inactive-retirement/retirements`, `POST /posture/benchmarks/imports`, `POST /posture/check-policies` |
| `identity.manage` | `POST /posture/check-policies/{policyId}/retire`, `POST /posture/check-policies/{policyId}/revise`, `POST /posture/cohort-exceptions`, `POST /posture/cohort-exceptions/{exceptionId}/revoke`, `POST /posture/devices/{enrolmentId}/exceptions`, `POST /posture/devices/{enrolmentId}/exceptions/{exceptionId}/revoke` |
| `identity.manage` | `POST /posture/policies/{policyId}/rules/{ruleId}/switch`, `POST /scim/credentials/rotate`, `POST /scim/group-mappings/preview`, `POST /vulnerabilities/risk-acceptances` |
| `identity.manage` | `PUT /mdm/inactive-retirement/settings`, `PUT /scim/group-mappings/{externalGroupId}` |
| `mdm.ade.manage` | `GET /mdm/ade/onboarding`, `POST /mdm/ade-profile-defaults/{platform}`, `POST /mdm/ade-profiles`, `POST /mdm/ade-profiles/restore/{changeId}`, `POST /mdm/ade-profiles/{recordId}/assignments`, `POST /mdm/ade-profiles/{recordId}/retirement` |
| `mdm.ade.manage` | `POST /mdm/ade/onboarding/recover`, `POST /mdm/ade/onboarding/start`, `POST /mdm/ade/onboarding/{id}/abandon`, `POST /mdm/ade/onboarding/{id}/activate`, `POST /mdm/ade/onboarding/{id}/validate`, `POST /mdm/apple-business/device-activities` |
| `mdm.ade.manage` | `POST /mdm/migration-waves/{waveId}/apple-business-activities` |
| `mdm.enrolment-links.manage` | `GET /mdm/enrolment-links`, `POST /mdm/enrolment-links`, `POST /mdm/enrolment-links/{linkId}/revoke` |
| `mdm.location.read` | `GET /mdm/enrolments/{enrolmentId}/location` |
| `mdm.lost-mode.manage` | `POST /mdm/enrolments/{enrolmentId}/lost-mode` |
| `mdm.remote-operations` | `POST /mdm/enrolments/{enrolmentId}/declarative-management/sync`, `POST /mdm/enrolments/{enrolmentId}/remote-operations`, `POST /mdm/enrolments/{enrolmentId}/settings-commands` |
| `notifications.manage` | `DELETE /notifications/sinks/{sinkId}`, `DELETE /notifications/subscriptions/{subscriptionId}`, `GET /notifications/event-records/{recordId}`, `GET /notifications/events`, `GET /notifications/sinks`, `GET /notifications/subscriptions` |
| `notifications.manage` | `POST /notifications/sinks`, `POST /notifications/sinks/{sinkId}/resume`, `POST /notifications/sinks/{sinkId}/test`, `POST /notifications/subscriptions`, `POST /notifications/subscriptions/batch`, `PUT /notifications/sinks/{sinkId}` |
| `operations.cancel` | `POST /operation-campaigns/{campaignId}/cancel`, `POST /operation-campaigns/{campaignId}/stop-remaining`, `POST /operation-schedules/{scheduleId}/cancel`, `POST /operations/{operationId}/cancel`, `POST /ubuntu-security-updates/{runId}/cancel` |
| `operations.create` | `DELETE /maintenance-windows/{windowId}`, `DELETE /mdm/builder/library/{kind}/{configurationId}`, `GET /mdm/apps-catalogue/configurations`, `GET /mdm/builder/profile-drafts/{profileId}`, `GET /mdm/declarations/{declarationId}/document`, `POST /conformance/remediate` |
| `operations.create` | `POST /device-messages/{targetKind}/{targetId}`, `POST /devices/{deviceId}/ubuntu-security-updates`, `POST /devices/{deviceId}/ubuntu-security-updates/plan`, `POST /maintenance-windows`, `POST /mdm/apps-catalogue/configurations`, `POST /mdm/apps-catalogue/locations`, `POST /mdm/cohorts/previews`, `POST /mdm/cohorts/previews/{previewId}/publish` |
| `operations.create` | `POST /mdm/cohorts/publications/{publicationId}/reconcile`, `POST /mdm/configuration-withdrawals`, `POST /mdm/declarations`, `POST /mdm/declarations/assignments`, `POST /mdm/declarations/unassignments`, `POST /mdm/declarations/upload` |
| `operations.create` | `POST /mdm/device-groups/{groupId}/layer-priority/restore`, `POST /mdm/enrolments/{enrolmentId}/declarative-management`, `POST /mdm/inventory-queries`, `POST /mdm/layer-assignments`, `POST /mdm/layer-assignments/group-preview`, `POST /mdm/layer-assignments/mobile-preview`, `POST /mdm/layer-assignments/{assignmentId}/revisions` |
| `operations.create` | `POST /mdm/package-catalogue/items/{itemId}/assignments`, `POST /mdm/package-catalogue/items/{itemId}/assignments/{assignmentId}/withdrawal`, `POST /mdm/package-catalogue/items/{itemId}/curated-policy`, `POST /mdm/package-catalogue/items/{itemId}/delivery-retries`, `POST /mdm/package-catalogue/items/{itemId}/delivery-route`, `POST /mdm/package-catalogue/items/{itemId}/install` |
| `operations.create` | `POST /mdm/package-catalogue/items/{itemId}/patcher-label`, `POST /mdm/package-catalogue/items/{itemId}/presentation`, `POST /mdm/package-catalogue/items/{itemId}/reconciliation`, `POST /mdm/package-catalogue/items/{itemId}/release-check`, `POST /mdm/package-catalogue/items/{itemId}/rename`, `POST /mdm/package-catalogue/items/{itemId}/retirement` |
| `operations.create` | `POST /mdm/package-catalogue/items/{itemId}/revisions/{revisionId}/retirement`, `POST /mdm/package-catalogue/items/{itemId}/script-steps/{stepId}/retry`, `POST /mdm/package-catalogue/items/{itemId}/self-service-offers`, `POST /mdm/package-catalogue/items/{itemId}/self-service-offers/{offerId}/withdrawal`, `POST /mdm/profile-editors/custom-preferences`, `POST /mdm/profile-editors/filevault` |
| `operations.create` | `POST /mdm/profile-editors/pppc`, `POST /mdm/profile-editors/pppc/restore/{enrolmentId}`, `POST /mdm/profile-editors/sysext`, `POST /mdm/profiles`, `POST /mdm/profiles/enrolments/{enrolmentId}/delivery-actions/{actionId}/retry`, `POST /mdm/profiles/library/{profileId}/form-revisions`, `POST /mdm/profiles/library/{profileId}/revisions` |
| `operations.create` | `POST /mdm/profiles/removals`, `POST /mdm/profiles/restore/{enrolmentId}`, `POST /mdm/self-service/requests/{requestId}/approval`, `POST /mdm/self-service/requests/{requestId}/rejection`, `POST /mdm/service-certificates/{slug}/deliveries`, `POST /mdm/service-certificates/{slug}/revocations` |
| `operations.create` | `POST /mdm/update-latest/resolutions`, `POST /mdm/update-latest/{role}/groups/{groupKey}/major-withdrawals`, `POST /mdm/update-latest/{role}/groups/{groupKey}/publications`, `POST /operation-campaigns`, `POST /operation-campaigns/{campaignId}/promote`, `POST /operation-schedules`, `POST /posture/ios-update-delay`, `POST /posture/macos-update-delay` |
| `operations.create` | `POST /operation-schedules/{scheduleId}/maintenance-override`, `POST /operations`, `POST /settings/third-party-patcher/revisions`, `POST /tap-operations`, `PUT /maintenance-windows/{windowId}`, `PUT /mdm/apps-catalogue/assignments` |
| `operations.create` | `PUT /mdm/cohorts/profile-roles/{issuanceId}`, `PUT /mdm/declarations/{declarationId}/display-name`, `PUT /mdm/device-groups/{groupId}/layer-priority`, `PUT /mdm/layering/composer`, `PUT /mdm/profile-editors/filevault/{documentId}/rotation-schedule`, `PUT /mdm/update-latest/{role}` |
| Fleet-wide `fleet.read` and `operations.read` | `GET /mdm/configuration-rollouts`, `GET /mdm/configuration-rollouts/{rolloutId}` |
| Fleet-wide `fleet.read`, `operations.read` and `operations.create` with a fresh Owner or Admin browser session | `POST /mdm/configuration-rollouts`, `POST /mdm/configuration-rollouts/{rolloutId}/approve` |
| `operations.read` | `GET /devices/{deviceId}/messages`, `GET /exports`, `GET /exports/{exportID}/{format}`, `GET /maintenance-windows`, `GET /mdm/cohorts/previews/{previewId}`, `GET /mdm/cohorts/publications/{publicationId}` |
| `operations.read` | `GET /mdm/cohorts/publications/{publicationId}/targets`, `GET /mdm/cohorts/sources`, `GET /mdm/cohorts/update-preview`, `GET /mdm/configuration-withdrawals/preview`, `GET /mdm/device-groups/{groupId}/layer-priority`, `GET /mdm/filevault/enrolments/{enrolmentId}/anomalies` |
| `operations.read` | `GET /mdm/group-setting-overlaps`, `GET /mdm/layer-assignments`, `GET /mdm/layer-assignments/{assignmentId}`, `GET /mdm/layer-assignments/{assignmentId}/members`, `GET /mdm/layering/composer`, `GET /mdm/profile-editors/filevault/schema` |
| `operations.read` | `GET /mdm/profile-editors/filevault/{documentId}`, `GET /mdm/profile-editors/filevault/{documentId}/revisions/{revisionId}/mobileconfig`, `GET /mdm/profile-editors/pppc/schema`, `GET /mdm/profile-editors/pppc/{documentId}`, `GET /mdm/profile-editors/pppc/{documentId}/revisions/{revisionId}/mobileconfig`, `GET /mdm/profile-editors/sysext/schema` |
| `operations.read` | `GET /mdm/profile-editors/sysext/{documentId}`, `GET /mdm/profile-editors/sysext/{documentId}/revisions/{revisionId}/mobileconfig`, `GET /mdm/profile-targets/{profileId}`, `GET /mdm/profiles/enrolments/{enrolmentId}`, `GET /mdm/profiles/enrolments/{enrolmentId}/assignments/{assignmentId}/revisions/{revision}/profiles/{profileId}/mobileconfig`, `GET /mdm/profiles/enrolments/{enrolmentId}/deliveries/{deliveryId}/mobileconfig` |
| `operations.read` | `GET /mdm/profiles/enrolments/{enrolmentId}/delivery-actions`, `GET /mdm/profiles/revisions/{profileId}/mobileconfig`, `GET /mdm/update-latest`, `GET /operation-campaigns`, `GET /operation-campaigns/{campaignId}`, `GET /operation-schedules` |
| `operations.read` | `GET /operation-schedules/{scheduleId}`, `GET /operations`, `GET /operations/{operationId}`, `GET /settings/third-party-patcher`, `GET /settings/third-party-patcher/app-auto-patch/assignments`, `GET /settings/third-party-patcher/revisions/{revision}`, `GET /ubuntu-security-updates`, `GET /ubuntu-security-updates/{runId}` |
| `operations.read` | `POST /exports`, `POST /settings/third-party-patcher/app-auto-patch/preview`, `POST /settings/third-party-patcher/preview` |
| `policy.activate` | `DELETE /homebrew-mirror-assignments/endpoints/{deviceId}/{assignmentId}/{assignmentRevision}`, `GET /homebrew-mirror-assignments/endpoints/{deviceId}`, `GET /policy/upgrade-deferrals`, `POST /homebrew-mirror-assignments`, `POST /homebrew-mirror-materialisation-jobs`, `POST /homebrew-mirror-materialiser-credentials` |
| `policy.activate` | `POST /homebrew-mirror-materialiser-credentials/{credentialId}/revoke`, `PUT /version-locks/group-locks/{groupId}` |
| `policy.read` | `GET /catalogue/requests/proposals/{proposalId}`, `GET /devices/{deviceId}/effective-policy`, `GET /exports`, `GET /exports/{exportID}/{format}`, `GET /policy`, `GET /policy/revisions` |
| `policy.read` | `GET /policy/revisions/{revision}`, `GET /policy/signing-key`, `GET /policy/signing-key/profile`, `POST /exports`, `POST /mcp` |
| `remediation.manage` | `GET /remediation`, `POST /remediation/failure-halt/clear`, `PUT /remediation/global`, `PUT /remediation/group-exclusions`, `PUT /remediation/package-exclusions`, `PUT /remediation/promotions/{ring}` |
| `remediation.manage` | `PUT /remediation/rings/{ring}` |
| `reports.manage` | `DELETE /report-schedules/{scheduleId}`, `POST /report-schedules`, `PUT /report-schedules/{scheduleId}` |
| `reports.read` | `GET /report-recipients`, `GET /report-schedules`, `GET /report-schedules/next-run`, `GET /reports`, `GET /reports/{type}` |
| `sbom.export` | `GET /sbom-artifacts/{artifactId}`, `POST /sbom-artifacts` |
| `sbom.verifier-metadata.export` | `GET /sbom-verifier-metadata` |
| `scripts.manage` | `POST /mdm/package-catalogue/items/{itemId}/scripts`, `POST /scripts`, `POST /scripts/{scriptId}/archive`, `POST /scripts/{scriptId}/revisions`, `PUT /scripts/{scriptId}/assignments` |
| `scripts.run` | `GET /devices/{deviceId}/script-runs`, `GET /mdm/package-catalogue/items/{itemId}/script-steps/{stepId}/output`, `GET /scripts`, `GET /scripts/{scriptId}`, `GET /scripts/{scriptId}/runs`, `GET /scripts/{scriptId}/scheduled-runs` |
| `scripts.run` | `POST /scripts/{scriptId}/runs`, `POST /scripts/{scriptId}/scheduled-runs/{requestId}/cancel` |
| `software.manage` | `POST /mdm/applications`, `POST /mdm/applications/agent`, `POST /mdm/declarations`, `POST /mdm/declarations/upload`, `POST /mdm/layer-assignments`, `POST /mdm/layer-assignments/{assignmentId}/revisions` |
| `software.manage` | `POST /mdm/package-catalogue/definitions`, `POST /mdm/package-catalogue/definitions/{itemId}/revisions/{revisionId}/approval`, `POST /mdm/package-catalogue/items`, `POST /mdm/package-catalogue/items/from-package`, `POST /mdm/package-catalogue/items/inspection`, `POST /mdm/package-catalogue/items/{itemId}/promotion` |
| `software.manage` | `POST /mdm/package-catalogue/items/{itemId}/release-source`, `POST /mdm/package-catalogue/items/{itemId}/revisions`, `POST /mdm/package-catalogue/items/{itemId}/revisions/{revisionId}/approval`, `POST /mdm/package-catalogue/items/{itemId}/scripts`, `POST /mdm/package-catalogue/items/{itemId}/uninstall` |
| `software.manage` | `POST /mdm/profiles`, `POST /mdm/profiles/library/{profileId}/revisions`, `POST /mdm/profiles/restore/{enrolmentId}`, `POST /operation-campaigns`, `POST /operation-schedules`, `POST /operations` |
| `software.manage` | `POST /tap-operations` |
| `vetted-commands.manage` | `POST /vetted-commands`, `POST /vetted-commands/{checkId}/schedules/{scheduleId}`, `PUT /vetted-commands/{checkId}/groups` |
| `vetted-commands.run` | `POST /vetted-commands/{checkId}/runs` |
| `vulnerabilities.read` | `GET /exports`, `GET /exports/{exportID}/{format}`, `GET /vulnerabilities`, `GET /vulnerabilities/changes`, `GET /vulnerabilities/packages`, `GET /vulnerabilities/trend` |
| `vulnerabilities.read` | `POST /exports`, `POST /mcp` |
| `structural` (Owner, legacy test router only) | `PUT /access/users/{userId}/display-name` |
| `structural` | `GET /access/custom-roles`, `GET /access/release-gains`, `GET /command-analytics/user-origin/control`, `GET /mdm/builder/declarations/{declarationId}/revisions/{fromRevisionId}/diff/{toRevisionId}/values`, `GET /mdm/builder/profiles/{profileId}/revisions/{fromRevisionId}/diff/{toRevisionId}/values`, `GET /mdm/enrolments/{enrolmentId}/configuration/settings/values`, `GET /mdm/onboarding/status`, `GET /onboarding`, `POST /access/custom-roles` |
| `structural` | `POST /access/custom-roles/{roleId}/retire`, `POST /access/custom-roles/{roleId}/revise`, `POST /devices/{deviceId}/erase`, `POST /devices/{deviceId}/revoke`, `POST /fleet-config/ownership/{resourceClass}/{resourceId}/suspend`, `POST /mdm/ade-device-sync` |
| `structural` | `POST /mdm/ade-local-admin-policies`, `POST /mdm/apps-catalogue/locations/{unitId}/renew`, `POST /mdm/beta-choice`, `POST /mdm/enrolments/{enrolmentId}/activation-lock/policy`, `POST /mdm/enrolments/{enrolmentId}/filevault/reveal-approval`, `POST /mdm/enrolments/{enrolmentId}/recovery-lock/changes` |
| `structural` | `POST /mdm/enrolments/{enrolmentId}/recovery-lock/reveal`, `POST /mdm/filevault/devices/{deviceChannelId}/anomalies/{anomalyAuditId}/resolve`, `POST /mdm/filevault/devices/{deviceChannelId}/recovery-key/rotations`, `POST /mdm/onboarding/recover`, `POST /mdm/onboarding/start`, `POST /mdm/onboarding/{id}/certificate` |
| `structural` | `POST /onboarding/dismiss`, `POST /policy/activate`, `POST /policy/signing-key/change`, `POST /policy/signing-key/{epoch}/retire`, `POST /policy/terms/activate`, `POST /policy/version-ceilings/activate` |
| `structural` | `PUT /command-analytics/user-origin/control` |
| `session` | `GET /advisory/health`, `GET /session`, `GET /session/step-up`, `POST /session/logout`, `POST /session/refresh`, `POST /session/step-up/end` |
| `session` | `POST /session/step-up/identity-provider/cancel`, `POST /session/step-up/identity-provider/start` |
