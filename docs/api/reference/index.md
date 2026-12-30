# API reference

This reference is generated from the OpenAPI document the server publishes at
`/api/v1/openapi.json`, with every optional feature mounted. Your server
mounts only what it is configured for, so its own document is the authority.
Schemas and numeric limits are in that document, not here.

People call these routes through the console with a browser session. Scripts use
an [agent credential](../../agent-credentials.md#agent-credentials) as
`Authorization: Bearer`, with no cookie, `Origin`, CSRF or Fetch Metadata
headers. Each route that admits one names the capability it needs. The BrewMDM
agent and Apple devices authenticate with their own device identity, not with
these credentials.

| Area | Operations |
| --- | --- |
| [access](access.md) | 15 |
| [agent](agent.md) | 68 |
| [audit-events](audit-events.md) | 11 |
| [brewfiles](brewfiles.md) | 8 |
| [catalogue](catalogue.md) | 12 |
| [device-enrollment](device-enrollment.md) | 6 |
| [device-groups](device-groups.md) | 19 |
| [devices](devices.md) | 45 |
| [endpoint-update](endpoint-update.md) | 7 |
| [fleet-config](fleet-config.md) | 13 |
| [inventory](inventory.md) | 6 |
| [mdm](mdm.md) | 78 |
| [mdm-ade](mdm-ade.md) | 8 |
| [mdm-apps-catalogue](mdm-apps-catalogue.md) | 12 |
| [mdm-builder](mdm-builder.md) | 11 |
| [mdm-cohorts](mdm-cohorts.md) | 9 |
| [mdm-declarations](mdm-declarations.md) | 8 |
| [mdm-enrolment-issuer](mdm-enrolment-issuer.md) | 8 |
| [mdm-enrolments](mdm-enrolments.md) | 34 |
| [mdm-layer-assignments](mdm-layer-assignments.md) | 7 |
| [mdm-migration-waves](mdm-migration-waves.md) | 10 |
| [mdm-package-catalogue](mdm-package-catalogue.md) | 38 |
| [mdm-profile-editors](mdm-profile-editors.md) | 15 |
| [mdm-profiles](mdm-profiles.md) | 11 |
| [notifications](notifications.md) | 12 |
| [operation-campaigns](operation-campaigns.md) | 6 |
| [other](other.md) | 120 |
| [policy](policy.md) | 12 |
| [posture](posture.md) | 21 |
| [remediation](remediation.md) | 7 |
| [scim](scim.md) | 19 |
| [scripts](scripts.md) | 10 |
| [session](session.md) | 7 |
| [settings](settings.md) | 26 |
| [user-enrolment](user-enrolment.md) | 8 |
| [version-locks](version-locks.md) | 6 |
