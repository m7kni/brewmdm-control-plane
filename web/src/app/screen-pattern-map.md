# Screen to pattern map

One row for each route ID in `route-manifest.ts`, in manifest order. `Navigation.test.mjs`
compares the first two columns with the manifest. The third column is the page archetype:
1 app shell, 2 dashboard, 3 list page, 4 detail page, 5 form or editor.

### Complete current manifest coverage

| Route ID | Section | Archetype or destination |
| --- | --- | --- |
| `dashboard` | Overview | 2 |
| `fleet` | Devices | 3 |
| `device-details` | Devices | 3/5, device metadata import |
| `fleet-device` | Devices | 4 |
| `fleet-device-effective-policy` | Devices | 4, read-only |
| `fleet-device-effective-configuration` | Devices | 4, read-only |
| `fleet-groups` | Devices | 3 |
| `fleet-group-detail` | Devices | 4 |
| `fleet-group-assigned` | Devices | 4, Assigned items |
| `fleet-group-history` | Devices | 4, History |
| `mdm-cohorts` | Devices | 5, Groups assignments |
| `fleet-enrollment` | Enrolment | Enrolment hub, 3/5 |
| `mdm-enrolments` | Enrolment | MDM-only enrolments tab, 3 |
| `mdm-enrolment-detail` | Devices | 4 |
| `ade-devices` | Enrolment | Automated tab, 3 |
| `ade-profiles` | Enrolment | 3/5, automated enrolment profiles |
| `migration-waves` | Enrolment | Move from another MDM tab, 3 |
| `migration-wave-detail` | Enrolment | 4, migration wave |
| `enrolment-preauthorisations` | Enrolment | Pre-authorisations tab, 3/5 |
| `ade-device-detail` | Enrolment | 4, pre-enrolment record |
| `fleet-certificates` | Devices | 3, device certificate inventory |
| `mdm-local-admin` | Devices | 3/5 |
| `custom-attributes` | Devices | 3 |
| `directory-users` | Devices | 3, assigned users |
| `directory-user-detail` | Devices | 4, assigned devices |
| `mdm-configuration` | Library | 3 |
| `mdm-configuration-new` | Library | 5 |
| `mdm-configuration-rollouts` | Library | 3/4/5, staged rollout list, progress and planning |
| `mdm-configuration-detail` | Library | 4 |
| `mdm-configuration-edit` | Library | 5 |
| `mdm-profiles` | Library | 3/5, profile import and receipts |
| `vetted-commands` | Library | 3 |
| `managed-scripts` | Library | 3/5, script library and upload |
| `managed-script-detail` | Library | 4/5, revisions, assignments and runs |
| `library-change-review` | Library | 5, compare changes and review a plan |
| `mdm-declarations` | Library | 3/4, embedded 5 |
| `packages` | Software | 3 |
| `mdm-package-catalogue` | Software | 3/5, signed packages |
| `mdm-apps-catalogue` | Software | 3 |
| `brewfiles` | Software | 3/5 |
| `third-party-patcher` | Software | 3/5, patcher policy |
| `package-detail` | Software | 4 |
| `vulnerabilities` | Software | 7 |
| `licences` | Software | 3 |
| `taps` | Software | 3 |
| `version-locks` | Software | 3 |
| `lifecycle-deadlines` | Software | 3 |
| `patch-report` | Software | Redirect to `/activity/reports?type=title-patch` (`reports`) |
| `policy` | Software | 5 |
| `policy-revision` | Software | 5, read-only |
| `requests` | Software | 3 |
| `policy-terms` | Software | 3/5 |
| `upgrade-safety` | Software | 3/5, upgrade safety |
| `brew-configuration` | Software | 3/5 |
| `compliance-overview` | Compliance | 2/3 |
| `mdm-posture` | Compliance | 7 |
| `mdm-posture-device` | Compliance | Compatibility redirect to the matching Devices record's Compliance tab: `fleet-device` for agent links, `mdm-enrolment-detail` for enrolment links |
| `check-policies` | Compliance | 3/5, check policies |
| `benchmarks` | Compliance | 3/5, security benchmarks |
| `conformance` | Compliance | 7 |
| `mdm-update-latest` | Compliance | 3/5 |
| `mdm-baseline` | Compliance | 3/5 |
| `remediation` | Compliance | 3 |
| `maintenance-windows` | Compliance | 3 |
| `operations` | Activity | 3 |
| `operation-detail` | Activity | 8 |
| `campaign-detail` | Activity | 8 |
| `ubuntu-updates` | Activity | 3 |
| `ubuntu-update-detail` | Activity | 8 |
| `commands` | Activity | 3 |
| `command-analytics` | Activity | 2 |
| `releases` | Activity | 3 |
| `release-detail` | Activity | 4 |
| `audit-export` | Activity | 3 |
| `reports` | Activity | 3/5 |
| `exports` | Activity | 3 |
| `settings-setup` | Settings | 3 |
| `settings-directory` | Settings | 3, settings finder results |
| `runtime-settings` | Settings | 5, feature and connection settings |
| `access` | Settings | 3 |
| `authentication` | Settings | 3/5 |
| `api-tokens` | Settings | 3 |
| `notifications` | Settings | 3 |
| `governance` | Settings | 3/5 |
| `endpoint-secrets` | Settings | 3 |
| `diagnostics-level` | Settings | 5 |
| `system` | Settings | 2 |
| `remediation-settings` | Settings | 5, automatic remediation settings |
| `mdm-onboarding` | Settings | 5 |
| `organisation` | Settings | 5, organisation and support |
| `mdm-service-certificates` | Settings | 3/5 |
| `enrolment-identity-issuer` | Settings | 5, enrolment issuer settings |
| `policy-signing-key` | Settings | 5, policy signing key settings |
| `apps-books-setup` | Settings | 3/5, Apps and Books locations |
