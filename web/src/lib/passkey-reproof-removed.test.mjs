import assert from 'node:assert/strict'
import { existsSync, readFileSync } from 'node:fs'
import test from 'node:test'

// Step-up is in-session identity-provider elevation (#1669). The console keeps
// no passkey re-proof control, copy or ceremony; these files are where it lived.
const retiredFiles = [
  'features/auth/native-owner-reproof-control.tsx',
  'features/auth/native-owner-reproof.ts',
  'features/access/invitation-create.ts',
  'lib/sign-in-mode.ts',
  'lib/use-sign-in-mode.ts',
]
const cleanFiles = [
  'auth-client.ts',
  'lib/session-elevation.ts',
  'features/auth/step-up-prompt.tsx',
  'features/audit-export/audit-stream-step-up.ts',
  'features/audit-export/AuditStreamPanel.tsx',
  'features/operations/operation-presentation.ts',
  'features/settings-setup/connector-status.ts',
  'features/settings-setup/SettingsSetupPage.tsx',
  'features/mdm-baseline/MDMBaselinePage.tsx',
  'features/mdm-onboarding/MDMPushOnboardingPage.tsx',
  'features/mdm-service-certificates/MDMServiceCertificatesPage.tsx',
  'features/mdm-enrolments/recovery-lock.tsx',
  'features/mdm-enrolments/filevault-recovery-key.tsx',
  'features/compliance-check-policies/CheckPoliciesPage.tsx',
  'features/mdm-local-admin/MDMLocalAdminPage.tsx',
  'features/mdm-configuration/builder-errors.ts',
  'features/mdm-configuration/ConfigurationBuilderPage.tsx',
  'features/benchmarks/BenchmarksPage.tsx',
]

const source = (name) => new URL('../' + name, import.meta.url)

test('the passkey re-proof control and its helper are gone', () => {
  for (const name of retiredFiles)
    assert.equal(existsSync(source(name)), false, name)
})

test('no listed console source mentions a passkey or the passkey re-proof', () => {
  for (const name of cleanFiles) {
    const text = readFileSync(source(name), 'utf8')
    assert.doesNotMatch(text, /passkey/iu, name)
    assert.doesNotMatch(
      text,
      /NativeOwnerReproof|native-owner-reproof|lacksPasskeyProof/u,
      name,
    )
  }
})
