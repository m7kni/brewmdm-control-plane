import assert from 'node:assert/strict'
import test from 'node:test'

import { findLegacyStylesheetViolations } from './check-legacy-stylesheets.mjs'

test('findLegacyStylesheetViolations rejects a reachable non-auth component using a legacy stylesheet class', () => {
  const violations = findLegacyStylesheetViolations(
    new Map([
      ['src/main.tsx', "import './app/ConsoleApplication'"],
      [
        'src/app/ConsoleApplication.tsx',
        "import { LegacyPanel } from '../features/fleet/LegacyPanel'",
      ],
      [
        'src/features/fleet/LegacyPanel.tsx',
        'export function LegacyPanel() { return <section className="panel" /> }',
      ],
    ]),
  )

  assert.deepEqual(violations, [
    'src/features/fleet/LegacyPanel.tsx: legacy stylesheet class panel',
  ])
})

test('findLegacyStylesheetViolations rejects legacy classes in mounted auth flows', () => {
  const violations = findLegacyStylesheetViolations(
    new Map([
      ['src/main.tsx', "import './features/auth/LegacyAuthFlow'"],
      [
        'src/features/auth/LegacyAuthFlow.tsx',
        'export function LegacyAuthFlow() { return <section className="panel quiet" /> }',
      ],
    ]),
  )

  assert.deepEqual(violations, [
    'src/features/auth/LegacyAuthFlow.tsx: legacy stylesheet class panel',
    'src/features/auth/LegacyAuthFlow.tsx: legacy stylesheet class quiet',
  ])
})

test('findLegacyStylesheetViolations checks mounted lazy routes and their dependencies', () => {
  const violations = findLegacyStylesheetViolations(
    new Map([
      ['src/main.tsx', "import './app/router'"],
      [
        'src/app/router.tsx',
        "const route = { lazy: async () => (await import('./SettingsPage')).SettingsPage }",
      ],
      [
        'src/app/SettingsPage.tsx',
        "import { MailPanel } from '../features/mail/MailPanel'\nexport const SettingsPage = MailPanel",
      ],
      [
        'src/features/mail/MailPanel.tsx',
        'export const MailPanel = () => <p className="m-0 failure" />',
      ],
      [
        'src/features/archive/UnmountedPage.tsx',
        'export const UnmountedPage = () => <p className="failure" />',
      ],
    ]),
  )

  assert.deepEqual(violations, [
    'src/features/mail/MailPanel.tsx: legacy stylesheet class failure',
  ])
})

test('findLegacyStylesheetViolations rejects retired v1 shell and icon classes', () => {
  const violations = findLegacyStylesheetViolations(
    new Map([
      ['src/main.tsx', "import './app/RetiredShell'"],
      [
        'src/app/RetiredShell.tsx',
        'export const RetiredShell = () => <div className="app-shell"><span className="ui-icon" /></div>',
      ],
    ]),
  )

  assert.deepEqual(violations, [
    'src/app/RetiredShell.tsx: legacy stylesheet class app-shell',
    'src/app/RetiredShell.tsx: legacy stylesheet class ui-icon',
  ])
})
