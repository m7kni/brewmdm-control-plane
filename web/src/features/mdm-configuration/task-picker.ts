import type { BuilderSummary } from '../mdm-declarations/builder-api'

// Task names are shortcuts to exact catalogue entries, not a replacement
// classification. Missing or withheld types never acquire a shortcut row.
const tasks: Readonly<Record<string, string>> = {
  'com.apple.loginwindow': 'Customise sign-in',
  'com.apple.wifi.managed': 'Connect to Wi-Fi',
  'com.apple.MCX.FileVault2': 'Require disk encryption (FileVault)',
  'com.apple.security.firewall': 'Turn on the firewall (Firewall)',
  'com.apple.systempolicy.control': 'Require Gatekeeper assessment',
  'com.apple.configuration.passcode.settings': 'Require a passcode',
  'com.apple.mobiledevice.passwordpolicy': 'Require a passcode',
  'com.apple.configuration.softwareupdate.enforcement.specific':
    'Enforce an operating system update',
  'com.apple.configuration.softwareupdate.settings': 'Manage automatic updates',
  'com.apple.configuration.safari.settings': 'Set browser policy (Safari)',
  'com.apple.TCC.configuration-profile-policy':
    'Manage app privacy permissions (PPPC)',
  'com.apple.configuration.network.relay':
    'Route traffic through a network relay',
  'com.apple.activation.simple': 'Activate declarations',
}

// Operators may describe the job without using the Apple title or shortcut label.
const taskKeywords: Readonly<Partial<Record<string, string>>> = {
  'com.apple.loginwindow': 'login screen',
  'com.apple.wifi.managed': 'wifi wireless network',
  'com.apple.MCX.FileVault2': 'filevault disk encryption',
  'com.apple.security.firewall': 'firewall stealth incoming',
  'com.apple.systempolicy.control': 'gatekeeper identified developers',
  'com.apple.configuration.softwareupdate.settings':
    'allow disallow beta enrolment enrollment',
}

export function taskName(type: BuilderSummary): string | undefined {
  return tasks[type.payloadType]
}

export function typeMatchesTaskSearch(
  type: BuilderSummary,
  query: string,
): boolean {
  const terms = query.trim().toLowerCase().split(/\s+/u)
  const searchable =
    `${taskName(type) ?? ''}\n${taskKeywords[type.payloadType] ?? ''}\n${type.title}\n${type.payloadType}\n${type.schema}`.toLowerCase()
  return terms.every((term) => searchable.includes(term))
}

export function configurationTypeLabel(
  type: Pick<BuilderSummary, 'family' | 'class'>,
): string {
  if (type.family === 'profile') return 'Profile payload'
  switch (type.class) {
    case 'activation':
      return 'Activation declaration'
    case 'asset':
      return 'Asset declaration'
    case 'management':
      return 'Management declaration'
    default:
      return 'Configuration declaration'
  }
}
