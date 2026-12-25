import startersData from './starters.json' with { type: 'json' }

export interface ConfigurationStarter {
  readonly id: 'filevault' | 'firewall' | 'gatekeeper' | 'passcode'
  readonly title: string
  readonly summary: string
  readonly family: 'declaration' | 'profile'
  readonly schema: string
  readonly payloadType: string
  readonly displayName?: string
  readonly payload: Readonly<Record<string, unknown>>
}

export const fileVaultPayloadType = 'com.apple.MCX.FileVault2'

export const macStarters: readonly ConfigurationStarter[] =
  startersData as readonly ConfigurationStarter[]
