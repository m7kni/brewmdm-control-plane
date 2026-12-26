import { createContext, useContext, useMemo, type ReactNode } from 'react'
import {
  capabilityKeys,
  isAdministrativeRole,
  type ConsoleCapability,
  type SessionRole,
} from '../auth-client'

export { capabilityKeys }
export type { ConsoleCapability } from '../auth-client'

export interface CapabilityContextValue {
  readonly role: SessionRole
  // Server-issued Owner authority (session ownerAuthority). Gate Owner-only
  // actions on this, never on `role`.
  readonly ownerAuthority: boolean
  // True for built-in Owner and Admin presets (never custom roles), used to
  // align reserved profile, data-asset and code-declaration controls with the
  // server's AdministrativePresets checks.
  readonly administrativeAuthority: boolean
  // Server-issued retired-device data erasure authority (session
  // deviceDataErasureAuthority): true for built-in Owner or Admin OIDC
  // sessions when the erasure route is served, never custom roles.
  readonly deviceDataErasureAuthority: boolean
  // Server-issued device-group scope flag. Gate scoped console
  // visibility on this, never on `role`.
  readonly deviceGroupScoped: boolean
  readonly appleMDMDisabled: boolean
  readonly linuxEnrolmentDisabled: boolean
  readonly sessionIdentity: object
  readonly capabilities: readonly ConsoleCapability[]
  readonly hasCapability: (capability: ConsoleCapability) => boolean
}

export interface CapabilityProviderProps {
  readonly role: SessionRole
  readonly ownerAuthority: boolean
  readonly deviceDataErasureAuthority?: boolean
  readonly deviceGroupScoped?: boolean
  readonly appleMDMDisabled?: boolean
  readonly linuxEnrolmentDisabled?: boolean
  readonly sessionIdentity: object
  readonly capabilities: readonly ConsoleCapability[]
  readonly children: ReactNode
}

export const CapabilityContext = createContext<CapabilityContextValue | null>(
  null,
)

export function CapabilityProvider({
  role,
  ownerAuthority,
  deviceDataErasureAuthority,
  deviceGroupScoped = false,
  appleMDMDisabled = false,
  linuxEnrolmentDisabled = false,
  sessionIdentity,
  capabilities,
  children,
}: CapabilityProviderProps) {
  // The server's decision is required: a session without it never falls back
  // to the role name.
  if (typeof ownerAuthority !== 'boolean')
    throw new Error('CapabilityProvider requires the server ownerAuthority')
  if (
    deviceDataErasureAuthority !== undefined &&
    typeof deviceDataErasureAuthority !== 'boolean'
  )
    throw new Error(
      'CapabilityProvider requires boolean deviceDataErasureAuthority',
    )
  const resolvedDeviceDataErasureAuthority =
    deviceDataErasureAuthority ??
    (typeof sessionIdentity === 'object' &&
      sessionIdentity !== null &&
      'deviceDataErasureAuthority' in sessionIdentity &&
      sessionIdentity.deviceDataErasureAuthority === true)
  const value = useMemo<CapabilityContextValue>(() => {
    const granted = new Set(capabilities)
    return {
      role,
      ownerAuthority,
      administrativeAuthority: isAdministrativeRole(role),
      deviceDataErasureAuthority: resolvedDeviceDataErasureAuthority,
      deviceGroupScoped: deviceGroupScoped && !ownerAuthority,
      appleMDMDisabled,
      linuxEnrolmentDisabled,
      sessionIdentity,
      capabilities,
      hasCapability: (capability) => granted.has(capability),
    }
  }, [
    role,
    ownerAuthority,
    resolvedDeviceDataErasureAuthority,
    deviceGroupScoped,
    appleMDMDisabled,
    linuxEnrolmentDisabled,
    capabilities,
    sessionIdentity,
  ])

  return <CapabilityContext value={value}>{children}</CapabilityContext>
}

export function useCapabilities(): CapabilityContextValue {
  const value = useContext(CapabilityContext)
  if (value === null) throw new Error('CapabilityProvider is required')
  return value
}

export function useCapability(capability: ConsoleCapability): boolean {
  return useCapabilities().hasCapability(capability)
}
