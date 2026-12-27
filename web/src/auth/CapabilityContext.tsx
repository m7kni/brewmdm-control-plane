import { createContext, useContext, useMemo, type ReactNode } from 'react'
import {
  capabilityKeys,
  humanRoles,
  isAdministrativeRole,
  type ConsoleCapability,
  type SessionRole,
  type SessionAssignment,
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
  // Require the whole operation on a single fleet-wide Owner or Admin grant.
  readonly hasAdministrativeCapability: CapabilityContextValue['hasFleetCapability']
  // Server-issued retired-device data erasure authority (session
  // deviceDataErasureAuthority): true for built-in Owner or Admin OIDC
  // sessions when the erasure route is served, never custom roles.
  readonly deviceDataErasureAuthority: boolean
  // Shell fallback for sessions without any fleet-wide grant. For a specific
  // operation use hasFleetCapability, not the session's mixed-scope warning.
  readonly deviceGroupScoped: boolean
  readonly appleMDMDisabled: boolean
  readonly linuxEnrolmentDisabled: boolean
  readonly sessionIdentity: object
  readonly capabilities: readonly ConsoleCapability[]
  readonly hasCapability: (
    capability: ConsoleCapability,
    scope?: 'fleet',
  ) => boolean
  readonly hasOperation: (
    capability: ConsoleCapability,
    ...prerequisites: ConsoleCapability[]
  ) => boolean
  readonly hasFleetCapability: (
    capability: ConsoleCapability,
    ...prerequisites: ConsoleCapability[]
  ) => boolean
}

export interface CapabilityProviderProps {
  readonly role: SessionRole
  readonly ownerAuthority: boolean
  readonly deviceDataErasureAuthority?: boolean
  readonly assignments?: readonly SessionAssignment[]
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
  assignments,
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
    // Session display can combine grants. One assignment must supply a whole
    // operation; the server separately checks membership for each target.
    const grants = assignments ?? [
      { role, limited: deviceGroupScoped && !ownerAuthority, capabilities },
    ]
    const permits =
      (fleet: boolean, administrative = false) =>
      (capability: ConsoleCapability, ...prerequisites: ConsoleCapability[]) =>
        grants.some(
          (a) =>
            (!fleet || !a.limited) &&
            (!administrative ||
              a.role === humanRoles.Admin ||
              (ownerAuthority && isAdministrativeRole(a.role ?? null))) &&
            a.capabilities.includes(capability) &&
            prerequisites.every((key) => a.capabilities.includes(key)),
        )
    const hasFleetCapability = permits(true)
    const hasOperation = permits(false)
    return {
      role,
      ownerAuthority,
      administrativeAuthority:
        ownerAuthority ||
        grants.some((a) => a.role === humanRoles.Admin && !a.limited),
      hasAdministrativeCapability: permits(true, true),
      deviceDataErasureAuthority: resolvedDeviceDataErasureAuthority,
      deviceGroupScoped: grants.every((a) => a.limited) && !ownerAuthority,
      appleMDMDisabled,
      linuxEnrolmentDisabled,
      sessionIdentity,
      capabilities,
      hasCapability: (capability, scope) =>
        scope === 'fleet'
          ? hasFleetCapability(capability)
          : hasOperation(capability),
      hasFleetCapability,
      hasOperation,
    }
  }, [
    role,
    ownerAuthority,
    resolvedDeviceDataErasureAuthority,
    assignments,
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
