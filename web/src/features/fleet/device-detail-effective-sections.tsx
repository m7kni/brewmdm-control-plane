import { useEffect } from 'react'
import type { DevicePlatform } from '../../admin-api'
import { useCapabilities } from '../../auth/CapabilityContext'
import { EffectivePolicySection } from '../effective-policy/EffectivePolicyPage'
import { EffectiveConfigurationSection } from '../mdm-configuration/EffectiveConfigurationPage'

// The two effective views of a device, as sections of its Configuration tab.
// Each keeps its own read and capability, and the retired child paths redirect
// here with a fragment naming the section.
export function DeviceEffectiveSections({
  deviceId,
  platform,
  view,
}: {
  readonly deviceId: string
  readonly platform?: DevicePlatform
  readonly view?: 'policy' | 'settings'
}) {
  const { hasCapability, appleMDMDisabled } = useCapabilities()
  useEffect(() => {
    const { hash } = window.location
    if (hash !== '#effective-policy') return
    document.getElementById(hash.slice(1))?.scrollIntoView()
  }, [])
  return (
    <>
      {view !== 'settings' && hasCapability('policy.read') ? (
        <div id="effective-policy">
          <EffectivePolicySection
            deviceId={deviceId}
            linux={platform === 'linux'}
          />
        </div>
      ) : null}
      {view !== 'policy' &&
      !appleMDMDisabled &&
      platform !== 'linux' &&
      hasCapability('fleet.read') ? (
        <EffectiveConfigurationSection deviceId={deviceId} />
      ) : null}
    </>
  )
}
