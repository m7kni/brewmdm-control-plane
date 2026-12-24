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
}: {
  readonly deviceId: string
  readonly platform?: DevicePlatform
}) {
  const { hasCapability } = useCapabilities()
  useEffect(() => {
    const { hash } = window.location
    if (hash !== '#effective-policy' && hash !== '#effective-configuration')
      return
    document.getElementById(hash.slice(1))?.scrollIntoView()
  }, [])
  return (
    <>
      {hasCapability('policy.read') ? (
        <div id="effective-policy">
          <EffectivePolicySection
            deviceId={deviceId}
            linux={platform === 'linux'}
          />
        </div>
      ) : null}
      {platform !== 'linux' && hasCapability('fleet.read') ? (
        <div id="effective-configuration">
          <EffectiveConfigurationSection deviceId={deviceId} />
        </div>
      ) : null}
    </>
  )
}
