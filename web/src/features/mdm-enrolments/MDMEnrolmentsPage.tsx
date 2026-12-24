import { useCallback, useState, type ReactNode } from 'react'

import { useCapability } from '../../auth/CapabilityContext'
import { Button } from '../../components'
import { CreateDrawer } from '../../components/create-drawer'
import { consoleHref } from '../../lib/console-links'
import { ListActions } from '../enrolment-hub/BulkBar'

import { CorrelationReviewSection } from './CorrelationReviewSection'
import { InactiveRetirementSection } from './InactiveRetirementSection'
import { IssuedProfilesSection } from './IssuedProfilesSection'
import { MDMFleetSection } from './MDMFleetSection'
import { RebindRefusalsSection } from './RebindRefusalsSection'

// This tab lists device enrolments without a linked BrewMDM agent.
// Devices > Add a device owns the profile downloads. The review actions open
// in drawers alongside the list.
export function MDMEnrolmentsBody({
  eyebrow,
}: {
  readonly eyebrow?: ReactNode
} = {}) {
  const mayManageIdentity = useCapability('identity.manage')
  // Add a device needs device.approve; without it the link would bounce back.
  const mayAddDevice = useCapability('device.approve')
  const [drawer, setDrawer] = useState<
    'retire' | 'refusals' | 'correlation' | 'issued' | null
  >(null)
  // Without the server's inactive retirement route the action is withdrawn,
  // as the section itself was before it became a list action.
  const [retirementAbsent, setRetirementAbsent] = useState(false)
  const onRetirementAbsent = useCallback(() => {
    setRetirementAbsent(true)
    setDrawer((current) => (current === 'retire' ? null : current))
  }, [])

  return (
    <MDMFleetSection
      stateFilter
      eyebrow={eyebrow}
      toolbarActions={
        <ListActions label="MDM-only enrolment actions">
          {mayAddDevice ? (
            <Button variant="secondary" href={consoleHref('fleet-enrollment')}>
              Add a device
            </Button>
          ) : null}
          <Button variant="secondary" onClick={() => setDrawer('correlation')}>
            Correlation review
          </Button>
          {mayManageIdentity ? (
            <Button variant="secondary" onClick={() => setDrawer('issued')}>
              Issued profiles
            </Button>
          ) : null}
          {mayManageIdentity && !retirementAbsent ? (
            <Button variant="secondary" onClick={() => setDrawer('retire')}>
              Retire inactive enrolments
            </Button>
          ) : null}
          <Button variant="secondary" onClick={() => setDrawer('refusals')}>
            Refused re-enrolments
          </Button>
        </ListActions>
      }
      overlays={
        <>
          <CreateDrawer
            open={drawer === 'correlation'}
            title="Correlation review"
            onClose={() => setDrawer(null)}
          >
            {drawer === 'correlation' ? <CorrelationReviewSection /> : null}
          </CreateDrawer>
          {mayManageIdentity ? (
            <CreateDrawer
              open={drawer === 'retire'}
              title="Retire inactive enrolments"
              onClose={() => setDrawer(null)}
            >
              <InactiveRetirementSection onAbsent={onRetirementAbsent} />
            </CreateDrawer>
          ) : null}
          {mayManageIdentity ? (
            <CreateDrawer
              open={drawer === 'issued'}
              title="Issued profiles"
              onClose={() => setDrawer(null)}
            >
              {drawer === 'issued' ? <IssuedProfilesSection /> : null}
            </CreateDrawer>
          ) : null}
          <CreateDrawer
            open={drawer === 'refusals'}
            title="Refused re-enrolments"
            onClose={() => setDrawer(null)}
          >
            <RebindRefusalsSection />
          </CreateDrawer>
        </>
      }
    />
  )
}
