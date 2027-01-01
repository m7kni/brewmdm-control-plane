import { useCallback, useState, type ReactNode } from 'react'
import { useLocation, useSearchParams } from 'react-router'

import { useCapability } from '../../auth/CapabilityContext'
import { Button } from '../../components'
import { UnsavedQuery } from '../../components/unsaved-changes'
import { CreateDrawer } from '../../components/create-drawer'
import { ListActions } from '../enrolment-hub/BulkBar'

import { CorrelationReviewSection } from './CorrelationReviewSection'
import { InactiveRetirementSection } from './InactiveRetirementSection'
import { IssuedProfilesSection } from './IssuedProfilesSection'
import { MDMFleetSection } from './MDMFleetSection'
import { RebindRefusalsSection } from './RebindRefusalsSection'

const enrolmentWork = (parameters: URLSearchParams) =>
  parameters.get('work') ?? ''

type EnrolmentWork = 'retire' | 'refusals' | 'correlation' | 'issued'

// This tab lists device enrolments without a linked BrewMDM agent.
// Enrolment > Add a device owns the profile downloads. The review actions open
// in drawers alongside the list.
export function MDMEnrolmentsBody({
  eyebrow,
}: {
  readonly eyebrow?: ReactNode
} = {}) {
  const mayManageIdentity = useCapability('identity.manage')
  const [parameters, setParameters] = useSearchParams()
  const { state } = useLocation()
  const requested = enrolmentWork(parameters)
  const [retirementAbsent, setRetirementAbsent] = useState(false)
  const onRetirementAbsent = useCallback(() => setRetirementAbsent(true), [])
  const drawer = requested === 'retire' && retirementAbsent ? '' : requested
  function setDrawer(value: EnrolmentWork | null) {
    const next = new URLSearchParams(parameters)
    if (value === null) next.delete('work')
    else next.set('work', value)
    setParameters(next, { replace: true, state })
  }

  return (
    <MDMFleetSection
      stateFilter
      eyebrow={eyebrow}
      actions={
        mayManageIdentity ? (
          <ListActions label="MDM-only enrolment actions">
            <Button variant="secondary" onClick={() => setDrawer('issued')}>
              Issued profiles
            </Button>
            {!retirementAbsent ? (
              <Button variant="secondary" onClick={() => setDrawer('retire')}>
                Retire inactive enrolments
              </Button>
            ) : null}
          </ListActions>
        ) : undefined
      }
      toolbarActions={
        <>
          <Button variant="secondary" onClick={() => setDrawer('correlation')}>
            Correlation review
          </Button>
          <Button variant="secondary" onClick={() => setDrawer('refusals')}>
            Refused re-enrolments
          </Button>
        </>
      }
      overlays={
        <>
          <UnsavedQuery value={enrolmentWork}>
            <CreateDrawer
              open={drawer === 'correlation'}
              title="Correlation review"
              closesByQuery
              onClose={() => setDrawer(null)}
            >
              {drawer === 'correlation' ? <CorrelationReviewSection /> : null}
            </CreateDrawer>
          </UnsavedQuery>
          {/* Retirement stays mounted to retain the operator's draft between tasks. */}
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
            {drawer === 'refusals' ? <RebindRefusalsSection /> : null}
          </CreateDrawer>
        </>
      }
    />
  )
}
