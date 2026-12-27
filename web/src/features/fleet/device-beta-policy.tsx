import { useContext, useEffect, useState } from 'react'
import { NativeSelect } from '@m7kni/ui'
import { CapabilityContext } from '../../auth/CapabilityContext'
import { Button, Field, Panel, Timestamp } from '../../components'
import type { ADEAPI, ADEBetaCatalogue } from './ade-api'

export type BetaOS = 'macOS' | 'iOS'

export const catalogueStatus = {
  available: 'Available',
  empty: 'No programmes available',
  disabled: 'Beta access disabled by Apple',
  unavailable: 'Unavailable',
} as const

export type BetaPolicyAPI = Pick<ADEAPI, 'tokenStatus' | 'setBetaChoice'>

type DeviceBetaPolicyProps = {
  readonly serialNumber: string
  readonly os: BetaOS
  readonly api: BetaPolicyAPI
  // The device has not enrolled, or has checked out. The server then takes only
  // a Mac "require" with a minimum build, or a withdrawal.
  readonly preEnrolment?: boolean
}

/** One device's beta policy, on its record. Owners and Admins only. */
export function DeviceBetaPolicy(props: DeviceBetaPolicyProps) {
  if (!useContext(CapabilityContext)?.administrativeAuthority) return null
  return (
    <section aria-label="Apple beta policy">
      <Panel>
        <h2>Apple beta policy</h2>
        <p>
          Serial number {props.serialNumber} ·{' '}
          {props.os === 'macOS' ? 'macOS' : 'iOS or iPadOS'}
        </p>
        {props.preEnrolment && props.os !== 'macOS' ? (
          <p>
            A beta policy for an iPhone or iPad is set on its enrolment record,
            after it has enrolled.
          </p>
        ) : (
          <BetaChoiceForm
            key={`${props.os}:${props.serialNumber}`}
            {...props}
          />
        )}
      </Panel>
    </section>
  )
}

function BetaChoiceForm({
  serialNumber,
  os,
  api,
  preEnrolment = false,
}: DeviceBetaPolicyProps) {
  const [read, setRead] = useState<{
    readonly catalogue: ADEBetaCatalogue | undefined
  } | null>(null)
  const [mode, setMode] = useState('')
  const [programme, setProgramme] = useState('')
  const [minimumVersion, setMinimumVersion] = useState('')
  const [minimumBuild, setMinimumBuild] = useState('')
  const [saving, setSaving] = useState(false)
  const [notice, setNotice] = useState('')
  useEffect(() => {
    let current = true
    void api.tokenStatus().then(
      (status) => {
        if (current) setRead({ catalogue: status.betaCatalogue })
      },
      () => {
        if (current) setRead({ catalogue: undefined })
      },
    )
    return () => {
      current = false
    }
  }, [api])
  const catalogue = read?.catalogue
  const programmes =
    catalogue?.status === 'available'
      ? catalogue.programmes.filter((item) => item.os === os)
      : []
  const needsProgramme = mode === 'offer' || mode === 'require'
  const offersMinimum = mode === 'require' && os === 'macOS'
  const version = offersMinimum ? minimumVersion.trim() : ''
  const build = offersMinimum ? minimumBuild.trim() : ''
  const ready =
    mode !== '' &&
    !saving &&
    (!needsProgramme || programmes.some((item) => item.title === programme)) &&
    (version === '') === (build === '') &&
    !(preEnrolment && mode === 'require' && version === '')
  async function save() {
    if (!ready) return
    setSaving(true)
    setNotice('')
    try {
      await api.setBetaChoice(
        serialNumber,
        os,
        mode,
        needsProgramme ? programme : '',
        version !== ''
          ? { osVersion: version, buildVersion: build }
          : undefined,
      )
      setNotice(
        mode === 'none'
          ? 'Choice withdrawn.'
          : preEnrolment
            ? 'Choice saved. Setup Assistant asks for this build when the Mac enrols. Save it again after enrolment to deliver the programme.'
            : 'Choice saved. The device applies it at its next sync.',
      )
      setMode('')
      setProgramme('')
      setMinimumVersion('')
      setMinimumBuild('')
    } catch {
      setNotice(
        'Could not save this choice. Check supervision and current programme availability, then try again.',
      )
    } finally {
      setSaving(false)
    }
  }
  return (
    <form
      onSubmit={(event) => {
        event.preventDefault()
        void save()
      }}
      onChange={() => setNotice('')}
    >
      <p>
        {preEnrolment
          ? 'This Mac is not enrolled. Require a programme with a minimum build and Setup Assistant installs it before enrolment completes. Withdraw removes the policy.'
          : 'Offer lets the user choose. Require enrols the device in the programme but does not install a beta. Disallow turns beta enrolment off. Withdraw removes the policy. Require and disallow need supervision.'}
      </p>
      <p>
        Programme status:{' '}
        {read === null
          ? 'Reading…'
          : catalogueStatus[catalogue?.status ?? 'unavailable']}
        {catalogue?.observedAt != null && (
          <>
            {'. Last confirmed by Apple: '}
            <Timestamp
              value={{ kind: 'rfc3339', value: catalogue.observedAt }}
            />
          </>
        )}
      </p>
      <Field id="beta-policy" label="Beta policy">
        <NativeSelect
          value={mode}
          disabled={saving}
          onChange={(event) => {
            setMode(event.target.value)
            setProgramme('')
          }}
        >
          <option value="">Choose a policy</option>
          {!preEnrolment && (
            <option value="offer" disabled={!programmes.length}>
              Offer
            </option>
          )}
          <option value="require" disabled={!programmes.length}>
            Require
          </option>
          {!preEnrolment && <option value="disallow">Disallow</option>}
          <option value="none">Withdraw</option>
        </NativeSelect>
      </Field>
      {needsProgramme && (
        <Field id="beta-programme" label="Beta programme">
          <NativeSelect
            value={programme}
            disabled={saving}
            onChange={(event) => setProgramme(event.target.value)}
          >
            <option value="">Choose a programme</option>
            {programmes.map((item) => (
              <option key={item.title} value={item.title}>
                {item.title}
              </option>
            ))}
          </NativeSelect>
        </Field>
      )}
      {offersMinimum && (
        <>
          <p>
            {preEnrolment
              ? 'Enter the minimum macOS version and build to install. Saving again replaces them.'
              : 'Optional: to have a new Mac install a beta in Setup Assistant before enrolment completes, enter its minimum macOS version and build. Leave both empty to require the programme only. Saving again replaces or clears them.'}
          </p>
          <Field id="beta-minimum-version" label="Minimum macOS version">
            <input
              value={minimumVersion}
              disabled={saving}
              placeholder="For example 27.1"
              onChange={(event) => setMinimumVersion(event.target.value)}
            />
          </Field>
          <Field id="beta-minimum-build" label="Minimum build">
            <input
              value={minimumBuild}
              disabled={saving}
              placeholder="For example 27B5045a"
              onChange={(event) => setMinimumBuild(event.target.value)}
            />
          </Field>
        </>
      )}
      <Button type="submit" disabled={!ready}>
        {saving
          ? 'Saving…'
          : mode === 'none'
            ? 'Withdraw choice'
            : 'Save choice'}
      </Button>
      {notice && <p role="status">{notice}</p>}
    </form>
  )
}
