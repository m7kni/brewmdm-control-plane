import { Input, NativeSelect } from '@m7kni/ui'
import { useState } from 'react'
import type { MDMFleetEnrolment } from '../../admin-api'
import { Button, ErrorState, Field } from '../../components'
import { mdmEnrolmentName } from '../fleet/all-devices-model'
import { devicesFailedMessage } from './builder-errors'

export type EnrolmentList = {
  readonly list: readonly MDMFleetEnrolment[] | 'failed' | null
  readonly truncated: boolean
}

export function enrolmentLabel(enrolment: MDMFleetEnrolment): string {
  const name = mdmEnrolmentName({ ...enrolment, serialNumber: null }, '')
  return (
    [name, enrolment.serialNumber?.trim()].filter(Boolean).join(' · ') ||
    enrolment.enrolmentId
  )
}

export function enrolmentDetail(enrolment: MDMFleetEnrolment): string {
  return [enrolment.modelFamily ?? enrolment.platform, enrolment.osVersion]
    .filter(Boolean)
    .join(', ')
}

export function enrolmentMatches(enrolment: MDMFleetEnrolment, query: string) {
  return `${enrolmentLabel(enrolment)} ${enrolmentDetail(enrolment)} ${enrolment.enrolmentId}`
    .toLowerCase()
    .includes(query.trim().toLowerCase())
}

export function EnrolmentsLoadFailure({
  retry,
}: {
  readonly retry: () => void
}) {
  return (
    <ErrorState
      message={devicesFailedMessage}
      action={<Button onClick={retry}>Try again</Button>}
    />
  )
}

/** The single target for a Mac profile editor. The server still checks eligibility. */
export function MacEnrolmentSelect({
  id,
  label,
  value,
  disabled,
  list,
  truncated,
  retry,
  onChange,
}: EnrolmentList & {
  readonly id: string
  readonly label: string
  readonly value: string
  readonly disabled: boolean
  readonly retry: () => void
  readonly onChange: (id: string) => void
}) {
  const [query, setQuery] = useState('')
  const eligible =
    list === null || list === 'failed'
      ? []
      : list.filter(
          (device) =>
            device.platform === 'macos' && device.enrolmentType === 'device',
        )
  const options = eligible.filter(
    (device) => device.enrolmentId === value || enrolmentMatches(device, query),
  )
  return (
    <>
      {eligible.length > 0 ? (
        <Field id={`${id}-search`} label="Search Macs">
          <Input
            type="search"
            value={query}
            onChange={(event) => setQuery(event.target.value)}
          />
        </Field>
      ) : null}
      <Field id={id} label={label}>
        <NativeSelect
          id={id}
          value={value}
          disabled={disabled || eligible.length === 0}
          onChange={(event) => onChange(event.target.value)}
        >
          <option value="">Select a Mac</option>
          {options.map((device) => (
            <option key={device.enrolmentId} value={device.enrolmentId}>
              {enrolmentLabel(device)} {enrolmentDetail(device)}
            </option>
          ))}
        </NativeSelect>
      </Field>
      {list === null ? <p role="status">Loading devices…</p> : null}
      {list === 'failed' ? <EnrolmentsLoadFailure retry={retry} /> : null}
      {list !== null && list !== 'failed' && options.length === 0 ? (
        <p role="status">
          {eligible.length === 0
            ? 'No active macOS device enrolments are listed.'
            : 'No listed Macs match this search.'}
        </p>
      ) : null}
      {truncated ? (
        <p role="status">More Macs may exist. Search only covers this list.</p>
      ) : null}
    </>
  )
}
