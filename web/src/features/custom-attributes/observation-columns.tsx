import { Timestamp, type TableColumn } from '../../components'
import type { CustomAttributeValue } from './custom-attributes-api'

const failureLabels: Readonly<Record<string, string>> = {
  'exited-nonzero': 'the script exited with an error',
  signalled: 'the script was stopped by a signal',
  'timed-out': 'the script timed out',
  cancelled: 'the run was cancelled',
  'output-unavailable': 'the output could not be read or was masked',
  truncated: 'the output was too long',
  unparseable: 'the output was not a value of this type',
  'dropped-for-size': 'the value was too large to report',
  'refused-not-authorised': 'the device refused to run the script',
  'refused-interpreter-unavailable': 'the interpreter is missing on the device',
  'refused-containment-unavailable': 'the device could not contain the script',
}

export function customAttributeValueState(
  value: Pick<CustomAttributeValue, 'source' | 'stale' | 'lastError'>,
): string {
  if (value.source !== 'script') {
    return value.stale
      ? 'Stale: no current agent report'
      : 'Reported by the agent'
  }
  if (!value.stale) return 'Current'
  if (!value.lastError) return 'Stale: the script has changed'
  return `Stale: ${failureLabels[value.lastError] ?? value.lastError}`
}

export const observationColumns: readonly TableColumn<
  CustomAttributeValue,
  'collectedAt'
>[] = [
  {
    key: 'value',
    header: 'Value',
    render: (value) =>
      value.value === null
        ? 'Not set'
        : value.source === 'script' && value.stale
          ? `Last good: ${String(value.value)}`
          : String(value.value),
  },
  {
    key: 'stale',
    header: 'State',
    render: (value) => customAttributeValueState(value),
  },
  {
    key: 'collectedAt',
    header: 'Collected',
    render: (value) =>
      value.source === 'script' && value.value === null ? (
        'No observation'
      ) : (
        <Timestamp value={{ kind: 'rfc3339', value: value.collectedAt }} />
      ),
    sortKey: 'collectedAt',
    initialDirection: 'descending',
  },
  {
    key: 'lastAttemptAt',
    header: 'Last script attempt',
    render: (value) =>
      value.source !== 'script' ? (
        'Agent report'
      ) : (
        <>
          {value.scriptRevision !== undefined
            ? `Revision ${value.scriptRevision} `
            : null}
          {value.lastAttemptAt ? (
            <Timestamp
              value={{ kind: 'rfc3339', value: value.lastAttemptAt }}
            />
          ) : (
            'Time unavailable'
          )}
        </>
      ),
  },
]
