import { Link } from 'react-router'

import { Panel } from '../../components'
import { consoleHref } from '../../lib/console-links'
import { useConsoleQuery, type QueryState } from '../../lib/use-console-query'
import {
  createMigrationWavesApi,
  waveStates,
  type MigrationWavesAPI,
  type MigrationWaveSummary,
} from './migration-waves-api'
import { devicesText, waveStateLabels } from './migration-waves-text'

const defaultApi = createMigrationWavesApi()

/** The devices of every open wave by state, or nothing without an open wave. */
export function WaveTotals({
  waves,
}: {
  readonly waves: readonly MigrationWaveSummary[]
}) {
  if (waves.length === 0) return null
  return (
    <Panel>
      <p>
        <Link to={consoleHref('migration-waves')}>Moving from another MDM</Link>
        {`, ${waves.length === 1 ? '1 open wave' : `${waves.length} open waves`}: `}
        {waveStates
          .map(
            (state) =>
              `${waveStateLabels[state].toLowerCase()} ${devicesText(
                waves.reduce((total, wave) => total + wave.counts[state], 0),
              )}`,
          )
          .join(', ')}
        .
      </p>
    </Panel>
  )
}

/** Reads the open waves; the page reloads them with its other reads. */
export function useMigrationWaveTotals(
  enabled: boolean,
  sessionEpoch: unknown,
  accessGeneration: unknown,
  api: MigrationWavesAPI = defaultApi,
) {
  return useConsoleQuery({
    key: JSON.stringify([
      'migration-wave-totals',
      enabled,
      sessionEpoch,
      accessGeneration,
    ]),
    load: (signal) =>
      enabled ? api.list(false, signal) : Promise.resolve(null),
    missing: 'The migration wave counts',
  })
}

/** Fleet-wide migration progress for the device list. */
export function MigrationWaveTotals({
  state,
}: {
  readonly state: QueryState<readonly MigrationWaveSummary[] | null>
}) {
  if (state.status === 'loading') return null
  if (state.status === 'error')
    return (
      <p className="fleet-muted" role="status">
        Migration wave counts could not be read.
      </p>
    )
  if (state.data === null) return null
  return (
    <>
      <WaveTotals waves={state.data} />
      {state.status === 'partial' ? (
        <p className="fleet-muted" role="status">
          Migration wave counts could not be updated.
        </p>
      ) : null}
    </>
  )
}
