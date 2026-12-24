// Isolated local proof only; the device-detail mount belongs to integration.
import { useState } from 'react'
import { createRoot } from 'react-dom/client'
import { MDMConfiguration, parseMDMConfiguration } from './index'
import fixture from './configuration.fixture.json'

function Fixture() {
  const [state, setState] = useState('closed')
  const configuration = parseMDMConfiguration(fixture)
  return (
    <main>
      <h1>Configuration component fixture</h1>
      <button onClick={() => setState('open')}>View configuration</button>
      <button onClick={() => setState('unavailable')}>Show unavailable</button>
      <button onClick={() => setState('pending')}>Show pending</button>
      <button onClick={() => setState('error')}>Show load error</button>
      {state !== 'closed' && (
        <MDMConfiguration
          configuration={
            state === 'open'
              ? configuration
              : state === 'pending'
                ? {
                    ...configuration,
                    status: 'pending',
                    acceptedGeneration: 0,
                    entries: [],
                    evaluation: null,
                    withheld: [],
                    conflicts: [],
                    settingOverlaps: [],
                    singleCopyClashes: [],
                  }
                : state === 'unavailable'
                  ? {
                      ...configuration,
                      status: 'unavailable',
                      acceptedGeneration: 0,
                      pending: false,
                      entries: [],
                      evaluation: null,
                      withheld: [],
                      conflicts: [],
                      settingOverlaps: [],
                      singleCopyClashes: [],
                    }
                  : null
          }
          error={state === 'error'}
        />
      )}
    </main>
  )
}
createRoot(document.getElementById('root')!).render(<Fixture />)
