import { NativeSelect } from '@m7kni/ui'
import { useEffect, useRef, useState } from 'react'
import { Button, Field, Panel } from '../../components'
import { ConsoleAPIError } from '../../lib/console-api-error'
import { profileAPIErrorMessage } from './profile-refusal'
import { saveCustomPreference } from './mdm-profiles-api'
import { customPreferenceErrors } from './custom-preference-form'
import { FirefoxHomepageFields } from './FirefoxHomepageFields'
import { AppManifestFields } from './AppManifestFields'
import {
  loadAppSettings,
  macAppSettings,
  type AppSettings,
} from './app-manifest'
import { appSettingValues, type SettingEntry } from './app-manifest-values'
import {
  firefoxHomepageSchema,
  homepageValues,
  loadFirefoxHomepage,
  type FirefoxHomepage,
  type HomepageValues,
} from './app-preference'

const emptyHomepage: HomepageValues = {
  url: '',
  additional: [],
  start: '',
  locked: '',
}

interface Props {
  readonly enrolmentId: string
  readonly targetName?: string
  readonly disabled: boolean
  readonly onBusyChange: (busy: boolean) => void
  readonly onError: (message: string) => void
  readonly onSaved: () => Promise<void>
}

// Authors one third-party managed preference domain. The server validates the
// domain, the typed values and every size bound, refuses an Apple domain and
// routes the profile through the same intent path as a raw upload.
export function CustomPreferenceEditor({
  enrolmentId,
  targetName,
  disabled,
  onBusyChange,
  onError,
  onSaved,
}: Props) {
  const [domain, setDomain] = useState('')
  const [identifier, setIdentifier] = useState('')
  const [displayName, setDisplayName] = useState('')
  const [manualValues, setManualValues] = useState('')
  const [source, setSource] = useState('manual')
  const appMode = source !== 'manual'
  const firefoxMode = source === 'firefox'
  const [appSettings, setAppSettings] = useState<AppSettings | 'failed' | null>(
    null,
  )
  const [entries, setEntries] = useState<readonly SettingEntry[]>([])
  const [confirmedEnrolmentId, setConfirmedEnrolmentId] = useState<
    string | null
  >(null)
  const [manifest, setManifest] = useState<FirefoxHomepage | 'failed' | null>(
    null,
  )
  const [homepage, setHomepage] = useState(emptyHomepage)
  const [appIdentity, setAppIdentity] = useState({
    identifier: '',
    displayName: '',
  })
  const [firefoxIdentity, setFirefoxIdentity] = useState({
    identifier: '',
    displayName: '',
  })
  const activeAppIdentity = firefoxMode ? firefoxIdentity : appIdentity
  const setActiveAppIdentity = firefoxMode ? setFirefoxIdentity : setAppIdentity
  const [message, setMessage] = useState('')
  // A refusal is shown beside the control as well as reported to the page
  // (issue 1550): a save that fails must visibly change next to its button.
  const [failure, setFailure] = useState('')
  const [busy, setBusy] = useState(false)
  const receipt = useRef<{ fingerprint: string; key: string } | null>(null)
  const live = useRef(true)
  const inFlight = useRef(false)
  const callback = useRef(onBusyChange)
  useEffect(() => {
    callback.current = onBusyChange
  }, [onBusyChange])
  useEffect(() => {
    live.current = true
    return () => {
      live.current = false
      callback.current(false)
    }
  }, [])
  useEffect(() => {
    if (source === 'manual') return
    let active = true
    if (source === 'firefox') {
      void loadFirefoxHomepage().then(
        (value) => {
          if (active) setManifest(value)
        },
        () => {
          if (active) setManifest('failed')
        },
      )
    } else {
      void loadAppSettings(source).then(
        (value) => {
          if (active) setAppSettings(value)
        },
        () => {
          if (active) setAppSettings('failed')
        },
      )
    }
    return () => {
      active = false
    }
  }, [source])
  const app = firefoxMode && manifest !== 'failed' ? manifest : null
  const settings =
    appMode && !firefoxMode && appSettings !== 'failed' ? appSettings : null
  const encoded = settings ? appSettingValues(entries) : undefined
  const identity = {
    domain: appMode ? (app?.domain ?? settings?.domain ?? '') : domain.trim(),
    identifier: (appMode ? activeAppIdentity.identifier : identifier).trim(),
    displayName: (appMode ? activeAppIdentity.displayName : displayName).trim(),
  }
  const valuesText = appMode
    ? app
      ? homepageValues(app, homepage)
      : (encoded?.valuesText ?? '')
    : manualValues
  const errors = customPreferenceErrors(identity, valuesText)
  const locked = disabled || busy
  const firefoxConfirmed =
    enrolmentId !== '' && confirmedEnrolmentId === enrolmentId
  const authoringLocked = locked || (firefoxMode && !firefoxConfirmed)
  const cannotSave = authoringLocked || !enrolmentId || errors.length > 0
  const edit = (change: () => void) => {
    receipt.current = null
    setMessage('')
    setFailure('')
    change()
  }
  const submit = async () => {
    if (cannotSave || inFlight.current) return
    const input = {
      enrolmentId,
      identity,
      valuesText,
      ...(encoded?.valueTypes ? { valueTypes: encoded.valueTypes } : {}),
    }
    // A retry after a lost receipt replays the same key for the same input.
    const fingerprint = JSON.stringify(input)
    if (receipt.current?.fingerprint !== fingerprint)
      receipt.current = { fingerprint, key: crypto.randomUUID() }
    inFlight.current = true
    setBusy(true)
    callback.current(true)
    setMessage('')
    setFailure('')
    onError('')
    try {
      await saveCustomPreference(input, receipt.current.key)
      if (!live.current) return
      receipt.current = null
      setConfirmedEnrolmentId(null)
      setMessage(
        'Preference domain saved and assigned to the selected enrolment. Device effect remains pending.',
      )
      await onSaved()
    } catch (caught) {
      if (live.current) {
        const text =
          caught instanceof ConsoleAPIError
            ? `The preference domain could not be saved. ${profileAPIErrorMessage(caught)}`
            : 'The preference domain request failed. Check the server connection and retry.'
        setFailure(text)
        onError(text)
      }
    } finally {
      inFlight.current = false
      if (live.current) {
        setBusy(false)
        callback.current(false)
      }
    }
  }
  return (
    <Panel>
      <h2>Custom preference domain</h2>
      <p>
        Configure a third-party preference domain. The server validates it and
        queues an unsigned macOS profile. Assignment is not device effect.
      </p>
      <Field
        id="custom-preference-source"
        label="Preference source"
        hint="Changing the catalogue form clears its unsaved settings."
      >
        <NativeSelect
          value={source}
          disabled={locked}
          onChange={(event) =>
            edit(() => {
              const value = event.target.value
              setManifest(null)
              setAppSettings(null)
              setEntries([])
              setAppIdentity({ identifier: '', displayName: '' })
              setConfirmedEnrolmentId(null)
              setSource(value)
            })
          }
        >
          <option value="manual">Manual JSON</option>
          <option value="firefox">Firefox homepage</option>
          <optgroup label="Catalogue app settings">
            {macAppSettings.map(({ schema, title }) => (
              <option key={schema} value={schema}>
                {title} ({schema})
              </option>
            ))}
          </optgroup>
        </NativeSelect>
      </Field>
      {firefoxMode ? (
        <>
          <p>
            Use this form only on a Mac where Firefox enterprise policies are
            already enabled. Check that EnterprisePoliciesEnabled is true on
            this Mac before continuing. This form cannot verify or enable it.
            Enablement is separate and disables policies.json.
          </p>
          {enrolmentId ? (
            <label className="flex items-center gap-2">
              <input
                type="checkbox"
                checked={firefoxConfirmed}
                disabled={locked}
                onChange={(event) =>
                  setConfirmedEnrolmentId(
                    event.target.checked ? enrolmentId : null,
                  )
                }
              />
              {`I confirmed Firefox enterprise policies are already enabled on ${targetName || enrolmentId}.`}
            </label>
          ) : (
            <p>Choose a Mac before confirming.</p>
          )}
        </>
      ) : null}
      <Field id="custom-preference-domain" label="Preference domain">
        <input
          value={appMode ? identity.domain : domain}
          readOnly={appMode}
          disabled={authoringLocked}
          onChange={(event) => {
            if (!appMode) edit(() => setDomain(event.target.value))
          }}
        />
      </Field>
      <Field
        id="custom-preference-identifier"
        label="Custom preference profile identifier"
        hint={
          firefoxMode
            ? 'Use an identifier for the homepage profile only. Do not reuse the identifier of a profile that enables enterprise policies.'
            : 'A unique stable identifier. Saving again with it revises the profile.'
        }
      >
        <input
          value={appMode ? activeAppIdentity.identifier : identifier}
          disabled={authoringLocked}
          onChange={(event) =>
            edit(() => {
              const value = event.target.value
              if (appMode)
                setActiveAppIdentity({
                  ...activeAppIdentity,
                  identifier: value,
                })
              else setIdentifier(value)
            })
          }
        />
      </Field>
      <Field
        id="custom-preference-display-name"
        label="Custom preference display name"
      >
        <input
          value={appMode ? activeAppIdentity.displayName : displayName}
          disabled={authoringLocked}
          onChange={(event) =>
            edit(() => {
              const value = event.target.value
              if (appMode)
                setActiveAppIdentity({
                  ...activeAppIdentity,
                  displayName: value,
                })
              else setDisplayName(value)
            })
          }
        />
      </Field>
      {firefoxMode ? (
        app ? (
          <FirefoxHomepageFields
            manifest={app}
            draft={homepage}
            disabled={authoringLocked}
            onChange={(draft) => edit(() => setHomepage(draft))}
          />
        ) : manifest === 'failed' ? (
          <p role="alert">
            The homepage form could not load. Switch back to Manual JSON to
            continue without the form.
          </p>
        ) : (
          <p role="status">Loading homepage settings</p>
        )
      ) : appMode ? (
        settings ? (
          <>
            {source === firefoxHomepageSchema ? (
              <p>
                Firefox policies use EnterprisePoliciesEnabled. Enabling it
                replaces policies.json, even if no other policy is set. Check
                the policy source before assigning this profile.
              </p>
            ) : null}
            <AppManifestFields
              fields={settings.fields}
              entries={entries}
              disabled={authoringLocked}
              onChange={(draft) => edit(() => setEntries(draft))}
            />
            {entries.length > 0 && encoded === undefined ? (
              <p>
                Complete or remove unfinished settings. Enter unique, nonempty
                dictionary keys and values that match the indicated type and
                range.
              </p>
            ) : null}
          </>
        ) : appSettings === 'failed' ? (
          <p role="alert">
            The app settings could not load. Switch back to Manual JSON to
            continue without the form.
          </p>
        ) : (
          <p role="status">Loading app settings</p>
        )
      ) : (
        <Field
          id="custom-preference-values"
          label="Preference values (JSON)"
          hint="Strings, booleans, arrays and objects keep their types. A number without a fraction or exponent is an integer; any other number is a real."
        >
          <textarea
            rows={8}
            spellCheck={false}
            value={manualValues}
            disabled={locked}
            onChange={(event) =>
              edit(() => setManualValues(event.target.value))
            }
          />
        </Field>
      )}
      {errors.length > 0 && valuesText.trim() !== '' && (
        <ul aria-label="Custom preference validation">
          {errors.map((error) => (
            <li key={error}>{error}</li>
          ))}
        </ul>
      )}
      <Button disabled={cannotSave} onClick={() => void submit()}>
        Save and assign custom preference domain
      </Button>
      {failure !== '' ? (
        <p
          className="text-fail"
          role="alert"
          data-testid="custom-preference-failure"
        >
          {failure}
        </p>
      ) : null}
      <p
        role={message ? 'status' : undefined}
        aria-live="polite"
        aria-atomic="true"
      >
        {message}
      </p>
    </Panel>
  )
}
