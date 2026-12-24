import { useState } from 'react'
import {
  Button,
  EmptyState,
  FactList,
  Field,
  PageHeader,
  Panel,
  PermissionState,
  QueryBoundary,
} from '../../components'
import { useCapabilities } from '../../auth/CapabilityContext'
import { ConsoleAPIError } from '../../lib/console-api-error'
import { useConsoleQuery } from '../../lib/use-console-query'
import {
  createRuntimeSettingsApi,
  runtimeSettingSaveMessage,
  type RuntimeSetting,
  type RuntimeSettingsApi,
  type RuntimeSettingsView,
} from '../runtime-settings/runtime-settings-api'
import {
  changedFields,
  contactLines,
  currentValues,
  fieldErrors,
  organisationFields,
  organisationSettings,
  previewValues,
  saveOrganisation,
  storedValue,
  trimmed,
  withSaved,
  type OrganisationEdits,
  type OrganisationField,
  type OrganisationSettings,
  type OrganisationValues,
} from './organisation'
import { useUnsavedChanges } from '../../components/unsaved-changes'

const defaultApi = createRuntimeSettingsApi()

/**
 * Settings > Setup > Organisation: the organisation name and employee support
 * contact, set once, with a preview of where employees see them. Each field is
 * a runtime setting, so the server is the authority for every value and
 * refuses a stale save.
 */
export function OrganisationPage({
  api = defaultApi,
}: {
  readonly api?: RuntimeSettingsApi
}) {
  const { hasCapability } = useCapabilities()
  const query = useConsoleQuery<RuntimeSettingsView>({
    key: 'organisation-settings',
    load: (signal) => api.read(signal),
    missing: 'Organisation settings',
  })
  return (
    <section
      className="console-page organisation-page"
      aria-label="Organisation"
    >
      <PageHeader
        title="Organisation"
        description="Your organisation's name and how employees reach its help desk. Every field is optional; an empty one is left out."
        actions={
          <Button variant="secondary" icon="refresh" onClick={query.reload}>
            Refresh
          </Button>
        }
      />
      {!hasCapability('governance.read') ? (
        <PermissionState capability="governance.read" />
      ) : (
        <QueryBoundary
          state={query.state}
          subject="organisation settings"
          capability="governance.read"
          empty={{
            when: (view) => organisationSettings(view.settings) === null,
            view: (
              <EmptyState
                title="No organisation settings"
                description="This server does not publish the organisation settings."
              />
            ),
          }}
          onRetry={query.reload}
        >
          {(view) => (
            <OrganisationBody view={view} api={api} onReload={query.reload} />
          )}
        </QueryBoundary>
      )}
    </section>
  )
}

function OrganisationBody({
  view,
  api,
  onReload,
}: {
  readonly view: RuntimeSettingsView
  readonly api: RuntimeSettingsApi
  readonly onReload: () => void
}) {
  const [saved, setSaved] = useState<readonly RuntimeSetting[]>([])
  const [edits, setEdits] = useState<OrganisationEdits>({})
  const [saving, setSaving] = useState(false)
  const [notice, setNotice] = useState<string | null>(null)
  const [failure, setFailure] = useState<string | null>(null)
  const settings = organisationSettings(withSaved(view.settings, saved))
  useUnsavedChanges(
    settings !== null &&
      changedFields(settings, trimmed(currentValues(settings, edits))).length >
        0,
  )
  if (settings === null) return null
  const values = currentValues(settings, edits)
  const editable = view.writeAvailable && !saving

  async function save(current: OrganisationSettings) {
    const sent = trimmed(values)
    setSaving(true)
    setNotice(null)
    setFailure(null)
    const outcome = await saveOrganisation(
      (key, value, revision) => api.update(key, value, revision),
      current,
      sent,
    )
    setSaved((earlier) => [...earlier, ...outcome.saved])
    // What was saved is no longer an edit; what was not keeps its draft.
    setEdits((earlier) => {
      const next = { ...earlier }
      for (const { field, key } of organisationFields)
        if (
          outcome.saved.some((item) => item.key === key) ||
          sent[field] === storedValue(current[field])
        )
          delete next[field]
      return next
    })
    setSaving(false)
    if (outcome.failed === null) {
      setNotice('Organisation saved.')
      return
    }
    const { field, error } = outcome.failed
    const { message, reload } = saveFailure(error, current[field])
    const earlier = outcome.saved.map((item) => item.label).join(', ')
    setFailure(
      `${current[field].label}: ${message}${earlier === '' ? '' : ` Saved before it: ${earlier}.`}`,
    )
    if (reload) onReload()
  }

  return (
    <div className="organisation-page__editor">
      <OrganisationForm
        settings={settings}
        values={values}
        edited={edits}
        writable={view.writeAvailable}
        editable={editable}
        saving={saving}
        notice={notice}
        failure={failure}
        onEdit={(field, value) => {
          setNotice(null)
          setEdits((earlier) => ({ ...earlier, [field]: value }))
        }}
        onDiscard={() => {
          setEdits({})
          setFailure(null)
        }}
        onSave={() => void save(settings)}
      />
      <EmployeePreview
        values={previewValues(settings, values)}
        unsaved={changedFields(settings, trimmed(values)).length > 0}
      />
    </div>
  )
}

/** What the page says for a refused save, and whether to read again. */
function saveFailure(
  error: unknown,
  setting: RuntimeSetting,
): { readonly message: string; readonly reload: boolean } {
  const cause = error instanceof ConsoleAPIError ? error.cause : null
  if (cause !== null && cause.kind === 'http-status' && cause.status === 409)
    return {
      message:
        'someone else changed this since you opened the page. Your edit is kept and was not saved. Check the stored value shown below the field, then save again to replace it or discard your edits.',
      reload: true,
    }
  const { message, reload } = runtimeSettingSaveMessage(error, setting)
  return { message, reload }
}

export function OrganisationForm({
  settings,
  values,
  edited,
  writable,
  editable,
  saving,
  notice,
  failure,
  onEdit,
  onDiscard,
  onSave,
}: {
  readonly settings: OrganisationSettings
  readonly values: OrganisationValues
  readonly edited: OrganisationEdits
  readonly writable: boolean
  readonly editable: boolean
  readonly saving: boolean
  readonly notice: string | null
  readonly failure: string | null
  readonly onEdit: (field: OrganisationField, value: string) => void
  readonly onDiscard: () => void
  readonly onSave: () => void
}) {
  const clean = trimmed(values)
  const errors = fieldErrors(settings, clean)
  const changed = changedFields(settings, clean)
  const valid = changed.every((field) => errors[field] === undefined)
  return (
    <Panel>
      <form
        className="flex flex-col gap-4"
        aria-labelledby="organisation-form"
        noValidate
        onSubmit={(event) => {
          event.preventDefault()
          if (editable && valid && changed.length > 0) onSave()
        }}
      >
        <h2 id="organisation-form" className="font-semibold">
          Name and support contact
        </h2>
        {writable ? null : (
          <p data-testid="organisation-readonly">
            This account can read these settings but not change them.
          </p>
        )}
        {organisationFields.map(({ field }) => {
          const setting = settings[field]
          const stored = storedValue(setting)
          return (
            <Field
              key={field}
              id={`organisation-${field}`}
              label={setting.label}
              hint={
                edited[field] !== undefined && clean[field] !== stored
                  ? `${setting.description} Stored now: ${stored === '' ? 'not set' : stored}.`
                  : setting.description
              }
              error={errors[field]}
            >
              <input
                type={
                  field === 'supportEmail'
                    ? 'email'
                    : field === 'supportPhone'
                      ? 'tel'
                      : field === 'supportLink' || field === 'privacyPolicyLink'
                        ? 'url'
                        : 'text'
                }
                autoComplete="off"
                value={values[field]}
                disabled={!editable}
                onChange={(event) => onEdit(field, event.currentTarget.value)}
              />
            </Field>
          )
        })}
        {failure === null ? null : <p role="alert">{failure}</p>}
        {notice === null ? null : (
          <p role="status" data-testid="organisation-notice">
            {notice}
          </p>
        )}
        {writable ? (
          <div className="flex gap-2">
            <Button
              type="submit"
              loading={saving}
              disabled={!editable || !valid || changed.length === 0}
            >
              Save organisation
            </Button>
            <Button
              variant="ghost"
              disabled={!editable || Object.keys(edited).length === 0}
              onClick={onDiscard}
            >
              Discard edits
            </Button>
          </div>
        ) : null}
      </form>
    </Panel>
  )
}

/** Where employees see the organisation, as the values on the form would show. */
export function EmployeePreview({
  values,
  unsaved,
}: {
  readonly values: OrganisationValues
  readonly unsaved: boolean
}) {
  const lines = contactLines(values)
  return (
    <Panel>
      <div className="flex flex-col gap-3">
        <h2 className="font-semibold">What employees see</h2>
        <p>
          {unsaved
            ? 'This preview includes edits that are not saved yet.'
            : 'This is what employees see now.'}
        </p>
        <h3 className="font-semibold">
          At the foot of email BrewMDM sends people
        </h3>
        <div data-testid="organisation-mail-preview">
          {lines.length === 0 ? (
            <p>BrewMDM&apos;s own footer, with no organisation or contact.</p>
          ) : (
            lines.map((line) => <p key={line}>{line}</p>)
          )}
        </div>
        <h3 className="font-semibold">On the Mac enrolment page</h3>
        <p>
          After signing in, employees see the saved organisation name, help desk
          name, support email, phone and link. Fields you leave blank are not
          shown.
        </p>
        <h3 className="font-semibold">On a device</h3>
        <FactList
          label="Device preview"
          items={[
            {
              label: 'Organisation in a newly issued enrolment profile',
              value:
                values.displayName === '' ? 'Left out' : values.displayName,
            },
            {
              label:
                'Support email of a new Automated Device Enrolment profile',
              value:
                values.supportEmail === '' ? 'Left out' : values.supportEmail,
            },
            {
              label:
                'Support phone of a new Automated Device Enrolment profile',
              value:
                values.supportPhone === '' ? 'Left out' : values.supportPhone,
            },
          ]}
        />
        <p>
          An Automated Device Enrolment profile that states its own support
          email or phone keeps it, and a published profile is never changed.
          Apple&apos;s profiles have no field for the help desk name or the
          support link, so they are left out there.
        </p>
      </div>
    </Panel>
  )
}
