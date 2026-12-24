import { useId, useState } from 'react'
import { Link } from 'react-router'
import { useCapabilities } from '../../auth/CapabilityContext'
import {
  Button,
  DataErrorState,
  DataLoadingState,
  FactList,
  Field,
} from '../../components'
import { useConsoleQuery } from '../../lib/use-console-query'
import { AccessMessage } from '../access/access-presentation'
import type { RuntimeSettingsApi } from '../runtime-settings/runtime-settings-api'
import { settingHref } from '../runtime-settings/runtime-settings-model'
import {
  approvedFreshMacPins,
  buildPackageDeliveryRequest,
  emptyPackageDeliveryForm,
  freshMacAgentPackageKey,
  freshMacPackageDeliveryRequest,
  freshMacPreparationPackageKey,
  freshMacReleaseChannelKey,
  homebrewDeliveryRequest,
  homebrewInstallerPinKey,
  sequenceStepOf,
  type ApprovedFreshMacPins,
  type FreshMacStep,
  type PackageDeliveryFormValues,
} from './homebrew-sequence-delivery'
import type { PackageDeliveryRequest } from './package-delivery-api'

export interface FreshMacDeliverySelection {
  readonly step: FreshMacStep
  readonly label: string
  readonly request: PackageDeliveryRequest
}

export type FreshMacPinsState =
  | { readonly kind: 'loading' }
  | { readonly kind: 'failed' }
  | { readonly kind: 'stale' }
  | { readonly kind: 'restricted' }
  | { readonly kind: 'ready'; readonly pins: ApprovedFreshMacPins }

const stepLabels: Readonly<Record<FreshMacStep, string>> = {
  preparation: 'Preparation package',
  homebrew: 'Approved Homebrew installer',
  agent: 'BrewMDM agent package',
}

export function FreshMacDeliverySection({
  enrolmentId,
  busy,
  runtimeSettings,
  onReview,
}: {
  readonly enrolmentId: string
  readonly busy: boolean
  readonly runtimeSettings: Pick<RuntimeSettingsApi, 'read'>
  readonly onReview: (selection: FreshMacDeliverySelection) => void
}) {
  const { hasCapability } = useCapabilities()
  if (!hasCapability('governance.read'))
    return (
      <FreshMacDeliveryView
        enrolmentId={enrolmentId}
        busy={busy}
        pinsState={{ kind: 'restricted' }}
        onReview={onReview}
      />
    )
  return (
    <FreshMacDeliveryWithSettings
      enrolmentId={enrolmentId}
      busy={busy}
      runtimeSettings={runtimeSettings}
      onReview={onReview}
    />
  )
}

function FreshMacDeliveryWithSettings({
  enrolmentId,
  busy,
  runtimeSettings,
  onReview,
}: {
  readonly enrolmentId: string
  readonly busy: boolean
  readonly runtimeSettings: Pick<RuntimeSettingsApi, 'read'>
  readonly onReview: (selection: FreshMacDeliverySelection) => void
}) {
  const { state, reload } = useConsoleQuery({
    key: 'fresh-mac-delivery-settings',
    load: (signal) => runtimeSettings.read(signal),
  })
  const pinsState: FreshMacPinsState =
    state.status === 'loading' || (state.status === 'ready' && state.refreshing)
      ? { kind: 'loading' }
      : state.status === 'ready'
        ? { kind: 'ready', pins: approvedFreshMacPins(state.data.settings) }
        : state.status === 'partial'
          ? { kind: 'stale' }
          : { kind: 'failed' }
  return (
    <FreshMacDeliveryView
      enrolmentId={enrolmentId}
      busy={busy}
      pinsState={pinsState}
      onRetry={() => void reload()}
      onReview={onReview}
    />
  )
}

export function FreshMacDeliveryView({
  enrolmentId,
  busy,
  pinsState,
  onRetry,
  onReview,
}: {
  readonly enrolmentId: string
  readonly busy: boolean
  readonly pinsState: FreshMacPinsState
  readonly onRetry?: () => void
  readonly onReview: (selection: FreshMacDeliverySelection) => void
}) {
  const formId = useId()
  const [form, setForm] = useState<PackageDeliveryFormValues>(
    emptyPackageDeliveryForm,
  )
  const [formError, setFormError] = useState('')
  const update =
    (field: keyof PackageDeliveryFormValues) =>
    (event: { readonly target: { readonly value: string } }) => {
      setForm({ ...form, [field]: event.target.value })
      setFormError('')
    }
  const reviewManual = () => {
    const request = buildPackageDeliveryRequest(enrolmentId, form)
    if (typeof request === 'string') {
      setFormError(request)
      return
    }
    const step = sequenceStepOf(request.bundleIdentifier)
    onReview({ step, label: stepLabels[step], request })
  }
  return (
    <section aria-label="Fresh-Mac and BrewMDM agent delivery">
      <h3>Fresh-Mac and BrewMDM agent delivery</h3>
      <p>
        Deliver the BrewMDM preparation package, the approved official Homebrew
        installer and the BrewMDM agent through the declarative agent route. On
        a supervised Mac, Homebrew waits for the preparation package and the
        agent waits for Homebrew; the server verifies every Homebrew delivery
        against{' '}
        <Link to={settingHref(homebrewInstallerPinKey)}>
          Signed packages settings
        </Link>
        .
      </p>
      {pinsState.kind === 'loading' ? (
        <DataLoadingState
          label="Loading approved fresh-Mac packages"
          rows={1}
        />
      ) : pinsState.kind === 'failed' || pinsState.kind === 'stale' ? (
        <DataErrorState
          subject="approved fresh-Mac packages"
          unchanged={
            pinsState.kind === 'stale'
              ? 'Saved package pins may have changed. Reload Settings before reviewing them.'
              : 'Recorded pins are not shown until settings load.'
          }
          action={
            onRetry === undefined ? undefined : (
              <Button variant="secondary" type="button" onClick={onRetry}>
                Retry settings
              </Button>
            )
          }
        />
      ) : pinsState.kind === 'restricted' ? (
        <p>
          Reading saved Settings requires the governance.read capability. Use
          the manual form below to submit an approved package directly.
        </p>
      ) : (
        <RecordedFreshMacPins
          enrolmentId={enrolmentId}
          busy={busy}
          pins={pinsState.pins}
          onReview={onReview}
        />
      )}
      <details>
        <summary>
          Manual: deliver a preparation, Homebrew or agent package
        </summary>
        <form
          aria-label="Deliver a preparation, Homebrew or agent package"
          onSubmit={(event) => {
            event.preventDefault()
            reviewManual()
          }}
        >
          <Field
            id={`${formId}-url`}
            label="Package URL"
            hint="HTTPS only. For Homebrew, use the official GitHub release download URL for the approved version."
          >
            <input
              value={form.packageUrl}
              onChange={update('packageUrl')}
              inputMode="url"
              autoComplete="off"
            />
          </Field>
          <Field id={`${formId}-sha`} label="Package SHA-256">
            <input
              value={form.sha256}
              onChange={update('sha256')}
              autoComplete="off"
              spellCheck={false}
            />
          </Field>
          <Field id={`${formId}-size`} label="Package size in bytes">
            <input
              value={form.size}
              onChange={update('size')}
              inputMode="numeric"
              autoComplete="off"
            />
          </Field>
          <Field
            id={`${formId}-chunk-size`}
            label="Chunk size in bytes"
            hint="For Homebrew, set equal to the package size so the Mac checks the whole-file digest."
          >
            <input
              value={form.chunkSize}
              onChange={update('chunkSize')}
              inputMode="numeric"
              autoComplete="off"
            />
          </Field>
          <Field
            id={`${formId}-chunks`}
            label="Chunk SHA-256 hashes (one per line)"
          >
            <textarea
              value={form.chunkSHA256s}
              onChange={update('chunkSHA256s')}
              rows={2}
              spellCheck={false}
            />
          </Field>
          <Field
            id={`${formId}-bundle`}
            label="Package identifier"
            hint="Use a .homebrew-preparation identifier, sh.brew.homebrew, or the BrewMDM agent identifier."
          >
            <input
              value={form.bundleIdentifier}
              onChange={update('bundleIdentifier')}
              autoComplete="off"
              spellCheck={false}
            />
          </Field>
          <Field id={`${formId}-version`} label="Expected version">
            <input
              value={form.expectedVersion}
              onChange={update('expectedVersion')}
              autoComplete="off"
              spellCheck={false}
            />
          </Field>
          {formError === '' ? null : (
            <AccessMessage failed>{formError}</AccessMessage>
          )}
          <Button type="submit" disabled={busy}>
            Review agent-route delivery
          </Button>
        </form>
      </details>
    </section>
  )
}

function RecordedFreshMacPins({
  enrolmentId,
  busy,
  pins,
  onReview,
}: {
  readonly enrolmentId: string
  readonly busy: boolean
  readonly pins: ApprovedFreshMacPins
  readonly onReview: (selection: FreshMacDeliverySelection) => void
}) {
  const { preparation, homebrew, agent, channel } = pins
  return (
    <>
      <p>
        <Link to={settingHref(freshMacReleaseChannelKey)}>
          Fresh-Mac release channel
        </Link>
        {channel === null ? ': not reported.' : `: ${channel}.`}{' '}
        {homebrew === null
          ? 'Automatic delivery waits for Homebrew approval.'
          : 'Eligible supervised Macs receive the sequence automatically at enrolment when the selected release has both signed packages.'}
      </p>
      <div>
        {preparation === null ? (
          <p>
            No saved preparation pin for manual delivery.{' '}
            <Link to={settingHref(freshMacPreparationPackageKey)}>
              Set the fresh-Mac preparation package in Settings
            </Link>
            .
          </p>
        ) : (
          <div>
            <FactList
              label="Approved preparation package"
              items={[
                {
                  label: 'Package identifier',
                  value: preparation.bundleIdentifier,
                },
                { label: 'Version', value: preparation.expectedVersion },
                { label: 'SHA-256', value: preparation.sha256 },
                { label: 'Size', value: `${preparation.size} bytes` },
              ]}
            />
            <Button
              type="button"
              variant="secondary"
              disabled={busy}
              onClick={() =>
                onReview({
                  step: 'preparation',
                  label: stepLabels.preparation,
                  request: freshMacPackageDeliveryRequest(
                    enrolmentId,
                    preparation,
                  ),
                })
              }
            >
              Review preparation delivery
            </Button>
          </div>
        )}
        {homebrew === null ? (
          <p>
            No Homebrew installer release is approved yet.{' '}
            <Link to={settingHref(homebrewInstallerPinKey)}>
              Approve a Homebrew release in Settings
            </Link>
            .
          </p>
        ) : (
          <div>
            <FactList
              label="Approved Homebrew installer"
              items={[
                { label: 'Version', value: homebrew.version },
                { label: 'Official download URL', value: homebrew.url },
                { label: 'SHA-256', value: homebrew.sha256 },
                { label: 'Size', value: `${homebrew.size} bytes` },
              ]}
            />
            <Button
              type="button"
              variant="secondary"
              disabled={busy}
              onClick={() =>
                onReview({
                  step: 'homebrew',
                  label: stepLabels.homebrew,
                  request: homebrewDeliveryRequest(enrolmentId, homebrew),
                })
              }
            >
              Review Homebrew delivery
            </Button>
          </div>
        )}
        {agent === null ? (
          <p>
            No saved agent pin for manual delivery.{' '}
            <Link to={settingHref(freshMacAgentPackageKey)}>
              Set the fresh-Mac agent package in Settings
            </Link>
            .
          </p>
        ) : (
          <div>
            <FactList
              label="Approved BrewMDM agent package"
              items={[
                { label: 'Package identifier', value: agent.bundleIdentifier },
                { label: 'Version', value: agent.expectedVersion },
                { label: 'SHA-256', value: agent.sha256 },
                { label: 'Size', value: `${agent.size} bytes` },
              ]}
            />
            <Button
              type="button"
              variant="secondary"
              disabled={busy}
              onClick={() =>
                onReview({
                  step: 'agent',
                  label: stepLabels.agent,
                  request: freshMacPackageDeliveryRequest(enrolmentId, agent),
                })
              }
            >
              Review agent delivery
            </Button>
          </div>
        )}
      </div>
    </>
  )
}
