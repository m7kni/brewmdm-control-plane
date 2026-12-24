import { useCallback, useEffect, useState } from 'react'

import profileLimits from '../../../../internal/mdm/enrolmentlife/profile-limits.v1.json' with { type: 'json' }

import { actionClassName } from '../../components/action-class-name'
import { Badge } from '../../components/badge'
import { Button } from '../../components/button'
import { IdentifierCopy } from '../../components/identifier-copy'
import { Panel } from '../../components/panel'
import { Spinner } from '../../components/spinner'
import { downloadBlob } from '../../lib/download'
import {
  agentPackageName,
  agentPackagePath,
  agentSetupName,
  enrolPagePath,
  enrolSignInPath,
  enrolmentOutcomeMessage,
  issueEnrolmentDownload,
  parseEnrolmentOutcome,
  profileName,
  readEnrolmentPage,
  signOutOfEnrolment,
  type EnrolmentDownload,
  type EnrolmentOrganisation,
  type EnrolmentPage,
} from '../../lib/user-enrolment'
import { pollWhileVisible } from './status-poll'
import './enrol.css'

const profileMinutes = profileLimits.profileLifetimeSeconds / 60

/**
 * The public enrolment page. A person signs in with the instance identity
 * provider, then takes one enrolment profile and one agent setup for their Mac.
 * Both belong to them, so the page shows no console and needs no console role.
 */
export function EnrolPage() {
  const [notice, setNotice] = useState(() =>
    enrolmentOutcomeMessage(
      parseEnrolmentOutcome(
        new URLSearchParams(window.location.search).get('result'),
      ),
    ),
  )
  const [page, setPage] = useState<EnrolmentPage | null>(null)
  const [unavailable, setUnavailable] = useState(false)
  const [busy, setBusy] = useState(false)

  const load = useCallback(async () => {
    try {
      setPage(await readEnrolmentPage())
      setUnavailable(false)
    } catch {
      setPage(null)
      setUnavailable(true)
    }
  }, [])

  useEffect(() => {
    if (window.location.search !== '')
      window.history.replaceState(null, '', enrolPagePath)
    let current = true
    readEnrolmentPage().then(
      (read) => current && setPage(read),
      () => current && setUnavailable(true),
    )
    return () => {
      current = false
    }
  }, [])

  // Only a downloaded profile that the server has neither confirmed nor
  // expired can change without the person doing anything on this page.
  const pending =
    page !== null &&
    page.signedIn &&
    page.profile.issued &&
    page.profileEnrolled !== true &&
    page.profileExpired !== true

  useEffect(() => {
    if (!pending || busy) return
    let current = true
    const stop = pollWhileVisible(async () => {
      const read = await readEnrolmentPage()
      if (!current) return
      setPage(read)
      if (!read.signedIn) setNotice(downloadFailure['signed-out'])
    })
    return () => {
      current = false
      stop()
    }
  }, [pending, busy])

  const download = async (kind: EnrolmentDownload, filename: string) => {
    setBusy(true)
    setNotice(null)
    const result = await issueEnrolmentDownload(kind)
    if (result.status === 'issued') downloadBlob(result.body, filename)
    else setNotice(downloadFailure[result.status])
    await load()
    setBusy(false)
  }

  const checkStatus = async () => {
    setBusy(true)
    await load()
    setBusy(false)
  }

  const signOut = async () => {
    setBusy(true)
    setNotice(
      (await signOutOfEnrolment()) ? null : 'Sign-out did not complete.',
    )
    await load()
    setBusy(false)
  }

  const organisation = page?.signedIn ? page.organisation : null
  const name = organisation?.displayName
  return (
    <main className="enrol-page">
      <Panel>
        <section aria-labelledby="enrol-title" className="enrol-page__body">
          <h1 id="enrol-title">
            {name === undefined
              ? 'Enrol your Mac'
              : `Enrol your Mac with ${name}`}
          </h1>
          {notice === null ? null : <p role="status">{notice}</p>}
          {unavailable ? (
            <>
              <p role="alert">This page is unavailable. Try again shortly.</p>
              <Button onClick={() => void load()}>Try again</Button>
            </>
          ) : page === null ? (
            <p role="status">Loading…</p>
          ) : !page.open ? (
            <p>Your organisation does not enrol Macs on this page.</p>
          ) : page.signedIn ? (
            <SignedIn
              page={page}
              busy={busy}
              onDownload={(kind, filename) => void download(kind, filename)}
              onCheckStatus={() => void checkStatus()}
              onSignOut={() => void signOut()}
            />
          ) : (
            <>
              <p>
                Sign in with your work account on the Mac you want to enrol.
                Your sign-in is recorded with the enrolment.
              </p>
              <p>
                <a
                  className={actionClassName()}
                  data-slot="button"
                  href={enrolSignInPath}
                >
                  Sign in
                </a>
              </p>
            </>
          )}
          {organisation === null ? null : (
            <Support organisation={organisation} />
          )}
        </section>
      </Panel>
    </main>
  )
}

const downloadFailure = {
  'signed-out': 'Your sign-in has ended. Sign in again.',
  refused:
    'Your account cannot enrol a Mac here. Contact your support team if you think it should.',
  'already-issued':
    'This sign-in has already been used for that download. Sign out and sign in again for a new one.',
  failed: 'The download did not complete. Try again.',
} as const

export function SignedIn({
  page,
  busy,
  onDownload,
  onCheckStatus,
  onSignOut,
}: {
  readonly page: EnrolmentPage
  readonly busy: boolean
  readonly onDownload: (kind: EnrolmentDownload, filename: string) => void
  readonly onCheckStatus: () => void
  readonly onSignOut: () => void
}) {
  const profileStep = page.profile.offered || page.profile.issued
  const steps = Number(profileStep) + Number(page.agent.offered)
  const stepTitle = (step: number, title: string) =>
    steps > 1 ? `Step ${step} of ${steps}: ${title}` : title
  return (
    <>
      {profileStep ? (
        <section className="enrol-page__step">
          <h2>{stepTitle(1, 'Manage this Mac')}</h2>
          {page.profile.offered && !page.profileExpired ? (
            <>
              <ol>
                <li>Download the enrolment profile.</li>
                <li>
                  {`Open it, then install it from System Settings, General, Device Management. It expires ${profileMinutes} minutes after you download it.`}
                </li>
              </ol>
              <Button
                disabled={busy || page.profile.issued}
                onClick={() => onDownload('profile', profileName)}
              >
                Download enrolment profile
              </Button>
            </>
          ) : null}
          {page.profileExpired ? (
            <>
              <p>
                <Badge tone="warn">Expired</Badge>
              </p>
              <p role="status">
                Your enrolment profile expired before this Mac could use it.
                Sign out and sign in again to download a fresh profile.
              </p>
            </>
          ) : page.profileEnrolled ? (
            <>
              <p>
                <Badge tone="success">Confirmed</Badge>
              </p>
              <p role="status">Mac enrolment confirmed.</p>
            </>
          ) : page.profile.issued ? (
            <>
              <Spinner size="sm" label="Waiting for this Mac" />
              <p role="status">Mac enrolment is not yet confirmed.</p>
              <p>
                Install the profile on this Mac. This page checks every few
                seconds while it is open.
              </p>
              <Button
                variant="secondary"
                disabled={busy}
                onClick={onCheckStatus}
              >
                Check enrolment status
              </Button>
            </>
          ) : null}
        </section>
      ) : null}
      {page.agent.offered ? (
        <section className="enrol-page__step">
          <h2>{stepTitle(steps, 'Install the agent')}</h2>
          <ol>
            <li>
              <a href={agentPackagePath} download={agentPackageName}>
                Download the agent package
              </a>
              {page.agentVersion === null
                ? null
                : ` (version ${page.agentVersion})`}
              .
            </li>
            <li>Download the setup file. It works once, on this Mac.</li>
            <li>
              Run this in Terminal and enter your Mac password:
              <span className="enrol-page__command">
                <IdentifierCopy
                  value={`sudo /bin/sh ~/Downloads/${agentSetupName}`}
                  label="command"
                />
              </span>
            </li>
          </ol>
          <Button
            disabled={busy || page.agent.issued}
            onClick={() => onDownload('agent-setup', agentSetupName)}
          >
            Download setup file
          </Button>
          {page.agent.issued ? (
            <p>
              <Badge tone="success">Downloaded</Badge> You have downloaded the
              setup file for this sign-in.
            </p>
          ) : null}
        </section>
      ) : null}
      {page.agentAdministratorDelivery ? (
        <>
          <h2>Agent delivery</h2>
          {page.profileEnrolled ? (
            <p>
              Contact your administrator for the agent package and enrolment
              instructions.
            </p>
          ) : page.profile.offered || page.profile.issued ? (
            <p>
              Finish enrolling this Mac first. Your administrator can help with
              agent setup once Mac enrolment is confirmed.
            </p>
          ) : (
            <p>
              No enrolment profile is available on this page. Contact your
              administrator for help enrolling this Mac.
            </p>
          )}
          <p>This page does not provide the agent package or setup file.</p>
        </>
      ) : !page.profile.offered &&
        !page.profile.issued &&
        !page.agent.offered ? (
        <p>There is nothing to download yet. Contact your support team.</p>
      ) : null}
      <p>
        <Button variant="secondary" disabled={busy} onClick={onSignOut}>
          Sign out
        </Button>
      </p>
    </>
  )
}

function Support({
  organisation,
}: {
  readonly organisation: EnrolmentOrganisation
}) {
  const { helpDeskName, supportEmail, supportPhone, supportLink } = organisation
  if (
    [helpDeskName, supportEmail, supportPhone, supportLink].every(
      (value) => value === undefined,
    )
  )
    return null
  return (
    <footer className="enrol-page__support">
      <h2>{helpDeskName ?? 'Support'}</h2>
      {supportEmail === undefined ? null : (
        <p>
          <a href={`mailto:${supportEmail}`}>{supportEmail}</a>
        </p>
      )}
      {supportPhone === undefined ? null : <p>{supportPhone}</p>}
      {supportLink === undefined ? null : (
        <p>
          <a href={supportLink} rel="noreferrer">
            Help and support
          </a>
        </p>
      )}
    </footer>
  )
}
