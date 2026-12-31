import { useEffect, useState } from 'react'

import { actionClassName } from '../../components/action-class-name'
import { Badge } from '../../components/badge'
import { Button } from '../../components/button'
import { Panel } from '../../components/panel'
import { enrolPagePath, enrolSignInPath } from '../../lib/user-enrolment'
import {
  enrolmentLinkTabStorage,
  rememberEnrolmentLink,
  type EnrolmentLinkVisit,
} from './enrolment-link'
import './enrol.css'

export function EnrolmentLinkPage({
  visit,
}: {
  readonly visit: EnrolmentLinkVisit
}) {
  const { token, outcome } = visit
  const [requested, setRequested] = useState(false)
  useEffect(() => {
    // Strip the bearer and consume any continuation after reading it once at
    // document start. Only a subsequent click stages a new continuation.
    rememberEnrolmentLink(enrolmentLinkTabStorage(), null)
    window.history.replaceState(window.history.state, '', enrolPagePath)
  }, [])

  return (
    <main className="enrol-page">
      <Panel>
        <section
          className="enrol-page__body"
          aria-labelledby="invitation-title"
        >
          <h1 id="invitation-title">Enrol this device</h1>
          {token === null ? (
            <>
              <p>
                <Badge tone="warn">Link unavailable</Badge>
              </p>
              <p role="status">
                This link is no longer available. Open the original link in
                Safari or ask your administrator for a new one.
              </p>
            </>
          ) : outcome === 'sign-in' || outcome === 'refused' ? (
            <>
              <p role="status">
                {outcome === 'refused'
                  ? 'This work account cannot use the link.'
                  : 'Sign in with your work account to use this link.'}
              </p>
              <p>
                <a
                  className={actionClassName()}
                  data-slot="button"
                  href={enrolSignInPath}
                  onClick={() =>
                    rememberEnrolmentLink(
                      enrolmentLinkTabStorage(),
                      token,
                      'sign-in',
                    )
                  }
                >
                  Sign in
                </a>
              </p>
            </>
          ) : (
            <>
              {outcome === 'unavailable' ? (
                <p role="alert">
                  The profile could not be downloaded. Try again or contact your
                  administrator.
                </p>
              ) : null}
              <ol>
                <li>
                  Open this link in Safari on the device you want to enrol.
                </li>
                <li>Download the enrolment profile.</li>
                <li>Install it promptly from Settings or System Settings.</li>
              </ol>
              <p>
                Installation starts enrolment. Your administrator can check when
                the device reports in.
              </p>
              <form
                method="post"
                action="/api/v1/user-enrolment/link-profile"
                onSubmit={() => {
                  setRequested(true)
                  rememberEnrolmentLink(
                    enrolmentLinkTabStorage(),
                    token,
                    'download',
                  )
                }}
              >
                <input type="hidden" name="token" value={token} />
                <Button type="submit">Download enrolment profile</Button>
              </form>
              {requested ? (
                <p role="status">
                  Download requested. Install the profile from Settings when it
                  finishes.
                </p>
              ) : null}
            </>
          )}
        </section>
      </Panel>
    </main>
  )
}
