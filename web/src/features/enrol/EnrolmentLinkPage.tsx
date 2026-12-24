import { useEffect } from 'react'

import { actionClassName } from '../../components/action-class-name'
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
            <p>
              This link is no longer available. Open the original link in Safari
              or ask your administrator for a new one.
            </p>
          ) : outcome === 'sign-in' || outcome === 'refused' ? (
            <>
              <p>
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
              <p>
                Open this link in Safari on the device you want to enrol.
                Download the profile, then install it promptly from Settings or
                System Settings.
              </p>
              <form
                method="post"
                action="/api/v1/user-enrolment/link-profile"
                onSubmit={() =>
                  rememberEnrolmentLink(
                    enrolmentLinkTabStorage(),
                    token,
                    'download',
                  )
                }
              >
                <input type="hidden" name="token" value={token} />
                <Button type="submit">Download enrolment profile</Button>
              </form>
            </>
          )}
        </section>
      </Panel>
    </main>
  )
}
