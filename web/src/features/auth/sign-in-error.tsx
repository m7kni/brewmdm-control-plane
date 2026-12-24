import { Panel } from '../../components'

export const signInErrorPath = '/sign-in/error'

export function SignInError() {
  return (
    <main className="sign-in-error">
      <Panel>
        <h1>Could not sign in</h1>
        <p>
          Return to sign-in and try again. If you still cannot sign in, contact
          your administrator.
        </p>
        <a href="/">Return to sign-in</a>
      </Panel>
    </main>
  )
}
