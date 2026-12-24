// Must stay the first import: see install-step-up.ts.
import './lib/install-step-up'
import { StrictMode, type ReactNode } from 'react'
import { createRoot } from 'react-dom/client'
import { ConsoleApplication } from './app/ConsoleApplication'
import { ConsoleErrorBoundary } from './components/console-error-boundary'
import { SignInError, signInErrorPath } from './features/auth/sign-in-error'
import { StepUpComplete } from './features/auth/step-up-complete'
import { StepUpPrompt } from './features/auth/step-up-prompt'
import { useAppearancePreference } from './lib/appearance'
import { stepUpCompletePath } from './lib/identity-provider-step-up'
import { signInReturnStorage, takeSignInReturn } from './lib/sign-in-return'
import { isConsolePath } from './organisation-sign-in'
import './style.css'

function StandaloneAppearance({ children }: { children: ReactNode }) {
  useAppearancePreference()
  return children
}

const root = document.getElementById('root')

if (root === null) {
  throw new Error('missing application root')
}

// Provider returns that do not enter the console stay outside its session shell.
const signInRefused = window.location.pathname === signInErrorPath
if (signInRefused) {
  window.history.replaceState(window.history.state, '', signInErrorPath)
  // A refused attempt must not leave a destination for a later session.
  takeSignInReturn(signInReturnStorage(), isConsolePath)
  document.title = 'Could not sign in - BrewMDM'
}
createRoot(root).render(
  <StrictMode>
    <ConsoleErrorBoundary>
      {signInRefused ? (
        <StandaloneAppearance>
          <SignInError />
        </StandaloneAppearance>
      ) : window.location.pathname === stepUpCompletePath ? (
        <StepUpComplete />
      ) : (
        <>
          <ConsoleApplication />
          <StepUpPrompt />
        </>
      )}
    </ConsoleErrorBoundary>
  </StrictMode>,
)
