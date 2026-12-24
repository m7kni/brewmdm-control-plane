// Imported first by main.tsx, before any module that captures fetch when it
// is evaluated (an API client created at module scope keeps the fetch it saw
// then), so every console request goes through the in-place step-up (issue 1550).
// The identity provider's return page is not the console and mounts no
// prompt, so its fetch is left unwrapped and a refusal there fails visibly.
import { stepUpCompletePath } from './identity-provider-step-up'
import { installStepUpFetch } from './step-up'

// Discard leftovers from the retired same-window fallback on either page.
// Never read them; the callback only reports the current popup outcome.
try {
  window.sessionStorage.removeItem('brewmdm.step-up.pending')
  window.sessionStorage.removeItem('brewmdm.step-up.notice')
} catch {
  // Both documents must still start when storage is refused.
}

if (window.location.pathname !== stepUpCompletePath) installStepUpFetch()
