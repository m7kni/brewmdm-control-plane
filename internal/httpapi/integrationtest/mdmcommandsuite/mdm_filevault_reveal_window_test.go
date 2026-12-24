package mdmcommandsuite

import (
	"net/http"
	"strings"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/auth"
)

// The FileVault reveal runs on the shared step-up window (#1550 AC7,
// elevated mode): with a step-up proof inside the window an Owner or Admin
// reveals, and further reveals in the window do not ask again; an aged proof is refused as step-up-required with no effect, so
// the console confirms in place and retries. Every reveal is still audited.
func TestFileVaultRevealOnTheSharedStepUpWindow(t *testing.T) {
	t.Parallel()
	for _, role := range []string{"owner", "admin"} {
		t.Run(role, func(t *testing.T) {
			f := newFVRevealFixture(t, role)
			const body = `{"reasonCode":"device_recovery"}`
			reveal := func() *http.Request {
				request := fvRevealRequest(f.token, f.csrf, fvRevealDevice, "reveal", body)
				return request.WithContext(auth.WithStepUpSignal(request.Context()))
			}
			for attempt := 1; attempt <= 2; attempt++ {
				request := reveal()
				response := f.serve(request)
				requireRevealedSentinel(t, response, fvRevealDevice)
				if auth.StepUpRequired(request.Context()) {
					t.Fatalf("reveal %d inside the window was marked step-up-required", attempt)
				}
				if n := f.reveals(t); n != attempt {
					t.Fatalf("after reveal %d audits = %d", attempt, n)
				}
			}

			f.exec(t, `UPDATE sessions SET fresh_at=clock_timestamp()-interval '1 hour' WHERE id=$1`, f.session)
			opened := f.opens.Load()
			request := reveal()
			response := f.serve(request)
			requireGenericRefusal(t, "aged-proof reveal", response)
			if !auth.StepUpRequired(request.Context()) {
				t.Fatal("aged-proof reveal was not marked step-up-required")
			}
			if n := f.reveals(t); n != 2 || f.opens.Load() != opened {
				t.Fatalf("aged-proof reveal audited %d reveals, opened custody %d more times", n, f.opens.Load()-opened)
			}
			f.exec(t, `UPDATE sessions SET fresh_at=clock_timestamp() WHERE id=$1`, f.session)
			request = reveal()
			requireRevealedSentinel(t, f.serve(request), fvRevealDevice)
			if n := f.reveals(t); n != 3 {
				t.Fatalf("reveal after the step-up audits = %d", n)
			}
		})
	}
}

// The window keeps the provider's proof and the capability: a session no
// provider proved and an operator are refused unmarked, so no prompt is
// offered for a reveal a step-up cannot authorise.
func TestFileVaultWindowRevealKeepsTheProofAndCapability(t *testing.T) {
	t.Parallel()
	for role, proved := range map[string]bool{"owner": false, "operator": true} {
		t.Run(role, func(t *testing.T) {
			f := newFVRevealFixture(t, role)
			if !proved {
				unproveSessions(t, f.h, f.user.String())
			}
			request := fvRevealRequest(f.token, f.csrf, fvRevealDevice, "reveal", `{"reasonCode":"device_recovery"}`)
			request = request.WithContext(auth.WithStepUpSignal(request.Context()))
			response := f.serve(request)
			if response.Code != http.StatusForbidden || strings.Contains(response.Body.String(), fvRevealSentinel) || auth.StepUpRequired(request.Context()) {
				t.Fatalf("%s window reveal = %d marked=%t %s", role, response.Code, auth.StepUpRequired(request.Context()), response.Body)
			}
			if n := f.reveals(t); n != 0 {
				t.Fatalf("refused window reveal audited %d", n)
			}
		})
	}
}

// An identity that ended is refused on the window with no reveal, and custody
// is never opened.
func TestFileVaultWindowRevealRefusesAnEndedIdentity(t *testing.T) {
	t.Parallel()
	f := newFVRevealFixture(t, "admin")
	f.exec(t, `UPDATE oidc_identities SET state='disabled',disabled_at=clock_timestamp() WHERE user_id=$1`, f.user)
	requireGenericRefusal(t, "ended identity window reveal", f.post(t, fvRevealDevice, "reveal", `{"reasonCode":"device_recovery"}`))
	if n := f.reveals(t); n != 0 || f.opens.Load() != 0 {
		t.Fatalf("ended identity window reveal audited %d, opened custody %d times", n, f.opens.Load())
	}
}
