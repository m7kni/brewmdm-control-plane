package mdmcommandsuite

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/auth"
)

const activationLockWindowBody = `{"reasonCode":"device_recovery"}`

// windowReveal sends a reveal carrying only a reason, through the same
// response boundary the router installs, and reports whether the refusal was
// one a step-up in place can answer.
func (f activationLockFixture) windowReveal(t *testing.T, body string) (*httptest.ResponseRecorder, bool) {
	t.Helper()
	request := ownerLogRequestWithCredentials(http.MethodPost, "/api/v1/mdm/enrolments/"+activationLockEnrolment+revealPath, bytes.NewBufferString(body), f.token, f.csrf)
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Origin", ownerEnrollmentTestOrigin)
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	request.Header.Set("Sec-Fetch-Mode", "cors")
	request = request.WithContext(auth.WithStepUpSignal(request.Context()))
	response := httptest.NewRecorder()
	f.router.ServeHTTP(response, request)
	return response, auth.StepUpRequired(request.Context())
}

func (f activationLockFixture) scalar(t *testing.T, query string, args ...any) int {
	t.Helper()
	var n int
	if err := f.h.MigrationPool().QueryRow(context.Background(), query, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// The Activation Lock bypass-code reveal runs on the shared step-up window
// (#1664): with a step-up proof inside the window an Owner or Admin reveals
// and the audit row says so; an aged proof is
// refused as step-up-required with no effect, and the same request succeeds
// after the step-up.
func TestMDMActivationLockRevealOnTheSharedStepUpWindow(t *testing.T) {
	t.Parallel()
	for _, role := range []string{"owner", "admin"} {
		t.Run(role, func(t *testing.T) {
			f := newActivationLockFixture(t, role, true)
			for attempt := 1; attempt <= 2; attempt++ {
				response, marked := f.windowReveal(t, activationLockWindowBody)
				if response.Code != http.StatusOK || marked || !strings.Contains(response.Body.String(), activationLockSentinel) || response.Header().Get("Cache-Control") != "no-store" {
					t.Fatalf("window reveal %d = %d marked=%t cache=%q %s", attempt, response.Code, marked, response.Header().Get("Cache-Control"), response.Body)
				}
			}
			if n := f.scalar(t, `SELECT count(*) FROM audit_events WHERE event_type='mdm.activation-lock.bypass-code-revealed' AND actor_user_id=$1 AND subject_id=$2 AND data->>'reasonCode'='device_recovery' AND data->>'stepUp'='step-up-window'`, f.user, activationLockEnrolment); n != 2 || f.reveals(t) != 2 {
				t.Fatalf("window reveal audits = %d of %d, want 2 recording the window", n, f.reveals(t))
			}

			f.exec(t, `UPDATE sessions SET fresh_at=clock_timestamp()-interval '1 hour' WHERE user_id=$1`, f.user)
			response, marked := f.windowReveal(t, activationLockWindowBody)
			if response.Code != http.StatusForbidden || !marked || strings.Contains(response.Body.String(), activationLockSentinel) || f.reveals(t) != 2 {
				t.Fatalf("aged-proof reveal = %d marked=%t audits=%d %s", response.Code, marked, f.reveals(t), response.Body)
			}
			f.exec(t, `UPDATE sessions SET fresh_at=clock_timestamp() WHERE user_id=$1`, f.user)
			if response, marked = f.windowReveal(t, activationLockWindowBody); response.Code != http.StatusOK || marked || f.reveals(t) != 3 {
				t.Fatalf("reveal after the step-up = %d marked=%t audits=%d", response.Code, marked, f.reveals(t))
			}
		})
	}
}

// Half a ceremony is a malformed request, never a window reveal, even while
// the window is open; so is a reason outside the closed vocabulary.
func TestMDMActivationLockWindowRevealRefusesAPartialCeremony(t *testing.T) {
	t.Parallel()
	f := newActivationLockFixture(t, "admin", true)
	for _, body := range []string{
		`{}`,
		`{"reasonCode":"because I said so"}`,
		`{"reasonCode":"other","challengeId":"77777777-7777-4777-8777-777777777777"}`,
		`{"reasonCode":"other","response":{}}`,
		`{"reasonCode":"other","note":"x"}`,
	} {
		if response, _ := f.windowReveal(t, body); response.Code != http.StatusBadRequest || strings.Contains(response.Body.String(), activationLockSentinel) {
			t.Fatalf("malformed window reveal %s = %d %s", body, response.Code, response.Body)
		}
	}
	if n := f.reveals(t); n != 0 {
		t.Fatalf("malformed window reveals audited %d", n)
	}
}

// The window keeps the provider's proof and the capability. None of those
// refusals offers a step-up, which could not cure it.
func TestMDMActivationLockWindowRevealKeepsItsRefusals(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct {
		role, mutate string
		want         int
		code         string
	}{
		"unproved session":    {"owner", `UPDATE sessions SET oidc_identity_id=NULL WHERE user_id=$1`, http.StatusUnauthorized, "unauthorized"},
		"operator":            {"operator", "", http.StatusForbidden, "forbidden"},
		"auditor":             {"auditor", "", http.StatusForbidden, "forbidden"},
		"ended identity":      {"admin", `UPDATE oidc_identities SET state='disabled',disabled_at=clock_timestamp() WHERE user_id=$1`, http.StatusUnauthorized, "unauthorized"},
		"disabled connection": {"admin", `UPDATE oidc_connections SET state='disabled',disabled_at=clock_timestamp() WHERE id=(SELECT connection_id FROM oidc_identities WHERE user_id=$1)`, http.StatusUnauthorized, "unauthorized"},
	} {
		t.Run(name, func(t *testing.T) {
			f := newActivationLockFixture(t, test.role, true)
			if test.mutate != "" {
				f.exec(t, test.mutate, f.user)
			}
			response, marked := f.windowReveal(t, activationLockWindowBody)
			if response.Code != test.want || marked || !strings.Contains(response.Body.String(), `"error":"`+test.code+`"`) || strings.Contains(response.Body.String(), activationLockSentinel) || f.reveals(t) != 0 {
				t.Fatalf("window reveal = %d marked=%t audits=%d %s", response.Code, marked, f.reveals(t), response.Body)
			}
		})
	}
}

// An unknown enrolment and a device with no escrowed code are refused on the
// window alike.
func TestMDMActivationLockWindowRevealWithoutACode(t *testing.T) {
	t.Parallel()
	f := newActivationLockFixture(t, "admin", false)
	if response, marked := f.windowReveal(t, activationLockWindowBody); response.Code != http.StatusConflict || marked || f.reveals(t) != 0 {
		t.Fatalf("window reveal without a code = %d marked=%t audits=%d %s", response.Code, marked, f.reveals(t), response.Body)
	}
}
