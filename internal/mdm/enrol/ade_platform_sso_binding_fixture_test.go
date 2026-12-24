//go:build brewmdm_ade_fixture

package enrol

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/machineinfo"
)

// newPlatformSSOMoveFixture gives the device a real, provable assignment to
// "profile-two" (intent, receipt and readback), then rewrites the synced
// device row to name "profile". The returned move restores "profile-two".
// Both writes go straight to the device row, as a sync that lands between two
// reads would leave it, without recording a contradicting observation, and on
// another pool: the request holds the issuer's only connection while the hook
// fires.
func newPlatformSSOMoveFixture(t *testing.T, verifier *machineinfo.Verifier, raw []byte) (*platformSSOFixture, func()) {
	t.Helper()
	f := newPlatformSSOFixture(t, verifier, raw)
	f.defineAndAssign(t, "profile-two", "Second required profile")
	name := func(profile string) error {
		tag, err := f.h.MigrationPool().Exec(f.ctx, `UPDATE mdm_ade_devices SET document=jsonb_set(document,'{profile_uuid}',to_jsonb($1::text)) WHERE server_id='server' AND serial_number='SERIAL'`, profile)
		if err == nil && tag.RowsAffected() != 1 {
			err = errors.New("fixture device row not found")
		}
		return err
	}
	if err := name("profile"); err != nil {
		t.Fatal(err)
	}
	return f, func() {
		if err := name("profile-two"); err != nil {
			t.Error(err)
		}
	}
}

// The requirement is decided for the assignment it read. A Mac admitted
// while its readback names an unselected profile, and moved to a required
// profile before the issuer reserves, is refused rather than issued under
// the required profile without registering.
func TestADEEnrolFixturePlatformSSOAssignmentMovedToRequiredProfile(t *testing.T) {
	t.Setenv(machineinfo.FixtureClockVariable, "")
	verifier, sign := platformSSOMachineInfo(t)
	capable := sign(platformSSOCapable)
	f, move := newPlatformSSOMoveFixture(t, verifier, capable)
	policy := platformSSOFixturePolicy()
	policy.Profiles = []string{"profile-two"}
	gate, err := NewADEPlatformSSO(f.pool, f.prep, f.v, policy, f.config.ServerURL.Host, &fixturePlatformSSOAuthenticator{})
	if err != nil {
		t.Fatal(err)
	}
	// Push inputs are read after the requirement admits and before Issue.
	f.queries.arm("credential_kind='push-certificate'", move)
	w, signals := f.serve(t, gate, capable)
	if w.Code != http.StatusServiceUnavailable || w.Body.Len() != 0 || f.signCalls != 0 {
		t.Fatalf("moved to a required profile: status=%d content-type=%q sign calls=%d, want a bare 503 before signing", w.Code, w.Header().Get("Content-Type"), f.signCalls)
	}
	signals.RequireRefusals(t, "ade-enrol", "platform-sso/platform-sso-assignment-changed")
	assertNoIssuerRows(t, f.issuerFixture)
	if state, _, _, _ := f.challenge(t); state != "absent" {
		t.Fatalf("challenge state %s", state)
	}
	// The retry is decided afresh, for the profile now assigned: challenged.
	if w, _ = f.serve(t, gate, capable); w.Code != http.StatusForbidden || w.Header().Get("Content-Type") != "application/json" {
		t.Fatalf("retry after the move: status=%d, want the psso.required challenge", w.Code)
	}
}

// A continuation authorises enrolment under the profile it was minted for
// only: when the assignment moves to another required profile before the
// issuer reserves, the enrolment is refused.
func TestADEEnrolFixturePlatformSSOContinuationBoundToIssuedProfile(t *testing.T) {
	t.Setenv(machineinfo.FixtureClockVariable, "")
	verifier, sign := platformSSOMachineInfo(t)
	capable, absent := sign(platformSSOCapable), sign("")
	f, move := newPlatformSSOMoveFixture(t, verifier, capable)
	authenticator := &fixturePlatformSSOAuthenticator{authenticate: true}
	gate, err := NewADEPlatformSSO(f.pool, f.prep, f.v, platformSSOFixturePolicy(), f.config.ServerURL.Host, authenticator)
	if err != nil {
		t.Fatal(err)
	}
	authenticator.gate = gate
	w, _ := f.serve(t, gate, capable)
	if w.Code != http.StatusForbidden {
		t.Fatalf("challenge status=%d", w.Code)
	}
	var body struct {
		Details struct {
			AuthURL string `json:"AuthURL"`
		} `json:"details"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	auth, err := url.Parse(body.Details.AuthURL)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	rec := httptest.NewRecorder()
	gate.AuthenticationStartHandler().ServeHTTP(rec, httptest.NewRequestWithContext(ctx, http.MethodGet, auth.Path, nil))
	callback, err := url.Parse(rec.Header().Get("Location"))
	if rec.Code != http.StatusPermanentRedirect || err != nil || !strings.HasPrefix(callback.String(), "apple-remotemanagement-user-login://authentication-results?") {
		t.Fatalf("authentication: status=%d location=%q", rec.Code, rec.Header().Get("Location"))
	}
	f.queries.arm("credential_kind='push-certificate'", move)
	w, signals := f.serve(t, gate, absent, "Bearer "+callback.Query().Get("access-token"))
	if w.Code != http.StatusServiceUnavailable || w.Body.Len() != 0 || f.signCalls != 0 {
		t.Fatalf("continuation for profile, issued under profile-two: status=%d content-type=%q sign calls=%d, want a bare 503 before signing", w.Code, w.Header().Get("Content-Type"), f.signCalls)
	}
	signals.RequireRefusals(t, "ade-enrol", "platform-sso/platform-sso-assignment-changed")
	assertNoIssuerRows(t, f.issuerFixture)
}
