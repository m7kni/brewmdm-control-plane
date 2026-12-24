//go:build brewmdm_ade_fixture

package enrol

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/machineinfo"
)

// platformSSOContinuationFor runs the challenge and the authentication for
// the fixture device and returns its Bearer Authorization value.
func platformSSOContinuationFor(t *testing.T, f *platformSSOFixture, gate *ADEPlatformSSO, authenticator *fixturePlatformSSOAuthenticator, capable []byte) string {
	t.Helper()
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
	authenticator.authenticate = true
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	rec := httptest.NewRecorder()
	gate.AuthenticationStartHandler().ServeHTTP(rec, httptest.NewRequestWithContext(ctx, http.MethodGet, auth.Path, nil))
	callback, err := url.Parse(rec.Header().Get("Location"))
	if rec.Code != http.StatusPermanentRedirect || err != nil || callback.Query().Get("access-token") == "" {
		t.Fatalf("authentication: status=%d location=%q", rec.Code, rec.Header().Get("Location"))
	}
	if state, _, _, _ := f.challenge(t); state != "authenticated" {
		t.Fatalf("after authentication state=%s", state)
	}
	return "Bearer " + callback.Query().Get("access-token")
}

func newPlatformSSOGate(t *testing.T, f *platformSSOFixture) (*ADEPlatformSSO, *fixturePlatformSSOAuthenticator) {
	t.Helper()
	authenticator := &fixturePlatformSSOAuthenticator{}
	gate, err := NewADEPlatformSSO(f.pool, f.prep, f.v, platformSSOFixturePolicy(), f.config.ServerURL.Host, authenticator)
	if err != nil {
		t.Fatal(err)
	}
	authenticator.gate = gate
	return gate, authenticator
}

// A continuation that admits the request is not spent until the issuance
// commits. A failure after push preparation and the bridge reservation (here,
// profile signing) leaves it authenticated, the device's retry with the same
// continuation enrols, and only then is it spent (#1559).
func TestADEEnrolFixturePlatformSSOFailureAfterAdmissionKeepsTheContinuation(t *testing.T) {
	t.Setenv(machineinfo.FixtureClockVariable, "")
	verifier, sign := platformSSOMachineInfo(t)
	capable, absent := sign(platformSSOCapable), sign("")
	f := newPlatformSSOFixture(t, verifier, capable)
	gate, authenticator := newPlatformSSOGate(t, f)
	bearer := platformSSOContinuationFor(t, f, gate, authenticator, capable)
	pushRead := false
	f.queries.arm("credential_kind='push-certificate'", func() { pushRead = true })

	f.failSign = true
	w, signals := f.serve(t, gate, absent, bearer)
	if w.Code != http.StatusServiceUnavailable || w.Body.Len() != 0 || f.signCalls != 1 || !pushRead {
		t.Fatalf("signing failure: status=%d sign calls=%d push read=%v, want a bare 503 after push preparation", w.Code, f.signCalls, pushRead)
	}
	signals.RequireRefusals(t, "ade-enrol", "profile-sign/profile-generation-failed")
	signals.AssertPrivate(t, []byte(strings.TrimPrefix(bearer, "Bearer ")))
	assertNoIssuerRows(t, f.issuerFixture)
	if state, _, _, redeemed := f.challenge(t); state != "authenticated" || redeemed {
		t.Fatalf("a failed issuance spent the continuation: state=%s", state)
	}

	f.failSign = false
	w, _ = f.serve(t, gate, absent, bearer)
	if w.Code != http.StatusOK || w.Header().Get("Content-Type") != "application/x-apple-aspen-config" || f.signCalls != 2 {
		t.Fatalf("retry: status=%d content-type=%q, want the enrolment profile", w.Code, w.Header().Get("Content-Type"))
	}
	if state, _, _, redeemed := f.challenge(t); state != "redeemed" || !redeemed {
		t.Fatalf("after the retry enrolled state=%s", state)
	}
	w, signals = f.serve(t, gate, absent, bearer)
	if w.Code != http.StatusUnauthorized || f.signCalls != 2 {
		t.Fatalf("replay after enrolment: status=%d sign calls=%d, want 401 before signing", w.Code, f.signCalls)
	}
	signals.RequireRefusals(t, "ade-enrol", "platform-sso/platform-sso-continuation-refused")
}

// A continuation that passes the requirement's check and is then spent,
// expired or replaced before the issuer commits issues nothing: the check is
// not the redemption (#1559).
func TestADEEnrolFixturePlatformSSOContinuationLostAfterAdmission(t *testing.T) {
	t.Setenv(machineinfo.FixtureClockVariable, "")
	for name, mutate := range map[string]string{
		"spent":    `UPDATE mdm_ade_psso_challenges SET state = 'redeemed', redeemed_at = clock_timestamp()`,
		"expired":  `UPDATE mdm_ade_psso_challenges SET expires_at = issued_at + interval '1 microsecond'`,
		"replaced": `UPDATE mdm_ade_psso_challenges SET state = 'issued', started_at = NULL, authenticated_at = NULL, continuation_sha256 = NULL`,
	} {
		t.Run(name, func(t *testing.T) {
			verifier, sign := platformSSOMachineInfo(t)
			capable, absent := sign(platformSSOCapable), sign("")
			f := newPlatformSSOFixture(t, verifier, capable)
			gate, authenticator := newPlatformSSOGate(t, f)
			bearer := platformSSOContinuationFor(t, f, gate, authenticator, capable)
			// Push inputs are read after the requirement admits and before Issue.
			fired := false
			f.queries.arm("credential_kind='push-certificate'", func() {
				fired = true
				if _, err := f.h.MigrationPool().Exec(f.ctx, mutate); err != nil {
					t.Error(err)
				}
			})
			w, signals := f.serve(t, gate, absent, bearer)
			if !fired || w.Code != http.StatusServiceUnavailable || w.Body.Len() != 0 {
				t.Fatalf("fired=%v status=%d body=%d bytes, want a bare 503", fired, w.Code, w.Body.Len())
			}
			signals.RequireRefusals(t, "ade-enrol", "platform-sso/platform-sso-continuation-refused")
			assertNoIssuerRows(t, f.issuerFixture)
		})
	}
}

// Conflicting inputs: a MachineInfo that advertises the capability AND
// carries an Authorization header is decided by the header. A refused or
// malformed one is a 401 that leaves the authenticated continuation alone and
// issues no fresh challenge; the valid continuation enrols once (#1559).
func TestADEEnrolFixturePlatformSSOAuthorizationDecidesOverTheCapability(t *testing.T) {
	t.Setenv(machineinfo.FixtureClockVariable, "")
	verifier, sign := platformSSOMachineInfo(t)
	capable := sign(platformSSOCapable)
	f := newPlatformSSOFixture(t, verifier, capable)
	gate, authenticator := newPlatformSSOGate(t, f)
	bearer := platformSSOContinuationFor(t, f, gate, authenticator, capable)
	var attempt string
	if err := f.h.MigrationPool().QueryRow(f.ctx, `SELECT attempt_id::text FROM mdm_ade_psso_challenges`).Scan(&attempt); err != nil {
		t.Fatal(err)
	}
	guess := "Bearer " + strings.Repeat("A", platformSSOSecretLength)
	for value, cause := range map[string]string{
		guess:                "platform-sso-continuation-refused",
		"Basic " + guess[7:]: "platform-sso-continuation-invalid",
		"Bearer":             "platform-sso-continuation-invalid",
	} {
		w, signals := f.serve(t, gate, capable, value)
		if w.Code != http.StatusUnauthorized || w.Body.Len() != 0 {
			t.Fatalf("capable with %q: status=%d body=%q, want a bare 401, not a challenge", value, w.Code, w.Body)
		}
		signals.RequireRefusals(t, "ade-enrol", "platform-sso/"+cause)
		var state, now string
		if err := f.h.MigrationPool().QueryRow(f.ctx, `SELECT state, attempt_id::text FROM mdm_ade_psso_challenges`).Scan(&state, &now); err != nil {
			t.Fatal(err)
		}
		if state != "authenticated" || now != attempt {
			t.Fatalf("capable with %q replaced or spent the challenge: state=%s", value, state)
		}
	}
	w, _ := f.serve(t, gate, capable, bearer)
	if w.Code != http.StatusOK || w.Header().Get("Content-Type") != "application/x-apple-aspen-config" || f.signCalls != 1 {
		t.Fatalf("capable with the continuation: status=%d, want the enrolment profile", w.Code)
	}
	if state, _, _, _ := f.challenge(t); state != "redeemed" {
		t.Fatalf("after enrolment state=%s", state)
	}
	w, signals := f.serve(t, gate, capable, bearer)
	if w.Code != http.StatusUnauthorized || f.signCalls != 1 {
		t.Fatalf("capable replay: status=%d, want 401", w.Code)
	}
	signals.RequireRefusals(t, "ade-enrol", "platform-sso/platform-sso-continuation-refused")
}

// Removing or editing Settings must not turn an old continuation into an
// ordinary enrolment proof. The original policy can still spend it once.
func TestADEEnrolFixturePlatformSSORefusesStalePolicy(t *testing.T) {
	t.Setenv(machineinfo.FixtureClockVariable, "")
	verifier, sign := platformSSOMachineInfo(t)
	capable, absent := sign(platformSSOCapable), sign("")
	f := newPlatformSSOFixture(t, verifier, capable)
	original, authenticator := newPlatformSSOGate(t, f)
	bearer := platformSSOContinuationFor(t, f, original, authenticator, capable)
	changed := platformSSOFixturePolicy()
	changed.Provider = "changed-tenant"
	changedGate, err := NewADEPlatformSSO(f.pool, f.prep, f.v, changed, f.config.ServerURL.Host, authenticator)
	if err != nil {
		t.Fatal(err)
	}
	changed.Profiles = []string{"profile-two"}
	unselectedGate, err := NewADEPlatformSSO(f.pool, f.prep, f.v, changed, f.config.ServerURL.Host, authenticator)
	if err != nil {
		t.Fatal(err)
	}
	for name, gate := range map[string]*ADEPlatformSSO{"provider changed": changedGate, "profile deselected": unselectedGate, "policy removed": nil} {
		w, signals := f.serve(t, gate, absent, bearer)
		if w.Code != http.StatusUnauthorized || f.signCalls != 0 {
			t.Fatalf("%s: status=%d and issued=%d, want refusal before signing", name, w.Code, f.signCalls)
		}
		signals.RequireRefusals(t, "ade-enrol", "platform-sso/platform-sso-continuation-refused")
	}
	if w, _ := f.serve(t, original, absent, bearer); w.Code != http.StatusOK || f.signCalls != 1 {
		t.Fatalf("original policy: status=%d and issued=%d, want one profile", w.Code, f.signCalls)
	}
}

// The recorded decision (docs/design/ade-platform-sso-enrolment.md): a Mac
// that does not advertise MDM_CAN_REQUEST_PSSO_CONFIG is refused only while a
// challenge for its serial is live. Once that challenge has expired (or been
// redeemed) the same MachineInfo, a replay included, enrols without Setup
// Assistant registration, as a Mac that cannot register always does.
func TestADEEnrolFixturePlatformSSOUnsupportedMacEnrolsOnceNoChallengeIsLive(t *testing.T) {
	t.Setenv(machineinfo.FixtureClockVariable, "")
	verifier, sign := platformSSOMachineInfo(t)
	capable, absent := sign(platformSSOCapable), sign("")
	f := newPlatformSSOFixture(t, verifier, capable)
	gate, _ := newPlatformSSOGate(t, f)
	if w, _ := f.serve(t, gate, capable); w.Code != http.StatusForbidden {
		t.Fatalf("challenge status=%d", w.Code)
	}
	w, signals := f.serve(t, gate, absent)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("live challenge: status=%d, want 401", w.Code)
	}
	signals.RequireRefusals(t, "ade-enrol", "platform-sso/platform-sso-challenge-outstanding")
	if _, err := f.h.MigrationPool().Exec(f.ctx, `UPDATE mdm_ade_psso_challenges SET expires_at = issued_at + interval '1 microsecond'`); err != nil {
		t.Fatal(err)
	}
	w, _ = f.serve(t, gate, absent)
	if w.Code != http.StatusOK || w.Header().Get("Content-Type") != "application/x-apple-aspen-config" || f.signCalls != 1 {
		t.Fatalf("expired challenge: status=%d, want the enrolment profile (recorded decision)", w.Code)
	}
	if state, _, _, redeemed := f.challenge(t); state != "issued" || redeemed {
		t.Fatalf("an unsupported Mac changed the expired challenge: state=%s", state)
	}
}
