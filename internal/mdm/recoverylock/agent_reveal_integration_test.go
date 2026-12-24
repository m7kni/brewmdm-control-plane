package recoverylock_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/recoverylock"
)

type revealFixtureReadiness struct{}

func (revealFixtureReadiness) Ready(context.Context) error { return nil }

func TestAgentCredentialRecoveryLockRevealAudit(t *testing.T) {
	t.Parallel()
	x := newHarness(t)
	owner := x.session(t, "owner")
	enrolment, _ := x.enrol(t, appleSiliconMac)
	receipt, err := x.service.RequestChange(t.Context(), owner, enrolment, change(recoverylock.OperationSet), key())
	if err != nil {
		t.Fatal(err)
	}
	tokens, err := apitoken.NewService(x.app)
	if err != nil {
		t.Fatal(err)
	}
	mint := func(scopes ...apitoken.Scope) apitoken.Minted {
		t.Helper()
		m, err := tokens.Mint(t.Context(), owner, apitoken.MintInput{Name: "Fixture agent", Scopes: scopes, ExpiresAt: time.Now().UTC().Add(time.Hour)})
		if err != nil {
			t.Fatal(err)
		}
		return m
	}
	plain := mint(apitoken.AgentOperations)
	withSecrets := mint(apitoken.AgentOperations, apitoken.AgentDeviceSecrets)
	sessions := auth.NewStore(x.app)
	const origin = "https://console.example.test"
	router, err := httpapi.NewRouter(httpapi.RouterConfig{
		ReleaseVersion:  "test",
		Ready:           revealFixtureReadiness{},
		APITokens:       &httpapi.APITokenRoutesConfig{Sessions: sessions, Service: tokens, ExpectedOrigin: origin},
		MDMRecoveryLock: &httpapi.MDMRecoveryLockRoutesConfig{Sessions: sessions, Service: x.service, ExpectedOrigin: origin},
	})
	if err != nil {
		t.Fatal(err)
	}
	reveal := func(token string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, "/api/v1/mdm/enrolments/"+enrolment.String()+"/recovery-lock/reveal", strings.NewReader(`{"reasonCode":"device_recovery","credentialId":"`+receipt.CredentialID.String()+`"}`))
		r.Header.Set("Authorization", "Bearer "+token)
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		router.ServeHTTP(w, r)
		return w
	}
	if w := reveal(plain.Secret); w.Code != http.StatusForbidden {
		t.Fatalf("unscoped Recovery Lock reveal = %d, want 403", w.Code)
	}
	w := reveal(withSecrets.Secret)
	var result recoverylock.Reveal
	if w.Code != http.StatusOK || w.Header().Get("Cache-Control") != "no-store" || json.Unmarshal(w.Body.Bytes(), &result) != nil || result.Password == "" || result.CredentialID != receipt.CredentialID || result.EnrolmentID != enrolment {
		t.Fatalf("opted-in Recovery Lock reveal = %d, want the non-cacheable fixture credential", w.Code)
	}
	var total, matched int
	err = x.app.QueryRow(t.Context(), `SELECT count(*),count(*) FILTER (WHERE a.actor_user_id=$1 AND u.actor_user_id=$1 AND u.actor_token_id=$2 AND a.subject_id=$3 AND a.data->>'reasonCode'='device_recovery' AND position($4 in a.data::text)=0 AND a.data->>'credentialId'=$5)
FROM audit_events a LEFT JOIN api_agent_domain_events l ON l.event_id=a.id LEFT JOIN api_token_audit_events u ON u.id=l.use_event_id
WHERE a.event_type='mdm.recovery-lock.password-revealed'`, owner.UserID, withSecrets.Token.ID, enrolment, result.Password, receipt.CredentialID.String()).Scan(&total, &matched)
	if err != nil || total != 1 || matched != 1 {
		t.Fatalf("Recovery Lock audit count %d, linked value-free count %d, query succeeded: %t", total, matched, err == nil)
	}
}
