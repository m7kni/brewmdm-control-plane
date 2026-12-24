package localadmin_test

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
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/localadmin"
)

type revealFixtureReadiness struct{}

func (revealFixtureReadiness) Ready(context.Context) error { return nil }

func (x *harness) agentLocalAdminRouter(t *testing.T, owner auth.Session) (http.Handler, apitoken.Minted, apitoken.Minted) {
	t.Helper()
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
		ReleaseVersion: "test",
		Ready:          revealFixtureReadiness{},
		APITokens:      &httpapi.APITokenRoutesConfig{Sessions: sessions, Service: tokens, ExpectedOrigin: origin},
		MDMLocalAdmin:  &httpapi.MDMLocalAdminRoutesConfig{Sessions: sessions, Service: x.service, ExpectedOrigin: origin},
	})
	if err != nil {
		t.Fatal(err)
	}
	return router, plain, withSecrets
}

func postAgentLocalAdmin(router http.Handler, token, path, body, key string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodPost, "/api/v1/mdm/enrolments/"+path, strings.NewReader(body))
	r.Header.Set("Authorization", "Bearer "+token)
	r.Header.Set("Content-Type", "application/json")
	if key != "" {
		r.Header.Set("Idempotency-Key", key)
	}
	w := httptest.NewRecorder()
	router.ServeHTTP(w, r)
	return w
}

func TestAgentCredentialLocalAdminRevealAudit(t *testing.T) {
	t.Parallel()
	x := newHarness(t)
	owner := x.session(t, "owner")
	profile := x.profile(t, "macos", true)
	x.put(t, owner, profile, localadmin.Policy{Account: localadmin.Account{ShortName: "fixtureadmin", PrimaryAccount: localadmin.PrimaryStandard}, RotationIntervalDays: 30})
	enrolment, _ := x.enrol(t, profile, "macos")
	if !x.queueCreation(t, enrolment) {
		t.Fatal("fixture managed account not queued")
	}
	pending := x.status(t, owner, enrolment)
	if len(pending.Credentials) != 1 {
		t.Fatal("expected one fixture-managed account credential")
	}
	credential := pending.Credentials[0].CredentialID
	router, plain, withSecrets := x.agentLocalAdminRouter(t, owner)
	reveal := func(token string) *httptest.ResponseRecorder {
		return postAgentLocalAdmin(router, token, enrolment.String()+"/local-admin/reveal", `{"reasonCode":"device_recovery","credentialId":"`+credential.String()+`"}`, "")
	}
	if w := reveal(plain.Secret); w.Code != http.StatusForbidden {
		t.Fatalf("unscoped local-admin reveal = %d, want 403", w.Code)
	}
	w := reveal(withSecrets.Secret)
	var result localadmin.Reveal
	if w.Code != http.StatusOK || w.Header().Get("Cache-Control") != "no-store" || json.Unmarshal(w.Body.Bytes(), &result) != nil || result.Password == "" || result.CredentialID != credential || result.EnrolmentID != enrolment {
		t.Fatalf("opted-in local-admin reveal = %d, want the non-cacheable fixture credential", w.Code)
	}
	var total, matched int
	err := x.app.QueryRow(t.Context(), `SELECT count(*),count(*) FILTER (WHERE a.actor_user_id=$1 AND u.actor_user_id=$1 AND u.actor_token_id=$2 AND a.subject_id=$3 AND a.data->>'reasonCode'='device_recovery' AND position($4 in a.data::text)=0 AND a.data->>'credentialId'=$5)
FROM audit_events a LEFT JOIN api_agent_domain_events l ON l.event_id=a.id LEFT JOIN api_token_audit_events u ON u.id=l.use_event_id
WHERE a.event_type='mdm.local-admin.password-revealed'`, owner.UserID, withSecrets.Token.ID, enrolment, result.Password, credential.String()).Scan(&total, &matched)
	if err != nil || total != 1 || matched != 1 {
		t.Fatalf("local-admin audit count %d, linked value-free count %d, query succeeded: %t", total, matched, err == nil)
	}
}

func TestAgentCredentialLocalAdminRotationKeepsItsScope(t *testing.T) {
	t.Parallel()
	x := newHarness(t)
	owner := x.session(t, "owner")
	enrolment, _ := x.created(t, owner)
	x.reportAccounts(t, enrolment, "fleetadmin")
	router, plain, withSecrets := x.agentLocalAdminRouter(t, owner)
	rotate := func(token string) *httptest.ResponseRecorder {
		return postAgentLocalAdmin(router, token, enrolment.String()+"/local-admin/rotations", `{}`, "fixture-agent-admin-rotation")
	}
	if w := rotate(plain.Secret); w.Code != http.StatusForbidden {
		t.Fatalf("unscoped local-admin rotation = %d, want 403", w.Code)
	}
	w := rotate(withSecrets.Secret)
	var receipt localadmin.Receipt
	if w.Code != http.StatusAccepted || json.Unmarshal(w.Body.Bytes(), &receipt) != nil || receipt.EnrolmentID != enrolment || receipt.State != localadmin.StatePending {
		t.Fatalf("scoped local-admin rotation = %d, want the queued receipt", w.Code)
	}
	var total, matched int
	err := x.app.QueryRow(t.Context(), `SELECT count(*),count(*) FILTER (WHERE a.actor_user_id=$1 AND u.actor_user_id=$1 AND u.actor_token_id=$2 AND EXISTS(SELECT FROM mdm_commands c WHERE c.command_uuid=$5 AND c.agent_use_id=u.id) AND a.data->>'credentialId'=$4 AND a.data->>'commandUuid'=$5)
FROM audit_events a LEFT JOIN api_agent_domain_events l ON l.event_id=a.id LEFT JOIN api_token_audit_events u ON u.id=l.use_event_id
WHERE a.event_type='mdm.local-admin.credential-requested' AND a.subject_id=$3 AND a.data->>'operation'='rotate'`, owner.UserID, withSecrets.Token.ID, enrolment, receipt.CredentialID.String(), receipt.CommandUUID.String()).Scan(&total, &matched)
	if err != nil || total != 1 || matched != 1 {
		t.Fatalf("rotation audit count %d, linked count %d, query succeeded: %t", total, matched, err == nil)
	}
}
