package main

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/config"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
)

func TestManagedAppConfigurationLibrary(t *testing.T) {
	ctx := t.Context()
	h := startLedgerSchemaHarness(t)
	pool := h.ApplicationPool()
	sessions := auth.NewStore(pool)
	var instance string
	if err := pool.QueryRow(ctx, `SELECT instance_id FROM brewmdm_instance_identity WHERE singleton`).Scan(&instance); err != nil {
		t.Fatal(err)
	}
	keys, err := brewcrypto.NewStaticKeyCustody(brewcrypto.WrappingKey{Version: 1, Material: bytes.Repeat([]byte{0x42}, brewcrypto.KeyBytes)})
	if err != nil {
		t.Fatal(err)
	}
	envelope, err := brewcrypto.NewInstanceDEKManager(instance, brewcrypto.NewEnvelopeStore(pool), keys, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err = envelope.Prepare(ctx); err != nil {
		t.Fatal(err)
	}
	limits, err := adminapi.LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	routes, _, err := newMDMAppsCatalogueRuntime(config.Config{PublicOrigin: firstOwnerOrigin, MDM: &config.MDMConfig{}}, pool, sessions, limits, instance, envelope, nil)
	if err != nil {
		t.Fatal(err)
	}
	tokens, err := apitoken.NewService(pool)
	if err != nil {
		t.Fatal(err)
	}
	tokens.EnableReadScopes()
	issuer := seedAuditStreamOwnerFreshness(ctx, t, h, "clock_timestamp()")
	mint := func(scope apitoken.Scope) string {
		t.Helper()
		token, err := tokens.Mint(ctx, issuer, apitoken.MintInput{Name: "synthetic configuration fixture", Scopes: []apitoken.Scope{scope}, ExpiresAt: time.Now().UTC().Add(time.Hour)})
		if err != nil {
			t.Fatal(err)
		}
		return token.Secret
	}
	agent := mint(apitoken.AgentOperations)
	var logs bytes.Buffer
	router, err := httpapi.NewRouter(httpapi.RouterConfig{ReleaseVersion: "configuration-proof", Ready: readyStub{}, AppsCatalogue: routes,
		Logger:    slog.New(slog.NewJSONHandler(&logs, nil)),
		APITokens: &httpapi.APITokenRoutesConfig{Sessions: sessions, Service: tokens, ExpectedOrigin: firstOwnerOrigin}})
	if err != nil {
		t.Fatal(err)
	}
	const path = "/api/v1/mdm/apps-catalogue/configurations"
	var credentials auth.SessionCredentials
	request := func(secret, body string, want int) string {
		t.Helper()
		method := http.MethodGet
		if body != "" {
			method = http.MethodPost
		}
		req := httptest.NewRequestWithContext(ctx, method, firstOwnerOrigin+path, strings.NewReader(body))
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		if secret != "" {
			req.Header.Set("Authorization", "Bearer "+secret)
		} else {
			csrf := base64.RawURLEncoding.EncodeToString(credentials.CSRFToken)
			req.AddCookie(&http.Cookie{Name: "__Host-brewmdm-session", Value: base64.RawURLEncoding.EncodeToString(credentials.SessionToken), Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
			req.AddCookie(&http.Cookie{Name: "__Host-brewmdm-csrf", Value: csrf, Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
			req.Header.Set("X-CSRF-Token", csrf)
			req.Header.Set("Sec-Fetch-Site", "same-origin")
			req.Header.Set("Sec-Fetch-Mode", "cors")
			req.Header.Set("Origin", firstOwnerOrigin)
		}
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)
		if w.Code != want || strings.Contains(w.Body.String(), "fixture-value") || strings.Contains(w.Body.String(), "serial_number") {
			t.Fatalf("%s configuration: HTTP %d, want %d without values", method, w.Code, want)
		}
		if want == 200 && (w.Header().Get("Cache-Control") != "no-store" || !json.Valid(w.Body.Bytes())) {
			t.Fatal("missing non-cacheable JSON")
		}
		return w.Body.String()
	}
	if !strings.Contains(request(agent, "", 200), `"configurations":[]`) {
		t.Fatal("expected empty library")
	}
	request(mint(apitoken.FleetRead), "", 403)
	const start = `{"bundleIdentifier":"com.example.app","expectedRevision":0,"plist":"`
	const end = `"}`
	request(agent, start+`<dict><key>fixture-value</key></dict>`+end, 400)
	const create = start + `<dict><key>nested</key><array><string>fixture-value</string><true/><integer>9</integer><real>1.2</real><string>{{serial_number}}</string></array></dict>` + end
	request(agent, create, 200)
	request(agent, create, 409)
	request(agent, strings.Replace(create, `":0,`, `":1,`, 1), 200)
	if !strings.Contains(request(agent, "", 200), `"revision":2`) {
		t.Fatal("revision not advanced")
	}
	var revisions, events int
	if err := h.MigrationPool().QueryRow(ctx, `SELECT count(*), (SELECT count(*) FROM audit_events a JOIN api_agent_domain_events l ON a.id=l.event_id WHERE a.event_type='mdm.app-configuration.saved' AND a.actor_user_id=$1 AND a.data::text NOT LIKE '%fixture-value%') FROM mdm_app_config_revisions WHERE bundle_identifier='com.example.app' AND position(convert_to('fixture-value','UTF8') in ciphertext)=0`, issuer.UserID).Scan(&revisions, &events); err != nil || revisions != 2 || events != 2 {
		t.Fatalf("sealed revisions=%d, linked audits=%d: %v", revisions, events, err)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM audit_events a
JOIN api_agent_domain_events l ON a.id=l.event_id JOIN api_token_audit_events u ON u.id=l.use_event_id
JOIN mdm_app_config_revisions r ON r.created_at=a.occurred_at AND r.created_by_user_id=a.actor_user_id
WHERE a.event_type='mdm.app-configuration.saved' AND a.actor_user_id=$1 AND a.actor_device_id IS NULL AND a.subject_id IS NULL
AND u.actor_user_id=a.actor_user_id AND u.request_operation=$2
AND a.data=jsonb_build_object('schemaVersion',1,'bundleIdentifier',r.bundle_identifier,'revision',r.revision,'agentCredentialId',u.actor_token_id,'agentUseId',u.id)`, issuer.UserID, "POST "+path).Scan(&events); err != nil || events != 2 {
		t.Fatalf("agent attribution count=%d: %v", events, err)
	}

	// Reuse a real browser session for the routine authorisation recheck, then
	// prove the read cannot outlive the grant.
	credentials = seedAgedConsoleSession(ctx, t, h, time.Hour, 0)
	actor, err := sessions.AuthorizeSession(ctx, credentials.SessionToken, credentials.CSRFToken, auth.GeneralSession)
	if err != nil {
		t.Fatal(err)
	}
	exec := func(statement string, args ...any) {
		t.Helper()
		if _, err := h.MigrationPool().Exec(ctx, statement, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`UPDATE access_assignments SET role='admin',current_role_event_id=NULL WHERE user_id=$1`, actor.UserID)
	request("", strings.Replace(create, `":0,`, `":2,`, 1), 200)
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM audit_events a WHERE a.event_type='mdm.app-configuration.saved'
AND a.actor_user_id=$1 AND a.actor_device_id IS NULL AND a.subject_id IS NULL
AND a.data=jsonb_build_object('schemaVersion',1,'bundleIdentifier','com.example.app','revision',3,'sessionId',$2::text)
AND NOT EXISTS(SELECT 1 FROM api_agent_domain_events l WHERE l.event_id=a.id)`, actor.UserID, actor.ID).Scan(&events); err != nil || events != 1 {
		t.Fatalf("session attribution count=%d: %v", events, err)
	}
	var page struct {
		Configurations []map[string]any `json:"configurations"`
	}
	if json.Unmarshal([]byte(request("", "", 200)), &page) != nil || len(page.Configurations) != 1 || len(page.Configurations[0]) != 3 || page.Configurations[0]["revision"] != float64(3) || page.Configurations[0]["bundleIdentifier"] != "com.example.app" || page.Configurations[0]["createdAt"] == nil {
		t.Fatal("list is not current metadata only")
	}
	exec(`UPDATE access_assignments SET role='auditor',current_role_event_id=NULL WHERE user_id=$1`, actor.UserID)
	request("", "", 403)
	request("", strings.Replace(create, `":0,`, `":3,`, 1), 403)
	if strings.Contains(logs.String(), "fixture-value") || strings.Contains(logs.String(), "serial_number") {
		t.Fatal("configuration leaked into diagnostics")
	}

	w := httptest.NewRecorder()
	router.ServeHTTP(w, httptest.NewRequestWithContext(ctx, http.MethodGet, firstOwnerOrigin+"/api/v1/openapi.json", nil))
	var document struct {
		Paths      map[string]map[string]json.RawMessage `json:"paths"`
		Operations map[string]string                     `json:"x-agent-credential-operations"`
	}
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &document) != nil || !bytes.Contains(document.Paths[path]["post"], []byte(`"writeOnly":true`)) || bytes.Contains(document.Paths[path]["get"], []byte(`"plist"`)) || document.Operations["GET "+path] != "operations.create" || document.Operations["POST "+path] != "operations.create" {
		t.Fatal("missing write-only configuration API or agent discovery")
	}
	for _, method := range []string{"get", "post"} {
		t.Run(method+"-browser-headers", func(t *testing.T) {
			var op struct {
				Parameters []struct {
					Name, In string
					Required bool
					Browser  bool `json:"x-required-with-browser-session"`
					Schema   struct{ Const, Type, Format string }
				}
			}
			if err := json.Unmarshal(document.Paths[path][method], &op); err != nil {
				t.Fatal(err)
			}
			want := map[string]string{"X-CSRF-Token": "", "Sec-Fetch-Site": "same-origin", "Sec-Fetch-Mode": "cors"}
			if method == "post" {
				want["Origin"] = ""
			}
			for _, param := range op.Parameters {
				if param.In != "header" {
					continue
				}
				value, ok := want[param.Name]
				if !ok || param.Required || !param.Browser || param.Schema.Const != value || value == "" && param.Schema.Type != "string" || param.Name == "Origin" && param.Schema.Format != "uri" {
					t.Errorf("incorrect conditional browser header: %s", param.Name)
				}
				delete(want, param.Name)
			}
			for name := range want {
				t.Errorf("missing browser header %s", name)
			}
		})
	}
}
