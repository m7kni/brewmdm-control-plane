package main

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/config"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/runtimesettings"
	"github.com/micromdm/plist"
)

func (console *firstOwnerConsole) endStepUp(account consoleAccount) {
	console.t.Helper()
	if status := console.call(account, http.MethodPost, "/api/v1/session/step-up/end", "{}", nil); status != http.StatusOK {
		console.t.Fatalf("end step-up = %d", status)
	}
}

func TestMDMPushSigningEndpoint(t *testing.T) {
	ctx := t.Context()
	h := startLedgerSchemaHarness(t)
	pool := h.ApplicationPool()
	idp := newFixtureIdentityProvider(t)
	idp.claims = map[string]map[string]any{oidcOnlySubject: {oidcOnlyClaim: true}}
	const (
		key          = "mdm.push.signingEndpoint"
		settingsPath = "/api/v1/settings/runtime/" + key
		defaultURL   = "https://signing.brewmdm.app/sign"
		customURL    = "https://signer.example.test:8443/sign"
		privateReply = "private upstream fixture diagnostic"
	)
	bearer, err := (fixtureMDMSigningBearer{}).Bearer(ctx)
	if err != nil {
		t.Fatal(err)
	}
	reference := filepath.Join(t.TempDir(), "bearer")
	if err := os.WriteFile(reference, []byte(bearer), 0o600); err != nil {
		t.Fatal(err)
	}

	var destinations []string
	var firstCSR []byte
	// Intercept every outbound signing request; the fixture never resolves a
	// signer hostname or calls a real signing service.
	transport := http.DefaultTransport
	http.DefaultTransport = catalogueTransport(func(r *http.Request) (*http.Response, error) {
		if r.URL.Scheme+"://"+r.URL.Host == idp.server.URL {
			return idp.server.Client().Transport.RoundTrip(r)
		}
		defer func() { _ = r.Body.Close() }()
		destination := r.URL.String()
		destinations = append(destinations, destination)
		if r.Method != http.MethodPost || r.Header.Get("Authorization") != "Bearer "+bearer || r.Header.Get("Content-Type") != "application/pkcs10" {
			t.Error("signing did not use the expected request and credential headers")
			return nil, io.ErrUnexpectedEOF
		}
		csr, err := io.ReadAll(r.Body)
		if err != nil || len(csr) == 0 {
			t.Error("signer did not receive a CSR")
			return nil, io.ErrUnexpectedEOF
		}
		if firstCSR == nil {
			firstCSR = csr
		} else if !bytes.Equal(firstCSR, csr) {
			t.Error("recovery sent a different CSR")
		}
		header := http.Header{"Content-Type": {"text/plain"}}
		respond := func(status int, payload string) *http.Response {
			return &http.Response{StatusCode: status, Header: header, Body: io.NopCloser(strings.NewReader(payload))}
		}
		switch destination {
		case defaultURL:
			return nil, errors.New(privateReply)
		case customURL:
			switch len(destinations) {
			case 2:
				return respond(http.StatusForbidden, privateReply), nil
			case 3:
				header.Set("Location", "https://redirect.example.test/sign")
				return respond(http.StatusTemporaryRedirect, privateReply), nil
			case 4:
				return respond(http.StatusOK, privateReply), nil
			}
			artifact, err := plist.Marshal(map[string]string{
				"PushCertRequestCSR":       base64.StdEncoding.EncodeToString(csr),
				"PushCertSignature":        base64.StdEncoding.EncodeToString([]byte("fixture signature")),
				"PushCertCertificateChain": "fixture chain",
			})
			if err != nil {
				return nil, err
			}
			return respond(http.StatusOK, base64.StdEncoding.EncodeToString(artifact)), nil
		default:
			t.Error("signing contacted an unexpected destination")
			return nil, io.ErrUnexpectedEOF
		}
	})
	t.Cleanup(func() { http.DefaultTransport = transport })

	environment := servingEnvironment(idp.server.URL)
	fixtureConfig, err := config.LoadOperational(environmentLookup(environment))
	if err != nil {
		t.Fatal(err)
	}
	// The serving fixture prepares the instance envelope. Onboarding must
	// open that same envelope with the serving fixture's wrapping key.
	instance := oidcOnlyInstance(ctx, t, h)
	material := fixtureConfig.DEKWrappingKey()
	keys, err := brewcrypto.NewStaticKeyCustody(brewcrypto.WrappingKey{Version: fixtureConfig.DEKWrappingKeyVersion, Material: material})
	clear(material)
	if err != nil {
		t.Fatal(err)
	}
	envelope, err := brewcrypto.NewInstanceDEKManager(instance.String(), brewcrypto.NewEnvelopeStore(pool), keys, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	console := startFirstOwnerConsole(ctx, t, h, idp, environment, func(routes *httpapi.RouterConfig) {
		process := config.Config{PublicOrigin: firstOwnerOrigin, MDM: &config.MDMConfig{SigningBearerReference: reference}}
		_, wizard, err := newMDMConsoleRuntime(process, pool, envelope, routes.BrowserSessions, nil)
		if err != nil {
			t.Fatal(err)
		}
		routes.MDMOnboarding = wizard
	})
	owner := console.signIn(oidcOnlySubject)
	setting := console.settings(owner).setting(t, key)
	if !setting.FollowsDefault || setting.Revision != 0 || string(setting.Value) != `"`+defaultURL+`"` || string(setting.Default) != string(setting.Value) {
		t.Fatal("fresh instance did not report the vendor endpoint as the shipped default")
	}
	assertResponse := func(response *httptest.ResponseRecorder, status int, code string) {
		t.Helper()
		var payload struct {
			Error string `json:"error"`
		}
		if response.Code != status || json.Unmarshal(response.Body.Bytes(), &payload) != nil || payload.Error != code {
			t.Fatalf("response = %d %q, want %d %q", response.Code, payload.Error, status, code)
		}
		for _, private := range []string{bearer, privateReply, customURL, "fixture-user"} {
			if strings.Contains(response.Body.String(), private) {
				t.Fatal("refusal contained private request or response data")
			}
		}
	}
	const save = `{"expectedRevision":0,"value":"` + customURL + `"}`
	console.endStepUp(owner)
	assertResponse(console.browserRequest(owner, http.MethodPut, settingsPath, save), http.StatusForbidden, "step-up-required")
	console.confirmIdentityProvider(owner, oidcOnlySubject)
	if status := console.call(owner, http.MethodPut, "/api/v1/oidc/admission", `{"jitEnabled":true,"expectedRevision":1,"providerAssignmentRestricted":true}`, nil); status != http.StatusOK {
		t.Fatalf("enable JIT in fixture = %d", status)
	}
	const adminSubject = "synthetic-admin"
	admin := console.signIn(adminSubject)
	var adminSession struct {
		UserID string `json:"userId"`
	}
	if status := console.call(admin, http.MethodGet, "/api/v1/session", "", &adminSession); status != http.StatusOK || adminSession.UserID == "" {
		t.Fatalf("Admin fixture session = %d", status)
	}
	if tag, err := h.AdminPool().Exec(ctx, `UPDATE access_assignments SET role='admin',role_source='local',current_role_event_id=NULL WHERE user_id=$1 AND role='auditor'`, adminSession.UserID); err != nil || tag.RowsAffected() != 1 {
		t.Fatal("could not prepare the fixture's ordinary Admin")
	}
	const reader = "synthetic-auditor"
	auditor := console.signIn(reader)
	console.confirmIdentityProvider(auditor, reader)
	assertResponse(console.browserRequest(auditor, http.MethodPut, settingsPath, save), http.StatusForbidden, "forbidden")
	console.endStepUp(admin)
	assertResponse(console.browserRequest(admin, http.MethodPut, settingsPath, save), http.StatusForbidden, "step-up-required")
	console.confirmIdentityProvider(admin, adminSubject)

	for _, value := range []string{
		"http://signer.example.test/sign", "https://:8443/sign", "https://signer.example.test/sign/",
		"https://signer.example.test/s%69gn", "https://fixture-user@signer.example.test/sign",
		"https://signer.example.test/sign?token=fixture-user", "https://signer.example.test/sign?",
		"https://signer.example.test/sign#fixture-user", "https://signer.example.test/sign#", "",
	} {
		body, err := json.Marshal(map[string]any{"expectedRevision": 0, "value": value})
		if err != nil {
			t.Fatal(err)
		}
		assertResponse(console.browserRequest(owner, http.MethodPut, settingsPath, string(body)), http.StatusBadRequest, "invalid-value")
	}
	if len(destinations) != 0 {
		t.Fatal("editing settings contacted the signing service")
	}

	start := func() *httptest.ResponseRecorder {
		r := httptest.NewRequestWithContext(ctx, http.MethodPost, firstOwnerOrigin+"/api/v1/mdm/onboarding/start", strings.NewReader("{}"))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", firstOwnerOrigin)
		r.Header.Set("Sec-Fetch-Site", "same-origin")
		r.Header.Set("Sec-Fetch-Mode", "cors")
		r.Header.Set("Idempotency-Key", "synthetic-signing-endpoint")
		r.Header.Set("X-CSRF-Token", owner.csrf.Value)
		r.AddCookie(owner.csrf)
		r.AddCookie(owner.session)
		return console.record(r)
	}
	assertResponse(start(), http.StatusServiceUnavailable, "mdm-push-signing-unavailable")
	const recoverPath = "/api/v1/mdm/onboarding/recover"
	var pendingID string
	if err := pool.QueryRow(ctx, `SELECT onboarding_id::text FROM mdm_push_onboarding_sessions WHERE singleton`).Scan(&pendingID); err != nil {
		t.Fatal("transport failure did not leave a recoverable request")
	}
	if status := console.call(owner, http.MethodPut, settingsPath, save, nil); status != http.StatusOK {
		t.Fatalf("step-up Owner setting save = %d", status)
	}
	assertResponse(console.browserRequest(auditor, http.MethodPut, settingsPath, `{"expectedRevision":1,"reset":true}`), http.StatusForbidden, "forbidden")
	assertResponse(console.browserRequest(owner, http.MethodPost, recoverPath, "{}"), http.StatusServiceUnavailable, "mdm-push-signing-credential-refused")
	for range 2 {
		assertResponse(console.browserRequest(owner, http.MethodPost, recoverPath, "{}"), http.StatusServiceUnavailable, "mdm-push-signing-response-invalid")
	}
	var recovered struct{ ID, SignedRequest string }
	if status := console.call(owner, http.MethodPost, recoverPath, "{}", &recovered); status != http.StatusOK || recovered.ID != pendingID || recovered.SignedRequest == "" {
		t.Fatalf("recover did not return the original pending request: %d", status)
	}

	if replay := start(); replay.Code != http.StatusOK || !bytes.Contains(replay.Body.Bytes(), []byte(pendingID)) {
		t.Fatalf("onboarding retry did not use the saved endpoint: %d", replay.Code)
	}
	const reset = `{"expectedRevision":1,"reset":true}`
	console.endStepUp(owner)
	assertResponse(console.browserRequest(owner, http.MethodPut, settingsPath, reset), http.StatusForbidden, "step-up-required")
	console.confirmIdentityProvider(owner, oidcOnlySubject)
	if status := console.call(owner, http.MethodPut, settingsPath, reset, nil); status != http.StatusOK {
		t.Fatalf("step-up Owner setting reset = %d", status)
	}
	assertResponse(console.browserRequest(owner, http.MethodPost, recoverPath, "{}"), http.StatusServiceUnavailable, "mdm-push-signing-unavailable")
	wantDestinations := []string{defaultURL, customURL, customURL, customURL, customURL, customURL, defaultURL}
	if !slices.Equal(destinations, wantDestinations) {
		t.Fatal("start and recovery did not use only the effective endpoint without a restart")
	}
	if err := os.Remove(reference); err != nil {
		t.Fatal(err)
	}
	assertResponse(console.browserRequest(owner, http.MethodPost, recoverPath, "{}"), http.StatusServiceUnavailable, "mdm-push-signing-credential-unavailable")
	if err := os.WriteFile(reference, []byte(bearer), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, change := range []string{`{"expectedRevision":2,"value":"` + customURL + `"}`, `{"expectedRevision":3,"reset":true}`} {
		if status := console.call(admin, http.MethodPut, settingsPath, change, nil); status != http.StatusOK {
			t.Fatalf("confirmed Admin setting change = %d", status)
		}
	}
	// A corrupt saved value is not permission to send the bearer to the default.
	if _, err := pool.Exec(ctx, `UPDATE runtime_settings SET value=to_jsonb($2::text) WHERE key=$1`, key, "http://signer.example.test/sign"); err != nil {
		t.Fatal(err)
	}
	assertResponse(console.browserRequest(owner, http.MethodPost, recoverPath, "{}"), http.StatusServiceUnavailable, "mdm-push-signing-unavailable")
	if !slices.Equal(destinations, wantDestinations) {
		t.Fatal("unavailable credential or corrupt setting reached the signer")
	}
	var history runtimesettings.SettingHistory
	if status := console.call(owner, http.MethodGet, settingsPath+"/history", "", &history); status != http.StatusOK || len(history.Entries) != 4 {
		t.Fatalf("HTTP %d with %d history entries, want four accepted changes only", status, len(history.Entries))
	}
	adminReset, adminSave := history.Entries[0], history.Entries[1]
	if adminReset.Revision != 4 || !adminReset.AfterFollowsDefault || string(adminReset.After) != `"`+defaultURL+`"` ||
		adminSave.Revision != 3 || string(adminSave.After) != `"`+customURL+`"` || adminSave.ActorUserID != adminSession.UserID || adminReset.ActorUserID != adminSession.UserID {
		t.Fatal("history did not record the setting's save and reset by the Admin")
	}
	resetFact, saveFact := history.Entries[2], history.Entries[3]
	if resetFact.Revision != 2 || !resetFact.AfterFollowsDefault || string(resetFact.Before) != `"`+customURL+`"` || string(resetFact.After) != `"`+defaultURL+`"` ||
		saveFact.Revision != 1 || !saveFact.BeforeFollowsDefault || string(saveFact.Before) != `"`+defaultURL+`"` || string(saveFact.After) != `"`+customURL+`"` ||
		saveFact.ActorUserID == "" || saveFact.ActorUserID == adminSession.UserID || resetFact.ActorUserID != saveFact.ActorUserID {
		t.Fatal("history did not record the setting's save and reset by the Owner")
	}
}
