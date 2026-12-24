package httpapi

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/cohort"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
)

func TestMDMConfigurationWithdrawalRouteWithdrawsOnceAndRefusesStaleAndMalformedRequests(t *testing.T) {
	t.Parallel()
	f, service, engine, declaration, _ := cohortHTTPFixture(t)
	ctx := f.ctx
	pool := f.h.ApplicationPool()
	appender := audit.NewPostgresAppender()
	withdrawer, err := cohort.NewWithdrawer(service, appender, declarative.NewOperatorService(pool, appender, false))
	if err != nil {
		t.Fatal(err)
	}
	router := chi.NewRouter()
	if err = MountMDMConfigurationWithdrawalRoutes(router, MDMConfigurationWithdrawalRoutesConfig{Sessions: auth.NewStore(pool), Service: withdrawer, ExpectedOrigin: ownerEnrollmentTestOrigin}); err != nil {
		t.Fatal(err)
	}
	post := func(body any, key string, credentials bool) *httptest.ResponseRecorder {
		t.Helper()
		raw, _ := json.Marshal(body)
		request := httptest.NewRequest(http.MethodPost, MDMConfigurationWithdrawalPath, bytes.NewReader(raw))
		request.Header.Set("Sec-Fetch-Site", "same-origin")
		request.Header.Set("Sec-Fetch-Mode", "cors")
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("Origin", ownerEnrollmentTestOrigin)
		if key != "" {
			request.Header.Set("Idempotency-Key", key)
		}
		if credentials {
			csrf := base64.RawURLEncoding.EncodeToString(f.csrf)
			request.Header.Set("Cookie", "__Host-brewmdm-session="+base64.RawURLEncoding.EncodeToString(f.token)+"; __Host-brewmdm-csrf="+csrf)
			request.Header.Set("X-CSRF-Token", csrf)
		}
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		return response
	}
	get := func(query string, credentials bool) *httptest.ResponseRecorder {
		t.Helper()
		request := httptest.NewRequest(http.MethodGet, MDMConfigurationWithdrawalPreviewPath+query, nil)
		request.Header.Set("Sec-Fetch-Site", "same-origin")
		request.Header.Set("Sec-Fetch-Mode", "cors")
		if credentials {
			csrf := base64.RawURLEncoding.EncodeToString(f.csrf)
			request.Header.Set("Cookie", "__Host-brewmdm-session="+base64.RawURLEncoding.EncodeToString(f.token)+"; __Host-brewmdm-csrf="+csrf)
			request.Header.Set("X-CSRF-Token", csrf)
		}
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		return response
	}
	if err := MountMDMBuilderRoutes(router, MDMBuilderRoutesConfig{Pool: pool, ExpectedOrigin: ownerEnrollmentTestOrigin}); err != nil {
		t.Fatal(err)
	}
	readOrArchive := func(method, path string) *httptest.ResponseRecorder {
		request := httptest.NewRequest(method, path, nil)
		request.Header.Set("Sec-Fetch-Site", "same-origin")
		request.Header.Set("Sec-Fetch-Mode", "cors")
		request.Header.Set("Origin", ownerEnrollmentTestOrigin)
		csrf := base64.RawURLEncoding.EncodeToString(f.csrf)
		request.Header.Set("Cookie", "__Host-brewmdm-session="+base64.RawURLEncoding.EncodeToString(f.token)+"; __Host-brewmdm-csrf="+csrf)
		request.Header.Set("X-CSRF-Token", csrf)
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		return response
	}
	var enrolment uuid.UUID
	if err = pool.QueryRow(ctx, `SELECT id FROM mdm_enrolments LIMIT 1`).Scan(&enrolment); err != nil {
		t.Fatal(err)
	}
	if err = engine.Assign(ctx, declaration, enrolment); err != nil {
		t.Fatal(err)
	}
	archivePath := "/api/v1/mdm/builder/library/declaration/" + declaration.String()
	if denied := readOrArchive(http.MethodDelete, archivePath); denied.Code != http.StatusConflict || !strings.Contains(denied.Body.String(), "configuration-in-use") {
		t.Fatalf("archive a targeted declaration = %d %s, want 409 configuration-in-use", denied.Code, denied.Body.String())
	}
	preview, err := service.Preview(ctx, f.session, cohort.Request{Workloads: []cohort.Proposal{{Workload: cohort.Workload{ID: uuid.NewString(), Kind: cohort.DeclarationWorkload, Roles: []string{"server"}}, SourceID: declaration.String()}}})
	if err != nil {
		t.Fatal(err)
	}
	// The exact target set is read first, by the cohort preview's authority.
	for name, response := range map[string]*httptest.ResponseRecorder{
		"preview no credentials": get("?declarationId="+declaration.String(), false),
		"preview no reference":   get("", true),
		"preview both":           get("?declarationId="+declaration.String()+"&payloadIdentifier=x", true),
		"preview unknown query":  get("?force=1", true),
		"preview bad id":         get("?declarationId=nope", true),
	} {
		if response.Code < 400 || response.Code >= 500 {
			t.Errorf("%s: status=%d body=%s", name, response.Code, response.Body.String())
		}
	}
	if missing := get("?declarationId="+uuid.NewString(), true); missing.Code != http.StatusNotFound {
		t.Fatalf("preview of an unknown declaration status=%d body=%s", missing.Code, missing.Body.String())
	}
	view := get("?declarationId="+declaration.String(), true)
	var read cohort.WithdrawalPreview
	if view.Code != http.StatusOK || json.Unmarshal(view.Body.Bytes(), &read) != nil || read.Devices != 1 || read.Targets.Direct != 1 || len(read.SetToken) != 64 {
		t.Fatalf("preview status=%d body=%s", view.Code, view.Body.String())
	}
	body := map[string]string{"declarationId": declaration.String(), "previewId": preview.ID, "setToken": read.SetToken}
	key := "route-withdraw-all-key-1"

	for name, response := range map[string]*httptest.ResponseRecorder{
		"no credentials":    post(body, key, false),
		"no idempotency":    post(body, "", true),
		"short idempotency": post(body, "short", true),
		"both references":   post(map[string]string{"declarationId": declaration.String(), "payloadIdentifier": "com.example", "previewId": preview.ID, "setToken": read.SetToken}, key, true),
		"no reference":      post(map[string]string{"previewId": preview.ID, "setToken": read.SetToken}, key, true),
		"no set token":      post(map[string]string{"declarationId": declaration.String(), "previewId": preview.ID}, key, true),
		"short set token":   post(map[string]string{"declarationId": declaration.String(), "previewId": preview.ID, "setToken": "abc"}, key, true),
		"bad preview":       post(map[string]string{"declarationId": declaration.String(), "previewId": "nope", "setToken": read.SetToken}, key, true),
		"unknown field":     post(map[string]string{"declarationId": declaration.String(), "previewId": preview.ID, "setToken": read.SetToken, "force": "yes"}, key, true),
	} {
		if response.Code < 400 || response.Code >= 500 {
			t.Errorf("%s: status=%d body=%s", name, response.Code, response.Body.String())
		}
	}
	// A token for another set is refused as stale and changes nothing.
	wrong := post(map[string]string{"declarationId": declaration.String(), "previewId": preview.ID, "setToken": strings.Repeat("0", 64)}, key, true)
	if wrong.Code != http.StatusConflict {
		t.Fatalf("wrong set token status=%d body=%s", wrong.Code, wrong.Body.String())
	}
	var assignments int
	if err = pool.QueryRow(ctx, `SELECT count(*) FROM mdm_declaration_assignments WHERE declaration_id=$1`, declaration).Scan(&assignments); err != nil || assignments != 1 {
		t.Fatalf("a refused request changed assignments=%d err=%v", assignments, err)
	}

	response := post(body, key, true)
	if response.Code != http.StatusOK {
		t.Fatalf("withdraw status=%d body=%s", response.Code, response.Body.String())
	}
	var result cohort.WithdrawalResult
	if err = json.Unmarshal(response.Body.Bytes(), &result); err != nil || result.PreviewedDevices != read.Devices || result.Withdrawn.Direct != 1 || result.PreviewID != preview.ID {
		t.Fatalf("result=%+v err=%v body=%s", result, err, response.Body.String())
	}
	replay := post(body, key, true)
	var again cohort.WithdrawalResult
	if replay.Code != http.StatusOK || json.Unmarshal(replay.Body.Bytes(), &again) != nil || again.ReceiptID != result.ReceiptID {
		t.Fatalf("replay status=%d body=%s", replay.Code, replay.Body.String())
	}
	var receipts, events int
	if err = pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM mdm_configuration_withdrawal_receipts),(SELECT count(*) FROM audit_events WHERE event_type='mdm.configuration.withdrawn')`).Scan(&receipts, &events); err != nil || receipts != 1 || events != 1 {
		t.Fatalf("receipts=%d events=%d err=%v", receipts, events, err)
	}
	// The same key for a different request is a distinct, unprocessable error.
	mismatch := post(map[string]string{"declarationId": declaration.String(), "previewId": preview.ID, "setToken": strings.Repeat("a", 64)}, key, true)
	if mismatch.Code != http.StatusUnprocessableEntity {
		t.Fatalf("key reuse status=%d body=%s", mismatch.Code, mismatch.Body.String())
	}
	// A spent preview is refused as stale under any other key.
	spent := post(body, "route-withdraw-all-key-2", true)
	if spent.Code != http.StatusConflict {
		t.Fatalf("spent preview status=%d body=%s", spent.Code, spent.Body.String())
	}
	var failure map[string]any
	if json.Unmarshal(spent.Body.Bytes(), &failure) != nil || failure["error"] != "withdrawal-preview-stale" {
		t.Fatalf("spent preview body=%s", spent.Body.String())
	}

	if removed := readOrArchive(http.MethodDelete, archivePath); removed.Code != http.StatusNoContent {
		t.Fatalf("archive after explicit withdrawal = %d %s, want 204", removed.Code, removed.Body.String())
	}
	const library = "/api/v1/mdm/builder/library"
	if list := readOrArchive(http.MethodGet, library); list.Code != http.StatusOK || strings.Contains(list.Body.String(), declaration.String()) {
		t.Fatalf("archived declaration still in library: %d %s", list.Code, list.Body.String())
	}
	profile := uuid.New()
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_profiles(id,profile_identifier,profile_uuid,display_name,raw_profile,raw_sha256,payload_types,source)
		VALUES ($1,'com.example.fixture-lifecycle',$2,'Fixture unused profile','fixture',sha256('fixture'::bytea),ARRAY['com.apple.wifi.managed'],'raw_upload')`, profile, uuid.New()); err != nil {
		t.Fatal(err)
	}
	if removed := readOrArchive(http.MethodDelete, library+"/profile/"+profile.String()); removed.Code != http.StatusNoContent {
		t.Fatalf("archive unused profile = %d %s, want 204", removed.Code, removed.Body.String())
	}
	if list := readOrArchive(http.MethodGet, library); list.Code != http.StatusOK || strings.Contains(list.Body.String(), profile.String()) {
		t.Fatalf("archived profile still in library: %d %s", list.Code, list.Body.String())
	}
	choices, err := service.Choices(ctx, f.session)
	if err != nil {
		t.Fatal(err)
	}
	for _, source := range choices.Sources {
		if source.ID == profile.String() || source.ID == declaration.String() {
			t.Fatal("archived configuration still in assignment choices")
		}
	}
	var archives, history int
	if err := pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM audit_events WHERE (event_type='mdm.declaration.archived' AND subject_id=$1
		OR event_type='mdm.profile.archived' AND subject_id=$2) AND data='{}'),
		(SELECT count(*) FROM mdm_declaration_revisions WHERE declaration_id=$1)+(SELECT count(*) FROM mdm_profiles WHERE id=$2)`, declaration, profile).Scan(&archives, &history); err != nil || archives != 2 || history < 2 {
		t.Fatalf("archive audit=%d history=%d err=%v", archives, history, err)
	}
}
