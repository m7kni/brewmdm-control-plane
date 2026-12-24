package httpapi

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/layercompose"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
	"github.com/micromdm/plist"
)

func TestMDMProfileUploadRefusesMaterialisedUUIDReuse(t *testing.T) {
	t.Parallel()
	_, token, csrf, h := productionSystemExtensionsEditorRouter(t, "operator")
	pool := h.ApplicationPool()
	validator, err := profiles.NewValidator(1 << 20)
	if err != nil {
		t.Fatal(err)
	}
	store := profiles.NewPostgresStore(pool, audit.NewPostgresAppender())
	service, err := profiles.NewService(store, validator)
	if err != nil {
		t.Fatal(err)
	}
	service.SetLayerAdapter(layercompose.NewAuthoring(pool, validator, nil))
	router, err := NewRouter(RouterConfig{ReleaseVersion: "uuid-preflight-test", Ready: mdmProfileOpenAPIReadiness{}, MDMProfiles: &MDMProfileRoutesConfig{Sessions: auth.NewStore(pool), Service: service, ExpectedOrigin: ownerEnrollmentTestOrigin, UploadBytes: 1 << 20}})
	if err != nil {
		t.Fatal(err)
	}
	const enrolment = "33333333-3333-4333-8333-333333333333"
	const initial = "First login message"
	raw, err := plist.Marshal(map[string]any{
		"PayloadType": "Configuration", "PayloadVersion": 1, "PayloadIdentifier": "com.example.login-message",
		"PayloadUUID": "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", "PayloadDisplayName": "Login message",
		"PayloadContent": []any{map[string]any{
			"PayloadType": "com.apple.loginwindow", "PayloadVersion": 1, "PayloadIdentifier": "com.example.login-message.settings",
			"PayloadUUID": "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb", "LoginwindowText": initial,
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	upload := func(body []byte, key string) *httptest.ResponseRecorder {
		req := ownerLogRequestWithCredentials(http.MethodPost, "/api/v1/mdm/profiles", bytes.NewBufferString(`{"enrolmentId":"`+enrolment+`","profile":"`+base64.StdEncoding.EncodeToString(body)+`"}`), token, csrf)
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set("Sec-Fetch-Mode", "cors")
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", ownerEnrollmentTestOrigin)
		req.Header.Set("Idempotency-Key", key)
		response := httptest.NewRecorder()
		router.ServeHTTP(response, req)
		return response
	}
	if first := upload(raw, "http-first-profile-bytes"); first.Code != http.StatusAccepted {
		t.Fatalf("original upload: %d %s", first.Code, first.Body)
	}
	worker := layercompose.NewWorker(pool, store, nil)
	t.Cleanup(func() { _ = worker.Close() })
	if err := worker.Tick(t.Context()); err != nil {
		t.Fatal(err)
	}
	var selected bool
	if err := pool.QueryRow(t.Context(), `SELECT EXISTS(SELECT 1 FROM mdm_layer_units u
JOIN mdm_profile_route_actions a ON a.assignment_id=u.profile_assignment_id AND a.profile_id=u.profile_id
WHERE u.enrolment_id=$1 AND u.compile_unit='opaque:com.example.login-message')`, enrolment).Scan(&selected); err != nil || !selected {
		t.Fatalf("original profile has no selected unit with a retained delivery action: %v", err)
	}
	changed := bytes.Replace(raw, []byte(initial), []byte("Changed login message"), 1)
	if bytes.Equal(raw, changed) {
		t.Fatal("fixture bytes did not change")
	}
	refused := upload(changed, "http-reused-profile-uuid")
	var body struct {
		Code      string `json:"error"`
		Cause     string `json:"cause"`
		Retryable *bool  `json:"retryable"`
	}
	if err := json.Unmarshal(refused.Body.Bytes(), &body); err != nil || refused.Code != http.StatusConflict || body.Code != "invalid-state" || body.Cause != "profile-uuid-reused" || body.Retryable == nil || *body.Retryable || refused.Header().Get("Link") != "" {
		t.Fatalf("changed-bytes upload: %d %s, want non-retryable profile-uuid-reused conflict without a receipt: %v", refused.Code, refused.Body, err)
	}
}
