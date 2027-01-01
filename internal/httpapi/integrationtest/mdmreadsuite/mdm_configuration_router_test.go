package mdmreadsuite

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/layerread"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// This uses the production router, not a synthetic route mount. The original
// projection test supplies the deeper accepted-source/ACK/revocation witnesses.
func TestMDMConfigurationProductionRouter(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	h := startMDMDeclarationSyncHarness(t)
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := h.ApplicationPool().Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	actor, sid, enrolment := uuid.New(), uuid.New(), uuid.New()
	token := profileRemovalHTTPDigest("brewmdm.session-token/v1", bytes.Repeat([]byte{0x41}, 32))
	csrf := profileRemovalHTTPDigest("brewmdm.session-csrf/v1", bytes.Repeat([]byte{0x42}, 32))
	exec(`WITH person AS (INSERT INTO users(id,state) VALUES($1,'active') RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,'operator',false FROM person`, actor)
	exec(`INSERT INTO sessions(id,user_id,scope,token_digest,csrf_digest,fresh_at,last_seen_at,idle_expires_at,absolute_expires_at) VALUES($1,$2,'general',$3,$4,clock_timestamp(),clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '2 hours')`, sid, actor, token[:], csrf[:])
	testdb.SignIn(ctx, t, h.ApplicationPool(), sid)
	exec(`INSERT INTO mdm_devices(device_channel_id,authentication_generation) VALUES($1,gen_random_uuid())`, enrolment.String())
	exec(`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,topic,push_magic,token_hex,enabled,token_update_tally) VALUES($1,$2,$2,'device','private-topic','private-magic','aa',true,1)`, enrolment, enrolment.String())
	service, err := layerread.NewService(h.ApplicationPool(), 100)
	if err != nil {
		t.Fatal(err)
	}
	router, err := httpapi.NewRouter(httpapi.RouterConfig{
		ReleaseVersion: "configuration-router-test", Ready: mdmRouterReadiness{},
		MDMConfiguration: &httpapi.MDMConfigurationRoutesConfig{Sessions: auth.NewStore(h.ApplicationPool()), Service: service, ExpectedOrigin: "https://console.example.test", ResponseBytes: 1 << 20},
	})
	if err != nil {
		t.Fatal(err)
	}
	path := "/api/v1/mdm/enrolments/" + enrolment.String() + "/configuration"
	get := func(path string) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRecorder()
		router.ServeHTTP(r, mdmDeviceRouteRequest(http.MethodGet, path))
		return r
	}
	if metadata := get(path + "/settings"); metadata.Code != 200 {
		t.Fatalf("settings status %d %s", metadata.Code, metadata.Body)
	}
	if values := get(path + "/settings/values"); values.Code != 403 {
		t.Fatalf("operator values status %d", values.Code)
	}
	response := get(path)
	var view layerread.Configuration
	if response.Code != 200 || json.Unmarshal(response.Body.Bytes(), &view) != nil || view.EnrolmentID != enrolment.String() || view.Status != "unavailable" || len(view.Entries) != 0 {
		t.Fatalf("production configuration route=%d %s", response.Code, response.Body)
	}
	// No C1 runtime/composer flag is involved in this registration.
	spec := get("/api/v1/openapi.json")
	var document map[string]any
	if spec.Code != 200 || json.Unmarshal(spec.Body.Bytes(), &document) != nil {
		t.Fatalf("openapi=%d %s", spec.Code, spec.Body)
	}
	operation, ok := document["paths"].(map[string]any)["/api/v1/mdm/enrolments/{enrolmentId}/configuration"].(map[string]any)
	if !ok {
		t.Fatal("configuration is absent from production OpenAPI")
	}
	encoded, err := json.Marshal(operation["get"])
	if err != nil {
		t.Fatal(err)
	}
	for _, contract := range []string{`"additionalProperties":false`, `"BrowserSessionCookie"`, `"BrowserCSRFCookie"`, `"X-CSRF-Token"`, `"Sec-Fetch-Site"`, `"Sec-Fetch-Mode"`, `"400"`, `"401"`, `"403"`, `"404"`, `"503"`, `"authentication-bound-profile-evidence-unavailable"`} {
		if !bytes.Contains(encoded, []byte(contract)) {
			t.Fatalf("missing OpenAPI contract %s: %s", contract, encoded)
		}
	}
	request := mdmDeviceRouteRequest(http.MethodGet, path)
	request.Header.Del("X-CSRF-Token")
	refused := httptest.NewRecorder()
	router.ServeHTTP(refused, request)
	if refused.Code != 401 {
		t.Fatalf("production CSRF refusal=%d", refused.Code)
	}
	exec(`UPDATE users SET state='disabled' WHERE id=$1`, actor)
	if denied := get(path); denied.Code != 401 && denied.Code != 403 {
		t.Fatalf("production persisted authorization refusal=%d", denied.Code)
	}
}
