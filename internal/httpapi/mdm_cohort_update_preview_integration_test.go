package httpapi

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/softwareupdate"
)

func TestCohortUpdatePreviewRouteKeepsOwnerReadContract(t *testing.T) {
	t.Parallel()
	f, service, _, _, call := cohortHTTPFixture(t)
	router := chi.NewRouter()
	if err := MountMDMCohortRoutes(router, MDMCohortRoutesConfig{Sessions: auth.NewStore(f.h.ApplicationPool()), Service: service, ExpectedOrigin: ownerEnrollmentTestOrigin}); err != nil {
		t.Fatal(err)
	}
	const path = "/api/v1/mdm/cohorts/update-preview"

	if response := call(http.MethodGet, path, nil, false); response.Code != http.StatusUnauthorized {
		t.Fatalf("no browser credentials: %d %s", response.Code, response.Body.String())
	}
	response := call(http.MethodGet, path, nil, true)
	if response.Code != http.StatusOK || !strings.Contains(response.Header().Get("Cache-Control"), "no-store") {
		t.Fatalf("authorised read: %d cache=%q body=%s", response.Code, response.Header().Get("Cache-Control"), response.Body.String())
	}
	var preview softwareupdate.Preview
	if err := json.Unmarshal(response.Body.Bytes(), &preview); err != nil {
		t.Fatal(err)
	}
	if !preview.Complete || len(preview.Devices) != 1 || preview.Devices[0].Role != "server" || preview.Devices[0].Applicability.State != "no-enforcement" || preview.Devices[0].BootstrapToken.State != "unknown" || preview.Catalogue.State != "unavailable" {
		t.Fatalf("unexpected preview: %s", response.Body.String())
	}
	var shape map[string]json.RawMessage
	if err := json.Unmarshal(response.Body.Bytes(), &shape); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"asOf", "complete", "catalogue", "policies", "roles", "devices"} {
		if _, ok := shape[key]; !ok {
			t.Fatalf("response lost %q: %s", key, response.Body.String())
		}
	}

	csrf := base64.RawURLEncoding.EncodeToString(f.csrf)
	session := "__Host-brewmdm-session=" + base64.RawURLEncoding.EncodeToString(f.token)
	raw := func(mutate func(*http.Request)) int {
		request := httptest.NewRequest(http.MethodGet, path, nil)
		request.Header.Set("Sec-Fetch-Site", "same-origin")
		request.Header.Set("Sec-Fetch-Mode", "cors")
		request.Header.Set("Cookie", session+"; __Host-brewmdm-csrf="+csrf)
		request.Header.Set("X-CSRF-Token", csrf)
		mutate(request)
		recorder := httptest.NewRecorder()
		router.ServeHTTP(recorder, request)
		return recorder.Code
	}
	for name, test := range map[string]struct {
		mutate func(*http.Request)
		want   int
	}{
		"baseline":             {func(*http.Request) {}, http.StatusOK},
		"csrf header omitted":  {func(r *http.Request) { r.Header.Del("X-CSRF-Token") }, http.StatusUnauthorized},
		"csrf header wrong":    {func(r *http.Request) { r.Header.Set("X-CSRF-Token", base64.RawURLEncoding.EncodeToString(f.token)) }, http.StatusUnauthorized},
		"csrf cookie omitted":  {func(r *http.Request) { r.Header.Set("Cookie", session) }, http.StatusUnauthorized},
		"cross-site":           {func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "cross-site") }, http.StatusBadRequest},
		"fetch mode omitted":   {func(r *http.Request) { r.Header.Del("Sec-Fetch-Mode") }, http.StatusBadRequest},
		"query string":         {func(r *http.Request) { r.URL.RawQuery = "cursor=x" }, http.StatusBadRequest},
		"content type present": {func(r *http.Request) { r.Header.Set("Content-Type", "application/json") }, http.StatusBadRequest},
		"idempotency key":      {func(r *http.Request) { r.Header.Set("Idempotency-Key", "0123456789abcdef") }, http.StatusBadRequest},
	} {
		if got := raw(test.mutate); got != test.want {
			t.Fatalf("%s: got %d want %d", name, got, test.want)
		}
	}
	if response := call(http.MethodPost, path, map[string]string{}, true); response.Code != http.StatusMethodNotAllowed {
		t.Fatalf("the preview must not accept a write: %d", response.Code)
	}

	eligible, ineligible := uuid.New(), uuid.New()
	for _, id := range []uuid.UUID{eligible, ineligible} {
		pool := f.h.MigrationPool()
		if _, err := pool.Exec(t.Context(), `INSERT INTO mdm_devices(device_channel_id,platform,model_family,operating_system,os_version,authentication_generation) VALUES($1,'ios','iPhone','iOS','26.1',gen_random_uuid())`, id.String()); err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Exec(t.Context(), `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,supervised,topic,push_magic,token_hex,token_update_tally) VALUES($1,$2,$2,'device',true,$3,'fixture-topic','fixture-magic','aa',1)`, id, id.String(), id == eligible); err != nil {
			t.Fatal(err)
		}
	}
	response = call(http.MethodGet, path, nil, true)
	var wire struct {
		Devices []struct {
			ID                         uuid.UUID `json:"id"`
			NeedsDeclarativeEnablement bool      `json:"needsDeclarativeEnablement"`
		} `json:"devices"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &wire); response.Code != http.StatusOK || err != nil {
		t.Fatalf("mobile preview status=%d: %v", response.Code, err)
	}
	marked := []uuid.UUID{}
	seenIneligible := false
	for _, device := range wire.Devices {
		if device.ID == ineligible {
			seenIneligible = true
		}
		if device.NeedsDeclarativeEnablement {
			marked = append(marked, device.ID)
		}
	}
	if !seenIneligible {
		t.Fatal("the unsupervised iPhone was missing from the preview")
	}
	if len(marked) != 1 || marked[0] != eligible {
		t.Fatalf("eligible iPhone should be the only device offered DDM enablement: %v", marked)
	}
}
