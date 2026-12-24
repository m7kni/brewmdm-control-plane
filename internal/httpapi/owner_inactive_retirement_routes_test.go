package httpapi

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/enrolmentlife"
	"github.com/m7kni/brewmdm-protocol/go/browserauth"
)

type inactiveRouteService struct {
	err      error
	settings enrolmentlife.InactiveSettings
	updates  []enrolmentlife.InactiveSettingsUpdate
	applies  []enrolmentlife.InactiveApplyRequest
	reads    int
	halted   string
}

func (s *inactiveRouteService) Settings(context.Context, uuid.UUID, uuid.UUID) (enrolmentlife.InactiveSettings, error) {
	s.reads++
	return s.settings, s.err
}
func (s *inactiveRouteService) SetSettings(_ context.Context, u enrolmentlife.InactiveSettingsUpdate) (enrolmentlife.InactiveSettings, error) {
	s.updates = append(s.updates, u)
	return enrolmentlife.InactiveSettings{ThresholdDays: u.ThresholdDays, ExcludedGroupIDs: u.ExcludedGroupIDs, Revision: u.ExpectedRevision + 1}, s.err
}
func (s *inactiveRouteService) Candidates(context.Context, uuid.UUID, uuid.UUID) (enrolmentlife.InactiveCandidateList, error) {
	s.reads++
	return enrolmentlife.InactiveCandidateList{Enabled: true, ThresholdDays: 30, EvaluatedAt: time.Date(2026, 10, 29, 0, 0, 0, 0, time.UTC)}, s.err
}
func (s *inactiveRouteService) Apply(_ context.Context, r enrolmentlife.InactiveApplyRequest) (enrolmentlife.InactiveApplyResult, error) {
	s.applies = append(s.applies, r)
	return enrolmentlife.InactiveApplyResult{EvaluatedAt: time.Date(2026, 10, 29, 0, 0, 0, 0, time.UTC), Halted: s.halted}, s.err
}

func inactiveRouteRouter(t *testing.T, service *inactiveRouteService) http.Handler {
	t.Helper()
	router := chi.NewRouter()
	owner, session := uuid.NewString(), uuid.NewString()
	err := MountMDMInactiveRetirementRoutes(router, MDMInactiveRetirementRoutesConfig{
		ExpectedOrigin: ownerEnrollmentTestOrigin, Service: service,
		Sessions: ownerEnrollmentSessionAuthorizerFunc(func(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error) {
			return auth.Session{ID: session, UserID: owner, Scope: auth.GeneralSession}, nil
		}),
	})
	if err != nil {
		t.Fatal(err)
	}
	return router
}

// inactiveRouteRequest builds an owner request with distinct session and CSRF
// cookies. withCSRFHeader false models a GET that forgot the header.
func inactiveRouteRequest(method, path, body string, csrfHeader bool) *http.Request {
	request := httptest.NewRequest(method, path, bytes.NewBufferString(body))
	if body == "" {
		request = httptest.NewRequest(method, path, nil)
	}
	session := bytes.Repeat([]byte{0x22}, int(browserauth.BrowserAuthGeneralSessionTokenBytes))
	csrf := bytes.Repeat([]byte{0x33}, int(browserauth.BrowserAuthGeneralSessionCsrfTokenBytes))
	csrfValue := base64.RawURLEncoding.EncodeToString(csrf)
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	request.Header.Set("Sec-Fetch-Mode", "cors")
	if csrfHeader {
		request.Header.Set("X-CSRF-Token", csrfValue)
	}
	request.AddCookie(&http.Cookie{Name: "__Host-brewmdm-session", Value: base64.RawURLEncoding.EncodeToString(session), Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	request.AddCookie(&http.Cookie{Name: "__Host-brewmdm-csrf", Value: csrfValue, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	if method != http.MethodGet {
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("Origin", ownerEnrollmentTestOrigin)
	}
	return request
}

func serve(router http.Handler, request *http.Request) *httptest.ResponseRecorder {
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	return response
}

func TestInactiveRetirementReadsRequireCSRFEvenOnGETAndRejectExtras(t *testing.T) {
	t.Parallel()
	for _, path := range []string{mdmInactiveRetirementSettingsPath, mdmInactiveRetirementCandidatesPath} {
		service := &inactiveRouteService{}
		router := inactiveRouteRouter(t, service)
		if r := serve(router, inactiveRouteRequest(http.MethodGet, path, "", false)); r.Code != http.StatusUnauthorized || service.reads != 0 {
			t.Fatalf("%s without CSRF header: %d reads=%d", path, r.Code, service.reads)
		}
		response := serve(router, inactiveRouteRequest(http.MethodGet, path, "", true))
		if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "no-store" || service.reads != 1 {
			t.Fatalf("%s: %d %s cache=%q", path, response.Code, response.Body.String(), response.Header().Get("Cache-Control"))
		}
		for name, mutate := range map[string]func(*http.Request){
			"idempotency key": func(r *http.Request) { r.Header.Set("Idempotency-Key", "synthetic-read-key-0001") },
			"content type":    func(r *http.Request) { r.Header.Set("Content-Type", "application/json") },
			"encoding":        func(r *http.Request) { r.Header.Set("Content-Encoding", "gzip") },
			"foreign origin":  func(r *http.Request) { r.Header.Set("Origin", "https://other.example.test") },
			"cross site":      func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "cross-site") },
			"query":           func(r *http.Request) { r.URL.RawQuery = "limit=1" },
		} {
			request := inactiveRouteRequest(http.MethodGet, path, "", true)
			mutate(request)
			if r := serve(router, request); r.Code != http.StatusBadRequest {
				t.Fatalf("%s %s: %d", path, name, r.Code)
			}
		}
	}
}

func TestInactiveRetirementSettingsBodyContract(t *testing.T) {
	t.Parallel()
	group := uuid.NewString()
	good := `{"thresholdDays":30,"excludedGroupIds":["` + group + `"],"expectedRevision":2}`
	service := &inactiveRouteService{}
	router := inactiveRouteRouter(t, service)
	response := serve(router, inactiveRouteRequest(http.MethodPut, mdmInactiveRetirementSettingsPath, good, true))
	if response.Code != http.StatusOK || len(service.updates) != 1 || service.updates[0].ThresholdDays != 30 || service.updates[0].ExpectedRevision != 2 || service.updates[0].ExcludedGroupIDs[0].String() != group || service.updates[0].OwnerUserID == uuid.Nil {
		t.Fatalf("valid update: %d %s %+v", response.Code, response.Body.String(), service.updates)
	}
	var body struct {
		SchemaVersion int `json:"schemaVersion"`
		Settings      struct {
			ThresholdDays int `json:"thresholdDays"`
			Revision      int `json:"revision"`
		} `json:"settings"`
		MinimumDays int `json:"minimumDays"`
		MaximumDays int `json:"maximumDays"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil || body.SchemaVersion != 1 || body.Settings.Revision != 3 || body.MinimumDays != 7 || body.MaximumDays != 365 {
		t.Fatalf("response body %s err=%v", response.Body.String(), err)
	}
	service.updates = nil
	for name, request := range map[string]*http.Request{
		"idempotency key rejected": func() *http.Request {
			r := inactiveRouteRequest(http.MethodPut, mdmInactiveRetirementSettingsPath, good, true)
			r.Header.Set("Idempotency-Key", "synthetic-update-key-01")
			return r
		}(),
		"missing csrf header": inactiveRouteRequest(http.MethodPut, mdmInactiveRetirementSettingsPath, good, false),
		"unknown field":       inactiveRouteRequest(http.MethodPut, mdmInactiveRetirementSettingsPath, `{"thresholdDays":30,"excludedGroupIds":[],"expectedRevision":0,"extra":1}`, true),
		"missing field":       inactiveRouteRequest(http.MethodPut, mdmInactiveRetirementSettingsPath, `{"thresholdDays":30,"expectedRevision":0}`, true),
		"fractional days":     inactiveRouteRequest(http.MethodPut, mdmInactiveRetirementSettingsPath, `{"thresholdDays":30.5,"excludedGroupIds":[],"expectedRevision":0}`, true),
		"string days":         inactiveRouteRequest(http.MethodPut, mdmInactiveRetirementSettingsPath, `{"thresholdDays":"30","excludedGroupIds":[],"expectedRevision":0}`, true),
		"negative days":       inactiveRouteRequest(http.MethodPut, mdmInactiveRetirementSettingsPath, `{"thresholdDays":-1,"excludedGroupIds":[],"expectedRevision":0}`, true),
		"bad group id":        inactiveRouteRequest(http.MethodPut, mdmInactiveRetirementSettingsPath, `{"thresholdDays":30,"excludedGroupIds":["not-a-uuid"],"expectedRevision":0}`, true),
		"trailing json":       inactiveRouteRequest(http.MethodPut, mdmInactiveRetirementSettingsPath, good+` {}`, true),
		"wrong content type": func() *http.Request {
			r := inactiveRouteRequest(http.MethodPut, mdmInactiveRetirementSettingsPath, good, true)
			r.Header.Set("Content-Type", "text/plain")
			return r
		}(),
		"foreign origin": func() *http.Request {
			r := inactiveRouteRequest(http.MethodPut, mdmInactiveRetirementSettingsPath, good, true)
			r.Header.Set("Origin", "https://x.example.test")
			return r
		}(),
	} {
		wantStatus := http.StatusBadRequest
		if name == "missing csrf header" {
			wantStatus = http.StatusUnauthorized
		}
		if r := serve(router, request); r.Code != wantStatus || len(service.updates) != 0 {
			t.Fatalf("%s: %d updates=%d", name, r.Code, len(service.updates))
		}
	}
	for err, want := range map[error]int{enrolmentlife.ErrInvalid: http.StatusBadRequest, enrolmentlife.ErrConflict: http.StatusConflict, enrolmentlife.ErrForbidden: http.StatusForbidden, enrolmentlife.ErrUnavailable: http.StatusServiceUnavailable} {
		failing := &inactiveRouteService{err: err}
		if r := serve(inactiveRouteRouter(t, failing), inactiveRouteRequest(http.MethodPut, mdmInactiveRetirementSettingsPath, good, true)); r.Code != want {
			t.Fatalf("service error %v: status %d want %d", err, r.Code, want)
		}
	}
}

func TestInactiveRetirementConfirmContract(t *testing.T) {
	t.Parallel()
	a, b := uuid.NewString(), uuid.NewString()
	good := `{"enrolmentIds":["` + a + `","` + b + `"]}`
	service := &inactiveRouteService{}
	router := inactiveRouteRouter(t, service)
	request := inactiveRouteRequest(http.MethodPost, mdmInactiveRetirementRetirementsPath, good, true)
	request.Header.Set("Idempotency-Key", "synthetic-confirm-key-0001")
	response := serve(router, request)
	if response.Code != http.StatusOK || len(service.applies) != 1 || service.applies[0].Key != "synthetic-confirm-key-0001" || len(service.applies[0].EnrolmentIDs) != 2 || service.applies[0].SessionID == uuid.Nil {
		t.Fatalf("confirm: %d %s %+v", response.Code, response.Body.String(), service.applies)
	}
	if !strings.Contains(response.Body.String(), `"outcomes":[]`) || !strings.Contains(response.Body.String(), `"schemaVersion":1`) {
		t.Fatalf("response %s", response.Body.String())
	}
	service.applies = nil
	for name, mutate := range map[string]func(*http.Request){
		"no key":        func(r *http.Request) { r.Header.Del("Idempotency-Key") },
		"short key":     func(r *http.Request) { r.Header.Set("Idempotency-Key", "short") },
		"long key":      func(r *http.Request) { r.Header.Set("Idempotency-Key", strings.Repeat("k", 129)) },
		"spaced key":    func(r *http.Request) { r.Header.Set("Idempotency-Key", "synthetic confirm key 0001") },
		"comma key":     func(r *http.Request) { r.Header.Set("Idempotency-Key", "synthetic-confirm,key-0001") },
		"no media type": func(r *http.Request) { r.Header.Del("Content-Type") },
		"query":         func(r *http.Request) { r.URL.RawQuery = "x=1" },
	} {
		r := inactiveRouteRequest(http.MethodPost, mdmInactiveRetirementRetirementsPath, good, true)
		r.Header.Set("Idempotency-Key", "synthetic-confirm-key-0001")
		mutate(r)
		if resp := serve(router, r); resp.Code != http.StatusBadRequest || len(service.applies) != 0 {
			t.Fatalf("%s: %d applies=%d", name, resp.Code, len(service.applies))
		}
	}
	for name, body := range map[string]string{
		"empty list":  `{"enrolmentIds":[]}`,
		"bad id":      `{"enrolmentIds":["nope"]}`,
		"extra field": `{"enrolmentIds":["` + a + `"],"force":true}`,
		"missing":     `{}`,
	} {
		r := inactiveRouteRequest(http.MethodPost, mdmInactiveRetirementRetirementsPath, body, true)
		r.Header.Set("Idempotency-Key", "synthetic-confirm-key-0001")
		if resp := serve(router, r); resp.Code != http.StatusBadRequest || len(service.applies) != 0 {
			t.Fatalf("%s: %d applies=%d", name, resp.Code, len(service.applies))
		}
	}
	for err, want := range map[error]int{enrolmentlife.ErrConflict: http.StatusConflict, enrolmentlife.ErrForbidden: http.StatusForbidden, enrolmentlife.ErrInvalid: http.StatusBadRequest} {
		r := inactiveRouteRequest(http.MethodPost, mdmInactiveRetirementRetirementsPath, good, true)
		r.Header.Set("Idempotency-Key", "synthetic-confirm-key-0001")
		if resp := serve(inactiveRouteRouter(t, &inactiveRouteService{err: err}), r); resp.Code != want {
			t.Fatalf("service error %v: %d want %d", err, resp.Code, want)
		}
	}
}

func TestInactiveRetirementConfirmReportsAHaltedConfirmationAsOK(t *testing.T) {
	t.Parallel()
	good := `{"enrolmentIds":["` + uuid.NewString() + `"]}`
	request := inactiveRouteRequest(http.MethodPost, mdmInactiveRetirementRetirementsPath, good, true)
	request.Header.Set("Idempotency-Key", "synthetic-confirm-key-0001")
	response := serve(inactiveRouteRouter(t, &inactiveRouteService{halted: "forbidden"}), request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"halted":"forbidden"`) {
		t.Fatalf("halted confirmation: %d %s", response.Code, response.Body.String())
	}
}

func TestMountInactiveRetirementRoutesRefusesIncompleteConfig(t *testing.T) {
	t.Parallel()
	sessions := ownerEnrollmentSessionAuthorizerFunc(func(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error) {
		return auth.Session{}, auth.ErrSessionUnavailable
	})
	for name, config := range map[string]MDMInactiveRetirementRoutesConfig{
		"no sessions": {Service: &inactiveRouteService{}, ExpectedOrigin: ownerEnrollmentTestOrigin},
		"no service":  {Sessions: sessions, ExpectedOrigin: ownerEnrollmentTestOrigin},
		"http origin": {Sessions: sessions, Service: &inactiveRouteService{}, ExpectedOrigin: "http://control.example.test"},
	} {
		if err := MountMDMInactiveRetirementRoutes(chi.NewRouter(), config); err == nil {
			t.Fatalf("%s: mounted", name)
		}
	}
}

func TestInactiveRetirementOpenAPIDocumentsTheOwnerHeaderContracts(t *testing.T) {
	t.Parallel()
	document := map[string]any{"paths": map[string]any{}, "components": map[string]any{"schemas": map[string]any{}, "securitySchemes": map[string]any{}}}
	addMDMInactiveRetirementOpenAPI(document)
	schemas := document["components"].(map[string]any)["schemas"].(map[string]any)
	for name, schema := range schemas {
		if schema.(map[string]any)["additionalProperties"] != false {
			t.Errorf("open schema %s", name)
		}
	}
	paths := document["paths"].(map[string]any)
	for path, methods := range map[string][]string{mdmInactiveRetirementSettingsPath: {"get", "put"}, mdmInactiveRetirementCandidatesPath: {"get"}, mdmInactiveRetirementRetirementsPath: {"post"}} {
		for _, method := range methods {
			operation := paths[path].(map[string]any)[method].(map[string]any)
			parameters := operation["parameters"].([]map[string]any)
			if !openAPIParameterRequired(parameters, "X-CSRF-Token", "header") {
				t.Errorf("%s %s lacks required CSRF header (GET included)", method, path)
			}
			hasKey := openAPIParameterRequired(parameters, "Idempotency-Key", "header")
			if hasKey != (method == "post") {
				t.Errorf("%s %s Idempotency-Key declared=%v", method, path, hasKey)
			}
			for _, raw := range operation["responses"].(map[string]any) {
				if raw.(map[string]any)["headers"].(map[string]any)["Cache-Control"].(map[string]any)["schema"].(map[string]any)["const"] != "no-store" {
					t.Errorf("%s %s cacheable response", method, path)
				}
			}
		}
	}
}
