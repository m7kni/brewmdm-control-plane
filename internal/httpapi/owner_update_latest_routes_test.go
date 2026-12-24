package httpapi

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/softwareupdate"
	"github.com/m7kni/brewmdm-protocol/go/browserauth"
)

type updateLatestRouteService struct {
	err         error
	views       int
	sets        []softwareupdate.LatestSetRequest
	resolves    []softwareupdate.LatestResolveRequest
	withdrawals []softwareupdate.LatestMajorWithdrawalRequest
	sessions    []auth.Session
}

func (s *updateLatestRouteService) View(_ context.Context, session auth.Session) (softwareupdate.LatestOwnerView, error) {
	s.views++
	s.sessions = append(s.sessions, session)
	return softwareupdate.LatestOwnerView{AsOf: time.Date(2026, 10, 30, 0, 0, 0, 0, time.UTC), Catalogue: softwareupdate.CatalogueState{State: "current"}, Complete: true}, s.err
}
func (s *updateLatestRouteService) Set(_ context.Context, session auth.Session, request softwareupdate.LatestSetRequest) (softwareupdate.LatestRoleState, error) {
	s.sets = append(s.sets, request)
	s.sessions = append(s.sessions, session)
	intent := request.Intent
	return softwareupdate.LatestRoleState{Role: request.Role, Intent: &intent, IntentRevision: request.ExpectedRevision + 1}, s.err
}
func (s *updateLatestRouteService) Resolve(_ context.Context, session auth.Session, request softwareupdate.LatestResolveRequest) (softwareupdate.LatestResolveResult, error) {
	s.resolves = append(s.resolves, request)
	s.sessions = append(s.sessions, session)
	return softwareupdate.LatestResolveResult{AsOf: time.Date(2026, 10, 30, 0, 0, 0, 0, time.UTC), Catalogue: softwareupdate.CatalogueState{State: "current"}}, s.err
}

func (s *updateLatestRouteService) WithdrawMajor(_ context.Context, session auth.Session, request softwareupdate.LatestMajorWithdrawalRequest) (softwareupdate.LatestMajorWithdrawal, error) {
	s.withdrawals = append(s.withdrawals, request)
	s.sessions = append(s.sessions, session)
	return softwareupdate.LatestMajorWithdrawal{Role: request.Role, GroupKey: request.GroupKey, DeviceIDs: request.DeviceIDs, ResolutionRevision: request.ExpectedResolutionRevision + 1}, s.err
}

func updateLatestRouter(t *testing.T, service *updateLatestRouteService) http.Handler {
	t.Helper()
	router := chi.NewRouter()
	user, session := uuid.NewString(), uuid.NewString()
	err := MountMDMUpdateLatestRoutes(router, MDMUpdateLatestRoutesConfig{
		ExpectedOrigin: ownerEnrollmentTestOrigin, Service: service,
		Sessions: ownerEnrollmentSessionAuthorizerFunc(func(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error) {
			return auth.Session{ID: session, UserID: user, Scope: auth.GeneralSession}, nil
		}),
	})
	if err != nil {
		t.Fatal(err)
	}
	return router
}

// updateLatestRequest builds an owner request with distinct session and CSRF
// cookies. csrfHeader false models a GET that forgot the header.
func updateLatestRequest(method, path, body string, csrfHeader bool) *http.Request {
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

func updateLatestServe(router http.Handler, request *http.Request) *httptest.ResponseRecorder {
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	return response
}

const updateLatestKey = "synthetic-resolve-key-0001"

func TestUpdateLatestReadRequiresCSRFEvenOnGETAndRejectsExtras(t *testing.T) {
	t.Parallel()
	service := &updateLatestRouteService{}
	router := updateLatestRouter(t, service)
	if r := updateLatestServe(router, updateLatestRequest(http.MethodGet, mdmUpdateLatestPath, "", false)); r.Code != http.StatusUnauthorized || service.views != 0 {
		t.Fatalf("GET without the CSRF header: %d views=%d", r.Code, service.views)
	}
	response := updateLatestServe(router, updateLatestRequest(http.MethodGet, mdmUpdateLatestPath, "", true))
	var body struct {
		SchemaVersion    int      `json:"schemaVersion"`
		Complete         bool     `json:"complete"`
		Roles            []any    `json:"roles"`
		MaximumDelayDays int      `json:"maximumDelayDays"`
		ReasonUTF8Bytes  int      `json:"reasonUtf8Bytes"`
		MajorUpgrades    []string `json:"majorUpgrades"`
	}
	if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "no-store" || service.views != 1 || json.Unmarshal(response.Body.Bytes(), &body) != nil ||
		body.SchemaVersion != 1 || !body.Complete || body.Roles == nil || body.MaximumDelayDays != 90 || body.ReasonUTF8Bytes != 4096 || strings.Join(body.MajorUpgrades, ",") != "exclude,include" {
		t.Fatalf("GET: %d %s cache=%q", response.Code, response.Body.String(), response.Header().Get("Cache-Control"))
	}
	if service.sessions[0].ID == "" || service.sessions[0].UserID == "" {
		t.Fatal("the service did not receive the browser session")
	}
	for name, mutate := range map[string]func(*http.Request){
		"idempotency key": func(r *http.Request) { r.Header.Set("Idempotency-Key", updateLatestKey) },
		"content type":    func(r *http.Request) { r.Header.Set("Content-Type", "application/json") },
		"encoding":        func(r *http.Request) { r.Header.Set("Content-Encoding", "gzip") },
		"foreign origin":  func(r *http.Request) { r.Header.Set("Origin", "https://other.example.test") },
		"cross site":      func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "cross-site") },
		"query":           func(r *http.Request) { r.URL.RawQuery = "role=laptop" },
	} {
		request := updateLatestRequest(http.MethodGet, mdmUpdateLatestPath, "", true)
		mutate(request)
		if r := updateLatestServe(router, request); r.Code != http.StatusBadRequest {
			t.Fatalf("GET %s: %d", name, r.Code)
		}
	}
	if service.views != 1 {
		t.Fatalf("a refused GET reached the service: %d", service.views)
	}
}

func TestUpdateLatestSetBodyAndHeaderContract(t *testing.T) {
	t.Parallel()
	path := "/api/v1/mdm/update-latest/laptop"
	good := `{"delayDays":1,"deadlineTime":"17:00:00","majorUpgrades":"exclude","expectedRevision":2}`
	service := &updateLatestRouteService{}
	router := updateLatestRouter(t, service)
	response := updateLatestServe(router, updateLatestRequest(http.MethodPut, path, good, true))
	if response.Code != http.StatusOK || len(service.sets) != 1 || service.sets[0].Role != "laptop" || service.sets[0].ExpectedRevision != 2 ||
		service.sets[0].Intent != (softwareupdate.LatestIntent{DelayDays: 1, DeadlineTime: "17:00:00", MajorUpgrades: "exclude"}) {
		t.Fatalf("valid set: %d %s %+v", response.Code, response.Body.String(), service.sets)
	}
	var body struct {
		SchemaVersion int `json:"schemaVersion"`
		Cohort        struct {
			Role           string `json:"role"`
			IntentRevision int    `json:"intentRevision"`
		} `json:"cohort"`
	}
	if json.Unmarshal(response.Body.Bytes(), &body) != nil || body.SchemaVersion != 1 || body.Cohort.Role != "laptop" || body.Cohort.IntentRevision != 3 || response.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("set response: %s", response.Body.String())
	}
	// BMC-0440: an omitted mode is the default, include; an explicit exclude is
	// passed through unchanged (asserted above).
	unset := `{"delayDays":1,"deadlineTime":"17:00:00","expectedRevision":2}`
	if r := updateLatestServe(router, updateLatestRequest(http.MethodPut, path, unset, true)); r.Code != http.StatusOK || len(service.sets) != 2 ||
		service.sets[1].Intent != (softwareupdate.LatestIntent{DelayDays: 1, DeadlineTime: "17:00:00", MajorUpgrades: softwareupdate.MajorUpgradesInclude}) {
		t.Fatalf("set without a mode: %d %s %+v", r.Code, r.Body.String(), service.sets)
	}
	service.sets = service.sets[:1]
	// A set is replace-with-revision: an Idempotency-Key is refused.
	withKey := updateLatestRequest(http.MethodPut, path, good, true)
	withKey.Header.Set("Idempotency-Key", updateLatestKey)
	if r := updateLatestServe(router, withKey); r.Code != http.StatusBadRequest || len(service.sets) != 1 {
		t.Fatalf("set with an Idempotency-Key: %d sets=%d", r.Code, len(service.sets))
	}
	for name, mutate := range map[string]func(*http.Request){
		"no csrf":        func(r *http.Request) { r.Header.Del("X-CSRF-Token") },
		"foreign origin": func(r *http.Request) { r.Header.Set("Origin", "https://other.example.test") },
		"content type":   func(r *http.Request) { r.Header.Set("Content-Type", "text/plain") },
		"encoding":       func(r *http.Request) { r.Header.Set("Content-Encoding", "gzip") },
		"query":          func(r *http.Request) { r.URL.RawQuery = "x=1" },
	} {
		request := updateLatestRequest(http.MethodPut, path, good, true)
		mutate(request)
		if r := updateLatestServe(router, request); r.Code != http.StatusBadRequest && r.Code != http.StatusUnauthorized {
			t.Fatalf("set %s: %d", name, r.Code)
		}
	}
	for name, bad := range map[string]string{
		"missing field":  `{"delayDays":1,"deadlineTime":"17:00:00","majorUpgrades":"exclude"}`,
		"extra field":    `{"delayDays":1,"deadlineTime":"17:00:00","majorUpgrades":"exclude","expectedRevision":0,"reason":"x"}`,
		"duplicate key":  `{"delayDays":1,"delayDays":2,"deadlineTime":"17:00:00","majorUpgrades":"exclude","expectedRevision":0}`,
		"string delay":   `{"delayDays":"1","deadlineTime":"17:00:00","majorUpgrades":"exclude","expectedRevision":0}`,
		"fraction":       `{"delayDays":1.5,"deadlineTime":"17:00:00","majorUpgrades":"exclude","expectedRevision":0}`,
		"number time":    `{"delayDays":1,"deadlineTime":170000,"majorUpgrades":"exclude","expectedRevision":0}`,
		"negative rev":   `{"delayDays":1,"deadlineTime":"17:00:00","majorUpgrades":"exclude","expectedRevision":-1}`,
		"null mode":      `{"delayDays":1,"deadlineTime":"17:00:00","majorUpgrades":null,"expectedRevision":0}`,
		"trailing value": good + `{}`,
		"not an object":  `[]`,
	} {
		before := len(service.sets)
		if r := updateLatestServe(router, updateLatestRequest(http.MethodPut, path, bad, true)); r.Code != http.StatusBadRequest || len(service.sets) != before {
			t.Fatalf("%s: %d sets=%d", name, r.Code, len(service.sets))
		}
	}
}

func TestUpdateLatestResolveBodyAndHeaderContract(t *testing.T) {
	t.Parallel()
	ack := `{"version":"27.0.1","beforeDeadline":"2026-10-08T03:00:00","afterDeadline":"2026-10-18T03:00:00","reason":"approved by change control"}`
	good := `{"acknowledgements":{"laptop":` + ack + `,"server":null}}`
	service := &updateLatestRouteService{}
	router := updateLatestRouter(t, service)
	request := func(body string) *http.Request {
		r := updateLatestRequest(http.MethodPost, mdmUpdateLatestResolvePath, body, true)
		r.Header.Set("Idempotency-Key", updateLatestKey)
		return r
	}
	response := updateLatestServe(router, request(good))
	if response.Code != http.StatusOK || len(service.resolves) != 1 || service.resolves[0].Acknowledgements["laptop"] != (softwareupdate.LatestAcknowledgement{LatestHold: softwareupdate.LatestHold{Version: "27.0.1", BeforeDeadline: "2026-10-08T03:00:00", AfterDeadline: "2026-10-18T03:00:00"}, Reason: "approved by change control"}) || len(service.resolves[0].Acknowledgements) != 1 {
		t.Fatalf("valid resolve: %d %s %+v", response.Code, response.Body.String(), service.resolves)
	}
	var body struct {
		SchemaVersion int   `json:"schemaVersion"`
		Roles         []any `json:"roles"`
	}
	if json.Unmarshal(response.Body.Bytes(), &body) != nil || body.SchemaVersion != 1 || body.Roles == nil {
		t.Fatalf("resolve response: %s", response.Body.String())
	}
	if r := updateLatestServe(router, request(`{"acknowledgements":{}}`)); r.Code != http.StatusOK || len(service.resolves) != 2 || len(service.resolves[1].Acknowledgements) != 0 {
		t.Fatalf("empty resolve: %d %s", r.Code, r.Body.String())
	}
	// The Idempotency-Key is required on the POST, at least 16 characters, and one visible value.
	for name, mutate := range map[string]func(*http.Request){
		"missing key": func(r *http.Request) { r.Header.Del("Idempotency-Key") },
		"short key":   func(r *http.Request) { r.Header.Set("Idempotency-Key", "short-key-15chr") },
		"long key":    func(r *http.Request) { r.Header.Set("Idempotency-Key", strings.Repeat("k", 129)) },
		"spaced key":  func(r *http.Request) { r.Header.Set("Idempotency-Key", "synthetic resolve key 0001") },
		"two keys":    func(r *http.Request) { r.Header.Add("Idempotency-Key", "synthetic-resolve-key-0002") },
		"no csrf":     func(r *http.Request) { r.Header.Del("X-CSRF-Token") },
		"content":     func(r *http.Request) { r.Header.Set("Content-Type", "text/plain") },
	} {
		r := request(good)
		mutate(r)
		before := len(service.resolves)
		if got := updateLatestServe(router, r); (got.Code != http.StatusBadRequest && got.Code != http.StatusUnauthorized) || len(service.resolves) != before {
			t.Fatalf("resolve %s: %d", name, got.Code)
		}
	}
	for name, bad := range map[string]string{
		"missing acknowledgements": `{}`,
		"unknown cohort":           `{"acknowledgements":{"kiosk":null}}`,
		"current major":            `{"acknowledgements":{},"currentMajor":"27"}`,
		"partial ack":              `{"acknowledgements":{"laptop":{"version":"27.0.1","reason":"x"}}}`,
		"extra ack key":            `{"acknowledgements":{"laptop":{"version":"27.0.1","beforeDeadline":"2026-10-08T03:00:00","afterDeadline":"2026-10-18T03:00:00","reason":"x","by":"y"}}}`,
		"duplicate role":           `{"acknowledgements":{"laptop":null,"laptop":null}}`,
		"number ack":               `{"acknowledgements":{"laptop":1}}`,
		"array":                    `[]`,
	} {
		before := len(service.resolves)
		if r := updateLatestServe(router, request(bad)); r.Code != http.StatusBadRequest || len(service.resolves) != before {
			t.Fatalf("%s: %d", name, r.Code)
		}
	}
}

func TestUpdateLatestMapsServiceFailuresToTheClosedFailureSet(t *testing.T) {
	t.Parallel()
	for name, want := range map[string]struct {
		err    error
		status int
	}{
		"invalid request": {softwareupdate.ErrLatestRequestInvalid, http.StatusBadRequest},
		"invalid intent":  {softwareupdate.ErrLatestIntentInvalid, http.StatusBadRequest},
		"unknown role":    {softwareupdate.ErrLatestUnknownRole, http.StatusBadRequest},
		"forbidden":       {softwareupdate.ErrLatestForbidden, http.StatusForbidden},
		"conflict":        {softwareupdate.ErrLatestConflict, http.StatusConflict},
		"not found":       {softwareupdate.ErrLatestNotFound, http.StatusConflict},
		"database":        {errors.New("pq: relation mdm_update_latest_intents does not exist"), http.StatusServiceUnavailable},
	} {
		service := &updateLatestRouteService{err: want.err}
		router := updateLatestRouter(t, service)
		set := updateLatestRequest(http.MethodPut, "/api/v1/mdm/update-latest/server", `{"delayDays":1,"deadlineTime":"17:00:00","majorUpgrades":"include","expectedRevision":0}`, true)
		resolve := updateLatestRequest(http.MethodPost, mdmUpdateLatestResolvePath, `{"acknowledgements":{}}`, true)
		resolve.Header.Set("Idempotency-Key", updateLatestKey)
		for path, request := range map[string]*http.Request{"get": updateLatestRequest(http.MethodGet, mdmUpdateLatestPath, "", true), "put": set, "post": resolve} {
			response := updateLatestServe(router, request)
			if response.Code != want.status || strings.Contains(response.Body.String(), "relation") || strings.Contains(response.Body.String(), "pq:") {
				t.Fatalf("%s %s: %d %s", name, path, response.Code, response.Body.String())
			}
		}
	}
}

func TestUpdateLatestRoutesNeedCompleteDependencies(t *testing.T) {
	t.Parallel()
	if err := MountMDMUpdateLatestRoutes(chi.NewRouter(), MDMUpdateLatestRoutesConfig{ExpectedOrigin: ownerEnrollmentTestOrigin}); err == nil {
		t.Fatal("mounted without sessions or a service")
	}
	if err := MountMDMUpdateLatestRoutes(chi.NewRouter(), MDMUpdateLatestRoutesConfig{Service: &updateLatestRouteService{}, ExpectedOrigin: "http://insecure.example.test",
		Sessions: ownerEnrollmentSessionAuthorizerFunc(func(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error) {
			return auth.Session{}, errors.New("unused")
		})}); err == nil {
		t.Fatal("mounted on a non-HTTPS origin")
	}
}

func TestUpdateLatestOpenAPIDescribesTheOwnerHeaderContractAndBounds(t *testing.T) {
	t.Parallel()
	document := map[string]any{"paths": map[string]any{}, "components": map[string]any{}}
	limits, err := adminapi.LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	addMDMUpdateLatestOpenAPI(document, limits)
	paths := document["paths"].(map[string]any)
	for path, methods := range map[string][]string{mdmUpdateLatestPath: {"get"}, mdmUpdateLatestRolePath: {"put"}, mdmUpdateLatestResolvePath: {"post"}} {
		item, ok := paths[path].(map[string]any)
		if !ok {
			t.Fatalf("%s is not documented", path)
		}
		for _, method := range methods {
			operation, ok := item[method].(map[string]any)
			if !ok {
				t.Fatalf("%s %s is not documented", method, path)
			}
			names := map[string]bool{}
			for _, parameter := range operation["parameters"].([]map[string]any) {
				names[parameter["name"].(string)] = true
			}
			if !names["X-CSRF-Token"] || names["Idempotency-Key"] != (method == "post") {
				t.Fatalf("%s %s headers: %v", method, path, names)
			}
		}
	}
	raw, _ := json.Marshal(document)
	if strings.Contains(string(raw), `"required":null`) {
		t.Fatal(`OpenAPI publishes a null "required" member`)
	}
	for _, want := range []string{`"maximum":90`, `"maxLength":4096`} {
		if !strings.Contains(string(raw), want) {
			t.Fatalf("OpenAPI lacks %s", want)
		}
	}
	// BMC-0440: the set request may omit majorUpgrades, whose default is include.
	set := document["components"].(map[string]any)["schemas"].(map[string]any)["MDMUpdateLatestSetRequest"].(map[string]any)
	for _, name := range set["required"].([]string) {
		if name == "majorUpgrades" {
			t.Fatal("the set request still requires majorUpgrades")
		}
	}
	if mode := set["properties"].(map[string]any)["majorUpgrades"].(map[string]any); mode["default"] != softwareupdate.MajorUpgradesInclude {
		t.Fatalf("set request majorUpgrades default = %v", mode["default"])
	}
}

// The console parses these fixtures with exact-key parsers. Each must decode
// into the very types the routes encode, with no unknown member, and encode
// back to the same document, so a server field cannot move without the console
// fixtures (and so the parsers) moving with it.
func TestUpdateLatestConsoleFixturesAreTheRouteWireShape(t *testing.T) {
	t.Parallel()
	type resolveBody struct {
		SchemaVersion int `json:"schemaVersion"`
		softwareupdate.LatestResolveResult
	}
	type setBody struct {
		SchemaVersion int                            `json:"schemaVersion"`
		Cohort        softwareupdate.LatestRoleState `json:"cohort"`
	}
	for file, target := range map[string]any{
		"view.fixture.json":         &mdmUpdateLatestViewBody{},
		"view-grouped.fixture.json": &mdmUpdateLatestViewBody{},
		"resolve.fixture.json":      &resolveBody{},
		"set-server.fixture.json":   &setBody{},
	} {
		// #nosec G304 -- fixed fixture names under the repository.
		raw, err := os.ReadFile(filepath.Join("..", "..", "web", "src", "features", "mdm-update-latest", file))
		if err != nil {
			t.Fatal(err)
		}
		decoder := json.NewDecoder(bytes.NewReader(raw))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(target); err != nil {
			t.Fatalf("%s does not decode into the route type: %v", file, err)
		}
		encoded, err := json.Marshal(target)
		if err != nil {
			t.Fatal(err)
		}
		var want, got any
		if json.Unmarshal(raw, &want) != nil || json.Unmarshal(encoded, &got) != nil || !reflect.DeepEqual(want, got) {
			t.Fatalf("%s is not what the route encodes:\nfixture %s\nroute   %s", file, raw, encoded)
		}
	}
}
