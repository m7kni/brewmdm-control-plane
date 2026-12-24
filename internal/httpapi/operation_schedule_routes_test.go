package httpapi

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/schedule"
	"github.com/m7kni/brewmdm-protocol/go/browserauth"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

const operationScheduleTestOrigin = "https://control.example.test"

type operationScheduleSessionAuthorizerFunc func(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error)

func (fn operationScheduleSessionAuthorizerFunc) AuthorizeSession(ctx context.Context, sessionToken, csrfToken []byte, scope authz.SessionScope) (auth.Session, error) {
	return fn(ctx, sessionToken, csrfToken, scope)
}

type operationScheduleServiceStub struct {
	create func(context.Context, schedule.CreateInput) (schedule.Schedule, error)
	list   func(context.Context, schedule.ListInput) (schedule.Page, error)
	read   func(context.Context, auth.Session, string) (schedule.Schedule, error)
	cancel func(context.Context, auth.Session, string, string) (schedule.Schedule, error)
}

func (stub operationScheduleServiceStub) Create(ctx context.Context, input schedule.CreateInput) (schedule.Schedule, error) {
	return stub.create(ctx, input)
}

func (stub operationScheduleServiceStub) List(ctx context.Context, input schedule.ListInput) (schedule.Page, error) {
	return stub.list(ctx, input)
}

func (stub operationScheduleServiceStub) Read(ctx context.Context, session auth.Session, scheduleID string) (schedule.Schedule, error) {
	return stub.read(ctx, session, scheduleID)
}

func (stub operationScheduleServiceStub) Cancel(ctx context.Context, session auth.Session, scheduleID, idempotencyKey string) (schedule.Schedule, error) {
	return stub.cancel(ctx, session, scheduleID, idempotencyKey)
}

func TestOperationScheduleCreateBindsClosedUTCIntentAndFrozenSelector(t *testing.T) {
	t.Parallel()
	session := operationScheduleSession()
	wantNotBefore := time.Date(2026, 8, 9, 1, 2, 3, 0, time.UTC)
	wantNotAfter := wantNotBefore.Add(time.Hour)
	endpointID := "33333333-3333-4333-8333-333333333333"
	called := false
	service := completeOperationScheduleStub()
	service.create = func(_ context.Context, input schedule.CreateInput) (schedule.Schedule, error) {
		called = true
		if input.Session != session || input.Operation != protocol.HomebrewPolicyOperationV1Install || input.Target.Kind != "formula" || input.Target.Identity != "homebrew/core/tree" {
			t.Fatalf("Create input command/session = %#v", input)
		}
		if len(input.Selector.EndpointIDs) != 1 || input.Selector.EndpointIDs[0] != endpointID || input.Selector.GroupID != "" || input.Selector.GroupRevision != 0 {
			t.Fatalf("Create selector = %#v", input.Selector)
		}
		if !input.NotBefore.Equal(wantNotBefore) || !input.NotAfter.Equal(wantNotAfter) || input.IdempotencyKey != "schedule-key" {
			t.Fatalf("Create window/idempotency = %#v", input)
		}
		return operationScheduleFixture(endpointID, wantNotBefore, wantNotAfter), nil
	}
	router := operationScheduleTestRouter(t, service, 1<<20)
	body := `{"schemaVersion":1,"operation":{"kind":"homebrew-install","target":{"kind":"formula","identity":"homebrew/core/tree"}},"targetEndpointIds":["` + endpointID + `"],"notBefore":"2026-08-09T01:02:03Z","notAfter":"2026-08-09T02:02:03Z"}`
	request := operationScheduleRequest(http.MethodPost, "/api/v1/operation-schedules", body)
	request.Header.Set("Idempotency-Key", "schedule-key")
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusCreated || !called {
		t.Fatalf("create = %d called=%t body=%s", response.Code, called, response.Body.String())
	}
	if response.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("Cache-Control = %q", response.Header().Get("Cache-Control"))
	}
}

func TestOperationScheduleCreateRequiresExplicitCaskUpgradePolicy(t *testing.T) {
	t.Parallel()
	policy := protocol.HomebrewCaskUpgradePolicyV1IncludeSelfUpdating
	for _, test := range []struct {
		name, body string
		status     int
		called     bool
	}{
		{name: "cask upgrade with policy", body: `{"schemaVersion":1,"operation":{"kind":"homebrew-upgrade","target":{"kind":"cask","identity":"homebrew/cask/example"},"caskUpgradePolicy":"include-self-updating"},"targetEndpointIds":["33333333-3333-4333-8333-333333333333"],"notBefore":"2026-08-09T01:02:03Z","notAfter":"2026-08-09T02:02:03Z"}`, status: http.StatusCreated, called: true},
		{name: "cask upgrade without policy", body: `{"schemaVersion":1,"operation":{"kind":"homebrew-upgrade","target":{"kind":"cask","identity":"homebrew/cask/example"}},"targetEndpointIds":["33333333-3333-4333-8333-333333333333"],"notBefore":"2026-08-09T01:02:03Z","notAfter":"2026-08-09T02:02:03Z"}`, status: http.StatusBadRequest},
		{name: "formula with cask policy", body: `{"schemaVersion":1,"operation":{"kind":"homebrew-upgrade","target":{"kind":"formula","identity":"homebrew/core/tree"},"caskUpgradePolicy":"include-self-updating"},"targetEndpointIds":["33333333-3333-4333-8333-333333333333"],"notBefore":"2026-08-09T01:02:03Z","notAfter":"2026-08-09T02:02:03Z"}`, status: http.StatusBadRequest},
	} {
		t.Run(test.name, func(t *testing.T) {
			called := false
			service := completeOperationScheduleStub()
			service.create = func(_ context.Context, input schedule.CreateInput) (schedule.Schedule, error) {
				called = true
				if input.CaskUpgradePolicy == nil || *input.CaskUpgradePolicy != policy {
					t.Fatalf("cask upgrade policy = %#v, want %q", input.CaskUpgradePolicy, policy)
				}
				result := operationScheduleFixture("33333333-3333-4333-8333-333333333333", time.Date(2026, 8, 9, 1, 2, 3, 0, time.UTC), time.Date(2026, 8, 9, 2, 2, 3, 0, time.UTC))
				result.Operation, result.PackageKind, result.PackageIdentity, result.CaskUpgradePolicy = "upgrade", "cask", "homebrew/cask/example", &policy
				return result, nil
			}
			router := operationScheduleTestRouter(t, service, 1<<20)
			request := operationScheduleRequest(http.MethodPost, "/api/v1/operation-schedules", test.body)
			request.Header.Set("Idempotency-Key", "schedule-cask-upgrade-key")
			response := httptest.NewRecorder()
			router.ServeHTTP(response, request)
			if response.Code != test.status || called != test.called {
				t.Fatalf("cask schedule = %d called=%t body=%s", response.Code, called, response.Body.String())
			}
		})
	}
}

func TestOperationScheduleListPassesEveryClosedControl(t *testing.T) {
	t.Parallel()
	want := schedule.ListInput{
		Session: operationScheduleSession(), Search: "homebrew/core/tree", State: "pending",
		Sort: schedule.ListSortNotBefore, Direction: schedule.SortAscending, Cursor: "opaque-cursor",
	}
	called := false
	service := completeOperationScheduleStub()
	service.list = func(_ context.Context, input schedule.ListInput) (schedule.Page, error) {
		called = true
		if input != want {
			t.Fatalf("List input = %#v, want %#v", input, want)
		}
		fixture := operationScheduleFixture("33333333-3333-4333-8333-333333333333", time.Date(2026, 8, 9, 1, 2, 3, 0, time.UTC), time.Date(2026, 8, 9, 2, 2, 3, 0, time.UTC))
		return schedule.Page{Items: []schedule.ScheduleSummary{{
			ID: fixture.ID, CreatorUserID: fixture.CreatorUserID, Operation: fixture.Operation,
			PackageKind: fixture.PackageKind, PackageIdentity: fixture.PackageIdentity, TargetCount: 1,
			NotBefore: fixture.NotBefore, NotAfter: fixture.NotAfter, State: fixture.State, CreatedAt: fixture.CreatedAt,
		}}}, nil
	}
	router := operationScheduleTestRouter(t, service, 1<<20)
	request := operationScheduleRequest(http.MethodGet, "/api/v1/operation-schedules?search=homebrew%2Fcore%2Ftree&state=pending&sort=notBefore&direction=asc&cursor=opaque-cursor", "")
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !called {
		t.Fatalf("list = %d called=%t body=%s", response.Code, called, response.Body.String())
	}
}

func TestOperationScheduleReadRejectsUnboundedTerminalReasonFromDependency(t *testing.T) {
	t.Parallel()
	scheduleID := "44444444-4444-4444-8444-444444444444"
	notBefore := time.Date(2026, 8, 9, 1, 2, 3, 0, time.UTC)
	result := operationScheduleFixture("33333333-3333-4333-8333-333333333333", notBefore, notBefore.Add(time.Hour))
	result.State = "failed"
	reason := "database driver leaked free-text material"
	terminalAt := notBefore.Add(time.Minute)
	result.TerminalReason, result.TerminalAt = &reason, &terminalAt
	service := completeOperationScheduleStub()
	service.read = func(context.Context, auth.Session, string) (schedule.Schedule, error) { return result, nil }
	router := operationScheduleTestRouter(t, service, 1<<20)
	response := httptest.NewRecorder()
	router.ServeHTTP(response, operationScheduleRequest(http.MethodGet, "/api/v1/operation-schedules/"+scheduleID, ""))
	if response.Code != http.StatusServiceUnavailable {
		t.Fatalf("read with unbounded reason = %d, want 503: %s", response.Code, response.Body.String())
	}
}

func TestOperationScheduleReadRejectsNonUTCProjectionFromDependency(t *testing.T) {
	t.Parallel()
	zone := time.FixedZone("unexpected-offset", 60*60)
	notBefore := time.Date(2026, 8, 9, 1, 2, 3, 0, zone)
	result := operationScheduleFixture("33333333-3333-4333-8333-333333333333", notBefore, notBefore.Add(time.Hour))
	service := completeOperationScheduleStub()
	service.read = func(context.Context, auth.Session, string) (schedule.Schedule, error) { return result, nil }
	response := httptest.NewRecorder()
	operationScheduleTestRouter(t, service, 1<<20).ServeHTTP(response, operationScheduleRequest(http.MethodGet, "/api/v1/operation-schedules/"+result.ID, ""))
	if response.Code != http.StatusServiceUnavailable {
		t.Fatalf("read with non-UTC projection = %d, want 503: %s", response.Code, response.Body.String())
	}
}

func TestOperationScheduleRoutesRejectOpenOrAmbiguousWireShapes(t *testing.T) {
	t.Parallel()
	service := completeOperationScheduleStub()
	router := operationScheduleTestRouter(t, service, 1<<20)
	base := `"schemaVersion":1,"operation":{"kind":"homebrew-install","target":{"kind":"formula","identity":"homebrew/core/tree"}},"notBefore":"2026-08-09T01:02:03Z","notAfter":"2026-08-09T02:02:03Z"`
	for _, test := range []struct {
		name, method, target, body string
		idempotency                bool
	}{
		{name: "unknown body field", method: http.MethodPost, target: "/api/v1/operation-schedules", body: `{` + base + `,"targetEndpointIds":["33333333-3333-4333-8333-333333333333"],"extra":true}`, idempotency: true},
		{name: "both target selectors", method: http.MethodPost, target: "/api/v1/operation-schedules", body: `{` + base + `,"targetEndpointIds":["33333333-3333-4333-8333-333333333333"],"targetGroup":{"groupId":"55555555-5555-4555-8555-555555555555","revision":1}}`, idempotency: true},
		{name: "non UTC window", method: http.MethodPost, target: "/api/v1/operation-schedules", body: `{"schemaVersion":1,"operation":{"kind":"homebrew-install","target":{"kind":"formula","identity":"homebrew/core/tree"}},"targetEndpointIds":["33333333-3333-4333-8333-333333333333"],"notBefore":"2026-08-09T01:02:03+01:00","notAfter":"2026-08-09T02:02:03+01:00"}`, idempotency: true},
		{name: "unknown query", method: http.MethodGet, target: "/api/v1/operation-schedules?role=owner"},
		{name: "duplicate query", method: http.MethodGet, target: "/api/v1/operation-schedules?state=pending&state=failed"},
		{name: "unpaired sort", method: http.MethodGet, target: "/api/v1/operation-schedules?sort=createdAt"},
		{name: "read query", method: http.MethodGet, target: "/api/v1/operation-schedules/44444444-4444-4444-8444-444444444444?search=x"},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := operationScheduleRequest(test.method, test.target, test.body)
			if test.idempotency {
				request.Header.Set("Idempotency-Key", "key")
			}
			response := httptest.NewRecorder()
			router.ServeHTTP(response, request)
			if response.Code != http.StatusBadRequest {
				t.Fatalf("status = %d, want 400: %s", response.Code, response.Body.String())
			}
		})
	}
}

func TestOperationScheduleFailuresUseBoundedHTTPClasses(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name string
		err  error
		want int
	}{
		{name: "invalid", err: schedule.ErrInvalid, want: http.StatusBadRequest},
		{name: "forbidden", err: schedule.ErrForbidden, want: http.StatusForbidden},
		{name: "not found", err: schedule.ErrNotFound, want: http.StatusNotFound},
		{name: "conflict", err: schedule.ErrConflict, want: http.StatusConflict},
		{name: "unavailable", err: schedule.ErrUnavailable, want: http.StatusServiceUnavailable},
	} {
		t.Run(test.name, func(t *testing.T) {
			service := completeOperationScheduleStub()
			service.list = func(context.Context, schedule.ListInput) (schedule.Page, error) { return schedule.Page{}, test.err }
			response := httptest.NewRecorder()
			operationScheduleTestRouter(t, service, 1<<20).ServeHTTP(response, operationScheduleRequest(http.MethodGet, "/api/v1/operation-schedules", ""))
			if response.Code != test.want || bytes.Contains(response.Body.Bytes(), []byte(test.err.Error())) {
				t.Fatalf("failure = %d %q, want bounded %d", response.Code, response.Body.String(), test.want)
			}
		})
	}
}

func TestOperationScheduleReadAndCancelBindTheRequestedIdentity(t *testing.T) {
	t.Parallel()
	requestedID := "44444444-4444-4444-8444-444444444444"
	dishonest := operationScheduleFixture("33333333-3333-4333-8333-333333333333", time.Date(2026, 8, 9, 1, 2, 3, 0, time.UTC), time.Date(2026, 8, 9, 2, 2, 3, 0, time.UTC))
	dishonest.ID = "55555555-5555-4555-8555-555555555555"
	service := completeOperationScheduleStub()
	service.read = func(context.Context, auth.Session, string) (schedule.Schedule, error) { return dishonest, nil }
	service.cancel = func(context.Context, auth.Session, string, string) (schedule.Schedule, error) { return dishonest, nil }
	router := operationScheduleTestRouter(t, service, 1<<20)
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		target := "/api/v1/operation-schedules/" + requestedID
		body := ""
		if method == http.MethodPost {
			target += "/cancel"
			body = `{}`
		}
		request := operationScheduleRequest(method, target, body)
		if method == http.MethodPost {
			request.Header.Set("Idempotency-Key", "cancel-key")
		}
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		if response.Code != http.StatusServiceUnavailable {
			t.Fatalf("%s dishonest identity = %d: %s", method, response.Code, response.Body.String())
		}
	}
}

func TestOperationScheduleResponseBoundMatchesEncodedJSON(t *testing.T) {
	t.Parallel()
	result := operationScheduleFixture("33333333-3333-4333-8333-333333333333", time.Date(2026, 8, 9, 1, 2, 3, 0, time.UTC), time.Date(2026, 8, 9, 2, 2, 3, 0, time.UTC))
	service := completeOperationScheduleStub()
	service.read = func(context.Context, auth.Session, string) (schedule.Schedule, error) { return result, nil }
	payload, err := json.Marshal(map[string]schedule.Schedule{"schedule": result})
	if err != nil {
		t.Fatal(err)
	}
	request := operationScheduleRequest(http.MethodGet, "/api/v1/operation-schedules/"+result.ID, "")
	response := httptest.NewRecorder()
	operationScheduleTestRouter(t, service, uint64(len(payload)-1)).ServeHTTP(response, request) // #nosec G115 -- the encoded nonempty fixture has positive length.
	if response.Code != http.StatusServiceUnavailable {
		t.Fatalf("undersized bound = %d, want 503", response.Code)
	}
	response = httptest.NewRecorder()
	operationScheduleTestRouter(t, service, uint64(len(payload))).ServeHTTP(response, request)
	if response.Code != http.StatusOK || !bytes.Equal(response.Body.Bytes(), payload) {
		t.Fatalf("emitted bound = %d %q", response.Code, response.Body.Bytes())
	}
}

func TestOperationScheduleOpenAPIClosesSchemasAndCoordinates(t *testing.T) {
	t.Parallel()
	document := foundationOpenAPI(false, false, false, false, false, false, false, false, false, false, false, true)
	addOperationScheduleOpenAPI(document)
	paths := document["paths"].(map[string]any)
	for _, path := range []string{"/api/v1/operation-schedules", "/api/v1/operation-schedules/{scheduleId}", "/api/v1/operation-schedules/{scheduleId}/cancel"} {
		if paths[path] == nil {
			t.Fatalf("operation schedule OpenAPI omits %s", path)
		}
	}
	schemas := document["components"].(map[string]any)["schemas"].(map[string]any)
	for _, name := range []string{"OperationScheduleGroupV1", "OperationSchedulePageV1", "OperationScheduleEnvelopeV1"} {
		schema := schemas[name].(map[string]any)
		if schema["additionalProperties"] != false {
			t.Fatalf("schema %s is not closed: %#v", name, schema)
		}
	}
	for _, name := range []string{"OperationScheduleSummaryV1", "OperationScheduleV1"} {
		variants := schemas[name].(map[string]any)["oneOf"].([]any)
		if len(variants) != 3 {
			t.Fatalf("schema %s variants = %d, want 3", name, len(variants))
		}
		for _, candidate := range variants {
			variant := candidate.(map[string]any)
			if variant["additionalProperties"] != false {
				t.Fatalf("schema %s response variant is not closed: %#v", name, variant)
			}
			properties := variant["properties"].(map[string]any)
			operation := properties["operation"].(map[string]any)
			kind := properties["packageKind"].(map[string]any)
			isCaskUpgrade := operation["const"] == "upgrade" && kind["const"] == "cask"
			hasPolicyProperty := properties["caskUpgradePolicy"] != nil
			hasPolicyRequired := slices.Contains(variant["required"].([]string), "caskUpgradePolicy")
			if hasPolicyProperty != isCaskUpgrade || hasPolicyRequired != isCaskUpgrade {
				t.Fatalf("schema %s policy contract does not match variant: %#v", name, variant)
			}
		}
	}
	createWithEndpoints := schemas["OperationScheduleCreateWithEndpointIdsV1"].(map[string]any)
	operationInput := createWithEndpoints["properties"].(map[string]any)["operation"].(map[string]any)
	variants := operationInput["oneOf"].([]any)
	var caskUpgrade map[string]any
	for _, candidate := range variants {
		value := candidate.(map[string]any)
		properties := value["properties"].(map[string]any)
		kind := properties["kind"].(map[string]any)
		if kind["const"] == "homebrew-upgrade" {
			caskUpgrade = value
			break
		}
	}
	if caskUpgrade == nil || !slices.Contains(caskUpgrade["required"].([]string), "caskUpgradePolicy") {
		t.Fatalf("cask upgrade schedule OpenAPI does not require policy: %#v", caskUpgrade)
	}
	policy := caskUpgrade["properties"].(map[string]any)["caskUpgradePolicy"].(map[string]any)["enum"]
	if !reflect.DeepEqual(policy, []string{"skip-self-updating", "include-self-updating"}) {
		t.Fatalf("cask upgrade schedule policy choices = %#v", policy)
	}
	list := paths["/api/v1/operation-schedules"].(map[string]any)["get"].(map[string]any)
	parameters := list["parameters"].([]map[string]any)
	got := make([]string, 0, len(parameters))
	for _, parameter := range parameters {
		got = append(got, parameter["name"].(string))
	}
	if want := []string{"search", "state", "sort", "direction", "cursor", "Sec-Fetch-Site", "Sec-Fetch-Mode", "X-CSRF-Token"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("list parameters = %#v, want %#v", got, want)
	}
	for _, path := range []string{"/api/v1/operation-schedules/{scheduleId}", "/api/v1/operation-schedules/{scheduleId}/cancel"} {
		method := "get"
		if path[len(path)-6:] == "cancel" {
			method = "post"
		}
		operation := paths[path].(map[string]any)[method].(map[string]any)
		parameters := operation["parameters"].([]map[string]any)
		if parameters[0]["name"] != "scheduleId" || parameters[0]["in"] != "path" || parameters[0]["required"] != true {
			t.Fatalf("%s schedule coordinate = %#v", path, parameters)
		}
		responses := operation["responses"].(map[string]any)
		if responses["404"] == nil {
			t.Fatalf("%s omits 404 response", path)
		}
	}
}

func completeOperationScheduleStub() operationScheduleServiceStub {
	unexpected := errors.New("unexpected service call")
	return operationScheduleServiceStub{
		create: func(context.Context, schedule.CreateInput) (schedule.Schedule, error) {
			return schedule.Schedule{}, unexpected
		},
		list: func(context.Context, schedule.ListInput) (schedule.Page, error) { return schedule.Page{}, unexpected },
		read: func(context.Context, auth.Session, string) (schedule.Schedule, error) {
			return schedule.Schedule{}, unexpected
		},
		cancel: func(context.Context, auth.Session, string, string) (schedule.Schedule, error) {
			return schedule.Schedule{}, unexpected
		},
	}
}

func operationScheduleSession() auth.Session {
	return auth.Session{ID: "11111111-1111-4111-8111-111111111111", UserID: "22222222-2222-4222-8222-222222222222", Scope: auth.GeneralSession}
}

func operationScheduleFixture(endpointID string, notBefore, notAfter time.Time) schedule.Schedule {
	return schedule.Schedule{
		ID: "44444444-4444-4444-8444-444444444444", CreatorUserID: operationScheduleSession().UserID,
		Operation: "install", PackageKind: "formula", PackageIdentity: "homebrew/core/tree",
		EndpointIDs: []string{endpointID}, NotBefore: notBefore, NotAfter: notAfter, State: "pending",
		CreatedAt: notBefore.Add(-time.Hour),
	}
}

func operationScheduleTestRouter(t *testing.T, service OperationScheduleService, responseBytes uint64) http.Handler {
	t.Helper()
	router := chi.NewRouter()
	err := MountOperationScheduleRoutes(router, OperationScheduleRoutesConfig{
		Sessions: operationScheduleSessionAuthorizerFunc(func(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error) {
			return operationScheduleSession(), nil
		}),
		Service: service, ExpectedOrigin: operationScheduleTestOrigin, IngressBytes: 4096,
		Limits: schedule.Limits{PageItems: 10, CursorUTF8Bytes: 256, ResponseBytes: responseBytes, MaximumTargets: 16, MaximumLeadSeconds: 86400, MaximumWindowSeconds: 7200},
	})
	if err != nil {
		t.Fatalf("MountOperationScheduleRoutes() error = %v", err)
	}
	return router
}

func operationScheduleRequest(method, target, body string) *http.Request {
	request := httptest.NewRequest(method, target, bytes.NewBufferString(body))
	request.Header.Set("Origin", operationScheduleTestOrigin)
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	request.Header.Set("Sec-Fetch-Mode", "cors")
	if method == http.MethodPost {
		request.Header.Set("Content-Type", "application/json")
	}
	session := bytes.Repeat([]byte{0x11}, int(browserauth.BrowserAuthGeneralSessionTokenBytes))
	csrf := bytes.Repeat([]byte{0x22}, int(browserauth.BrowserAuthGeneralSessionCsrfTokenBytes))
	request.AddCookie(&http.Cookie{Name: "__Host-brewmdm-session", Value: base64.RawURLEncoding.EncodeToString(session), Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	csrfValue := base64.RawURLEncoding.EncodeToString(csrf)
	request.AddCookie(&http.Cookie{Name: "__Host-brewmdm-csrf", Value: csrfValue, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	request.Header.Set("X-CSRF-Token", csrfValue)
	return request
}
