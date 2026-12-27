package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appsbooks"
)

type appsCatalogueServiceFunc func(context.Context, auth.Session) (appsbooks.CatalogueRead, error)

func (fn appsCatalogueServiceFunc) Read(ctx context.Context, session auth.Session) (appsbooks.CatalogueRead, error) {
	return fn(ctx, session)
}

const appsCatalogueTestOrigin = "https://console.example.test"

func appsCatalogueTestRouter(t *testing.T, responseBytes uint64, service appsCatalogueServiceFunc) (chi.Router, *int) {
	t.Helper()
	calls := new(int)
	limits, err := adminapi.LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	if responseBytes != 0 {
		limits.ResponseBytes = responseBytes
	}
	sessions := ownerEnrollmentSessionAuthorizerFunc(func(_ context.Context, _, _ []byte, scope authz.SessionScope) (auth.Session, error) {
		if scope != auth.GeneralSession {
			return auth.Session{}, auth.ErrSessionUnavailable
		}
		return auth.Session{ID: "11111111-1111-4111-8111-111111111111", UserID: "22222222-2222-4222-8222-222222222222", Scope: auth.GeneralSession}, nil
	})
	router := chi.NewRouter()
	err = MountAppsCatalogueRoutes(router, AppsCatalogueRoutesConfig{Sessions: sessions, ExpectedOrigin: appsCatalogueTestOrigin, Limits: limits, Service: appsCatalogueServiceFunc(func(ctx context.Context, session auth.Session) (appsbooks.CatalogueRead, error) {
		*calls++
		return service(ctx, session)
	})})
	if err != nil {
		t.Fatal(err)
	}
	return router, calls
}

func appsCatalogueMissingRead(context.Context, auth.Session) (appsbooks.CatalogueRead, error) {
	return appsbooks.CatalogueRead{Status: "registered", AsOf: time.Date(2026, 10, 24, 9, 0, 0, 0, time.UTC), IOSApps: []appsbooks.CatalogueIOSApp{}, Libraries: []appsbooks.CatalogueLibrary{{
		UnitID:   "abf603d3-3d1c-4902-aa11-e07852d95653",
		Asset:    appsbooks.CatalogueAssetObservation{Coverage: appsbooks.CatalogueCoverageMissing},
		Metadata: appsbooks.CatalogueMetadataObservation{Coverage: appsbooks.CatalogueCoverageMissing},
	}}}, nil
}

func TestAppsCatalogueRouteOwnerHeaderContracts(t *testing.T) {
	t.Parallel()
	cases := map[string]struct {
		edit   func(*http.Request)
		status int
	}{
		"valid":                {func(*http.Request) {}, http.StatusOK},
		"missing-csrf-header":  {func(r *http.Request) { r.Header.Del("X-CSRF-Token") }, http.StatusUnauthorized},
		"mismatched-csrf":      {func(r *http.Request) { r.Header.Set("X-CSRF-Token", "other") }, http.StatusUnauthorized},
		"content-type":         {func(r *http.Request) { r.Header.Set("Content-Type", "application/json") }, http.StatusBadRequest},
		"content-encoding":     {func(r *http.Request) { r.Header.Set("Content-Encoding", "gzip") }, http.StatusBadRequest},
		"idempotency-key":      {func(r *http.Request) { r.Header.Set("Idempotency-Key", strings.Repeat("k", 16)) }, http.StatusBadRequest},
		"cross-site":           {func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "cross-site") }, http.StatusBadRequest},
		"navigate":             {func(r *http.Request) { r.Header.Set("Sec-Fetch-Mode", "navigate") }, http.StatusBadRequest},
		"foreign-origin":       {func(r *http.Request) { r.Header.Set("Origin", "https://other.example.test") }, http.StatusBadRequest},
		"query":                {func(r *http.Request) { r.URL.RawQuery = "unlimited=true" }, http.StatusBadRequest},
		"empty-query":          {func(r *http.Request) { r.URL.ForceQuery = true }, http.StatusBadRequest},
		"body":                 {func(r *http.Request) { r.Body = io.NopCloser(strings.NewReader("{}")); r.ContentLength = 2 }, http.StatusBadRequest},
		"missing-session-only": {func(r *http.Request) { r.Header.Del("Cookie"); r.Header.Set("X-CSRF-Token", "x") }, http.StatusUnauthorized},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			router, calls := appsCatalogueTestRouter(t, 0, appsCatalogueMissingRead)
			request := mdmDeviceRouteRequest(http.MethodGet, appsCataloguePath)
			c.edit(request)
			response := httptest.NewRecorder()
			router.ServeHTTP(response, request)
			if response.Code != c.status {
				t.Fatalf("status=%d want %d body=%s", response.Code, c.status, response.Body)
			}
			if (c.status == http.StatusOK) != (*calls == 1) {
				t.Fatalf("service calls=%d for status %d", *calls, c.status)
			}
			if c.status == http.StatusOK {
				if response.Header().Get("Cache-Control") != "no-store" || response.Header().Get("Content-Type") != "application/json" {
					t.Fatal("missing no-store JSON headers")
				}
				body := response.Body.String()
				if !strings.Contains(body, `"asset":{"coverage":"missing","latestAttempt":null,"snapshot":null}`) || !strings.Contains(body, `"metadata":{"coverage":"missing","latestAttempt":null,"snapshot":null}`) {
					t.Fatalf("no observation must be explicit null/missing: %s", body)
				}
			}
		})
	}
}

func TestAppsCatalogueRouteFailuresAreNotEmptySuccess(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		service appsCatalogueServiceFunc
		bytes   uint64
		status  int
	}{
		"forbidden": {func(context.Context, auth.Session) (appsbooks.CatalogueRead, error) {
			return appsbooks.CatalogueRead{}, appsbooks.ErrCatalogueForbidden
		}, 0, http.StatusForbidden},
		"unavailable": {func(context.Context, auth.Session) (appsbooks.CatalogueRead, error) {
			return appsbooks.CatalogueRead{}, errors.New("private storage detail")
		}, 0, http.StatusServiceUnavailable},
		"oversize": {appsCatalogueMissingRead, 16, http.StatusServiceUnavailable},
	} {
		t.Run(name, func(t *testing.T) {
			router, _ := appsCatalogueTestRouter(t, c.bytes, c.service)
			response := httptest.NewRecorder()
			router.ServeHTTP(response, mdmDeviceRouteRequest(http.MethodGet, appsCataloguePath))
			if response.Code != c.status || strings.Contains(response.Body.String(), "libraries") || strings.Contains(response.Body.String(), "private storage detail") {
				t.Fatalf("status=%d body=%s", response.Code, response.Body)
			}
		})
	}
}

func TestAppsCatalogueOpenAPIDescribesNullableObservation(t *testing.T) {
	t.Parallel()
	document := map[string]any{"paths": map[string]any{}, "components": map[string]any{"schemas": map[string]any{}}}
	addAppsCatalogueOpenAPI(document)
	operation, ok := document["paths"].(map[string]any)[appsCataloguePath].(map[string]any)["get"].(map[string]any)
	if !ok {
		t.Fatal("missing Apps catalogue OpenAPI operation")
	}
	for _, code := range []string{"200", "400", "401", "403", "503"} {
		if _, ok := operation["responses"].(map[string]any)[code]; !ok {
			t.Fatalf("missing response %s", code)
		}
	}
	schema := document["components"].(map[string]any)["schemas"].(map[string]any)["AppsCatalogueRead"].(map[string]any)
	library := schema["properties"].(map[string]any)["libraries"].(map[string]any)["items"].(map[string]any)["properties"].(map[string]any)
	asset := library["asset"].(map[string]any)["properties"].(map[string]any)
	if _, ok := asset["snapshot"].(map[string]any)["oneOf"]; !ok {
		t.Fatal("asset snapshot must be nullable")
	}
	coverage := asset["coverage"].(map[string]any)["enum"].([]string)
	if strings.Join(coverage, ",") != "missing,partial,complete" {
		t.Fatalf("coverage=%v", coverage)
	}
	rows := asset["snapshot"].(map[string]any)["oneOf"].([]any)[0].(map[string]any)["properties"].(map[string]any)["rows"].(map[string]any)["items"].(map[string]any)["properties"].(map[string]any)
	if _, ok := rows["bundleIdentifier"].(map[string]any)["oneOf"]; !ok {
		t.Fatal("catalogue row bundleIdentifier must be nullable")
	}
}

type appsBooksRegistrationFunc func(context.Context, auth.Session, appsbooks.RegistrationInput) (appsbooks.LocationRegistration, error)

func (f appsBooksRegistrationFunc) Register(ctx context.Context, session auth.Session, input appsbooks.RegistrationInput) (appsbooks.LocationRegistration, error) {
	return f(ctx, session, input)
}

func (appsBooksRegistrationFunc) Preview(context.Context, auth.Session, []byte) (appsbooks.LocationPreview, error) {
	panic("preview is not used by registration fixtures")
}

func TestAppsBooksRegistrationRequiresOptInAndSameOrigin(t *testing.T) {
	t.Parallel()
	tokenLimit, err := appsbooks.LocationTokenLimit()
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name, exclusive, origin string
		recovery                bool
		configured              bool
		want                    int
		serviceErr              error
		tokenSize               int
	}{
		{"configured", "true", appsCatalogueTestOrigin, false, true, http.StatusOK, nil, 0},
		{"default-off", "true", appsCatalogueTestOrigin, false, false, http.StatusNotFound, nil, 0},
		{"missing approval", "false", appsCatalogueTestOrigin, false, true, http.StatusBadRequest, nil, 0},
		{"cross-origin", "true", "https://other.example.test", false, true, http.StatusBadRequest, nil, 0},
		{"pending activation", "true", appsCatalogueTestOrigin, false, true, http.StatusServiceUnavailable, errors.Join(appsbooks.ErrRegistrationIncomplete, appsbooks.ErrCustodyForbidden), 0},
		{"native recovery", "true", appsCatalogueTestOrigin, true, true, http.StatusOK, nil, 0},
		{"largest token", "true", appsCatalogueTestOrigin, false, true, http.StatusOK, nil, tokenLimit},
		{"oversized token", "true", appsCatalogueTestOrigin, false, true, http.StatusBadRequest, nil, tokenLimit + 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			calls := 0
			presented := "opaque-fixture-content"
			if test.tokenSize > 0 {
				presented = strings.Repeat("A", test.tokenSize)
			}
			limits, err := adminapi.LimitsV1()
			if err != nil {
				t.Fatal(err)
			}
			config := AppsCatalogueRoutesConfig{Limits: limits, ExpectedOrigin: appsCatalogueTestOrigin,
				Service: appsCatalogueServiceFunc(appsCatalogueMissingRead),
				Sessions: ownerEnrollmentSessionAuthorizerFunc(func(_ context.Context, _, _ []byte, _ authz.SessionScope) (auth.Session, error) {
					return auth.Session{ID: "11111111-1111-4111-8111-111111111111", UserID: "22222222-2222-4222-8222-222222222222", Scope: auth.GeneralSession}, nil
				}),
			}
			if test.configured {
				config.Registration = appsBooksRegistrationFunc(func(_ context.Context, session auth.Session, input appsbooks.RegistrationInput) (appsbooks.LocationRegistration, error) {
					calls++
					if session.ID != "11111111-1111-4111-8111-111111111111" || input.ExpectedLibraryUID != "fixture-library" || string(input.ContentToken) != presented || input.RecoverIncomplete != test.recovery {
						t.Fatal("registration lost associated request authority or location")
					}
					return appsbooks.LocationRegistration{UnitID: "11111111-1111-4111-8111-111111111111", LibraryUID: input.ExpectedLibraryUID, AssetRefresh: "pending"}, test.serviceErr
				})
			}
			router := chi.NewRouter()
			if err := MountAppsCatalogueRoutes(router, config); err != nil {
				t.Fatal(err)
			}
			request := mdmDeviceRouteRequest(http.MethodPost, appsCataloguePath+"/locations")
			request.Header.Set("Content-Type", "application/json")
			request.Header.Set("Origin", test.origin)
			body := `{"expectedLibraryUid":"fixture-library","contentToken":"` + presented + `","confirmExclusiveLocation":` + test.exclusive
			if test.recovery {
				body += `,"recoverIncomplete":true`
			}
			body += "}"
			request.Body, request.ContentLength = io.NopCloser(strings.NewReader(body)), int64(len(body))
			response := httptest.NewRecorder()
			router.ServeHTTP(response, request)
			if response.Code != test.want || (test.want == http.StatusOK || test.serviceErr != nil) != (calls == 1) || strings.Contains(response.Body.String(), presented) {
				t.Fatalf("registration response: HTTP %d, %d service calls", response.Code, calls)
			}
			if test.serviceErr != nil && (!strings.Contains(response.Body.String(), `"error":"apps-books-registration-incomplete"`) || !strings.Contains(response.Body.String(), `"retryable":true`)) {
				t.Fatal("admitted but incomplete registration lost the retryable response")
			}
		})
	}
}

// Renew is unused by the registration transport tests.
func (f appsBooksRegistrationFunc) Renew(context.Context, auth.Session, uuid.UUID, []byte) (appsbooks.LocationRegistration, error) {
	return appsbooks.LocationRegistration{}, appsbooks.ErrCustody
}

// Locations is unused by the registration transport tests.
func (f appsBooksRegistrationFunc) Locations(context.Context, auth.Session) (appsbooks.LocationsRead, error) {
	return appsbooks.LocationsRead{}, appsbooks.ErrCatalogueUnavailable
}

type appsBooksLocationsStub struct {
	appsBooksRegistrationFunc
	read appsbooks.LocationsRead
	err  error
}

func (s appsBooksLocationsStub) Locations(context.Context, auth.Session) (appsbooks.LocationsRead, error) {
	return s.read, s.err
}

// The status read is routed exactly where registration is, so a 404 tells the
// console that this server cannot register a location.
func TestAppsBooksLocationsReadFollowsRegistration(t *testing.T) {
	t.Parallel()
	expiry := time.Date(2027, 11, 1, 0, 0, 0, 0, time.UTC)
	read := appsbooks.LocationsRead{AsOf: time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC), Locations: []appsbooks.LocationRead{
		{UnitID: "abf603d3-3d1c-4902-aa11-e07852d95653", LibraryUID: "fixture-library", DisplayName: "Fixture Campus", State: appsbooks.LocationRegistered, ExpiresAt: &expiry},
		{UnitID: "fbf603d3-3d1c-4902-aa11-e07852d95654", LibraryUID: "fixture-pending", DisplayName: "fixture-pending", State: appsbooks.LocationIncomplete},
	}}
	const body = `{"asOf":"2026-11-01T00:00:00Z","locations":[{"unitId":"abf603d3-3d1c-4902-aa11-e07852d95653","libraryUid":"fixture-library","displayName":"Fixture Campus","state":"registered","expiresAt":"2027-11-01T00:00:00Z"},{"unitId":"fbf603d3-3d1c-4902-aa11-e07852d95654","libraryUid":"fixture-pending","displayName":"fixture-pending","state":"incomplete","expiresAt":null}]}`
	for name, c := range map[string]struct {
		registration AppsBooksLocationRegistration
		edit         func(*http.Request)
		status       int
		body         string
	}{
		"registration absent": {nil, nil, http.StatusNotFound, ""},
		"recorded":            {appsBooksLocationsStub{read: read}, nil, http.StatusOK, body},
		"forbidden":           {appsBooksLocationsStub{err: appsbooks.ErrCatalogueForbidden}, nil, http.StatusForbidden, ""},
		"unavailable":         {appsBooksLocationsStub{err: errors.New("private storage detail")}, nil, http.StatusServiceUnavailable, ""},
		"no csrf":             {appsBooksLocationsStub{read: read}, func(r *http.Request) { r.Header.Del("X-CSRF-Token") }, http.StatusUnauthorized, ""},
		"query":               {appsBooksLocationsStub{read: read}, func(r *http.Request) { r.URL.RawQuery = "state=registered" }, http.StatusBadRequest, ""},
	} {
		t.Run(name, func(t *testing.T) {
			limits, err := adminapi.LimitsV1()
			if err != nil {
				t.Fatal(err)
			}
			router := chi.NewRouter()
			if err := MountAppsCatalogueRoutes(router, AppsCatalogueRoutesConfig{Limits: limits, ExpectedOrigin: appsCatalogueTestOrigin, Registration: c.registration,
				Service: appsCatalogueServiceFunc(appsCatalogueMissingRead),
				Sessions: ownerEnrollmentSessionAuthorizerFunc(func(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error) {
					return auth.Session{ID: "11111111-1111-4111-8111-111111111111", UserID: "22222222-2222-4222-8222-222222222222", Scope: auth.GeneralSession}, nil
				}),
			}); err != nil {
				t.Fatal(err)
			}
			request := mdmDeviceRouteRequest(http.MethodGet, appsCataloguePath+"/locations")
			if c.edit != nil {
				c.edit(request)
			}
			response := httptest.NewRecorder()
			router.ServeHTTP(response, request)
			if response.Code != c.status || (c.body != "" && response.Body.String() != c.body) || strings.Contains(response.Body.String(), "private storage detail") {
				t.Fatalf("status=%d want %d body=%s", response.Code, c.status, response.Body)
			}
			if c.status == http.StatusOK && response.Header().Get("Cache-Control") != "no-store" {
				t.Fatal("missing no-store")
			}
		})
	}
}

// A conflict says which refusal it is, in fixed text, without a new error code.
func TestAppsBooksRegistrationConflictsAreExplained(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		err  error
		want string
	}{
		"ownership": {appsbooks.ErrOwnership, "another management service has claimed"},
		"recorded":  {appsbooks.ErrConflict, "does not match this location's recorded registration"},
		"custody":   {appsbooks.ErrConflict, "withdrawn from use"},
	} {
		t.Run(name, func(t *testing.T) {
			limits, err := adminapi.LimitsV1()
			if err != nil {
				t.Fatal(err)
			}
			router := chi.NewRouter()
			if err := MountAppsCatalogueRoutes(router, AppsCatalogueRoutesConfig{Limits: limits, ExpectedOrigin: appsCatalogueTestOrigin,
				Service: appsCatalogueServiceFunc(appsCatalogueMissingRead),
				Sessions: ownerEnrollmentSessionAuthorizerFunc(func(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error) {
					return auth.Session{ID: "11111111-1111-4111-8111-111111111111", UserID: "22222222-2222-4222-8222-222222222222", Scope: auth.GeneralSession}, nil
				}),
				Registration: appsBooksRegistrationFunc(func(context.Context, auth.Session, appsbooks.RegistrationInput) (appsbooks.LocationRegistration, error) {
					return appsbooks.LocationRegistration{}, c.err
				}),
			}); err != nil {
				t.Fatal(err)
			}
			request := mdmDeviceRouteRequestWithBody(http.MethodPost, appsCataloguePath+"/locations", `{"expectedLibraryUid":"fixture-library","contentToken":"opaque-fixture-content","confirmExclusiveLocation":true}`)
			request.Header.Set("Content-Type", "application/json")
			request.Header.Set("Origin", appsCatalogueTestOrigin)
			response := httptest.NewRecorder()
			router.ServeHTTP(response, request)
			var failure struct {
				Error     string `json:"error"`
				Cause     string `json:"cause"`
				Retryable bool   `json:"retryable"`
				RequestID string `json:"requestId"`
			}
			// The console shows a cause of at most 240 characters.
			if json.Unmarshal(response.Body.Bytes(), &failure) != nil || response.Code != http.StatusConflict || failure.Error != "invalid-state" ||
				failure.Retryable || failure.RequestID == "" || !strings.Contains(failure.Cause, c.want) || len(failure.Cause) > 240 ||
				strings.Contains(response.Body.String(), "opaque-fixture-content") {
				t.Fatalf("status=%d body=%s", response.Code, response.Body)
			}
		})
	}
}

type appsBooksAgentAuthorityFunc func(context.Context, string, string) (apitoken.Actor, error)

func (f appsBooksAgentAuthorityFunc) AdmitAgent(ctx context.Context, presented, operation string) (apitoken.Actor, error) {
	return f(ctx, presented, operation)
}

func TestAppsBooksSetupOwnerAgentUsesBearerOrBrowserExclusively(t *testing.T) {
	t.Parallel()
	const path = appsCataloguePath + "/locations"
	limits, err := adminapi.LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	userID, tokenID, useID := uuid.New(), uuid.New(), uuid.New()
	calls := 0
	var wantRecovery bool
	router := chi.NewRouter()
	if err := MountAppsCatalogueRoutes(router, AppsCatalogueRoutesConfig{
		Limits: limits, ExpectedOrigin: appsCatalogueTestOrigin,
		Service: appsCatalogueServiceFunc(appsCatalogueMissingRead),
		Sessions: ownerEnrollmentSessionAuthorizerFunc(func(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error) {
			t.Fatal("agent request reached browser credentials")
			return auth.Session{}, auth.ErrSessionUnavailable
		}),
		Registration: appsBooksRegistrationFunc(func(_ context.Context, session auth.Session, input appsbooks.RegistrationInput) (appsbooks.LocationRegistration, error) {
			calls++
			if session.ID != "" || session.UserID != userID.String() || session.AgentGrant == nil ||
				*session.AgentGrant != (auth.AgentGrant{TokenID: tokenID, UseID: useID, Capability: authz.OperationsCreate}) {
				t.Fatal("registration lacked an OperationsCreate owner grant")
			}
			if input.RecoverIncomplete != wantRecovery || input.ExpectedLibraryUID != "fixture-library" {
				t.Fatal("registration lost the selected library or recovery flag")
			}
			if input.RecoverIncomplete {
				return appsbooks.LocationRegistration{}, appsbooks.ErrRegistrationIncomplete
			}
			return appsbooks.LocationRegistration{UnitID: uuid.NewString(), LibraryUID: "fixture-library", AssetRefresh: "pending"}, nil
		}),
	}); err != nil {
		t.Fatal(err)
	}
	admission := appsBooksAgentAuthorityFunc(func(_ context.Context, presented, operation string) (apitoken.Actor, error) {
		if presented != "fixture-brewmdm-bearer" || operation != "POST "+path {
			t.Fatal("unexpected authenticated operation")
		}
		return apitoken.Actor{TokenID: tokenID.String(), MintedByUserID: userID.String(), Scope: apitoken.AgentOperations, UseID: useID}, nil
	})
	for _, test := range []struct {
		mixed, recovery bool
		status, calls   int
	}{
		{false, false, http.StatusOK, 1},
		{true, false, http.StatusBadRequest, 1},
		{false, true, http.StatusServiceUnavailable, 2},
	} {
		wantRecovery = test.recovery
		body := `{"expectedLibraryUid":"fixture-library","contentToken":"fixture-apple-token","confirmExclusiveLocation":true`
		if test.recovery {
			body += `,"recoverIncomplete":true`
		}
		request := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body+"}"))
		request = request.WithContext(context.WithValue(request.Context(), agentAuthorityKey{}, admission))
		request.Header.Set("Authorization", "Bearer fixture-brewmdm-bearer")
		request.Header.Set("Content-Type", "application/json")
		if test.mixed {
			request.Header.Set("Origin", appsCatalogueTestOrigin)
		}
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		if test.recovery && !strings.Contains(response.Body.String(), "Owner or Admin agent credential") {
			t.Fatal("the retry instructions omitted credential recovery")
		}
		if response.Code != test.status || calls != test.calls || strings.Contains(response.Body.String(), "fixture-apple-token") {
			t.Fatalf("owner agent registration transport: HTTP %d, %d calls", response.Code, calls)
		}
	}
}
