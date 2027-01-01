package httpapi

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/compliance"
	"github.com/m7kni/brewmdm-control-plane/internal/groups"
)

type breachRouteStub struct {
	ownerWaveTwoServiceStub
	reviewErr *error
	clear     func(auth.Session, string, string, string) error
}

func (stub breachRouteStub) ReviewBreach(context.Context, auth.Session, string, *groups.Service) (compliance.BreachReview, error) {
	if *stub.reviewErr != nil {
		return compliance.BreachReview{}, *stub.reviewErr
	}
	return compliance.BreachReview{
		Violation:         compliance.Violation{ExecutionID: "98112142-5e78-4816-a703-bf49d945a3f6"},
		SmartGroupChanges: []groups.ConformanceChange{{GroupID: "11991199-1199-4199-8199-119911991199", GroupName: "Directory team", Change: "unavailable"}},
	}, nil
}

func (stub breachRouteStub) ClearBreach(_ context.Context, actor auth.Session, device, execution, reason string) error {
	return stub.clear(actor, device, execution, reason)
}

func TestOwnerWaveTwoHomebrewBreachRequiresBrowserTransport(t *testing.T) {
	t.Parallel()
	session := auth.Session{ID: "123e4567-e89b-42d3-a456-426614174020", UserID: "123e4567-e89b-42d3-a456-426614174021", Scope: auth.GeneralSession}
	const device = "123e4567-e89b-42d3-a456-426614174022"
	const execution = "98112142-5e78-4816-a703-bf49d945a3f6"
	const path = "/api/v1/devices/" + device + "/compliance/homebrew/breach"
	const body = `{"executionId":"` + execution + `","reason":"Reviewed changes"}`
	setup := ownerWaveTwoRouteConfigForTest(session)
	config := setup.Config()
	var mutations int
	var reviewErr error
	config.Compliance = breachRouteStub{
		ownerWaveTwoServiceStub: setup.Service,
		reviewErr:               &reviewErr,
		clear: func(actor auth.Session, deviceID, executionID, reason string) error {
			mutations++
			if actor != session || deviceID != device || executionID != execution || reason != "Reviewed changes" {
				t.Fatal("clearance did not receive the exact review and browser actor")
			}
			return compliance.ErrConflict
		},
	}
	router := chi.NewRouter()
	if err := MountOwnerWaveTwoRoutes(router, config); err != nil {
		t.Fatal(err)
	}
	read := httptest.NewRequest(http.MethodGet, path, nil)
	addOwnerWaveTwoCredentials(read)
	response := httptest.NewRecorder()
	router.ServeHTTP(response, read)
	if response.Code != 200 || !strings.Contains(response.Body.String(), execution) || !strings.Contains(response.Body.String(), `"change":"unavailable"`) {
		t.Fatalf("review returned %d", response.Code)
	}
	for _, failure := range []struct {
		err  error
		code int
	}{{compliance.ErrUnavailable, 503}, {compliance.ErrForbidden, 403}} {
		reviewErr = failure.err
		response = httptest.NewRecorder()
		router.ServeHTTP(response, read.Clone(t.Context()))
		if response.Code != failure.code || strings.Contains(response.Body.String(), execution) {
			t.Fatalf("failed review returned %d, want %d without evidence", response.Code, failure.code)
		}
	}
	for _, tc := range []struct {
		name   string
		body   string
		change func(*http.Request)
		status int
	}{
		{"missing CSRF", body, func(r *http.Request) { r.Header.Del("X-CSRF-Token") }, 401},
		{"wrong origin", body, func(r *http.Request) { r.Header.Set("Origin", "https://other.example.test") }, 400},
		{"bearer", body, func(r *http.Request) { r.Header.Set("Authorization", "Bearer fixture") }, 400},
		{"extra field", `{"executionId":"` + execution + `","reason":"reviewed","force":true}`, nil, 400},
		{"stale review", body, nil, 409},
	} {
		t.Run(tc.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodPost, path+"/clear", strings.NewReader(tc.body))
			addOwnerWaveTwoCredentials(request)
			request.Header.Set("Content-Type", "application/json")
			request.Header.Set("Origin", config.ExpectedOrigin)
			if tc.change != nil {
				tc.change(request)
			}
			response := httptest.NewRecorder()
			router.ServeHTTP(response, request)
			if response.Code != tc.status {
				t.Fatalf("clearance returned %d, want %d", response.Code, tc.status)
			}
		})
	}
	if mutations != 1 {
		t.Fatalf("clearance service was called %d times", mutations)
	}
}
