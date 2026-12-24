package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appinstall"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/setupprogress"
)

type setupProgressRouteService struct {
	err   error
	calls []string
}

func (s *setupProgressRouteService) progress(kind, id string) (setupprogress.Progress, error) {
	s.calls = append(s.calls, kind+" "+id)
	if s.err != nil {
		return setupprogress.Progress{}, s.err
	}
	at := time.Date(2026, 11, 30, 9, 0, 0, 0, time.UTC)
	return setupprogress.Progress{EnrolmentID: id, ReadAt: at, LastContactAt: at, Tasks: []setupprogress.Task{
		{Task: setupprogress.TaskEnrolment, State: setupprogress.StateUnknown, Reason: setupprogress.ReasonEnrolmentGenerationUnproven, NextStep: setupprogress.NextCheckConnection},
	}}, nil
}

func (s *setupProgressRouteService) ForEnrolment(_ context.Context, _ auth.Session, id string) (setupprogress.Progress, error) {
	return s.progress("enrolment", id)
}

func (s *setupProgressRouteService) ForDevice(_ context.Context, _ auth.Session, id string) (setupprogress.Progress, error) {
	return s.progress("device", id)
}

func setupProgressRouter(t *testing.T, service MDMSetupProgressService, responseBytes uint64) chi.Router {
	t.Helper()
	router := chi.NewRouter()
	if err := MountMDMSetupProgressRoutes(router, MDMSetupProgressRoutesConfig{Sessions: mdmDeviceRouteSessions{}, Service: service, ExpectedOrigin: "https://console.example.test", ResponseBytes: responseBytes}); err != nil {
		t.Fatal(err)
	}
	return router
}

func TestMDMSetupProgressRoutesReadByEnrolmentAndByDevice(t *testing.T) {
	t.Parallel()
	service := &setupProgressRouteService{}
	router := setupProgressRouter(t, service, 4096)
	id := uuid.NewString()
	for kind, path := range map[string]string{"enrolment": "/api/v1/mdm/enrolments/" + id + "/setup-progress", "device": "/api/v1/devices/" + id + "/setup-progress"} {
		response := httptest.NewRecorder()
		router.ServeHTTP(response, mdmDeviceRouteRequest(http.MethodGet, path))
		var body setupprogress.Progress
		if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "no-store" || json.Unmarshal(response.Body.Bytes(), &body) != nil || body.EnrolmentID != id || len(body.Tasks) != 1 {
			t.Fatalf("%s read = %d %v %s", kind, response.Code, response.Header(), response.Body)
		}
		if !slices.Contains(service.calls, kind+" "+id) {
			t.Fatalf("%s read called %v", kind, service.calls)
		}
		// An unset fact is null on the wire, never absent: the console reads exact keys.
		for _, field := range []string{`"generation":null`, `"generationStartedAt":null`, `"agentLastContactAt":null`, `"source":null`, `"software":null`, `"homebrewSequence":null`} {
			if !strings.Contains(response.Body.String(), field) {
				t.Errorf("%s read lacks %s: %s", kind, field, response.Body)
			}
		}
	}
}

func TestMDMSetupProgressRoutesRefuseMalformedReadsBeforeTheService(t *testing.T) {
	t.Parallel()
	service := &setupProgressRouteService{}
	router := setupProgressRouter(t, service, 4096)
	id := uuid.NewString()
	for name, request := range map[string]*http.Request{
		"query":      mdmDeviceRouteRequest(http.MethodGet, "/api/v1/mdm/enrolments/"+id+"/setup-progress?x=1"),
		"identifier": mdmDeviceRouteRequest(http.MethodGet, "/api/v1/devices/not-a-uuid/setup-progress"),
	} {
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		if response.Code != http.StatusBadRequest {
			t.Errorf("%s = %d, want 400", name, response.Code)
		}
	}
	missing := mdmDeviceRouteRequest(http.MethodGet, "/api/v1/mdm/enrolments/"+id+"/setup-progress")
	missing.Header.Del("X-CSRF-Token")
	response := httptest.NewRecorder()
	router.ServeHTTP(response, missing)
	if response.Code != http.StatusUnauthorized {
		t.Errorf("no CSRF header = %d, want 401", response.Code)
	}
	if len(service.calls) != 0 {
		t.Errorf("a refused read reached the service: %v", service.calls)
	}
}

func TestMDMSetupProgressRoutesMapServiceFailures(t *testing.T) {
	t.Parallel()
	path := "/api/v1/mdm/enrolments/" + uuid.NewString() + "/setup-progress"
	for status, err := range map[int]error{
		http.StatusBadRequest: setupprogress.ErrInvalid, http.StatusForbidden: setupprogress.ErrForbidden,
		http.StatusNotFound: setupprogress.ErrNotFound, http.StatusServiceUnavailable: errors.Join(setupprogress.ErrUnavailable, errors.New("private cause")),
	} {
		response := httptest.NewRecorder()
		setupProgressRouter(t, &setupProgressRouteService{err: err}, 4096).ServeHTTP(response, mdmDeviceRouteRequest(http.MethodGet, path))
		if response.Code != status || strings.Contains(response.Body.String(), "private cause") {
			t.Errorf("%v = %d %s, want %d", err, response.Code, response.Body, status)
		}
	}
	response := httptest.NewRecorder()
	setupProgressRouter(t, &setupProgressRouteService{}, 16).ServeHTTP(response, mdmDeviceRouteRequest(http.MethodGet, path))
	if response.Code != http.StatusServiceUnavailable {
		t.Errorf("a response over the byte budget = %d, want 503", response.Code)
	}
}

func TestMDMSetupProgressOpenAPINamesTheClosedVocabularies(t *testing.T) {
	t.Parallel()
	document := map[string]any{"paths": map[string]any{}}
	addMDMSetupProgressOpenAPI(document)
	paths := document["paths"].(map[string]any)
	for _, path := range []string{mdmEnrolmentSetupPath, mdmDeviceSetupPath} {
		if _, ok := paths[path].(map[string]any)["get"]; !ok {
			t.Errorf("%s is absent from the OpenAPI document", path)
		}
	}
	raw, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	for _, list := range [][]string{setupprogress.TaskNames(), setupprogress.States(), setupprogress.Reasons(), setupprogress.NextSteps(), setupprogress.Sources(),
		appinstall.SequenceSteps(), appinstall.SequenceStates(), appinstall.SequenceReasons()} {
		encoded, err := json.Marshal(list)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(raw), `"enum":`+string(encoded)) {
			t.Errorf("the OpenAPI document lacks the vocabulary %s", encoded)
		}
	}
}
