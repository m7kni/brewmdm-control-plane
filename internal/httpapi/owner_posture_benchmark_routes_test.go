package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/benchmark"
	"github.com/m7kni/brewmdm-control-plane/internal/posture"
)

type benchmarkRouteService struct {
	err   error
	calls []string
}

func (s *benchmarkRouteService) Catalogue(_ context.Context, _ auth.Session, cursor string) (benchmark.Catalogue, error) {
	call := "catalogue"
	if cursor != "" {
		call += " " + cursor
	}
	s.calls = append(s.calls, call)
	return benchmark.Catalogue{Releases: []benchmark.CatalogueRelease{}, RefusedReleases: []benchmark.RefusedRelease{}, Imports: []benchmark.ImportRecord{}}, s.err
}
func (s *benchmarkRouteService) Detail(_ context.Context, _ auth.Session, id string) (benchmark.Detail, error) {
	s.calls = append(s.calls, "detail "+id)
	return benchmark.Detail{Rules: []benchmark.RevisionRule{}}, s.err
}
func (s *benchmarkRouteService) Fleet(_ context.Context, _ auth.Session, id string) (benchmark.FleetReport, error) {
	s.calls = append(s.calls, "fleet "+id)
	return benchmark.FleetReport{Revision: id, AsOf: postureRouteNow, Rules: []benchmark.FleetRule{}}, s.err
}
func (s *benchmarkRouteService) Device(_ context.Context, _ auth.Session, id, enrolment string) (benchmark.DeviceReport, error) {
	s.calls = append(s.calls, "device "+id+" "+enrolment)
	return benchmark.DeviceReport{Report: benchmark.Report{Revision: id, EnrolmentID: enrolment, Rules: []benchmark.RuleReport{}}, AsOf: postureRouteNow, CheckPolicies: []posture.AppliedPolicy{}}, s.err
}
func (s *benchmarkRouteService) Profile(_ context.Context, _ auth.Session, id string) ([]byte, error) {
	s.calls = append(s.calls, "profile "+id)
	return []byte("<plist/>"), s.err
}
func (s *benchmarkRouteService) Import(_ context.Context, _ auth.Session, id, name string) (benchmark.ImportRecord, error) {
	s.calls = append(s.calls, "import "+id+" "+name)
	return benchmark.ImportRecord{ID: uuid.NewString(), Version: 1, Revision: id, CheckPolicyName: name, ImportedAt: postureRouteNow}, s.err
}

func benchmarkRouter(t *testing.T, service BenchmarkService) http.Handler {
	t.Helper()
	router := chi.NewRouter()
	user, session := uuid.NewString(), uuid.NewString()
	if err := MountPostureRoutes(router, PostureRoutesConfig{
		ExpectedOrigin: ownerEnrollmentTestOrigin, Service: &postureRouteService{}, Benchmarks: service,
		Sessions: ownerEnrollmentSessionAuthorizerFunc(func(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error) {
			return auth.Session{ID: session, UserID: user, Scope: auth.GeneralSession}, nil
		}),
	}); err != nil {
		t.Fatal(err)
	}
	return router
}

func TestPostureBenchmarkRoutes(t *testing.T) {
	t.Parallel()
	service := &benchmarkRouteService{}
	router := benchmarkRouter(t, service)
	digest, enrolment := strings.Repeat("a", 64), uuid.NewString()
	base := "/api/v1/posture/benchmarks"
	revision := base + "/revisions/" + digest
	want := []string{}
	for _, read := range []struct{ path, call string }{
		{base, "catalogue"},
		{base + "?cursor=2026-01-01T00%3A00%3A00Z~" + enrolment, "catalogue 2026-01-01T00:00:00Z~" + enrolment},
		{revision, "detail sha256:" + digest},
		{revision + "/fleet", "fleet sha256:" + digest},
		{revision + "/devices/" + enrolment, "device sha256:" + digest + " " + enrolment},
		{revision + "/configuration", "profile sha256:" + digest},
	} {
		want = append(want, read.call)
		response := updateLatestServe(router, updateLatestRequest(http.MethodGet, read.path, "", true))
		if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "no-store" || service.calls[len(service.calls)-1] != read.call {
			t.Fatalf("GET %s: %d %v", read.path, response.Code, service.calls)
		}
		if strings.HasSuffix(read.path, "/configuration") {
			if response.Header().Get("Content-Type") != "application/x-apple-aspen-config" || response.Header().Get("X-Content-Type-Options") != "nosniff" || !strings.HasPrefix(response.Header().Get("Content-Disposition"), "attachment;") {
				t.Fatalf("configuration headers = %v", response.Header())
			}
			continue
		}
		var body map[string]json.RawMessage
		if json.Unmarshal(response.Body.Bytes(), &body) != nil || string(body["schemaVersion"]) != "1" {
			t.Fatalf("GET %s body = %s", read.path, response.Body.String())
		}
	}
	for name, path := range map[string]string{
		"a short digest":     base + "/revisions/abc",
		"an upper digest":    base + "/revisions/" + strings.Repeat("A", 64),
		"a prefixed digest":  base + "/revisions/sha256:" + digest,
		"a bad enrolment":    revision + "/devices/not-a-uuid",
		"a query":            revision + "?x=1",
		"a query on fleet":   revision + "/fleet?x=1",
		"a query on profile": revision + "/configuration?x=1",
		"an empty cursor":    base + "?cursor=",
		"two cursors":        base + "?cursor=first&cursor=second",
		"an extra filter":    base + "?cursor=first&filter=x",
	} {
		if response := updateLatestServe(router, updateLatestRequest(http.MethodGet, path, "", true)); response.Code != http.StatusBadRequest {
			t.Errorf("%s: %d", name, response.Code)
		}
	}
	body := `{"revision":"sha256:` + digest + `","checkPolicyName":"Moderate v1"}`
	if response := updateLatestServe(router, updateLatestRequest(http.MethodPost, base+"/imports", body, true)); response.Code != http.StatusOK {
		t.Fatalf("import: %d %s", response.Code, response.Body.String())
	}
	want = append(want, "import sha256:"+digest+" Moderate v1")
	for name, bad := range map[string]string{
		"no name":     `{"revision":"sha256:` + digest + `"}`,
		"extra field": strings.Replace(body, "{", `{"groupIds":[],`, 1),
		"no prefix":   strings.Replace(body, "sha256:", "", 1),
		"null name":   `{"revision":"sha256:` + digest + `","checkPolicyName":null}`,
	} {
		if response := updateLatestServe(router, updateLatestRequest(http.MethodPost, base+"/imports", bad, true)); response.Code != http.StatusBadRequest {
			t.Errorf("%s: %d", name, response.Code)
		}
	}
	keyed := updateLatestRequest(http.MethodPost, base+"/imports", body, true)
	keyed.Header.Set("Idempotency-Key", "synthetic-benchmark-key-1")
	if response := updateLatestServe(router, keyed); response.Code != http.StatusBadRequest {
		t.Errorf("an Idempotency-Key: %d", response.Code)
	}
	if strings.Join(service.calls, "|") != strings.Join(want, "|") {
		t.Fatalf("service calls = %v, want %v", service.calls, want)
	}
	for err, status := range map[error]int{posture.ErrInvalidInput: http.StatusBadRequest, posture.ErrForbidden: http.StatusForbidden, posture.ErrNotFound: http.StatusNotFound, posture.ErrConflict: http.StatusConflict, posture.ErrUnavailable: http.StatusServiceUnavailable} {
		failing := benchmarkRouter(t, &benchmarkRouteService{err: err})
		for _, path := range []string{revision, revision + "/configuration"} {
			if response := updateLatestServe(failing, updateLatestRequest(http.MethodGet, path, "", true)); response.Code != status {
				t.Errorf("GET %s %v: %d", path, err, response.Code)
			}
		}
		if response := updateLatestServe(failing, updateLatestRequest(http.MethodPost, base+"/imports", body, true)); response.Code != status {
			t.Errorf("import %v: %d", err, response.Code)
		}
	}
	if response := updateLatestServe(benchmarkRouter(t, nil), updateLatestRequest(http.MethodGet, base, "", true)); response.Code != http.StatusNotFound {
		t.Errorf("unmounted: %d", response.Code)
	}
}
