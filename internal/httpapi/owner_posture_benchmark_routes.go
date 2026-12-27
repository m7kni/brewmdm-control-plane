package httpapi

import (
	"context"
	"net/http"
	"net/url"
	"regexp"
	"strconv"

	"github.com/go-chi/chi/v5"

	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/benchmark"
)

const (
	postureBenchmarksPath       = "/api/v1/posture/benchmarks"
	postureBenchmarkImportsPath = "/api/v1/posture/benchmarks/imports"
	postureBenchmarkPath        = "/api/v1/posture/benchmarks/revisions/{revision}"
	postureBenchmarkFleetPath   = "/api/v1/posture/benchmarks/revisions/{revision}/fleet"
	postureBenchmarkDevicePath  = "/api/v1/posture/benchmarks/revisions/{revision}/devices/{enrolmentId}"
	postureBenchmarkProfilePath = "/api/v1/posture/benchmarks/revisions/{revision}/configuration"
)

var (
	// benchmarkRevisionPattern is a revision identity in a path: the lowercase
	// SHA-256 without its scheme prefix.
	benchmarkRevisionPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)
	benchmarkIdentityPattern = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
)

// BenchmarkService is the security benchmark surface: the shipped releases and
// imports, a revision's rules, its posture for a Mac or the fleet, its rendered
// configuration, and the Owner import.
type BenchmarkService interface {
	Catalogue(context.Context, auth.Session, string) (benchmark.Catalogue, error)
	Detail(context.Context, auth.Session, string) (benchmark.Detail, error)
	Fleet(context.Context, auth.Session, string) (benchmark.FleetReport, error)
	Device(context.Context, auth.Session, string, string) (benchmark.DeviceReport, error)
	Profile(context.Context, auth.Session, string) ([]byte, error)
	Import(context.Context, auth.Session, string, string) (benchmark.ImportRecord, error)
}

var postureBenchmarkImportSchema = strictObject{
	fields:   map[string]strictRule{"revision": {kind: strictString}, "checkPolicyName": {kind: strictString}},
	required: required("revision", "checkPolicyName"),
}

func (r postureRoutes) mountBenchmarks(router chi.Router) {
	if r.config.Benchmarks == nil {
		return
	}
	router.Method(http.MethodGet, postureBenchmarksPath, agentOperation{authz.FleetRead, r.benchmarks})
	router.Method(http.MethodGet, postureBenchmarkPath, agentOperation{authz.FleetRead, r.benchmark})
	router.Method(http.MethodGet, postureBenchmarkFleetPath, agentOperation{authz.FleetRead, r.benchmarkFleet})
	router.Method(http.MethodGet, postureBenchmarkDevicePath, agentOperation{authz.FleetRead, r.benchmarkDevice})
	router.Method(http.MethodGet, postureBenchmarkProfilePath, agentOperation{authz.FleetRead, r.benchmarkProfile})
	router.Method(http.MethodPost, postureBenchmarkImportsPath, agentOperation{authz.IdentityManage, r.importBenchmark})
}

// benchmarkRead checks the query-free GET contract and required revision path.
// It has written the failure when it returns false.
func (r postureRoutes) benchmarkRead(w http.ResponseWriter, request *http.Request) (string, auth.Session, bool) {
	revision := chi.URLParam(request, "revision")
	if !r.validGET(request) || !benchmarkRevisionPattern.MatchString(revision) {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return "", auth.Session{}, false
	}
	session, ok := r.browser.authorizeRequest(w, request)
	return "sha256:" + revision, session, ok
}

func (r postureRoutes) benchmarks(w http.ResponseWriter, request *http.Request) {
	cursor, valid := benchmarkCatalogueCursor(request)
	if !valid || !r.validGETTransport(request) {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := r.browser.authorizeRequest(w, request)
	if !ok {
		return
	}
	catalogue, err := r.config.Benchmarks.Catalogue(request.Context(), session, cursor)
	if err != nil {
		r.failure(w, err)
		return
	}
	r.writeBounded(w, struct {
		SchemaVersion int `json:"schemaVersion"`
		benchmark.Catalogue
	}{1, catalogue})
}

// Only the catalogue GET takes a query: one non-empty continuation token.
func benchmarkCatalogueCursor(request *http.Request) (string, bool) {
	if request.URL.RawQuery == "" {
		return "", !request.URL.ForceQuery
	}
	query, err := url.ParseQuery(request.URL.RawQuery)
	values := query["cursor"]
	if err != nil || len(query) != 1 || len(values) != 1 || values[0] == "" {
		return "", false
	}
	return values[0], true
}

func (r postureRoutes) benchmark(w http.ResponseWriter, request *http.Request) {
	revision, session, ok := r.benchmarkRead(w, request)
	if !ok {
		return
	}
	detail, err := r.config.Benchmarks.Detail(request.Context(), session, revision)
	if err != nil {
		r.failure(w, err)
		return
	}
	r.writeBounded(w, struct {
		SchemaVersion int              `json:"schemaVersion"`
		Benchmark     benchmark.Detail `json:"benchmark"`
	}{1, detail})
}

func (r postureRoutes) benchmarkFleet(w http.ResponseWriter, request *http.Request) {
	revision, session, ok := r.benchmarkRead(w, request)
	if !ok {
		return
	}
	report, err := r.config.Benchmarks.Fleet(request.Context(), session, revision)
	if err != nil {
		r.failure(w, err)
		return
	}
	r.writeBounded(w, struct {
		SchemaVersion int `json:"schemaVersion"`
		benchmark.FleetReport
	}{1, report})
}

func (r postureRoutes) benchmarkDevice(w http.ResponseWriter, request *http.Request) {
	enrolment := chi.URLParam(request, "enrolmentId")
	if !canonicalid.Valid(enrolment) {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	revision, session, ok := r.benchmarkRead(w, request)
	if !ok {
		return
	}
	report, err := r.config.Benchmarks.Device(request.Context(), session, revision, enrolment)
	if err != nil {
		r.failure(w, err)
		return
	}
	r.writeBounded(w, struct {
		SchemaVersion int `json:"schemaVersion"`
		benchmark.DeviceReport
	}{1, report})
}

func (r postureRoutes) benchmarkProfile(w http.ResponseWriter, request *http.Request) {
	revision, session, ok := r.benchmarkRead(w, request)
	if !ok {
		return
	}
	raw, err := r.config.Benchmarks.Profile(request.Context(), session, revision)
	if err != nil {
		r.failure(w, err)
		return
	}
	if uint64(len(raw)) > r.config.ResponseBytes {
		writeFailure(w, FailureSet{Dependency: errInvalidRequest})
		return
	}
	header := w.Header()
	header.Set("Cache-Control", "no-store")
	header.Set("Content-Type", "application/x-apple-aspen-config")
	header.Set("X-Content-Type-Options", "nosniff")
	header.Set("Content-Disposition", `attachment; filename="benchmark.mobileconfig"`)
	header.Set("Content-Length", strconv.Itoa(len(raw)))
	w.WriteHeader(http.StatusOK)
	// #nosec G705 -- raw is the server-rendered profile, served with nosniff and an attachment disposition.
	_, _ = w.Write(raw)
}

func (r postureRoutes) importBenchmark(w http.ResponseWriter, request *http.Request) {
	if !r.validMutation(request) {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	fields, ok := r.browser.strictBody(w, request, postureBenchmarkImportSchema)
	if !ok {
		return
	}
	revision, revisionOK := decodeJSONString(fields["revision"])
	name, nameOK := decodeJSONString(fields["checkPolicyName"])
	if !revisionOK || !nameOK || !benchmarkIdentityPattern.MatchString(revision) {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := r.browser.authorizeRequest(w, request)
	if !ok {
		return
	}
	record, err := r.config.Benchmarks.Import(request.Context(), session, revision, name)
	if err != nil {
		r.failure(w, err)
		return
	}
	writeNoStoreJSON(w, http.StatusOK, struct {
		SchemaVersion int                    `json:"schemaVersion"`
		Import        benchmark.ImportRecord `json:"import"`
	}{1, record})
}
