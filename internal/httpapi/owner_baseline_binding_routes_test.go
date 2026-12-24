package httpapi

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/baseline"
)

const baselineBindingsPath = "/api/v1/mdm/baseline/bindings"

// baselineBindingCanary is the unique value every binding save test submits.
// It may reach the service as input and nowhere else.
const baselineBindingCanary = "BINDING-CANARY-4c1f8e2d-write-only"

func baselineCanaryBody() string {
	return `{"values":[{"row":"laptop/firewall","placeholder":"<tenant-value>","value":"` + baselineBindingCanary + `"},` +
		`{"row":"server/firewall","placeholder":"<credential-ref>","value":"` + baselineBindingCanary + `-ref"}],` +
		`"pppc":[{"row":"laptop/privacy","service":"SystemPolicyAllFiles","authorization":"Allow",` +
		`"identity":{"identifier":"com.example.agent","identifierType":"bundleID","codeRequirement":"identifier \"com.example.agent\""},` +
		`"receiver":{"identifier":"com.example.receiver","identifierType":"bundleID","codeRequirement":"identifier \"com.example.receiver\""}}]}`
}

func baselinePut(body string, mutate ...func(*http.Request)) *http.Request {
	request := baselineGet(baselineBindingsPath)
	request.Method = http.MethodPut
	request.Body = baselineBody(body)
	request.ContentLength = int64(len(body))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Origin", baselineOrigin)
	for _, change := range mutate {
		change(request)
	}
	return request
}

func assertNoBindingCanary(t *testing.T, surface, data string) {
	t.Helper()
	if strings.Contains(data, baselineBindingCanary) || strings.Contains(data, "BINDING-CANARY") {
		t.Errorf("%s carries the binding canary", surface)
	}
}

func TestOwnerBaselineBindingSaveMountNeedsTheLimitsFileBodyCap(t *testing.T) {
	t.Parallel()
	for name, bound := range map[string]uint64{"zero": 0, "huge": 1 << 40} {
		limits := baselineLimits(t)
		limits.MDMBaselineBindingRequestBytes = bound
		config := OwnerBaselineRoutesConfig{Sessions: baselineSessions{}, Service: &baselineFake{}, ExpectedOrigin: baselineOrigin, Limits: limits}
		if err := MountOwnerBaselineRoutes(chi.NewRouter(), config); err == nil {
			t.Errorf("%s request bound: mount accepted", name)
		}
	}
}

func TestOwnerBaselineBindingSaveHandsTheExactBindingToTheService(t *testing.T) {
	t.Parallel()
	createdAt := time.Unix(1_700_000_000, 0).UTC()
	service := &baselineFake{summary: baseline.BindingSummary{Revision: 4, Values: 2, Grants: 1, CreatedAt: createdAt}}
	response := serveBaseline(mountBaseline(t, baselineSessions{}, service), baselinePut(baselineCanaryBody()))
	if response.Code != http.StatusOK || service.calls != 1 {
		t.Fatalf("status=%d calls=%d body=%s", response.Code, service.calls, response.Body.String())
	}
	receiver := baseline.CodeIdentity{Identifier: "com.example.receiver", IdentifierType: "bundleID", CodeRequirement: `identifier "com.example.receiver"`}
	want := baseline.Binding{
		Values: []baseline.BoundValue{
			{Row: "laptop/firewall", Placeholder: "<tenant-value>", Value: baselineBindingCanary},
			{Row: "server/firewall", Placeholder: "<credential-ref>", Value: baselineBindingCanary + "-ref"},
		},
		PPPC: []baseline.PPPCGrant{{Row: "laptop/privacy", Service: "SystemPolicyAllFiles", Authorization: "Allow",
			Identity: baseline.CodeIdentity{Identifier: "com.example.agent", IdentifierType: "bundleID", CodeRequirement: `identifier "com.example.agent"`}, Receiver: &receiver}},
	}
	if !reflect.DeepEqual(service.saved[0], want) {
		t.Fatalf("service got %+v, want %+v", service.saved[0], want)
	}
	var body map[string]any
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	keys := make([]string, 0, len(body))
	for key := range body {
		keys = append(keys, key)
	}
	for _, key := range []string{"revision", "values", "grants", "createdAt"} {
		if _, ok := body[key]; !ok {
			t.Errorf("response lacks %s: %s", key, response.Body.String())
		}
	}
	for _, key := range keys {
		if !baselineQueryKeyAllowed([]string{"revision", "values", "grants", "createdAt", "requestId"}, key) {
			t.Errorf("response carries unexpected key %q", key)
		}
	}
	if body["revision"] != float64(4) || body["createdAt"] != "2023-11-14T22:13:20Z" || response.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("response = %s headers=%v", response.Body.String(), response.Header())
	}
	assertNoBindingCanary(t, "save response", response.Body.String()+fmt.Sprint(response.Header()))

	// An empty binding is a valid revision that binds nothing.
	empty := serveBaseline(mountBaseline(t, baselineSessions{}, service), baselinePut(`{"values":[],"pppc":[]}`))
	if empty.Code != http.StatusOK || len(service.saved) != 2 || len(service.saved[1].Values) != 0 || len(service.saved[1].PPPC) != 0 {
		t.Fatalf("empty binding status=%d saved=%+v", empty.Code, service.saved)
	}
}

func TestOwnerBaselineBindingSaveFollowsTheOwnerUpdateHeaderContract(t *testing.T) {
	t.Parallel()
	service := &baselineFake{}
	rejecting := mountBaseline(t, baselineSessions{reject: true}, service)
	if response := serveBaseline(rejecting, baselinePut(baselineCanaryBody())); response.Code != http.StatusUnauthorized || service.calls != 0 {
		t.Fatalf("rejected session: status=%d calls=%d", response.Code, service.calls)
	}
	router := mountBaseline(t, baselineSessions{}, service)
	for name, tc := range map[string]struct {
		mutate func(*http.Request)
		status int
	}{
		"no csrf header":      {func(r *http.Request) { r.Header.Del("X-CSRF-Token") }, http.StatusUnauthorized},
		"no cookies":          {func(r *http.Request) { r.Header.Del("Cookie") }, http.StatusUnauthorized},
		"idempotency key":     {func(r *http.Request) { r.Header.Set("Idempotency-Key", strings.Repeat("k", 20)) }, http.StatusBadRequest},
		"no content type":     {func(r *http.Request) { r.Header.Del("Content-Type") }, http.StatusBadRequest},
		"text content type":   {func(r *http.Request) { r.Header.Set("Content-Type", "text/plain") }, http.StatusBadRequest},
		"charset parameter":   {func(r *http.Request) { r.Header.Set("Content-Type", "application/json; charset=utf-8") }, http.StatusBadRequest},
		"content encoding":    {func(r *http.Request) { r.Header.Set("Content-Encoding", "gzip") }, http.StatusBadRequest},
		"authorization":       {func(r *http.Request) { r.Header.Set("Authorization", "Bearer x") }, http.StatusBadRequest},
		"no origin":           {func(r *http.Request) { r.Header.Del("Origin") }, http.StatusBadRequest},
		"foreign origin":      {func(r *http.Request) { r.Header.Set("Origin", "https://evil.test") }, http.StatusBadRequest},
		"cross site":          {func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "cross-site") }, http.StatusBadRequest},
		"navigate mode":       {func(r *http.Request) { r.Header.Set("Sec-Fetch-Mode", "navigate") }, http.StatusBadRequest},
		"query":               {func(r *http.Request) { r.URL.RawQuery = "value=" + baselineBindingCanary }, http.StatusBadRequest},
		"empty forced query":  {func(r *http.Request) { r.URL.ForceQuery = true }, http.StatusBadRequest},
		"repeated csrf value": {func(r *http.Request) { r.Header.Add("X-CSRF-Token", r.Header.Get("X-CSRF-Token")) }, http.StatusUnauthorized},
	} {
		response := serveBaseline(router, baselinePut(baselineCanaryBody(), tc.mutate))
		if response.Code != tc.status || service.calls != 0 {
			t.Errorf("%s: status=%d calls=%d, want %d and no service call", name, response.Code, service.calls, tc.status)
		}
		assertNoBindingCanary(t, name+" response", response.Body.String()+fmt.Sprint(response.Header()))
	}
}

func TestOwnerBaselineBindingSaveRefusesEveryMalformedBodyBeforeTheService(t *testing.T) {
	t.Parallel()
	service := &baselineFake{}
	router := mountBaseline(t, baselineSessions{}, service)
	value := `{"row":"laptop/firewall","placeholder":"<tenant-value>","value":"` + baselineBindingCanary + `"}`
	identity := `{"identifier":"a","identifierType":"bundleID","codeRequirement":"r"}`
	grant := func(extra string) string {
		return `{"row":"laptop/privacy","service":"s","authorization":"Allow","identity":` + identity + extra + `}`
	}
	limit := int(baselineLimits(t).MDMBaselineBindingRequestBytes) // #nosec G115 -- the limits source bounds it below MaxInt32.
	for name, body := range map[string]string{
		"empty":                ``,
		"not json":             `values=` + baselineBindingCanary,
		"array":                `[` + value + `]`,
		"null":                 `null`,
		"missing pppc":         `{"values":[` + value + `]}`,
		"missing values":       `{"pppc":[]}`,
		"unknown top key":      `{"values":[],"pppc":[],"revision":3}`,
		"case variant key":     `{"Values":[` + value + `],"pppc":[]}`,
		"duplicate top key":    `{"values":[],"values":[` + value + `],"pppc":[]}`,
		"null values":          `{"values":null,"pppc":[]}`,
		"object values":        `{"values":{},"pppc":[]}`,
		"trailing document":    `{"values":[],"pppc":[]}{"values":[` + value + `],"pppc":[]}`,
		"trailing garbage":     `{"values":[],"pppc":[]} x`,
		"null value item":      `{"values":[null],"pppc":[]}`,
		"value missing key":    `{"values":[{"row":"laptop/firewall","value":"` + baselineBindingCanary + `"}],"pppc":[]}`,
		"value extra key":      `{"values":[{"row":"laptop/firewall","placeholder":"<tenant-value>","value":"` + baselineBindingCanary + `","note":"x"}],"pppc":[]}`,
		"value case variant":   `{"values":[{"row":"laptop/firewall","placeholder":"<tenant-value>","Value":"` + baselineBindingCanary + `"}],"pppc":[]}`,
		"value duplicate key":  `{"values":[{"row":"laptop/firewall","placeholder":"<tenant-value>","value":"x","value":"` + baselineBindingCanary + `"}],"pppc":[]}`,
		"value not a string":   `{"values":[{"row":"laptop/firewall","placeholder":"<tenant-value>","value":7}],"pppc":[]}`,
		"grant missing key":    `{"values":[],"pppc":[{"row":"laptop/privacy","service":"s","identity":` + identity + `}]}`,
		"grant extra key":      `{"values":[],"pppc":[` + grant(`,"value":"`+baselineBindingCanary+`"`) + `]}`,
		"grant null receiver":  `{"values":[],"pppc":[` + grant(`,"receiver":null`) + `]}`,
		"identity extra key":   `{"values":[],"pppc":[{"row":"laptop/privacy","service":"s","authorization":"Allow","identity":{"identifier":"a","identifierType":"bundleID","codeRequirement":"r","secret":"` + baselineBindingCanary + `"}}]}`,
		"identity missing key": `{"values":[],"pppc":[{"row":"laptop/privacy","service":"s","authorization":"Allow","identity":{"identifier":"a","identifierType":"bundleID"}}]}`,
		"receiver extra key":   `{"values":[],"pppc":[` + grant(`,"receiver":{"identifier":"a","identifierType":"bundleID","codeRequirement":"r","x":1}`) + `]}`,
		"null value leaf":      `{"values":[{"row":"laptop/firewall","placeholder":"<tenant-value>","value":null}],"pppc":[]}`,
		"null identity leaf":   `{"values":[],"pppc":[{"row":"laptop/privacy","service":"s","authorization":"Allow","identity":{"identifier":"a","identifierType":"bundleID","codeRequirement":null}}]}`,
		"null receiver leaf":   `{"values":[],"pppc":[` + grant(`,"receiver":{"identifier":"a","identifierType":null,"codeRequirement":"r"}`) + `]}`,
		"over the body cap":    `{"values":[` + value + `],"pppc":[]}` + strings.Repeat(" ", limit),
	} {
		response := serveBaseline(router, baselinePut(body))
		if response.Code != http.StatusBadRequest || service.calls != 0 {
			t.Errorf("%s: status=%d calls=%d, want 400 and no service call", name, response.Code, service.calls)
		}
		assertNoBindingCanary(t, name+" response", response.Body.String()+fmt.Sprint(response.Header()))
	}
	// A body of exactly the cap is read whole and decoded.
	exact := `{"values":[` + value + `],"pppc":[]}`
	exact += strings.Repeat(" ", limit-len(exact))
	if response := serveBaseline(router, baselinePut(exact)); response.Code != http.StatusOK || service.calls != 1 {
		t.Fatalf("body at the cap: status=%d calls=%d", response.Code, service.calls)
	}
}

func TestOwnerBaselineBindingSaveMapsServiceErrorsWithoutEchoingThem(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		err    error
		status int
	}{
		"invalid binding": {baseline.ErrBindingInvalid, http.StatusBadRequest},
		"forbidden":       {baseline.ErrForbidden, http.StatusForbidden},
		"unavailable":     {baseline.ErrUnavailable, http.StatusServiceUnavailable},
		"wrapped invalid": {fmt.Errorf("value %s: %w", baselineBindingCanary, baseline.ErrBindingInvalid), http.StatusBadRequest},
		"unknown":         {errors.New("pq: " + baselineBindingCanary), http.StatusServiceUnavailable},
	} {
		service := &baselineFake{err: tc.err}
		response := serveBaseline(mountBaseline(t, baselineSessions{}, service), baselinePut(baselineCanaryBody()))
		if response.Code != tc.status {
			t.Errorf("%s: status=%d, want %d", name, response.Code, tc.status)
		}
		assertNoBindingCanary(t, name+" response", response.Body.String()+fmt.Sprint(response.Header()))
	}
}

// captureBaselineLogs routes the default logger and the request logging
// middleware's logger, at debug level, into one buffer for the test's life.
func captureBaselineLogs(t *testing.T) (*bytes.Buffer, *slog.Logger) {
	t.Helper()
	var output bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&output, &slog.HandlerOptions{Level: slog.LevelDebug}))
	previous := slog.Default()
	slog.SetDefault(logger)
	t.Cleanup(func() { slog.SetDefault(previous) })
	return &output, logger
}

// TestOwnerBaselineBindingCanaryNeverLeavesTheSave drives the real baseline
// service behind the real route and the request logging middleware. A unique
// canary goes in through a successful save, a refused (invalid) save and a
// forbidden save; it must not appear in any response body or header, the
// audit ledger, the stored ciphertext or the captured server logs.
func TestOwnerBaselineBindingCanaryNeverLeavesTheSave(t *testing.T) {
	logs, logger := captureBaselineLogs(t)
	repository := &baselineRepository{}
	service, err := baseline.NewService(repository, baselineCustody{}, baseline.PublishedCatalogue(), baselineLimits(t))
	if err != nil {
		t.Fatal(err)
	}
	router := RequestLoggingMiddleware(logger)(mountBaseline(t, baselineSessions{}, service))

	saved := serveBaseline(router, baselinePut(baselineCanaryBody()))
	if saved.Code != http.StatusOK || len(repository.stored) != 1 {
		t.Fatalf("save status=%d stored=%d body=%s", saved.Code, len(repository.stored), saved.Body.String())
	}
	invalid := strings.Replace(baselineCanaryBody(), "<tenant-value>", "<not-a-placeholder>", 1)
	refused := serveBaseline(router, baselinePut(invalid))
	if refused.Code != http.StatusBadRequest || len(repository.stored) != 1 {
		t.Fatalf("invalid save status=%d stored=%d", refused.Code, len(repository.stored))
	}
	forbidden := serveBaseline(RequestLoggingMiddleware(logger)(mountBaseline(t, baselineSessions{}, &baselineFake{err: baseline.ErrForbidden})), baselinePut(baselineCanaryBody()))
	if forbidden.Code != http.StatusForbidden {
		t.Fatalf("forbidden save status=%d", forbidden.Code)
	}
	listed := serveBaseline(router, baselineGet(baselineBindingsPath))
	if listed.Code != http.StatusOK {
		t.Fatalf("list status=%d", listed.Code)
	}
	for name, response := range map[string]*httptest.ResponseRecorder{"saved": saved, "refused": refused, "forbidden": forbidden, "listed": listed} {
		assertNoBindingCanary(t, name+" body", response.Body.String())
		for header, values := range response.Header() {
			assertNoBindingCanary(t, name+" header "+header, strings.Join(values, ","))
		}
	}
	assertNoBindingCanary(t, "audit ledger", fmt.Sprintf("%+v", repository.audited))
	for _, stored := range repository.stored {
		assertNoBindingCanary(t, "stored ciphertext", string(stored.Sealed.Ciphertext)+string(stored.Sealed.Tag)+string(stored.Sealed.Nonce))
	}
	if logs.Len() == 0 {
		t.Fatal("the request logging middleware captured nothing, so the log check would be vacuous")
	}
	assertNoBindingCanary(t, "server logs", logs.String())
	if len(repository.audited) != 1 || repository.audited[0].Name != baseline.AuditBindingSaved || repository.audited[0].BindingRevision != 1 {
		t.Fatalf("audit ledger = %+v, want one binding-saved fact", repository.audited)
	}
	if !strings.Contains(saved.Body.String(), `"values":2`) || !strings.Contains(saved.Body.String(), `"grants":1`) {
		t.Fatalf("save summary = %s", saved.Body.String())
	}
}
