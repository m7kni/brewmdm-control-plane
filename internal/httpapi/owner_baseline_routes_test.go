package httpapi

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/baseline"
	"github.com/m7kni/brewmdm-protocol/go/browserauth"
)

const baselineOrigin = "https://example.test"

// baselinePageItems is the real Owner API page size as an int.
func baselinePageItems(t *testing.T) int {
	t.Helper()
	return int(baselineLimits(t).PageItems) // #nosec G115 -- the limits source bounds pageItems far below MaxInt.
}

func baselineLimits(t *testing.T) adminapi.Limits {
	t.Helper()
	limits, err := adminapi.LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	return limits
}

// Canaries seeded into every private input the baseline can see. None may
// reach a route body, a header, a filename, an error or the audit ledger.
var baselineCanaries = []string{
	"CANARY-SECRET-7f3a91", "com.canary.leak-app", "CANARYTEAM9", "/Users/canary-owner/Library/private.db",
	"canary-host.estate.invalid", "CanaryRaw", "-----BEGIN CERTIFICATE-----MIICANARY", "canary-account-4412", "CanaryNestedMetadata",
}

func assertNoBaselineCanary(t *testing.T, surface, data string) {
	t.Helper()
	for _, canary := range append(append([]string{}, baselineCanaries...), "canary", "CANARY", "Canary") {
		if strings.Contains(data, canary) {
			t.Errorf("%s leaks %q", surface, canary)
		}
	}
}

type baselineSessions struct{ reject bool }

func (s baselineSessions) AuthorizeSession(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error) {
	if s.reject {
		return auth.Session{}, fmt.Errorf("%w CANARY-SECRET-7f3a91", auth.ErrSessionUnavailable)
	}
	return auth.Session{ID: "00000000-0000-4000-8000-000000000001", UserID: "00000000-0000-4000-8000-000000000002", Scope: auth.GeneralSession}, nil
}

// baselineFake records calls and answers with err or fixed documents.
type baselineFake struct {
	err     error
	file    baseline.File
	calls   int
	cursor  int64
	limit   int
	page    baseline.BindingPage
	saved   []baseline.Binding
	summary baseline.BindingSummary
}

func (f *baselineFake) Export(context.Context, auth.Session, string, baseline.Template) (baseline.File, error) {
	f.calls++
	return f.file, f.err
}

func (f *baselineFake) Diff(context.Context, auth.Session, string, string) (baseline.File, error) {
	f.calls++
	return f.file, f.err
}

func (f *baselineFake) Revisions(context.Context, auth.Session) ([]byte, error) {
	f.calls++
	return f.file.Body, f.err
}

func (f *baselineFake) ListBindings(_ context.Context, _ auth.Session, cursor int64, limit int) (baseline.BindingPage, error) {
	f.calls++
	f.cursor, f.limit = cursor, limit
	return f.page, f.err
}

func (f *baselineFake) SaveBinding(_ context.Context, _ auth.Session, binding baseline.Binding) (baseline.BindingSummary, error) {
	f.calls++
	f.saved = append(f.saved, binding)
	return f.summary, f.err
}

func mountBaseline(t *testing.T, sessions baselineSessions, service OwnerBaselineService) chi.Router {
	t.Helper()
	router := chi.NewRouter()
	if err := MountOwnerBaselineRoutes(router, OwnerBaselineRoutesConfig{Sessions: sessions, Service: service, ExpectedOrigin: baselineOrigin, Limits: baselineLimits(t)}); err != nil {
		t.Fatal(err)
	}
	return router
}

func baselineGet(target string, mutate ...func(*http.Request)) *http.Request {
	session := make([]byte, browserauth.BrowserAuthGeneralSessionTokenBytes)
	session[0] = 1
	csrf := make([]byte, browserauth.BrowserAuthGeneralSessionCsrfTokenBytes)
	request := httptest.NewRequest(http.MethodGet, target, nil)
	request.AddCookie(&http.Cookie{Name: "__Host-brewmdm-session", Value: base64.RawURLEncoding.EncodeToString(session), Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	request.AddCookie(&http.Cookie{Name: "__Host-brewmdm-csrf", Value: base64.RawURLEncoding.EncodeToString(csrf), Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	request.Header.Set("X-CSRF-Token", base64.RawURLEncoding.EncodeToString(csrf))
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	request.Header.Set("Sec-Fetch-Mode", "cors")
	for _, change := range mutate {
		change(request)
	}
	return request
}

func serveBaseline(router http.Handler, request *http.Request) *httptest.ResponseRecorder {
	recorder := httptest.NewRecorder()
	router.ServeHTTP(recorder, request)
	return recorder
}

var baselineRoutePaths = []string{
	"/api/v1/mdm/baseline/revisions",
	"/api/v1/mdm/baseline/revisions/2026.10.1/templates/laptop/export",
	"/api/v1/mdm/baseline/revisions/2026.10.1/diff/2026.11.1",
	"/api/v1/mdm/baseline/bindings",
}

func TestOwnerBaselineMountRequiresCompleteDependencies(t *testing.T) {
	t.Parallel()
	good := OwnerBaselineRoutesConfig{Sessions: baselineSessions{}, Service: &baselineFake{}, ExpectedOrigin: baselineOrigin, Limits: baselineLimits(t)}
	if err := MountOwnerBaselineRoutes(chi.NewRouter(), good); err != nil {
		t.Fatal(err)
	}
	without := func(mutate func(*OwnerBaselineRoutesConfig)) OwnerBaselineRoutesConfig {
		config := good
		mutate(&config)
		return config
	}
	for name, config := range map[string]OwnerBaselineRoutesConfig{
		"no sessions": without(func(c *OwnerBaselineRoutesConfig) { c.Sessions = nil }),
		"no service":  without(func(c *OwnerBaselineRoutesConfig) { c.Service = nil }),
		"http origin": without(func(c *OwnerBaselineRoutesConfig) { c.ExpectedOrigin = "http://example.test" }),
		"no origin":   without(func(c *OwnerBaselineRoutesConfig) { c.ExpectedOrigin = "" }),
		"no limits":   without(func(c *OwnerBaselineRoutesConfig) { c.Limits = adminapi.Limits{} }),
		"huge page":   without(func(c *OwnerBaselineRoutesConfig) { c.Limits.PageItems = 1 << 40 }),
	} {
		if err := MountOwnerBaselineRoutes(chi.NewRouter(), config); err == nil {
			t.Errorf("%s: mount accepted", name)
		}
	}
	if err := MountOwnerBaselineRoutes(nil, good); err == nil {
		t.Error("mount accepted a nil router")
	}
}

func TestOwnerBaselineRoutesAuthenticateAndRequireCSRFBeforeTheService(t *testing.T) {
	t.Parallel()
	for _, path := range baselineRoutePaths {
		service := &baselineFake{file: baseline.File{Name: "brewmdm-macos-baseline-2026.10.1-laptop.json", Body: []byte("{}")}}
		rejecting := mountBaseline(t, baselineSessions{reject: true}, service)
		response := serveBaseline(rejecting, baselineGet(path))
		if response.Code != http.StatusUnauthorized || service.calls != 0 {
			t.Errorf("%s rejected session: status=%d calls=%d", path, response.Code, service.calls)
		}
		assertNoBaselineCanary(t, path+" rejected body", response.Body.String())

		router := mountBaseline(t, baselineSessions{}, service)
		for name, mutate := range map[string]func(*http.Request){
			"no csrf header": func(r *http.Request) { r.Header.Del("X-CSRF-Token") },
			"wrong csrf header": func(r *http.Request) {
				r.Header.Set("X-CSRF-Token", base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{9}, int(browserauth.BrowserAuthGeneralSessionCsrfTokenBytes))))
			},
			"no cookies": func(r *http.Request) { r.Header.Del("Cookie") },
		} {
			if response := serveBaseline(router, baselineGet(path, mutate)); response.Code != http.StatusUnauthorized || service.calls != 0 {
				t.Errorf("%s %s: status=%d calls=%d, want 401 and no service call", path, name, response.Code, service.calls)
			}
		}
	}
}

func TestOwnerBaselineRoutesRefuseMalformedRequestsWithoutCallingTheService(t *testing.T) {
	t.Parallel()
	service := &baselineFake{file: baseline.File{Name: "brewmdm-macos-baseline-2026.10.1-laptop.json", Body: []byte("{}")}}
	router := mountBaseline(t, baselineSessions{}, service)
	for name, request := range map[string]*http.Request{
		"revision label":      baselineGet("/api/v1/mdm/baseline/revisions/CANARY-SECRET-7f3a91/templates/laptop/export"),
		"revision path":       baselineGet("/api/v1/mdm/baseline/revisions/..%2f..%2fetc/templates/laptop/export"),
		"template":            baselineGet("/api/v1/mdm/baseline/revisions/2026.10.1/templates/canary-account-4412/export"),
		"diff from":           baselineGet("/api/v1/mdm/baseline/revisions/canary-host.estate.invalid/diff/2026.10.1"),
		"diff to":             baselineGet("/api/v1/mdm/baseline/revisions/2026.10.1/diff/%2fUsers%2fcanary-owner"),
		"export query":        baselineGet("/api/v1/mdm/baseline/revisions/2026.10.1/templates/laptop/export?x=1"),
		"export force query":  baselineGet("/api/v1/mdm/baseline/revisions/2026.10.1/templates/laptop/export?"),
		"revisions query":     baselineGet("/api/v1/mdm/baseline/revisions?cursor=1"),
		"bindings unknown":    baselineGet("/api/v1/mdm/baseline/bindings?template=laptop"),
		"bindings repeated":   baselineGet("/api/v1/mdm/baseline/bindings?limit=1&limit=2"),
		"bindings cursor 0":   baselineGet("/api/v1/mdm/baseline/bindings?cursor=0"),
		"bindings cursor neg": baselineGet("/api/v1/mdm/baseline/bindings?cursor=-1"),
		"bindings cursor pad": baselineGet("/api/v1/mdm/baseline/bindings?cursor=01"),
		"bindings cursor txt": baselineGet("/api/v1/mdm/baseline/bindings?cursor=CANARY-SECRET-7f3a91"),
		"bindings limit 0":    baselineGet("/api/v1/mdm/baseline/bindings?limit=0"),
		"bindings limit big":  baselineGet("/api/v1/mdm/baseline/bindings?limit=" + strconv.FormatUint(baselineLimits(t).PageItems+1, 10)),
		"content type":        baselineGet(baselineRoutePaths[1], func(r *http.Request) { r.Header.Set("Content-Type", "application/json") }),
		"content encoding":    baselineGet(baselineRoutePaths[1], func(r *http.Request) { r.Header.Set("Content-Encoding", "gzip") }),
		"idempotency key":     baselineGet(baselineRoutePaths[1], func(r *http.Request) { r.Header.Set("Idempotency-Key", strings.Repeat("k", 20)) }),
		"cross site":          baselineGet(baselineRoutePaths[1], func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "cross-site") }),
		"no fetch mode":       baselineGet(baselineRoutePaths[1], func(r *http.Request) { r.Header.Del("Sec-Fetch-Mode") }),
		"body": baselineGet(baselineRoutePaths[1], func(r *http.Request) {
			r.Body = baselineBody("x")
			r.ContentLength = 1
		}),
	} {
		response := serveBaseline(router, request)
		if response.Code != http.StatusBadRequest || service.calls != 0 {
			t.Errorf("%s: status=%d calls=%d body=%s", name, response.Code, service.calls, response.Body.String())
		}
		assertNoBaselineCanary(t, name+" body", response.Body.String())
		assertNoBaselineCanary(t, name+" headers", fmt.Sprint(response.Header()))
	}
	// Non-GET methods are not routed.
	for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodDelete, http.MethodPatch} {
		request := baselineGet(baselineRoutePaths[1])
		request.Method = method
		if response := serveBaseline(router, request); response.Code != http.StatusMethodNotAllowed && response.Code != http.StatusNotFound {
			t.Errorf("%s status=%d", method, response.Code)
		}
	}
	if service.calls != 0 {
		t.Fatalf("service called %d times", service.calls)
	}
}

func TestOwnerBaselineExportAndDiffHeadersAndBytes(t *testing.T) {
	t.Parallel()
	exportBody := []byte("{\n  \"format\": \"x\"\n}\n")
	service := &baselineFake{file: baseline.File{Name: "brewmdm-macos-baseline-2026.10.1-server.json", Body: exportBody}}
	router := mountBaseline(t, baselineSessions{}, service)
	first := serveBaseline(router, baselineGet("/api/v1/mdm/baseline/revisions/2026.10.1/templates/server/export"))
	second := serveBaseline(router, baselineGet("/api/v1/mdm/baseline/revisions/2026.10.1/templates/server/export"))
	if first.Code != http.StatusOK || !bytes.Equal(first.Body.Bytes(), exportBody) || !bytes.Equal(first.Body.Bytes(), second.Body.Bytes()) {
		t.Fatalf("export status=%d body=%q", first.Code, first.Body.String())
	}
	for header, want := range map[string]string{
		"Content-Type":           "application/json; charset=utf-8",
		"Content-Disposition":    `attachment; filename="brewmdm-macos-baseline-2026.10.1-server.json"`,
		"Cache-Control":          "no-store",
		"X-Content-Type-Options": "nosniff",
		"Content-Length":         fmt.Sprint(len(exportBody)),
	} {
		if got := first.Header().Get(header); got != want {
			t.Errorf("%s = %q, want %q", header, got, want)
		}
	}

	service.file = baseline.File{Name: "brewmdm-macos-baseline-diff-2026.10.1-to-2026.11.1.json", Body: []byte("{}\n")}
	diff := serveBaseline(router, baselineGet("/api/v1/mdm/baseline/revisions/2026.10.1/diff/2026.11.1"))
	if diff.Code != http.StatusOK || diff.Header().Get("Content-Disposition") != `attachment; filename="brewmdm-macos-baseline-diff-2026.10.1-to-2026.11.1.json"` {
		t.Fatalf("diff status=%d disposition=%q", diff.Code, diff.Header().Get("Content-Disposition"))
	}

	service.file = baseline.File{Body: []byte(`{"format":"revisions"}`)}
	listing := serveBaseline(router, baselineGet("/api/v1/mdm/baseline/revisions"))
	if listing.Code != http.StatusOK || listing.Header().Get("Content-Disposition") != "" || listing.Body.String() != `{"format":"revisions"}` {
		t.Fatalf("revisions status=%d disposition=%q body=%q", listing.Code, listing.Header().Get("Content-Disposition"), listing.Body.String())
	}
}

func TestOwnerBaselineRefusesAFilenameOutsideTheClosedGrammar(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"", "x.json", "brewmdm-macos-baseline-2026.10.1-laptop.json\r\nSet-Cookie: x=1", `a"; filename="b`, "brewmdm-macos-baseline-CANARY-SECRET-7f3a91-laptop.json", "../brewmdm-macos-baseline-2026.10.1-laptop.json"} {
		service := &baselineFake{file: baseline.File{Name: name, Body: []byte("{}")}}
		router := mountBaseline(t, baselineSessions{}, service)
		response := serveBaseline(router, baselineGet(baselineRoutePaths[1]))
		if response.Code != http.StatusServiceUnavailable || response.Header().Get("Content-Disposition") != "" || response.Header().Get("Set-Cookie") != "" {
			t.Errorf("filename %q: status=%d headers=%v", name, response.Code, response.Header())
		}
		assertNoBaselineCanary(t, "refused filename response", response.Body.String())
	}
	service := &baselineFake{file: baseline.File{Name: "brewmdm-macos-baseline-2026.10.1-laptop.json"}}
	if response := serveBaseline(mountBaseline(t, baselineSessions{}, service), baselineGet(baselineRoutePaths[1])); response.Code != http.StatusServiceUnavailable {
		t.Errorf("empty body status = %d", response.Code)
	}
}

func TestOwnerBaselineMapsServiceErrorsWithoutEchoingThem(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		err    error
		status int
	}{
		"forbidden":   {baseline.ErrForbidden, http.StatusForbidden},
		"revision":    {baseline.ErrRevisionNotFound, http.StatusNotFound},
		"binding":     {baseline.ErrBindingNotFound, http.StatusNotFound},
		"invalid":     {baseline.ErrInvalidRequest, http.StatusBadRequest},
		"too large":   {baseline.ErrTooLarge, http.StatusServiceUnavailable},
		"unavailable": {baseline.ErrUnavailable, http.StatusServiceUnavailable},
		"unknown":     {errors.New("pq: CANARY-SECRET-7f3a91 /Users/canary-owner/Library/private.db canary-host.estate.invalid"), http.StatusServiceUnavailable},
		"wrapped":     {fmt.Errorf("export 2026.10.1 for canary-account-4412: %w", baseline.ErrRevisionNotFound), http.StatusNotFound},
	} {
		for _, path := range baselineRoutePaths {
			service := &baselineFake{err: tc.err}
			response := serveBaseline(mountBaseline(t, baselineSessions{}, service), baselineGet(path))
			if response.Code != tc.status {
				t.Errorf("%s %s: status=%d, want %d", name, path, response.Code, tc.status)
			}
			assertNoBaselineCanary(t, name+" "+path+" body", response.Body.String())
			assertNoBaselineCanary(t, name+" "+path+" headers", fmt.Sprint(response.Header()))
			if response.Header().Get("Content-Disposition") != "" {
				t.Errorf("%s %s: an error carried a download header", name, path)
			}
		}
	}
}

func TestOwnerBaselineBindingsPassPagingToTheService(t *testing.T) {
	t.Parallel()
	service := &baselineFake{page: baseline.BindingPage{Format: baseline.BindingsFormat, Revisions: []baseline.BindingSummary{{Revision: 3, Values: 2, Grants: 1, CreatedAt: time.Unix(1_700_000_000, 0).UTC()}}, NextCursor: 3}}
	router := mountBaseline(t, baselineSessions{}, service)
	response := serveBaseline(router, baselineGet("/api/v1/mdm/baseline/bindings"))
	if response.Code != http.StatusOK || service.cursor != 0 || service.limit != baselinePageItems(t) {
		t.Fatalf("default page: status=%d cursor=%d limit=%d", response.Code, service.cursor, service.limit)
	}
	response = serveBaseline(router, baselineGet("/api/v1/mdm/baseline/bindings?cursor=7&limit="+strconv.FormatUint(baselineLimits(t).PageItems, 10)))
	if response.Code != http.StatusOK || service.cursor != 7 || service.limit != baselinePageItems(t) {
		t.Fatalf("explicit page: status=%d cursor=%d limit=%d", response.Code, service.cursor, service.limit)
	}
	body := response.Body.String()
	for _, want := range []string{`"revision":3`, `"values":2`, `"grants":1`, `"nextCursor":3`, `"createdAt":"2023-11-14T22:13:20Z"`} {
		if !strings.Contains(body, want) {
			t.Errorf("page body %s lacks %s", body, want)
		}
	}
	if response.Header().Get("Cache-Control") != "no-store" {
		t.Errorf("Cache-Control = %q", response.Header().Get("Cache-Control"))
	}
}

// baselineRepository is a minimal in-memory baseline.Repository that records
// the audit events a real repository would persist.
type baselineRepository struct {
	stored  []baseline.StoredBinding
	audited []baseline.AuditEvent
}

func (r *baselineRepository) SaveBinding(_ context.Context, _ auth.Session, build func(int64, uuid.UUID) (baseline.SealedBinding, int, int, error)) (baseline.BindingSummary, error) {
	revision, id := int64(len(r.stored)+1), uuid.New()
	sealed, values, grants, err := build(revision, id)
	if err != nil {
		return baseline.BindingSummary{}, err
	}
	summary := baseline.BindingSummary{Revision: revision, Values: values, Grants: grants, CreatedAt: time.Unix(1_700_000_000, 0).UTC()}
	r.stored = append(r.stored, baseline.StoredBinding{ID: id.String(), Summary: summary, Sealed: sealed})
	r.audited = append(r.audited, baseline.AuditEvent{Name: baseline.AuditBindingSaved, BindingRevision: revision})
	return summary, nil
}

func (r *baselineRepository) ReadBinding(context.Context, auth.Session, int64) (baseline.StoredBinding, error) {
	return baseline.StoredBinding{}, baseline.ErrBindingNotFound
}

func (r *baselineRepository) ListBindings(_ context.Context, _ auth.Session, after int64, limit int) ([]baseline.BindingSummary, error) {
	var out []baseline.BindingSummary
	for _, stored := range r.stored {
		if stored.Summary.Revision > after && len(out) < limit {
			out = append(out, stored.Summary)
		}
	}
	return out, nil
}

func (r *baselineRepository) Serve(_ context.Context, _ auth.Session, event func(int) baseline.AuditEvent, produce func() ([]byte, error)) ([]byte, error) {
	body, err := produce()
	if err != nil {
		return nil, err
	}
	r.audited = append(r.audited, event(len(body)))
	return body, nil
}

type baselineCustody struct{}

func (baselineCustody) SealMDMBaselineBinding(_ context.Context, recordID string, plaintext []byte) (brewcrypto.SealedMDMBaselineBinding, error) {
	block, _ := aes.NewCipher(bytes.Repeat([]byte{7}, 32))
	gcm, _ := cipher.NewGCM(block)
	nonce := make([]byte, gcm.NonceSize())
	_, _ = rand.Read(nonce)
	sealed := gcm.Seal(nil, nonce, plaintext, []byte(recordID))
	boundary := len(sealed) - gcm.Overhead()
	return brewcrypto.SealedMDMBaselineBinding{DEKGeneration: 1, AADVersion: 1, Nonce: nonce, Ciphertext: sealed[:boundary], Tag: sealed[boundary:]}, nil
}

func (baselineCustody) OpenMDMBaselineBinding(context.Context, string, brewcrypto.SealedMDMBaselineBinding) ([]byte, error) {
	return nil, errors.New("not needed")
}

// TestOwnerBaselineCanariesNeverReachAnyRouteSurface drives the real baseline
// service behind the real routes with a stored binding full of canaries, then
// reads every route and failure path and scans body bytes, every header value
// (Content-Disposition included), error bodies and the audit ledger.
func TestOwnerBaselineCanariesNeverReachAnyRouteSurface(t *testing.T) {
	t.Parallel()
	repository := &baselineRepository{}
	service, err := baseline.NewService(repository, baselineCustody{}, baseline.PublishedCatalogue(), baselineLimits(t))
	if err != nil {
		t.Fatal(err)
	}
	session := auth.Session{ID: "00000000-0000-4000-8000-000000000001", UserID: "00000000-0000-4000-8000-000000000002", Scope: auth.GeneralSession}
	binding := baseline.Binding{
		Values: []baseline.BoundValue{
			{Row: "laptop/firewall", Placeholder: "<tenant-value>", Value: "CANARY-SECRET-7f3a91 canary-host.estate.invalid CanaryNestedMetadata"},
			{Row: "laptop/firewall", Placeholder: "<private-path>", Value: "/Users/canary-owner/Library/private.db"},
			{Row: "server/firewall", Placeholder: "<credential-ref>", Value: "-----BEGIN CERTIFICATE-----MIICANARY canary-account-4412"},
			{Row: "laptop/firewall", Placeholder: "<bundle-id>", Value: "com.canary.leak-app"},
			{Row: "laptop/firewall", Placeholder: "<team-id>", Value: "CANARYTEAM9"},
		},
		PPPC: []baseline.PPPCGrant{{Row: "laptop/privacy", Service: "SystemPolicyAllFiles", Authorization: "Allow", Identity: baseline.CodeIdentity{Identifier: "com.canary.leak-app", IdentifierType: "bundleID", CodeRequirement: `identifier "com.canary.leak-app" and anchor apple generic and certificate leaf[subject.OU] = CANARYTEAM9`}}},
	}
	if _, err := service.SaveBinding(context.Background(), session, binding); err != nil {
		t.Fatal(err)
	}
	router := mountBaseline(t, baselineSessions{}, service)

	targets := []string{
		"/api/v1/mdm/baseline/revisions",
		"/api/v1/mdm/baseline/revisions/2026.10.1/templates/laptop/export",
		"/api/v1/mdm/baseline/revisions/2026.10.1/templates/server/export",
		"/api/v1/mdm/baseline/revisions/2026.10.1/diff/2026.10.1",
		"/api/v1/mdm/baseline/bindings",
		// Failure paths with canary-bearing input.
		"/api/v1/mdm/baseline/revisions/2099.01.1/templates/laptop/export",
		"/api/v1/mdm/baseline/revisions/2026.10.1/diff/2099.01.1",
		"/api/v1/mdm/baseline/revisions/CANARY-SECRET-7f3a91/templates/canary-account-4412/export",
		"/api/v1/mdm/baseline/revisions/%2fUsers%2fcanary-owner%2fLibrary%2fprivate.db/diff/CANARYTEAM9",
		"/api/v1/mdm/baseline/bindings?cursor=com.canary.leak-app",
	}
	successes := 0
	for _, target := range targets {
		first := serveBaseline(router, baselineGet(target))
		second := serveBaseline(router, baselineGet(target))
		if first.Code == http.StatusOK {
			successes++
			if !bytes.Equal(first.Body.Bytes(), second.Body.Bytes()) {
				t.Errorf("%s is not byte stable", target)
			}
		}
		assertNoBaselineCanary(t, target+" body", first.Body.String())
		for name, values := range first.Header() {
			assertNoBaselineCanary(t, target+" header "+name, strings.Join(values, ","))
		}
	}
	if successes != 5 {
		t.Fatalf("%d success responses, want 5", successes)
	}
	assertNoBaselineCanary(t, "audit ledger", fmt.Sprintf("%+v", repository.audited))
	for _, stored := range repository.stored {
		assertNoBaselineCanary(t, "stored ciphertext", string(stored.Sealed.Ciphertext)+string(stored.Sealed.Tag)+string(stored.Sealed.Nonce))
	}
	named := 0
	for _, event := range repository.audited {
		if event.Name != "" {
			named++
		}
	}
	// One save, plus a served export (laptop and server) and a served diff, each fetched twice.
	if named != 1+2*3 {
		t.Fatalf("audit ledger has %d named events: %+v", named, repository.audited)
	}
}

type baselineNopBody struct{ *strings.Reader }

func (baselineNopBody) Close() error { return nil }

func baselineBody(content string) baselineNopBody { return baselineNopBody{strings.NewReader(content)} }
