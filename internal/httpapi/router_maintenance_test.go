package httpapi

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/maintenance"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/m7kni/brewmdm-control-plane/internal/retention"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/m7kni/brewmdm-protocol/go/browserauth"
)

const maintenanceRouterTestOrigin = "https://control.example.test"

type maintenanceRouterReadiness struct{}

func (maintenanceRouterReadiness) Ready(context.Context) error { return nil }

type maintenanceRouterSessions struct{ session auth.Session }

func (sessions maintenanceRouterSessions) AuthorizeSession(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error) {
	return sessions.session, nil
}

type maintenanceRouterReader struct{ view maintenance.HealthView }

func (reader maintenanceRouterReader) Read(context.Context, string, string) (maintenance.HealthView, error) {
	return reader.view, nil
}

type maintenanceRouterObserver struct{ events []obs.RequestEvent }

func (observer *maintenanceRouterObserver) RequestCompleted(_ context.Context, event obs.RequestEvent) {
	observer.events = append(observer.events, event)
}

func TestMaintenanceHealthHTTPWarningJoinsServerRequestID(t *testing.T) {
	t.Parallel()
	harness := startMDMDeclarationSyncHarness(t)
	ctx := t.Context()
	userID, sessionID, runID := uuid.New(), uuid.New(), uuid.New()
	sessionToken := bytes.Repeat([]byte{0x11}, int(browserauth.BrowserAuthGeneralSessionTokenBytes))
	csrfToken := bytes.Repeat([]byte{0x22}, int(browserauth.BrowserAuthGeneralSessionCsrfTokenBytes))
	sessionDigest := sha256.Sum256(append([]byte("brewmdm.session-token/v1\x00"), sessionToken...))
	csrfDigest := sha256.Sum256(append([]byte("brewmdm.session-csrf/v1\x00"), csrfToken...))
	pool := harness.ApplicationPool()
	if _, err := pool.Exec(ctx, `WITH person AS (INSERT INTO users(id,state) VALUES($1,'active') RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,'admin',false FROM person`, userID); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO sessions (id, user_id, scope, token_digest, csrf_digest, fresh_at, created_at, last_seen_at, idle_expires_at, absolute_expires_at) VALUES ($1, $2, 'general', $3, $4, clock_timestamp(), clock_timestamp(), clock_timestamp(), clock_timestamp() + interval '1 hour', clock_timestamp() + interval '2 hours')`, sessionID, userID, sessionDigest[:], csrfDigest[:]); err != nil {
		t.Fatal(err)
	}
	testdb.SignIn(ctx, t, pool, sessionID)
	configuration := maintenance.ProtocolRetentionConfiguration()
	material := append([]byte("brewmdm.retention-runtime-policy-authority/v1\x00"), make([]byte, 40)...)
	for index, value := range []uint64{7, configuration.RawEvidenceDays, configuration.CompactedHistoryDays, 60, 1} {
		binary.BigEndian.PutUint64(material[len(material)-40+index*8:], value)
	}
	fingerprint := sha256.Sum256(material)
	if _, err := pool.Exec(ctx, `INSERT INTO maintenance_domain_runs (run_id, domain, scheduled_at, completed_at, retention_policy_revision, retention_raw_evidence_days, retention_history_days, retention_cadence_seconds, retention_batch_size, retention_policy_fingerprint) VALUES ($1, 'retention', clock_timestamp() - interval '5 minutes', clock_timestamp() - interval '1 minute', 7, $2, $3, 60, 1, $4)`, runID, configuration.RawEvidenceDays, configuration.CompactedHistoryDays, fingerprint[:]); err != nil {
		t.Fatal(err)
	}
	classes, err := maintenance.RetentionClasses(configuration)
	if err != nil {
		t.Fatal(err)
	}
	for _, class := range classes {
		authority := fingerprint[:]
		if class == retention.Operations {
			distinct := sha256.Sum256([]byte("class-specific-authority"))
			authority = distinct[:]
		}
		if _, err := pool.Exec(ctx, `INSERT INTO retention_maintenance_receipts (run_id, retention_class, policy_authority_revision, policy_authority_fingerprint, cutoff_at, affected_count, completed_at) SELECT $1, $2, 7, $3, clock_timestamp() - interval '1 day', 1, completed_at FROM maintenance_domain_runs WHERE run_id = $4`, uuid.NewSHA1(runID, []byte(class)), string(class), authority, runID); err != nil {
			t.Fatal(err)
		}
	}
	var output bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&output, nil))
	service := maintenance.NewHealthServiceWithLogger(pool, logger)
	// The same warning remains valid outside HTTP, without a fabricated ID.
	if _, err := service.Read(ctx, userID.String(), sessionID.String()); err != nil {
		t.Fatal(err)
	}
	var background map[string]any
	if err := json.Unmarshal(bytes.TrimSpace(output.Bytes()), &background); err != nil {
		t.Fatal(err)
	}
	if background["level"] != "WARN" || background["http.request.id"] != nil {
		t.Fatalf("background warning = %v", background)
	}
	output.Reset()
	handler, err := maintenance.NewHTTPHandler(maintenance.HTTPConfig{Sessions: auth.NewStore(pool), Health: service, ExpectedOrigin: maintenanceRouterTestOrigin})
	if err != nil {
		t.Fatal(err)
	}
	router, err := NewRouter(RouterConfig{ReleaseVersion: "test-release", Ready: maintenanceRouterReadiness{}, Maintenance: handler, Logger: logger})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer close(done)
		router.ServeHTTP(w, r)
	}))
	defer server.Close()
	request, err := http.NewRequest(http.MethodGet, server.URL+string(obs.RouteMaintenanceHealth), nil)
	if err != nil {
		t.Fatal(err)
	}
	csrf := base64.RawURLEncoding.EncodeToString(csrfToken)
	request.Header.Set("Cookie", "__Host-brewmdm-session="+base64.RawURLEncoding.EncodeToString(sessionToken)+"; __Host-brewmdm-csrf="+csrf)
	request.Header.Set("X-CSRF-Token", csrf)
	request.Header.Set("X-Request-ID", "never-log-client-id")
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	request.Header.Set("Sec-Fetch-Mode", "cors")
	client := server.Client()
	client.Timeout = 30 * time.Second
	response, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := response.Body.Close(); err != nil {
			t.Errorf("close response body: %v", err)
		}
	}()
	var view maintenance.HealthView
	if err := json.NewDecoder(response.Body).Decode(&view); err != nil {
		t.Fatal(err)
	}
	<-done
	if response.StatusCode != http.StatusOK || len(view.Domains) != 4 || view.Domains[2].ReceiptState != "recorded" || view.Domains[2].BacklogState != "not-indicated" {
		t.Fatalf("status=%d health=%#v", response.StatusCode, view)
	}
	id := response.Header.Get("X-Request-ID")
	if _, err := uuid.Parse(id); err != nil || id == "never-log-client-id" {
		t.Fatalf("server request ID = %q", id)
	}
	warnings, completions := 0, 0
	for _, line := range bytes.Split(bytes.TrimSpace(output.Bytes()), []byte("\n")) {
		var record map[string]any
		if err := json.Unmarshal(line, &record); err != nil {
			t.Fatal(err)
		}
		if record["level"] == "WARN" {
			warnings++
			if record["maintenance.check"] != "retention-receipt-authority-fingerprint" || record["http.request.id"] != id {
				t.Errorf("maintenance warning = %v, want server ID %q", record, id)
			}
		}
		if record["msg"] == "brewmdm.http.request.completed" {
			completions++
			if record["http.request.id"] != id {
				t.Errorf("completion ID = %v, want %q", record["http.request.id"], id)
			}
		}
	}
	if warnings != 1 || completions != 1 || strings.Contains(output.String(), "never-log-client-id") {
		t.Fatalf("warnings=%d completions=%d logs=%s", warnings, completions, output.String())
	}
}

func TestRouterMountsMaintenanceHealthWithClosedTelemetry(t *testing.T) {
	t.Parallel()

	view := maintenance.HealthView{Domains: []maintenance.HealthDomain{
		{Domain: "quota", ReceiptState: "absent", CursorState: "uninitialized", LeaseState: "none", DueState: "unknown", LastErrorClass: "none", BacklogState: "unknown"},
		{Domain: "retention", ReceiptState: "absent", CursorState: "uninitialized", LeaseState: "none", DueState: "unknown", LastErrorClass: "none", BacklogState: "unknown"},
		{Domain: "transient", ReceiptState: "absent", CursorState: "uninitialized", LeaseState: "none", DueState: "unknown", LastErrorClass: "none", BacklogState: "unknown"},
	}}
	session := auth.Session{ID: "11111111-1111-4111-8111-111111111111", UserID: "22222222-2222-4222-8222-222222222222", Scope: auth.GeneralSession}
	handler, err := maintenance.NewHTTPHandler(maintenance.HTTPConfig{
		Sessions: maintenanceRouterSessions{session: session}, Health: maintenanceRouterReader{view: view}, ExpectedOrigin: maintenanceRouterTestOrigin,
	})
	if err != nil {
		t.Fatalf("NewHTTPHandler() error = %v", err)
	}
	observer := new(maintenanceRouterObserver)
	router, err := NewRouter(RouterConfig{ReleaseVersion: "test-release", Ready: maintenanceRouterReadiness{}, Maintenance: handler, Observe: observer})
	if err != nil {
		t.Fatalf("NewRouter() error = %v", err)
	}

	sessionToken := bytes.Repeat([]byte{0x11}, int(browserauth.BrowserAuthGeneralSessionTokenBytes))
	csrfToken := bytes.Repeat([]byte{0x22}, int(browserauth.BrowserAuthGeneralSessionCsrfTokenBytes))
	request := httptest.NewRequest(http.MethodGet, string(obs.RouteMaintenanceHealth), nil)
	csrf := base64.RawURLEncoding.EncodeToString(csrfToken)
	request.Header.Set("Cookie", "__Host-brewmdm-session="+base64.RawURLEncoding.EncodeToString(sessionToken)+"; __Host-brewmdm-csrf="+csrf)
	request.Header.Set("X-CSRF-Token", csrf)
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	request.Header.Set("Sec-Fetch-Mode", "cors")
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)

	if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("maintenance health response = %d headers=%#v body=%q", response.Code, response.Header(), response.Body.String())
	}
	var got maintenance.HealthView
	if err := json.Unmarshal(response.Body.Bytes(), &got); err != nil || !reflect.DeepEqual(got, view) {
		t.Fatalf("maintenance health response = %#v, %v, want %#v", got, err, view)
	}
	if len(observer.events) != 1 {
		t.Fatalf("maintenance health telemetry = %#v", observer.events)
	}
	event := observer.events[0]
	if event.Method != obs.MethodGet || event.Route != obs.RouteMaintenanceHealth || event.StatusCode != http.StatusOK || event.ErrorType != obs.ErrorNone || event.Duration <= 0 || event.Vocabulary == nil || event.Vocabulary.Lookup(string(obs.RouteMaintenanceHealth)) != obs.RouteMaintenanceHealth {
		t.Fatalf("maintenance health telemetry = %#v", event)
	}
	if route, ok := observedRoute(string(obs.RouteMaintenanceHealth)); !ok || route != obs.RouteMaintenanceHealth {
		t.Fatalf("observedRoute() = %q, %v", route, ok)
	}
	if _, ok := observedRoute("/api/v1/maintenance/health/retention"); ok {
		t.Fatal("dynamic maintenance identity became a telemetry route")
	}
}

func TestMaintenanceHealthOpenAPIIsExactAndMountedOnlyWithHandler(t *testing.T) {
	t.Parallel()

	document := foundationOpenAPI(false, false, false, false, false, false, false, false, false, false, false, false)
	addMaintenanceHealthOpenAPI(document)
	paths := document["paths"].(map[string]any)
	operation := paths[string(obs.RouteMaintenanceHealth)].(map[string]any)["get"].(map[string]any)
	responses := operation["responses"].(map[string]any)
	if got, want := sortedMapKeys(responses), []string{"200", "400", "401", "403", "405", "503"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("maintenance health statuses = %v, want %v", got, want)
	}
	responseSchema := responses["200"].(map[string]any)["content"].(map[string]any)["application/json"].(map[string]any)["schema"].(map[string]any)
	if responseSchema["$ref"] != "#/components/schemas/MaintenanceHealthViewV1" {
		t.Fatalf("maintenance health response schema = %#v", responseSchema)
	}
	for status, code := range map[string]string{"400": "invalid-request", "401": "unauthorized", "403": "forbidden", "503": "unavailable"} {
		schema := responses[status].(map[string]any)["content"].(map[string]any)["application/json"].(map[string]any)["schema"].(map[string]any)
		if schema["additionalProperties"] != false || schema["properties"].(map[string]any)["error"].(map[string]any)["const"] != code {
			t.Errorf("maintenance health %s schema = %#v, want closed %q", status, schema, code)
		}
	}

	components := document["components"].(map[string]any)
	schemas := components["schemas"].(map[string]any)
	row := schemas["MaintenanceHealthDomainV1"].(map[string]any)
	properties := row["properties"].(map[string]any)
	wantFields := []string{"backlogState", "cursorState", "domain", "dueState", "lastCompletedAt", "lastErrorAt", "lastErrorClass", "leaseState", "receiptState"}
	if row["additionalProperties"] != false || !reflect.DeepEqual(sortedMapKeys(properties), wantFields) || len(row["required"].([]string)) != len(wantFields) {
		t.Fatalf("maintenance health row schema = %#v", row)
	}
	view := schemas["MaintenanceHealthViewV1"].(map[string]any)
	domains := view["properties"].(map[string]any)["domains"].(map[string]any)
	if domains["minItems"] != 4 || domains["maxItems"] != 5 || domains["items"] != false {
		t.Fatalf("maintenance health domain cardinality = %#v", domains)
	}
	prefixItems := domains["prefixItems"].([]map[string]any)
	if len(prefixItems) != 5 {
		t.Fatalf("maintenance health prefix items = %d, want 5", len(prefixItems))
	}
	for index, domain := range []string{"external_device_metadata", "quota", "retention", "transient", "ade_device_sync"} {
		allOf := prefixItems[index]["allOf"].([]map[string]any)
		if allOf[0]["$ref"] != "#/components/schemas/MaintenanceHealthDomainV1" || allOf[1]["properties"].(map[string]any)["domain"].(map[string]any)["const"] != domain {
			t.Errorf("maintenance health prefix item %d = %#v, want %q", index, prefixItems[index], domain)
		}
	}
	domainEnum := properties["domain"].(map[string]any)["enum"].([]string)
	if !reflect.DeepEqual(domainEnum, []string{"external_device_metadata", "quota", "retention", "transient", "ade_device_sync"}) {
		t.Fatalf("maintenance health domains = %v", domainEnum)
	}
	errorEnum := properties["lastErrorClass"].(map[string]any)["enum"].([]string)
	if !reflect.DeepEqual(errorEnum, []string{"none", "task-failed", "run-interrupted", "lease-renewal-failed", "schedule-invalid", "storage-unavailable"}) {
		t.Fatalf("maintenance health error classes = %v", errorEnum)
	}

	security := operation["security"].([]map[string]any)
	if len(security) != 1 || len(security[0]) != 2 || security[0]["BrowserSessionCookie"] == nil || security[0]["BrowserCSRFCookie"] == nil {
		t.Fatalf("maintenance health security = %#v", security)
	}
	parameters := map[string]bool{}
	for _, parameter := range operation["parameters"].([]map[string]any) {
		parameters[parameter["name"].(string)] = parameter["required"] == true
	}
	for _, name := range []string{"X-CSRF-Token", "Sec-Fetch-Site", "Sec-Fetch-Mode"} {
		if !parameters[name] {
			t.Errorf("maintenance health OpenAPI omits required %s", name)
		}
	}
	if required, present := parameters["Origin"]; !present || required {
		t.Errorf("maintenance health Origin parameter = present %v required %v, want present and optional", present, required)
	}

	unmounted := foundationOpenAPI(false, false, false, false, false, false, false, false, false, false, false, false)["paths"].(map[string]any)
	if _, exposed := unmounted[string(obs.RouteMaintenanceHealth)]; exposed {
		t.Fatal("maintenance health OpenAPI exposed without a mounted handler")
	}
}

func sortedMapKeys(values map[string]any) []string {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	return keys
}

// The published schema must accept exactly what HealthService emits: the four
// fixed domains, optionally followed by the enabled scheduler's ADE domain.
func TestMaintenanceHealthOpenAPIValidatesFixedAndADEBodies(t *testing.T) {
	t.Parallel()

	document := foundationOpenAPI(false, false, false, false, false, false, false, false, false, false, false, false)
	addMaintenanceHealthOpenAPI(document)
	at := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	row := func(domain string) maintenance.HealthDomain {
		return maintenance.HealthDomain{Domain: domain, ReceiptState: "recorded", LastCompletedAt: &at, CursorState: "scheduled", LeaseState: "none", DueState: "scheduled", LastErrorClass: "none", BacklogState: "not-indicated"}
	}
	fixed := []maintenance.HealthDomain{row("external_device_metadata"), row("quota"), row("retention"), row("transient")}
	ade := row("ade_device_sync")
	ade.DueState, ade.LastErrorClass, ade.LastErrorAt = "overdue", "task-failed", &at
	for _, tc := range []struct {
		name    string
		domains []maintenance.HealthDomain
		valid   bool
	}{
		{"fixed four", fixed, true},
		{"fixed four then ADE", append(append([]maintenance.HealthDomain{}, fixed...), ade), true},
		{"ADE out of order", append([]maintenance.HealthDomain{ade}, fixed[:3]...), false},
		{"ADE twice", append(append([]maintenance.HealthDomain{}, fixed...), ade, ade), false},
		{"missing fixed domain", append(append([]maintenance.HealthDomain{}, fixed[:3]...), ade), false},
	} {
		body, err := json.Marshal(maintenance.HealthView{Domains: tc.domains})
		if err != nil {
			t.Fatal(err)
		}
		err = validateLayerResponse(t, document, string(obs.RouteMaintenanceHealth), "get", "200", body)
		if (err == nil) != tc.valid {
			t.Errorf("%s: schema validation error = %v, want valid %v", tc.name, err, tc.valid)
		}
	}
}
