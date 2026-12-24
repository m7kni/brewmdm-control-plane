package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/config"
	"github.com/m7kni/brewmdm-control-plane/internal/devauth"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/oidc"
	"github.com/m7kni/brewmdm-control-plane/internal/remediation"
	"github.com/m7kni/brewmdm-control-plane/internal/sbom"
	"github.com/m7kni/brewmdm-control-plane/internal/sbom/validation"
)

type readyStub struct{}

func (readyStub) Ready(context.Context) error { return nil }

type absentOIDCTestSessions struct{}

func (absentOIDCTestSessions) AuthorizeSession(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error) {
	return auth.Session{ID: "11111111-1111-4111-8111-111111111111", UserID: "22222222-2222-4222-8222-222222222222", Scope: auth.GeneralSession}, nil
}

// Historical negative control for an isolated router without sign-in custody.
// The serving command refuses this configuration rather than mounting it.
func TestHistoricalRouterWithoutOIDCCustodyRemainsUnavailable(t *testing.T) {
	values := absentOIDCTestConfiguration()
	processConfig, err := config.Load(func(key string) (string, bool) {
		value, ok := values[key]
		return value, ok
	})
	if err != nil {
		t.Fatalf("config.Load() absent OIDC custody: %v", err)
	}
	if processConfig.OIDCCustodyConfigured() {
		t.Fatal("absent OIDC custody loaded as configured")
	}

	oidcRoutes := oidc.NewUnavailableHTTPRoutesConfig(absentOIDCTestSessions{}, processConfig.PublicOrigin)
	router, err := httpapi.NewRouter(httpapi.RouterConfig{
		ReleaseVersion: processConfig.ReleaseVersion,
		Ready:          readyStub{},
		OIDC:           oidcRoutes,
	})
	if err != nil {
		t.Fatalf("NewRouter() absent OIDC custody: %v", err)
	}
	server := httptest.NewServer(router)
	t.Cleanup(server.Close)

	for _, path := range []string{"/healthz", "/readyz", "/api/v1/system/info"} {
		response, err := server.Client().Get(server.URL + path)
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		body, readErr := io.ReadAll(response.Body)
		closeErr := response.Body.Close()
		if readErr != nil || closeErr != nil || response.StatusCode != http.StatusOK {
			t.Fatalf("GET %s status=%d body=%q read=%v close=%v", path, response.StatusCode, body, readErr, closeErr)
		}
	}

	openAPIResponse, err := server.Client().Get(server.URL + "/api/v1/openapi.json")
	if err != nil {
		t.Fatalf("GET OpenAPI: %v", err)
	}
	openAPIBody, readErr := io.ReadAll(openAPIResponse.Body)
	closeErr := openAPIResponse.Body.Close()
	if readErr != nil || closeErr != nil || openAPIResponse.StatusCode != http.StatusOK {
		t.Fatalf("OpenAPI status=%d read=%v close=%v", openAPIResponse.StatusCode, readErr, closeErr)
	}
	var document struct {
		Paths map[string]json.RawMessage `json:"paths"`
	}
	if err := json.Unmarshal(openAPIBody, &document); err != nil {
		t.Fatalf("decode OpenAPI: %v", err)
	}
	for _, path := range []string{"/api/v1/oidc/connection", "/api/v1/auth/oidc/start", "/api/v1/auth/oidc/callback"} {
		if _, ok := document.Paths[path]; !ok {
			t.Errorf("OpenAPI omits unavailable OIDC path %q", path)
		}
	}

	tests := []struct {
		method string
		path   string
		owner  bool
		site   string
		status int
		want   string
	}{
		{method: http.MethodGet, path: "/api/v1/oidc/connection", owner: true, status: http.StatusServiceUnavailable, want: "{\"error\":\"unavailable\"}\n"},
		{method: http.MethodGet, path: "/api/v1/auth/oidc/start", site: "same-origin", status: http.StatusServiceUnavailable, want: "{\"error\":\"authentication-unavailable\"}\n"},
		{method: http.MethodGet, path: "/api/v1/auth/oidc/callback?state=state-value&code=code-value", site: "cross-site", status: http.StatusUnauthorized, want: "{\"error\":\"authentication-unavailable\"}\n"},
	}
	for _, testCase := range tests {
		request, err := http.NewRequest(testCase.method, server.URL+testCase.path, nil)
		if err != nil {
			t.Fatalf("new request %s %s: %v", testCase.method, testCase.path, err)
		}
		if testCase.owner {
			setAbsentOIDCOwnerRequest(request, processConfig.PublicOrigin)
		}
		if testCase.site != "" {
			request.Header.Set("Sec-Fetch-Site", testCase.site)
			request.Header.Set("Sec-Fetch-Mode", "navigate")
			request.Header.Set("Sec-Fetch-Dest", "document")
		}
		if strings.Contains(testCase.path, "/callback") {
			request.AddCookie(&http.Cookie{Name: "__Host-brewmdm-oidc-correlation", Value: "browser-correlation"}) // #nosec G124 -- request Cookie header contains only name and value.
		}
		response, err := server.Client().Do(request)
		if err != nil {
			t.Fatalf("%s %s: %v", testCase.method, testCase.path, err)
		}
		body, readErr := io.ReadAll(response.Body)
		closeErr := response.Body.Close()
		if readErr != nil || closeErr != nil || response.StatusCode != testCase.status || string(body) != testCase.want {
			t.Errorf("%s %s status=%d body=%q read=%v close=%v, want %d %q", testCase.method, testCase.path, response.StatusCode, body, readErr, closeErr, testCase.status, testCase.want)
		}
	}
}

func setAbsentOIDCOwnerRequest(request *http.Request, origin string) {
	session := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x21}, sha256.Size))
	csrf := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x22}, sha256.Size))
	if request.Method != http.MethodGet {
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("Origin", origin)
	}
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	request.Header.Set("Sec-Fetch-Mode", "cors")
	request.Header.Set("X-CSRF-Token", csrf)
	request.AddCookie(&http.Cookie{Name: "__Host-brewmdm-session", Value: session}) // #nosec G124 -- request Cookie header contains only name and value.
	request.AddCookie(&http.Cookie{Name: "__Host-brewmdm-csrf", Value: csrf})       // #nosec G124 -- request Cookie header contains only name and value.
}

func absentOIDCTestConfiguration() map[string]string {
	wrappingKey := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x5a}, sha256.Size))
	return map[string]string{ //nolint:gosec // fixed non-production fixtures exercise strict secret decoding
		"BREWMDM_DATABASE_URL":                            "postgres://brewmdm_app:sentinel@db.invalid/brewmdm?sslmode=verify-full",
		"BREWMDM_MIGRATION_DATABASE_URL":                  "postgres://brewmdm_migration:sentinel@db.invalid/brewmdm?sslmode=verify-full",
		"BREWMDM_MAGIC_LINK_DELIVERY_DATABASE_URL":        "postgres://brewmdm_delivery:sentinel@db.invalid/brewmdm?sslmode=verify-full",
		"BREWMDM_RECEIPT_MAINTENANCE_DATABASE_URL":        "postgres://brewmdm_receipt_maintenance:receipt-sentinel@db.invalid/brewmdm?sslmode=verify-full",
		"BREWMDM_ENDPOINT_UPDATE_PACKAGE_ROOT":            "/var/lib/brewmdm/endpoint-updates",
		"BREWMDM_HTTP_ADDR":                               "127.0.0.1:8080",
		"BREWMDM_PUBLIC_ORIGIN":                           "https://control.example.test",
		"BREWMDM_RELEASE_VERSION":                         "dev-test",
		"BREWMDM_DEPLOYMENT_ENVIRONMENT":                  "test",
		"BREWMDM_POLICY_WRAPPING_KEY":                     wrappingKey,
		"BREWMDM_DEK_WRAPPING_KEY_VERSION":                "1",
		"BREWMDM_DEK_WRAPPING_KEY":                        wrappingKey,
		"BREWMDM_SBOM_ATTESTATION_SOURCE_ID":              "11111111-2222-4333-8444-555555555555",
		"BREWMDM_SBOM_ATTESTATION_WRAPPING_KEY_REFERENCE": "brewmdm.sbom-attestation/1/test",
		"BREWMDM_SBOM_ATTESTATION_WRAPPING_KEY":           base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x6b}, sha256.Size)),
		"BREWMDM_JAVA_EXECUTABLE_PATH":                    "/opt/brewmdm/sbom-validators/jdk/bin/java",
		"BREWMDM_JENA_SHACL_PATH":                         "/opt/brewmdm/sbom-validators/jena/bin/shacl",
		"BREWMDM_SPDX_TOOLS_JAR_PATH":                     "/opt/brewmdm/sbom-validators/tools-java/tools-java-2.0.4-jar-with-dependencies.jar",
		"BREWMDM_MAGIC_LINK_KEY_VERSION":                  "1",
		"BREWMDM_MAGIC_LINK_ROOT_KEY":                     wrappingKey,
		"BREWMDM_MAGIC_LINK_DELIVERY_KEY_VERSION":         "1",
		"BREWMDM_MAGIC_LINK_DELIVERY_KEY":                 wrappingKey,
	}
}

type mountedSBOMSessions struct{}

func (mountedSBOMSessions) AuthorizeReportRequest(*http.Request, authz.Capability) (auth.Session, error) {
	return auth.Session{UserID: "11111111-1111-4111-8111-111111111111", Scope: auth.GeneralSession}, nil
}

type mountedSBOMService struct{}

func (mountedSBOMService) Create(context.Context, string, sbom.Scope, sbom.Format) (sbom.Artifact, error) {
	return sbom.Artifact{}, sbom.ErrUnavailable
}
func (mountedSBOMService) Open(context.Context, string, string) (sbom.Artifact, error) {
	return sbom.Artifact{}, sbom.ErrUnavailable
}
func (mountedSBOMService) ExportVerifierMetadata(context.Context, string) ([]byte, error) {
	return nil, sbom.ErrUnavailable
}

func TestProductionSBOMValidatorRefusesUnavailableTools(t *testing.T) {
	_, err := newProductionSBOMValidator(context.Background(), config.Config{})
	if !errors.Is(err, validation.ErrSemanticValidatorUnavailable) {
		t.Fatalf("newProductionSBOMValidator() error = %v, want unavailable", err)
	}
}

func TestProductionRouterMountsSBOMVerifierMetadataRoute(t *testing.T) {
	router, err := httpapi.NewRouter(httpapi.RouterConfig{
		ReleaseVersion: "test", Ready: readyStub{},
		SBOM: &httpapi.SBOMRoutesConfig{Sessions: mountedSBOMSessions{}, Service: mountedSBOMService{}, ExpectedOrigin: "https://console.example.test"},
	})
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, "/api/v1/sbom-verifier-metadata", nil)
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	request.Header.Set("Sec-Fetch-Mode", "cors")
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusServiceUnavailable {
		t.Fatalf("GET /api/v1/sbom-verifier-metadata = %d, want mounted 503", response.Code)
	}
}

type failingThenIdleRemediationScheduler struct{ calls chan struct{} }

func (scheduler failingThenIdleRemediationScheduler) Run(context.Context) (remediation.Result, error) {
	scheduler.calls <- struct{}{}
	return remediation.Result{}, errors.New("synthetic remediation failure")
}

func TestPeriodicRemediationFailureDoesNotStopTheControlPlane(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	calls := make(chan struct{}, 2)
	done := make(chan error, 1)
	go func() {
		done <- (periodicRemediationRunner{scheduler: failingThenIdleRemediationScheduler{calls: calls}, cadence: time.Millisecond}).Run(ctx)
	}()
	for range 2 {
		select {
		case <-calls:
		case <-time.After(time.Second):
			t.Fatal("remediation runner stopped after a failed pass")
		}
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("remediation runner shutdown error = %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("remediation runner did not stop after cancellation")
	}
}

func TestRunRejectsUnknownCommandsWithoutOutput(t *testing.T) {
	t.Parallel()
	var stdout bytes.Buffer
	if err := run(context.Background(), []string{"unknown"}, &stdout); err == nil {
		t.Fatal("run() error = nil, want unsupported command")
	}
	if stdout.Len() != 0 {
		t.Fatalf("run() output = %q, want empty", stdout.String())
	}
}

func TestRunRoutesTheNestedKeyReportCommand(t *testing.T) {
	// Without process configuration the command fails on configuration, which
	// proves it is routed; an unrouted command reports itself as unsupported.
	for _, name := range []string{"DATABASE_URL", "BREWMDM_DATABASE_URL"} {
		t.Setenv(name, "")
	}
	var stdout bytes.Buffer
	err := run(context.Background(), []string{nestedKeyReportCommand}, &stdout)
	if err == nil || err.Error() == "unsupported brewmdmd command" {
		t.Fatalf("run() error = %v, want a configuration failure from the routed command", err)
	}
	if stdout.Len() != 0 {
		t.Fatalf("run() output = %q, want empty", stdout.String())
	}
	if err := run(context.Background(), []string{nestedKeyReportCommand, "extra"}, &stdout); err == nil || err.Error() != "unsupported brewmdmd command" {
		t.Fatalf("run() with an extra argument error = %v, want unsupported", err)
	}
}

func TestRunRoutesThePayloadReportCommand(t *testing.T) {
	// As above: a configuration failure proves the command is routed.
	for _, name := range []string{"DATABASE_URL", "BREWMDM_DATABASE_URL"} {
		t.Setenv(name, "")
	}
	var stdout bytes.Buffer
	err := run(context.Background(), []string{payloadReportCommand}, &stdout)
	if err == nil || err.Error() == "unsupported brewmdmd command" {
		t.Fatalf("run() error = %v, want a configuration failure from the routed command", err)
	}
	if stdout.Len() != 0 {
		t.Fatalf("run() output = %q, want empty", stdout.String())
	}
	if err := run(context.Background(), []string{payloadReportCommand, "extra"}, &stdout); err == nil || err.Error() != "unsupported brewmdmd command" {
		t.Fatalf("run() with an extra argument error = %v, want unsupported", err)
	}
}

func TestRunRoutesTheDisplayNameReportCommand(t *testing.T) {
	// Without process configuration the command fails on configuration, which
	// proves it is routed; an unrouted command reports itself as unsupported.
	for _, name := range []string{"DATABASE_URL", "BREWMDM_DATABASE_URL"} {
		t.Setenv(name, "")
	}
	var stdout bytes.Buffer
	err := run(context.Background(), []string{displayNameReportCommand}, &stdout)
	if err == nil || err.Error() == "unsupported brewmdmd command" {
		t.Fatalf("run() error = %v, want a configuration failure from the routed command", err)
	}
	if stdout.Len() != 0 {
		t.Fatalf("run() output = %q, want empty", stdout.String())
	}
	if err := run(context.Background(), []string{displayNameReportCommand, "extra"}, &stdout); err == nil || err.Error() != "unsupported brewmdmd command" {
		t.Fatalf("run() with an extra argument error = %v, want unsupported", err)
	}
}

func TestRunRoutesTheUserDisplayNameReportCommand(t *testing.T) {
	// Without process configuration the command fails on configuration, which
	// proves it is routed; an unrouted command reports itself as unsupported.
	for _, name := range []string{"DATABASE_URL", "BREWMDM_DATABASE_URL"} {
		t.Setenv(name, "")
	}
	var stdout bytes.Buffer
	err := run(context.Background(), []string{userDisplayNameReportCommand}, &stdout)
	if err == nil || err.Error() == "unsupported brewmdmd command" {
		t.Fatalf("run() error = %v, want a configuration failure from the routed command", err)
	}
	if stdout.Len() != 0 {
		t.Fatalf("run() output = %q, want empty", stdout.String())
	}
	if err := run(context.Background(), []string{userDisplayNameReportCommand, "extra"}, &stdout); err == nil || err.Error() != "unsupported brewmdmd command" {
		t.Fatalf("run() with an extra argument error = %v, want unsupported", err)
	}
}

// The response signer went with the signed prepare flow (#259). Its commands
// must not reach configuration or a database.
func TestRunRefusesRetiredResponseSignerCommands(t *testing.T) {
	t.Parallel()
	for _, args := range [][]string{
		{"provision-response-signing-epoch", "1"},
		{"retire-response-signing-epoch", "7"},
		{"reseal-response-signing-keys"},
		{"list-response-signing-epochs"},
	} {
		var stdout bytes.Buffer
		if err := run(context.Background(), args, &stdout); err == nil || err.Error() != "unsupported brewmdmd command" {
			t.Errorf("run(%s) error = %v, want unsupported", args[0], err)
		}
		if stdout.Len() != 0 {
			t.Errorf("run(%s) output = %q, want empty", args[0], stdout.String())
		}
	}
}

func TestStartupFailureLoggerDisclosesFullWrappedCauseOutsideProduction(t *testing.T) {
	t.Parallel()

	const detail = "open /var/lib/brewmdm-control-plane/dev-auth/credential: missing BREWMDM_DATABASE_URL"
	raw := fmt.Errorf("initialize development authentication: %w", errors.New(detail))
	for _, environment := range []config.Environment{config.EnvironmentDevelopment, config.EnvironmentTest} {
		environment := environment
		t.Run(string(environment), func(t *testing.T) {
			t.Parallel()
			var logs bytes.Buffer
			newStartupFailureLogger(environment)(&logs, newStartupFailure(startupSubsystemDevelopmentAuthentication, raw))

			var event map[string]any
			if err := json.Unmarshal(logs.Bytes(), &event); err != nil {
				t.Fatalf("decode startup log: %v", err)
			}
			if event["msg"] != "brewmdmd startup failed" || event["error.type"] != "unavailable" || event["error.subsystem"] != "development-authentication" {
				t.Fatalf("startup log fields = %#v, want startup failure fields", event)
			}
			if event["error.cause"] != raw.Error() {
				t.Fatalf("startup cause = %v, want full wrapped chain %q", event["error.cause"], raw)
			}
		})
	}
}

func TestStartupFailureLoggerKeepsProductionOpaque(t *testing.T) {
	t.Parallel()

	const untrusted = "open /sensitive/path: missing BREWMDM_DATABASE_URL"
	for _, environment := range []config.Environment{config.EnvironmentProduction, config.Environment("invalid"), config.Environment("")} {
		environment := environment
		t.Run(string(environment), func(t *testing.T) {
			t.Parallel()
			var logs bytes.Buffer
			newStartupFailureLogger(environment)(&logs, newStartupFailure(startupSubsystem(untrusted), errors.New(untrusted)))
			var event map[string]any
			if err := json.Unmarshal(logs.Bytes(), &event); err != nil {
				t.Fatalf("decode startup log: %v", err)
			}
			if event["error.subsystem"] != "runtime" {
				t.Fatalf("startup subsystem = %v, want bounded runtime fallback", event["error.subsystem"])
			}
			if _, disclosed := event["error.cause"]; disclosed || strings.Contains(logs.String(), untrusted) {
				t.Fatalf("opaque startup log disclosed raw error: %s", logs.String())
			}
		})
	}
}

func TestStartupFailureLoggerSelectionIsLatchedBeforeStartupRuns(t *testing.T) {
	const detail = "open /diagnostic/path: missing BREWMDM_DATABASE_URL"
	t.Setenv("BREWMDM_DEPLOYMENT_ENVIRONMENT", string(config.EnvironmentDevelopment))
	selected := newStartupFailureLogger(config.Environment(os.Getenv("BREWMDM_DEPLOYMENT_ENVIRONMENT")))
	t.Setenv("BREWMDM_DEPLOYMENT_ENVIRONMENT", string(config.EnvironmentProduction))

	var logs bytes.Buffer
	selected(&logs, errors.New(detail))
	if !strings.Contains(logs.String(), detail) {
		t.Fatalf("startup logger selection changed after startup: %s", logs.String())
	}
}

func TestDevelopmentAuthenticationStartupFailureIsClassified(t *testing.T) {
	t.Parallel()

	processConfig := config.Config{
		DevAuthEnabled:        true,
		DevAuthCredentialPath: "/sensitive/development-authentication/credential",
	}
	_, _, err := newDevelopmentAuthRuntime(context.Background(), processConfig, nil, audit.NewPostgresAppender(), slog.Default(), bytes.NewReader(nil))
	if err == nil {
		t.Fatal("newDevelopmentAuthRuntime() error = nil, want unavailable dependencies")
	}
	var logs bytes.Buffer
	logStartupFailure(&logs, err)
	var event map[string]any
	if decodeErr := json.Unmarshal(logs.Bytes(), &event); decodeErr != nil {
		t.Fatalf("decode startup log: %v", decodeErr)
	}
	if event["error.subsystem"] != "development-authentication" {
		t.Fatalf("startup subsystem = %v, want development-authentication", event["error.subsystem"])
	}
}

func TestDevelopmentAuthenticationRuntimeIsAbsentByDefault(t *testing.T) {
	t.Parallel()
	var logs bytes.Buffer
	runtime, cleanup, err := newDevelopmentAuthRuntime(context.Background(), config.Config{}, new(pgxpool.Pool), audit.NewPostgresAppender(), slog.New(slog.NewJSONHandler(&logs, nil)), bytes.NewReader(nil))
	if err != nil || runtime != nil {
		t.Fatalf("newDevelopmentAuthRuntime(default) = (%v, %v), want disabled", runtime, err)
	}
	if err := cleanup(); err != nil {
		t.Fatalf("disabled cleanup error = %v", err)
	}
	if logs.Len() != 0 {
		t.Fatalf("disabled runtime logged a banner: %s", logs.String())
	}
}

func TestDevelopmentAuthenticationRuntimeRefusesProductionIndicatorsBeforePublishing(t *testing.T) {
	t.Parallel()
	for _, processConfig := range []config.Config{
		{Environment: config.EnvironmentProduction, PublicOrigin: "https://localhost"},
		{Environment: config.EnvironmentDevelopment, PublicOrigin: "https://control.example.test"},
	} {
		// A group-writable directory, as a 0002 umask leaves it, is refused first.
		directory := t.TempDir()
		if err := os.Chmod(directory, 0o700); err != nil { // #nosec G302 -- a directory needs its execute bit.
			t.Fatal(err)
		}
		processConfig.DevAuthEnabled = true
		processConfig.DevAuthCredentialPath = filepath.Join(directory, "development-authentication")
		processConfig.DevAuthOwnerUserID = "11111111-1111-4111-8111-111111111111"
		runtime, _, err := newDevelopmentAuthRuntime(context.Background(), processConfig, new(pgxpool.Pool), audit.NewPostgresAppender(), slog.New(slog.DiscardHandler), bytes.NewReader(make([]byte, 128)))
		if !errors.Is(err, devauth.ErrProductionConflict) || runtime != nil {
			t.Fatalf("production-conflicted runtime = (%v, %v), want the production conflict", runtime, errors.Unwrap(err))
		}
	}
}

type roleRow struct {
	role string
	err  error
}

type cancellationIgnoringService struct {
	started chan struct{}
	release chan struct{}
}

func (service cancellationIgnoringService) Run(context.Context) error {
	close(service.started)
	<-service.release
	return nil
}

func TestSuperviseServicesBoundsUncooperativeWorkerShutdown(t *testing.T) {
	t.Parallel()

	server := newBlockingHTTPServer()
	started := make(chan struct{})
	release := make(chan struct{})
	defer close(release)
	err := superviseServicesWithTimeout(
		context.Background(), server,
		controlledService{err: errors.New("scheduler failed")},
		controlledService{stopped: make(chan struct{})},
		cancellationIgnoringService{started: started, release: release},
		25*time.Millisecond,
	)
	if err == nil || err.Error() != "service shutdown timed out" {
		t.Fatalf("superviseServicesWithTimeout() error = %v", err)
	}
	select {
	case <-started:
	default:
		t.Fatal("uncooperative worker did not start")
	}
}

func (row roleRow) Scan(destinations ...any) error {
	if row.err != nil {
		return row.err
	}
	if len(destinations) != 1 {
		return errors.New("unexpected scan destination")
	}
	destination, ok := destinations[0].(*string)
	if !ok {
		return errors.New("unexpected scan type")
	}
	*destination = row.role
	return nil
}

type roleDatabase struct {
	row   roleRow
	query string
}

func (database *roleDatabase) QueryRow(_ context.Context, query string, _ ...any) pgx.Row {
	database.query = query
	return database.row
}

func TestVerifyDatabaseRoleRequiresExactCurrentUser(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		name      string
		current   string
		expected  string
		wantError bool
	}{
		{name: "exact application role", current: "brewmdm_app", expected: "brewmdm_app"},
		{name: "migration role rejected", current: "brewmdm_migration", expected: "brewmdm_app", wantError: true},
		{name: "application role rejected for delivery", current: "brewmdm_app", expected: "brewmdm_delivery", wantError: true},
	} {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			database := &roleDatabase{row: roleRow{role: test.current}}
			err := verifyDatabaseRole(context.Background(), database, test.expected)
			if (err != nil) != test.wantError {
				t.Fatalf("verifyDatabaseRole() error = %v, wantError %v", err, test.wantError)
			}
			if database.query != "SELECT current_user" {
				t.Fatalf("query = %q, want SELECT current_user", database.query)
			}
		})
	}
}

type blockingHTTPServer struct {
	shutdownOnce sync.Once
	shutdown     chan struct{}
}

func newBlockingHTTPServer() *blockingHTTPServer {
	return &blockingHTTPServer{shutdown: make(chan struct{})}
}

func (server *blockingHTTPServer) ListenAndServe() error {
	<-server.shutdown
	return http.ErrServerClosed
}

func (server *blockingHTTPServer) Shutdown(context.Context) error {
	server.shutdownOnce.Do(func() { close(server.shutdown) })
	return nil
}

type controlledService struct {
	err     error
	stopped chan struct{}
}

func (service controlledService) Run(ctx context.Context) error {
	if service.err != nil {
		return service.err
	}
	<-ctx.Done()
	close(service.stopped)
	return nil
}

func TestSuperviseServicesCancelsAndJoinsSiblings(t *testing.T) {
	t.Parallel()

	server := newBlockingHTTPServer()
	deliveryStopped := make(chan struct{})
	outboxStopped := make(chan struct{})
	err := superviseServices(
		context.Background(),
		server,
		controlledService{err: errors.New("scheduler failed")},
		controlledService{stopped: deliveryStopped},
		controlledService{stopped: outboxStopped},
	)
	if err == nil || err.Error() != "maintenance scheduler failed" {
		t.Fatalf("superviseServices() error = %v", err)
	}
	select {
	case <-deliveryStopped:
	default:
		t.Fatal("delivery worker was not joined before return")
	}
	select {
	case <-outboxStopped:
	default:
		t.Fatal("outbox drainer was not joined before return")
	}
	select {
	case <-server.shutdown:
	default:
		t.Fatal("HTTP server was not shut down before return")
	}
}

func TestSuperviseServicesTreatsOutboxDrainerFailureAsFatal(t *testing.T) {
	t.Parallel()

	server := newBlockingHTTPServer()
	maintenanceStopped := make(chan struct{})
	deliveryStopped := make(chan struct{})
	err := superviseServices(
		context.Background(),
		server,
		controlledService{stopped: maintenanceStopped},
		controlledService{stopped: deliveryStopped},
		controlledService{err: errors.New("drainer failed")},
	)
	if err == nil || err.Error() != "outbox drainer failed" {
		t.Fatalf("superviseServices() error = %v", err)
	}
	for name, stopped := range map[string]<-chan struct{}{
		"maintenance scheduler": maintenanceStopped,
		"delivery worker":       deliveryStopped,
	} {
		select {
		case <-stopped:
		default:
			t.Fatalf("%s was not joined before return", name)
		}
	}
}
