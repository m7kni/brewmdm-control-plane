package httpapi

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
)

func TestHTTPWarningsJoinServerRequestID(t *testing.T) {
	t.Parallel()
	for _, kind := range []string{"authorization", "authentication", "resolver"} {
		t.Run(kind, func(t *testing.T) {
			assertHTTPWarningCorrelation(t, func(w http.ResponseWriter, r *http.Request) {
				var emitted bool
				switch kind {
				case "authorization":
					emitted = obs.RecordAuthorizationDecision(r.Context(), authz.GovernanceRead, obs.DecisionDenied)
				case "authentication":
					emitted = obs.RecordAuthenticationFailure(r.Context(), obs.AuthenticationFailure{Subsystem: obs.AuthenticationSubsystemOIDC, Cause: obs.CauseAuthorizationCodeMissing})
				case "resolver":
					emitted = obs.RecordEndpointUpdateResolveRetry(r.Context(), obs.EndpointUpdateResolveRetrySerialization, false)
				}
				if !emitted {
					w.WriteHeader(http.StatusInternalServerError)
					return
				}
				w.WriteHeader(http.StatusBadRequest)
			})
		})
	}
}

func TestHTTPDeclarationWarningJoinsServerRequestID(t *testing.T) {
	harness := startMDMDeclarationSyncHarness(t)
	ctx := t.Context()
	enrolmentID := uuid.New()
	if _, err := harness.MigrationPool().Exec(ctx, `INSERT INTO mdm_devices (device_channel_id, operating_system, os_version) VALUES ('warning-device', 'macOS', '26.0');`); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.MigrationPool().Exec(ctx, `INSERT INTO mdm_enrolments (id, normalised_id, device_channel_id, enrolment_type, topic, push_magic, token_hex, enabled, token_update_tally, supervised) VALUES ($1, 'warning-device', 'warning-device', 'device', 'com.example.test', 'push-magic', 'aa', true, 1, NULL)`, enrolmentID); err != nil {
		t.Fatal(err)
	}
	engine := declarative.NewPostgresEngine(harness.ApplicationPool(), false)
	assertHTTPWarningCorrelation(t, func(w http.ResponseWriter, r *http.Request) {
		_, err := engine.Save(r.Context(), declarative.SaveRequest{DeclarationClass: "activation", DeclarationType: "com.apple.activation.simple", Identifier: "com.example.warning", Payload: []byte(`{"StandardConfigurations":[]}`), EnrolmentIDs: []uuid.UUID{enrolmentID}})
		if err == nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusBadRequest)
	})
}

func assertHTTPWarningCorrelation(t *testing.T, handler http.HandlerFunc) {
	t.Helper()
	var output bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&output, nil))
	// Also capture the legacy declarative emitter, which bypasses the context logger.
	previous := slog.Default()
	slog.SetDefault(logger)
	defer slog.SetDefault(previous)
	done := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer close(done)
		RequestLoggingMiddleware(logger)(handler).ServeHTTP(w, r)
	}))
	defer server.Close()
	client := server.Client()
	client.Timeout = 30 * time.Second
	request, err := http.NewRequest(http.MethodPost, server.URL+"/?secret=never-log-query", strings.NewReader("never-log-payload"))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("X-Request-ID", "never-log-client-id")
	response, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	if err := response.Body.Close(); err != nil {
		t.Fatal(err)
	}
	<-done
	if response.StatusCode != http.StatusBadRequest {
		t.Fatalf("status = %d", response.StatusCode)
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
			if record["http.request.id"] != id {
				t.Errorf("warning %v request ID = %v, want %q", record["msg"], record["http.request.id"], id)
			}
		}
		if record["msg"] == "brewmdm.http.request.completed" {
			completions++
			if record["http.request.id"] != id {
				t.Errorf("completion request ID = %v", record["http.request.id"])
			}
		}
	}
	if warnings != 1 || completions != 1 {
		t.Fatalf("warnings=%d completions=%d", warnings, completions)
	}
	for _, forbidden := range []string{"never-log-client-id", "never-log-query", "never-log-payload", "StandardConfigurations", "SELECT ", "INSERT "} {
		if strings.Contains(output.String(), forbidden) {
			t.Errorf("log contains forbidden detail %q", forbidden)
		}
	}
}
