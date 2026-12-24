package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/url"
	"os"
	"os/exec"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/schema/fingerprinttest"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	logspb "go.opentelemetry.io/proto/otlp/collector/logs/v1"
	"google.golang.org/protobuf/proto"
)

// The offline binding apply command must carry process configuration to the
// real migration runner shared with server startup, not merely parse the keys.
func TestMigrationCLIUsesConfiguredBudgets(t *testing.T) {
	const childProcess = "BREWMDM_TEST_MIGRATION_CLI_PROCESS"
	if os.Getenv(childProcess) == "1" {
		os.Args = []string{"brewmdmd", "oidc-config", "apply"}
		main()
		t.Fatal("main returned instead of exiting on migration refusal")
	}
	// Go has already built the test binary. Self-exec reaches the real CLI
	// entry point without charging a nested build to the fixture watchdog.
	setupStart := time.Now()
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	current, err := dbschema.Source()
	if err != nil {
		t.Fatalf("load current schema: %v", err)
	}
	binding := slices.IndexFunc(current.Steps, func(step appschema.Step) bool { return step.ID == "164" })
	if binding < 0 || binding+1 >= len(current.Steps) {
		t.Fatal("missing schema snapshot after OIDC startup binding migration 164")
	}
	// Apply refuses a pre-binding schema before running migrations. Use the
	// immutable post-binding snapshot so there are still real pending steps.
	historical := fingerprinttest.SnapshotSource(t, current, binding+1)
	h := testdb.StartWithSchema(t, historical)
	if err := ctx.Err(); err != nil {
		t.Fatalf("prepare historical migration fixture: %v", err)
	}
	var digest string
	var ledgerRows int
	if err := h.MigrationPool().QueryRow(ctx, `SELECT digest, (SELECT count(*) FROM public.brewmdm_schema_migrations)
		FROM public.brewmdm_schema_state WHERE singleton`).Scan(&digest, &ledgerRows); err != nil {
		t.Fatalf("read historical migration fixture state: %v", err)
	}
	if digest != historical.HexDigest() || ledgerRows != len(historical.Steps) {
		t.Fatalf("historical migration fixture has digest %s and %d ledger rows, want %s and %d", digest, ledgerRows, historical.HexDigest(), len(historical.Steps))
	}
	blocker, err := h.MigrationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = blocker.Rollback(context.Background()) }()
	if _, err := blocker.Exec(ctx, `SELECT pg_advisory_xact_lock($1,$2)`, int32(0x4252), int32(0x574d)); err != nil {
		t.Fatal(err)
	}
	authority := func(pool *pgxpool.Pool) string {
		t.Helper()
		cfg := pool.Config().ConnConfig
		parsed, err := url.Parse(cfg.ConnString())
		if err != nil {
			t.Fatal("parse test database authority failed")
		}
		// The harness sets the dedicated login on the parsed connection
		// config; ConnString on its own still names the fixture admin.
		parsed.User = url.UserPassword(cfg.User, cfg.Password)
		return parsed.String()
	}
	key := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x5a}, 32))
	const origin = "https://control.example.test"
	// Keep the child's scratch Docker configuration under parent cleanup,
	// even when the CLI exits before the child's TestMain returns.
	processHome := t.TempDir()
	values := map[string]string{ // #nosec G101 -- synthetic fixture environment.
		"TMPDIR":                         processHome,
		"HOME":                           processHome,
		"BREWMDM_LOG_LEVEL":              "info",
		"BREWMDM_DATABASE_URL":           authority(h.ApplicationPool()),
		"BREWMDM_MIGRATION_DATABASE_URL": authority(h.MigrationPool()),
		"BREWMDM_RECEIPT_MAINTENANCE_DATABASE_URL":        authority(h.ReceiptMaintenancePool()),
		"BREWMDM_ENDPOINT_UPDATE_PACKAGE_ROOT":            t.TempDir(),
		"BREWMDM_HTTP_ADDR":                               "127.0.0.1:8080",
		"BREWMDM_PUBLIC_ORIGIN":                           origin,
		"BREWMDM_RELEASE_VERSION":                         "dev-test",
		"BREWMDM_DEPLOYMENT_ENVIRONMENT":                  "development",
		"BREWMDM_POLICY_WRAPPING_KEY":                     key,
		"BREWMDM_DEK_WRAPPING_KEY_VERSION":                "1",
		"BREWMDM_DEK_WRAPPING_KEY":                        key,
		"BREWMDM_SBOM_ATTESTATION_SOURCE_ID":              "11111111-2222-4333-8444-555555555555",
		"BREWMDM_SBOM_ATTESTATION_WRAPPING_KEY_REFERENCE": "brewmdm.sbom-attestation/1/test",
		"BREWMDM_SBOM_ATTESTATION_WRAPPING_KEY":           base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x6b}, 32)),
		"BREWMDM_JAVA_EXECUTABLE_PATH":                    "/opt/brewmdm/sbom-validators/jdk/bin/java",
		"BREWMDM_JENA_SHACL_PATH":                         "/opt/brewmdm/sbom-validators/jena/bin/shacl",
		"BREWMDM_SPDX_TOOLS_JAR_PATH":                     "/opt/brewmdm/sbom-validators/tools-java/tools-java-2.0.4-jar-with-dependencies.jar",
		"BREWMDM_MAIL_QUOTA_KEY":                          key,
		"BREWMDM_MAIL_QUOTA_KEY_VERSION":                  "1",
		"BREWMDM_OIDC_ISSUER":                             "https://identity.example.test",
		"BREWMDM_OIDC_CLIENT_ID":                          "brewmdm-console",
		"BREWMDM_OIDC_REDIRECT_URI":                       origin + "/api/v1/auth/oidc/callback",
		"BREWMDM_OIDC_BREAK_GLASS_SUBJECT":                "break-glass-subject",
		"BREWMDM_OIDC_BREAK_GLASS_CLAIM":                  "brewmdm_emergency",
		"BREWMDM_OIDC_CLIENT_SECRET_REFERENCE":            "secret://oidc/console",
		"BREWMDM_OIDC_CLIENT_SECRET_VERSION_LOCATOR":      "version/1",
		"BREWMDM_OIDC_CLIENT_SECRET_MATERIAL":             base64.RawURLEncoding.EncodeToString([]byte("synthetic-client-secret")),
		"BREWMDM_OIDC_ATTEMPT_KEY_REFERENCE":              "attempt-key://oidc/console/version/1",
		"BREWMDM_OIDC_ATTEMPT_KEY":                        base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x6c}, 32)),
	}
	t.Logf("migration CLI fixture ready in %s", time.Since(setupStart))
	for _, test := range []struct{ name, lock, statement, apply, cause, outcome string }{
		{"lock", "1", "2", "3", "schema.lock-unavailable", "55P03"},
		{"statement", "3", "1", "4", "schema.query-cancelled", "57014"},
		{"apply", "3", "4", "1", "schema.deadline", "context deadline exceeded"},
	} {
		t.Run(test.name, func(t *testing.T) {
			values["BREWMDM_MIGRATION_LOCK_TIMEOUT_SECONDS"] = test.lock
			values["BREWMDM_MIGRATION_STATEMENT_TIMEOUT_SECONDS"] = test.statement
			values["BREWMDM_MIGRATION_APPLY_TIMEOUT_SECONDS"] = test.apply
			// The runner reports its own duration, including validation and
			// lock acquisition. Process startup, loading the embedded schema
			// and flushing telemetry are outside the configured apply budget.
			applicationDuration := collectMigrationDuration(t)
			values["OTEL_EXPORTER_OTLP_ENDPOINT"] = os.Getenv("OTEL_EXPORTER_OTLP_ENDPOINT")
			// #nosec G204 -- trusted current test executable and fixed child selector.
			command := exec.CommandContext(ctx, binary, "-test.run=^TestMigrationCLIUsesConfiguredBudgets$")
			// Pass only the fixture inputs. Do not inherit operator configuration,
			// PostgreSQL defaults, proxy configuration or telemetry credentials.
			command.Env = []string{childProcess + "=1"}
			for name, value := range values {
				command.Env = append(command.Env, name+"="+value)
			}
			var stderr bytes.Buffer
			command.Stderr = &stderr
			start := time.Now()
			stdout, err := command.Output()
			elapsed := applicationDuration()
			t.Logf("CLI process elapsed=%s, schema application elapsed=%s", time.Since(start), elapsed)
			var event struct {
				Cause   string `json:"error.cause"`
				Outcome string `json:"error.outcome"`
			}
			parseErr := json.Unmarshal(stderr.Bytes(), &event)
			var exit *exec.ExitError
			if !errors.As(err, &exit) || exit.ExitCode() != 1 || len(stdout) != 0 || parseErr != nil || event.Cause != test.cause || event.Outcome != test.outcome || elapsed < 900*time.Millisecond || elapsed >= 3*time.Second {
				t.Fatalf("CLI did not use configured %s budget: elapsed=%s err=%v stdout=%q stderr=%q", test.name, elapsed, err, stdout, stderr.Bytes())
			}
			t.Logf("CLI configured %s refusal outcome=%s elapsed=%s", test.name, test.outcome, elapsed)
		})
	}
}

func collectMigrationDuration(t *testing.T) func() time.Duration {
	t.Helper()
	var duration atomic.Int64
	commandTelemetryCollector(t, func(path string, raw []byte) {
		if path != "/v1/logs" {
			return
		}
		var export logspb.ExportLogsServiceRequest
		if err := proto.Unmarshal(raw, &export); err != nil {
			t.Error(err)
			return
		}
		for _, resource := range export.ResourceLogs {
			for _, scope := range resource.ScopeLogs {
				for _, record := range scope.LogRecords {
					if record.Body.GetStringValue() != "brewmdmd schema application" {
						continue
					}
					for _, attr := range record.Attributes {
						if attr.Key == "schema.duration_seconds" {
							duration.Store(int64(attr.Value.GetDoubleValue() * float64(time.Second)))
						}
					}
				}
			}
		}
	})
	return func() time.Duration { return time.Duration(duration.Load()) }
}
