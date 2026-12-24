package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/config"
	"github.com/m7kni/brewmdm-control-plane/internal/oidc"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/schema/fingerprinttest"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestOIDCConfigApplyRefusalLeavesEmptyDatabaseUntouched(t *testing.T) {
	_, _, _ = commandTelemetryCollector(t)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	h := testdb.StartEmpty(t)
	values := servingEnvironment("https://issuer.example.test")
	values["BREWMDM_DEPLOYMENT_ENVIRONMENT"] = "development"
	// Supply different, well-formed fixture key material. With no persisted
	// verifier, this exercises the schema refusal, not key mismatch detection.
	values[config.MailQuotaKeyKey] = recoveryFixtureKey(0x71)
	for key, value := range values {
		t.Setenv(key, value)
	}
	useRecoveryFixtureDatabase(t, h)

	type footprint struct {
		relations, types, routines, extraSchemas, extensions, largeObjects int
	}
	readFootprint := func() footprint {
		t.Helper()
		var got footprint
		err := h.AdminPool().QueryRow(ctx, `SELECT
			(SELECT count(*) FROM pg_class WHERE relnamespace = 'public'::regnamespace),
			(SELECT count(*) FROM pg_type WHERE typnamespace = 'public'::regnamespace),
			(SELECT count(*) FROM pg_proc WHERE pronamespace = 'public'::regnamespace),
			(SELECT count(*) FROM pg_namespace WHERE nspname NOT IN ('public', 'information_schema') AND nspname NOT LIKE 'pg\_%'),
			(SELECT count(*) FROM pg_extension WHERE extname <> 'plpgsql'),
			(SELECT count(*) FROM pg_largeobject_metadata)`).Scan(
			&got.relations, &got.types, &got.routines, &got.extraSchemas, &got.extensions, &got.largeObjects)
		if err != nil {
			t.Fatalf("read empty database footprint: %v", err)
		}
		return got
	}
	before := readFootprint()
	if before != (footprint{}) {
		t.Fatalf("database fixture is not empty: %+v", before)
	}

	var stdout bytes.Buffer
	err := run(ctx, []string{"oidc-config", "apply"}, &stdout)
	if after := readFootprint(); after != before {
		t.Errorf("OIDC apply changed the empty database: before=%+v after=%+v", before, after)
	}
	if !errors.Is(err, oidc.ErrBindingSchemaNotPrepared) {
		t.Errorf("OIDC apply = %v, want the unprepared schema refusal", err)
	}
	if stdout.Len() != 0 {
		t.Error("refused OIDC apply reported a result")
	}
}

func TestOIDCConfigApplyChecksRecoveryTarget(t *testing.T) {
	_, _, _ = commandTelemetryCollector(t)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	source, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	primary := startLedgerSchemaHarness(t)
	// Clones of the same template carry the same instance UUID. Start the
	// other instance from a different template, then bring it to this release.
	other := testdb.StartWithSchema(t, fingerprinttest.SnapshotSource(t, source, len(source.Steps)-1))
	fingerprinttest.Apply(ctx, t, other, source)
	if oidcOnlyInstance(ctx, t, primary) == oidcOnlyInstance(ctx, t, other) {
		t.Fatal("recovery fixture needs two different instance identities")
	}
	provider := newFixtureIdentityProvider(t)
	previousTransport := http.DefaultTransport
	http.DefaultTransport = provider.server.Client().Transport
	t.Cleanup(func() { http.DefaultTransport = previousTransport })
	values := servingEnvironment(provider.server.URL)
	values["BREWMDM_DEPLOYMENT_ENVIRONMENT"] = "development"
	values["BREWMDM_ENDPOINT_UPDATE_PACKAGE_ROOT"] = t.TempDir()
	values["BREWMDM_PREAUTHORIZED_ENROLLMENT_LOOKUP_KEY_VERSION"] = "1"
	values["BREWMDM_PREAUTHORIZED_ENROLLMENT_LOOKUP_KEY"] = recoveryFixtureKey(0x23)
	for key, value := range values {
		t.Setenv(key, value)
	}
	const migrationSetting = "BREWMDM_MIGRATION_DATABASE_URL"
	useRecoveryFixtureDatabase(t, other)
	otherMigrationURL := os.Getenv(migrationSetting)
	useRecoveryFixtureDatabase(t, primary)
	process, err := config.LoadOperational(os.LookupEnv)
	if err != nil {
		t.Fatal(err)
	}
	// Both databases accept the same configured durable keys, with each
	// database's own recorded checks. The other origin remains unbound.
	for _, fixture := range []*testdb.Harness{primary, other} {
		pool := fixture.ApplicationPool()
		if _, err := mdmImportEnvelope(ctx, process, pool); err != nil {
			t.Fatal(err)
		}
		if err := preflightCommandWrite(ctx, pool, process); err != nil {
			t.Fatal(err)
		}
	}
	for _, action := range []string{"preflight", "apply"} {
		if err := run(ctx, []string{"oidc-config", action}, io.Discard); err != nil {
			t.Fatalf("matching-target %s: %v", action, err)
		}
	}
	beforePrimary := recoveryRowDigests(t, primary)
	beforeOther := recoveryRowDigests(t, other)
	assertUnchanged := func(t *testing.T) {
		t.Helper()
		if !maps.Equal(beforePrimary, recoveryRowDigests(t, primary)) {
			t.Error("command changed the application database")
		}
		if !maps.Equal(beforeOther, recoveryRowDigests(t, other)) {
			t.Error("command changed the other instance's database")
		}
	}
	t.Run("valid-read-only", func(t *testing.T) {
		var out bytes.Buffer
		if err := run(ctx, []string{"recovery-check"}, &out); err != nil || out.Len() == 0 {
			t.Errorf("recovery check did not verify matching inputs: %v", err)
		}
		assertUnchanged(t)
	})
	for _, setting := range []string{"BREWMDM_DEK_WRAPPING_KEY", "BREWMDM_PREAUTHORIZED_ENROLLMENT_LOOKUP_KEY", config.MailQuotaKeyKey} {
		t.Run("wrong-key-"+setting, func(t *testing.T) {
			t.Setenv(setting, recoveryFixtureKey(0x71))
			var out bytes.Buffer
			assertRecoveryWrongKey(t, run(ctx, []string{"oidc-config", "apply"}, &out), setting)
			if out.Len() != 0 {
				t.Error("wrong-key apply reported success")
			}
			assertUnchanged(t)
		})
	}
	t.Run("wrong-instance", func(t *testing.T) {
		t.Setenv(migrationSetting, otherMigrationURL)
		var out bytes.Buffer
		err := run(ctx, []string{"oidc-config", "apply"}, &out)
		if err == nil || err.Error() != "OIDC apply requires application and migration databases for the same instance" || out.Len() != 0 {
			t.Errorf("split-instance apply = %v, reported success = %t; want closed instance refusal and no output", err, out.Len() != 0)
		}
		assertUnchanged(t)
	})
}

// A populated database before migration 164 still needs its existing sign-in
// while an intermediate release brings the schema forward. Neither command
// may change the older schema. Once the intermediate schema is in place,
// preflight and apply reach a binding a restart accepts with the provider down.
func TestOIDCConfigUpgradesADatabaseFromBeforeTheStartupBinding(t *testing.T) {
	_, _, _ = commandTelemetryCollector(t)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	current, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	step := slices.IndexFunc(current.Steps, func(step appschema.Step) bool { return step.ID == "164" })
	if step < 0 || step+1 >= len(current.Steps) {
		t.Fatal("missing snapshots around migration 164")
	}
	predecessor := fingerprinttest.SnapshotSource(t, current, step)
	intermediate := fingerprinttest.SnapshotSource(t, current, step+1)
	h := testdb.StartWithSchema(t, predecessor)

	var providerRequests atomic.Int64
	var provider *httptest.Server
	provider = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		providerRequests.Add(1)
		if r.URL.Path != "/.well-known/openid-configuration" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(oidc.DiscoveryDocument{
			Issuer: provider.URL, AuthorizationEndpoint: provider.URL + "/authorize", TokenEndpoint: provider.URL + "/token",
			JWKSURI: provider.URL + "/keys", ResponseTypesSupported: []string{"code"}, CodeChallengeMethodsSupport: []string{"S256"},
			TokenEndpointAuthMethodsSupported: []string{"client_secret_basic"},
		})
	}))
	t.Cleanup(provider.Close)
	previousTransport := http.DefaultTransport
	http.DefaultTransport = provider.Client().Transport
	t.Cleanup(func() { http.DefaultTransport = previousTransport })

	authority := func(pool *pgxpool.Pool) *url.URL {
		cfg := pool.Config().ConnConfig
		parsed, err := url.Parse(cfg.ConnString())
		if err != nil {
			t.Fatal("parse fixture authority")
		}
		parsed.User = url.UserPassword(cfg.User, cfg.Password)
		return parsed
	}
	values := servingEnvironment(provider.URL)
	values["BREWMDM_DEPLOYMENT_ENVIRONMENT"] = "development"
	values["BREWMDM_DATABASE_URL"] = authority(h.ApplicationPool()).String()
	values["BREWMDM_MIGRATION_DATABASE_URL"] = authority(h.MigrationPool()).String()
	values["BREWMDM_RECEIPT_MAINTENANCE_DATABASE_URL"] = authority(h.ReceiptMaintenancePool()).String()
	for key, value := range map[string]string{ // #nosec G101 -- synthetic fixture environment.
		"BREWMDM_OIDC_ISSUER":                        provider.URL,
		"BREWMDM_OIDC_CLIENT_ID":                     "brewmdm-console",
		"BREWMDM_OIDC_REDIRECT_URI":                  "https://control.example.test/api/v1/auth/oidc/callback",
		"BREWMDM_OIDC_BREAK_GLASS_SUBJECT":           "break-glass-subject",
		"BREWMDM_OIDC_BREAK_GLASS_CLAIM":             "brewmdm_emergency",
		"BREWMDM_OIDC_CLIENT_SECRET_REFERENCE":       "secret://oidc/console",
		"BREWMDM_OIDC_CLIENT_SECRET_VERSION_LOCATOR": "version/1",
		"BREWMDM_OIDC_CLIENT_SECRET_MATERIAL":        base64.RawURLEncoding.EncodeToString([]byte("synthetic-client-secret")),
		"BREWMDM_OIDC_ATTEMPT_KEY_REFERENCE":         "attempt-key://oidc/console/version/1",
		"BREWMDM_OIDC_ATTEMPT_KEY":                   base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("k", 32))),
	} {
		values[key] = value
	}
	for key, value := range values {
		t.Setenv(key, value)
	}

	owner := uuid.New()
	if _, err := h.AdminPool().Exec(ctx, "INSERT INTO users (id, role, state) VALUES ($1, 'owner', 'active')", owner); err != nil {
		t.Fatal(err)
	}
	digest := func() string {
		t.Helper()
		var value string
		if err := h.AdminPool().QueryRow(ctx, "SELECT digest FROM brewmdm_schema_state").Scan(&value); err != nil {
			t.Fatal(err)
		}
		return value
	}

	for _, action := range []string{"preflight", "apply"} {
		var stdout, stderr bytes.Buffer
		err := run(ctx, []string{"oidc-config", action}, &stdout)
		if !errors.Is(err, oidc.ErrBindingSchemaNotPrepared) {
			t.Errorf("%s before migration 164 = %v, want the schema refusal", action, err)
		}
		// The production command output carries the instruction.
		newStartupFailureLogger(config.EnvironmentProduction)(&stderr, err)
		var event map[string]any
		if err := json.Unmarshal(stderr.Bytes(), &event); err != nil {
			t.Fatal(err)
		}
		outcome, _ := event["error.outcome"].(string)
		if event["error.cause"] != "schema.upgrade-required" ||
			!strings.Contains(outcome, "intermediate release") ||
			!strings.Contains(outcome, "migration 164") ||
			!strings.Contains(outcome, "still serves the existing sign-in") ||
			strings.Contains(outcome, "start this release") {
			t.Errorf("%s reports %s without a safe schema upgrade step", action, stderr.String())
		}
		if stdout.Len() != 0 {
			t.Errorf("%s reported a result: %s", action, stdout.String())
		}
		if got := digest(); got != predecessor.HexDigest() {
			t.Errorf("refused %s moved the schema to %s, so the previous release cannot restart", action, got)
		}
	}
	if got := providerRequests.Load(); got != 0 {
		t.Errorf("refused commands made %d provider requests", got)
	}
	if t.Failed() {
		t.FailNow()
	}

	// Apply just the intermediate release's schema to the fixture, not a start
	// of the OIDC-only server. This models its schema step, not its readiness.
	fingerprinttest.Apply(ctx, t, h, intermediate)
	if got := digest(); got != intermediate.HexDigest() {
		t.Fatalf("intermediate schema step left the schema at %s", got)
	}

	result := func(action string) oidcConfigResult {
		t.Helper()
		var stdout bytes.Buffer
		if err := run(ctx, []string{"oidc-config", action}, &stdout); err != nil {
			t.Fatalf("%s after the schema step = %v", action, err)
		}
		var decoded oidcConfigResult
		if err := json.Unmarshal(stdout.Bytes(), &decoded); err != nil {
			t.Fatal(err)
		}
		return decoded
	}
	planned := result("preflight")
	var active int
	if err := h.AdminPool().QueryRow(ctx, "SELECT count(*) FROM oidc_connections").Scan(&active); err != nil || active != 0 {
		t.Fatalf("preflight created %d connections (%v)", active, err)
	}
	applied := result("apply")
	if applied.Change != planned.Change || applied.ConnectionID == "" || applied.AlreadyApplied {
		t.Fatalf("apply = %+v after preflight %+v", applied, planned)
	}
	if got := digest(); got != current.HexDigest() {
		t.Fatalf("offline apply left the schema at %s", got)
	}

	trustConfig, err := config.LoadOIDCStartupTrust(os.LookupEnv)
	if err != nil {
		t.Fatal(err)
	}
	trust, err := oidc.NewStartupTrust(trustConfig)
	if err != nil {
		t.Fatal(err)
	}
	provider.Close()
	if _, err := oidc.InitializeStartupBinding(ctx, h.ApplicationPool(), trust, http.DefaultClient, audit.NewPostgresAppender()); err != nil {
		t.Fatalf("startup with the applied binding and the provider down = %v", err)
	}
	var state string
	if err := h.AdminPool().QueryRow(ctx, "SELECT state FROM users WHERE id = $1", owner).Scan(&state); err != nil || state != "active" {
		t.Fatalf("existing Owner is %q (%v) after the upgrade", state, err)
	}
}
