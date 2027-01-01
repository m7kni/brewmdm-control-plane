package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/config"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/m7kni/brewmdm-control-plane/internal/oidc"
	"github.com/m7kni/brewmdm-control-plane/internal/policy"
	"github.com/m7kni/brewmdm-control-plane/internal/sbom"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/schema/fingerprinttest"
	"github.com/m7kni/brewmdm-control-plane/internal/storemarker"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func recoveryFixtureKey(fill byte) string {
	return base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{fill}, sha256.Size))
}

func decodeRecoveryKey(t *testing.T, encoded string) []byte {
	t.Helper()
	key, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func useRecoveryFixtureDatabase(t *testing.T, h *testdb.Harness) {
	t.Helper()
	// The fixture administrator has schema authority but is not brewmdm_migration.
	for key, pool := range map[string]*pgxpool.Pool{
		"BREWMDM_DATABASE_URL":                     h.ApplicationPool(),
		"BREWMDM_MIGRATION_DATABASE_URL":           h.AdminPool(),
		"BREWMDM_RECEIPT_MAINTENANCE_DATABASE_URL": h.ReceiptMaintenancePool(),
	} {
		cfg := pool.Config().ConnConfig
		parsed, err := url.Parse(cfg.ConnString())
		if err != nil {
			t.Fatal("parse synthetic database authority")
		}
		parsed.User = url.UserPassword(cfg.User, cfg.Password)
		t.Setenv(key, parsed.String())
	}
}

func recoveryRowDigests(t *testing.T, h *testdb.Harness) map[string]string {
	t.Helper()
	ctx := t.Context()
	rows, err := h.AdminPool().Query(ctx, `SELECT format('%I.%I', n.nspname, c.relname) FROM pg_catalog.pg_class c
 JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p')`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var tables []string
	for rows.Next() {
		var table string
		if err := rows.Scan(&table); err != nil {
			t.Fatal(err)
		}
		tables = append(tables, table)
	}
	if rows.Err() != nil || len(tables) == 0 {
		t.Fatal("cannot enumerate fixture tables")
	}
	result := make(map[string]string, len(tables))
	for _, table := range tables {
		var digest string
		// #nosec G202 -- pg_catalog format('%I') quotes both parts of the identifier.
		if err := h.AdminPool().QueryRow(ctx, `SELECT count(*)::text || ':' || md5(coalesce(string_agg(r::text, ',' ORDER BY r::text), '')) FROM `+table+` AS r`).Scan(&digest); err != nil {
			t.Fatalf("check rows in %s: %v", table, err)
		}
		result[table] = digest
	}
	return result
}

const (
	recoveryServerMode = "BREWMDM_RECOVERY_TEST_SERVER"
	recoveryServerCA   = "BREWMDM_RECOVERY_TEST_CA"
)

func recoveryServerCommand(ctx context.Context, t *testing.T, provider *fixtureIdentityProvider, mode string) *exec.Cmd {
	t.Helper()
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	// Keep the daemon's process-wide session-lifetime reader out of the test
	// process. The parent owns the database and loopback fixtures throughout.
	child := exec.CommandContext(ctx, executable, "-test.run=^TestRecoveryStartsFromAPopulatedDumpAndRefusesWrongKeys$", "-test.timeout=90s") // #nosec G204 -- current test executable, fixed selector.
	child.Env = append(child.Environ(), recoveryServerMode+"="+mode,
		recoveryServerCA+"="+base64.StdEncoding.EncodeToString(provider.server.Certificate().Raw))
	child.WaitDelay = time.Second
	return child
}

func runRecoveryServerChild(t *testing.T, mode string) {
	t.Helper()
	raw, err := base64.StdEncoding.DecodeString(os.Getenv(recoveryServerCA))
	if err != nil {
		t.Fatal("decode fixture identity provider certificate")
	}
	cert, err := x509.ParseCertificate(raw)
	if err != nil {
		t.Fatal("parse fixture identity provider certificate")
	}
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	http.DefaultTransport = &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}}
	// Replace only the external build artefacts, as in the original fixture.
	startupSBOMValidator = func(context.Context, config.Config) (sbom.StandardValidator, error) {
		return sbom.StandardValidator{}, nil
	}
	startupConsole = func(config.Faro) (http.Handler, error) { return http.NotFoundHandler(), nil }

	if mode == "serve" {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		go func() {
			// Closing the parent's pipe requests graceful shutdown, even if
			// the parent fails before the readiness endpoint answers.
			_, _ = io.Copy(io.Discard, os.Stdin)
			cancel()
		}()
		if err := run(ctx, nil, io.Discard); err != nil {
			t.Fatal(err)
		}
		return
	}

	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	switch mode {
	case "BREWMDM_DEK_WRAPPING_KEY", "BREWMDM_MAIL_QUOTA_KEY", "BREWMDM_PREAUTHORIZED_ENROLLMENT_LOOKUP_KEY":
		assertRecoveryWrongKey(t, run(ctx, nil, io.Discard), mode)
	case "binding-mismatch":
		if err := run(ctx, nil, io.Discard); !errors.Is(err, oidc.ErrStartupBindingMismatch) {
			t.Fatalf("unapplied serving attempt key: got %v, want active binding mismatch", err)
		}
	default:
		t.Fatal("unknown recovery fixture server mode")
	}
}

func assertRecoveryWrongKey(t *testing.T, err error, setting string) {
	t.Helper()
	key, cause, refused := config.FailureDetails(err)
	if !refused || string(key) != setting || cause != obs.CauseConfigStoredKey {
		t.Errorf("wrong key got %v (%s, %s), want the stored-key refusal", err, key, cause)
	}
}

func startRecoveryServer(t *testing.T, provider *fixtureIdentityProvider) func() {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := listener.Addr().String()
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
	t.Setenv("BREWMDM_HTTP_ADDR", address)
	// The test context is cancelled before cleanup. Stop via the pipe first;
	// do not let that cancellation kill the daemon before its normal drain.
	child := recoveryServerCommand(context.WithoutCancel(t.Context()), t, provider, "serve")
	stdin, err := child.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	child.Stdout, child.Stderr = &output, &output
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	stopped := make(chan struct{})
	var startupErr error
	go func() {
		defer close(stopped)
		startupErr = child.Wait()
	}()
	stop := sync.OnceFunc(func() {
		_ = stdin.Close()
		select {
		case <-stopped:
		case <-time.After(30 * time.Second):
			t.Error("fixture server did not stop gracefully")
			if err := child.Process.Kill(); err != nil && !errors.Is(err, os.ErrProcessDone) {
				t.Errorf("kill fixture server: %v", err)
			}
			// A deadline is not a join. Reap the process before releasing
			// the fixture, even when graceful shutdown fails.
			<-stopped
		}
		if startupErr != nil {
			t.Errorf("fixture server stopped with %v\n%s", startupErr, output.String())
		}
	})
	t.Cleanup(stop)
	wait, cancelWait := context.WithTimeout(t.Context(), time.Minute)
	defer cancelWait()
	client := &http.Client{Timeout: 2 * time.Second}
	tick := time.NewTicker(50 * time.Millisecond)
	defer tick.Stop()
	request, err := http.NewRequestWithContext(wait, http.MethodGet, "http://"+address+"/readyz", nil)
	if err != nil {
		t.Fatal(err)
	}
	for {
		if response, err := client.Do(request); err == nil {
			_ = response.Body.Close()
			if response.StatusCode == http.StatusOK {
				return stop
			}
		}
		select {
		case <-stopped:
			t.Fatalf("fixture server stopped before readiness: %v\n%s", startupErr, output.String())
		case <-wait.Done():
			t.Fatal("fixture server never became ready")
		case <-tick.C:
		}
	}
}

func assertRecoveryReadScopeOpenAPI(t *testing.T, address string) {
	t.Helper()
	host, _, err := net.SplitHostPort(address)
	if err != nil || host != "127.0.0.1" {
		t.Fatal("recovery OpenAPI fixture requires an IPv4 loopback listener")
	}
	request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://127.0.0.1/api/v1/openapi.json", nil)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{
		Timeout: 2 * time.Second,
		Transport: &http.Transport{
			DisableKeepAlives: true,
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "tcp", address)
			},
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	response, err := client.Do(request)
	if err != nil {
		t.Fatalf("read recovery child OpenAPI: %v", err)
	}
	defer func() {
		if err := response.Body.Close(); err != nil {
			t.Errorf("close recovery child OpenAPI response: %v", err)
		}
	}()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("recovery child OpenAPI status = %d, want 200", response.StatusCode)
	}
	var document struct {
		Operations map[string]string                     `json:"x-brewmdm-read-scope-operations"`
		Paths      map[string]map[string]json.RawMessage `json:"paths"`
	}
	if err := json.NewDecoder(response.Body).Decode(&document); err != nil {
		t.Fatalf("decode recovery child OpenAPI: %v", err)
	}
	if document.Operations == nil {
		t.Fatal("recovery child OpenAPI is missing read-scope operation metadata")
	}

	type scopedOperation struct {
		Scope    string `json:"x-brewmdm-required-token-scope"`
		Response *struct {
			Ref string `json:"$ref"`
		} `json:"x-brewmdm-token-scope-response"`
	}
	type projection struct{ scope, ref string }
	const schemas = "#/components/schemas/"
	want := map[string]projection{
		"GET /api/v1/devices":                             {"fleet:read", schemas + "ScopedDevicePageV1"},
		"GET /api/v1/devices/{deviceId}":                  {"fleet:read", schemas + "ScopedDeviceDetailV1"},
		"GET /api/v1/inventory/homebrew/package-rollups":  {"fleet:read", schemas + "ScopedPackageRollupPageV1"},
		"GET /api/v1/vulnerabilities/packages":            {"vulnerabilities:read", schemas + "ScopedFindingPageV1"},
		"GET /api/v1/vulnerabilities/trend":               {"vulnerabilities:read", schemas + "ScopedFindingTrendV1"},
		"GET /api/v1/devices/{deviceId}/effective-policy": {"policy:read", schemas + "ScopedPolicyExplanationV1"},
	}
	wantOperations := make(map[string]string, len(want))
	for route, projection := range want {
		wantOperations[route] = projection.scope
	}
	if !maps.Equal(document.Operations, wantOperations) {
		t.Fatalf("recovery child OpenAPI read-scope operations = %v, want %v", document.Operations, wantOperations)
	}
	// The shared marker also describes the existing fleet-config grant.
	// Keep those markers exact; they are not in the read-scope operation index.
	want["POST /api/v1/fleet-config/apply"] = projection{scope: "fleet-config:apply"}
	want["POST /api/v1/fleet-config/export"] = projection{scope: "fleet-config:export"}
	want["POST /api/v1/fleet-config/plan"] = projection{scope: "fleet-config:plan"}
	got := make(map[string]projection, len(want))
	for path, item := range document.Paths {
		for method, raw := range item {
			switch method {
			case "get", "put", "post", "delete", "options", "head", "patch", "trace":
			default:
				continue
			}
			var op scopedOperation
			if err := json.Unmarshal(raw, &op); err != nil {
				t.Fatalf("decode recovery child OpenAPI operation %s %s: %v", method, path, err)
			}
			if op.Scope != "" || op.Response != nil {
				entry := projection{scope: op.Scope}
				if op.Response != nil {
					entry.ref = op.Response.Ref
				}
				got[strings.ToUpper(method)+" "+path] = entry
			}
		}
	}
	if !maps.Equal(got, want) {
		t.Fatalf("recovery child OpenAPI scoped operation markers and response refs = %v, want %v", got, want)
	}

	type mintAlternative struct {
		Items struct {
			Enum []string `json:"enum"`
		} `json:"items"`
	}
	var mint struct {
		RequestBody struct {
			Content map[string]struct {
				Schema struct {
					Properties map[string]struct {
						OneOf []mintAlternative `json:"oneOf"`
					} `json:"properties"`
				} `json:"schema"`
			} `json:"content"`
		} `json:"requestBody"`
	}
	if err := json.Unmarshal(document.Paths["/api/v1/access/api-tokens"]["post"], &mint); err != nil {
		t.Fatalf("decode recovery child OpenAPI mint operation: %v", err)
	}
	var readEnums [][]string
	for _, alternative := range mint.RequestBody.Content["application/json"].Schema.Properties["scopes"].OneOf {
		if slices.ContainsFunc(alternative.Items.Enum, func(scope string) bool { return strings.HasSuffix(scope, ":read") }) {
			slices.Sort(alternative.Items.Enum)
			readEnums = append(readEnums, alternative.Items.Enum)
		}
	}
	wantScopes := []string{"fleet:read", "policy:read", "vulnerabilities:read"}
	if len(readEnums) != 1 || !slices.Equal(readEnums[0], wantScopes) {
		t.Fatalf("recovery child OpenAPI mint read-scope alternatives = %v, want one enum %v", readEnums, wantScopes)
	}
}

func startRecoveryPredecessor(t *testing.T) *testdb.Harness {
	t.Helper()
	source, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	index := slices.IndexFunc(source.Steps, func(step appschema.Step) bool { return step.ID == "203" })
	if index < 0 {
		t.Fatal("missing instance-key check migration")
	}
	return testdb.StartWithSchema(t, fingerprinttest.SnapshotSource(t, source, index))
}

func seedRecoveryKeyHistory(t *testing.T, h *testdb.Harness, owner uuid.UUID) {
	t.Helper()
	ctx := t.Context()
	pool := h.ApplicationPool()
	group := uuid.New()
	if _, err := pool.Exec(ctx, `WITH created AS (
 INSERT INTO public.device_groups(id,name,created_by_user_id,created_at,updated_at,current_revision)
 VALUES ($1,'Recovery fixture',$2,now(),now(),1) RETURNING id
 ) INSERT INTO public.device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at)
 SELECT id,1,'Recovery fixture',sha256('group'::bytea),$2,now() FROM created`, group, owner); err != nil {
		t.Fatalf("seed preauthorisation target group: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO public.preauthorized_enrollment_authorizations
 (id,mint_batch_id,instance_id,lookup_key_version,lookup_mac,minted_by_user_id,minted_by_session_id,endpoint_update_variant,target_group_id,expires_at,created_at)
 SELECT gen_random_uuid(),gen_random_uuid(),instance_id,1,sha256('lookup'::bytea),$1,gen_random_uuid(),'test',$2,now()+interval '30 minutes',now()-interval '5 minutes'
 FROM public.brewmdm_instance_identity WHERE singleton`, owner, group); err != nil {
		t.Fatalf("seed historical preauthorisation: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO public.address_email_send_quota_buckets(address_digest,window_started_at,sent_count)
 VALUES (sha256('quota'::bytea),now(),1)`); err != nil {
		t.Fatalf("seed historical mail quota: %v", err)
	}
	process, err := config.LoadOperational(os.LookupEnv)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := brewcrypto.NewStaticKeyCustody(brewcrypto.WrappingKey{Version: process.DEKWrappingKeyVersion, Material: process.DEKWrappingKey()})
	if err != nil {
		t.Fatal(err)
	}
	instance := oidcOnlyInstance(ctx, t, h)
	manager, err := brewcrypto.NewInstanceDEKManager(instance.String(), brewcrypto.NewEnvelopeStore(pool), keys, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := manager.Prepare(ctx); err != nil {
		t.Fatalf("seed persisted data-key envelope: %v", err)
	}
}

func TestRecoveryCheckValidatesBoundAgentOriginWithoutWrites(t *testing.T) {
	const deviceOriginKey = "BREWMDM_MDM_DEVICE_ORIGIN"
	_, _, _ = commandTelemetryCollector(t)
	h := startLedgerSchemaHarness(t)
	values := servingEnvironment("https://issuer.example.test")
	values["BREWMDM_DEPLOYMENT_ENVIRONMENT"] = "development"
	values[deviceOriginKey] = splitDeviceOrigin
	for key, value := range values {
		t.Setenv(key, value)
	}
	useRecoveryFixtureDatabase(t, h)
	process, err := config.LoadOperational(os.LookupEnv)
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	if err := appschema.BindPublicOrigin(ctx, h.MigrationPool(), process.PublicOrigin); err != nil {
		t.Fatal(err)
	}
	if _, err := mdmImportEnvelope(ctx, process, h.ApplicationPool()); err != nil {
		t.Fatal(err)
	}
	if err := preflightCommandWrite(ctx, h.ApplicationPool(), process); err != nil {
		t.Fatal(err)
	}

	check := func(t *testing.T, wantRefusal string) {
		t.Helper()
		before := recoveryRowDigests(t, h)
		var stdout bytes.Buffer
		err := run(t.Context(), []string{"recovery-check"}, &stdout)
		if wantRefusal == "" {
			if err != nil || stdout.Len() == 0 {
				t.Errorf("recovery check did not report success: %v", err)
			}
		} else if err == nil || err.Error() != wantRefusal || stdout.Len() != 0 {
			t.Errorf("recovery check error = %v, printed success = %t; want refusal %q and no output", err, stdout.Len() != 0, wantRefusal)
		}
		if !maps.Equal(before, recoveryRowDigests(t, h)) {
			t.Error("recovery check changed persisted fixture rows")
		}
	}
	t.Run("unbound-is-not-bound-by-check", func(t *testing.T) { check(t, "") })
	if bound, err := appschema.BindAgentOrigin(ctx, h.MigrationPool(), splitDeviceOrigin); err != nil || bound != splitDeviceOrigin {
		t.Fatalf("seed split agent origin: %v", err)
	}
	t.Run("matching-bound-origin", func(t *testing.T) { check(t, "") })
	t.Run("different-bound-origin", func(t *testing.T) {
		t.Setenv(deviceOriginKey, "https://other-devices.example.test")
		check(t, "configured device origin differs from the bound agent origin")
	})
}

func TestRecoveryStartsFromAPopulatedDumpAndRefusesWrongKeys(t *testing.T) {
	if mode := os.Getenv(recoveryServerMode); mode != "" {
		runRecoveryServerChild(t, mode)
		return
	}
	_, _, _ = commandTelemetryCollector(t)
	provider := newFixtureIdentityProvider(t)
	previousTransport := http.DefaultTransport
	http.DefaultTransport = provider.server.Client().Transport
	t.Cleanup(func() { http.DefaultTransport = previousTransport })
	values := servingEnvironment(provider.server.URL)
	values["BREWMDM_DEPLOYMENT_ENVIRONMENT"] = "development"
	packageRoot := t.TempDir()
	if err := os.Chmod(packageRoot, 0o700); err != nil { // #nosec G302 -- a directory needs its execute bit.
		t.Fatal(err)
	}
	values["BREWMDM_ENDPOINT_UPDATE_PACKAGE_ROOT"] = packageRoot
	values["BREWMDM_PREAUTHORIZED_ENROLLMENT_LOOKUP_KEY_VERSION"] = "1"
	values["BREWMDM_PREAUTHORIZED_ENROLLMENT_LOOKUP_KEY"] = recoveryFixtureKey(0x23)
	for key, value := range values {
		t.Setenv(key, value)
	}
	h := startRecoveryPredecessor(t)
	useRecoveryFixtureDatabase(t, h)
	owner := uuid.New()
	if _, err := h.AdminPool().Exec(t.Context(), `INSERT INTO public.users(id,role,state) VALUES ($1,'owner','active')`, owner); err != nil {
		t.Fatal(err)
	}
	if _, err := h.AdminPool().Exec(t.Context(), `INSERT INTO public.runtime_settings
 (key,value,revision,updated_by_user_id,updated_by_session_id,updated_at)
 VALUES ('advisory.providersEnabled','false',1,$1,$2,clock_timestamp())`, owner, uuid.New()); err != nil {
		t.Fatal(err)
	}
	seedRecoveryKeyHistory(t, h, owner)
	t.Run("recovery check does not upgrade an older schema", func(t *testing.T) {
		before := recoveryRowDigests(t, h)
		var out bytes.Buffer
		err := run(t.Context(), []string{"recovery-check"}, &out)
		if err == nil || err.Error() != "recovery check requires this release's schema marker" || out.Len() != 0 {
			t.Errorf("expected a schema refusal and no success output: %v", err)
		}
		if !maps.Equal(before, recoveryRowDigests(t, h)) {
			t.Error("checking an older recovery database changed persisted rows")
		}
	})
	t.Run("wrong data key before the first stored check", func(t *testing.T) {
		t.Setenv("BREWMDM_DEK_WRAPPING_KEY", recoveryFixtureKey(0x71))
		assertRecoveryWrongKey(t, run(t.Context(), []string{"oidc-config", "preflight"}, io.Discard), "BREWMDM_DEK_WRAPPING_KEY")
	})
	for _, action := range []string{"preflight", "apply"} {
		if err := run(t.Context(), []string{"oidc-config", action}, io.Discard); err != nil {
			t.Fatalf("prepare fixture OIDC binding (%s): %v", action, err)
		}
	}
	var checks int
	if err := h.AdminPool().QueryRow(t.Context(), `SELECT count(*) FROM public.instance_key_checks`).Scan(&checks); err != nil || checks != 0 {
		t.Fatalf("OIDC apply should migrate the database without recording key checks: %d (%v)", checks, err)
	}
	// The recovery fixture uses the administrator as its migration login.
	// Offline OIDC apply must leave the binding to the serving process.
	var agentOriginBound bool
	if err := h.ApplicationPool().QueryRow(t.Context(), `SELECT agent_origin IS NOT NULL FROM public.brewmdm_instance_identity WHERE singleton`).Scan(&agentOriginBound); err != nil || agentOriginBound {
		t.Fatalf("offline OIDC apply bound the agent origin or could not read it: bound=%t (%v)", agentOriginBound, err)
	}
	t.Run("recovery check does not establish missing key checks", func(t *testing.T) {
		before := recoveryRowDigests(t, h)
		var out bytes.Buffer
		err := run(t.Context(), []string{"recovery-check"}, &out)
		if err == nil || err.Error() != "recovery check requires recorded instance keys" || out.Len() != 0 {
			t.Errorf("expected missing-check refusal and no success output: %v", err)
		}
		if !maps.Equal(before, recoveryRowDigests(t, h)) {
			t.Error("checking incomplete recovery data changed persisted rows")
		}
	})
	stop := startRecoveryServer(t, provider)
	t.Run("serves bounded read-scope OpenAPI", func(t *testing.T) {
		assertRecoveryReadScopeOpenAPI(t, os.Getenv("BREWMDM_HTTP_ADDR"))
	})
	stop()
	// The serving process checked its package directory against the database.
	var storeID string
	if err := h.ApplicationPool().QueryRow(t.Context(), `SELECT store_id::text FROM public.control_plane_shared_stores WHERE store = 'endpoint-update-packages'`).Scan(&storeID); err != nil {
		t.Fatalf("first serving start recorded no package store: %v", err)
	}
	if marker, err := os.ReadFile(filepath.Join(packageRoot, storemarker.Name)); err != nil || string(marker) != storeID+"\n" { // #nosec G304 -- a fixed name in a test directory.
		t.Fatalf("package directory marker = %q, %v; want the recorded %s", marker, err, storeID)
	}
	var agentOrigin string
	if err := h.ApplicationPool().QueryRow(t.Context(), `SELECT agent_origin FROM public.brewmdm_instance_identity WHERE singleton`).Scan(&agentOrigin); err != nil || agentOrigin != firstOwnerOrigin {
		t.Fatalf("first serving start with the fixture migration login bound %q, want %q (%v)", agentOrigin, firstOwnerOrigin, err)
	}
	var anchors string
	if err := h.AdminPool().QueryRow(t.Context(), `SELECT coalesce(string_agg(domain, ',' ORDER BY domain), '') FROM public.instance_key_checks`).Scan(&anchors); err != nil || anchors != "data-encryption,enrollment-lookup,mail-quota" {
		t.Fatalf("first start has wrong key-check domains: %q (%v)", anchors, err)
	}
	// Seal a policy signing key as the first enrolment does.
	policyKeys, err := policy.NewStaticWrappingKeyProvider(1, decodeRecoveryKey(t, os.Getenv(policyWrappingKeySetting)))
	if err != nil {
		t.Fatal(err)
	}
	if err := pgx.BeginFunc(t.Context(), h.ApplicationPool(), func(tx pgx.Tx) error {
		_, err := policy.NewService(nil, policyKeys, nil).LockEnrollmentPolicyCommitment(t.Context(), tx)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	before := recoveryRowDigests(t, h)
	restored := h.RestoredCopy(t)
	if !maps.Equal(before, recoveryRowDigests(t, restored)) {
		t.Fatal("the populated fixture dump did not restore the source rows")
	}
	useRecoveryFixtureDatabase(t, restored)

	t.Run("recovery check reads the complete restored fixture", func(t *testing.T) {
		var out bytes.Buffer
		if err := run(t.Context(), []string{"recovery-check"}, &out); err != nil {
			t.Fatalf("read-only recovery check refused the complete fixture: %v", err)
		}
		if out.String() != "recovery schema marker, public origin and recorded keys verified\n" {
			t.Error("recovery check did not report the scoped verification result")
		}
		if !maps.Equal(before, recoveryRowDigests(t, restored)) {
			t.Error("recovery check changed the complete fixture")
		}
	})
	t.Run("recovery check refuses a different public origin", func(t *testing.T) {
		const differentOrigin = "https://other.example.test"
		t.Setenv("BREWMDM_PUBLIC_ORIGIN", differentOrigin)
		// Keep the serving inputs valid so this case tests the stored origin.
		t.Setenv(config.OIDCRedirectURIKey, differentOrigin+"/api/v1/auth/oidc/callback")
		var out bytes.Buffer
		err := run(t.Context(), []string{"recovery-check"}, &out)
		if err == nil || err.Error() != "recovery check requires the recorded public origin" || out.Len() != 0 {
			t.Errorf("expected a public origin refusal and no success output: %v", err)
		}
		if !maps.Equal(before, recoveryRowDigests(t, restored)) {
			t.Error("checking a different public origin changed persisted rows")
		}
	})
	t.Run("startup names a wrong policy wrapping key and goes on", func(t *testing.T) {
		wrong, err := policy.NewStaticWrappingKeyProvider(1, decodeRecoveryKey(t, recoveryFixtureKey(0x71)))
		if err != nil {
			t.Fatal(err)
		}
		for name, test := range map[string]struct {
			keys   policy.WrappingKeyProvider
			logged bool
		}{"right": {policyKeys, false}, "wrong": {wrong, true}} {
			var logs bytes.Buffer
			if err := reportPolicySigningKey(t.Context(), restored.ApplicationPool(), test.keys, slog.New(slog.NewTextHandler(&logs, nil))); err != nil {
				t.Errorf("%s key stopped the start: %v", name, err)
			}
			if strings.Contains(logs.String(), policyWrappingKeySetting) != test.logged {
				t.Errorf("%s key logged %q", name, logs.String())
			}
		}
	})
	for _, setting := range []string{"BREWMDM_DEK_WRAPPING_KEY", "BREWMDM_MAIL_QUOTA_KEY", "BREWMDM_PREAUTHORIZED_ENROLLMENT_LOOKUP_KEY", "BREWMDM_POLICY_WRAPPING_KEY"} {
		t.Run("recovery check refuses wrong "+setting, func(t *testing.T) {
			t.Setenv(setting, recoveryFixtureKey(0x71))
			var out bytes.Buffer
			assertRecoveryWrongKey(t, run(t.Context(), []string{"recovery-check"}, &out), setting)
			if out.Len() != 0 || !maps.Equal(before, recoveryRowDigests(t, restored)) {
				t.Error("recovery check reported success or changed the restored fixture")
			}
		})
	}

	for _, test := range []struct {
		setting string
		command []string
	}{
		{"BREWMDM_DEK_WRAPPING_KEY", nil},
		{"BREWMDM_MAIL_QUOTA_KEY", nil},
		{"BREWMDM_PREAUTHORIZED_ENROLLMENT_LOOKUP_KEY", nil},
		{"BREWMDM_MAIL_QUOTA_KEY", []string{"oidc-config", "preflight"}},
		{"BREWMDM_MAIL_QUOTA_KEY", []string{"oidc-config", "apply"}},
	} {
		name := "server"
		if len(test.command) != 0 {
			name = test.command[0] + "-" + test.command[1]
		}
		t.Run(name+"/"+test.setting, func(t *testing.T) {
			t.Setenv(test.setting, recoveryFixtureKey(0x71))
			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			defer cancel()
			if len(test.command) == 0 {
				if out, err := recoveryServerCommand(ctx, t, provider, test.setting).CombinedOutput(); err != nil {
					t.Errorf("fixture server wrong-key check: %v\n%s", err, out)
				}
			} else {
				assertRecoveryWrongKey(t, run(ctx, test.command, io.Discard), test.setting)
			}
			if !maps.Equal(before, recoveryRowDigests(t, restored)) {
				t.Error("a wrong key changed persisted fixture rows")
			}
		})
	}
	stop = startRecoveryServer(t, provider)
	stop()
	before = recoveryRowDigests(t, restored)
	t.Run("recovery check refuses mismatched owner trust before reporting success", func(t *testing.T) {
		// Keep the reference and all other inputs fixed. The installed binding
		// must detect different attempt key material at the same reference.
		t.Setenv("BREWMDM_OIDC_ATTEMPT_KEY", recoveryFixtureKey(0x72))
		var stdout bytes.Buffer
		if err := run(t.Context(), []string{"recovery-check"}, &stdout); !errors.Is(err, oidc.ErrStartupBindingMismatch) {
			t.Errorf("recovery check = %v, want the same binding refusal as serving startup", err)
		}
		if stdout.Len() != 0 || !maps.Equal(before, recoveryRowDigests(t, restored)) {
			t.Error("recovery check reported success or changed the restored fixture")
		}
	})
	t.Run("changed attempt key requires staged replacement", func(t *testing.T) {
		t.Setenv("BREWMDM_OIDC_ATTEMPT_KEY_REFERENCE", "attempt-key://oidc/fixture/version/2")
		t.Setenv("BREWMDM_OIDC_ATTEMPT_KEY", recoveryFixtureKey(0x72))
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		defer cancel()
		if out, err := recoveryServerCommand(ctx, t, provider, "binding-mismatch").CombinedOutput(); err != nil {
			t.Fatalf("fixture server binding mismatch check: %v\n%s", err, out)
		}
		if !maps.Equal(before, recoveryRowDigests(t, restored)) {
			t.Fatal("wrong serving attempt key changed persisted fixture rows")
		}
		var revision int64
		if err := restored.AdminPool().QueryRow(ctx, `SELECT config_revision FROM public.oidc_connections WHERE state = 'active'`).Scan(&revision); err != nil {
			t.Fatal(err)
		}
		if err := run(ctx, []string{"oidc-config", "preflight"}, io.Discard); err != nil {
			t.Fatalf("stage intentional attempt-key replacement: %v", err)
		}
		staged := recoveryRowDigests(t, restored)
		if staged["public.oidc_connections"] != before["public.oidc_connections"] || staged["public.instance_key_checks"] != before["public.instance_key_checks"] {
			t.Fatal("staging changed active trust or a durable domain check")
		}
		t.Run("wrong staged attempt key leaves rows unchanged", func(t *testing.T) {
			t.Setenv("BREWMDM_OIDC_ATTEMPT_KEY", recoveryFixtureKey(0x73))
			if err := run(ctx, []string{"oidc-config", "apply"}, io.Discard); !errors.Is(err, oidc.ErrBindingCandidateMismatch) {
				t.Fatalf("apply with wrong staged key: got %v, want candidate mismatch", err)
			}
			if !maps.Equal(staged, recoveryRowDigests(t, restored)) {
				t.Fatal("wrong staged attempt key changed persisted fixture rows")
			}
		})
		if err := run(ctx, []string{"oidc-config", "apply"}, io.Discard); err != nil {
			t.Fatalf("apply intentional attempt-key replacement: %v", err)
		}
		var appliedRevision int64
		if err := restored.AdminPool().QueryRow(ctx, `SELECT config_revision FROM public.oidc_connections WHERE state = 'active'`).Scan(&appliedRevision); err != nil || appliedRevision <= revision {
			t.Fatalf("replacement did not advance active revision: %d to %d (%v)", revision, appliedRevision, err)
		}
		if got := recoveryRowDigests(t, restored)["public.instance_key_checks"]; got != before["public.instance_key_checks"] {
			t.Fatal("replacement changed a durable domain check")
		}
		stop := startRecoveryServer(t, provider)
		stop()
	})
	var role string
	if err := restored.ApplicationPool().QueryRow(t.Context(), `SELECT role FROM public.access_assignments WHERE user_id = $1`, owner).Scan(&role); err != nil || role != "owner" {
		t.Fatalf("restored owner not readable after startup: %v", err)
	}
	if err := run(t.Context(), []string{"oidc-config", "preflight"}, io.Discard); err != nil {
		t.Fatalf("restored CLI refused the matching keys: %v", err)
	}
}

const (
	dekWrappingKeySetting = "BREWMDM_DEK_WRAPPING_KEY"
	lookupKeySetting      = "BREWMDM_PREAUTHORIZED_ENROLLMENT_LOOKUP_KEY"
)

// configurePreauthorizedEnrollmentKeys gives a fixture the enrolment lookup
// key, so the lookup domain has a stored check a wrong key can fail.
func configurePreauthorizedEnrollmentKeys(t *testing.T) {
	t.Helper()
	for key, value := range map[string]string{
		lookupKeySetting + "_VERSION": "1",
		lookupKeySetting:              recoveryFixtureKey(0x23),
	} {
		t.Setenv(key, value)
	}
}

// refuseWrongDurableKeys replaces each setting with a key that does not match
// its stored check, one at a time, and requires the command to return the
// stored-key refusal for that setting, print nothing and leave every row as it
// was. The fixture must already hold the stored checks.
func refuseWrongDurableKeys(t *testing.T, h *testdb.Harness, settings []string, invoke func(t *testing.T) (string, error)) {
	t.Helper()
	before := recoveryRowDigests(t, h)
	for _, setting := range settings {
		t.Run(setting, func(t *testing.T) {
			t.Setenv(setting, recoveryFixtureKey(0x71))
			stdout, err := invoke(t)
			assertRecoveryWrongKey(t, err, setting)
			if stdout != "" {
				t.Error("refused command printed to stdout")
			}
			if !maps.Equal(before, recoveryRowDigests(t, h)) {
				t.Error("refused command changed persisted fixture rows")
			}
		})
	}
}
