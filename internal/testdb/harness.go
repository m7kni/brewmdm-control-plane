// Package testdb owns the frozen real-PostgreSQL harness used by domain tests.
package testdb

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/modules/postgres"
)

// SeedActiveOIDCIdentity creates the minimum active connection and exact
// user-bound identity required by tests that mint a real OIDC session.
func SeedActiveOIDCIdentity(ctx context.Context, t testing.TB, harness *Harness, userID uuid.UUID) uuid.UUID {
	t.Helper()
	discoveryDigest := sha256.Sum256([]byte("testdb OIDC discovery"))
	configDigest := sha256.Sum256([]byte("testdb OIDC configuration"))
	var connectionID uuid.UUID
	if err := harness.ApplicationPool().QueryRow(ctx, `
INSERT INTO oidc_connections (
    issuer, client_id, client_secret_reference, client_secret_version_locator,
    token_endpoint_auth_method, redirect_uri, discovery_document_uri, discovery_document_digest,
    authorization_endpoint, token_endpoint, jwks_uri, config_revision, config_digest
) VALUES (
    'https://issuer.testdb.invalid', 'testdb-client', 'secret://oidc/testdb', 'version/1',
    'client_secret_basic', 'https://console.testdb.invalid/api/v1/auth/oidc/callback',
    'https://issuer.testdb.invalid/.well-known/openid-configuration', $1,
    'https://issuer.testdb.invalid/authorize', 'https://issuer.testdb.invalid/token',
    'https://issuer.testdb.invalid/keys', 1, $2
) RETURNING id`, discoveryDigest[:], configDigest[:]).Scan(&connectionID); err != nil {
		t.Fatalf("seed active OIDC connection: %v", err)
	}
	var identityID uuid.UUID
	if err := harness.ApplicationPool().QueryRow(ctx, `
INSERT INTO oidc_identities (connection_id, issuer, subject, user_id)
VALUES ($1, 'https://issuer.testdb.invalid', $2, $3)
RETURNING id`, connectionID, "subject-"+userID.String(), userID).Scan(&identityID); err != nil {
		t.Fatalf("seed active OIDC identity: %v", err)
	}
	return identityID
}

// PostgresImage is the shared PostgreSQL image for disposable test databases and fixtures.
// renovate: datasource=docker depName=postgres
const PostgresImage = "docker.io/library/postgres:19.0-alpine"

const (
	migrationRole   = "brewmdm_migration"
	applicationRole = "brewmdm_app"
	deliveryRole    = "brewmdm_delivery"
	assetRole       = "brewmdm_mdm_assets"
	receiptRole     = "brewmdm_receipt_maintenance"
	// Integration tests combine application time with database clock readings.
	// Five seconds leaves room for startup and query latency without admitting a
	// stale container-runtime clock into minute-scale expiry and window tests.
	testClockSkewLimit = 5 * time.Second
	// testPoolSize is every harness pool's MaxConns. pgx defaults it to the CPU
	// count, and Go counts the host's CPUs whatever quota the container has, so
	// on a host with over 90 CPUs a test that fills one pool ran the server's
	// default max_connections of 100 out (SQLSTATE 53300). At 8, the six
	// harness pools and the maintenance pool hold at most 56 connections
	// however large the host, which leaves room for the pools a test opens
	// itself, most of them from a copy of a harness pool's config.
	testPoolSize = 8
)

type Harness struct {
	admin       *pgxpool.Pool
	migration   *pgxpool.Pool
	application *pgxpool.Pool
	delivery    *pgxpool.Pool
	asset       *pgxpool.Pool
	receipt     *pgxpool.Pool
}

// cluster is the one PostgreSQL container a test binary boots. Every Start in
// the process shares it and takes isolation from Reset instead of from a
// private container, because booting a container per Start cost far more than
// every assertion those tests make put together.
//
// Sharing is only sound because Start is unreachable from a parallel test: it
// calls testing.T.Setenv, which panics there. Go releases parallel tests only
// once the serial ones have finished, so no two Start callers can ever hold the
// database at the same moment. Do not remove the Setenv call to "optimise" the
// repeat Starts - it is the interlock, not incidental setup.
type cluster struct {
	adminURL            string
	migrationPassword   string
	applicationPassword string
	deliveryPassword    string
	assetPassword       string
	receiptPassword     string
}

var (
	clusterOnce   sync.Once
	sharedCluster *cluster
	clusterError  error

	// clusterFault latches the first time a booted cluster stops answering
	// Start's admin ping. Every later Start in the binary then fails at once
	// with that cause instead of waiting out its own deadlines: a stalled
	// container otherwise costs each remaining test its full minute, and the
	// package reaches the 15-minute watchdog before it reports anything. Only
	// the admin ping latches. A role pool or Reset failure can come from the
	// code under test (a changed role, a leaked lock), so it stays per test.
	// A latched binary has already failed a test, so the latch never turns a
	// passing package red.
	clusterFaultMu sync.Mutex
	clusterFault   error
)

// mainInstalled is set by Main. Start refuses to run without it: with no Main,
// nothing stops the shared container when the binary exits, and on a host where
// the testcontainers reaper is off (the gate runners) every package's container
// then lives until the whole gate ends.
var mainInstalled atomic.Bool

// Main runs the package's tests and then stops the shared PostgreSQL container,
// so no container outlives its test binary. Every package whose tests reach
// Start or StartWithSchema calls it from TestMain:
//
//	func TestMain(m *testing.M) { testdb.Main(m) }
//
// Main isolates DOCKER_CONFIG once before any test starts so parallel
// StartWithSchema tests never call t.Setenv. Start still calls t.Setenv as the
// serial interlock for its shared public schema. A TERM or INT (the gate
// stopping a failed run) also stops the container before the binary exits
// non-zero.
func Main(m *testing.M) {
	mainInstalled.Store(true)
	capTestParallelism()
	dockerConfigDir, err := isolateProcessDockerConfig()
	if err != nil {
		fmt.Fprintf(os.Stderr, "%s: create isolated Docker test configuration: %v\n", infrastructureFault, err)
		os.Exit(1)
	}
	cleanupDockerConfig := func() {
		if dockerConfigDir != "" {
			_ = os.RemoveAll(dockerConfigDir)
		}
	}
	signals := make(chan os.Signal, 1)
	// A stopped go test may have closed stderr while the runtime still logs cleanup.
	signal.Ignore(syscall.SIGPIPE)
	signal.Notify(signals, syscall.SIGTERM, syscall.SIGINT)
	go func() {
		received := <-signals
		if err := stopCluster(); err != nil {
			fmt.Fprintf(os.Stderr, "%s: stop shared PostgreSQL test cluster after %v: %v\n", infrastructureFault, received, err)
		}
		cleanupDockerConfig()
		os.Exit(128 + int(received.(syscall.Signal)))
	}()
	code := m.Run()
	// No test is running now, so nothing holds a maintenance connection. A
	// signal skips this: stopping the container ends those connections anyway.
	closeMaintenancePool()
	// The handler stays installed until the container is gone: a TERM arriving
	// now must not kill the binary halfway through removing it.
	if err := stopCluster(); err != nil {
		fmt.Fprintf(os.Stderr, "%s: stop shared PostgreSQL test cluster: %v\n", infrastructureFault, err)
	}
	signal.Stop(signals)
	cleanupDockerConfig()
	os.Exit(code)
}

func isolateProcessDockerConfig() (string, error) {
	dir, err := os.MkdirTemp("", "testdb-docker-config-*")
	if err != nil {
		return "", err
	}
	if err := os.WriteFile(filepath.Join(dir, "config.json"), []byte("{\"auths\":{}}\n"), 0o600); err != nil {
		_ = os.RemoveAll(dir)
		return "", err
	}
	if err := os.Setenv("DOCKER_CONFIG", dir); err != nil {
		_ = os.RemoveAll(dir)
		return "", err
	}
	return dir, nil
}

// liveContainer is the booted container until something stops it. Main, its
// signal handler and a failed boot all stop it through here, so it is stopped
// at most once and never read half-written.
var (
	liveContainer atomic.Pointer[postgres.PostgresContainer]
	// stopping makes a second stopCluster wait for one already in flight, so
	// Main cannot exit while the signal handler is still removing the container.
	stopping sync.Mutex
)

func stopCluster() error {
	stopping.Lock()
	defer stopping.Unlock()
	container := liveContainer.Swap(nil)
	if container == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	return container.Terminate(ctx)
}

// infrastructureFault prefixes a failure to boot or stop the PostgreSQL
// container. databaseStopped prefixes a latched unanswered ping, which says
// what was seen, not who caused it: a stalled container and tests that
// exhausted the database's connections look the same from here.
const (
	infrastructureFault = "testdb infrastructure fault"
	databaseStopped     = "testdb: the shared PostgreSQL test database stopped answering (a container fault, or the tests exhausted its connections)"
)

func latchedClusterFault() error {
	clusterFaultMu.Lock()
	defer clusterFaultMu.Unlock()
	return clusterFault
}

// latchClusterFault records the first cluster fault and fails the test with it.
func latchClusterFault(t testing.TB, err error) {
	t.Helper()
	clusterFaultMu.Lock()
	if clusterFault == nil {
		clusterFault = err
	}
	clusterFaultMu.Unlock()
	t.Fatalf("%s: %v", databaseStopped, err)
}

func Start(t testing.TB) *Harness {
	t.Helper()
	isolateDockerConfig(t)
	if !mainInstalled.Load() {
		t.Fatalf("testdb.Start without testdb.Main: add `func TestMain(m *testing.M) { testdb.Main(m) }` to this package's tests so its PostgreSQL container stops when the binary exits")
	}
	if fault := latchedClusterFault(); fault != nil {
		t.Fatalf("%s during an earlier test in this binary, so this test fails without waiting on it: %v", databaseStopped, fault)
	}
	shared := startCluster(t)

	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()

	// Fresh pools per Start rather than shared ones: a pool carries pgx's
	// prepared-statement cache and whatever session state its connections
	// accumulated, both of which outlive the DROP SCHEMA that Reset performs.
	// Opening these pools costs milliseconds; a stale plan cache costs a
	// mystery failure in whichever test happens to run second.
	admin := openPool(ctx, t, shared.adminURL, "", "")
	migration := openPool(ctx, t, shared.adminURL, migrationRole, shared.migrationPassword)
	application := openPool(ctx, t, shared.adminURL, applicationRole, shared.applicationPassword)
	delivery := openPool(ctx, t, shared.adminURL, deliveryRole, shared.deliveryPassword)
	asset := openPool(ctx, t, shared.adminURL, assetRole, shared.assetPassword)
	receipt := openPool(ctx, t, shared.adminURL, receiptRole, shared.receiptPassword)

	harness := &Harness{admin: admin, migration: migration, application: application, delivery: delivery, asset: asset, receipt: receipt}
	harness.Reset(t)
	return harness
}

func (harness *Harness) AdminPool() *pgxpool.Pool              { return harness.admin }
func (harness *Harness) MigrationPool() *pgxpool.Pool          { return harness.migration }
func (harness *Harness) ApplicationPool() *pgxpool.Pool        { return harness.application }
func (harness *Harness) DeliveryPool() *pgxpool.Pool           { return harness.delivery }
func (harness *Harness) AssetPool() *pgxpool.Pool              { return harness.asset }
func (harness *Harness) ReceiptMaintenancePool() *pgxpool.Pool { return harness.receipt }

// The binary owns one postmaster. Even isolated databases draw from its
// shared lock table. A cascading drop locks the full dependency tree until
// commit, so admit just one such statement at a time, not one per database.
var resetDrop = make(chan struct{}, 1)

func (harness *Harness) Reset(t testing.TB) {
	t.Helper()
	// Each drop has its own execution budget. The other databases ahead of
	// this one in the queue must not consume it. The caller and the package
	// watchdog still bound the wait.
	select {
	case resetDrop <- struct{}{}:
	case <-t.Context().Done():
		t.Fatalf("wait to reset PostgreSQL harness: %v", t.Context().Err())
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	_, err := harness.admin.Exec(ctx, "DROP SCHEMA IF EXISTS public CASCADE")
	<-resetDrop
	if err != nil {
		t.Fatalf("drop PostgreSQL harness schema: %v", err)
	}
	if err := createPublicSchema(ctx, harness.admin); err != nil {
		t.Fatalf("reset PostgreSQL harness: %v", err)
	}
}

func createPublicSchema(ctx context.Context, admin *pgxpool.Pool) error {
	statements := []string{
		"CREATE SCHEMA public AUTHORIZATION " + migrationRole,
		"REVOKE ALL ON SCHEMA public FROM PUBLIC",
		"GRANT USAGE ON SCHEMA public TO " + applicationRole,
		"GRANT USAGE ON SCHEMA public TO " + deliveryRole,
		"GRANT USAGE ON SCHEMA public TO " + assetRole,
		"GRANT USAGE ON SCHEMA public TO " + receiptRole,
	}
	for _, statement := range statements {
		if _, err := admin.Exec(ctx, statement); err != nil {
			return err
		}
	}
	return nil
}

// isolateDockerConfig keeps container startup away from the developer's real
// Docker credential store. It also panics the test if it is parallel, which is
// the interlock the shared cluster relies on, so it runs on every Start rather
// than only on the one that boots the container.
func isolateDockerConfig(t testing.TB) {
	t.Helper()
	dockerConfig := t.TempDir()
	if err := os.WriteFile(filepath.Join(dockerConfig, "config.json"), []byte("{\"auths\":{}}\n"), 0o600); err != nil {
		t.Fatalf("create isolated Docker test configuration: %v", err)
	}
	t.Setenv("DOCKER_CONFIG", dockerConfig)
}

func startCluster(t testing.TB) *cluster {
	t.Helper()
	clusterOnce.Do(func() {
		sharedCluster, clusterError = bootCluster()
	})
	if clusterError != nil {
		t.Fatalf("%s: start shared PostgreSQL test cluster: %v", infrastructureFault, clusterError)
	}
	return sharedCluster
}

// postgresReadiness is shared with the real-container startup regression so
// the proof exercises the exact option selected by postgres.Run.
func postgresReadiness() testcontainers.CustomizeRequestOption {
	return postgres.BasicWaitStrategies()
}

func bootCluster() (booted *cluster, bootErr error) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	adminPassword, err := secret()
	if err != nil {
		return nil, err
	}
	// Deliberately not registered with testcontainers.CleanupContainer: the
	// container outlives every individual test. Main terminates it when the
	// binary's tests finish; the testcontainers reaper is only a backstop and is
	// off on the gate runners.
	container, err := postgres.Run(ctx, PostgresImage,
		postgres.WithDatabase("brewmdm_test"),
		postgres.WithUsername("postgres"),
		postgres.WithPassword(adminPassword),
		postgresReadiness(),
		// The image declares /var/lib/postgresql (PGDATA is .../19/docker) as a
		// volume, so every container otherwise writes its whole life to disk. The
		// data is disposable: keep it in memory. Only pages in use cost memory.
		testcontainers.WithTmpfs(map[string]string{"/var/lib/postgresql": "rw,size=4g"}),
		// Durability the tests never observe. The module's default command
		// already sets fsync=off; these append to it. Not wal_level=minimal: it
		// needs max_wal_senders=0, which shrinks the shared lock table (sized by
		// max_connections plus max_wal_senders) until Reset's DROP SCHEMA ...
		// CASCADE fails with "out of shared memory".
		//
		// With 300 connections and worker slots, 256 provides roughly 86,000
		// shared lock entries on PG19. This is a cluster budget, not a grant
		// per reset. Keep room for parallel schema applies alongside one drop.
		testcontainers.WithCmdArgs(
			"-c", "synchronous_commit=off",
			"-c", "full_page_writes=off",
			"-c", "checkpoint_timeout=1h",
			"-c", "max_connections=300",
			"-c", "max_locks_per_transaction=256",
		),
	)
	if container != nil {
		liveContainer.Store(container)
	}
	// A boot that fails after the container exists stops it at once rather than
	// leaving a broken container running until Main.
	defer func() {
		if bootErr != nil {
			_ = stopCluster()
		}
	}()
	if err != nil {
		return nil, fmt.Errorf("start PostgreSQL test container: %w", err)
	}
	adminURL, err := container.ConnectionString(ctx, "sslmode=disable")
	if err != nil {
		return nil, fmt.Errorf("PostgreSQL connection string: %w", err)
	}
	admin, err := pgxpool.New(ctx, adminURL)
	if err != nil {
		return nil, fmt.Errorf("open admin pool: %w", err)
	}
	defer admin.Close()
	if err := admin.Ping(ctx); err != nil {
		return nil, fmt.Errorf("ping admin pool: %w", err)
	}
	hostNow := time.Now().UTC()
	var databaseNow time.Time
	if err := admin.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&databaseNow); err != nil {
		return nil, fmt.Errorf("read test PostgreSQL clock: %w", err)
	}
	if err := validateClockSkew(hostNow, databaseNow.UTC(), testClockSkewLimit); err != nil {
		return nil, err
	}

	// Roles are cluster-wide, so they survive the per-test DROP SCHEMA and are
	// created exactly once with passwords fixed for the life of the process.
	shared := &cluster{adminURL: adminURL}
	for _, role := range []struct {
		name     string
		password *string
		options  string
	}{
		{name: migrationRole, password: &shared.migrationPassword},
		{name: applicationRole, password: &shared.applicationPassword},
		{name: deliveryRole, password: &shared.deliveryPassword},
		{name: assetRole, password: &shared.assetPassword, options: "NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS"},
		{name: receiptRole, password: &shared.receiptPassword, options: "NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS"},
	} {
		password, err := secret()
		if err != nil {
			return nil, err
		}
		if err := createRole(ctx, admin, role.name, password, role.options); err != nil {
			return nil, err
		}
		*role.password = password
	}
	return shared, nil
}

func validateClockSkew(host, database time.Time, maximum time.Duration) error {
	skew := host.Sub(database)
	if skew < 0 {
		skew = -skew
	}
	if skew <= maximum {
		return nil
	}
	return fmt.Errorf(
		"test PostgreSQL clock skew exceeds %s: host=%s database=%s skew=%s; resynchronise or restart the container runtime",
		maximum,
		host.Format(time.RFC3339Nano),
		database.Format(time.RFC3339Nano),
		skew,
	)
}

func createRole(ctx context.Context, admin *pgxpool.Pool, role, password, options string) error {
	var quotedPassword string
	if err := admin.QueryRow(ctx, "SELECT quote_literal($1)", password).Scan(&quotedPassword); err != nil {
		return fmt.Errorf("prepare test role: %w", err)
	}
	if _, err := admin.Exec(ctx, fmt.Sprintf("CREATE ROLE %s LOGIN %s PASSWORD %s", role, options, quotedPassword)); err != nil {
		return fmt.Errorf("create test role %s: %w", role, err)
	}
	if _, err := admin.Exec(ctx, fmt.Sprintf("GRANT CONNECT ON DATABASE brewmdm_test TO %s", role)); err != nil {
		return fmt.Errorf("grant test role %s: %w", role, err)
	}
	return nil
}

// openPool opens a pool against the shared cluster and closes it when the test
// finishes. An empty role keeps the credentials already carried by adminURL.
func openPool(ctx context.Context, t testing.TB, adminURL, role, password string) *pgxpool.Pool {
	t.Helper()
	config, err := poolConfig(adminURL, role, password)
	if err != nil {
		t.Fatalf("parse test pool config: %v", err)
	}
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatalf("open test pool for %s: %v", poolLabel(role), err)
	}
	t.Cleanup(pool.Close)
	if err := pool.Ping(ctx); err != nil {
		if role == "" {
			latchClusterFault(t, fmt.Errorf("ping test pool for %s: %w", poolLabel(role), err))
		}
		t.Fatalf("ping test pool for %s: %v", poolLabel(role), err)
	}
	return pool
}

// poolConfig is the configuration of every pool the harness keeps open. An
// empty role keeps the credentials already carried by the URL.
func poolConfig(databaseURL, role, password string) (*pgxpool.Config, error) {
	config, err := pgxpool.ParseConfig(databaseURL)
	if err != nil {
		return nil, err
	}
	config.MaxConns = testPoolSize
	if role != "" {
		config.ConnConfig.User = role
		config.ConnConfig.Password = password
	}
	return config, nil
}

func poolLabel(role string) string {
	if role == "" {
		return "admin"
	}
	return role
}

func secret() (string, error) {
	value := make([]byte, 24)
	if _, err := rand.Read(value); err != nil {
		return "", fmt.Errorf("generate test database secret: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(value), nil
}
