package testdb

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
)

// templates holds the binary's maintenance pool and reusable templates,
// keyed by templateKey. Per-template locks allow distinct schema
// templates to build and clone concurrently while still serialising CREATE
// DATABASE calls that read the same source template (avoiding SQLSTATE 55006).
var templates struct {
	sync.Mutex
	template1Mu sync.Mutex
	maintenance *pgxpool.Pool
	built       map[string]*template
}

// template is one prebuilt database. once ensures it is built at most once;
// err latches a failed build so later callers with the same key fail at once
// with the first cause; cloneMu serialises CREATE DATABASE FROM this template.
type template struct {
	name    string
	once    sync.Once
	err     error
	cloneMu sync.Mutex

	// Only scoped templates have an owner and a fixed clone count.
	owner     testing.TB
	remaining int // guarded by cloneMu
}

// cloneCounter names clones and scoped templates. One container belongs to one binary, so a
// process-local counter cannot collide.
var cloneCounter atomic.Uint64

// StartEmpty returns a harness whose six pools point at a private empty
// database with the same roles, grants and public schema ownership a Start
// harness has after Reset. The database is dropped when the test ends and
// leaves no cached template behind. Because each call owns its own database and
// Main isolates DOCKER_CONFIG once per binary, StartEmpty is safe to call from
// t.Parallel tests.
func StartEmpty(t testing.TB) *Harness {
	t.Helper()
	if !mainInstalled.Load() {
		t.Fatalf("testdb.StartEmpty without testdb.Main: add `func TestMain(m *testing.M) { testdb.Main(m) }` to this package's tests so its PostgreSQL container stops when the binary exits")
	}
	takeHarnessSlot(t)
	if fault := latchedClusterFault(); fault != nil {
		t.Fatalf("%s during an earlier test in this binary, so this test fails without waiting on it: %v", databaseStopped, fault)
	}
	shared := startCluster(t)

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()

	clone := "brewmdm_c_" + strconv.FormatUint(cloneCounter.Add(1), 10)
	quotedClone := pgx.Identifier{clone}.Sanitize()

	templates.Lock()
	maintenance, pingErr := maintenancePool(ctx, shared)
	templates.Unlock()
	if pingErr != nil {
		latchClusterFault(t, pingErr)
	}

	templates.template1Mu.Lock()
	_, cloneErr := maintenance.Exec(ctx, "CREATE DATABASE "+quotedClone+" TEMPLATE template1 STRATEGY FILE_COPY")
	templates.template1Mu.Unlock()
	if cloneErr != nil {
		t.Fatalf("create empty PostgreSQL test database %s: %v", clone, cloneErr)
	}
	harness := finishCloneHarness(ctx, t, maintenance, shared, clone)
	resetCtx, cancelReset := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancelReset()
	if err := prepareEmptySchema(resetCtx, harness.admin); err != nil {
		t.Fatalf("prepare empty PostgreSQL test database: %v", err)
	}
	return harness
}

// StartWithSchema returns a harness whose six pools point at a private database
// cloned from a per-binary template that already holds source, applied through
// the migration role exactly as schema.Apply applies it to an empty public
// schema. The clone has the same roles, grants and public schema ownership a
// Start harness has after Reset; it is dropped when the test ends. Because each
// call owns its own database and Main isolates DOCKER_CONFIG once per binary,
// StartWithSchema is safe to call from t.Parallel tests. A test that needs the
// schema applied by another role, applied into a second database, or walked
// forward from an older source stays on Start.
func StartWithSchema(t testing.TB, source appschema.Source) *Harness {
	t.Helper()
	return startWithSchema(t, source, nil)
}

// NewSchemaCloner shares a private template across count calls, including
// parallel subtests of owner. The last clone releases the template, not the
// clones. Owner cleanup covers filtered or failed subtests.
func NewSchemaCloner(owner testing.TB, source appschema.Source, count int) func(testing.TB) *Harness {
	owner.Helper()
	if count < 1 {
		owner.Fatal("schema cloner needs at least one consumer")
	}
	tpl := &template{
		name:      "brewmdm_t_scoped_" + strconv.FormatUint(cloneCounter.Add(1), 10),
		owner:     owner,
		remaining: count,
	}
	return func(t testing.TB) *Harness {
		t.Helper()
		return startWithSchema(t, source, tpl)
	}
}

func startWithSchema(t testing.TB, source appschema.Source, tpl *template) *Harness {
	t.Helper()
	if !mainInstalled.Load() {
		t.Fatalf("testdb.StartWithSchema without testdb.Main: add `func TestMain(m *testing.M) { testdb.Main(m) }` to this package's tests so its PostgreSQL container stops when the binary exits")
	}
	takeHarnessSlot(t)
	if fault := latchedClusterFault(); fault != nil {
		t.Fatalf("%s during an earlier test in this binary, so this test fails without waiting on it: %v", databaseStopped, fault)
	}
	shared := startCluster(t)

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()

	clone := "brewmdm_c_" + strconv.FormatUint(cloneCounter.Add(1), 10)
	quotedClone := pgx.Identifier{clone}.Sanitize()

	templates.Lock()
	maintenance, pingErr := maintenancePool(ctx, shared)
	templates.Unlock()
	if pingErr != nil {
		latchClusterFault(t, pingErr)
	}

	if tpl == nil {
		tpl = templateFor(source)
	}
	tpl.once.Do(func() {
		tpl.err = buildTemplate(ctx, maintenance, shared, tpl.name, source)
		if tpl.owner != nil && tpl.err == nil {
			tpl.owner.Cleanup(func() {
				// All subtests have finished, even if not all ran.
				if tpl.remaining > 0 {
					dropTemplate(tpl.owner, maintenance, tpl.name)
				}
			})
		}
	})
	if tpl.err != nil {
		t.Fatalf("build PostgreSQL template database for schema %s: %v", source.HexDigest(), tpl.err)
	}
	// FILE_COPY keeps the copy out of WAL, which lives on the same tmpfs and is
	// recycled only at checkpoints. Holding tpl.cloneMu across CREATE DATABASE
	// avoids PostgreSQL SQLSTATE 55006 when parallel tests clone the same template.
	tpl.cloneMu.Lock()
	if tpl.owner != nil && tpl.remaining == 0 {
		tpl.cloneMu.Unlock()
		t.Fatalf("schema template %s has no remaining clones", tpl.name)
	}
	_, cloneErr := maintenance.Exec(ctx, "CREATE DATABASE "+quotedClone+" TEMPLATE "+pgx.Identifier{tpl.name}.Sanitize()+" STRATEGY FILE_COPY")
	if tpl.owner != nil && cloneErr == nil {
		tpl.remaining--
		if tpl.remaining == 0 {
			dropTemplate(t, maintenance, tpl.name)
		}
	}
	tpl.cloneMu.Unlock()
	if cloneErr != nil {
		t.Fatalf("clone PostgreSQL template database %s: %v", tpl.name, cloneErr)
	}
	return finishCloneHarness(ctx, t, maintenance, shared, clone)
}

func dropTemplate(t testing.TB, maintenance *pgxpool.Pool, name string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	quoted := pgx.Identifier{name}.Sanitize()
	if _, err := maintenance.Exec(ctx, "ALTER DATABASE "+quoted+" WITH IS_TEMPLATE false"); err != nil {
		t.Errorf("clear PostgreSQL template flag for %s: %v", name, err)
		return
	}
	if _, err := maintenance.Exec(ctx, "DROP DATABASE "+quoted); err != nil {
		t.Errorf("drop PostgreSQL template database %s: %v", name, err)
	}
}

func finishCloneHarness(ctx context.Context, t testing.TB, maintenance *pgxpool.Pool, shared *cluster, clone string) *Harness {
	t.Helper()
	quotedClone := pgx.Identifier{clone}.Sanitize()
	// Registered before any pool opens: cleanups run last in, first out, so the
	// drop runs after every pool below has closed. FORCE ends any connection a
	// test leaked.
	t.Cleanup(func() {
		dropCtx, dropCancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer dropCancel()
		if _, err := maintenance.Exec(dropCtx, "DROP DATABASE "+quotedClone+" WITH (FORCE)"); err != nil {
			t.Errorf("drop cloned PostgreSQL test database %s: %v", clone, err)
		}
	})
	// datacl is cluster-wide, so a clone does not inherit the CONNECT grants
	// createRole gave brewmdm_test. Grant them for parity.
	const roles = migrationRole + ", " + applicationRole + ", " + deliveryRole + ", " + assetRole + ", " + receiptRole
	if _, err := maintenance.Exec(ctx, "GRANT CONNECT ON DATABASE "+quotedClone+" TO "+roles); err != nil {
		t.Fatalf("grant connect on cloned PostgreSQL test database: %v", err)
	}

	harness := &Harness{
		admin:       openClonePool(ctx, t, shared.adminURL, clone, "", ""),
		migration:   openClonePool(ctx, t, shared.adminURL, clone, migrationRole, shared.migrationPassword),
		application: openClonePool(ctx, t, shared.adminURL, clone, applicationRole, shared.applicationPassword),
		delivery:    openClonePool(ctx, t, shared.adminURL, clone, deliveryRole, shared.deliveryPassword),
		asset:       openClonePool(ctx, t, shared.adminURL, clone, assetRole, shared.assetPassword),
		receipt:     openClonePool(ctx, t, shared.adminURL, clone, receiptRole, shared.receiptPassword),
	}
	logConnections(t, maintenance)
	return harness
}

// maintenancePool returns the binary's admin pool to brewmdm_test, opening it
// on first use (none survives boot). It builds templates and creates and drops
// clones, and stopCluster closes it. Its ping, on every call, is the only one
// in StartWithSchema that latches the cluster fault, as Start's admin ping
// does: any error it returns is that fault. The caller holds templates.
func maintenancePool(ctx context.Context, shared *cluster) (*pgxpool.Pool, error) {
	if templates.maintenance == nil {
		config, err := poolConfig(shared.adminURL, "", "")
		if err != nil {
			return nil, fmt.Errorf("parse PostgreSQL maintenance pool config: %w", err)
		}
		pool, err := pgxpool.NewWithConfig(ctx, config)
		if err != nil {
			return nil, fmt.Errorf("open PostgreSQL maintenance pool: %w", err)
		}
		templates.maintenance = pool
	}
	if err := templates.maintenance.Ping(ctx); err != nil {
		return nil, fmt.Errorf("ping PostgreSQL maintenance pool: %w", err)
	}
	return templates.maintenance, nil
}

// closeMaintenancePool runs before the container stops.
func closeMaintenancePool() {
	templates.Lock()
	defer templates.Unlock()
	if templates.maintenance != nil {
		templates.maintenance.Close()
		templates.maintenance = nil
	}
}

// templateFor returns the binary-wide cache entry for source.
func templateFor(source appschema.Source) *template {
	key := templateKey(source)
	templates.Lock()
	if templates.built == nil {
		templates.built = map[string]*template{}
	}
	built, ok := templates.built[key]
	if !ok {
		built = &template{name: "brewmdm_t_" + key[:40]}
		templates.built[key] = built
	}
	templates.Unlock()
	return built
}

// templateKey covers the schema digest and the migration ledger. Build and
// db/schema.Source share a digest, but only a source with Steps writes the
// ledger, so the digest alone would hand one of them the other's state. The
// applying role is not in the key: StartWithSchema has exactly one.
func templateKey(source appschema.Source) string {
	hash := sha256.New()
	field := func(value string) {
		hash.Write([]byte(strconv.Itoa(len(value))))
		hash.Write([]byte{':'})
		hash.Write([]byte(value))
	}
	field(source.HexDigest())
	if source.Steps == nil {
		field("no-ledger")
	} else {
		field("ledger")
		field(strconv.Itoa(len(source.Steps)))
		for _, step := range source.Steps {
			field(step.ID)
			field(step.FromDigest)
			field(step.ToDigest)
			field(hex.EncodeToString(step.Digest[:]))
		}
	}
	return hex.EncodeToString(hash.Sum(nil))
}

// buildTemplate creates name, gives its public schema the state Reset gives
// brewmdm_test, applies source through the migration role, and seals it so
// nothing can connect to it again.
func buildTemplate(ctx context.Context, maintenance *pgxpool.Pool, shared *cluster, name string, source appschema.Source) error {
	quoted := pgx.Identifier{name}.Sanitize()
	// An existing template here is a harness bug: fail rather than reuse it.
	// Serialise only the short CREATE DATABASE FROM template1 call so parallel
	// builds of distinct templates never hit SQLSTATE 55006 on template1.
	templates.template1Mu.Lock()
	_, createErr := maintenance.Exec(ctx, "CREATE DATABASE "+quoted+" TEMPLATE template1")
	templates.template1Mu.Unlock()
	if createErr != nil {
		return fmt.Errorf("create template database: %w", createErr)
	}
	if err := applyToTemplate(ctx, shared, name, source); err != nil {
		return err
	}
	// Closing a pool does not wait for its server backends to exit, and a
	// template with a client still in it cannot be cloned. Autovacuum workers
	// are not counted: CREATE DATABASE signals them and waits by itself.
	deadline := time.Now().Add(10 * time.Second)
	for {
		var clients int
		if err := maintenance.QueryRow(ctx, `SELECT count(*) FROM pg_stat_activity WHERE datname = $1 AND backend_type = 'client backend'`, name).Scan(&clients); err != nil {
			return fmt.Errorf("wait for template connections to close: %w", err)
		}
		if clients == 0 {
			break
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("%d client connections still in template database after 10s", clients)
		}
		time.Sleep(10 * time.Millisecond)
	}
	// ALLOW_CONNECTIONS false is what keeps every test from mutating the
	// template; IS_TEMPLATE records the intent.
	if _, err := maintenance.Exec(ctx, "ALTER DATABASE "+quoted+" WITH IS_TEMPLATE true ALLOW_CONNECTIONS false"); err != nil {
		return fmt.Errorf("seal template database: %w", err)
	}
	return nil
}

// Only for new template1 clones. RESTRICT proves there is no dependency
// tree to cascade through, so no need to wait for the shared drop slot.
// Use the same schema owner and grants as Reset.
func prepareEmptySchema(ctx context.Context, admin *pgxpool.Pool) error {
	if _, err := admin.Exec(ctx, "DROP SCHEMA IF EXISTS public RESTRICT"); err != nil {
		return err
	}
	return createPublicSchema(ctx, admin)
}

func applyToTemplate(ctx context.Context, shared *cluster, name string, source appschema.Source) error {
	admin, err := newDatabasePool(ctx, shared.adminURL, name, "", "")
	if err != nil {
		return err
	}
	defer admin.Close()
	if err := prepareEmptySchema(ctx, admin); err != nil {
		return fmt.Errorf("prepare template public schema: %w", err)
	}
	migration, err := newDatabasePool(ctx, shared.adminURL, name, migrationRole, shared.migrationPassword)
	if err != nil {
		return err
	}
	defer migration.Close()
	if err := appschema.Apply(ctx, migration, source); err != nil {
		return fmt.Errorf("apply schema to template database: %w", err)
	}
	return nil
}

// newDatabasePool opens a pool on database from a URL whose path names it, so
// the pool's ConnString() and ConnConfig.Database agree. An empty role keeps
// the credentials already carried by adminURL.
func newDatabasePool(ctx context.Context, adminURL, database, role, password string) (*pgxpool.Pool, error) {
	parsed, err := url.Parse(adminURL)
	if err != nil {
		return nil, errors.New("parse test database URL")
	}
	parsed.Path = "/" + database
	config, err := poolConfig(parsed.String(), role, password)
	if err != nil {
		return nil, fmt.Errorf("parse test pool config: %w", err)
	}
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		return nil, fmt.Errorf("open test pool for %s on %s: %w", poolLabel(role), database, err)
	}
	// Probe the clone once as admin. Let pgx open role connections on the
	// first query, so a test pays only for the roles it uses.
	if role != "" {
		return pool, nil
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("ping test pool for %s on %s: %w", poolLabel(role), database, err)
	}
	return pool, nil
}

// openClonePool opens one of a clone's pools and closes it when the test
// finishes. A failure fails the test but never latches the cluster fault: a
// clone-specific failure is not a dead cluster, and the maintenance ping has
// already shown the cluster answering.
func openClonePool(ctx context.Context, t testing.TB, adminURL, database, role, password string) *pgxpool.Pool {
	t.Helper()
	pool, err := newDatabasePool(ctx, adminURL, database, role, password)
	if err != nil {
		t.Fatalf("%v", err)
	}
	t.Cleanup(pool.Close)
	return pool
}
