package inventory

import (
	"context"
	"fmt"
	"math/rand"
	"sync"
	"testing"
	"time"

	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/store/inventorydb"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// The scheduled worker also repairs advisory evidence, which is outside
// the small inventory-only schema.
func startRepairSchema(t *testing.T) *testdb.Harness {
	t.Helper()
	source, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	return testdb.StartWithSchema(t, source)
}

// seedRepairFleet accepts a small fleet and returns the rollup tables it
// produced, which the incremental statements keep equal to the full rebuild.
func seedRepairFleet(ctx context.Context, t *testing.T, harness *testdb.Harness, service *Service, base time.Time) (expected string, tokens [][]byte) {
	t.Helper()
	jq := rollupPackage{kind: rollupFormula, tap: coreTap, token: "jq", version: "1"}
	jqOutdated := rollupPackage{kind: rollupFormula, tap: coreTap, token: "jq", version: "1", outdated: true}
	wget := rollupPackage{kind: rollupFormula, tap: coreTap, token: "wget", version: "1"}
	tree := rollupPackage{kind: rollupFormula, tap: coreTap, token: "tree", version: "1", transitive: true}
	firefox := rollupPackage{kind: rollupCask, token: "firefox", version: "1"}
	fleet := [][]rollupPackage{{jq, wget, tree}, {jqOutdated, firefox}, {wget, tree, firefox}}
	for index, packages := range fleet {
		token := endpoint.SessionTokenDigest(seedInventoryAuthorityOnSchema(ctx, t, harness, true))
		tokens = append(tokens, token)
		result, err := service.Accept(ctx, token, rollupSnapshot(t, base.Add(time.Duration(index+1)*time.Second), packages...))
		if err != nil || result.Status() != "committed" {
			t.Fatalf("seed device %d: %#v, %v", index, result, err)
		}
	}
	return rollupTables(ctx, t, harness), tokens
}

func driftRollups(ctx context.Context, t *testing.T, harness *testdb.Harness) {
	t.Helper()
	pool := harness.ApplicationPool()
	for _, statement := range []string{
		`UPDATE homebrew_inventory_package_rollups SET devices_installed = devices_installed + 5, outdated_devices = 1 WHERE token = 'jq'`,
		`UPDATE homebrew_inventory_package_installation_rollups SET installation = 'transitive' WHERE token = 'wget'`,
		`DELETE FROM homebrew_inventory_package_rollups WHERE token = 'tree'`,
		`DELETE FROM homebrew_inventory_package_installation_rollups WHERE token = 'tree'`,
		`INSERT INTO homebrew_inventory_package_rollups (kind, tap_key, token, devices_installed, outdated_devices, as_of) VALUES ('formula', 'acme/tools', 'ghost', 3, 0, now())`,
		`INSERT INTO homebrew_inventory_package_installation_rollups (kind, tap_key, token, installation) VALUES ('formula', 'acme/tools', 'ghost', 'explicit')`,
	} {
		if _, err := pool.Exec(ctx, statement); err != nil {
			t.Fatalf("drift rollups (%s): %v", statement, err)
		}
	}
}

func assertMatchesFullRebuild(ctx context.Context, t *testing.T, harness *testdb.Harness, label string) {
	t.Helper()
	before := rollupTables(ctx, t, harness)
	oracle := inventorydb.New(harness.ApplicationPool())
	if err := oracle.RebuildInventoryPackageRollups(ctx); err != nil {
		t.Fatalf("%s: full rebuild: %v", label, err)
	}
	if err := oracle.DeleteStaleInventoryPackageRollups(ctx); err != nil {
		t.Fatalf("%s: full stale delete: %v", label, err)
	}
	if after := rollupTables(ctx, t, harness); after != before {
		t.Fatalf("%s: rollups differ from the full rebuild\nrollups: %s\nrebuilt: %s", label, before, after)
	}
}

// The scheduled leg is the only production caller of the repair: drift is
// healed by Run itself, which runs once at start and then on its cadence.
func TestScheduledRollupRepairHealsDriftedRollups(t *testing.T) {
	t.Parallel()
	harness := startRepairSchema(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	service := NewService(harness.ApplicationPool(), audit.NewPostgresAppender())
	expected, _ := seedRepairFleet(ctx, t, harness, service, time.Now().UTC().Add(-time.Hour).Truncate(time.Millisecond))
	driftRollups(ctx, t, harness)
	if rollupTables(ctx, t, harness) == expected {
		t.Fatal("the drift did not change the rollups")
	}

	// A batch of two forces the four drifted packages through several batches.
	runner := NewRollupRepairRunner(harness.ApplicationPool(), time.Hour, 2)
	done := make(chan error, 1)
	go func() { done <- runner.Run(ctx) }()
	deadline := time.Now().Add(30 * time.Second)
	for rollupTables(ctx, t, harness) != expected {
		if time.Now().After(deadline) {
			t.Fatalf("the scheduled repair did not heal the drift\nwant: %s\ngot:  %s", expected, rollupTables(ctx, t, harness))
		}
		time.Sleep(50 * time.Millisecond)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("run returned %v on cancellation", err)
	}
	assertMatchesFullRebuild(context.Background(), t, harness, "after the scheduled repair")
}

func TestRollupRepairRejectsInvalidConfiguration(t *testing.T) {
	t.Parallel()
	harness := startRepairSchema(t)
	for name, runner := range map[string]*RollupRepairRunner{
		"no pool":       NewRollupRepairRunner(nil, time.Hour, 10),
		"no cadence":    NewRollupRepairRunner(harness.ApplicationPool(), 0, 10),
		"no batch size": NewRollupRepairRunner(harness.ApplicationPool(), time.Hour, 0),
	} {
		if err := runner.Run(context.Background()); err == nil {
			t.Fatalf("%s: run accepted an invalid configuration", name)
		}
	}
}

// A repair never waits on a row an ingest holds: it gives the batch up, leaves
// the row for the next run and does not hold anything an ingest needs.
func TestRollupRepairYieldsToRowsAnIngestHolds(t *testing.T) {
	t.Parallel()
	harness := startRepairSchema(t)
	ctx := context.Background()
	service := NewService(harness.ApplicationPool(), audit.NewPostgresAppender())
	expected, _ := seedRepairFleet(ctx, t, harness, service, time.Now().UTC().Add(-time.Hour).Truncate(time.Millisecond))
	driftRollups(ctx, t, harness)
	drifted := rollupTables(ctx, t, harness)

	holder, err := harness.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatalf("begin holder: %v", err)
	}
	defer func() { _ = holder.Rollback(ctx) }()
	if _, err := holder.Exec(ctx, `SELECT 1 FROM homebrew_inventory_package_rollups WHERE token = 'jq' FOR UPDATE`); err != nil {
		t.Fatalf("hold a rollup row as an ingest would: %v", err)
	}
	runner := NewRollupRepairRunner(harness.ApplicationPool(), time.Hour, 100)
	started := time.Now()
	repaired, contended, err := runner.RepairOnce(ctx)
	if err != nil || !contended || repaired != 0 {
		t.Fatalf("repair beside a held row = %d, contended=%v, %v; want 0, true, nil", repaired, contended, err)
	}
	if elapsed := time.Since(started); elapsed > 10*time.Second {
		t.Fatalf("repair waited %s for a row an ingest holds", elapsed)
	}
	if rollupTables(ctx, t, harness) != drifted {
		t.Fatal("a contended repair batch changed rollups")
	}
	if err := holder.Commit(ctx); err != nil {
		t.Fatalf("release holder: %v", err)
	}
	repaired, contended, err = runner.RepairOnce(ctx)
	if err != nil || contended || repaired == 0 {
		t.Fatalf("repair after release = %d, contended=%v, %v", repaired, contended, err)
	}
	if rollupTables(ctx, t, harness) != expected {
		t.Fatalf("repair after release did not heal the drift\nwant: %s\ngot:  %s", expected, rollupTables(ctx, t, harness))
	}
}

// When both rollup rows of a package are missing there is nothing for the
// repair to lock, so an ingest that creates them and commits while the repair
// waits must not be overwritten with the aggregate the repair read before it.
func TestRollupRepairKeepsAnIngestThatRecreatesMissingRollupRows(t *testing.T) {
	t.Parallel()
	harness := startRepairSchema(t)
	ctx := context.Background()
	service := NewService(harness.ApplicationPool(), audit.NewPostgresAppender())
	seedRepairFleet(ctx, t, harness, service, time.Now().UTC().Add(-time.Hour).Truncate(time.Millisecond))
	pool := harness.ApplicationPool()
	for _, statement := range []string{
		`DELETE FROM homebrew_inventory_package_rollups WHERE token = 'jq'`,
		`DELETE FROM homebrew_inventory_package_installation_rollups WHERE token = 'jq'`,
	} {
		if _, err := pool.Exec(ctx, statement); err != nil {
			t.Fatalf("drop the jq rollups (%s): %v", statement, err)
		}
	}

	// The ingest of a device that gains jq: its current package row and both
	// rollup rows, uncommitted until the repair is waiting on them.
	ingest, err := pool.Begin(ctx)
	if err != nil {
		t.Fatalf("begin ingest: %v", err)
	}
	defer func() { _ = ingest.Rollback(ctx) }()
	for _, statement := range []string{
		`INSERT INTO device_homebrew_inventory_current_packages (device_id, kind, tap_key, token, observation_id, first_observed_at, facts)
		 SELECT device_id, 'formula', 'homebrew/core', 'jq', observation_id, first_observed_at, '{"installed":[{"version":"1","installedOnRequest":true}]}'::jsonb
		 FROM device_homebrew_inventory_current_packages AS holder
		 WHERE token = 'firefox' AND NOT EXISTS (
		     SELECT 1 FROM device_homebrew_inventory_current_packages AS jq
		     WHERE jq.device_id = holder.device_id AND jq.token = 'jq')
		 LIMIT 1`,
		`INSERT INTO homebrew_inventory_package_rollups (kind, tap_key, token, devices_installed, outdated_devices, as_of)
		 SELECT package.kind, package.tap_key, package.token, count(*),
		        count(*) FILTER (WHERE COALESCE((package.facts->>'outdated')::boolean, false)), max(observation.accepted_at)
		 FROM device_homebrew_inventory_current_packages AS package
		 JOIN homebrew_inventory_observations AS observation
		   ON (observation.device_id, observation.observation_id) = (package.device_id, package.observation_id)
		 WHERE package.token = 'jq' GROUP BY package.kind, package.tap_key, package.token`,
		`INSERT INTO homebrew_inventory_package_installation_rollups (kind, tap_key, token, installation) VALUES ('formula', 'homebrew/core', 'jq', 'explicit')`,
	} {
		if _, err := ingest.Exec(ctx, statement); err != nil {
			t.Fatalf("ingest a package (%s): %v", statement, err)
		}
	}

	runner := NewRollupRepairRunner(pool, time.Hour, 100)
	type outcome struct {
		repaired  int
		contended bool
		err       error
	}
	finished := make(chan outcome, 1)
	go func() {
		repaired, contended, err := runner.RepairOnce(ctx)
		finished <- outcome{repaired, contended, err}
	}()
	// Commit only once the repair is blocked on the ingest's rows, so the
	// aggregate it read cannot include them.
	deadline := time.Now().Add(5 * time.Second)
	for {
		var waiting int
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock'`).Scan(&waiting); err != nil {
			t.Fatalf("read lock waiters: %v", err)
		}
		if waiting > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the repair never waited on the ingest's rollup rows")
		}
		time.Sleep(5 * time.Millisecond)
	}
	if err := ingest.Commit(ctx); err != nil {
		t.Fatalf("commit ingest: %v", err)
	}
	result := <-finished
	if result.err != nil {
		t.Fatalf("repair beside the ingest: %v", result.err)
	}
	if result.contended {
		t.Fatal("the repair gave up on rows the ingest had already committed")
	}
	// A run keeps detecting and repairing until nothing differs, so a stale
	// overwrite would be healed by a second batch of the same run. One batch
	// must be enough: the package is repaired once, from a snapshot that
	// includes what the ingest committed.
	if result.repaired != 1 {
		t.Fatalf("repair beside the ingest repaired %d packages, want 1: the first batch overwrote the ingest", result.repaired)
	}
	assertMatchesFullRebuild(ctx, t, harness, "after repairing missing rollup rows beside an ingest")
}

// Ingest and repair run together while the rollups are being corrupted: no
// upload fails, and once everything stops one more repair leaves the rollups
// equal to the full rebuild.
func TestRollupRepairRunsBesideIngest(t *testing.T) {
	t.Parallel()
	harness := startRepairSchema(t)
	ctx := context.Background()
	service := NewService(harness.ApplicationPool(), audit.NewPostgresAppender())
	base := time.Now().UTC().Add(-time.Hour).Truncate(time.Millisecond)
	_, tokens := seedRepairFleet(ctx, t, harness, service, base)
	runner := NewRollupRepairRunner(harness.ApplicationPool(), time.Hour, 2)

	stop := make(chan struct{})
	var background sync.WaitGroup
	background.Add(2)
	repairErrors := make(chan error, 1)
	go func() {
		defer background.Done()
		for {
			select {
			case <-stop:
				return
			default:
			}
			if _, _, err := runner.RepairOnce(ctx); err != nil {
				select {
				case repairErrors <- err:
				default:
				}
				return
			}
		}
	}()
	go func() {
		defer background.Done()
		random := rand.New(rand.NewSource(1)) // #nosec G404 -- deterministic test noise.
		packages := []string{"jq", "wget", "tree", "firefox", "gizmo"}
		for {
			select {
			case <-stop:
				return
			default:
			}
			_, _ = harness.ApplicationPool().Exec(ctx, `UPDATE homebrew_inventory_package_rollups SET devices_installed = devices_installed + 1 WHERE token = $1`, packages[random.Intn(len(packages))])
			time.Sleep(time.Millisecond)
		}
	}()

	jq := rollupPackage{kind: rollupFormula, tap: coreTap, token: "jq", version: "1"}
	wget := rollupPackage{kind: rollupFormula, tap: coreTap, token: "wget", version: "1"}
	tree := rollupPackage{kind: rollupFormula, tap: coreTap, token: "tree", version: "1", transitive: true}
	firefox := rollupPackage{kind: rollupCask, token: "firefox", version: "1"}
	gizmo := rollupPackage{kind: rollupFormula, tap: acmeTap, token: "gizmo", version: "1"}
	var failure error
	for round := range 20 {
		device := round % len(tokens)
		packages := []rollupPackage{jq, wget, tree, firefox}
		if round%2 == 0 {
			packages = append(packages, gizmo)
		}
		packages[0].version = fmt.Sprint(round + 2)
		at := base.Add(time.Duration(round+10) * time.Second)
		result, err := service.Accept(ctx, tokens[device], rollupSnapshot(t, at, packages...))
		if err != nil {
			failure = fmt.Errorf("round %d: accept: %w", round, err)
			break
		}
		if result.Status() != "committed" {
			failure = fmt.Errorf("round %d: accept status %s", round, result.Status())
			break
		}
	}
	close(stop)
	background.Wait()
	if failure != nil {
		t.Fatalf("an upload failed beside the repair: %v", failure)
	}
	select {
	case err := <-repairErrors:
		t.Fatalf("repair returned an error beside ingest: %v", err)
	default:
	}
	for attempt := 0; ; attempt++ {
		repaired, contended, err := runner.RepairOnce(ctx)
		if err != nil {
			t.Fatalf("final repair: %v", err)
		}
		if repaired == 0 && !contended {
			break
		}
		if attempt > 20 {
			t.Fatal("repair did not converge")
		}
	}
	assertMatchesFullRebuild(ctx, t, harness, "after ingest beside repair")
}
