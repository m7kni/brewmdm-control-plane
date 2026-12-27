package inventory

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/m7kni/brewmdm-control-plane/internal/adoption"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/pgconv"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/store/retentiondb"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestAdoptionInventoryBoundaryCapturesBaselineAndExactUnchangedHead(t *testing.T) {
	t.Parallel()
	harness := startAdoptionInventorySchema(t)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	token := seedAdoptionInventoryAuthority(ctx, t, harness)
	service := NewService(harness.ApplicationPool(), audit.NewPostgresAppender())
	at := time.Now().UTC().Add(-time.Hour).Truncate(time.Millisecond)
	baseline, err := service.Accept(ctx, endpoint.SessionTokenDigest(token), validInventorySnapshot(t, at, "1"))
	if err != nil {
		t.Fatal(err)
	}
	fresh, err := service.Accept(ctx, endpoint.SessionTokenDigest(token), validInventorySnapshot(t, at.Add(time.Minute), "1"))
	if err != nil {
		t.Fatal(err)
	}
	var device uuid.UUID
	var actual, facts, provenance string
	var witnesses, changes, operations int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT device_id,observation_id::text,facts_observation_id::text,provenance->>'kind',
 (SELECT count(*) FROM homebrew_package_inventory_witnesses),
 (SELECT count(*) FROM device_homebrew_inventory_package_changes),
 (SELECT count(*) FROM operations)
 FROM homebrew_package_incarnations WHERE token='jq'`).Scan(&device, &actual, &facts, &provenance, &witnesses, &changes, &operations); err != nil {
		t.Fatal(err)
	}
	if actual != fresh.Receipt().ID() || facts != baseline.Receipt().ID() || provenance != "baseline" || witnesses != 1 || changes != 0 || operations != 0 {
		t.Fatalf("actual=%s facts=%s provenance=%s witnesses=%d changes=%d operations=%d", actual, facts, provenance, witnesses, changes, operations)
	}
	p := adoption.Package{Kind: "formula", Tap: "homebrew/core", Token: "jq"}
	decision, err := recordAdoptionSource(ctx, harness, device, uuid.MustParse(fresh.Receipt().ID()), p)
	if err != nil {
		t.Fatal(err)
	}
	replay, err := recordAdoptionSource(ctx, harness, device, uuid.MustParse(fresh.Receipt().ID()), p)
	if err != nil || replay.ID != decision.ID || !replay.DecidedAt.Equal(decision.DecidedAt) {
		t.Fatalf("immutable replay=%#v %v", replay, err)
	}
	if decision.ObservationID.String() != actual || decision.FactsObservationID.String() != facts || !decision.CollectedAt.Equal(fresh.Receipt().CollectedAt()) || decision.Origin != "unknown" || decision.Compatibility != "unproven" {
		t.Fatalf("decision=%#v", decision)
	}
	if _, err := recordAdoptionSource(ctx, harness, device, uuid.MustParse(baseline.Receipt().ID()), p); !errors.Is(err, adoption.ErrObservationChanged) {
		t.Fatalf("old head=%v", err)
	}
	p.Tap = "other/tools"
	if _, err := recordAdoptionSource(ctx, harness, device, uuid.MustParse(fresh.Receipt().ID()), p); !errors.Is(err, adoption.ErrTapConflict) {
		t.Fatalf("tap mismatch=%v", err)
	}
	// Older conflicting inventory is accepted as history but must not alter the
	// real incarnation/window or manufacture a transition witness.
	older, err := service.Accept(ctx, endpoint.SessionTokenDigest(token), validInventorySnapshot(t, at.Add(-time.Minute), "9"))
	if err != nil || older.Receipt().BecameCurrent() {
		t.Fatalf("out-of-order=%#v %v", older, err)
	}
	read := readAdoptionSource(ctx, t, harness, device, decision.ID)
	if read.Applicability != "observed-version-window" {
		t.Fatalf("out-of-order changed applicability=%s", read.Applicability)
	}
	var count int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM homebrew_package_inventory_witnesses`).Scan(&count); err != nil || count != 1 {
		t.Fatalf("out-of-order witnesses=%d %v", count, err)
	}
	// Scoped IDs remain necessary even in the transaction-only read primitive.
	if err := storepkg.WithTx(ctx, harness.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
		_, err := adoption.ReadSourceDecision(ctx, tx, uuid.New(), decision.ID)
		return err
	}); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("cross-device decision=%v", err)
	}
	assertAdoptionLedgerGrants(ctx, t, harness)
}

func TestAdoptionDecisionLifetimeSurvivesInventoryRetention(t *testing.T) {
	t.Parallel()
	harness := startAdoptionInventorySchema(t)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	token := seedAdoptionInventoryAuthority(ctx, t, harness)
	service := NewService(harness.ApplicationPool(), audit.NewPostgresAppender())
	at := time.Now().UTC().Add(-time.Hour).Truncate(time.Millisecond)
	var device uuid.UUID
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT id FROM managed_endpoints`).Scan(&device); err != nil {
		t.Fatal(err)
	}
	p := adoption.Package{Kind: "formula", Tap: "homebrew/core", Token: "jq"}
	accept := func(minute int, versions ...string) Result {
		t.Helper()
		formulae := []inventoryFormula{}
		if len(versions) > 0 {
			formulae = append(formulae, inventoryFormula{token: "jq", version: versions[0]})
		}
		r, err := service.Accept(ctx, endpoint.SessionTokenDigest(token), validInventorySnapshotWithCatalogue(t, at.Add(time.Duration(minute)*time.Minute), formulae, nil))
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	first := accept(0, "1")
	original, err := recordAdoptionSource(ctx, harness, device, uuid.MustParse(first.Receipt().ID()), p)
	if err != nil {
		t.Fatal(err)
	}
	second := accept(1, "2")
	if got := readAdoptionSource(ctx, t, harness, device, original.ID); got.Applicability != "version-changed" {
		t.Fatalf("version change=%s", got.Applicability)
	}
	changed, err := recordAdoptionSource(ctx, harness, device, uuid.MustParse(second.Receipt().ID()), p)
	if err != nil || changed.IncarnationID != original.IncarnationID || changed.VersionWindowID == original.VersionWindowID {
		t.Fatalf("changed=%#v %v", changed, err)
	}
	var provenance struct {
		Kind   string `json:"kind"`
		After  string `json:"afterObservationId"`
		Before string `json:"beforeObservationId"`
		Change string `json:"changeKind"`
	}
	if err := json.Unmarshal(changed.Provenance, &provenance); err != nil {
		t.Fatal(err)
	}
	if provenance.Kind != "package-change" || provenance.Change != "changed" || provenance.After != second.Receipt().ID() || provenance.Before != first.Receipt().ID() {
		t.Fatalf("change provenance=%s", changed.Provenance)
	}
	// Restoring identical bytes is a NEW version window, never resurrection.
	accept(2, "1")
	if got := readAdoptionSource(ctx, t, harness, device, original.ID); got.Applicability != "version-changed" {
		t.Fatalf("restored version resurrected=%s", got.Applicability)
	}
	removed := accept(3)
	if got := readAdoptionSource(ctx, t, harness, device, original.ID); got.Applicability != "disappeared" {
		t.Fatalf("removal=%s", got.Applicability)
	}
	if _, err := recordAdoptionSource(ctx, harness, device, uuid.MustParse(removed.Receipt().ID()), p); !errors.Is(err, adoption.ErrNotPresent) {
		t.Fatalf("absent source=%v", err)
	}
	// Exercise production retention queries using the application role. A future
	// cutoff merely makes the fresh, test-owned history eligible without waiting.
	queries := retentiondb.New(harness.ApplicationPool())
	cutoff := pgconv.Timestamptz(time.Now().Add(time.Hour).UTC())
	deleted, err := queries.DeleteExpiredInventoryPackageChanges(ctx, retentiondb.DeleteExpiredInventoryPackageChangesParams{CutoffAt: cutoff, BatchSize: 100})
	if err != nil || deleted != 3 {
		t.Fatalf("retained-change deletion=%d %v", deleted, err)
	}
	reappeared := accept(4, "1")
	again, err := recordAdoptionSource(ctx, harness, device, uuid.MustParse(reappeared.Receipt().ID()), p)
	if err != nil || again.IncarnationID == original.IncarnationID || again.VersionWindowID == original.VersionWindowID {
		t.Fatalf("reappearance=%#v %v", again, err)
	}
	_, err = queries.DeleteExpiredInventoryPackageChanges(ctx, retentiondb.DeleteExpiredInventoryPackageChangesParams{CutoffAt: cutoff, BatchSize: 100})
	if err != nil {
		t.Fatal(err)
	}
	deleted, err = queries.DeleteUnreferencedExpiredInventoryObservations(ctx, retentiondb.DeleteUnreferencedExpiredInventoryObservationsParams{CutoffAt: cutoff, BatchSize: 100})
	if err != nil || deleted < 3 {
		t.Fatalf("retained-observation deletion=%d %v", deleted, err)
	}
	var remaining int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM homebrew_inventory_observations WHERE observation_id=$1`, removed.Receipt().ID()).Scan(&remaining); err != nil || remaining != 0 {
		t.Fatalf("removal observation not actually deleted=%d %v", remaining, err)
	}
	old := readAdoptionSource(ctx, t, harness, device, original.ID)
	if old.Applicability != "needs-fresh-decision" || old.ObservationID != original.ObservationID || old.Versions[0] != "1" || old.Origin != "unknown" {
		t.Fatalf("retained old decision=%#v", old)
	}
	var kind, change string
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT transition_kind,provenance->>'changeKind' FROM homebrew_package_inventory_witnesses WHERE observation_id=$1`, removed.Receipt().ID()).Scan(&kind, &change); err != nil || kind != "removed" || change != "removed" {
		t.Fatalf("durable removal=%s/%s %v", kind, change, err)
	}
	if got := readAdoptionSource(ctx, t, harness, device, again.ID); got.Applicability != "observed-version-window" || got.Origin != "unknown" || got.Compatibility != "unproven" {
		t.Fatalf("new unknown decision=%#v", got)
	}
}

func TestAdoptionFreshnessUsesExactHeadNotCompressedFacts(t *testing.T) {
	t.Parallel()
	harness := startAdoptionInventorySchema(t)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	token := seedAdoptionInventoryAuthority(ctx, t, harness)
	service := NewService(harness.ApplicationPool(), audit.NewPostgresAppender())
	old, err := service.Accept(ctx, endpoint.SessionTokenDigest(token), validInventorySnapshot(t, time.Now().UTC().Add(-8*24*time.Hour), "1"))
	if err != nil {
		t.Fatal(err)
	}
	var device uuid.UUID
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT id FROM managed_endpoints`).Scan(&device); err != nil {
		t.Fatal(err)
	}
	p := adoption.Package{Kind: "formula", Tap: "homebrew/core", Token: "jq"}
	if _, err := recordAdoptionSource(ctx, harness, device, uuid.MustParse(old.Receipt().ID()), p); !errors.Is(err, adoption.ErrStale) {
		t.Fatalf("stale evidence=%v", err)
	}
	fresh, err := service.Accept(ctx, endpoint.SessionTokenDigest(token), validInventorySnapshot(t, time.Now().UTC().Add(-time.Minute), "1"))
	if err != nil {
		t.Fatal(err)
	}
	got, err := recordAdoptionSource(ctx, harness, device, uuid.MustParse(fresh.Receipt().ID()), p)
	if err != nil || got.FactsObservationID.String() != old.Receipt().ID() || got.ObservationID.String() != fresh.Receipt().ID() || got.Applicability != "observed-version-window" {
		t.Fatalf("fresh unchanged source=%#v %v", got, err)
	}
	changed, err := service.Accept(ctx, endpoint.SessionTokenDigest(token), validInventorySnapshot(t, time.Now().UTC().Add(-30*time.Second), "2"))
	if err != nil {
		t.Fatal(err)
	}
	queries := retentiondb.New(harness.ApplicationPool())
	deleted, err := queries.DeleteExpiredInventoryPackageChanges(ctx, retentiondb.DeleteExpiredInventoryPackageChangesParams{CutoffAt: pgconv.Timestamptz(time.Now().Add(time.Hour).UTC()), BatchSize: 100})
	if err != nil || deleted != 1 {
		t.Fatalf("delete current shape change=%d %v", deleted, err)
	}
	heartbeat, err := service.Accept(ctx, endpoint.SessionTokenDigest(token), validInventorySnapshot(t, time.Now().UTC().Add(-10*time.Second), "2"))
	if err != nil {
		t.Fatal(err)
	}
	retained, err := recordAdoptionSource(ctx, harness, device, uuid.MustParse(heartbeat.Receipt().ID()), p)
	if err != nil || retained.FactsObservationID.String() != changed.Receipt().ID() || !strings.Contains(string(retained.Provenance), changed.Receipt().ID()) || !strings.Contains(string(retained.Provenance), "package-change") {
		t.Fatalf("lost retained change provenance=%#v %v", retained, err)
	}
}

func TestAdoptionInventoryBoundaryRollsBackWithAuditOrWitnessFailure(t *testing.T) {
	t.Parallel()
	harness := startAdoptionInventorySchema(t)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	token := seedAdoptionInventoryAuthority(ctx, t, harness)
	raw := validInventorySnapshot(t, time.Now().UTC().Add(-time.Minute), "1")
	if _, err := NewService(harness.ApplicationPool(), rejectedInventoryAuditAppender{}).Accept(ctx, endpoint.SessionTokenDigest(token), raw); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("audit failure=%v", err)
	}
	var observations, witnesses, states int
	assertEmpty := func() {
		t.Helper()
		if err := harness.ApplicationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM homebrew_inventory_observations),(SELECT count(*) FROM homebrew_package_inventory_witnesses),(SELECT count(*) FROM homebrew_package_incarnations)`).Scan(&observations, &witnesses, &states); err != nil || observations != 0 || witnesses != 0 || states != 0 {
			t.Fatalf("rollback effects=%d/%d/%d %v", observations, witnesses, states, err)
		}
	}
	assertEmpty()
	if _, err := harness.MigrationPool().Exec(ctx, `REVOKE INSERT ON homebrew_package_inventory_witnesses FROM brewmdm_app`); err != nil {
		t.Fatal(err)
	}
	if _, err := NewService(harness.ApplicationPool(), audit.NewPostgresAppender()).Accept(ctx, endpoint.SessionTokenDigest(token), raw); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("witness failure=%v", err)
	}
	assertEmpty()
}

func TestAdoptionRefusesCurrentPackagesWithoutIncarnationWitness(t *testing.T) {
	t.Parallel()
	harness := startAdoptionInventorySchema(t)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	token := seedAdoptionInventoryAuthority(ctx, t, harness)
	result, err := NewService(harness.ApplicationPool(), audit.NewPostgresAppender()).Accept(ctx, endpoint.SessionTokenDigest(token), validInventorySnapshot(t, time.Now().UTC().Add(-time.Minute), "1"))
	if err != nil {
		t.Fatal(err)
	}
	var device uuid.UUID
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT id FROM managed_endpoints`).Scan(&device); err != nil {
		t.Fatal(err)
	}
	// Model a pre-existing projection awaiting its first captured incarnation.
	// It is present inventory, but must not be reported absent or adoptable.
	if _, err := harness.MigrationPool().Exec(ctx, `DELETE FROM homebrew_package_incarnations`); err != nil {
		t.Fatal(err)
	}
	_, err = recordAdoptionSource(ctx, harness, device, uuid.MustParse(result.Receipt().ID()), adoption.Package{Kind: "formula", Tap: "homebrew/core", Token: "jq"})
	if !errors.Is(err, adoption.ErrWitnessUnavailable) {
		t.Fatalf("unwitnessed current package=%v", err)
	}
}

func recordAdoptionSource(ctx context.Context, harness *testdb.Harness, device, observation uuid.UUID, p adoption.Package) (adoption.SourceDecision, error) {
	var d adoption.SourceDecision
	err := storepkg.WithTx(ctx, harness.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
		var err error
		d, err = adoption.RecordSourceDecision(ctx, tx, device, observation, p)
		return err
	})
	return d, err
}
func readAdoptionSource(ctx context.Context, t *testing.T, harness *testdb.Harness, device, id uuid.UUID) adoption.SourceDecision {
	t.Helper()
	var d adoption.SourceDecision
	if err := storepkg.WithTx(ctx, harness.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
		var err error
		d, err = adoption.ReadSourceDecision(ctx, tx, device, id)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return d
}
func assertAdoptionLedgerGrants(ctx context.Context, t *testing.T, harness *testdb.Harness) {
	t.Helper()
	for _, table := range []string{"homebrew_package_source_decisions", "homebrew_package_inventory_witnesses", "homebrew_package_operation_evidence"} {
		for _, sql := range []string{"UPDATE " + table + " SET device_id=device_id", "DELETE FROM " + table} {
			_, err := harness.ApplicationPool().Exec(ctx, sql)
			var pgerr *pgconn.PgError
			if !errors.As(err, &pgerr) || pgerr.Code != "42501" {
				t.Fatalf("immutable grant %s: %v", sql, err)
			}
		}
	}
	_, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO homebrew_package_source_decisions SELECT (jsonb_populate_record(NULL::homebrew_package_source_decisions,to_jsonb(decision)||jsonb_build_object('id',gen_random_uuid(),'observation_id',gen_random_uuid(),'origin','adopted'))).* FROM homebrew_package_source_decisions decision LIMIT 1`)
	var pgerr *pgconn.PgError
	if !errors.As(err, &pgerr) || pgerr.Code != "23514" {
		t.Fatalf("positive classification bypass=%v", err)
	}
	_, err = harness.ApplicationPool().Exec(ctx, `INSERT INTO homebrew_package_source_decisions SELECT (jsonb_populate_record(NULL::homebrew_package_source_decisions,to_jsonb(decision)||jsonb_build_object('id',gen_random_uuid(),'observation_id',gen_random_uuid(),'incarnation_id',gen_random_uuid()))).* FROM homebrew_package_source_decisions decision LIMIT 1`)
	if !errors.As(err, &pgerr) || pgerr.Code != "23503" {
		t.Fatalf("mismatched incarnation custody=%v", err)
	}
}
func startAdoptionInventorySchema(t *testing.T) *testdb.Harness {
	t.Helper()
	entries, err := os.ReadDir("../../db/schema")
	if err != nil {
		t.Fatal(err)
	}
	files := fstest.MapFS{}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".sql") {
			continue
		}
		content, err := os.ReadFile("../../db/schema/" + entry.Name()) // #nosec G304 -- test-owned schema directory.
		if err != nil {
			t.Fatal(err)
		}
		files[entry.Name()] = &fstest.MapFile{Data: content}
	}
	source, err := appschema.Build(files)
	if err != nil {
		t.Fatal(err)
	}
	return testdb.StartWithSchema(t, source)
}

// seedAdoptionInventoryAuthority uses the platform columns in the full adoption schema.
func seedAdoptionInventoryAuthority(ctx context.Context, t *testing.T, harness *testdb.Harness, endpointCreatedAt ...time.Time) []byte {
	t.Helper()
	return seedInventoryAuthorityOnSchema(ctx, t, harness, true, endpointCreatedAt...)
}
