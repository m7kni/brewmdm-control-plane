package inventory

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/adoption"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/pgconv"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/store/inventorydb"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

func TestAdoptionHistoricalDecisionStaysStaleAfterFreshHeartbeat(t *testing.T) {
	t.Parallel()
	harness := startAdoptionInventorySchema(t)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	var now time.Time
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		t.Fatal(err)
	}
	collected := now.Add(-8 * 24 * time.Hour).Truncate(time.Millisecond)
	token := seedAdoptionInventoryAuthority(ctx, t, harness, collected.Add(-time.Hour))
	var device uuid.UUID
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT id FROM managed_endpoints`).Scan(&device); err != nil {
		t.Fatal(err)
	}
	p := adoption.Package{Kind: "formula", Tap: "homebrew/core", Token: "jq"}
	historicalID := seedHistoricalAdoptionDecision(ctx, t, harness, device, collected)
	before := readAdoptionSource(ctx, t, harness, device, historicalID)
	if before.Applicability != "stale" || !before.CollectedAt.Equal(collected) || !before.DecidedAt.Equal(collected.Add(2*time.Minute)) {
		t.Fatalf("historical source=%#v", before)
	}
	// This is actual authenticated inventory acceptance, not a projection-time
	// UPDATE. Only its observation is fresh; the historical decision is not.
	raw := validInventorySnapshotWithCatalogue(t, now.Add(-time.Minute), []inventoryFormula{{token: "jq", version: "1"}}, nil)
	heartbeat, err := NewService(harness.ApplicationPool(), audit.NewPostgresAppender()).Accept(ctx, endpoint.SessionTokenDigest(token), raw)
	if err != nil || !heartbeat.Receipt().BecameCurrent() {
		t.Fatalf("fresh heartbeat=%#v %v", heartbeat, err)
	}
	after := readAdoptionSource(ctx, t, harness, device, historicalID)
	if after.Applicability != "stale" || after.ObservationID != before.ObservationID || !after.CollectedAt.Equal(before.CollectedAt) || !after.DecidedAt.Equal(before.DecidedAt) || after.IncarnationID != before.IncarnationID || after.VersionWindowID != before.VersionWindowID || string(after.Provenance) != string(before.Provenance) {
		t.Fatalf("heartbeat rejuvenated/rewrote historical decision=%#v", after)
	}
	fresh, err := recordAdoptionSource(ctx, harness, device, uuid.MustParse(heartbeat.Receipt().ID()), p)
	if err != nil || fresh.Applicability != "observed-version-window" || fresh.FactsObservationID != before.FactsObservationID || fresh.IncarnationID != before.IncarnationID || fresh.VersionWindowID != before.VersionWindowID || fresh.Origin != "unknown" || fresh.Compatibility != "unproven" {
		t.Fatalf("fresh current source=%#v %v", fresh, err)
	}
	t.Logf("historical observation %s collected %s remains stale; actual fresh head %s has same incarnation/window and old facts", before.ObservationID, before.CollectedAt.UTC().Format(time.RFC3339Nano), fresh.ObservationID)
}

// Seed a coherent retained history at original times: endpoint existed before
// collection, acceptance followed collection, and decision followed acceptance
// while that observation was still fresh. These are INSERTs, not timestamp
// rewrites, clock substitution, or a claim that today's service admitted stale
// evidence. The live key/session is current authority for the later heartbeat.
func seedHistoricalAdoptionDecision(ctx context.Context, t *testing.T, harness *testdb.Harness, device uuid.UUID, collected time.Time) uuid.UUID {
	t.Helper()
	raw := validInventorySnapshotWithCatalogue(t, collected, []inventoryFormula{{token: "jq", version: "1"}}, nil)
	snapshot, err := protocol.DecodeHomebrewInventorySnapshotV2(raw)
	if err != nil {
		t.Fatal(err)
	}
	packages, err := normalizedPackages(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	metadata, err := json.Marshal(snapshot.Content.CatalogueMetadata)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(raw)
	observation, id := uuid.New(), uuid.New()
	accepted := collected.Add(time.Minute)
	err = storepkg.WithTx(ctx, harness.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
		queries := inventorydb.New(tx)
		if err := queries.InsertInventoryEvidenceDescriptor(ctx, inventorydb.InsertInventoryEvidenceDescriptorParams{DeviceID: pgconv.UUID(device), EvidenceDigest: digest[:], RawByteLength: int64(len(raw)), CreatedAt: pgconv.Timestamptz(accepted.UTC())}); err != nil {
			return err
		}
		if err := queries.InsertInventoryObservation(ctx, inventorydb.InsertInventoryObservationParams{DeviceID: pgconv.UUID(device), ObservationID: pgconv.UUID(observation), CollectedAt: pgconv.Timestamptz(collected.UTC()), AcceptedAt: pgconv.Timestamptz(accepted.UTC()), AgentVersion: snapshot.AgentVersion, HomebrewVersion: snapshot.SourceVersions.HomebrewVersion, ContentHash: snapshot.ContentHash, EvidenceDigest: digest[:], BecameCurrent: true, ProjectionOutcome: "baseline"}); err != nil {
			return err
		}
		if err := queries.InsertInventoryHead(ctx, inventorydb.InsertInventoryHeadParams{DeviceID: pgconv.UUID(device), ObservationID: pgconv.UUID(observation), CollectedAt: pgconv.Timestamptz(collected.UTC()), ContentHash: snapshot.ContentHash, CatalogueMetadata: metadata, AcceptedAt: pgconv.Timestamptz(accepted.UTC())}); err != nil {
			return err
		}
		if err := queries.UpsertInventoryCurrentPackages(ctx, inventorydb.UpsertInventoryCurrentPackagesParams{DeviceID: pgconv.UUID(device), ObservationID: pgconv.UUID(observation), FirstObservedAt: pgconv.Timestamptz(collected.UTC()), Packages: packages}); err != nil {
			return err
		}
		if err := adoption.CaptureInventory(ctx, tx, device, observation); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO homebrew_package_source_decisions
  (id,device_id,kind,tap_key,token,observation_id,collected_at,decided_at,incarnation_id,version_window_id,witness_id,facts_observation_id,facts_collected_at,versions,facts,provenance,origin,compatibility)
  SELECT $1,device_id,kind,tap_key,token,observation_id,collected_at,$2,incarnation_id,version_window_id,witness_id,facts_observation_id,facts_collected_at,versions,facts,provenance,'unknown','unproven'
  FROM homebrew_package_incarnations WHERE device_id=$3`, id, collected.Add(2*time.Minute), device)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func TestAdoptionDecisionWaitsForCompetingHeadCommitThenRefusesOldObservation(t *testing.T) {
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
	var device uuid.UUID
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT id FROM managed_endpoints`).Scan(&device); err != nil {
		t.Fatal(err)
	}
	blocker, err := harness.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = blocker.Rollback(context.Background()) }()
	if _, err := blocker.Exec(ctx, `SELECT observation_id FROM device_homebrew_inventory_heads WHERE device_id=$1 FOR UPDATE`, device); err != nil {
		t.Fatal(err)
	}
	blockerPID := blocker.Conn().PgConn().PID()
	type accepted struct {
		result Result
		err    error
	}
	inventoryDone := make(chan accepted, 1)
	raw := validInventorySnapshot(t, at.Add(time.Minute), "2")
	go func() {
		result, err := service.Accept(ctx, endpoint.SessionTokenDigest(token), raw)
		inventoryDone <- accepted{result, err}
	}()
	// Observe the actual inventory producer queued on the held head BEFORE
	// launching the decision, so its commit must precede the decision's lock.
	inventoryPID := waitAdoptionHeadWait(ctx, t, harness, 0, blockerPID)
	decisionPID := make(chan uint32, 1)
	decisionDone := make(chan error, 1)
	go func() {
		decisionDone <- storepkg.WithTx(ctx, harness.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
			decisionPID <- tx.Conn().PgConn().PID()
			_, err := adoption.RecordSourceDecision(ctx, tx, device, uuid.MustParse(baseline.Receipt().ID()), adoption.Package{Kind: "formula", Tap: "homebrew/core", Token: "jq"})
			return err
		})
	}()
	var pid uint32
	select {
	case pid = <-decisionPID:
	case err := <-decisionDone:
		t.Fatalf("decision never began: %v", err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	waitAdoptionHeadWait(ctx, t, harness, pid, inventoryPID)
	if err := blocker.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	var committed accepted
	select {
	case committed = <-inventoryDone:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if committed.err != nil || !committed.result.Receipt().BecameCurrent() {
		t.Fatalf("competing inventory=%#v %v", committed.result, committed.err)
	}
	select {
	case err := <-decisionDone:
		if !errors.Is(err, adoption.ErrObservationChanged) {
			t.Fatalf("old expected observation after competing commit=%v", err)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	var actual uuid.UUID
	var decisions int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT observation_id,(SELECT count(*) FROM homebrew_package_source_decisions) FROM device_homebrew_inventory_heads WHERE device_id=$1`, device).Scan(&actual, &decisions); err != nil || actual.String() != committed.result.Receipt().ID() || decisions != 0 {
		t.Fatalf("committed head=%s decisions=%d err=%v", actual, decisions, err)
	}
	t.Logf("controlled head wait: holder=%d inventory=%d decision=%d; inventory committed %s; old expected observation refused without a decision", blockerPID, inventoryPID, pid, actual)
}

// Observe PostgreSQL's real lock graph, including the queued tuple-lock holder;
// goroutine scheduling or a passing Go race detector is not this witness.
func waitAdoptionHeadWait(ctx context.Context, t *testing.T, harness *testdb.Harness, blockedPID, blockerPID uint32) uint32 {
	t.Helper()
	for {
		var pid uint32
		err := harness.AdminPool().QueryRow(ctx, `SELECT pid FROM pg_stat_activity
  WHERE datname=current_database() AND ($1::bigint=0 OR pid=$1)
  AND $2::integer=ANY(pg_blocking_pids(pid)) AND wait_event_type='Lock'
  AND query LIKE '%device_homebrew_inventory_heads%' ORDER BY pid LIMIT 1`, blockedPID, blockerPID).Scan(&pid)
		if err == nil {
			return pid
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			t.Fatal(err)
		}
		select {
		case <-ctx.Done():
			t.Fatalf("head lock wait %d behind %d not observed: %v", blockedPID, blockerPID, ctx.Err())
		case <-time.After(10 * time.Millisecond):
		}
	}
}
