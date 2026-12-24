package catalogue

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

type availabilityStatementLog struct {
	sync.Mutex
	statements []string
}

func (l *availabilityStatementLog) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	l.Lock()
	defer l.Unlock()
	l.statements = append(l.statements, data.SQL)
	return ctx
}
func (*availabilityStatementLog) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

func (l *availabilityStatementLog) take() []string {
	l.Lock()
	defer l.Unlock()
	statements := l.statements
	l.statements = nil
	return statements
}

func TestRecordEndpointAvailabilityReadsTheBaselineOncePerUpload(t *testing.T) {
	t.Parallel()
	harness := startAvailabilitySchema(t)
	ctx := context.Background()
	service, err := NewAvailabilityService(harness.ApplicationPool())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	const cells = 12
	baselineRows := make([]BaselineAvailability, 0, cells)
	for index := range cells {
		baselineRows = append(baselineRows, BaselineAvailability{
			PackageKind: "formula", PackageIdentity: fmt.Sprintf("homebrew/core/pkg%02d", index), Platform: "macos", Architecture: "arm64",
			Status: AvailabilityBottle, BottleTag: stringPointer("arm64_tahoe"),
		})
	}
	if _, err := service.PublishBaseline(ctx, BaselineSnapshotInput{
		ID: uuid.New(), GeneratorFormat: "test-baseline-v1", GeneratedAt: now, SourceAsOf: now,
		PayloadDigest: availabilityDigest(21), FreshnessState: "fresh", Activate: true, Rows: baselineRows,
	}); err != nil {
		t.Fatalf("publish baseline: %v", err)
	}
	// Even cells disagree with the baseline, odd cells agree, and the last cell
	// has no baseline row at all.
	metadata := make([]protocol.HomebrewInventoryCatalogueMetadataEntryV2, 0, cells+1)
	for index := range cells + 1 {
		availability := protocol.HomebrewInventoryCatalogueAvailabilityV2{Platform: "macos", Architecture: "arm64", Status: AvailabilityBottle, BottleTag: stringPointer("arm64_tahoe")}
		if index%2 == 0 {
			availability = protocol.HomebrewInventoryCatalogueAvailabilityV2{Platform: "macos", Architecture: "arm64", Status: AvailabilityNoBottle}
		}
		metadata = append(metadata, protocol.HomebrewInventoryCatalogueMetadataEntryV2{
			Kind: protocol.HomebrewInventoryPackageKindV1Formula, Identity: fmt.Sprintf("homebrew/core/pkg%02d", index), DisplayName: "test package", Availability: availability,
		})
	}
	deviceID := seedAvailabilityEndpoint(ctx, t, harness, "Availability single read endpoint")
	observationID := uuid.New()
	collectedAt, acceptedAt := now.Add(-2*time.Minute), now.Add(-time.Minute)
	seedAvailabilityObservation(ctx, t, harness, deviceID, observationID, collectedAt, acceptedAt, "baseline")

	config := harness.ApplicationPool().Config()
	log := &availabilityStatementLog{}
	config.ConnConfig.Tracer = log
	tracedPool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatalf("open traced pool: %v", err)
	}
	t.Cleanup(tracedPool.Close)
	transaction, err := tracedPool.Begin(ctx)
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	defer func() { _ = transaction.Rollback(ctx) }()
	log.take()
	if err := RecordEndpointAvailability(ctx, transaction, deviceID, observationID, metadata, collectedAt, acceptedAt, true); err != nil {
		t.Fatalf("record endpoint availability: %v", err)
	}
	statements := log.take()
	if err := transaction.Commit(ctx); err != nil {
		t.Fatalf("commit: %v", err)
	}
	baselineReads, disagreementReads := 0, 0
	for _, statement := range statements {
		if strings.Contains(statement, "FROM catalogue_availability_current_disagreements") {
			disagreementReads++
		}
		if strings.Contains(statement, "catalogue_availability_baseline_state") {
			baselineReads++
		}
		if strings.HasPrefix(statement, "-- name: GetCurrentCatalogueAvailabilityBaselineRow ") {
			t.Fatalf("the upload read the baseline one cell at a time")
		}
	}
	if baselineReads != 1 {
		t.Fatalf("baseline reads = %d over %d cells, want 1\n%s", baselineReads, len(metadata), strings.Join(statements, "\n---\n"))
	}
	var disagreements int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM catalogue_availability_current_disagreements WHERE device_id = $1`, deviceID).Scan(&disagreements); err != nil {
		t.Fatalf("count disagreements: %v", err)
	}
	if disagreements != 6 {
		t.Fatalf("current disagreements = %d, want 6 (the even cells that have a baseline row)", disagreements)
	}
	if disagreementReads != 1 {
		t.Fatalf("current disagreement reads = %d over %d cells, want 1", disagreementReads, len(metadata))
	}
}
