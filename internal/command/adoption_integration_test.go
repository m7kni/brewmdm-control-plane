package command

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/m7kni/brewmdm-control-plane/internal/adoption"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/store/retentiondb"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

func TestAdoptionOperationBoundaryRetainsPositiveReceipt(t *testing.T) {
	t.Parallel()
	harness := startOperationSchema(t)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	service, binding, offer, result := prepareAdoptionOperationResult(ctx, t, harness, "adoption-origin", protocol.HomebrewContainmentOutcomeV1ExecutedContained)
	assertUncommitted := func() {
		t.Helper()
		var receipts, evidence int
		var state string
		if err := harness.ApplicationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM operation_result_receipts),(SELECT count(*) FROM homebrew_package_operation_evidence),state FROM operation_targets WHERE operation_id=$1`, offer.OperationID).Scan(&receipts, &evidence, &state); err != nil || receipts != 0 || evidence != 0 || state != "running" {
			t.Fatalf("rollback receipt=%d evidence=%d state=%s err=%v", receipts, evidence, state, err)
		}
	}
	// Positive evidence cannot escape a later audit failure.
	failing := NewStore(harness.ApplicationPool(), failingOperationAppender{})
	if _, err := failing.AcceptResult(ctx, binding, result); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("audit failure=%v", err)
	}
	assertUncommitted()
	// Nor may a successful receipt escape failure to preserve its positive origin.
	if _, err := harness.MigrationPool().Exec(ctx, `REVOKE INSERT ON homebrew_package_operation_evidence FROM brewmdm_app`); err != nil {
		t.Fatal(err)
	}
	if _, err := service.AcceptResult(ctx, binding, result); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("evidence failure=%v", err)
	}
	assertUncommitted()
	if _, err := harness.MigrationPool().Exec(ctx, `GRANT INSERT ON homebrew_package_operation_evidence TO brewmdm_app`); err != nil {
		t.Fatal(err)
	}
	receipt, err := service.AcceptResult(ctx, binding, result)
	if err != nil || receipt.TargetState != "succeeded" {
		t.Fatalf("result=%#v err=%v", receipt, err)
	}
	if replay, err := service.AcceptResult(ctx, binding, result); err != nil || replay != receipt {
		t.Fatalf("replay=%#v %v", replay, err)
	}
	device, operation := uuid.MustParse(binding.EndpointID), uuid.MustParse(offer.OperationID)
	var evidence adoption.OperationEvidence
	read := func() {
		t.Helper()
		if err := storepkg.WithTx(ctx, harness.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
			var err error
			evidence, err = adoption.ReadOperationEvidence(ctx, tx, device, operation)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	read()
	if evidence.PackageIdentity != offer.Target.Identity || evidence.PreStateDigest != encodedDigest("pre-state-adoption-origin") || evidence.Stale || len(evidence.ResultDigest) != 32 {
		t.Fatalf("positive execution evidence=%#v", evidence)
	}
	// Exercise the real application-role retention deletion order, not a CASCADE
	// simulation. The test cutoff admits these just-created terminal fixtures.
	queries := retentiondb.New(harness.ApplicationPool())
	cutoff := pgtype.Timestamptz{Time: time.Now().UTC().Add(time.Hour), Valid: true}
	deleted, err := queries.DeleteExpiredOperationOutput(ctx, retentiondb.DeleteExpiredOperationOutputParams{CutoffAt: cutoff, BatchSize: 100})
	if err != nil || deleted < 2 {
		t.Fatalf("delete output/receipt=%d %v", deleted, err)
	}
	if _, err := queries.DeleteExpiredOperationDeliveryAttempts(ctx, retentiondb.DeleteExpiredOperationDeliveryAttemptsParams{CutoffAt: cutoff, BatchSize: 100}); err != nil {
		t.Fatal(err)
	}
	if _, err := queries.DeleteExpiredTerminalOperations(ctx, retentiondb.DeleteExpiredTerminalOperationsParams{CutoffAt: cutoff, BatchSize: 100}); err != nil {
		t.Fatal(err)
	}
	var receipts, operations, origins int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM operation_result_receipts),(SELECT count(*) FROM operations),(SELECT count(*) FROM homebrew_package_operation_evidence)`).Scan(&receipts, &operations, &origins); err != nil || receipts != 0 || operations != 0 || origins != 1 {
		t.Fatalf("retention receipt=%d operations=%d origins=%d %v", receipts, operations, origins, err)
	}
	before := evidence.AcceptedAt
	read()
	if evidence.OperationID != operation || !evidence.AcceptedAt.Equal(before) || evidence.PackageIdentity != offer.Target.Identity {
		t.Fatalf("retention changed durable evidence=%#v", evidence)
	}
	if err := storepkg.WithTx(ctx, harness.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
		_, err := adoption.ReadOperationEvidence(ctx, tx, uuid.New(), operation)
		return err
	}); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("cross-device evidence=%v", err)
	}
	if err := storepkg.WithTx(ctx, harness.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error { return adoption.CaptureOperationResult(ctx, tx, device, uuid.New()) }); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("missing receipt=%v", err)
	}
}

func TestAdoptionFailedReceiptNeverBecomesPositiveEvidence(t *testing.T) {
	t.Parallel()
	harness := startOperationSchema(t)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	service, binding, offer, result := prepareAdoptionOperationResult(ctx, t, harness, "adoption-denied", protocol.HomebrewContainmentOutcomeV1TargetDenied)
	if receipt, err := service.AcceptResult(ctx, binding, result); err != nil || receipt.TargetState != "failed" {
		t.Fatalf("failed result=%#v %v", receipt, err)
	}
	if err := storepkg.WithTx(ctx, harness.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
		return adoption.CaptureOperationResult(ctx, tx, uuid.MustParse(binding.EndpointID), uuid.MustParse(offer.OperationID))
	}); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("failed receipt captured=%v", err)
	}
	var origins int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM homebrew_package_operation_evidence`).Scan(&origins); err != nil || origins != 0 {
		t.Fatalf("failed evidence count=%d %v", origins, err)
	}
}

func prepareAdoptionOperationResult(ctx context.Context, t *testing.T, harness *testdb.Harness, key string, outcome protocol.HomebrewContainmentOutcomeV1) (*Store, DeviceBinding, protocol.OperationOfferV1, protocol.OperationResultV1) {
	t.Helper()
	service, binding, offer, started := prepareRunningOperation(ctx, t, harness, key)
	pre := encodedDigest("pre-state-" + key)
	report := seedContainmentReport(ctx, t, harness, binding.EndpointID, offer, started.PolicyIdentity, pre, nil, outcome)
	result := protocol.OperationResultV1{
		OperationBaseV1: protocol.OperationBaseV1{SchemaID: protocol.OperationResultV1SchemaID, ProtocolVersion: protocol.OperationCommandProtocolVersion},
		OperationID:     offer.OperationID, DeliveryAttemptID: offer.DeliveryAttemptID, OfferDigest: offer.OfferDigest,
		JournalDigest: encodedDigest("terminal-" + key), ContainmentReportDigest: report, CompletedAt: testUnixNow(),
		OutputManifest: protocol.OperationOutputManifestV1{OperationBaseV1: protocol.OperationBaseV1{SchemaID: protocol.OperationOutputManifestV1SchemaID, ProtocolVersion: protocol.OperationCommandProtocolVersion}, Disposition: "not-captured", ChunkDigests: []string{}, AggregateDigest: encodedBytesDigest(nil)},
	}
	return service, binding, offer, result
}
