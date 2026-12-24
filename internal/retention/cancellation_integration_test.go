package retention

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

func TestRunCancellationAtAuditBoundaryRollsBackDeletionAndReceipt(t *testing.T) {
	t.Parallel()
	harness := startRetentionSchema(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	seedRetentionInventory(ctx, t, harness)
	entered := make(chan struct{})
	service := NewService(harness.ApplicationPool(), cancellationAppender{entered: entered})

	result := make(chan error, 1)
	go func() {
		_, err := service.Run(ctx, RunInput{
			RunID: uuid.NewString(), Class: RawInventoryEvidence,
			Policy: testPolicy{window: time.Hour, batch: 10},
		})
		result <- err
	}()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("retention run did not reach the audit boundary")
	}
	cancel()
	if err := <-result; !errors.Is(err, ErrUnavailable) {
		t.Fatalf("Run(cancelled at audit boundary) = %v, want unavailable", err)
	}

	verifyCtx, verifyCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer verifyCancel()
	var payloads, receipts int
	if err := harness.ApplicationPool().QueryRow(verifyCtx, `
		SELECT
		  (SELECT count(*) FROM homebrew_inventory_evidence_payloads),
		  (SELECT count(*) FROM retention_maintenance_receipts)`).Scan(&payloads, &receipts); err != nil {
		t.Fatalf("read cancelled retention effects: %v", err)
	}
	if payloads != 2 || receipts != 0 {
		t.Fatalf("cancelled retention effects payloads=%d receipts=%d", payloads, receipts)
	}
}

type cancellationAppender struct {
	entered chan<- struct{}
}

func (appender cancellationAppender) AppendRetentionMaintenance(ctx context.Context, _ pgx.Tx, _ AuditRecord) error {
	close(appender.entered)
	<-ctx.Done()
	return ctx.Err()
}
