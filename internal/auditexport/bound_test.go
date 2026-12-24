package auditexport

import (
	"context"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// The persistence test drops the wall-clock bound; this pins what production uses.
func TestNewServiceBoundsWindowedExportsByTheReadBudget(t *testing.T) {
	service, err := NewService(&pgxpool.Pool{})
	if err != nil {
		t.Fatal(err)
	}
	before := time.Now()
	ctx, cancel := service.bound(context.Background())
	deadline, ok := ctx.Deadline()
	cancel()
	if !ok || deadline.Before(before.Add(timelineReadBudget)) || deadline.After(time.Now().Add(timelineReadBudget)) {
		t.Fatalf("bound deadline = %v (ok=%t), want %s after the call", deadline, ok, timelineReadBudget)
	}
}
